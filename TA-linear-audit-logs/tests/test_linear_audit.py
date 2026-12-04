import configparser
import json
import os
import re

import pytest

import linear_audit
from linear_audit.client import (
    AUDIT_QUERY,
    GRAPHQL_URL,
    MAX_FIRST,
    AuditLogClient,
    LinearApiError,
    auth_header,
    build_proxies,
    format_iso,
)
from linear_audit.collector import (
    DEFAULT_LAG_S,
    DEFAULT_LOOKBACK_S,
    RETENTION_S,
    collect,
    event_id,
    event_time,
    parse_start_time,
    parse_time,
    parse_types,
)

ROOT = os.path.join(os.path.dirname(__file__), "..")
T0 = 1_800_000_000  # 2027-01-15T08:00:00Z
ORG = {"id": "11111111-2222-3333-4444-555555555555", "name": "Acme", "urlKey": "acme"}


def node(i, t, typ="userJoinedTeam", **extra):
    """An AuditEntry as returned by the auditEntries query."""
    n = {
        "id": "aaaaaaaa-0000-0000-0000-{:012d}".format(i),
        "type": typ,
        "createdAt": format_iso(t),
        "updatedAt": format_iso(t),
        "actorId": "user-1",
        "ip": "198.51.100.4",
        "countryCode": "US",
        "metadata": {"teamName": "Platform", "teamKey": "PLT", "teamId": "team-1", "owner": False},
        "requestInformation": {},
        "actor": {"id": "user-1", "name": "Jane Doe", "displayName": "jane", "email": "jane@example.com"},
        "organization": ORG,
    }
    n.update(extra)
    return n


class FakeLinear:
    """createdAt in [start, end), newest first, cursor = node id, first <= 250.

    Entries become visible once 'recorded' (late recording simulates lag).
    """

    def __init__(self, items):
        self.items = items  # list of (node, recorded_at)
        self.now = T0
        self.calls = []

    def list_audit_entries(self, start_s, end_s, after=None, first=250, types=None):
        self.calls.append((start_s, end_s, after, first, types))
        rows = [n for n, rec in self.items
                if rec <= self.now and start_s <= parse_time(n["createdAt"]) < end_s
                and (not types or n["type"] in types)]
        rows.sort(key=lambda n: (n["createdAt"], n["id"]), reverse=True)  # newest first
        offset = 0
        if after:
            offset = [n["id"] for n in rows].index(after) + 1
        page = rows[offset:offset + first]
        more = offset + first < len(rows)
        return {"nodes": page, "hasNextPage": more, "endCursor": page[-1]["id"] if page else None}


def run(api, state, **kw):
    out, saved = [], []
    stats = collect(api, state, lambda n, t: out.append((n["id"][-5:], t)), saved.append,
                    clock=lambda: api.now, **kw)
    return (saved[-1] if saved else state), stats, out


def ids(out):
    return [int(i) for i, _ in out]


# --- collector -----------------------------------------------------------------

def test_first_run_lookback_lag_and_event_time():
    api = FakeLinear([(node(1, T0 - 3000), 0), (node(2, T0 - 60), 0)])  # 2nd inside the 120 s lag
    state, _, out = run(api, None)
    assert ids(out) == [1] and out[0][1] == T0 - 3000
    assert state["high_water_ms"] == (T0 - DEFAULT_LAG_S) * 1000
    assert api.calls[0][0] == T0 - DEFAULT_LOOKBACK_S


def test_start_time_clamped_to_retention():
    api = FakeLinear([])
    run(api, None, start_time=T0 - 200 * 86400)
    assert api.calls[0][0] == T0 - RETENTION_S


def test_six_hour_windows_and_checkpoint_per_window():
    api = FakeLinear([(node(i, T0 - 20 * 3600 + i * 600), 0) for i in range(100)])
    saved = []
    stats = collect(api, None, lambda n, t: None, saved.append, start_time=T0 - 20 * 3600,
                    clock=lambda: api.now)
    assert stats.windows == 4 and stats.events == 100
    assert [s["high_water_ms"] for s in saved] == sorted(s["high_water_ms"] for s in saved)


def test_window_edges_never_duplicate_or_miss():
    edge = T0 - 3600
    api = FakeLinear([(node(1, edge), 0), (node(2, edge - 10), 0), (node(3, edge + 10), 0)])
    state, _, out1 = run(api, None, start_time=edge - 1000, window_s=1000)
    _, _, out2 = run(api, state)
    got = ids(out1 + out2)
    assert sorted(got) == [1, 2, 3] and len(got) == len(set(got))


def test_late_recorded_entry_picked_up_once():
    api = FakeLinear([(node(1, T0 - 1000), 0), (node(2, T0 - 300), T0 + 100)])
    state, _, out1 = run(api, None, start_time=T0 - 2000)
    assert ids(out1) == [1]
    api.now = T0 + 300
    state, _, out2 = run(api, state)
    assert ids(out2) == [2]
    api.now = T0 + 600
    _, stats3, out3 = run(api, state)
    assert out3 == [] and stats3.duplicates >= 1


def test_cursor_pagination():
    api = FakeLinear([(node(i, T0 - 3000 + i), 0) for i in range(23)])
    _, stats, out = run(api, None, start_time=T0 - 3500, page_size=10)
    assert len(out) == 23 and len(set(ids(out))) == 23 and stats.pages == 3
    assert api.calls[0][2] is None and api.calls[1][2] and api.calls[2][2]


def test_repeated_cursor_stops_window():
    class Stuck:
        calls = 0

        def list_audit_entries(self, *a, **k):
            Stuck.calls += 1
            return {"nodes": [node(Stuck.calls, T0 - 3000)], "hasNextPage": True, "endCursor": "same"}

    stats = collect(Stuck(), None, lambda n, t: None, lambda s: None, start_time=T0 - 3500,
                    clock=lambda: T0)
    assert Stuck.calls == 2 and stats.windows == 1


def test_type_filter_passed():
    api = FakeLinear([(node(1, T0 - 3000, "login"), 0), (node(2, T0 - 2000), 0)])
    _, _, out = run(api, None, start_time=T0 - 3500, types=["login"])
    assert ids(out) == [1] and api.calls[0][4] == ["login"]


def test_recent_ids_pruned_to_overlap():
    api = FakeLinear([(node(i, T0 - 5 * 3600 + i * 60), 0) for i in range(295)])
    state, _, out = run(api, None, start_time=T0 - 5 * 3600)
    assert len(out) == 295
    hw = state["high_water_ms"] / 1000
    assert state["recent"] and all(v >= hw - 600 - 60 for v in state["recent"].values())


def test_stops_on_max_runtime_and_lag_floor():
    stats = collect(FakeLinear([]), None, lambda n, t: None, lambda s: None,
                    start_time=T0 - 10 * 3600, clock=lambda: T0, max_runtime_s=-1)
    assert stats.stopped_early and stats.windows == 0
    api = FakeLinear([(node(1, T0 - 30), 0)])
    _, _, out = run(api, None, start_time=T0 - 600, lag_s=0)
    assert out == []


def test_event_time_and_id():
    assert event_time({"createdAt": "2024-01-15T12:30:00.250Z"}) == pytest.approx(1_705_321_800.25)
    assert event_time({}) is None and event_time({"createdAt": "yesterday"}) is None
    assert event_id({"id": "abc"}) == "abc"
    a, b = event_id({"x": 1, "y": 2}), event_id({"y": 2, "x": 1})
    assert a == b and a.startswith("sha256:")


def test_parsers():
    assert parse_start_time("") is None
    assert parse_start_time("2026-11-01T00:00:00Z") == parse_time("2026-11-01T00:00:00Z")
    with pytest.raises(ValueError):
        parse_start_time("2026-11-01")
    assert parse_types(" login, userJoinedTeam ,webhookCreated ") == ["login", "userJoinedTeam", "webhookCreated"]
    with pytest.raises(ValueError):
        parse_types("bad type!")
    assert format_iso(1_705_321_800.005) == "2024-01-15T12:30:00.005Z"


# --- client --------------------------------------------------------------------

class Resp:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code, self._body, self.headers, self.reason = status, body, headers or {}, "r"

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class Session:
    def __init__(self, responses):
        self.responses, self.calls, self.headers, self.proxies, self.trust_env = list(responses), [], {}, {}, True

    def post(self, url, json=None, headers=None, timeout=None, verify=None):
        assert verify is True, "TLS verification must stay on"
        self.calls.append({"url": url, "json": json, "headers": headers})
        return self.responses.pop(0)


def page(nodes=(), more=False, cursor=None):
    return {"data": {"auditEntries": {"nodes": list(nodes),
                                      "pageInfo": {"hasNextPage": more, "endCursor": cursor}}}}


def client(session, key="lin_api_secret", **kw):
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("min_interval_s", 0)
    return AuditLogClient(key, session=session, **kw)


def test_request_query_variables_and_headers():
    s = Session([Resp(body=page([node(1, 1_705_321_800)], True, "c1"))])
    res = client(s).list_audit_entries(1_705_321_800, 1_705_325_400.5, after="abc", first=999,
                                       types=["login", "userJoinedTeam"])
    call = s.calls[0]
    assert call["url"] == GRAPHQL_URL == "https://api.linear.app/graphql"
    assert call["headers"]["Authorization"] == "lin_api_secret"
    assert call["json"]["query"] == AUDIT_QUERY
    assert call["json"]["variables"] == {
        "first": MAX_FIRST, "after": "abc",
        "filter": {"createdAt": {"gte": "2024-01-15T12:30:00.000Z", "lt": "2024-01-15T13:30:00.500Z"},
                   "type": {"in": ["login", "userJoinedTeam"]}},
    }
    assert res["hasNextPage"] is True and res["endCursor"] == "c1" and len(res["nodes"]) == 1
    assert s.headers["User-Agent"].startswith("TA-linear-audit-logs/")


def test_query_matches_schema_fields():
    # Fields verified against Linear's published schema (AuditEntry, PageInfo).
    for field in ("id", "type", "createdAt", "updatedAt", "actorId", "ip", "countryCode", "metadata",
                  "requestInformation", "actor", "organization", "hasNextPage", "endCursor"):
        assert re.search(r"\b{}\b".format(field), AUDIT_QUERY)
    assert "orderBy: createdAt" in AUDIT_QUERY and "$filter: AuditEntryFilter" in AUDIT_QUERY


def test_auth_header_forms():
    assert auth_header(" lin_api_abc ") == "lin_api_abc"
    assert auth_header("lin_oauth_abc") == "Bearer lin_oauth_abc"
    assert auth_header("Bearer xyz") == "Bearer xyz"


def test_rejects_bad_config():
    with pytest.raises(ValueError):
        AuditLogClient(" ")
    with pytest.raises(ValueError):
        AuditLogClient("k", url="http://api.linear.app/graphql")
    with pytest.raises(ValueError):
        client(Session([])).list_audit_entries(10, 10)


def test_retries_ratelimit_then_succeeds_and_paces():
    waits = []
    limited = {"errors": [{"message": "Rate limit exceeded", "extensions": {"code": "RATELIMITED"}}]}
    s = Session([Resp(429, body=limited, headers={"Retry-After": "7"}),
                 Resp(400, body=limited),   # older behaviour: 400 + RATELIMITED
                 Resp(502, body=ValueError("x")),
                 Resp(body=page())])
    client(s, sleep=waits.append).list_audit_entries(0, 1)
    assert waits[0] == 7 and len(s.calls) == 4
    clock = [0.0]

    def sleep(x):
        waits.append(x)
        clock[0] += x

    waits.clear()
    s = Session([Resp(body=page())] * 2)
    c = AuditLogClient("k", session=s, sleep=sleep, monotonic=lambda: clock[0], min_interval_s=1.5)
    c.list_audit_entries(0, 1)
    c.list_audit_entries(0, 1)
    assert waits == [pytest.approx(1.5)]


def test_graphql_errors_fail_fast_with_hint_and_no_secret():
    forbidden = {"data": None, "errors": [{"message": "You don't have access to audit logs",
                                           "extensions": {"code": "FORBIDDEN"}}]}
    s = Session([Resp(200, body=forbidden)])
    with pytest.raises(LinearApiError) as e:
        client(s).list_audit_entries(0, 1)
    msg = str(e.value)
    assert e.value.code == "FORBIDDEN" and "workspace owner" in msg and "access to audit logs" in msg
    assert "lin_api_secret" not in msg and len(s.calls) == 1
    s = Session([Resp(400, body={"errors": [{"message": "auth", "extensions": {"code": "AUTHENTICATION_ERROR"}}]})])
    with pytest.raises(LinearApiError, match="check the API key"):
        client(s).test_connection()
    s = Session([Resp(401, body=ValueError("x"))])
    with pytest.raises(LinearApiError, match="check the API key"):
        client(s).list_audit_entries(0, 1)


def test_bad_body_rejected():
    with pytest.raises(LinearApiError, match="format"):
        client(Session([Resp(body={"data": {"auditEntries": None}})])).list_audit_entries(0, 1)
    with pytest.raises(LinearApiError, match="GraphQL data"):
        client(Session([Resp(body=ValueError("x"))])).list_audit_entries(0, 1)


def test_test_connection_query():
    s = Session([Resp(body={"data": {"auditEntries": {"nodes": []}}})])
    client(s).test_connection()
    assert "auditEntries(first: 1)" in s.calls[0]["json"]["query"]


def test_proxies():
    p = build_proxies({"proxy_enabled": "1", "proxy_type": "socks5", "proxy_rdns": "1",
                       "proxy_url": "s.local", "proxy_port": "1080"})
    assert p["https"] == "socks5h://s.local:1080"
    s = Session([])
    client(s, proxies=p)
    assert s.proxies["https"] == p["https"] and s.trust_env is False
    assert build_proxies({"proxy_enabled": "0"}) is None


# --- props.conf: CIM mapping (small SPL eval emulator) ---------------------------

def read_conf(name):
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",))
    cp.optionxform = str
    with open(os.path.join(ROOT, "package", "default", name)) as fh:
        cp.read_file(fh)
    return cp


PROPS = read_conf("props.conf")["linear:audit"]

TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<field>\'[^\']+\')|(?P<num>\d+(?:\.\d+)?)'
                   r'|(?P<op>==|!=|[(),.])|(?P<word>[A-Za-z_][A-Za-z0-9_]*))')


def tokenize(expr):
    pos, out = 0, []
    expr = expr.strip()
    while pos < len(expr):
        m = TOKEN.match(expr, pos)
        assert m and m.end() > pos, "cannot parse EVAL at: " + expr[pos:]
        out.append((m.lastgroup, m.group(m.lastgroup)))
        pos = m.end()
    return out


class Eval:
    FUNCS = {"coalesce", "case", "lower", "null", "true", "if", "in", "match", "replace"}

    def __init__(self, expr, fields):
        self.toks, self.i, self.f, self.refs = tokenize(expr), 0, fields, []

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def take(self, value=None):
        tok = self.peek()
        assert value is None or tok[1] == value, (tok, value)
        self.i += 1
        return tok

    def run(self):
        v = self.or_()
        assert self.i == len(self.toks), self.toks[self.i:]
        return v

    def or_(self):
        v = self.and_()
        while self.peek() == ("word", "OR"):
            self.take()
            r = self.and_()
            v = bool(v) or bool(r)
        return v

    def and_(self):
        v = self.not_()
        while self.peek() == ("word", "AND"):
            self.take()
            r = self.not_()
            v = bool(v) and bool(r)
        return v

    def not_(self):
        if self.peek() == ("word", "NOT"):
            self.take()
            v = self.not_()
            return None if v is None else not v
        return self.cmp()

    def cmp(self):
        v = self.concat()
        if self.peek()[1] in ("==", "!="):
            op = self.take()[1]
            r = self.concat()
            if v is None or r is None:
                return None
            return (v == r) if op == "==" else (v != r)
        return v

    def concat(self):
        v = self.primary()
        while self.peek()[1] == ".":
            self.take()
            r = self.primary()
            v = None if v is None or r is None else str(v) + str(r)
        return v

    def args(self):
        self.take("(")
        out = []
        if self.peek()[1] != ")":
            out.append(self.or_())
            while self.peek()[1] == ",":
                self.take()
                out.append(self.or_())
        self.take(")")
        return out

    def primary(self):
        kind, val = self.take()
        if kind == "str":
            return json.loads(val)
        if kind == "num":
            return val
        if kind == "field":
            self.refs.append(val[1:-1])
            return self.f.get(val[1:-1])
        if val == "(":
            v = self.or_()
            self.take(")")
            return v
        assert kind == "word" and val in self.FUNCS, val
        a = self.args()
        if val == "null":
            return None
        if val == "true":
            return True
        if val == "lower":
            return None if a[0] is None else str(a[0]).lower()
        if val == "coalesce":
            return next((x for x in a if x is not None), None)
        if val == "if":
            return a[1] if a[0] else a[2]
        if val == "in":
            return None if a[0] is None else a[0] in a[1:]
        if val == "match":
            return None if a[0] is None else re.search(a[1], str(a[0])) is not None
        if val == "replace":
            return None if a[0] is None else re.sub(a[1], a[2], str(a[0]))
        if val == "case":
            for cond, res in zip(a[::2], a[1::2]):  # noqa: B905
                if cond:
                    return res
            return None
        raise AssertionError(val)


def kv_json(obj, prefix="", out=None):
    """KV_MODE=json: nested keys joined with '.', arrays as '<key>{}'."""
    out = {} if out is None else out
    for k, v in obj.items():
        key = prefix + k
        if isinstance(v, dict):
            kv_json(v, key + ".", out)
        elif isinstance(v, list):
            out[key + "{}"] = [str(x) for x in v]
        elif isinstance(v, bool):
            out[key] = "true" if v else "false"
        elif v is not None:
            out[key] = str(v)
    return out


def search_time(n):
    fields = kv_json(json.loads(json.dumps(n)))
    out = dict(fields)
    for key in (k for k in PROPS if k.startswith("EVAL-")):
        out[key[5:]] = Eval(PROPS[key], fields).run()
    return {k: v for k, v in out.items() if v is not None}


@pytest.mark.parametrize("typ,category,action,change_type", [
    ("login", "authentication", "success", None),
    ("samlLogin", "authentication", "success", None),
    ("loginFailed", "authentication", "failure", None),
    ("signInDenied", "authentication", "failure", None),
    ("loginMethodsUpdated", "change", "modified", "AAA"),
    ("userJoinedTeam", "change", "created", "AAA"),
    ("userLeftTeam", "change", "deleted", "AAA"),
    ("webhookCreated", "change", "created", "application"),
    ("apiKeyRevoked", "change", "deleted", "AAA"),
    ("userRoleChanged", "change", "modified", "AAA"),
    ("integrationDisconnected", "change", "deleted", "application"),
    ("logout", "activity", None, None),
    ("workspaceExported", "activity", None, None),
])
def test_cim_classification(typ, category, action, change_type):
    f = search_time(node(1, T0, typ))
    assert f["linear_category"] == category
    assert f.get("action") == action
    assert f.get("change_type") == change_type
    assert f["signature"] == f["command"] == typ


def test_cim_common_fields():
    f = search_time(node(1, T0, "webhookCreated",
                         metadata={"entityId": "wh-1", "entityType": "Webhook", "label": "CI hook"},
                         requestInformation={"userAgent": "Mozilla/5.0"}))
    assert f["user"] == f["src_user"] == "jane@example.com"
    assert f["user_id"] == "user-1" and f["user_name"] == "jane"
    assert f["src"] == f["src_ip"] == "198.51.100.4" and f["src_country"] == "US"
    assert f["dest"] == "acme" and f["vendor_account"] == ORG["id"]
    assert f["vendor_product"] == "Linear" and f["app"] == "linear"
    assert f["object"] == "CI hook" and f["object_id"] == "wh-1" and f["object_category"] == "Webhook"
    assert f["http_user_agent"] == "Mozilla/5.0" and f["status"] == "success"


def test_cim_fallbacks_without_actor_or_metadata():
    f = search_time(node(1, T0, "userJoinedTeam", actor=None, organization=None, metadata=None))
    assert f["user"] == "user-1" and f["dest"] == "linear"
    assert f["object_category"] == "user" and "object" not in f
    f = search_time(node(1, T0, "teamCreated", metadata={"teamName": "Ops", "teamId": "t-9"}))
    assert f["object"] == "Ops" and f["object_id"] == "t-9" and f["object_category"] == "team"


def test_evals_are_independent():
    names = {k[5:] for k in PROPS if k.startswith("EVAL-")}
    for key in (k for k in PROPS if k.startswith("EVAL-")):
        ev = Eval(PROPS[key], {})
        ev.run()
        for ref in ev.refs:
            assert ref not in names - {key[5:]}, (key, ref)


def test_fallback_timestamp_settings():
    raw = json.dumps(node(1, 1_705_321_800.25))
    m = re.search(PROPS["TIME_PREFIX"], raw)
    assert m and raw[m.end():].startswith("2024-01-15T12:30:00.250Z")
    assert PROPS["TZ"] == "UTC" and PROPS["KV_MODE"] == "json"


# --- package consistency ---------------------------------------------------------

def test_versions_match():
    gc = json.load(open(os.path.join(ROOT, "globalConfig.json")))["meta"]["version"]
    manifest = json.load(open(os.path.join(ROOT, "package", "app.manifest")))["info"]["id"]["version"]
    app_conf = open(os.path.join(ROOT, "package", "default", "app.conf")).read()
    conf_versions = set(re.findall(r"^version = (\S+)$", app_conf, re.M))
    readme = open(os.path.join(ROOT, "package", "README.txt")).read()
    assert re.search(r"^Version: {}$".format(re.escape(gc)), readme, re.M)
    assert {gc, manifest, linear_audit.ADDON_VERSION} | conf_versions == {gc}


def test_names_and_config_match_code():
    gc = json.load(open(os.path.join(ROOT, "globalConfig.json")))
    manifest = json.load(open(os.path.join(ROOT, "package", "app.manifest")))
    app_conf = open(os.path.join(ROOT, "package", "default", "app.conf")).read()
    title = "Audit Logs Add-on for Linear"
    assert gc["meta"]["displayName"] == manifest["info"]["title"] == title
    assert "label = {}".format(title) in app_conf
    assert "splunk" not in title.lower()
    assert gc["meta"]["name"] == linear_audit.ADDON_NAME
    assert gc["meta"]["restRoot"].lower() == linear_audit.CONF_PREFIX
    svc = gc["pages"]["inputs"]["services"][0]
    assert svc["name"] == "linear_audit_logs"
    assert os.path.isfile(os.path.join(ROOT, "package", "bin", svc["name"] + ".py"))
    acct = gc["pages"]["configuration"]["tabs"][0]
    assert os.path.isfile(os.path.join(ROOT, "package", "bin", acct["restHandlerModule"] + ".py"))
    assert [e["field"] for e in acct["entity"]] == ["name", "api_key"]
    assert any(e["field"] == "api_key" and e.get("encrypted") for e in acct["entity"])
    fields = {e["field"] for e in svc["entity"]}
    assert fields == {"name", "account", "interval", "index", "start_time", "delay", "types"}
    for page_ in (acct["entity"], svc["entity"]):
        for e in page_:
            if e["type"] in ("singleSelect", "multipleSelect"):
                assert e.get("validators"), e["field"]
    assert manifest["platformRequirements"]["splunk"]["Enterprise"] == "*"
    assert manifest["info"]["author"][0]["name"] == "Gaurav Malik"


def test_tags_reference_eventtypes():
    d = os.path.join(ROOT, "package", "default")
    eventtypes = re.findall(r"^\[(\w+)\]", open(os.path.join(d, "eventtypes.conf")).read(), re.M)
    for et in re.findall(r"^\[eventtype=(\w+)\]", open(os.path.join(d, "tags.conf")).read(), re.M):
        assert et in eventtypes


def test_no_leftovers_from_template():
    root = os.path.abspath(ROOT)
    for dirpath, _, files in os.walk(root):
        parts = os.path.relpath(dirpath, root).split(os.sep)
        if parts[0] in ("output", "dist", "build", ".pytest_cache", "tests", "lib") or "__pycache__" in parts:
            continue
        for name in files:
            if name.endswith((".py", ".conf", ".json", ".txt", ".md", ".sh", ".manifest")):
                text = open(os.path.join(dirpath, name), encoding="utf-8").read().lower()
                assert "langsmith" not in text and "anthropic" not in text, os.path.join(dirpath, name)
