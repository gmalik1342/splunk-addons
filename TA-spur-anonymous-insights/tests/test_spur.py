"""Unit tests for the Spur feed matcher (no Splunk needed)."""

import gzip
import io
import json
import time

import pytest

from spur_insights import client as C
from spur_insights.collector import collect, iter_feed_lines, parse_feed, parse_retention
from spur_insights.records import categories, flatten
from spur_insights.watchlist import WatchList, normalise_ip

# Records shaped like the documented IP Context Objects (docs.spur.us), values invented or from docs examples.
VPN = {"as": {"number": 49981, "organization": "WorldStream"}, "client": {"behaviors": ["FILE_SHARING"],
       "count": 12, "countries": 3, "types": ["DESKTOP"]}, "infrastructure": "DATACENTER", "ip": "89.39.106.191",
       "location": {"city": "Naaldwijk", "country": "NL", "state": "South Holland"}, "organization": "WorldStream B.V.",
       "risks": ["TUNNEL", "GEO_MISMATCH"], "services": ["OPENVPN"],
       "tunnels": [{"anonymous": True, "entries": ["89.39.106.82"], "operator": "PROTON_VPN", "type": "VPN"}]}
RESI = {"as": {"number": 7922, "organization": "COMCAST-7922"}, "client": {"behaviors": [], "proxies": ["OXYLABS_PROXY"],
        "types": ["MOBILE"]}, "infrastructure": "RESIDENTIAL", "ip": "198.51.100.23",
        "location": {"country": "US", "state": "Virginia", "city": "Ashburn"}, "risks": ["CALLBACK_PROXY"]}
TOR = {"as": {"number": 1, "organization": "X"}, "client": {}, "infrastructure": "DATACENTER", "ip": "203.0.113.9",
       "risks": ["TUNNEL"], "tunnels": [{"anonymous": True, "operator": "TOR_PROXY", "type": "TOR"}]}
V6 = {"as": {"number": 9009, "organization": "M247"}, "client": {}, "infrastructure": "DATACENTER",
      "network": "2001:db8:1200::/40", "tunnels": [{"anonymous": True, "operator": "NORD_VPN", "type": "VPN"}]}


def ndjson(records, gz=True):
    data = "\n".join(json.dumps(r, separators=(",", ":")) for r in records).encode() + b"\n"
    return gzip.compress(data) if gz else data


class FakeResp:
    def __init__(self, status=200, body=b"", headers=None, json_body=None):
        self.status_code = status
        self.headers = headers or {}
        self.raw = io.BytesIO(body)
        self._json = json_body
        self.reason = "x"
        self.closed = False

    def json(self):
        if self._json is None:
            raise ValueError
        return self._json

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self.headers = {}
        self.proxies = {}
        self.trust_env = True

    def get(self, url, headers=None, **kw):
        self.calls.append((url, dict(headers or {}), kw))
        r = self.routes[url]
        return r() if callable(r) else r


# ---------------------------------------------------------------- client

def test_metadata_and_feed_download_keep_token_on_feeds_host():
    signed = "https://storage.googleapis.com/spur-feeds/anonymous/20250324/feed.json.gz?X-Goog-Signature=abc"
    s = FakeSession({
        "https://feeds.spur.us/v2/anonymous/latest": FakeResp(json_body={"json": {
            "location": "20250324/feed.json.gz", "date": "20250324", "generated_at": "2025-03-24T00:59:41Z"}}),
        "https://feeds.spur.us/v2/anonymous/20250324/feed.json.gz": FakeResp(302, headers={"Location": signed}),
        signed: FakeResp(200, ndjson([VPN])),
    })
    c = C.FeedClient("tok", session=s, sleep=lambda _: None)
    meta = c.metadata("anonymous")
    assert meta == {"location": "20250324/feed.json.gz", "date": "20250324", "generated_at": "2025-03-24T00:59:41Z"}
    resp = c.open_feed("anonymous", meta["location"])
    assert list(iter_feed_lines(resp))[0].startswith('{"as"')
    tokens = {url.split("?")[0]: h.get("Token") for url, h, _ in s.calls}
    assert tokens["https://feeds.spur.us/v2/anonymous/latest"] == "tok"
    assert tokens["https://storage.googleapis.com/spur-feeds/anonymous/20250324/feed.json.gz"] is None
    assert all(kw["verify"] is True and kw["allow_redirects"] is False for _, _, kw in s.calls)


def test_realtime_metadata_without_json_wrapper_and_file_path():
    s = FakeSession({
        "https://feeds.spur.us/v2/anonymous-residential/realtime/latest": FakeResp(
            json_body={"date": "20250325", "location": "realtime/20250325/1300.json.gz"}),
        "https://feeds.spur.us/v2/anonymous-residential/realtime/20250325/1300.json.gz": FakeResp(200, ndjson([RESI])),
    })
    c = C.FeedClient("tok", session=s)
    meta = c.metadata("anonymous-residential/realtime")
    assert meta["location"] == "realtime/20250325/1300.json.gz"
    assert len(list(iter_feed_lines(c.open_feed("anonymous-residential/realtime", meta["location"])))) == 1


@pytest.mark.parametrize("location", ["../../etc/passwd", "https://evil.example/x.gz"])
def test_unexpected_locations_are_refused(location):
    s = FakeSession({"https://feeds.spur.us/v2/anonymous/latest": FakeResp(json_body={"json": {"location": location}})})
    with pytest.raises(C.SpurApiError):
        C.FeedClient("tok", session=s).metadata("anonymous")


def test_http_redirect_refused_and_errors_have_hints():
    s = FakeSession({"https://feeds.spur.us/v2/anonymous/x.gz": FakeResp(302, headers={"Location": "http://plain/x"})})
    with pytest.raises(C.SpurApiError, match="non-HTTPS"):
        C.FeedClient("tok", session=s).open_feed("anonymous", "x.gz")
    s = FakeSession({"https://feeds.spur.us/v2/anonymous/latest": FakeResp(403)})
    with pytest.raises(C.SpurApiError, match="Context API"):
        C.FeedClient("tok", session=s).metadata("anonymous")


def test_retries_then_succeeds():
    responses = iter([FakeResp(503, headers={"Retry-After": "1"}), FakeResp(json_body={"json": {"location": "a.gz"}})])
    s = FakeSession({"https://feeds.spur.us/v2/anonymous/latest": lambda: next(responses)})
    waits = []
    assert C.FeedClient("tok", session=s, sleep=waits.append).metadata("anonymous")["location"] == "a.gz"
    assert waits == [1.0]


def test_test_connection_falls_back_to_residential_feed():
    s = FakeSession({"https://feeds.spur.us/v2/anonymous/latest": FakeResp(403),
                     "https://feeds.spur.us/v2/anonymous-residential/latest": FakeResp(json_body={"json": {"location": "a"}})})
    assert C.FeedClient("tok", session=s).test_connection() == "anonymous-residential"


def test_client_rejects_bad_input():
    with pytest.raises(ValueError):
        C.FeedClient("")
    with pytest.raises(ValueError):
        C.FeedClient("t").metadata("not-a-feed")


def test_proxies():
    assert C.build_proxies({"proxy_enabled": "1", "proxy_url": "p", "proxy_port": "3128",
                            "proxy_username": "u", "proxy_password": "p@ss"}) == \
        {"http": "http://u:p%40ss@p:3128", "https": "http://u:p%40ss@p:3128"}
    assert C.build_proxies({"proxy_enabled": "0"}) is None


# ---------------------------------------------------------------- watchlist and records

def test_watchlist_exact_and_normalised():
    w = WatchList(["89.39.106.191", " 2001:DB8:1200::5 ", "not-an-ip", "89.39.106.191", "10.0.0.1"])
    assert len(w) == 3
    assert w.match_ip("89.39.106.191") == ["89.39.106.191"]
    assert w.match_ip("2001:db8:1200:0::5") == ["2001:db8:1200::5"]
    assert w.match_ip("1.1.1.1") == []
    assert normalise_ip("::ffff:1.2.3.4") == "::ffff:1.2.3.4"


def test_watchlist_networks():
    w = WatchList(["2001:db8:1200::5", "2001:db8:12ff:ffff::1", "2001:db8:1300::1", "198.51.100.23"])
    assert sorted(w.match_network("2001:db8:1200::/40")) == ["2001:db8:1200::5", "2001:db8:12ff:ffff::1"]
    assert w.match_network("198.51.100.0/24") == ["198.51.100.23"]
    assert w.match_network("192.0.2.0/24") == [] and w.match_network("garbage") == []


def test_match_line_uses_ip_or_network():
    w = WatchList(["89.39.106.191", "2001:db8:1200::5"])
    assert w.match_line(json.dumps(VPN)) == (["89.39.106.191"], None)
    assert w.match_line(json.dumps(V6)) == (["2001:db8:1200::5"], "2001:db8:1200::/40")
    assert w.match_line('{"x":1}') == ([], None)


def test_categories_and_flatten():
    assert categories(VPN) == ["vpn", "datacenter"]
    assert categories(RESI) == ["residential_proxy"]
    assert categories(TOR) == ["tor", "datacenter"]
    assert categories({"tunnels": [{"type": "PROXY"}]}) == ["proxy"]
    assert categories({}) == ["anonymous"]
    doc = flatten(VPN, "89.39.106.191", "anonymous", "20250324", 1700000000.5)
    assert doc["_key"] == doc["ip"] == "89.39.106.191"
    assert doc["operator"] == ["PROTON_VPN"] and doc["tunnel_type"] == ["VPN"] and doc["anonymous"] is True
    assert (doc["as_number"], doc["country"], doc["client_count"], doc["last_seen"]) == (49981, "NL", 12, 1700000000)
    v6 = flatten(V6, "2001:db8:1200::5", "anonymous-ipv6", "20250324", 1, network="2001:db8:1200::/40")
    assert v6["network"] == "2001:db8:1200::/40" and v6["category"] == ["vpn", "datacenter"]


# ---------------------------------------------------------------- collector

class FakeClient:
    def __init__(self, location="20250324/feed.json.gz", records=(VPN, RESI, TOR, V6), gz=True):
        self.location = location
        self.body = ndjson(records, gz)
        self.opened = 0

    def metadata(self, feed):
        return {"location": self.location, "date": self.location[:8], "generated_at": ""}

    def open_feed(self, feed, location):
        self.opened += 1
        return FakeResp(200, self.body)


class FakeStore:
    def __init__(self, watch, existing=None):
        self.watch = watch
        self.added = {ip: 1 for ip in watch}
        self.docs = dict(existing or {})
        self.deleted_calls = []

    def watchlist_ips(self, since=None):
        if since:
            return iter(ip for ip, added in self.added.items() if added > since)
        return iter(self.watch)

    def first_seen(self):
        return {k: v["first_seen"] for k, v in self.docs.items()}

    def save(self, docs):
        for d in docs:
            self.docs[d["_key"]] = dict(d)

    def delete_stale(self, feed, cutoff):
        stale = [k for k, d in self.docs.items() if d["feed"] == feed and d["last_seen"] < cutoff]
        for k in stale:
            del self.docs[k]
        self.deleted_calls.append((feed, cutoff))
        return len(stale)


def run(client, store, state=None, now=1700000000.0, **kw):
    saved, runs, matches = [], [], []
    stats = collect(client=client, feed="anonymous", store=store, state=state, save_state=saved.append,
                    emit_run=runs.append, emit_match=matches.append, now=lambda: now, **kw)
    return stats, saved, runs, matches


def test_collect_matches_watched_ips_only():
    store = FakeStore(["89.39.106.191", "203.0.113.9", "192.0.2.1", "2001:db8:1200::5"])
    stats, saved, runs, matches = run(FakeClient(), store)
    assert set(store.docs) == {"89.39.106.191", "203.0.113.9", "2001:db8:1200::5"}
    assert (stats.lines, stats.matched_ips, stats.new_ips, stats.status) == (4, 3, 3, "ok")
    assert stats.matched_by_category == {"vpn": 2, "datacenter": 3, "tor": 1}
    assert saved == [{"location": "20250324/feed.json.gz", "date": "20250324", "processed_at": 1700000000,
                      "watch_checked_at": 1700000000}]
    assert len(runs) == 1 and runs[0]["matched_ips"] == 3
    assert {m["ip"] for m in matches} == set(store.docs) and all("_key" not in m for m in matches)


def test_unchanged_release_is_skipped_quietly():
    client = FakeClient()
    state = {"location": "20250324/feed.json.gz", "watch_checked_at": 1699999000}
    stats, saved, runs, _ = run(client, FakeStore(["89.39.106.191"]), state=state)
    assert stats.status == "unchanged" and client.opened == 0 and saved == [] and runs == []


def test_new_watchlist_ips_are_rescanned_against_the_same_release():
    store = FakeStore(["89.39.106.191", "203.0.113.9"], existing={"89.39.106.191": {
        "feed": "anonymous", "last_seen": 1, "first_seen": 1, "_key": "89.39.106.191"}})
    store.added = {"89.39.106.191": 1699990000, "203.0.113.9": 1699999500}
    client = FakeClient()
    state = {"location": "20250324/feed.json.gz", "watch_checked_at": 1699999000}
    stats, saved, runs, matches = run(client, store, state=state)
    assert (stats.mode, stats.watchlist_size, stats.matched_ips, stats.deleted) == ("rescan", 1, 1, 0)
    assert [m["ip"] for m in matches] == ["203.0.113.9"]
    assert saved[0]["watch_checked_at"] == 1700000000
    stats, *_ = run(client, store, state=state, rescan_new_ips=False)
    assert stats.status == "unchanged"


def test_empty_watchlist_does_not_mark_release_processed():
    client = FakeClient()
    stats, saved, runs, _ = run(client, FakeStore([]))
    assert stats.status == "empty_watchlist" and client.opened == 0 and saved == [] and runs[0]["status"] == "empty_watchlist"


def test_first_seen_kept_and_stale_rows_removed():
    old = {"89.39.106.191": {"feed": "anonymous", "last_seen": 1600000000, "first_seen": 1500000000},
           "198.18.0.1": {"feed": "anonymous", "last_seen": 1600000000, "first_seen": 1500000000},
           "198.18.0.2": {"feed": "anonymous-residential", "last_seen": 1600000000, "first_seen": 1500000000}}
    store = FakeStore(["89.39.106.191"], existing=old)
    stats, *_ = run(FakeClient(), store, retention_days=30)
    assert store.docs["89.39.106.191"]["first_seen"] == 1500000000
    assert store.docs["89.39.106.191"]["last_seen"] == 1700000000
    assert "198.18.0.1" not in store.docs and "198.18.0.2" in store.docs  # other feed's rows untouched
    assert (stats.deleted, stats.new_ips) == (1, 0)


def test_plain_ndjson_and_bad_lines():
    body = ndjson([VPN], gz=False) + b'{"ip":"89.39.106.191", broken\n'
    client = FakeClient()
    client.body = body
    stats, *_ = run(client, FakeStore(["89.39.106.191"]))
    assert (stats.lines, stats.matched_ips, stats.bad_lines) == (2, 1, 1)


def test_large_feed_is_fast():
    records = [{"as": {"number": i}, "ip": "100.{}.{}.{}".format(i >> 16 & 255, i >> 8 & 255, i & 255),
                "infrastructure": "DATACENTER", "tunnels": [{"type": "VPN", "operator": "X"}]} for i in range(200000)]
    client = FakeClient(records=records)
    store = FakeStore(["100.0.0.5", "100.2.255.255", "8.8.8.8"] + ["10.{}.{}.1".format(a, b) for a in range(200) for b in range(250)])
    start = time.time()
    stats, *_ = run(client, store)
    assert stats.matched_ips == 2 and stats.lines == 200000
    assert time.time() - start < 15


def test_parameter_parsing():
    assert parse_retention(None) == 30 and parse_retention("7") == 7
    for bad in ("0", "366"):
        with pytest.raises(ValueError):
            parse_retention(bad)
    assert parse_feed("anonymous-residential/realtime") == "anonymous-residential/realtime"
    with pytest.raises(ValueError):
        parse_feed("ai")


def test_versions_match():
    import os
    import re
    root = os.path.join(os.path.dirname(__file__), "..")
    from spur_insights import ADDON_VERSION
    g = json.load(open(os.path.join(root, "globalConfig.json")))
    app = open(os.path.join(root, "package", "default", "app.conf")).read()
    manifest = json.load(open(os.path.join(root, "package", "app.manifest")))
    assert g["meta"]["version"] == ADDON_VERSION == manifest["info"]["id"]["version"]
    assert re.findall(r"^version = (\S+)$", app, re.M) == [ADDON_VERSION, ADDON_VERSION]
