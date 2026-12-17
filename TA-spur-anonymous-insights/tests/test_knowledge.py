"""Knowledge objects: macros, lookups, dashboards and saved searches are consistent."""

import configparser
import os
import re
import xml.etree.ElementTree as ET

import pytest

from spl_eval import evaluate
from spur_insights.records import flatten

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT = os.path.join(ROOT, "package", "default")


def conf(name):
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",), interpolation=None)
    cp.optionxform = str
    with open(os.path.join(DEFAULT, name)) as fh:
        cp.read_file(fh)
    return cp


MACROS = conf("macros.conf")


def views():
    d = os.path.join(DEFAULT, "data", "ui", "views")
    return {f[:-4]: ET.parse(os.path.join(d, f)).getroot() for f in sorted(os.listdir(d))}


def all_queries():
    for name, root in views().items():
        for q in root.iter("query"):
            yield name, q.text
    s = conf("savedsearches.conf")
    for name in s.sections():
        yield name, s[name]["search"]
    for name in MACROS.sections():
        yield name, MACROS[name]["definition"]


def code_only(q):
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', q)


def public(ip):
    expr = MACROS["spurai_is_public(1)"]["definition"].replace("$ip$", "ip")
    return evaluate(expr, {"ip": ip})


@pytest.mark.parametrize("ip,expected", [
    ("89.39.106.191", True), ("8.8.8.8", True), ("2001:4860:4860::8888", True), ("2a02:26f0::1", True),
    ("10.1.2.3", False), ("172.20.0.1", False), ("192.168.1.10", False), ("127.0.0.1", False),
    ("169.254.1.1", False), ("100.64.0.1", False), ("224.0.0.1", False), ("0.0.0.0", False),
    ("::1", False), ("fe80::1", False), ("fd00::1", False), ("ff02::1", False), ("::ffff:10.0.0.1", False),
    ("unknown", False), ("host.example.com", False), ("1.2.3", False)])
def test_public_ip_macro(ip, expected):
    assert bool(public(ip)) is expected


def test_macros_arguments_and_references():
    names = {s.split("(")[0] for s in MACROS.sections()}
    for s in MACROS.sections():
        d = MACROS[s]["definition"]
        tokens = set(re.findall(r"\$(\w+)\$", d))
        args = {a.strip() for a in MACROS[s].get("args", "").split(",") if a.strip()}
        assert tokens == args, (s, tokens, args)
        if args:
            assert s.endswith("({})".format(len(args))), s
        for call in re.findall(r"`([^`]+)`", d):
            assert call.split("(")[0] in names, (s, call)
        code = code_only(d)
        assert d.count('"') % 2 == 0 and code.count("(") == code.count(")"), s


def test_queries_use_known_macros_and_no_costly_commands():
    names = {s.split("(")[0] for s in MACROS.sections()}
    for name, q in all_queries():
        for call in re.findall(r"`([^`]+)`", q):
            assert call.split("(")[0] in names, (name, call)
        code = code_only(q)
        assert not re.search(r"\|\s*(?:join|map|transaction|delete)\b", code), name
        if name != "spurai_index":
            assert not re.search(r"(?:^|\s)index=\*", q), name


def test_findings_share_one_shape():
    for name in ("spurai_login_findings", "spurai_attack_findings", "spurai_sharing_findings",
                 "spurai_change_findings", "spurai_first_login_findings"):
        d = MACROS[name]["definition"]
        for field in ("detection=", "entity=", "entity_type=", "score=", "reason="):
            assert field in d, (name, field)


def test_lookups_match_collections_and_collector_output():
    t, c = conf("transforms.conf"), conf("collections.conf")
    for lookup in ("spurai_watchlist", "spurai_ip_context"):
        assert t[lookup]["external_type"] == "kvstore" and t[lookup]["collection"] in c.sections()
        fields = {f.strip() for f in t[lookup]["fields_list"].split(",")} - {"_key"}
        declared = {k[6:]: v for k, v in c[lookup].items() if k.startswith("field.")}
        assert set(declared) <= fields, lookup
        assert set(declared.values()) <= {"string", "number", "bool", "time"}, lookup  # AppInspect rule
    doc = flatten({"ip": "8.8.8.8"}, "8.8.8.8", "anonymous", "20250101", 1)
    doc["first_seen"] = 1
    context_fields = {f.strip() for f in t["spurai_ip_context"]["fields_list"].split(",")} - {"_key"}
    assert set(doc) - {"_key"} == context_fields
    list_fields = {k for k, v in doc.items() if isinstance(v, list)}
    assert not list_fields & {k[6:] for k in c["spurai_ip_context"] if k.startswith("field.")}
    enrich = MACROS["spurai_enrich(1)"]["definition"]
    outputs = re.findall(r"(\w+) AS spur_\w+", enrich)
    assert set(outputs) <= set(doc)


def test_dashboards_and_nav():
    nav = ET.parse(os.path.join(DEFAULT, "data", "ui", "nav", "default.xml")).getroot()
    navviews = {v.get("name") for v in nav.iter("view")}
    assert set(views()) <= navviews and {"inputs", "configuration"} <= navviews
    for name, root in views().items():
        assert root.get("version") == "1.1" and not root.get("script"), name
        for table in root.iter("table"):
            if table.find("search") is not None:
                assert {o.get("name"): o.text for o in table.findall("option")}.get("drilldown") == "none", name
        tokens = {i.get("token") for i in root.iter("input")}
        for q in root.iter("query"):
            assert set(re.findall(r"\$(\w+)(?:\.\w+)?\$", q.text)) <= tokens, name


def test_saved_searches():
    s = conf("savedsearches.conf")
    assert s["Spur - Build watchlist"]["disabled"] == "0"
    for name in s.sections():
        if name != "Spur - Build watchlist":
            assert s[name]["disabled"] == "1", name


def test_props_for_own_sourcetypes_only():
    p = conf("props.conf")
    assert set(p.sections()) == {"spurai:run", "spurai:match"}
    for st in p.sections():
        assert p[st]["KV_MODE"] == "json" and p[st]["DATETIME_CONFIG"] == "CURRENT"
