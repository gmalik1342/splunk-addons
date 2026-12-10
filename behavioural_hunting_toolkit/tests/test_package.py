"""Package consistency: generated files current, macros and dashboards well formed, cloud-safe packaging."""

import configparser
import csv
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PKG = os.path.join(ROOT, "package")
DEFAULT = os.path.join(PKG, "default")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import generate  # noqa: E402

TITLE = "Behavioural Hunting Toolkit"
APP_ID = "behavioural_hunting_toolkit"
HUNTS = {"Brute force", "Password spray", "Distributed brute force", "Beaconing", "Suspicious process",
         "Look-alike binary", "Misplaced binary"}


def conf(name):
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",), interpolation=None)
    cp.optionxform = str
    with open(os.path.join(DEFAULT, name)) as fh:
        cp.read_file(fh)
    return cp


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
    m = conf("macros.conf")
    for name in m.sections():
        yield name, m[name]["definition"]


def test_generated_files_are_current():
    assert generate.main(check=True) == 0


def test_lookups_and_transforms():
    t = conf("transforms.conf")
    for stanza in t.sections():
        path = os.path.join(PKG, "lookups", t[stanza]["filename"])
        header = next(csv.reader(open(path)))
        if "match_type" in t[stanza]:
            wild = re.findall(r"WILDCARD\((\w+)\)", t[stanza]["match_type"])
            assert set(wild) <= set(header), stanza
            assert open(path).read().count("\n") == 1, (stanza, "allowlists ship empty")
    ids = [r["id"] for r in csv.DictReader(open(os.path.join(PKG, "lookups", "bht_indicators.csv")))]
    assert len(ids) == len(set(ids)) > 15
    sigs = [r["signature"] for r in csv.DictReader(open(os.path.join(PKG, "lookups", "bht_lookalike_signatures.csv")))]
    assert len(sigs) == len(set(sigs)), "max_matches=1 needs unique signatures"


def test_macros_arguments_and_references():
    m = conf("macros.conf")
    names = {s.split("(")[0] for s in m.sections()}
    for s in m.sections():
        d = m[s]["definition"]
        tokens = set(re.findall(r"\$(\w+)\$", d))
        args = {a.strip() for a in m[s].get("args", "").split(",") if a.strip()}
        assert tokens == args, (s, tokens, args)
        if args:
            assert s.endswith("({})".format(len(args))), s
        for call in re.findall(r"`([^`]+)`", d):
            assert call.split("(")[0] in names, (s, call)
        assert d.count('"') % 2 == 0, (s, "unbalanced quotes")
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', d)
        assert code.count("(") == code.count(")"), (s, "unbalanced parentheses outside strings")


def test_queries_use_known_macros_and_no_costly_commands():
    names = {s.split("(")[0] for s in conf("macros.conf").sections()}
    for name, q in all_queries():
        for call in re.findall(r"`([^`]+)`", q):
            macro = call.split("(")[0]
            if macro == "$source$":
                continue
            assert macro in names, (name, macro)
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', q)  # ignore text inside quoted strings and regexes
        assert not re.search(r"\|\s*(?:join|map|transaction|dbinspect|delete)\b", code), name
        assert not re.search(r"(?:^|\s)index=\*", q), name


def test_dashboards():
    nav = ET.parse(os.path.join(DEFAULT, "data", "ui", "nav", "default.xml")).getroot()
    assert set(views()) == {v.get("name") for v in nav.iter("view")} - {"search"}
    for name, root in views().items():
        assert root.tag in ("form", "dashboard") and root.get("version") == "1.1" and not root.get("script"), name
        for table in root.iter("table"):
            opts = {o.get("name"): o.text for o in table.findall("option")}
            if table.find("search") is not None:
                assert opts.get("drilldown") == "none", name
        tokens = {i.get("token") for i in root.iter("input")}
        for q in root.iter("query"):
            used = set(re.findall(r"\$(\w+)(?:\.\w+)?\$", q.text))
            assert used <= tokens, (name, used - tokens)
    beacon = {c.get("value") for c in views()["bht_beaconing"].iter("choice")}
    assert beacon == {"bht_web_connections", "bht_traffic_connections"}


def test_scheduled_hunts_disabled_and_feed_leads():
    s = conf("savedsearches.conf")
    assert len(s.sections()) == 5
    for name in s.sections():
        q = s[name]["search"]
        assert s[name]["disabled"] == "1", name
        assert re.search(r"\| `bht_collect\(\w+\)`\Z", q), name
        fields = re.findall(r"\| fields ([^|]+)\|", q)[-1].split()
        assert {"hunt", "entity", "entity_type", "score", "reason"} <= set(fields), name
        assert "_raw" not in q, name
    text = open(os.path.join(DEFAULT, "macros.conf")).read() + open(os.path.join(DEFAULT, "savedsearches.conf")).read()
    named = set(re.findall(r'"((?:Brute force|Password spray|Distributed brute force|Beaconing|Suspicious process|'
                           r'Look-alike binary|Misplaced binary))"', text))
    assert named == HUNTS


def test_names_versions_and_manifest():
    app = conf("app.conf")
    manifest = json.load(open(os.path.join(PKG, "app.manifest")))
    assert app["ui"]["label"] == manifest["info"]["title"] == TITLE and "splunk" not in TITLE.lower()
    assert app["package"]["id"] == app["id"]["name"] == manifest["info"]["id"]["name"] == APP_ID
    v = manifest["info"]["id"]["version"]
    assert app["launcher"]["version"] == app["id"]["version"] == v
    assert app["launcher"]["description"] == manifest["info"]["description"]
    assert re.search(r"^Version: {}$".format(re.escape(v)), open(os.path.join(PKG, "README.txt")).read(), re.M)
    assert manifest["targetWorkloads"] == ["_search_heads"]
    assert manifest["platformRequirements"]["splunk"]["Enterprise"] == "*"


def test_knowledge_only_package():
    for dirpath, dirnames, files in os.walk(PKG):
        assert "bin" not in dirnames and "local" not in dirnames, dirpath
        for f in files:
            assert not f.startswith(".") and not f.endswith((".py", ".js", ".pyc", ".so")), f
    for name in ("props.conf", "inputs.conf", "indexes.conf", "commands.conf"):
        assert not os.path.exists(os.path.join(DEFAULT, name)), name


def test_icons():
    for name, size in (("appIcon.png", 36), ("appIcon_2x.png", 72), ("appIconAlt.png", 36), ("appIconAlt_2x.png", 72)):
        data = open(os.path.join(PKG, "static", name), "rb").read()
        assert (int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")) == (size, size)
