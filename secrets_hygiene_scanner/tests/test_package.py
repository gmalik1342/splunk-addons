"""Package consistency and the scanner's core promise: no secret or raw text is ever displayed."""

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

TITLE = "Secrets Hygiene Scanner"
APP_ID = "secrets_hygiene_scanner"
UNSAFE_OUTPUT = {"_raw", "search", "_shs_text", "definition", "eai:data", "shs_text"}


def conf(name):
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",))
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
    for name in conf("savedsearches.conf").sections():
        yield name, conf("savedsearches.conf")[name]["search"]


def test_generated_files_are_current():
    assert generate.main(check=True) == 0


def test_lookups():
    rows = list(csv.DictReader(open(os.path.join(PKG, "lookups", "shs_patterns.csv"))))
    assert [r["pattern_id"] for r in rows] == [p["pattern_id"] for p in generate.load()]
    assert open(os.path.join(PKG, "lookups", "shs_exceptions.csv")).read() == "pattern_id,location,reason\n"
    t = conf("transforms.conf")
    assert t["shs_patterns"]["filename"] == "shs_patterns.csv"
    assert t["shs_exceptions"]["match_type"] == "WILDCARD(pattern_id), WILDCARD(location)"


def test_macros_and_arguments():
    macros = conf("macros.conf")
    for name in ("shs_detect(1)", "shs_redact(1)"):
        assert macros[name]["args"] == "field"
    assert macros["shs_detect(1)"]["definition"].endswith("fields - shs_hit_*")
    for name in macros.sections():
        tokens = set(re.findall(r"\$(\w+)\$", macros[name]["definition"]))
        assert tokens <= ({"field"} if name.endswith("(1)") else set()), (name, tokens)


def test_nothing_unsafe_is_ever_displayed():
    """Every search that detects must end with a table/stats that excludes raw or secret-bearing text."""
    for name, q in all_queries():
        if "shs_detect(" not in q:
            continue
        final = q.rsplit("|", 1)[-1].strip()
        if final.startswith("table "):
            cols = set(final[len("table "):].split())
            assert not cols & UNSAFE_OUTPUT, (name, cols & UNSAFE_OUTPUT)
        elif final.startswith("collect ") or final.startswith("stats count"):
            # collect follows a stats that keeps only masked fields
            stats = [seg for seg in q.split("|") if seg.strip().startswith("stats ")]
            assert stats, name
            last_stats = stats[-1]
            assert not re.search(r"\b(?:values|first|last|latest|earliest)\((_raw|search|_shs_text)\)", last_stats), name
        else:
            raise AssertionError((name, "unexpected final command", final[:60]))
        # Raw text is never kept next to findings unless redacted.
        if "shs_detect(search)" in q:
            assert "fields - search" in q or q.rstrip().endswith("stats count"), name


def test_dashboards_use_known_macros_and_no_drilldown_to_raw():
    macros = {s.split("(")[0] for s in conf("macros.conf").sections()}
    for name, root in views().items():
        assert root.get("version") == "1.1" and not root.get("script"), name
        for q in root.iter("query"):
            for call in re.findall(r"`([^`]+)`", q.text):
                macro = call.split("(")[0]
                if macro == "$scope$":
                    continue
                assert macro in macros, (name, macro)
        for table in root.iter("table"):
            opts = {o.get("name"): o.text for o in table.iter("option")}
            if any("shs_detect" in q.text for q in table.iter("query")):
                assert opts.get("drilldown") == "none", name


def test_scope_choices_are_prefilter_macros():
    scan = views()["shs_index_scan"]
    choices = {c.get("value") for c in scan.iter("choice")}
    assert choices == {"shs_prefilter", "shs_prefilter_narrow"}


def test_scheduled_scans_disabled_and_write_to_summary():
    s = conf("savedsearches.conf")
    assert len(s.sections()) == 2
    for name in s.sections():
        assert s[name]["disabled"] == "1", name
        assert re.search(r'\| collect index=summary source="secrets_hygiene_scanner:\w+"\Z', s[name]["search"]), name


def test_names_versions_and_manifest():
    app = conf("app.conf")
    manifest = json.load(open(os.path.join(PKG, "app.manifest")))
    assert app["ui"]["label"] == manifest["info"]["title"] == TITLE and "splunk" not in TITLE.lower()
    assert app["package"]["id"] == app["id"]["name"] == manifest["info"]["id"]["name"] == APP_ID
    v = manifest["info"]["id"]["version"]
    assert app["launcher"]["version"] == app["id"]["version"] == v
    assert re.search(r"^Version: {}$".format(re.escape(v)), open(os.path.join(PKG, "README.txt")).read(), re.M)
    assert manifest["targetWorkloads"] == ["_search_heads"]


def test_knowledge_only_package():
    for dirpath, dirnames, files in os.walk(PKG):
        assert "bin" not in dirnames and "local" not in dirnames, dirpath
        for f in files:
            assert not f.startswith(".") and not f.endswith((".py", ".js", ".pyc", ".so")), f
    for name in ("props.conf", "inputs.conf", "indexes.conf"):
        assert not os.path.exists(os.path.join(DEFAULT, name)), name


def test_nav_and_icons():
    nav = ET.parse(os.path.join(DEFAULT, "data", "ui", "nav", "default.xml")).getroot()
    assert set(views()) <= {v.get("name") for v in nav.iter("view")}
    for name, size in (("appIcon.png", 36), ("appIcon_2x.png", 72), ("appIconAlt.png", 36), ("appIconAlt_2x.png", 72)):
        data = open(os.path.join(PKG, "static", name), "rb").read()
        assert (int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")) == (size, size)


def test_no_secret_shaped_strings_in_repository():
    """Samples are assembled at runtime; nothing secret-shaped may be committed."""
    pats = [re.compile(p["regex"]) for p in generate.load() if p["confidence"] == "high"]
    for dirpath, _, files in os.walk(ROOT):
        if any(x in dirpath for x in ("/dist", "/output", "__pycache__", ".pytest_cache")):
            continue
        for f in files:
            if f.endswith((".py", ".conf", ".xml", ".txt", ".md", ".csv", ".json")):
                text = open(os.path.join(dirpath, f), encoding="utf-8").read()
                for p in pats:
                    assert not p.search(text), (f, p.pattern)
