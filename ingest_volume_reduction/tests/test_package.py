"""Package consistency: generated files, names, versions, dashboards and macros."""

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

TITLE = "Ingest Volume Reduction Toolkit"
APP_ID = "ingest_volume_reduction"


def conf(name):
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",))
    cp.optionxform = str
    with open(os.path.join(DEFAULT, name)) as fh:
        cp.read_file(fh)
    return cp


def views():
    d = os.path.join(DEFAULT, "data", "ui", "views")
    return {f[:-4]: ET.parse(os.path.join(d, f)).getroot() for f in sorted(os.listdir(d))}


def test_generated_files_are_current():
    assert generate.main(check=True) == 0


def test_lookup_matches_rules():
    rows = list(csv.DictReader(open(os.path.join(PKG, "lookups", "vrt_rules.csv"))))
    rules = generate.load_rules()
    assert [r["rule_id"] for r in rows] == [r["rule_id"] for r in rules]
    for row, rule in zip(rows, rules):  # noqa: B905
        assert row["sedcmd"] == "s/{}/{}/g".format(rule["regex"], rule["replacement"])
    assert conf("transforms.conf")["vrt_rules"]["filename"] == "vrt_rules.csv"


def test_no_back_references_in_replacements():
    for rule in generate.load_rules():
        assert "\\" not in rule["replacement"], rule["rule_id"]


def test_every_rule_has_a_macro_using_the_same_expression():
    macros = conf("macros.conf")
    for rule in generate.load_rules():
        m = macros["vrt_apply_{}(1)".format(rule["rule_id"])]
        assert m["args"] == "field"
        assert m["definition"] == 'rex field=$field$ mode=sed "{}"'.format(generate.sedcmd(rule))
        assert generate.sedcmd(rule) in macros["vrt_rule_savings"]["definition"]
    # Only the declared argument may appear between dollar signs in macro definitions.
    for name in macros.sections():
        tokens = set(re.findall(r"\$(\w+)\$", macros[name]["definition"]))
        assert tokens <= ({"field"} if name.endswith("(1)") else set()), (name, tokens)


def test_names_versions_and_manifest():
    app = conf("app.conf")
    manifest = json.load(open(os.path.join(PKG, "app.manifest")))
    assert app["ui"]["label"] == manifest["info"]["title"] == TITLE
    assert "splunk" not in TITLE.lower()
    assert app["package"]["id"] == app["id"]["name"] == manifest["info"]["id"]["name"] == APP_ID
    version = manifest["info"]["id"]["version"]
    assert app["launcher"]["version"] == app["id"]["version"] == version
    assert re.search(r"^Version: {}$".format(re.escape(version)),
                     open(os.path.join(PKG, "README.txt")).read(), re.M)
    assert manifest["info"]["author"][0]["name"] == app["launcher"]["author"] == "Gaurav Malik"
    assert manifest["platformRequirements"]["splunk"]["Enterprise"] == "*"
    assert manifest["targetWorkloads"] == ["_search_heads"]


def test_knowledge_only_package():
    for dirpath, dirnames, files in os.walk(PKG):
        assert "bin" not in dirnames and "local" not in dirnames, dirpath
        for f in files:
            assert not f.startswith("."), f
            assert not f.endswith((".py", ".js", ".pyc", ".so")), f
    for name in ("props.conf", "inputs.conf", "indexes.conf"):
        assert not os.path.exists(os.path.join(DEFAULT, name)), name
    meta = open(os.path.join(PKG, "metadata", "default.meta")).read()
    assert "export = none" in meta and "write : [ admin, sc_admin ]" in meta


def test_dashboards_parse_and_use_known_macros():
    macros = {s.split("(")[0] for s in conf("macros.conf").sections()}
    rule_ids = {r["rule_id"] for r in generate.load_rules()}
    found = views()
    assert set(found) == {"vrt_overview", "vrt_patterns", "vrt_rule_preview", "vrt_how_to"}
    for name, root in found.items():
        assert root.tag in ("form", "dashboard") and root.get("version") == "1.1", name
        assert not root.get("script") and not root.get("stylesheet"), name
        for q in root.iter("query"):
            for call in re.findall(r"`([^`]+)`", q.text):
                macro = call.split("(")[0]
                if macro == "vrt_apply_$rule$":
                    continue
                assert macro in macros, (name, macro)
    # The rule dropdown token only ever names a generated macro.
    assert all("vrt_apply_" + rid in macros for rid in rule_ids)


def test_nav_lists_every_view():
    nav = ET.parse(os.path.join(DEFAULT, "data", "ui", "nav", "default.xml")).getroot()
    names = {v.get("name") for v in nav.iter("view")}
    assert set(views()) <= names
    assert [v.get("name") for v in nav.iter("view") if v.get("default") == "true"] == ["vrt_overview"]


def test_static_icons():
    for name, size in (("appIcon.png", 36), ("appIcon_2x.png", 72), ("appIconAlt.png", 36), ("appIconAlt_2x.png", 72)):
        data = open(os.path.join(PKG, "static", name), "rb").read()
        assert data[:8] == b"\x89PNG\r\n\x1a\n"
        w, h = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        assert (w, h) == (size, size), name
