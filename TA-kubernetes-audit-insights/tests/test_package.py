"""Package consistency: generated files current, conf files well formed, cloud-safe packaging."""

import csv
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

import pipeline as P

ROOT, DEFAULT = P.ROOT, P.DEFAULT
PKG = os.path.join(ROOT, "package")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import generate  # noqa: E402

TITLE = "Audit Insights Add-on for Kubernetes"
APP_ID = "TA-kubernetes-audit-insights"


def views():
    d = os.path.join(DEFAULT, "data", "ui", "views")
    return {f[:-4]: ET.parse(os.path.join(d, f)).getroot() for f in sorted(os.listdir(d))}


def all_queries():
    for name, root in views().items():
        for q in root.iter("query"):
            yield name, q.text
    s = P.conf("savedsearches.conf")
    for name in s.sections():
        yield name, s[name]["search"]
    m = P.conf("macros.conf")
    for name in m.sections():
        yield name, m[name]["definition"]


def code_only(q):
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', q)


def test_generated_files_are_current():
    assert generate.main(check=True) == 0


def test_transforms_referenced_and_index_time_only_on_vendor_sourcetypes():
    props, transforms = P.PROPS, P.TRANSFORMS
    used = set()
    for stanza in props.sections():
        for key, value in props[stanza].items():
            if key.startswith("TRANSFORMS-"):
                assert key.startswith("TRANSFORMS-zz_"), (stanza, key)
                assert not stanza.startswith("kube:"), stanza
                used |= {n.strip() for n in value.split(",")}
    assert used and used <= set(transforms.sections())
    for name in used:
        t = transforms[name]
        assert ("INGEST_EVAL" in t) != ("REGEX" in t), name
        if "REGEX" in t:
            assert t["DEST_KEY"] == "MetaData:Sourcetype" and t["FORMAT"].startswith("sourcetype::kube:apiserver:audit")
        else:
            assert set(f for f, _ in P.split_assignments(t["INGEST_EVAL"])) <= {"_raw", "source"}, name
    for stanza in ("kube:apiserver:audit", "kube:apiserver:audit:gke"):
        assert props[stanza]["KV_MODE"] == "json"
        evals = {k[5:] for k in props[stanza] if k.startswith("EVAL-")}
        assert evals == {f for f, _ in generate.FIELDS}


def test_lookups():
    t = P.TRANSFORMS
    for stanza in ("k8sai_rules", "k8sai_allowlist"):
        path = os.path.join(PKG, "lookups", t[stanza]["filename"])
        header = next(csv.reader(open(path)))
        for col in re.findall(r"WILDCARD\((\w+)\)", t[stanza].get("match_type", "")):
            assert col in header
    assert open(os.path.join(PKG, "lookups", "k8sai_allowlist.csv")).read().count("\n") == 1
    rows = list(csv.DictReader(open(os.path.join(PKG, "lookups", "k8sai_rules.csv"))))
    assert len(rows) == 27 and len({r["id"] for r in rows}) == 27


def test_eventtypes_and_tags():
    e, t = P.conf("eventtypes.conf"), P.conf("tags.conf")
    for stanza in t.sections():
        assert stanza.startswith("eventtype=") and stanza[10:] in e.sections()
    assert dict(t["eventtype=k8s_audit_change"]) == {"change": "enabled"}
    assert dict(t["eventtype=k8s_audit_secret_access"]) == {"data": "enabled", "access": "enabled"}


def test_macros_arguments_and_references():
    m = P.conf("macros.conf")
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
        assert d.count('"') % 2 == 0, s
        code = code_only(d)
        assert code.count("(") == code.count(")"), s


def test_queries_use_known_macros_and_no_costly_commands():
    names = {s.split("(")[0] for s in P.conf("macros.conf").sections()}
    for name, q in all_queries():
        for call in re.findall(r"`([^`]+)`", q):
            assert call.split("(")[0] in names, (name, call)
        code = code_only(q)
        assert not re.search(r"\|\s*(?:join|map|transaction|dbinspect|delete)\b", code), name
        if name != "k8sai_index":
            assert not re.search(r"(?:^|\s)index=\*", q), name


def test_score_macro_conditions_parse():
    from spl_eval import evaluate
    for r in generate.load_rules():
        evaluate(generate.condition(r), {"verb": "get", "k8s_body": "", "k8s_code": 200, "k8s_user_type": "human"})


def test_dashboards():
    nav = ET.parse(os.path.join(DEFAULT, "data", "ui", "nav", "default.xml")).getroot()
    assert set(views()) == {v.get("name") for v in nav.iter("view")} - {"search"}
    for name, root in views().items():
        assert root.tag in ("form", "dashboard") and root.get("version") == "1.1" and not root.get("script"), name
        for table in root.iter("table"):
            if table.find("search") is not None:
                assert {o.get("name"): o.text for o in table.findall("option")}.get("drilldown") == "none", name
        tokens = {i.get("token") for i in root.iter("input")}
        for q in root.iter("query"):
            used = set(re.findall(r"\$(\w+)(?:\.\w+)?\$", q.text))
            assert used <= tokens, (name, used - tokens)


def test_scheduled_searches_disabled():
    s = P.conf("savedsearches.conf")
    assert len(s.sections()) == 2
    for name in s.sections():
        assert s[name]["disabled"] == "1", name


def test_names_versions_and_manifest():
    app = P.conf("app.conf")
    manifest = json.load(open(os.path.join(PKG, "app.manifest")))
    assert app["ui"]["label"] == manifest["info"]["title"] == TITLE and "splunk" not in TITLE.lower()
    assert re.match(r"^.+ Add-on for .+$", TITLE)
    assert app["package"]["id"] == app["id"]["name"] == manifest["info"]["id"]["name"] == APP_ID
    v = manifest["info"]["id"]["version"]
    assert app["launcher"]["version"] == app["id"]["version"] == v
    assert app["launcher"]["description"] == manifest["info"]["description"]
    assert "27 scored detections" in app["launcher"]["description"]
    assert re.search(r"^Version: {}$".format(re.escape(v)), open(os.path.join(PKG, "README.txt")).read(), re.M)
    assert set(manifest["targetWorkloads"]) == {"_search_heads", "_indexers", "_forwarders"}
    assert manifest["platformRequirements"]["splunk"]["Enterprise"] == "*"


def test_knowledge_only_package():
    for dirpath, dirnames, files in os.walk(PKG):
        assert "bin" not in dirnames and "local" not in dirnames, dirpath
        for f in files:
            assert not f.startswith(".") and not f.endswith((".py", ".js", ".pyc", ".so")), f
    for name in ("inputs.conf", "indexes.conf", "commands.conf", "restmap.conf"):
        assert not os.path.exists(os.path.join(DEFAULT, name)), name


def test_icons():
    for name, size in (("appIcon.png", 36), ("appIcon_2x.png", 72), ("appIconAlt.png", 36), ("appIconAlt_2x.png", 72)):
        data = open(os.path.join(PKG, "static", name), "rb").read()
        assert (int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")) == (size, size)
