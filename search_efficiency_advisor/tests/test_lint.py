"""Python mirror of the generated sea_lint(2) macro, run on real-world SPL.

The mirror uses the same regexes from rules/rules.json and the same conditions the
generator writes into SPL, so a rule that misfires here misfires in Splunk too.
"""

import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import generate  # noqa: E402

DATA = generate.load()
RULES = DATA["rules"]
WEIGHTS = DATA["severity_weights"]


def rx(pattern):
    return re.compile(pattern.replace("\\z", "\\Z").replace("\\x22", '"').replace("\\x60", "`"))


def lint(spl, earliest=""):
    """Returns (findings, score) like sea_lint(search, earliest)."""
    s = spl or ""
    et = "" if earliest is None else str(earliest)
    gen = bool(re.match(r"^\s*\|", s))
    base = "" if gen else s.split("|")[0]
    found = []
    for r in RULES:
        k = r["kind"]
        if k == "pattern":
            target = s if r["target"] == "search" else base
            hit = (r["target"] == "search" or not gen) and rx(r["regex"]).search(target)
        elif k == "absent":
            hit = not gen and base.strip() and not rx(r["regex"]).search(base)
        elif k == "all_time":
            hit = (et in ("", "0", "N/A", "0.000000")
                   and not re.search(r"(?i)\bearliest\s*=", s)
                   and (not gen or re.match(r"(?i)^\s*\|\s*(?:tstats|datamodel|from|pivot)\b", s)))
        elif k == "realtime":
            hit = et.startswith("rt") or re.search(r'(?i)\bearliest\s*=\s*"?rt', s)
        else:
            continue
        if hit:
            found.append(r["rule_id"])
    score = sum(WEIGHTS[r["severity"]] for r in RULES if r["rule_id"] in found)
    return found, score


CASES = [
    # (spl, earliest, expected findings)
    ("index=web sourcetype=access_combined status=500 | stats count BY host", "-24h@h", []),
    ("index=* error | stats count", "-1h", ["index_wildcard"]),
    ('index="*" OR index=_* failed', "-1h", ["index_wildcard"]),
    ("index=wineventlog EventCode=4625 | stats count", "", ["all_time"]),
    ("index=wineventlog EventCode=4625 earliest=-7d | stats count", "", []),
    ("index=fw action=blocked | stats count", "N/A", ["all_time"]),
    ("index=fw action=blocked", "rt-5m", ["realtime"]),
    ("index=fw earliest=rt-1m latest=rt", "", ["realtime"]),
    ("index=a | join type=left user [search index=b | fields user dept]", "-24h", ["join"]),
    ("index=a | transaction session_id maxspan=30m", "-4h", ["transaction"]),
    ("index=a | stats count | append [search index=b | stats count]", "-1h", ["append_subsearch"]),
    ("index=a | appendcols [search index=b | stats dc(user)]", "-1h", ["append_subsearch"]),
    ("index=a | stats count BY host | append [| inputlookup hosts.csv]", "-1h", []),
    ("index=a | stats count BY app | append [| rest /services/apps/local | fields title]", "-1h", []),
    ("| inputlookup hosts.csv | map search=\"search index=os host=$host$\"", "-1h", ["map_command"]),
    ("index=proxy url=*login.php", "-1h", ["leading_wildcard"]),
    ('index=proxy user="*admin"', "-1h", ["leading_wildcard"]),
    ("index=proxy *password*", "-1h", ["leading_wildcard"]),
    ("index=proxy url=login* | stats count", "-1h", []),
    ("sourcetype=syslog failed password", "-1h", ["no_index"]),
    ("`my_macro` failed password", "-1h", []),
    ("eventtype=failed_login | stats count", "-1h", []),
    ("index=os sourcetype=* | stats count", "-1h", ["sourcetype_wildcard"]),
    ("index=os | search user=root", "-1h", ["late_filter"]),
    ("index=os | stats count BY user | search count>10", "-1h", []),
    ("index=os | eval x=a*b | where x>5", "-1h", []),
    # Generating searches: base rules don't apply; all-time only for tstats/datamodel/from/pivot.
    ("| inputlookup assets.csv | search priority=high", "", []),
    ("| rest /services/server/info", "", []),
    ("| makeresults | eval a=1", "", []),
    ("| tstats count WHERE index=* BY sourcetype", "", ["all_time", "index_wildcard"]),
    ("| tstats count WHERE index=os earliest=-1d BY host", "", []),
    ("| datamodel Authentication Authentication search", "-24h", []),
    # Pipes inside a subsearch still count for pipe rules.
    ("index=a [search index=b | transaction x | fields y]", "-1h", ["transaction"]),
]


@pytest.mark.parametrize("spl,earliest,expected", CASES)
def test_lint_cases(spl, earliest, expected):
    found, _ = lint(spl, earliest)
    assert sorted(found) == sorted(expected), spl


def test_score_weights():
    found, score = lint("index=* | search y=1 | join x [search index=b]", "")
    assert set(found) == {"index_wildcard", "join", "all_time", "late_filter"}
    assert score == 3 + 2 + 3 + 1


def test_bad_search_collects_many_findings():
    spl = 'sourcetype=* *error* | transaction host | append [search index=* | map search="search x"]'
    found, score = lint(spl, "0")
    assert {"no_index", "sourcetype_wildcard", "leading_wildcard", "transaction",
            "append_subsearch", "index_wildcard", "map_command", "all_time"} <= set(found)
    assert score >= 15


def test_every_text_rule_has_a_positive_case():
    covered = {f for spl, et, exp in CASES for f in exp}
    text_rules = {r["rule_id"] for r in RULES if r["kind"] != "runtime"}
    assert text_rules <= covered, text_rules - covered


def test_our_own_dashboard_searches_pass_our_rules():
    import xml.etree.ElementTree as ET
    views = os.path.join(ROOT, "package", "default", "data", "ui", "views")
    weights = {r["rule_id"]: WEIGHTS[r["severity"]] for r in RULES}
    for f in os.listdir(views):
        for q in ET.parse(os.path.join(views, f)).getroot().iter("query"):
            found, _ = lint(q.text, "-24h@h")  # every panel runs with a time range
            serious = [x for x in found if weights[x] >= 2]
            assert not serious, (f, serious, q.text[:120])
