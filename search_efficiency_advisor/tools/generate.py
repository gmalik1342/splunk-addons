#!/usr/bin/env python3
"""Generate the findings lookup and macros from rules/rules.json.

Writes:
  package/lookups/sea_rules.csv     one row per finding (titles, severity, explanation, fix)
  package/default/macros.conf       static macros +
                                    sea_lint(2)            findings from SPL text + earliest time
                                    sea_runtime_findings   findings from schedule statistics

Run after editing rules/rules.json; tests fail if the generated files are stale.
"""

import csv
import io
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RULES = os.path.join(ROOT, "rules", "rules.json")
CSV_OUT = os.path.join(ROOT, "package", "lookups", "sea_rules.csv")
MACROS_OUT = os.path.join(ROOT, "package", "default", "macros.conf")

CSV_FIELDS = ["rule_id", "title", "severity", "weight", "kind", "target", "regex", "explanation", "fix"]
RULE_ID = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
KINDS = {"pattern", "absent", "all_time", "realtime", "runtime"}

# SPL conditions for the non-regex kinds. Fields: sea_s (SPL text), sea_et (earliest),
# sea_gen (1 when the SPL starts with a pipe, i.e. a generating command).
ALL_TIME = ('(sea_et=="" OR sea_et=="0" OR sea_et=="N/A" OR sea_et=="0.000000") '
            'AND NOT match(sea_s, "(?i)\\bearliest\\s*=") '
            'AND (sea_gen==0 OR match(sea_s, "(?i)^\\s*\\|\\s*(?:tstats|datamodel|from|pivot)\\b"))')
REALTIME = 'match(sea_et, "^rt") OR match(sea_s, "(?i)\\bearliest\\s*=\\s*\\x22?rt")'

# Runtime findings, on fields produced by the Scheduled Searches dashboard search:
# skipped (count), avg_run_secs, interval_secs, window_secs.
RUNTIME = {
    "skipped_runs": "skipped>0",
    "runtime_near_interval": "interval_secs>0 AND avg_run_secs>0.5*interval_secs",
    "window_overlap": "interval_secs>0 AND window_secs>5*interval_secs",
    "every_minute": "interval_secs>0 AND interval_secs<=60",
}

STATIC_MACROS = """\
# Search Efficiency Advisor macros.
# sea_lint(2) and sea_runtime_findings below the marker are generated from
# rules/rules.json by tools/generate.py; do not edit them by hand.

# Completed searches with their run time (audit trail).
[sea_audit_completed]
definition = index=_audit sourcetype=audittrail action=search info=completed total_run_time=*
iseval = 0
description = Completed search jobs from the audit trail

# Classifies an audit record as scheduled, acceleration, dashboard, ad hoc or other.
[sea_search_type]
definition = eval sea_type=case(match(search_id, "scheduler__"), "scheduled", match(search_id, "_ACCELERATE_|SummaryDirector"), "acceleration", match(coalesce(provenance, ""), "^UI:Dashboard"), "dashboard", match(coalesce(provenance, ""), "^(UI:Search|N/A)") OR isnull(provenance), "ad hoc", true(), "other")
iseval = 0
description = Adds sea_type to audit records

# Turns the audit trail's quoted search text into plain SPL.
[sea_clean_search]
definition = eval search=replace(trim(search), "^'|'\\z", "")
iseval = 0
description = Removes the quotes the audit trail puts around the search text

# ---- generated from rules/rules.json ----
"""


def load():
    with open(RULES, encoding="utf-8") as fh:
        data = json.load(fh)
    weights = data["severity_weights"]
    seen = set()
    for r in data["rules"]:
        rid = r["rule_id"]
        assert RULE_ID.match(rid) and rid not in seen, rid
        seen.add(rid)
        assert r["severity"] in weights, rid
        assert r["kind"] in KINDS, rid
        if r["kind"] in ("pattern", "absent"):
            assert r["target"] in ("search", "base"), rid
            for bad in ('"', "`", "$"):
                assert bad not in r["regex"], (rid, bad)
            re.compile(r["regex"].replace("\\z", "\\Z"))
        if r["kind"] == "runtime":
            assert rid in RUNTIME, rid
    return data


def condition(rule):
    kind = rule["kind"]
    if kind == "pattern":
        if rule["target"] == "search":
            return 'match(sea_s, "{}")'.format(rule["regex"])
        return 'sea_gen==0 AND match(sea_base, "{}")'.format(rule["regex"])
    if kind == "absent":
        return 'sea_gen==0 AND len(trim(sea_base))>0 AND NOT match(sea_base, "{}")'.format(rule["regex"])
    if kind == "all_time":
        return ALL_TIME
    if kind == "realtime":
        return REALTIME
    raise ValueError(kind)


def score_expr(rules, weights):
    parts = []
    for sev, weight in sorted(weights.items(), key=lambda kv: -kv[1]):
        ids = [r["rule_id"] for r in rules if r["severity"] == sev]
        if ids:
            parts.append('{}*coalesce(mvcount(mvfilter(match(sea_findings, "^({})\\z"))), 0)'.format(
                weight, "|".join(ids)))
    return " + ".join(parts) if parts else "0"


def render_csv(data):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for r in data["rules"]:
        row = {k: r.get(k, "") for k in CSV_FIELDS}
        row["weight"] = data["severity_weights"][r["severity"]]
        w.writerow(row)
    return buf.getvalue()


def render_macros(data):
    weights = data["severity_weights"]
    text_rules = [r for r in data["rules"] if r["kind"] != "runtime"]
    run_rules = [r for r in data["rules"] if r["kind"] == "runtime"]
    prep = ('eval sea_s=coalesce(tostring(\'$search_field$\'), ""), '
            'sea_et=coalesce(tostring(\'$earliest_field$\'), ""), '
            'sea_gen=if(match(sea_s, "^\\s*\\|"), 1, 0)')
    base = 'eval sea_base=if(sea_gen==1, "", mvindex(split(sea_s, "|"), 0))'
    findings = "eval sea_findings=mvappend({})".format(", ".join(
        'if({}, "{}", null())'.format(condition(r), r["rule_id"]) for r in text_rules))
    lint = " | ".join([
        prep, base, findings,
        "eval sea_score={}".format(score_expr(text_rules, weights)),
        "fields - sea_s sea_et sea_gen sea_base",
    ])
    runtime = " | ".join([
        "eval sea_findings=mvappend(sea_findings, {})".format(", ".join(
            'if({}, "{}", null())'.format(RUNTIME[r["rule_id"]], r["rule_id"]) for r in run_rules)),
        "eval sea_score={}".format(score_expr(data["rules"], weights)),
    ])
    return STATIC_MACROS + (
        "[sea_lint(2)]\n"
        "args = search_field, earliest_field\n"
        "definition = " + lint + "\n"
        "iseval = 0\n"
        "description = Adds sea_findings (multivalue rule IDs) and sea_score to each row, from the SPL in "
        "search_field and the earliest time in earliest_field\n"
        "\n"
        "[sea_runtime_findings]\n"
        "definition = " + runtime + "\n"
        "iseval = 0\n"
        "description = Adds schedule findings (skipped, avg_run_secs, interval_secs, window_secs) to "
        "sea_findings and recomputes sea_score\n")


def main(check=False):
    data = load()
    targets = {CSV_OUT: render_csv(data), MACROS_OUT: render_macros(data)}
    stale = []
    for path, content in targets.items():
        current = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if current != content:
            stale.append(path)
            if not check:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)
    if check and stale:
        print("stale: " + ", ".join(os.path.relpath(p, ROOT) for p in stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(check="--check" in sys.argv))
