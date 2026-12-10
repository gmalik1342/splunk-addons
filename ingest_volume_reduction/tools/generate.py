#!/usr/bin/env python3
"""Generate the rule lookup and rule macros from rules/rules.json.

Writes:
  package/lookups/vrt_rules.csv           one row per rule (dashboards, config generator)
  package/default/macros.conf             static macros + vrt_apply_<rule_id>(1) per rule
                                          + vrt_rule_savings (all rules on the current events)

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
CSV_OUT = os.path.join(ROOT, "package", "lookups", "vrt_rules.csv")
MACROS_OUT = os.path.join(ROOT, "package", "default", "macros.conf")

CSV_FIELDS = ["rule_id", "title", "formats", "safety", "sedcmd", "regex", "replacement",
              "description", "caveats"]
RULE_ID = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
SAFETY = {"lossless", "review"}
FORMATS = {"json", "xml", "xml_windows", "any"}
# Which events a rule applies to, by vrt_format (see the vrt_event_format macro).
FORMAT_CONDITION = {
    "json": 'vrt_format=="json"',
    "xml": 'vrt_format=="xml" OR vrt_format=="xml_windows"',
    "xml_windows": 'vrt_format=="xml_windows"',
    "any": "true()",
}

STATIC_MACROS = """\
# Ingest Volume Reduction Toolkit macros.
# The vrt_apply_* macros and vrt_rule_savings below the marker are generated from
# rules/rules.json by tools/generate.py; do not edit them by hand.

# Licence usage events (license_usage.log on the licence manager).
[vrt_license_usage]
definition = index=_internal source=*license_usage.log* type=Usage
iseval = 0
description = Licence usage records (license_usage.log, type=Usage)

# Bytes and share of whitespace on the current events.
[vrt_event_bytes]
definition = eval vrt_bytes=len(_raw), vrt_ws_bytes=len(_raw)-len(replace(_raw, "\\s", ""))
iseval = 0
description = Adds vrt_bytes and vrt_ws_bytes to each event

# Classifies each event's format from its first character.
[vrt_event_format]
definition = eval vrt_format=case(match(_raw, "^\\s*[\\{\\[]"), "json", match(_raw, "^\\s*<Event[\\s>]"), "xml_windows", match(_raw, "^\\s*<"), "xml", true(), "text")
iseval = 0
description = Adds vrt_format (json, xml_windows, xml, text) to each event

# ---- generated from rules/rules.json ----
"""


def sedcmd(rule):
    return "s/{}/{}/g".format(rule["regex"], rule["replacement"])


def load_rules():
    with open(RULES, encoding="utf-8") as fh:
        rules = json.load(fh)["rules"]
    seen = set()
    for r in rules:
        rid = r["rule_id"]
        assert RULE_ID.match(rid), rid
        assert rid not in seen, "duplicate " + rid
        seen.add(rid)
        assert r["safety"] in SAFETY, (rid, r["safety"])
        assert r["formats"] in FORMATS, (rid, r["formats"])
        for key in ("regex", "replacement"):
            value = r[key]
            assert '"' not in value, (rid, key, "use \\x22 instead of a double quote")
            assert "$" not in value, (rid, key, "dollar signs break macro arguments")
            assert "\n" not in value and "\r" not in value, (rid, key)
        # Python must compile it too (\z is PCRE for end of subject; Python spells it \Z).
        re.compile(r["regex"].replace("\\z", "\\Z"))
    return rules


def render_csv(rules):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for r in rules:
        row = {k: r.get(k, "") for k in CSV_FIELDS}
        row["sedcmd"] = sedcmd(r)
        w.writerow(row)
    return buf.getvalue()


def render_macros(rules):
    out = [STATIC_MACROS]
    for r in rules:
        out.append(
            "[vrt_apply_{id}(1)]\n"
            "args = field\n"
            "definition = rex field=$field$ mode=sed \"{sed}\"\n"
            "iseval = 0\n"
            "description = Applies rule {id} ({title}) to the given field, as SEDCMD would at index time\n"
            .format(id=r["rule_id"], sed=sedcmd(r), title=r["title"]))
    lines = ["`vrt_event_format`", "eval vrt_orig_bytes=len(_raw)"]
    for r in rules:
        rid = r["rule_id"]
        lines.append("eval vrt_r_{0}=_raw".format(rid))
        lines.append("rex field=vrt_r_{0} mode=sed \"{1}\"".format(rid, sedcmd(r)))
        lines.append("eval vrt_s_{0}=if({1}, vrt_orig_bytes-len(vrt_r_{0}), 0)".format(
            rid, FORMAT_CONDITION[r["formats"]]))
        lines.append("fields - vrt_r_{0}".format(rid))
    lines.append("stats count AS vrt_events sum(vrt_orig_bytes) AS vrt_bytes sum(vrt_s_*) AS vrt_s_*")
    lines.append("fields - vrt_events")
    lines.append("untable vrt_bytes rule_id saved_bytes")
    lines.append("eval rule_id=replace(rule_id, \"^vrt_s_\", \"\"), "
                 "saved_pct=round(100*saved_bytes/vrt_bytes, 2)")
    lines.append("lookup vrt_rules rule_id OUTPUT title safety formats")
    lines.append("sort - saved_bytes")
    out.append(
        "[vrt_rule_savings]\n"
        "definition = " + " | ".join(lines) + "\n"
        "iseval = 0\n"
        "description = Runs every rule on the current events (only events in the rule's format count) "
        "and returns bytes saved per rule\n")
    return "\n".join(out)


def main(check=False):
    rules = load_rules()
    targets = {CSV_OUT: render_csv(rules), MACROS_OUT: render_macros(rules)}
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
