#!/usr/bin/env python3
"""Generate the pattern lookup and detection macros from rules/patterns.json.

Writes:
  package/lookups/shs_patterns.csv   one row per pattern (title, confidence, fix, prefilter)
  package/default/macros.conf        static macros +
                                     shs_detect(1)   adds shs_findings, shs_masked, shs_confidence
                                     shs_redact(1)   replaces every match in a field with [REDACTED:<id>]
                                     shs_prefilter   OR of every pattern's index terms

Run after editing rules/patterns.json; tests fail if the generated files are stale.
"""

import csv
import io
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PATTERNS = os.path.join(ROOT, "rules", "patterns.json")
CSV_OUT = os.path.join(ROOT, "package", "lookups", "shs_patterns.csv")
MACROS_OUT = os.path.join(ROOT, "package", "default", "macros.conf")

CSV_FIELDS = ["pattern_id", "title", "confidence", "prefilter_cost", "regex", "prefilter", "fix"]
PATTERN_ID = re.compile(r"^[a-z][a-z0-9_]{2,30}$")
CONFIDENCE = ("high", "medium")
# An unescaped "(" not followed by "?" opens a capturing group.
CAPTURING = re.compile(r"(?<!\\)\((?!\?)")

STATIC_MACROS = """\
# Secrets Hygiene Scanner macros.
# shs_detect(1), shs_redact(1) and shs_prefilter below the marker are generated from
# rules/patterns.json by tools/generate.py; do not edit them by hand.
# Findings never contain a secret: shs_masked keeps the first 4 characters and the length.

# Searches users ran (the search text is in the granted record). The scanner's own searches are excluded.
[shs_audit_searches]
definition = index=_audit sourcetype=audittrail action=search info=granted search=* NOT search="*shs_detect*" NOT search="*shs_redact*"
iseval = 0
description = Search history records with the search text

# Indexes the scheduled scan reads. Change it to the indexes you want monitored.
[shs_monitored_indexes]
definition = index=main
iseval = 0
description = Indexes scanned by the disabled-by-default scheduled scan

# Drops findings that match a row in the shs_exceptions lookup (wildcards allowed).
# Needs fields pattern_id and location on each row.
[shs_apply_exceptions]
definition = lookup shs_exceptions pattern_id location OUTPUT reason AS shs_exception | where isnull(shs_exception) | fields - shs_exception
iseval = 0
description = Removes findings listed in the shs_exceptions lookup

# ---- generated from rules/patterns.json ----
"""


def load():
    with open(PATTERNS, encoding="utf-8") as fh:
        pats = json.load(fh)["patterns"]
    seen = set()
    for p in pats:
        pid = p["pattern_id"]
        assert PATTERN_ID.match(pid) and pid not in seen, pid
        seen.add(pid)
        assert p["confidence"] in CONFIDENCE, pid
        rx = p["regex"]
        for bad in ('"', "`", "$"):
            assert bad not in rx, (pid, "regex contains " + bad)
        assert not CAPTURING.search(rx), (pid, "use only non-capturing groups (?:...)")
        assert not re.search(r"(?<!\\)/", rx), (pid, "escape / as \\/ (sed delimiter)")
        assert p["prefilter_cost"] in ("narrow", "broad"), pid
        assert "$" not in p["prefilter"] and "`" not in p["prefilter"], pid
        re.compile(rx)
    return pats


def render_csv(pats):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for p in pats:
        w.writerow({k: p[k] for k in CSV_FIELDS})
    return buf.getvalue()


def render_macros(pats):
    steps = ["eval shs_masked=null()"]
    for p in pats:
        pid = p["pattern_id"]
        steps.append('rex field=$field$ max_match=10 "(?<shs_hit_{0}>{1})"'.format(pid, p["regex"]))
        steps.append(
            'eval shs_masked=mvappend(shs_masked, if(isnotnull(shs_hit_{0}), '
            'mvmap(shs_hit_{0}, "{0}: ".substr(shs_hit_{0}, 1, 4)."... (".len(shs_hit_{0})." chars)"), null()))'
            .format(pid))
    steps.append("eval shs_findings=mvappend({})".format(", ".join(
        'if(isnotnull(shs_hit_{0}), "{0}", null())'.format(p["pattern_id"]) for p in pats)))
    high = "|".join(p["pattern_id"] for p in pats if p["confidence"] == "high")
    steps.append('eval shs_confidence=case(isnull(shs_findings), null(), '
                 'mvcount(mvfilter(match(shs_findings, "^({})\\z")))>0, "high", true(), "medium")'.format(high))
    steps.append("fields - shs_hit_*")
    detect = " | ".join(steps)

    redact = " | ".join('rex field=$field$ mode=sed "s/{}/[REDACTED:{}]/g"'.format(p["regex"], p["pattern_id"])
                        for p in pats)
    prefilter = "(" + " OR ".join("({})".format(p["prefilter"]) for p in pats) + ")"
    narrow = "(" + " OR ".join("({})".format(p["prefilter"]) for p in pats if p["prefilter_cost"] == "narrow") + ")"
    return STATIC_MACROS + (
        "[shs_detect(1)]\n"
        "args = field\n"
        "definition = " + detect + "\n"
        "iseval = 0\n"
        "description = Adds shs_findings (pattern IDs), shs_masked (masked matches) and shs_confidence "
        "for secrets found in the given field. Never outputs the secret itself.\n"
        "\n"
        "[shs_redact(1)]\n"
        "args = field\n"
        "definition = " + redact + "\n"
        "iseval = 0\n"
        "description = Replaces every secret found in the given field with [REDACTED:<pattern>]\n"
        "\n"
        "[shs_prefilter]\n"
        "definition = " + prefilter + "\n"
        "iseval = 0\n"
        "description = Index terms of every pattern (deep scan: includes broad terms such as http and password)\n"
        "\n"
        "[shs_prefilter_narrow]\n"
        "definition = " + narrow + "\n"
        "iseval = 0\n"
        "description = Index terms of the narrow, high-signal patterns only (fast scan)\n")


def main(check=False):
    pats = load()
    targets = {CSV_OUT: render_csv(pats), MACROS_OUT: render_macros(pats)}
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
