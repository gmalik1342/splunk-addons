#!/usr/bin/env python3
"""Generate lookups and macros from rules/indicators.json and rules/known_binaries.json.

Writes:
  package/lookups/bht_indicators.csv           every scoring indicator (shown on the Rules page)
  package/lookups/bht_known_binaries.csv       known Windows binaries and the folders they belong in
  package/lookups/bht_lookalike_signatures.csv letter signatures of known names and their one-character variants
  package/default/macros.conf                  static macros (below) +
                                               bht_score_process(3)  adds bht_score, bht_hits, bht_mitre
                                               bht_lookalike(1)      adds bht_lookalike_of, bht_lookalike_variant

Run after editing the rules; tests fail if the generated files are stale.
"""

import csv
import io
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INDICATORS = os.path.join(ROOT, "rules", "indicators.json")
BINARIES = os.path.join(ROOT, "rules", "known_binaries.json")
LOOKUPS = os.path.join(ROOT, "package", "lookups")
MACROS_OUT = os.path.join(ROOT, "package", "default", "macros.conf")
STATIC_MACROS = os.path.join(ROOT, "tools", "static_macros.conf")

RULE_ID = re.compile(r"^[a-z][a-z0-9_]{2,30}$")
MITRE = re.compile(r"^T\d{4}(?:\.\d{3})?(?:, T\d{4}(?:\.\d{3})?)*$")
CAPTURING = re.compile(r"(?<!\\)\((?!\?)")
NAME = re.compile(r"^[a-z0-9][a-z0-9_.+-]*$")

# Characters attackers swap in for look-alike names. Applied in this order, as plain text
# replacements, identically here and in the bht_lookalike macro.
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("@", "a")]
SIGNATURE_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"


def py_regex(rx):
    """Compile a PCRE rule with Python's re (\\z is spelled \\Z before Python 3.14)."""
    return re.compile(rx.replace("\\z", "\\Z"))


def check_regex(rid, rx):
    for bad in ('"', "`", "$"):
        assert bad not in rx, (rid, "regex contains " + bad)
    assert not CAPTURING.search(rx), (rid, "use only non-capturing groups (?:...)")
    assert "\\\\" not in rx, (rid, "no literal backslashes; they need different escaping in eval strings")
    py_regex(rx)


def load_indicators():
    with open(INDICATORS, encoding="utf-8") as fh:
        data = json.load(fh)
    seen = set()
    for kind in ("command_indicators", "computed_indicators", "parent_child_indicators"):
        for r in data[kind]:
            rid = r["id"]
            assert RULE_ID.match(rid) and rid not in seen, rid
            seen.add(rid)
            assert isinstance(r["score"], int) and 1 <= r["score"] <= 9, rid
            assert MITRE.match(r["mitre"]), rid
            assert r["title"] and '"' not in r["title"], rid
            if kind == "command_indicators":
                check_regex(rid, r["regex"])
            if kind == "parent_child_indicators":
                for n in r["parents"] + r["children"]:
                    assert NAME.match(n), (rid, n)
    return data


def load_binaries():
    with open(BINARIES, encoding="utf-8") as fh:
        bins = json.load(fh)["binaries"]
    names = [b["name"] for b in bins]
    assert len(names) == len(set(names))
    for b in bins:
        assert NAME.match(b["name"]) and "." in b["name"], b["name"]
        for d in b["expected_dirs"]:
            assert d == d.lower() and "\\" not in d and not d.startswith("/") and not d.endswith("/"), d
    return bins


def split_name(name):
    name = name.lower()
    if "." in name:
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""
    return base, ext


def normalise(base):
    return [c for c in fold(base) if c in SIGNATURE_CHARS]


def fold(base):
    for a, b in HOMOGLYPHS:
        base = base.replace(a, b)
    return base


def make_signature(chars, symbols, ext):
    return "".join(sorted(chars)) + "~" + str(symbols) + "." + ext


def signature(name):
    """Same algorithm as the bht_lookalike macro: homoglyphs folded, letters and digits sorted, the number of
    other characters (such as - _ +) counted, and the extension kept."""
    base, ext = split_name(name)
    folded = fold(base)
    chars = [c for c in folded if c in SIGNATURE_CHARS]
    return make_signature(chars, len(folded) - len(chars), ext)


def signature_rows(bins):
    alphabet = sorted(set(normalise(SIGNATURE_CHARS)))
    rows = {}
    for b in bins:  # exact signatures first: a variant may never shadow a real name
        rows.setdefault(signature(b["name"]), (b["name"], "same_letters"))
    for b in bins:
        base, ext = split_name(b["name"])
        chars = normalise(base)
        for c in alphabet:
            rows.setdefault(make_signature(chars + [c], 0, ext), (b["name"], "extra_character"))
        rows.setdefault(make_signature(chars, 1, ext), (b["name"], "extra_character"))  # svc-host.exe
        for i in range(len(chars)):
            rest = chars[:i] + chars[i + 1:]
            if rest:
                rows.setdefault(make_signature(rest, 0, ext), (b["name"], "missing_character"))
    return sorted((sig, name, variant) for sig, (name, variant) in rows.items())


def to_csv(header, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def exact(names):
    return "^(?:" + "|".join(re.escape(n).replace("\\-", "-") for n in names) + ")\\z"


def render_indicator_csv(data):
    rows = []
    for r in data["command_indicators"]:
        rows.append([r["id"], "command line", r["title"], r["score"], r["mitre"], r["regex"]])
    for r in data["computed_indicators"]:
        rows.append([r["id"], "computed", r["title"], r["score"], r["mitre"], r["description"]])
    for r in data["parent_child_indicators"]:
        rows.append([r["id"], "parent and child", r["title"], r["score"], r["mitre"],
                     "parent in " + ", ".join(r["parents"]) + "; child in " + ", ".join(r["children"])])
    return to_csv(["id", "kind", "title", "score", "mitre", "rule"], rows)


def render_binaries_csv(bins):
    rows = [[b["name"], "|".join(re.escape(d).replace("\\/", "/").replace("\\ ", " ") for d in b["expected_dirs"])]
            for b in bins]
    return to_csv(["name", "expected_dirs"], rows)


def step(rid, condition, score, mitre):
    return ('eval bht_t=if({0}, 1, 0), bht_hits=if(bht_t=1, mvappend(bht_hits, "{1}"), bht_hits), '
            'bht_mitre=if(bht_t=1, mvappend(bht_mitre, "{2}"), bht_mitre), bht_score=bht_score+bht_t*{3}'
            .format(condition, rid, mitre, score))


def render_macros(data):
    steps = ['eval bht_c=coalesce($cmd$, ""), bht_pn=lower(coalesce($parent$, "")), '
             'bht_cn=lower(coalesce($child$, "")), bht_hits=null(), bht_mitre=null(), bht_score=0']
    for r in data["command_indicators"]:
        steps.append(step(r["id"], 'match(bht_c, "{}")'.format(r["regex"]), r["score"], r["mitre"]))
    steps.append('eval bht_len=len(bht_c), bht_sym=len(replace(bht_c, "[A-Za-z0-9\\s]", ""))')
    computed = {
        "symbol_heavy": "bht_len>=`bht_symbol_min_length` AND bht_sym>=bht_len*`bht_symbol_ratio`",
        "very_long_command": "bht_len>`bht_long_command_length`",
    }
    assert set(computed) == {r["id"] for r in data["computed_indicators"]}
    for r in data["computed_indicators"]:
        steps.append(step(r["id"], computed[r["id"]], r["score"], r["mitre"]))
    for r in data["parent_child_indicators"]:
        cond = 'match(bht_pn, "{}") AND match(bht_cn, "{}")'.format(exact(r["parents"]), exact(r["children"]))
        steps.append(step(r["id"], cond, r["score"], r["mitre"]))
    steps.append('eval bht_mitre=mvdedup(split(mvjoin(bht_mitre, ", "), ", "))')
    steps.append("fields - bht_t bht_c bht_pn bht_cn bht_len bht_sym")
    score = " | ".join(steps)

    glyphs = "bht_base"
    for a, b in HOMOGLYPHS:
        glyphs = 'replace({}, "{}", "{}")'.format(glyphs, a, b)
    lookalike = " | ".join([
        'eval bht_lc=lower($field$)',
        'eval bht_base=replace(bht_lc, "\\.[^.]*\\z", ""), '
        'bht_ext=if(match(bht_lc, "\\.[^.]*\\z"), replace(bht_lc, "^.*\\.", ""), "")',
        "eval bht_base=" + glyphs,
        'rex field=bht_base max_match=0 "(?<bht_ch>[a-z0-9])"',
        'eval bht_sig=mvjoin(mvsort(bht_ch), "")."~".(len(bht_base)-len(replace(bht_base, "[^a-z0-9]", ""))).".".bht_ext',
        "lookup bht_lookalike_signatures signature AS bht_sig OUTPUT lookalike_of AS bht_lookalike_of "
        "variant AS bht_lookalike_variant",
        "eval bht_lookalike_variant=if(bht_lookalike_of==bht_lc, null(), bht_lookalike_variant), "
        "bht_lookalike_of=if(bht_lookalike_of==bht_lc, null(), bht_lookalike_of)",
        "fields - bht_lc bht_base bht_ext bht_ch bht_sig",
    ])

    with open(STATIC_MACROS, encoding="utf-8") as fh:
        static = fh.read()
    return static + (
        "\n# ---- generated from rules/ by tools/generate.py; do not edit below ----\n\n"
        "[bht_score_process(3)]\n"
        "args = cmd, parent, child\n"
        "definition = " + score + "\n"
        "iseval = 0\n"
        "description = Scores a process. Adds bht_score (sum of indicator scores), bht_hits (indicator IDs) "
        "and bht_mitre (ATT&CK techniques). Arguments: command line, parent process name, process name.\n"
        "\n"
        "[bht_lookalike(1)]\n"
        "args = field\n"
        "definition = " + lookalike + "\n"
        "iseval = 0\n"
        "description = Adds bht_lookalike_of (the known binary a process name imitates) and bht_lookalike_variant "
        "(same_letters, extra_character or missing_character).\n")


def outputs():
    data = load_indicators()
    bins = load_binaries()
    return {
        os.path.join(LOOKUPS, "bht_indicators.csv"): render_indicator_csv(data),
        os.path.join(LOOKUPS, "bht_known_binaries.csv"): render_binaries_csv(bins),
        os.path.join(LOOKUPS, "bht_lookalike_signatures.csv"):
            to_csv(["signature", "lookalike_of", "variant"], signature_rows(bins)),
        MACROS_OUT: render_macros(data),
    }


def main(check=False):
    stale = []
    for path, content in outputs().items():
        current = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if current != content:
            stale.append(path)
            if not check:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)
    if check and stale:
        print("stale: " + ", ".join(os.path.relpath(p, ROOT) for p in stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(check="--check" in sys.argv))
