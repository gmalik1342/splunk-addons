"""Runs the add-on's own props.conf and transforms.conf over sample events.

Index time: the TRANSFORMS- classes of the event's original sourcetype, in class-name order (REGEX
transforms within LOOKAHEAD, INGEST_EVAL assignments in sequence). Search time: every EVAL- of the final
sourcetype, each evaluated on the original fields, as calculated fields are.
"""

import configparser
import os
import re

from spl_eval import evaluate, pcre

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT = os.path.join(ROOT, "package", "default")


def conf(name):
    cp = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",), interpolation=None)
    cp.optionxform = str
    with open(os.path.join(DEFAULT, name)) as fh:
        cp.read_file(fh)
    return cp


PROPS = conf("props.conf")
TRANSFORMS = conf("transforms.conf")


def split_assignments(text):
    """Split 'a=expr, b=expr' at top-level commas."""
    parts, depth, quote, start, i = [], 0, False, 0, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == '"':
                quote = False
        elif c == '"':
            quote = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "," and depth == 0 and re.match(r",\s*[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)", text[i:]):
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    out = []
    for p in parts:
        name, expr = p.split("=", 1)
        out.append((name.strip(), expr.strip()))
    return out


def index_time(sourcetype, source, raw):
    ev = {"sourcetype": sourcetype, "source": source, "_raw": raw}
    if not PROPS.has_section(sourcetype):
        return ev
    for key in sorted(k for k in PROPS[sourcetype] if k.startswith("TRANSFORMS-")):
        for name in [n.strip() for n in PROPS[sourcetype][key].split(",")]:
            t = TRANSFORMS[name]
            if "INGEST_EVAL" in t:
                for field, expr in split_assignments(t["INGEST_EVAL"]):
                    ev[field] = evaluate(expr, ev)
            else:
                text = ev["_raw"][: int(t.get("LOOKAHEAD", "4096"))]
                if pcre(t["REGEX"]).search(text):
                    assert t["DEST_KEY"] == "MetaData:Sourcetype"
                    ev["sourcetype"] = t["FORMAT"].split("::", 1)[1]
    return ev


def search_time(ev, host, indexed=None):
    fields = dict(ev)
    fields["host"] = host
    fields.update(indexed or {})
    out = {}
    for key, expr in PROPS[ev["sourcetype"]].items():
        if key.startswith("EVAL-"):
            out[key[5:]] = evaluate(expr, fields)
    return out


def ingest(sample):
    """(sourcetype, source, host, raw, indexed) -> (indexed event, normalised fields)."""
    sourcetype, source, host, raw, indexed = sample
    ev = index_time(sourcetype, source, raw)
    norm = search_time(ev, host, indexed) if ev["sourcetype"].startswith("kube:apiserver:audit") else {}
    return ev, norm
