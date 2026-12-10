"""Runs every reduction rule the way SEDCMD / rex mode=sed would, on fixtures.

Each lossless rule must leave the parsed data identical; each review rule must
change only what it documents (and keep the JSON valid).
"""

import json
import os
import re
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import generate  # noqa: E402

RULES = {r["rule_id"]: r for r in generate.load_rules()}
SAMPLES = os.path.join(ROOT, "tests", "samples")


def sed(rule_id, text):
    """Apply a rule like Splunk's s/regex/replacement/g (PCRE \\z -> Python \\Z)."""
    r = RULES[rule_id]
    pattern = re.compile(r["regex"].replace("\\z", "\\Z"))
    repl = re.sub(r"\\(\d)", r"\\g<\1>", r["replacement"])
    return pattern.sub(repl, text)  # unmatched groups become "" (as in PCRE sed)


def sample(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8", newline="") as fh:
        return fh.read()


# ---------------------------------------------------------------- JSON

PRETTY_DOCS = [
    {"eventVersion": "1.09", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/x/y"},
     "eventTime": "2026-12-01T10:00:00Z", "requestParameters": None, "responseElements": {"ok": True, "list": [1, 2, {"a": "b"}]},
     "message": "line one\nline two\ttabbed", "quote": "she said \"hi\": null, ok", "unicode": "caf\u00e9 \u2713",
     "emptyArr": [], "emptyObj": {}, "emptyStr": "", "zero": 0, "false": False},
    [{"a": 1}, {"b": [None, "", []]}],
    {"only": None},
]


@pytest.mark.parametrize("doc", PRETTY_DOCS)
@pytest.mark.parametrize("indent", [2, 4, "\t"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_json_whitespace_is_lossless(doc, indent, newline):
    raw = json.dumps(doc, indent=indent).replace("\n", newline)
    out = sed("json_whitespace", raw)
    assert json.loads(out) == doc
    assert "\n" not in out and "\r" not in out
    assert len(out) < len(raw)


def test_json_whitespace_leaves_compact_json_alone():
    raw = json.dumps(PRETTY_DOCS[0], separators=(",", ":"))
    assert sed("json_whitespace", raw) == raw


def drop(doc, is_dropped):
    """Expected result: removable members are removed; if all members of an object are
    removable, the last one is kept (the rule needs a neighbouring comma to remove one)."""
    if isinstance(doc, dict):
        out = {k: drop(v, is_dropped) for k, v in doc.items()}
        keys = list(doc)
        if all(is_dropped(doc[k]) for k in keys):
            return {keys[-1]: out[keys[-1]]} if keys else out
        return {k: v for k, v in out.items() if not is_dropped(doc[k])}
    if isinstance(doc, list):
        return [drop(v, is_dropped) for v in doc]
    return doc


NULL_DOCS = [
    {"a": None, "b": None},
    {"a": 1, "b": None, "c": None},
    {"a": None, "b": 1},
    {"b": 1, "a": None},
    {"a": None, "b": None, "c": 1, "d": None},
    {"x": {"n": None, "m": 2}, "y": [{"k": None, "j": 3}], "z": None},
    {"only": None},
    {"s": "text with \"k\": null, inside", "n": None},
    {"nested": {"deep": {"a": None, "b": "v"}}, "arr": [None, 1]},
]


@pytest.mark.parametrize("doc", NULL_DOCS)
@pytest.mark.parametrize("pretty", [False, True])
def test_json_null_members(doc, pretty):
    raw = json.dumps(doc, indent=2 if pretty else None)
    out = sed("json_null_members", raw)
    assert json.loads(out) == drop(doc, lambda v: v is None)


def test_json_null_members_keeps_null_strings_and_array_nulls():
    doc = {"word": "null", "arr": [None, None], "k": 1}
    out = sed("json_null_members", json.dumps(doc))
    assert json.loads(out) == doc


EMPTY_DOCS = [
    {"a": "", "b": [], "c": 1},
    {"c": 1, "a": "", "b": []},
    {"a": "", "b": [], "c": {}, "d": 1},
    {"d": 1, "a": "", "b": [ ], "c": { }},
    {"keep": " ", "zero": 0, "f": False, "n": None, "e": ""},
    {"only": []},
    {"outer": {"in": "", "x": "y"}, "list": [{"e": {}, "f": 1}]},
]


@pytest.mark.parametrize("doc", EMPTY_DOCS)
@pytest.mark.parametrize("pretty", [False, True])
def test_json_empty_members(doc, pretty):
    raw = json.dumps(doc, indent=2 if pretty else None)
    out = sed("json_empty_members", raw)
    expected = drop(doc, lambda v: v == "" or v == [] or v == {})
    assert json.loads(out) == expected


def test_json_rules_combined_on_real_shaped_event():
    raw = sample("cloudtrail_pretty.json")
    doc = json.loads(raw)
    out = raw
    for rid in ("json_null_members", "json_empty_members", "json_whitespace"):
        out = sed(rid, out)
    assert json.loads(out) == drop(drop(doc, lambda v: v is None), lambda v: v == "" or v == [] or v == {})
    saved = 1 - len(out) / len(raw)
    assert saved > 0.30, saved


# ---------------------------------------------------------------- XML

def canonical(elem):
    """Element tree without whitespace-only text/tails, namespace stripped."""
    tag = elem.tag.split("}", 1)[-1]
    text = (elem.text or "").strip() or None
    return (tag, sorted(elem.attrib.items()), text, [canonical(c) for c in elem])


def test_xml_whitespace_is_lossless():
    raw = sample("windows_4624_pretty.xml")
    out = sed("xml_whitespace", raw)
    assert canonical(ET.fromstring(out)) == canonical(ET.fromstring(raw))
    assert len(out) < len(raw) and ">\n  <" not in out and ">\n<" not in out


def test_xml_whitespace_keeps_text_inside_elements():
    raw = "<a>\n  <b>  keep  me  </b>\n  <c>line1\nline2</c>\n</a>"
    out = sed("xml_whitespace", raw)
    assert out == "<a><b>  keep  me  </b><c>line1\nline2</c></a>"


WIN_DATA = re.compile(r"<Data Name='([^']+)'>([^<]*)</Data>")
WIN_SYSTEM = re.compile(r"<(EventID|Computer|Channel|EventRecordID)>([^<]*)</\1>")


@pytest.mark.parametrize("name", ["windows_4624.xml", "windows_4624_pretty.xml"])
def test_windows_xml_namespace_keeps_every_field(name):
    raw = sample(name)
    out = sed("windows_xml_namespace", raw)
    assert "xmlns=" not in out
    assert len(raw) - len(out) == len(" xmlns='http://schemas.microsoft.com/win/2004/08/events/event'")
    assert WIN_DATA.findall(out) == WIN_DATA.findall(raw) and WIN_DATA.findall(raw)
    assert WIN_SYSTEM.findall(out) == WIN_SYSTEM.findall(raw)
    assert canonical(ET.fromstring(out)) == canonical(ET.fromstring(raw))


def test_windows_xml_namespace_double_quotes():
    raw = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System/></Event>'
    assert sed("windows_xml_namespace", raw) == "<Event><System/></Event>"


def test_windows_rules_combined_saving():
    raw = sample("windows_4624_pretty.xml")
    out = sed("xml_whitespace", sed("windows_xml_namespace", raw))
    assert WIN_DATA.findall(out) == WIN_DATA.findall(raw)
    assert 1 - len(out) / len(raw) > 0.12  # about 14% on a 4624 event


# ---------------------------------------------------------------- text

def test_trailing_whitespace():
    raw = "line one   \nline two\t\t\r\nline three  "
    assert sed("trailing_whitespace", raw) == "line one\nline two\r\nline three"
    assert sed("trailing_whitespace", "a  b c") == "a  b c"


# ---------------------------------------------------------------- formats

FORMAT_MACRO = re.compile(r'vrt_format=case\((.*)\)\s*$', re.M)


def classify(raw):
    """Python copy of the vrt_event_format macro."""
    if re.match(r"^\s*[\{\[]", raw):
        return "json"
    if re.match(r"^\s*<Event[\s>]", raw):
        return "xml_windows"
    if re.match(r"^\s*<", raw):
        return "xml"
    return "text"


def test_format_classifier_matches_macro_and_samples():
    macros = open(os.path.join(ROOT, "package", "default", "macros.conf")).read()
    assert '"^\\s*[\\{\\[]"' in macros and '"^\\s*<Event[\\s>]"' in macros
    assert classify(sample("cloudtrail_pretty.json")) == "json"
    assert classify(sample("windows_4624.xml")) == "xml_windows"
    assert classify("<root/>") == "xml" and classify("Dec  1 host sshd[1]: x") == "text"
