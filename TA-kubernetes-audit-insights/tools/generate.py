#!/usr/bin/env python3
"""Generate search-time props, the detection macro and the rules lookup.

Writes:
  package/default/props.conf     tools/static_props.conf (index-time routing) + one search-time stanza per
                                 audit format, every normalised field built from FIELDS below
  package/default/macros.conf    tools/static_macros.conf + k8sai_score_event (from rules/detections.json)
  package/lookups/k8sai_rules.csv

Every normalised field is a calculated field (EVAL-) computed straight from _raw with json_extract, so it
does not depend on automatic JSON extraction, which stops after the first few kilobytes of an event.
Run after editing; tests fail when generated files are stale.
"""

import csv
import io
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RULES = os.path.join(ROOT, "rules", "detections.json")
PROPS_OUT = os.path.join(ROOT, "package", "default", "props.conf")
MACROS_OUT = os.path.join(ROOT, "package", "default", "macros.conf")
RULES_CSV = os.path.join(ROOT, "package", "lookups", "k8sai_rules.csv")
STATIC_PROPS = os.path.join(ROOT, "tools", "static_props.conf")
STATIC_MACROS = os.path.join(ROOT, "tools", "static_macros.conf")

SOURCETYPE_RAW = "kube:apiserver:audit"        # audit.k8s.io/v1 Event JSON: self-managed, EKS, AKS (unwrapped)
SOURCETYPE_GKE = "kube:apiserver:audit:gke"    # Cloud Audit Logs LogEntry with serviceName k8s.io

# ---------------------------------------------------------------- base expressions per format
# {name} refers to another base expression of the same format and is expanded in place, because a
# calculated field cannot read another calculated field.

RAW = {
    "verb": 'json_extract(_raw, "verb")',
    "stage": 'json_extract(_raw, "stage")',
    "resource": 'json_extract(_raw, "objectRef.resource")',
    "subresource": 'json_extract(_raw, "objectRef.subresource")',
    "namespace": 'json_extract(_raw, "objectRef.namespace")',
    "name": 'json_extract(_raw, "objectRef.name")',
    "api_group": 'json_extract(_raw, "objectRef.apiGroup")',
    "user": 'json_extract(_raw, "user.username")',
    "groups": 'json_array_to_mv(json_extract(_raw, "user.groups"))',
    "impersonated": 'json_extract(_raw, "impersonatedUser.username")',
    "src": 'json_extract(_raw, "sourceIPs{0}")',
    "ua": 'json_extract(_raw, "userAgent")',
    "code": 'tonumber(json_extract(_raw, "responseStatus.code"))',
    "reason": 'json_extract(_raw, "responseStatus.reason")',
    "decision": ('case(match(_raw, "\\x22authorization\\.k8s\\.io/decision\\x22\\s*:\\s*\\x22forbid\\x22"), "forbid", '
                 'match(_raw, "\\x22authorization\\.k8s\\.io/decision\\x22\\s*:\\s*\\x22allow\\x22"), "allow")'),
    "uri": 'json_extract(_raw, "requestURI")',
    "audit_id": 'json_extract(_raw, "auditID")',
    "platform": 'case(match(source, "^azure:aks:"), "aks", match(source, "/aws/eks/[^/:]+/cluster"), "eks", true(), "kubernetes")',
    "cluster": ("coalesce('k8s.cluster.name', "
                'if(match(source, "^azure:aks:"), replace(source, "^azure:aks:", ""), null()), '
                'if(match(source, "/aws/eks/[^/:]+/cluster"), replace(source, "^.*/aws/eks/([^/:]+)/cluster.*$", "\\1"), null()), '
                "host)"),
}

GKE = {
    "method": 'json_extract(_raw, "protoPayload.methodName")',
    "rn": 'json_extract(_raw, "protoPayload.resourceName")',
    "tail": 'replace(replace({rn}, "^[^/]+/v[0-9][a-z0-9]*/", ""), "^namespaces/[^/]+/(?=.)", "")',
    "grpc": 'tonumber(json_extract(_raw, "protoPayload.status.code"))',
    "granted": 'lower(tostring(json_extract(_raw, "protoPayload.authorizationInfo{0}.granted")))',
    "verb": 'replace({method}, "^.*\\.", "")',
    "stage": '"ResponseComplete"',
    "resource": 'replace({tail}, "/.*$", "")',
    "subresource": 'if(match({tail}, "^[^/]+/[^/]+/[^/]+"), replace({tail}, "^[^/]+/[^/]+/([^/]+).*$", "\\1"), null())',
    "namespace": ('if(match({rn}, "^[^/]+/v[0-9][a-z0-9]*/namespaces/[^/]+/."), '
                  'replace({rn}, "^[^/]+/v[0-9][a-z0-9]*/namespaces/([^/]+)/.*$", "\\1"), null())'),
    "name": 'if(match({tail}, "^[^/]+/[^/]+"), replace({tail}, "^[^/]+/([^/]+).*$", "\\1"), null())',
    "api_group": 'replace(replace({rn}, "/.*$", ""), "^core$", "")',
    "user": 'json_extract(_raw, "protoPayload.authenticationInfo.principalEmail")',
    "groups": "null()",
    "impersonated": "null()",
    "src": 'json_extract(_raw, "protoPayload.requestMetadata.callerIp")',
    "ua": 'json_extract(_raw, "protoPayload.requestMetadata.callerSuppliedUserAgent")',
    "code": ("case(isnull({grpc}) OR {grpc}==0, 200, {grpc}==7, 403, {grpc}==16, 401, {grpc}==5, 404, "
             "{grpc}==6 OR {grpc}==10, 409, {grpc}==3, 400, true(), 500)"),
    "reason": 'json_extract(_raw, "protoPayload.status.message")',
    "decision": 'case({granted}=="true", "allow", {granted}=="false", "forbid")',
    "uri": "{rn}",
    "audit_id": 'json_extract(_raw, "insertId")',
    "platform": '"gke"',
    "cluster": 'coalesce(json_extract(_raw, "resource.labels.cluster_name"), host)',
}

# ---------------------------------------------------------------- normalised and CIM fields (both formats)

FIELDS = [
    ("k8s_platform", "{platform}"),
    ("k8s_cluster", "{cluster}"),
    ("k8s_stage", "{stage}"),
    ("verb", "{verb}"),
    ("k8s_resource", "{resource}"),
    ("k8s_subresource", "{subresource}"),
    ("k8s_namespace", "{namespace}"),
    ("k8s_name", "{name}"),
    ("k8s_api_group", "{api_group}"),
    ("user", "{user}"),
    ("user_groups", "{groups}"),
    ("impersonated_user", "{impersonated}"),
    ("src", "{src}"),
    ("http_user_agent", "{ua}"),
    ("k8s_code", "{code}"),
    ("k8s_reason", "{reason}"),
    ("k8s_decision", "{decision}"),
    ("request_uri", "{uri}"),
    ("audit_id", "{audit_id}"),
    ("k8s_user_type", ('case(isnull({user}), "unknown", {user}=="system:anonymous", "anonymous", '
                       'match({user}, "^system:serviceaccount:|\\.gserviceaccount\\.com\\z"), "service_account", '
                       'match({user}, "^(?:system:|eks:|aksService\\z|masterclient\\z|nodeclient\\z|aks-)"), "system", '
                       'true(), "human")')),
    # CIM Change and Data Access
    ("action", ('case({verb}=="create", "created", in({verb}, "update", "patch"), "updated", '
                'in({verb}, "delete", "deletecollection"), "deleted", in({verb}, "get", "list", "watch"), "read", '
                "true(), {verb})")),
    ("status", 'case({code}<400, "success", {code}>=400, "failure")'),
    ("change_type", '"kubernetes"'),
    ("command", "{verb}"),
    ("object", "coalesce({name}, {resource})"),
    ("object_category", "{resource}"),
    ("object_path", 'coalesce({namespace}."/", "").{resource}.coalesce("/".{name}, "")'),
    ("object_id", "{audit_id}"),
    ("dest", "{cluster}"),
    ("result", "coalesce({reason}, {decision})"),
    ("app", '"kubernetes"'),
    ("vendor_product", ('case({platform}=="eks", "Amazon EKS", {platform}=="aks", "Azure Kubernetes Service", '
                        '{platform}=="gke", "Google Kubernetes Engine", true(), "Kubernetes")')),
]

PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def expand(template, base, depth=0):
    assert depth < 6, template

    def sub(m):
        key = m.group(1)
        assert key in base, key
        return "(" + expand(base[key], base, depth + 1) + ")"

    return PLACEHOLDER.sub(sub, template)


def eval_lines(base):
    lines = []
    for field, template in FIELDS:
        expr = expand(template, base)
        assert "{" not in PLACEHOLDER.sub("", expr) or "{0}" in expr, (field, expr)
        lines.append("EVAL-{} = {}".format(field, expr))
    return lines


def render_props():
    with open(STATIC_PROPS, encoding="utf-8") as fh:
        static = fh.read()
    out = [static.rstrip("\n"), "", "# ---- generated by tools/generate.py; do not edit below ----", ""]
    out += [
        "[{}]".format(SOURCETYPE_RAW),
        "SHOULD_LINEMERGE = false",
        "LINE_BREAKER = ([\\r\\n]+)",
        "TRUNCATE = 500000",
        'TIME_PREFIX = \\"requestReceivedTimestamp\\"\\s*:\\s*\\"',
        "TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6NZ",
        "MAX_TIMESTAMP_LOOKAHEAD = 32",
        "TZ = UTC",
        "KV_MODE = json",
        "category = Kubernetes",
        "description = Kubernetes API server audit events (audit.k8s.io/v1): self-managed, EKS and AKS",
    ] + eval_lines(RAW) + [""]
    out += [
        "[{}]".format(SOURCETYPE_GKE),
        "SHOULD_LINEMERGE = false",
        "LINE_BREAKER = ([\\r\\n]+)",
        "TRUNCATE = 500000",
        'TIME_PREFIX = \\"timestamp\\"\\s*:\\s*\\"',
        "TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%9N",
        "MAX_TIMESTAMP_LOOKAHEAD = 40",
        "TZ = UTC",
        "KV_MODE = json",
        "category = Kubernetes",
        "description = GKE Kubernetes audit events (Cloud Audit Logs, serviceName k8s.io)",
    ] + eval_lines(GKE) + [""]
    return "\n".join(out)


# ---------------------------------------------------------------- detections

RULE_ID = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
MITRE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
WORD = re.compile(r"^[a-z0-9.-]+$")
CONDITION_KEYS = {"verbs", "resources", "subresources", "namespaces", "user_types", "not_user_types", "outcome",
                  "cluster_scoped", "name_regex", "body_regex", "impersonation", "no_subresource"}
USER_TYPES = {"human", "service_account", "system", "anonymous", "unknown"}
CAPTURING = re.compile(r"(?<!\\)\((?!\?)")


def py_regex(rx):
    """Compile a PCRE rule with Python's re (\\z is spelled \\Z before Python 3.14)."""
    return re.compile(rx.replace("\\z", "\\Z"))


def check_regex(rid, rx):
    for bad in ('"', "`", "$"):
        assert bad not in rx, (rid, "regex contains " + bad)
    assert not CAPTURING.search(rx), (rid, "use only non-capturing groups")
    py_regex(rx)


def load_rules():
    with open(RULES, encoding="utf-8") as fh:
        rules = json.load(fh)["rules"]
    seen = {"denied_burst", "secret_sweep"}
    for r in rules:
        rid = r["id"]
        assert RULE_ID.match(rid) and rid not in seen, rid
        seen.add(rid)
        assert isinstance(r["score"], int) and 1 <= r["score"] <= 9, rid
        assert MITRE.match(r["mitre"]), rid
        assert r["title"] and '"' not in r["title"], rid
        extra = set(r) - {"id", "title", "score", "mitre"}
        assert extra and extra <= CONDITION_KEYS, (rid, extra - CONDITION_KEYS)
        for key in ("verbs", "resources", "subresources", "namespaces"):
            for v in r.get(key, []):
                assert WORD.match(v), (rid, v)
        for key in ("user_types", "not_user_types"):
            assert set(r.get(key, [])) <= USER_TYPES, rid
        assert r.get("outcome", "success") in ("success", "denied"), rid
        for key in ("name_regex", "body_regex"):
            if key in r:
                check_regex(rid, r[key])
    return rules


def in_list(field, values):
    return "in({}, {})".format(field, ", ".join('"{}"'.format(v) for v in values))


def condition(r):
    parts = []
    for key, field in (("verbs", "verb"), ("resources", "k8s_resource"), ("subresources", "k8s_subresource"),
                       ("namespaces", "k8s_namespace"), ("user_types", "k8s_user_type")):
        if key in r:
            parts.append(in_list(field, r[key]))
    if "not_user_types" in r:
        parts.append("NOT " + in_list("k8s_user_type", r["not_user_types"]))
    if r.get("outcome") == "success":
        parts.append("k8s_code<400")
    elif r.get("outcome") == "denied":
        parts.append("(k8s_code==401 OR k8s_code==403)")
    if r.get("cluster_scoped"):
        parts.append('coalesce(k8s_namespace, "")==""')
    if r.get("no_subresource"):
        parts.append("isnull(k8s_subresource)")
    if r.get("impersonation"):
        parts.append("isnotnull(impersonated_user)")
    if "name_regex" in r:
        parts.append('match(coalesce(k8s_name, ""), "{}")'.format(r["name_regex"]))
    if "body_regex" in r:
        parts.append('match(k8s_body, "{}")'.format(r["body_regex"]))
    return " AND ".join(parts)


def render_score_macro(rules):
    body_rules = [r for r in rules if "body_regex" in r]
    resources = sorted({x for r in body_rules for x in r["resources"]})
    verbs = sorted({x for r in body_rules for x in r["verbs"]})
    steps = ['eval k8s_body=if({} AND {}, coalesce(json_extract(_raw, "requestObject"), '
             'json_extract(_raw, "protoPayload.request"), ""), ""), k8sai_hits=null(), k8sai_score=0'
             .format(in_list("k8s_resource", resources), in_list("verb", verbs))]
    for r in rules:
        steps.append('eval k8sai_t=if({}, 1, 0), k8sai_hits=if(k8sai_t=1, mvappend(k8sai_hits, "{}"), k8sai_hits), '
                     "k8sai_score=k8sai_score+k8sai_t*{}".format(condition(r), r["id"], r["score"]))
    steps.append("fields - k8sai_t k8s_body")
    return ("[k8sai_score_event]\n"
            "definition = " + " | ".join(steps) + "\n"
            "iseval = 0\n"
            "description = Scores audit events against rules/detections.json. Adds k8sai_hits (rule IDs) and "
            "k8sai_score (their total). Run after k8sai_events.\n")


def render_macros(rules):
    with open(STATIC_MACROS, encoding="utf-8") as fh:
        static = fh.read()
    return static + "\n# ---- generated by tools/generate.py; do not edit below ----\n\n" + render_score_macro(rules)


def render_rules_csv(rules):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["id", "title", "score", "mitre", "condition"])
    for r in rules:
        w.writerow([r["id"], r["title"], r["score"], r["mitre"], condition(r)])
    with open(RULES, encoding="utf-8") as fh:
        for r in json.load(fh)["behaviour_rules"]:
            w.writerow([r["id"], r["title"], r["score"], r["mitre"], r["condition"]])
    return buf.getvalue()


def outputs():
    rules = load_rules()
    return {PROPS_OUT: render_props(), MACROS_OUT: render_macros(rules), RULES_CSV: render_rules_csv(rules)}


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
