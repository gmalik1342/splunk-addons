"""Index-time routing and search-time normalisation, run from the add-on's own props and transforms."""

import json

import pytest

import pipeline as P
import samples as S

CORE = ("verb", "k8s_resource", "k8s_subresource", "k8s_namespace", "k8s_name", "user", "src", "k8s_user_type",
        "action", "status", "object", "object_category", "object_path", "k8s_stage", "change_type", "app", "command")

EVENTS = {
    "exec": S.audit_event(verb="create", resource="pods", subresource="exec", code=101),
    "secret_get": S.audit_event(verb="get", resource="secrets", name="db-password"),
    "secrets_list_all": S.audit_event(verb="list", resource="secrets", namespace=None, name=None),
    "crb_create": S.audit_event(verb="create", resource="clusterrolebindings", namespace=None, name="grant",
                                api_group="rbac.authorization.k8s.io", code=201, body=S.binding("cluster-admin")),
    "namespace_create": S.audit_event(verb="create", resource="namespaces", namespace=None, name="team-a", code=201),
    "node_proxy": S.audit_event(verb="get", resource="nodes", namespace=None, name="node-1", subresource="proxy"),
    "denied_anonymous": S.audit_event(verb="list", resource="pods", name=None, user="system:anonymous",
                                      groups=("system:unauthenticated",), code=403, decision="forbid"),
    "sa_patch": S.audit_event(verb="patch", resource="deployments", api_group="apps", name="web",
                              user="system:serviceaccount:argocd:argocd-application-controller"),
}


@pytest.mark.parametrize("platform", sorted(S.PLATFORMS))
def test_routing(platform):
    ev, norm = P.ingest(S.PLATFORMS[platform](EVENTS["exec"]))
    expected = "kube:apiserver:audit:gke" if platform.startswith("gke") else "kube:apiserver:audit"
    assert ev["sourcetype"] == expected
    json.loads(ev["_raw"])  # unwrapped to one JSON document
    if platform.startswith("aks"):
        assert ev["source"] == "azure:aks:aks-prod-01"
        assert json.loads(ev["_raw"])["kind"] == "Event"
    if platform.startswith("gke"):
        assert "protoPayload" in json.loads(ev["_raw"])


@pytest.mark.parametrize("name", sorted(EVENTS))
@pytest.mark.parametrize("platform", sorted(S.PLATFORMS))
def test_same_fields_on_every_platform(name, platform):
    _, reference = P.ingest(S.self_managed(EVENTS[name]))
    _, norm = P.ingest(S.PLATFORMS[platform](EVENTS[name]))
    for field in CORE:
        assert norm[field] == reference[field], (field, norm[field], reference[field])
    code = EVENTS[name]["responseStatus"]["code"]
    assert norm["k8s_code"] == (code if not platform.startswith("gke") or code >= 400 else 200)
    assert norm["k8s_decision"] == EVENTS[name]["annotations"]["authorization.k8s.io/decision"]


def test_normalised_values():
    _, n = P.ingest(S.self_managed(EVENTS["crb_create"]))
    assert (n["k8s_resource"], n["k8s_name"], n["k8s_namespace"], n["k8s_api_group"]) == \
        ("clusterrolebindings", "grant", None, "rbac.authorization.k8s.io")
    assert (n["action"], n["status"], n["object_path"]) == ("created", "success", "clusterrolebindings/grant")
    assert n["user_groups"] == ["system:authenticated"]
    _, g = P.ingest(S.gke(EVENTS["crb_create"]))
    assert g["k8s_api_group"] == "rbac.authorization.k8s.io" and g["object_path"] == "clusterrolebindings/grant"
    _, n = P.ingest(S.self_managed(EVENTS["namespace_create"]))
    assert (n["k8s_resource"], n["k8s_name"], n["k8s_namespace"], n["object_path"]) == \
        ("namespaces", "team-a", None, "namespaces/team-a")
    _, n = P.ingest(S.self_managed(EVENTS["secrets_list_all"]))
    assert (n["object"], n["object_path"], n["action"]) == ("secrets", "secrets", "read")
    _, n = P.ingest(S.self_managed(EVENTS["denied_anonymous"]))
    assert (n["k8s_user_type"], n["status"], n["k8s_code"], n["k8s_decision"], n["result"]) == \
        ("anonymous", "failure", 403, "forbid", "Forbidden")
    _, g = P.ingest(S.gke(EVENTS["denied_anonymous"]))
    assert (g["k8s_code"], g["status"], g["k8s_decision"]) == (403, "failure", "forbid")


@pytest.mark.parametrize("platform,cluster,product", [
    ("self_managed", "onprem-prod", "Kubernetes"), ("eks", "eks-prod", "Amazon EKS"),
    ("aks", "aks-prod-01", "Azure Kubernetes Service"), ("gke", "gke-prod", "Google Kubernetes Engine")])
def test_platform_and_cluster(platform, cluster, product):
    _, n = P.ingest(S.PLATFORMS[platform](EVENTS["exec"]))
    assert (n["k8s_cluster"], n["dest"], n["vendor_product"]) == (cluster, cluster, product)


def test_cluster_falls_back_to_host():
    st, src, host, raw, _ = S.self_managed(EVENTS["exec"])
    _, n = P.ingest((st, src, host, raw, {}))
    assert n["k8s_cluster"] == host


@pytest.mark.parametrize("user,expected", [
    ("alice@example.com", "human"), ("kubernetes-admin", "human"), ("system:anonymous", "anonymous"),
    ("system:serviceaccount:kube-system:replicaset-controller", "service_account"),
    ("system:kube-controller-manager", "system"), ("system:node:ip-10-0-1-5.ec2.internal", "system"),
    ("eks:node-manager", "system"), ("aksService", "system"), ("masterclient", "system"),
    ("build-bot@demo-project-123.iam.gserviceaccount.com", "service_account")])
def test_user_types(user, expected):
    _, n = P.ingest(S.self_managed(S.audit_event(user=user)))
    assert n["k8s_user_type"] == expected


def test_stages_are_kept_for_filtering():
    _, n = P.ingest(S.self_managed(S.audit_event(stage="RequestReceived")))
    assert n["k8s_stage"] == "RequestReceived"


NOT_AUDIT = [
    ("aws:cloudwatchlogs", "us-east-1:/aws/eks/eks-prod/cluster:kube-apiserver-0a1b",
     'I1212 15:04:05.123456      11 controller.go:615] quota admission added evaluator for: leases'),
    ("aws:cloudwatchlogs", "us-east-1:/aws/lambda/fn:2026/12/12/[$LATEST]abc", '{"level":"info","msg":"ok"}'),
    ("aws:cloudwatchlogs", "us-east-1:/aws/eks/eks-prod/cluster:subscription",
     '{"messageType":"DATA_MESSAGE","logEvents":[{"message":"{\\"kind\\":\\"Event\\",\\"apiVersion\\":\\"audit.k8s.io/v1\\"}"}]}'),
    ("mscs:azure:eventhub", "eventhub://ns/hub", json.dumps({"body": {"category": "kube-apiserver",
                                                                      "properties": {"log": "I1212 started"}}})),
    ("mscs:azure:eventhub", "eventhub://ns/hub", json.dumps({"body": {"category": "guard",
                                                                      "properties": {"log": "{\"user\":\"x\"}"}}})),
    ("mscs:azure:eventhub", "eventhub://ns/hub", json.dumps({"body": {"category": "Administrative",
                                                                      "operationName": "MICROSOFT.COMPUTE/VM/WRITE"}})),
    ("google:gcp:pubsub:message", "projects/p/subscriptions/s", json.dumps({"data": {"protoPayload": {
        "serviceName": "container.googleapis.com", "methodName": "google.container.v1.ClusterManager.CreateCluster"}}})),
    ("google:gcp:pubsub:message", "projects/p/subscriptions/s", json.dumps({"data": {"textPayload": "hello"}})),
    ("_json", "kubernetes", json.dumps(S.audit_event())),
]


@pytest.mark.parametrize("sourcetype,source,raw", NOT_AUDIT)
def test_other_events_are_untouched(sourcetype, source, raw):
    ev = P.index_time(sourcetype, source, raw)
    assert (ev["sourcetype"], ev["source"], ev["_raw"]) == (sourcetype, source, raw)


def test_prefixed_cloudwatch_message_is_trimmed():
    raw = "2026-12-12T15:04:05.123Z " + S.compact(EVENTS["exec"])
    ev = P.index_time("aws:cloudwatchlogs", "us-east-1:/aws/eks/eks-prod/cluster:kube-apiserver-audit-1", raw)
    assert ev["sourcetype"] == "kube:apiserver:audit" and ev["_raw"].startswith('{"kind":"Event"')


def test_large_request_bodies_are_still_routed():
    big = S.pod_spec()
    big["metadata"]["annotations"] = {"note": "x" * 70000}
    ev = S.audit_event(verb="create", resource="pods", body=big, code=201)
    for platform in ("eks", "aks", "gke"):
        out, norm = P.ingest(S.PLATFORMS[platform](ev))
        assert out["sourcetype"].startswith("kube:apiserver:audit"), platform
        assert norm["verb"] == "create"
