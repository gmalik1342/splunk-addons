"""Detection rules, evaluated with the generated conditions and the macro's own request-body extraction."""

import os
import re
import sys

import pytest

import pipeline as P
import samples as S
from spl_eval import evaluate

sys.path.insert(0, os.path.join(P.ROOT, "tools"))
import generate  # noqa: E402

RULES = generate.load_rules()
CONDITIONS = {r["id"]: generate.condition(r) for r in RULES}
MACRO = generate.render_score_macro(RULES)
BODY_EXPR = re.search(r"eval k8s_body=(.+?), k8sai_hits=null\(\)", MACRO).group(1)

HUMAN = "alice@example.com"
SA = "system:serviceaccount:argocd:argocd-application-controller"
CTRL = "system:kube-controller-manager"
NODE = "system:node:ip-10-0-1-5.ec2.internal"
E = S.audit_event


def hits(sample):
    _, norm = P.ingest(sample)
    fields = dict(norm)
    fields["_raw"] = P.index_time(*sample[:2], sample[3])["_raw"]
    fields["k8s_body"] = evaluate(BODY_EXPR, fields)
    return {rid for rid, cond in CONDITIONS.items() if evaluate(cond, fields) is True}


WORKLOADS = dict(verb="create", code=201)
POSITIVE = {
    "pod_exec": [E(verb="create", resource="pods", subresource="exec", code=101),
                 E(verb="get", resource="pods", subresource="attach", code=101)],
    "exec_in_kube_system": [E(verb="create", resource="pods", subresource="exec", namespace="kube-system", code=101)],
    "port_forward": [E(verb="create", resource="pods", subresource="portforward", code=101)],
    "node_proxy": [E(verb="get", resource="nodes", namespace=None, name="node-1", subresource="proxy")],
    "secret_read_by_person": [E(verb="get", resource="secrets", name="db-password")],
    "secrets_listed_cluster_wide": [E(verb="list", resource="secrets", namespace=None, name=None),
                                    E(verb="watch", resource="secrets", namespace=None, name=None, user=SA)],
    "privileged_container": [E(resource="pods", body=S.pod_spec(privileged=True), **WORKLOADS),
                             E(resource="deployments", api_group="apps", name="web",
                               body=S.pod_spec(privileged=True, kind="Deployment"), **WORKLOADS)],
    "host_namespaces": [E(resource="pods", body=S.pod_spec(host_network=True), **WORKLOADS)],
    "host_path_mount": [E(resource="pods", body=S.pod_spec(host_path="/data"), **WORKLOADS)],
    "sensitive_host_path": [E(resource="pods", body=S.pod_spec(host_path="/"), **WORKLOADS),
                            E(resource="daemonsets", api_group="apps", name="agent",
                              body=S.pod_spec(host_path="/var/run/docker.sock", kind="DaemonSet"), **WORKLOADS)],
    "cluster_admin_granted": [E(resource="clusterrolebindings", namespace=None, name="grant",
                                api_group="rbac.authorization.k8s.io", body=S.binding("cluster-admin"), **WORKLOADS)],
    "rbac_binding_changed": [E(resource="rolebindings", name="grant", api_group="rbac.authorization.k8s.io",
                               body=S.binding("view", "RoleBinding"), **WORKLOADS),
                             E(verb="delete", resource="clusterrolebindings", namespace=None, name="grant",
                               api_group="rbac.authorization.k8s.io")],
    "wildcard_role": [E(resource="clusterroles", namespace=None, name="r", api_group="rbac.authorization.k8s.io",
                        body=S.role([{"apiGroups": [""], "resources": ["*"], "verbs": ["get"]}]), **WORKLOADS)],
    "aws_auth_changed": [E(verb="patch", resource="configmaps", namespace="kube-system", name="aws-auth")],
    "anonymous_allowed": [E(verb="get", resource="pods", name=None, user="system:anonymous",
                            groups=("system:unauthenticated",))],
    "anonymous_denied": [E(verb="list", resource="secrets", name=None, user="system:anonymous", code=403,
                           decision="forbid")],
    "token_requested": [E(verb="create", resource="serviceaccounts", name="default", subresource="token", code=201)],
    "csr_approved": [E(verb="update", resource="certificatesigningrequests", namespace=None, name="csr-1",
                       subresource="approval", api_group="certificates.k8s.io")],
    "admission_webhook_changed": [E(verb="delete", resource="validatingwebhookconfigurations", namespace=None,
                                    name="policy", api_group="admissionregistration.k8s.io")],
    "events_deleted": [E(verb="deletecollection", resource="events", name=None)],
    "impersonation": [E(verb="get", resource="pods", impersonate="bob@example.com")],
    "kube_system_workload_by_person": [E(resource="daemonsets", api_group="apps", namespace="kube-system", name="x",
                                         body=S.pod_spec(kind="DaemonSet"), **WORKLOADS)],
    "daemonset_created_by_person": [E(resource="daemonsets", api_group="apps", name="x",
                                      body=S.pod_spec(kind="DaemonSet"), **WORKLOADS)],
    "cronjob_created": [E(resource="cronjobs", api_group="batch", name="nightly", **WORKLOADS)],
    "service_exposed": [E(resource="services", name="web", body=S.service("LoadBalancer"), **WORKLOADS),
                        E(verb="patch", resource="services", name="web", body=S.service("NodePort"))],
}

NEGATIVE = {
    "pod_exec": [E(verb="create", resource="pods", code=201),
                 E(verb="create", resource="pods", subresource="exec", code=403, decision="forbid")],
    "exec_in_kube_system": [E(verb="create", resource="pods", subresource="exec", code=101)],
    "port_forward": [E(verb="create", resource="pods", subresource="exec", code=101)],
    "node_proxy": [E(verb="get", resource="nodes", namespace=None, name="node-1", subresource="proxy",
                     user="system:apiserver")],
    "secret_read_by_person": [E(verb="get", resource="secrets", name="db-password", user=SA),
                              E(verb="list", resource="secrets", name=None)],
    "secrets_listed_cluster_wide": [E(verb="list", resource="secrets", name=None),
                                    E(verb="list", resource="secrets", namespace=None, name=None, user=CTRL)],
    "privileged_container": [E(resource="pods", body=S.pod_spec(), **WORKLOADS),
                             E(verb="get", resource="pods", body=S.pod_spec(privileged=True))],
    "host_namespaces": [E(resource="pods", body=S.pod_spec(privileged=True), **WORKLOADS)],
    "host_path_mount": [E(resource="pods", body=S.pod_spec(), **WORKLOADS)],
    "sensitive_host_path": [E(resource="pods", body=S.pod_spec(host_path="/data/app"), **WORKLOADS),
                            E(resource="pods", body=S.pod_spec(host_path="/etc/ssl/certs"), **WORKLOADS)],
    "cluster_admin_granted": [E(resource="clusterrolebindings", namespace=None, name="grant",
                                api_group="rbac.authorization.k8s.io", body=S.binding("view"), **WORKLOADS)],
    "rbac_binding_changed": [E(resource="rolebindings", name="grant", api_group="rbac.authorization.k8s.io",
                               user=CTRL, body=S.binding("view", "RoleBinding"), **WORKLOADS)],
    "wildcard_role": [E(resource="clusterroles", namespace=None, name="r", api_group="rbac.authorization.k8s.io",
                        body=S.role([{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]), **WORKLOADS)],
    "aws_auth_changed": [E(verb="patch", resource="configmaps", namespace="kube-system", name="coredns"),
                         E(verb="get", resource="configmaps", namespace="kube-system", name="aws-auth")],
    "anonymous_allowed": [E(verb="get", resource="pods", name=None, user="system:anonymous", code=403,
                            decision="forbid")],
    "anonymous_denied": [E(verb="get", resource="pods", name=None, user="system:anonymous")],
    "token_requested": [E(verb="create", resource="serviceaccounts", name="default", subresource="token", user=NODE,
                          code=201)],
    "csr_approved": [E(verb="update", resource="certificatesigningrequests", namespace=None, name="csr-1",
                       subresource="approval", api_group="certificates.k8s.io", user=CTRL)],
    "admission_webhook_changed": [E(verb="update", resource="validatingwebhookconfigurations", namespace=None,
                                    name="policy", api_group="admissionregistration.k8s.io", user=CTRL)],
    "events_deleted": [E(verb="delete", resource="pods")],
    "impersonation": [E(verb="get", resource="pods")],
    "kube_system_workload_by_person": [E(resource="daemonsets", api_group="apps", name="x",
                                         body=S.pod_spec(kind="DaemonSet"), **WORKLOADS)],
    "daemonset_created_by_person": [E(resource="daemonsets", api_group="apps", name="x", user=SA,
                                      body=S.pod_spec(kind="DaemonSet"), **WORKLOADS)],
    "cronjob_created": [E(resource="cronjobs", api_group="batch", name="nightly", user=CTRL, **WORKLOADS)],
    "service_exposed": [E(resource="services", name="web", body=S.service("ClusterIP"), **WORKLOADS)],
}

EVERYDAY = [
    E(verb="get", resource="pods"), E(verb="list", resource="pods", name=None),
    E(verb="watch", resource="endpoints", name=None, user=CTRL),
    E(verb="update", resource="leases", namespace="kube-node-lease", name="node-1", api_group="coordination.k8s.io",
      user=NODE),
    E(verb="patch", resource="deployments", api_group="apps", name="web", user=SA, body=S.pod_spec(kind="Deployment")),
    E(verb="get", resource="secrets", name="sa-token", user=CTRL),
    E(verb="create", resource="configmaps", name="settings", code=201),
]


def test_every_rule_has_samples():
    assert set(POSITIVE) == set(NEGATIVE) == set(CONDITIONS)


GKE_UNSUPPORTED = {"impersonation"}  # GKE audit entries carry no impersonated user


@pytest.mark.parametrize("platform", ["self_managed", "eks", "aks", "gke"])
@pytest.mark.parametrize("rid,ev", [(r, e) for r, es in POSITIVE.items() for e in es])
def test_positive(rid, ev, platform):
    if platform == "gke" and rid in GKE_UNSUPPORTED:
        pytest.skip("not available in GKE audit logs")
    assert rid in hits(S.PLATFORMS[platform](ev)), (rid, platform)


@pytest.mark.parametrize("platform", ["self_managed", "gke"])
@pytest.mark.parametrize("rid,ev", [(r, e) for r, es in NEGATIVE.items() for e in es])
def test_negative(rid, ev, platform):
    assert rid not in hits(S.PLATFORMS[platform](ev)), (rid, platform)


@pytest.mark.parametrize("ev", EVERYDAY)
def test_everyday_requests_fire_nothing(ev):
    assert hits(S.self_managed(ev)) == set()


def test_scores_add_up():
    ev = E(verb="create", resource="pods", subresource="exec", namespace="kube-system", code=101)
    assert hits(S.self_managed(ev)) == {"pod_exec", "exec_in_kube_system"}
    ev = E(resource="pods", body=S.pod_spec(privileged=True, host_network=True, host_path="/"), **WORKLOADS)
    found = hits(S.self_managed(ev))
    assert found == {"privileged_container", "host_namespaces", "host_path_mount", "sensitive_host_path"}
    scores = {r["id"]: r["score"] for r in RULES}
    assert sum(scores[h] for h in found) >= 20


def test_body_is_only_read_for_workload_and_rbac_writes():
    assert "in(verb, \"create\", \"patch\", \"update\")" in BODY_EXPR
    assert "requestObject" in BODY_EXPR and "protoPayload.request" in BODY_EXPR
