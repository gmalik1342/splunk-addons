"""Sample Kubernetes audit events in the public formats of each platform.

Built from the formats documented by Kubernetes (audit.k8s.io/v1 Event), AWS (EKS control plane logs in
CloudWatch Logs), Microsoft (AKS kube-audit diagnostic records through Event Hub) and Google (GKE Cloud
Audit Logs, serviceName k8s.io). Names, IPs and IDs are invented (RFC 5737 addresses, example.com).
"""

import copy
import json

TS = "2026-12-12T15:04:05.123456Z"


def audit_event(verb="get", resource="pods", namespace="default", name="web-1", subresource=None, api_group="",
                user="alice@example.com", groups=("system:authenticated",), src="203.0.113.10", code=200,
                decision="allow", body=None, stage="ResponseComplete", impersonate=None,
                user_agent="kubectl/v1.30.2 (linux/amd64) kubernetes/39683505"):
    """An audit.k8s.io/v1 Event as the API server writes it (field order as in the Go struct)."""
    path = "/api/v1" if not api_group else "/apis/{}/v1".format(api_group)
    uri = path + ("/namespaces/" + namespace if namespace else "") + "/" + resource + ("/" + name if name else "")
    if subresource:
        uri += "/" + subresource
    ev = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "RequestResponse" if body else "Metadata",
        "auditID": "4f1c2a8e-6c1d-4d58-9a5e-0c7b0b1f2e3d",
        "stage": stage,
        "requestURI": uri,
        "verb": verb,
        "user": {"username": user, "groups": list(groups)},
        "sourceIPs": [src],
        "userAgent": user_agent,
        "objectRef": {"resource": resource, "apiVersion": "v1"},
        "responseStatus": {"metadata": {}, "code": code},
        "requestReceivedTimestamp": TS,
        "stageTimestamp": "2026-12-12T15:04:05.223456Z",
        "annotations": {"authorization.k8s.io/decision": decision,
                        "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding \"admins\""},
    }
    if impersonate:
        ev["impersonatedUser"] = {"username": impersonate}
    if namespace:
        ev["objectRef"]["namespace"] = namespace
    if name:
        ev["objectRef"]["name"] = name
    if api_group:
        ev["objectRef"]["apiGroup"] = api_group
    if subresource:
        ev["objectRef"]["subresource"] = subresource
    if code >= 400:
        ev["responseStatus"].update({"status": "Failure", "reason": "Forbidden" if code == 403 else "Unauthorized"})
    if body is not None:
        ev["requestObject"] = body
        # requestObject comes before the timestamps in real events
        order = ["kind", "apiVersion", "level", "auditID", "stage", "requestURI", "verb", "user", "impersonatedUser",
                 "sourceIPs", "userAgent", "objectRef", "responseStatus", "requestObject", "requestReceivedTimestamp",
                 "stageTimestamp", "annotations"]
        ev = {k: ev[k] for k in order if k in ev}
    return ev


def compact(obj):
    return json.dumps(obj, separators=(",", ":"))


# ---------------------------------------------------------------- platform wrappers
# Each returns (sourcetype, source, host, _raw, indexed_fields) as the collecting add-on writes them.

def self_managed(ev, cluster="onprem-prod"):
    return ("kube:apiserver:audit", "/var/log/kubernetes/audit/audit.log", "cp-1.example.com", compact(ev),
            {"k8s.cluster.name": cluster})


def eks(ev, cluster="eks-prod"):
    return ("aws:cloudwatchlogs", "us-east-1:/aws/eks/{}/cluster:kube-apiserver-audit-0a1b2c3d4e5f60718293a4b5c6d7e8f9"
            .format(cluster), "hf-1.example.com", compact(ev), {})


def aks(ev, cluster="AKS-PROD-01", body_wrapper=True, category="kube-audit-admin"):
    record = {
        "operationName": "Microsoft.ContainerService/managedClusters/diagnosticLogs/Read",
        "category": category,
        "ccpNamespace": "65f2c1a0d4b3e60001a2b3c4",
        "resourceId": ("/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000/RESOURCEGROUPS/RG-PROD/PROVIDERS/"
                       "MICROSOFT.CONTAINERSERVICE/MANAGEDCLUSTERS/" + cluster),
        "properties": {"log": compact(ev), "stream": "stdout", "pod": "kube-apiserver-57b5944b45-94w49"},
        "time": TS,
        "Cloud": "AzureCloud",
        "Environment": "prod",
    }
    raw = {"body": record, "x-opt-sequence-number": 1093, "x-opt-enqueued-time": 1765551845123} if body_wrapper else record
    return ("mscs:azure:eventhub", "eventhub://ehns-prod.servicebus.windows.net/insights-logs-kube-audit-admin;",
            "hf-1.example.com", json.dumps(raw), {})


GKE_GROUP = {"": "core", "rbac.authorization.k8s.io": "authorization.rbac", "apps": "apps", "batch": "batch",
             "certificates.k8s.io": "certificates", "admissionregistration.k8s.io": "admissionregistration"}
GRPC = {403: 7, 401: 16, 404: 5, 409: 6, 400: 3}


def to_gke_entry(ev, cluster="gke-prod"):
    """The Cloud Audit Logs LogEntry GKE writes for the same request."""
    ref = ev["objectRef"]
    group = ref.get("apiGroup", "")
    rn = (group or "core") + "/v1/"
    if ref.get("namespace"):
        rn += "namespaces/" + ref["namespace"] + "/"
    rn += ref["resource"]
    if ref.get("name"):
        rn += "/" + ref["name"]
    if ref.get("subresource"):
        rn += "/" + ref["subresource"]
    method = "io.k8s.{}.v1.{}{}.{}".format(GKE_GROUP.get(group, group), ref["resource"],
                                          "." + ref["subresource"] if ref.get("subresource") else "", ev["verb"])
    code = ev["responseStatus"]["code"]
    granted = ev["annotations"]["authorization.k8s.io/decision"] == "allow"
    payload = {
        "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
        "authenticationInfo": {"principalEmail": ev["user"]["username"]},
        "authorizationInfo": [{"granted": granted, "permission": method.rsplit(".", 1)[0] + "." + ev["verb"],
                               "resource": rn}],
        "methodName": method,
        "requestMetadata": {"callerIp": ev["sourceIPs"][0], "callerSuppliedUserAgent": ev["userAgent"]},
        "resourceName": rn,
        "serviceName": "k8s.io",
        "status": {"code": GRPC[code], "message": "denied"} if code in GRPC else {},
    }
    if "requestObject" in ev:
        payload["request"] = ev["requestObject"]
    payload = dict(sorted(payload.items()))  # exported entries list fields alphabetically: request before serviceName
    return {
        "protoPayload": payload,
        "insertId": "5b2e7f0c-4c1a-4f0e-9d2b-7a6c5e4d3b2a",
        "resource": {"type": "k8s_cluster", "labels": {"cluster_name": cluster, "location": "us-central1",
                                                       "project_id": "demo-project-123"}},
        "timestamp": "2026-12-12T15:04:05.123456789Z",
        "severity": "NOTICE",
        "logName": "projects/demo-project-123/logs/cloudaudit.googleapis.com%2Factivity",
        "receiveTimestamp": "2026-12-12T15:04:06.000000000Z",
    }


def gke(ev, cluster="gke-prod", pubsub_wrapper=True):
    entry = to_gke_entry(ev, cluster)
    raw = {"publish_time": 1765551846.0, "data": entry, "attributes": {"logging.googleapis.com/timestamp": TS}} \
        if pubsub_wrapper else entry
    return ("google:gcp:pubsub:message", "projects/demo-project-123/subscriptions/splunk-gke-audit",
            "hf-1.example.com", json.dumps(raw), {})


PLATFORMS = {"self_managed": self_managed, "eks": eks, "aks": aks, "aks_no_body": lambda e: aks(e, body_wrapper=False),
             "gke": gke, "gke_dataflow": lambda e: gke(e, pubsub_wrapper=False)}


# ---------------------------------------------------------------- request bodies

def pod_spec(privileged=False, host_network=False, host_path=None, kind="Pod"):
    container = {"name": "app", "image": "registry.example.com/app:1.4.2"}
    if privileged:
        container["securityContext"] = {"privileged": True}
    spec = {"containers": [container]}
    if host_network:
        spec["hostNetwork"] = True
    if host_path:
        spec["volumes"] = [{"name": "host", "hostPath": {"path": host_path, "type": ""}}]
        container["volumeMounts"] = [{"name": "host", "mountPath": "/host"}]
    if kind == "Pod":
        return {"kind": "Pod", "apiVersion": "v1", "metadata": {"name": "web-1"}, "spec": spec}
    return {"kind": kind, "apiVersion": "apps/v1", "metadata": {"name": "web"},
            "spec": {"selector": {"matchLabels": {"app": "web"}}, "template": {"spec": spec}}}


def binding(role="view", kind="ClusterRoleBinding"):
    return {"kind": kind, "apiVersion": "rbac.authorization.k8s.io/v1", "metadata": {"name": "grant"},
            "subjects": [{"kind": "User", "name": "mallory@example.com"}],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role}}


def role(rules):
    return {"kind": "ClusterRole", "apiVersion": "rbac.authorization.k8s.io/v1", "metadata": {"name": "r"},
            "rules": rules}


def service(svc_type):
    return {"kind": "Service", "apiVersion": "v1", "metadata": {"name": "web"},
            "spec": {"type": svc_type, "ports": [{"port": 80}]}}


def variant(ev, **changes):
    out = copy.deepcopy(ev)
    out.update(changes)
    return out
