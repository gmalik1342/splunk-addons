# Audit Insights Add-on for Kubernetes

Free, knowledge-only add-on (`TA-kubernetes-audit-insights`): Kubernetes API server audit logs from every platform,
normalised to one set of fields, mapped to the CIM, with dashboards and scored detections.

## How each platform arrives

| Platform | Turn on | Collect with | Sourcetype after install |
|---|---|---|---|
| Self-managed (kubeadm, OpenShift, Rancher, k3s) | `--audit-policy-file`, `--audit-log-path` | OTel Collector, UF or HEC with sourcetype `kube:apiserver:audit` | `kube:apiserver:audit` |
| Amazon EKS | Control plane logging: audit | Splunk Add-on for AWS (CloudWatch Logs) or Firehose with message extraction | `kube:apiserver:audit` |
| Azure AKS | Diagnostic setting `kube-audit-admin` (or `kube-audit`) to Event Hub | Splunk Add-on for Microsoft Cloud Services 4.3.3+ | `kube:apiserver:audit` (source `azure:aks:<cluster>`) |
| Google GKE | Log sink `protoPayload.serviceName="k8s.io"` to Pub/Sub | Splunk Add-on for Google Cloud Platform or Dataflow | `kube:apiserver:audit:gke` |

Index-time transforms (classes `TRANSFORMS-zz_k8s_audit` on `aws:cloudwatchlogs`, `aws:firehose:json`,
`mscs:azure:eventhub` and `google:gcp:pubsub:*`) re-sourcetype only Kubernetes audit events and unwrap the AKS record
and the Pub/Sub message. Install on search heads and on the parsing tier (heavy forwarders / IDM / indexers).

## Fields

`k8s_platform`, `k8s_cluster`, `k8s_stage`, `verb`, `k8s_resource`, `k8s_subresource`, `k8s_namespace`, `k8s_name`,
`k8s_api_group`, `user`, `user_groups`, `impersonated_user`, `k8s_user_type` (human, service_account, system,
anonymous), `src`, `http_user_agent`, `k8s_code`, `k8s_reason`, `k8s_decision`, `request_uri`, `audit_id`, plus CIM
`action`, `status`, `object`, `object_category`, `object_path`, `object_id`, `dest`, `command`, `result`, `app`,
`vendor_product`, `change_type`. All are computed from `_raw` with `json_extract`, so they work on large events.
GKE's gRPC status codes map to HTTP codes (7 → 403, 16 → 401, 5 → 404).

CIM: Change (create/update/patch/delete) and Data Access (secret reads).
ESCU: set its `kube_audit` macro to `sourcetype="kube:apiserver:audit"` to run Splunk's Kubernetes detections on
self-managed, EKS and AKS clusters.

## Detections

25 per-request rules in `rules/detections.json` (exec/attach/port-forward, nodes/proxy, secret reads and cluster-wide
listing, privileged containers, host namespaces, hostPath and sensitive host paths, cluster-admin grants, wildcard roles,
binding changes, EKS aws-auth, anonymous access, token requests, CSR approvals, admission webhooks, deleted events,
impersonation, kube-system workloads, DaemonSets, CronJobs, exposed services) and 2 behaviour rules (denied bursts,
secret sweeps). Scores add up per user and cluster. Allowlist: `k8sai_allowlist` (rule_id, cluster, user, namespace).

## Testing

The tests apply the package's own props.conf and transforms.conf to sample events in each platform's public format,
using a small SPL eval interpreter (`tests/spl_eval.py`), so the generated calculated fields, index-time unwrapping and
detection conditions are exercised, not a copy of them. Not yet verified on live clusters.

## Release notes

* **1.0.0** – First release.
