Audit Insights Add-on for Kubernetes
====================================
Author:  Gaurav Malik
Version: 1.0.0
License: Apache License 2.0 (see LICENSES/LICENSE.txt)

Kubernetes API server audit logs from every platform, searched the same way.

  Self-managed (kubeadm, OpenShift, Rancher, k3s)  sourcetype kube:apiserver:audit
  Amazon EKS   (CloudWatch Logs, via the AWS add-on or Firehose)
  Azure AKS    (diagnostic settings to Event Hub, via the Microsoft Cloud
               Services add-on 4.3.3+)
  Google GKE   (Cloud Audit Logs to Pub/Sub, via the Google Cloud add-on or
               Dataflow)                       sourcetype kube:apiserver:audit:gke

At index time, Kubernetes audit events arriving through the AWS, Microsoft
Cloud Services and Google Cloud add-ons get this add-on's sourcetypes, and the
AKS and Pub/Sub wrappers are removed. Nothing else in those sourcetypes is
changed. At search time every platform gets the same fields: k8s_cluster,
k8s_platform, verb, k8s_resource, k8s_subresource, k8s_namespace, k8s_name,
user, k8s_user_type (human, service_account, system, anonymous), src,
http_user_agent, k8s_code, k8s_decision, object_path and more.

CIM: changes map to Change, secret reads to Data Access.

Dashboards
  Overview, Detections, Who Changed What, Object Timeline, Access (secrets,
  exec and port forward, denied and anonymous requests), RBAC and Identity,
  Risky Workloads, Rules and Tuning, Setup and Data.

Detections (25 per-request rules + 2 behaviour rules, MITRE ATT&CK mapped)
  Exec, attach and port forward into pods; nodes/proxy; secrets read by people
  or listed cluster-wide; secret sweeps; privileged containers, host
  namespaces and hostPath mounts; cluster-admin grants, wildcard roles and
  binding changes; EKS aws-auth changes; anonymous access; token requests;
  CSR approvals; admission webhook changes; deleted events; impersonation;
  denied-request bursts. Scores add up per user, with a wildcard allowlist.

Installation
  Install on search heads AND where the data is parsed: the heavy forwarders
  or inputs data manager running the cloud inputs, and the indexers (Splunk
  Cloud installs it everywhere). Set the k8sai_index macro to your indexes.
  See Setup and Data for each platform. Events indexed before installation
  keep their original sourcetype.

  Splunk Security Content: set ESCU's kube_audit macro to
  sourcetype="kube:apiserver:audit" and its Kubernetes detections work on
  self-managed, EKS and AKS clusters.

  Two scheduled searches are disabled at install: an alert for high-scoring
  users, and a feed into the Behavioural Hunting Toolkit's Hunting Leads.

No inputs, no Python, no JavaScript.

Support
  Community supported: https://github.com/gmalik1342/splunk-addons/issues

Release notes
  1.0.0  First release.
