# Audit Insights Add-on for Kubernetes (TA-kubernetes-audit-insights)

Free add-on that normalises Kubernetes API server audit logs from self-managed clusters, Amazon EKS, Azure AKS and
Google GKE into one set of fields, maps them to the CIM, and adds dashboards and 27 scored detections.
See [docs/Audit-Insights-Kubernetes.md](../docs/Audit-Insights-Kubernetes.md) and `package/README.txt`.

```
rules/detections.json      per-request detection rules (+ behaviour rules) with scores and ATT&CK IDs
tools/generate.py          builds props.conf search-time fields, k8sai_score_event and k8sai_rules.csv
tools/static_props.conf    index-time routing of EKS / AKS / GKE audit events (hand-written)
tools/static_macros.conf   hand-written macros (events, findings, ranking, behaviour detections, filters)
tools/make_icons.py        draws the icons
tests/spl_eval.py          small SPL eval interpreter: the tests run the generated props and conditions
tests/pipeline.py          applies package props.conf + transforms.conf to sample events
tests/samples.py           sample events in each platform's public format
build.sh                   generated files current → tests → package → AppInspect (cloud)
```
