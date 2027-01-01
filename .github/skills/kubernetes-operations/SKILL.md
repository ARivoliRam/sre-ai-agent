---
name: kubernetes-operations
description: Perform read-only pod and rollout triage and explain how k8sengine reports Kubernetes workload health.
---
# Trace workload health

Confirm the intended context, namespace and time window. With authorized cluster access use scoped reads such as the following, substituting the actual resource names.

```sh
kubectl config current-context
kubectl -n "$namespace" get pods -o wide
kubectl -n "$namespace" get events --field-selector "involvedObject.name=$pod" --sort-by=.metadata.creationTimestamp
kubectl -n "$namespace" logs "$pod" -c "$container" --previous --tail=80
```

Use previous logs only for a restarted container. Redact sensitive output. Follow owner references through the ReplicaSet to the Deployment when present. Compare desired and available replicas, rollout revision, readiness, last termination reason and recent events. Distinguish observed symptoms from possible causes.

Compare those observations with `build_pod_incident`, `infer_workload_name`, `reason_signature` and `make_incident_key` in `src/k8sengine/app.py`. Check namespace selection, pod age and polling times. Inspect INCIDENT_ENGINE_URL and STRANDS_INTEGRATION_ENABLED separately when tracing duplicate reports.

Keep Ask AI and browser k9s read-only. For a requested change identify the owning manifest or chart and describe the expected recovery signal. Keep operational writes outside triage.
