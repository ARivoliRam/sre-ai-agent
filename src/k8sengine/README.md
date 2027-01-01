# k8sengine

## Quick Summary

k8sengine is a lightweight, **LLM-free** pod-health detector that:

- Polls the Kubernetes API every `POLL_INTERVAL_SECONDS` (default 30s) across all watched namespaces
- Flags pods that are crashing, pending, restarting excessively, or (optionally) silently logging errors while `Running`
- De-duplicates locally via an in-memory fingerprint + TTL before emitting anything
- Forwards incident payloads to the Strands SRE Agent's `/analyze`, periodic heartbeats, and full active-issue snapshots to `/issues/review`
- Has no HTTP server, no database, and makes no AI/Bedrock calls of its own — it's a stateless Python polling loop

## Who I Am / What I Watch

Single-replica Deployment (the chart's `k8sengine` subchart), running `app.py` baked into the `k8sengine` image. Every `POLL_INTERVAL_SECONDS` it:

1. Lists pods (cluster-wide by default, `WATCH_ALL_NAMESPACES=true`) via the in-cluster Kubernetes API, re-reading the projected service-account token from disk on every call (see Troubleshooting)
2. Excludes anything matching `IGNORE_LABEL_SELECTOR` (default `sre-agent.io/ignore!=true`) server-side, so ad-hoc/debug pods never become fake incidents
3. Evaluates each pod against the detection rules below
4. Sends anything at/above `INCIDENT_MIN_SEVERITY` (default `warning`) to Strands, subject to local dedupe + rate limiting

## Detection logic (what makes an "incident")

| Condition | Severity |
|---|---|
| `phase == Failed`, or a waiting/terminated reason in `CrashLoopBackOff`, `ImagePullBackOff`, `ErrImagePull`, `CreateContainerConfigError`, `CreateContainerError`, `OOMKilled` | critical |
| `restart_count >= 5` | critical |
| `phase == Pending` with a waiting reason | warning |
| `restart_count >= 2` | warning |
| `phase` not in `{Running, Succeeded}` | warning |
| Waiting reason `ContainerCreating`/`Pending` | warning |

**Startup grace** (`PENDING_GRACE_SECONDS`, default `180`): a pod that is `Pending` - or `Running` with only `PodInitializing`/`ContainerCreating`/`Pending` waiting reasons - is not reported until it is older than the grace (measured from `metadata.creationTimestamp`). Slow-but-normal starts (init containers, image pulls, KEDA scale-outs) stay silent, a pod that is genuinely stuck is reported once it outlasts the grace, and critical reasons (`ImagePullBackOff`, `CrashLoopBackOff`, ...) are never delayed. `0` reports on the first poll. Size it above the slowest normal start-to-Running time of the workloads you watch (readiness time does not matter, k8sengine only looks at pod phase and waiting reasons).

**Proactive log scanning** (`LOG_ERROR_SCAN_ENABLED`, default `false`): independent of the phase/restart rules above, k8sengine can tail a pod's console logs (`LOG_ERROR_SCAN_TAIL_LINES`, default 200) and scan for error patterns even on a healthy `Running` pod. It first tries to parse each line as Serilog/CLEF-style structured JSON (`@l`/`level`/`Level`/`severity`/`levelname` field) so a JSON log's *level* decides severity instead of keyword-matching the raw line, falling back to regex matching (`LOG_ERROR_WARNING_PATTERNS`, `LOG_ERROR_CRITICAL_PATTERNS`) with `LOG_ERROR_EXCLUDE_PATTERNS` checked first to skip known-benign lines. Scope it with `LOG_ERROR_SCAN_NAMESPACES`/`LOG_ERROR_SCAN_WORKLOADS` (both default to "all") since tailing 200 lines per pod cluster-wide is expensive.

## Incident key & the cross-service contract (read before touching hashing logic)

k8sengine computes `incident_key = md5(f"{namespace}:{workload}:{reason_signature}")[:16]` — **this must exactly match** the key strands-agent's `IncidentMemoryManager` computes for the same pod, because `/issues/review` correlates k8sengine's currently-observed keys against strands-agent's stored keys to decide what auto-resolves.

`reason_signature(phase, reasons, severity)` is deliberately based on **phase + sorted waiting/terminated reasons only** — never `summary` or `restart_count`, both of which change on every single poll for a crash-looping pod. An earlier version keyed on those and caused a real bug: k8sengine's self-computed key never matched strands-agent's stored key, so `/issues/review` always concluded the still-crashing pod was "no longer observed" and reset `first_seen`, defeating deduplication entirely. **If you change this function, the equivalent logic in `src/strands-agent/app.py`'s `IncidentMemoryManager._reason_signature` must change identically.**

Separately, `fingerprint` (`phase:reasons:restart_count[:log-signature]`) is a **local-only** dedupe key (never sent to strands-agent) used for `INCIDENT_DEDUPE_TTL_SECONDS` (default 300s) suppression and the stale-cache sweep — don't confuse it with `incident_key`.

## Loop cadence

| Interval | Env var | Default | Action |
|---|---|---|---|
| Poll | `POLL_INTERVAL_SECONDS` | 30s | Scan pods, build incidents, emit new/escalated ones to `POST /analyze` |
| Heartbeat | `HEARTBEAT_INTERVAL_SECONDS` | 300s | `POST /analyze` with a synthetic `severity=info` "k8sengine heartbeat" incident (pod count, Prometheus URL, incidents emitted this loop) |
| Review | `REVIEW_INTERVAL_SECONDS` | 300s (`k8sengine.config.reviewIntervalSeconds`) | `POST /issues/review` with every currently-active incident_key — drives strands-agent's deterministic auto-resolve |
| Stale fingerprint sweep | — | `max(dedupe_ttl * 3, 900s)` | Drops old entries from the in-memory dedupe cache so it doesn't grow unbounded |

`INCIDENT_RATE_LIMIT_PER_DAY` (default `0`/unlimited) caps incidents emitted per workload per UTC day, independent of the TTL dedupe above.

## Enrichment attached to each incident

- Last 8 Kubernetes events for the pod (`involvedObject.kind=Pod,name=<pod>`)
- Prometheus queries, only if `PROMETHEUS_URL` is set: 5-minute CPU rate, memory working set, total restarts
- Last 40 lines of pod console logs (`ENABLE_LOG_CONTEXT_ON_INCIDENT`, default `true`), or up to `LOG_ERROR_SCAN_TAIL_LINES` if log scanning matched something

## Configuration

All env vars come from the `k8sengine-config` ConfigMap, which the chart's `k8sengine` subchart renders from its `config` values (`k8sengine.config.*` in the chart values):

| Chart value (`k8sengine.config.`) | Env var | Default |
|---|---|---|
| `pollIntervalSeconds` | `POLL_INTERVAL_SECONDS` | `30` |
| `pendingGraceSeconds` | `PENDING_GRACE_SECONDS` | `180` |
| `crashLoopGraceSeconds` | `CRASH_LOOP_GRACE_SECONDS` | `120` |
| `incidentMinSeverity` | `INCIDENT_MIN_SEVERITY` | `warning` |
| `watchAllNamespaces` | `WATCH_ALL_NAMESPACES` | `true` |
| `ignoreLabelSelector` | `IGNORE_LABEL_SELECTOR` | `sre-agent.io/ignore!=true` |
| `prometheusUrl` | `PROMETHEUS_URL` | in-cluster kube-prometheus-stack |
| `enableLogContextOnIncident` | `ENABLE_LOG_CONTEXT_ON_INCIDENT` | `true` |
| `logErrorScanEnabled` | `LOG_ERROR_SCAN_ENABLED` | `false` |
| `logErrorScanTailLines` | `LOG_ERROR_SCAN_TAIL_LINES` | `200` |
| `logErrorScanNamespaces` | `LOG_ERROR_SCAN_NAMESPACES` | *(empty = all)* |
| `logErrorScanWorkloads` | `LOG_ERROR_SCAN_WORKLOADS` | *(empty = all)* |
| `logErrorWarningPatterns` | `LOG_ERROR_WARNING_PATTERNS` | `ERROR,Exception,Traceback,Unhandled exception,Error:` |
| `logErrorCriticalPatterns` | `LOG_ERROR_CRITICAL_PATTERNS` | `FATAL,panic:,OutOfMemoryError,Segmentation fault` |
| `logErrorExcludePatterns` | `LOG_ERROR_EXCLUDE_PATTERNS` | *(empty = none)* |
| `incidentRateLimitPerDay` | `INCIDENT_RATE_LIMIT_PER_DAY` | `0` (unlimited) |
| `reviewIntervalSeconds` | `REVIEW_INTERVAL_SECONDS` | `300` |
| `strandsIntegrationEnabled` | `STRANDS_INTEGRATION_ENABLED` | `true`; forced `false` while the incident engine is active (k8sengine then only posts to the engine, `/v1/k8sengine` and `/v1/k8sengine/active`) |
| *(`global.clusterName`)* | `CLUSTER_NAME` | required by the chart |
| *(release namespace)* | `POD_NAMESPACE` | the namespace the chart is installed into |
| *(computed by the chart)* | `STRANDS_RUNTIME_URL`, `STRANDS_REVIEW_URL` | `http://strands-agent.<namespace>.svc.cluster.local:8080/analyze` and `/issues/review` |
| *(computed by the chart)* | `INCIDENT_ENGINE_URL` | `http://incident-engine.<namespace>.svc.cluster.local:8080`, only when the engine is enabled |

**Not wired to the chart** (code-level fallback only): `INCIDENT_DEDUPE_TTL_SECONDS` (default `300`) and `HEARTBEAT_INTERVAL_SECONDS` (default `300`). Changing them means editing `app.py`'s default or adding a chart value and ConfigMap key.

## RBAC & IAM

- **ClusterRole** (chart `k8sengine` subchart, `templates/rbac.yaml`; read-only, cluster-wide): `get/list/watch` on `pods`, `pods/log`, `nodes`, `events`, `namespaces`, `nodes/metrics`, `pods/status`, plus `deployments`/`daemonsets`/`statefulsets`/`replicasets` (apps) and `jobs`/`cronjobs` (batch). No write verbs anywhere.
- **No AWS access is needed.** `app.py` doesn't call any AWS API (no `boto3` import); metrics enrichment is Prometheus-only.
- No Service, Ingress, or exposed port — k8sengine only makes outbound calls (Kubernetes API, Prometheus, strands-agent).

## Deployment

`app.py` is baked into the `k8sengine` image and deployed by the `sre-agent` Helm chart (`terraform/modules/sre-agent/chart`); a `k8sengine-config` change rolls the pod through the chart's config checksum. The four first-party images (`strands-sre-agent`, `strands-ui`, `k8sengine`, `incident-engine`) share one tag - the product version - which is why `tools/build-images.sh` builds them together. Releasing and rolling out a version is described in the repository README.

```bash
tools/build-images.sh --push                      # dev build, tag <VERSION>-dev.<sha>, to the current AWS account's ECR
kubectl -n sre-agent rollout status deployment/k8sengine --timeout=60s
```

Resources: single replica, requests `100m` CPU / `256Mi` memory, limits `500m` CPU / `512Mi` memory — no autoscaling, this is a lightweight poller, not a request-serving workload.

## Troubleshooting

```bash
# tail the loop's structured JSON log lines
kubectl -n sre-agent logs deploy/k8sengine -f
```

Log line types to grep for: `incident_sent`, `incident_skipped` (Strands integration disabled or URL missing), `incident_rate_limited`, `review_sent`, `heartbeat sent: status=...`, `collector loop failed: ...` (a caught exception — the loop keeps running).

**Known limitations:**

- `get_pod_logs()` doesn't pass a `container` query param to the Kubernetes API — silently returns empty logs for multi-container pods unless there's exactly one container.
- A pod matching `IGNORE_LABEL_SELECTOR` is invisible to k8sengine entirely (not even counted in `pods_scanned`) — always label throwaway debug pods `sre-agent.io/ignore: "true"`.
- The service-account token is re-read from disk on every API call specifically because kubelet rotates the projected token file in place; caching it once at startup would silently 401 forever after rotation until the pod restarts.

## See Also

- [Strands Agent README](../strands-agent/README.md) — the incident lifecycle (create/update/suppress/resolve) k8sengine's payloads feed into
- [Strands Agent DESIGN.md](../strands-agent/DESIGN.md) — full architecture and request/data flow
- [sre-agent skill](../../.github/skills/sre-agent/SKILL.md) — combined k8sengine + strands-agent operational guide
- [Chart README](../../terraform/modules/sre-agent/chart/README.md) — deployment and prerequisites
