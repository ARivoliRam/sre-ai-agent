# Incident Engine

The incident engine owns the **incident lifecycle** of the SRE agent: it turns raw health signals into deduplicated incidents, decides
when an incident is real, when it deserves an Azure DevOps (ADO) ticket, and when it is over. It is deterministic and contains no LLM.
The only model call it triggers is a root-cause request to `strands-agent` (`POST /investigate`), made through an outbox so a slow or
failing model never blocks lifecycle decisions.

```mermaid
flowchart LR
    K[k8sengine<br/>pod health] -->|POST /v1/k8sengine| E
    A[Alertmanager<br/>webhook v4] -->|POST /v1/alertmanager| E
    S[Any source<br/>POST /v1/signals] --> E
    E[incident-engine<br/>correlate, state machine, policy]
    E <--> P[(PostgreSQL)]
    E -->|outbox: ado_*| ADO[Azure DevOps<br/>bug per incident]
    E -->|outbox: investigate| ST[strands-agent<br/>POST /investigate]
    ST -->|root causes| E
    UI[Ask AI / strands-agent] -->|GET /v1/incidents| E
```

| Concern | Where it is decided |
| --- | --- |
| Which signals belong to one incident | fingerprint and routing, [engine/events.py](engine/events.py), [engine/core.py](engine/core.py) |
| When an incident is confirmed, ticketed, resolved, closed | state machine, [engine/states.py](engine/states.py), timers in [engine/core.py](engine/core.py) |
| Which failures share a cause (node) and get one ticket | group pass, [engine/core.py](engine/core.py), `grouping` in the policy |
| Timings, severities, per-workload overrides | [policy/default.yaml](policy/default.yaml) |
| Delivery to ADO and strands, retries | outbox, [engine/outbox.py](engine/outbox.py) |
| Secret and PII scrubbing, volatile-token normalisation | [engine/redact.py](engine/redact.py) |

## How a signal becomes an incident

1. **Normalise.** [engine/sources.py](engine/sources.py) maps a k8sengine incident or an Alertmanager alert to one `Event`
   (source, cluster, namespace, workload, pod, failure family, severity). Summaries and error text are redacted for secrets and PII,
   and the error template is normalised (ids, timestamps, numbers, pod suffixes replaced by placeholders) before anything is stored,
   hashed or sent to a model.
2. **Deduplicate.** `(source, source_id)` is processed once however often it is delivered.
3. **Fingerprint.** `environment + cluster + namespace + workload + failure family + dependency + error template`. A generic symptom
   (for example `unhealthy`) joins a live incident of the same workload instead of opening a second one.
4. **Track sources.** Each incident keeps the set of emitters that still report it unhealthy (`active_sources`). It only recovers
   when **all** of them are healthy, so one replica recovering does not close an incident another still reports. A source that goes
   silent for longer than its staleness limit counts as recovered.
5. **Evaluate on a timer.** Every `evaluation_interval_seconds` (30) due incidents are claimed and moved through the state machine.
   Several replicas can run against one database: correlation takes a per-fingerprint advisory lock and due incidents and outbox
   rows are claimed with `FOR UPDATE SKIP LOCKED`.

Failure families come from the pod state for k8sengine (`oom`, `image_or_config`, `crashloop`, `scheduling`, `restarts`, `log_error`,
`unhealthy`) and from the alert name for Alertmanager (`PodOOMKilled`, `PodCrashLooping`, `PodStuckInPending` and `HighPodRestartRate`
map to the same families, anything else becomes `alert:<lowercase name>`). Generic symptoms (`crashloop`, `restarts`, `unhealthy`,
`alert:podnotready`, ...) join a live incident of the same workload, so a crash loop seen by k8sengine and by an alert is one incident
and one ticket. Incident ids look like `INC-YYYYMMDD-XXXXXXXX`.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> OBSERVED: first unhealthy signal
    OBSERVED --> CANDIDATE: confirm_seconds and min_observations
    OBSERVED --> TRANSIENT_RESOLVED: all sources healthy before confirmation
    TRANSIENT_RESOLVED --> OBSERVED: returns within same_episode_seconds (flap)
    CANDIDATE --> ACTIVE: ticket threshold reached, ticket requested
    CANDIDATE --> VERIFYING: all sources healthy
    ACTIVE --> VERIFYING: all sources healthy
    VERIFYING --> RESOLVED: healthy for stability_seconds, ticket resolved
    VERIFYING --> ACTIVE: relapse (ticketed)
    VERIFYING --> CANDIDATE: relapse (not ticketed)
    RESOLVED --> ACTIVE: relapse inside reopen_window_seconds, ticket reopened
    RESOLVED --> CLOSED: reopen window elapsed
    CLOSED --> [*]
```

`MITIGATING` and `SUPPRESSED_MAINTENANCE` are defined in the transition table but no code path enters them yet. Only the
transitions in [engine/states.py](engine/states.py) are legal; anything else raises `InvalidTransition`.

Notes:

- A relapse after `CLOSED`, or after `RESOLVED` once the reopen window has passed, starts a **new episode** (new id, linked to the
  previous one as `recurrence_of`, with the earlier ticket added as a related item).
- The Nth episode of one fingerprint inside `repeat_window_seconds` is **promoted**: it is ticketed regardless of severity
  (`promote_repeat_count`).
- While `ACTIVE`, a heartbeat comment is added to the ticket every `heartbeat_seconds`, and a rise in severity adds a comment.
- If someone closes the ticket in ADO, the reconciler notices and the engine stops updating it (and notices a manual reopen).

## Shared-node groups

When a node has a problem, every workload on it fails at about the same time. Without grouping each one would open its own ticket.
A group pass (`Engine.evaluate_groups`, run by the timer loop before the evaluation pass) links such failures under one **parent
incident**, failure family `node_disruption`, workload `node/<node>`, titled "Suspected node disruption". Shared placement suggests a
cause, it does not prove one: the parent is a hypothesis and says so.

| Decision | Default (`grouping.node` in the policy) |
| --- | --- |
| Threshold | at least `min_workloads` (3) distinct workloads in `min_namespaces` (2) or more namespaces, unhealthy on the same node |
| Time window | their failures started within `window_seconds` (300) of each other, and all are still reported unhealthy when grouped |
| Direct node evidence | a live `NodeNotReady`, `NodeMemoryPressure`, `NodeDiskPressure` or `NodePIDPressure` incident that started within the window of the failures, plus `evidence_min_workloads` (2) affected workloads |
| Tickets | one ticket for the parent; a child waits for it instead of opening its own |
| Children that already have a ticket | linked to the parent's ticket (`ado_group_link`: a related link and a "Grouped under" comment); their state is not changed |
| Late failures | a workload that starts failing on the node while the group is open joins it; ones that started before the window do not |
| Severity override | a child at or above `ticket_override_severity` (critical) keeps its own ticket; `null` turns this off. Node evidence never does, the parent ticket is its ticket |
| Release | the group ends when fewer than `keep_min_workloads` (2) of its workloads are unhealthy and no node evidence is live (the node counts as recovered). A child still unhealthy `release_after_seconds` (600) later gets the normal ticket policy back |

The parent is a normal incident: it is created promoted (no confirmation delay), follows the usual states, heartbeats, `stability_seconds`
and reopen window, and takes the highest severity of its children. Children keep their own lifecycle and their own recovery check; the
parent resolving does not resolve them, and they do not wait for it. A child's group is `group_id` on the incident and a
`shared_node` row in `incident_link` (parent to child). A child belongs to at most one group. Manual ticket requests are not held back.

The node comes from k8sengine (`signals.node`) and from the `node` label of Alertmanager alerts; node-scoped alerts use workload
`node/<node>`. The identity is cluster plus node name: neither source reports the node UID today, so a reused node name is only
separated by the time window and the still-unhealthy requirement. `grouping.node` is off when the section is missing from a policy
file; set `enabled: false` to switch it off. In `shadow` mode the same decisions are made and only the parent's ticket appears as a
`shadow` outbox row.

## Policy

[policy/default.yaml](policy/default.yaml) is versioned by content hash (`policy_version` in `/readyz` and on every incident). The chart
mounts the operator's policy over this file. Timings per engine severity class:

| | SEV2 (critical) | SEV3 (warning) | SEV4 (info) |
| --- | --- | --- | --- |
| `confirm_seconds` | 120 | 300 | 600 |
| `ticket_after_seconds` | 180 | 600 | none, only repeated patterns get a ticket |
| `min_observations` | 2 | 2 | 2 |
| `heartbeat_seconds` | 900 | 1800 | none |

Other defaults: `same_episode_seconds` 600, `stability_seconds` 1800, `reopen_window_seconds` 3600, `promote_repeat_count` 5 within
`repeat_window_seconds` 86400. Source staleness: k8sengine 900 s (it re-lists every active issue each review pass), Alertmanager 21600 s,
anything else 3600 s.

`overrides` apply per `namespace` / `workload` (glob) and can change `severity_map`, `recurrence` and `investigation`. The shipped
policy demotes Trivy scan jobs (`trivy-system`, `scan-*`, `node-collector*`) to SEV4 so a retried scan never pages anyone by itself.

## Root-cause analysis

When an incident is `CANDIDATE`, `ACTIVE` or `MITIGATING`, the engine enqueues an `investigate` action. The request is repeated only
when the evidence **materially** changes: failure family, error template, severity, or the affected-pod count bucket
(0, 1, 2-3, 4-7, 8+). Pod churn alone does not trigger another model call.

| Limit (policy `investigation`) | Default |
| --- | --- |
| `min_interval_seconds` between analyses of one incident | 900 |
| `max_per_incident` | 5 |
| `reuse_findings_seconds`: a new episode of an analysed fingerprint reuses the earlier findings and its budget | 21600 |

The response must contain `root_causes`; an empty or unparseable answer is retried. Findings are stored on the incident, included in
the ticket description, and added to an existing ticket as a comment. The client waits up to `INVESTIGATE_TIMEOUT_SECONDS` (420)
because strands stops calling tools after about 240 s but still writes its answer.

## Outbox

Side effects are never done inside the state machine. Each is a row in the `outbox` table with an idempotency key, delivered by
background workers in two groups so a slow model call cannot delay ticket updates:

| Group | Actions |
| --- | --- |
| `ado` | `ado_create`, `ado_comment`, `ado_resolve`, `ado_reopen`, `ado_group_link`; rows of one incident are delivered in order |
| `ai` | `investigate` |

`ado_create` first looks the ticket up by its `INC-...` tag, so a retry after an uncertain write does not create a duplicate. Failures
retry with exponential backoff (30 s base, 1800 s cap) up to `OUTBOX_MAX_ATTEMPTS` (8) and then become `dead`; non-retriable errors
go to `dead` immediately. Inspect rows with `GET /v1/outbox?state=failed`.

## Modes

| `ENGINE_MODE` | Behaviour |
| --- | --- |
| `shadow` (default) | Tracks incidents and decides what it **would** do. Actions are recorded in the outbox with state `shadow` and never delivered. Use it to tune the policy against live data. |
| `active` | Actions are `pending` and delivered. On the first start in active mode shadow rows are marked `superseded`, investigation counters are reset, and incidents already `ACTIVE` with a requested ticket get their `ado_create` queued. |

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz` | liveness |
| GET | `/readyz` | database ping, mode and policy version (503 when the database is down) |
| POST | `/v1/signals` | one normalised `Event` from any source |
| POST | `/v1/k8sengine` | a k8sengine incident (`incident_id`, `incident_key`, `namespace`, `workload`, `severity`, `summary`, `signals`) |
| POST | `/v1/k8sengine/active` | k8sengine's full list of active issues (`cluster`, `reviewed_at`, `active_issues[].incident_key`): refreshes those listed, recovers the rest |
| POST | `/v1/alertmanager` | Alertmanager webhook v4; one event per alert, `resolved` alerts are recoveries |
| GET | `/v1/incidents` | list, optional `state` (repeatable) and `limit` (1-500, default 100) |
| GET | `/v1/incidents/{id}` | one incident with its event timeline |
| GET | `/v1/code-changes` | the pull requests the code analyser opened for incidents and those of Renovate, newest first (`limit` 1-100, default 20): `source`, `type`, `app`, the incident, `status`, `pr_url`, repository, branch, runbook, times, `updated_at`, and `changes` and `comments` read from the analyser; Renovate's are read from the analyser (15 s cache) |
| GET | `/v1/tickets?legacy_keys=...` | map of legacy k8sengine keys to ADO tickets |
| POST | `/v1/tickets/request` | open a ticket now (`legacy_key` or `incident_id`) |
| GET | `/v1/outbox` | outbox rows, optional `state`, `limit` (1-1000) |
| GET | `/v1/report` | counts by incident state and outbox state |
| POST | `/v1/admin/adopt` | attach tickets the previous path already created, so no duplicates are opened |
| POST | `/v1/admin/import-legacy` | load closed incidents from the retired SQLite store as `CLOSED` history |
| GET | `/v1/runbooks`, `/v1/runbooks/{name}`, `/v1/runbooks/{name}/history` | the code analyser's runbooks (stored in `runbook`, `runbook_history`), the hard limits and the failure families the engine asks about |
| POST | `/v1/runbooks/validate` | check a runbook document without storing it |
| PUT, DELETE | `/v1/runbooks/{name}` | create, update or delete; needs `Authorization: Bearer $RUNBOOK_WRITE_TOKEN` and `X-Actor`; read-only when the token is not set; a new runbook starts in `dry_run` |

With `SIGNAL_QUEUE_URL` set, signals are published to SQS and consumed by the engine (`queued: true` in the response). Without it
they are processed inline in the request.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ENGINE_MODE` | `shadow` | `shadow` or `active` |
| `CLUSTER_NAME` | `unknown` | default cluster for signals that do not carry one |
| `ENVIRONMENT_NAME` | empty | part of the fingerprint and of ticket titles |
| `POLICY_PATH` | `/app/policy/default.yaml` | policy file |
| `MIGRATIONS_PATH` | `/app/migrations` | SQL migrations applied at start |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE` | port 5432, db `incidents`, `require` | PostgreSQL. Without `DB_HOST` the engine uses an **in-memory store** and loses incidents on restart |
| `PG_POOL_MAX` | 5 | connection pool size |
| `SIGNAL_QUEUE_URL`, `AWS_REGION`, `SQS_WAIT_SECONDS` | empty, `us-east-1`, 10 | optional SQS ingestion |
| `EVAL_BATCH` | 200 | incidents evaluated per timer pass |
| `SIGNAL_RETENTION_DAYS` | 14 | processed signals are purged hourly |
| `ADO_ORG`, `ADO_PROJECT`, `ADO_PAT` | empty | ADO delivery; without them ticket actions are not delivered |
| `ADO_STATE_RESOLVED`, `ADO_STATE_REOPENED`, `ADO_RESOLUTION` | `Done`, `Approved`, `Cannot Reproduce` | states and resolution set by the engine |
| `ADO_COMPLETED_STATES` | `Done,Removed,Closed,Resolved` | states the reconciler treats as manually closed |
| `STRANDS_URL` | empty | base URL of strands-agent; without it no analyses are requested |
| `INVESTIGATE_TIMEOUT_SECONDS` | 420 | client timeout for `/investigate` |
| `OUTBOX_MAX_ATTEMPTS` | 8 | attempts before a row is `dead` |
| `RECONCILE_INTERVAL_SECONDS` | 600 | how often ticket state is read back from ADO |
| `CODE_CHANGE_POLL_SECONDS` | 20 | how often each open pull request is asked whether it was merged or abandoned |

`STRANDS_DB_USER`, `STRANDS_DB_PASSWORD` and `STRANDS_DB_SCHEMA` (default `strands`) are read only by the provisioning step
([engine/provision.py](engine/provision.py)), which creates the second database role and schema that strands-agent uses on the same
PostgreSQL instance.

## Run locally

No database or credentials are needed: without `DB_HOST` the engine runs in memory, in `shadow` mode.

```bash
cd src/incident-engine
pip install -r requirements.txt
POLICY_PATH=$PWD/policy/default.yaml CLUSTER_NAME=local ENVIRONMENT_NAME=local \
  python3 -m uvicorn app:app --host 127.0.0.1 --port 8097
```

In another terminal, send an OOM signal and read it back:

```bash
curl -s http://127.0.0.1:8097/readyz
# {"status":"ready","mode":"shadow","policy_version":"..."}

curl -s -X POST http://127.0.0.1:8097/v1/k8sengine -H 'Content-Type: application/json' -d '{
  "incident_id": "demo-1", "incident_key": "oom-test/api/oom",
  "namespace": "oom-test", "workload": "api", "severity": "critical",
  "summary": "Pod oom-test/api-x is failing",
  "signals": {"name": "api-x", "phase": "Running", "reasons": ["OOMKilled"], "restart_count": 4}
}'
# {"queued":false,"incident_id":"INC-...","state":"OBSERVED","duplicate":false}

curl -s http://127.0.0.1:8097/v1/incidents     # state OBSERVED, sev SEV2, failure_family oom
curl -s http://127.0.0.1:8097/v1/report        # {"mode":"shadow", ... "incidents_by_state":{"OBSERVED":1}, ...}
```

Keep sending the signal (a new `incident_id` each time, same `incident_key`) for longer than `confirm_seconds` to watch the incident
reach `CANDIDATE` and then `ACTIVE`. In `shadow` mode the resulting `ado_create` appears in `GET /v1/outbox` with state `shadow`.

## Tests

```bash
cd src/incident-engine
pip install -r requirements.txt pytest httpx
python3 -m pytest tests -q
```

The suite uses a fake clock and the in-memory store. The PostgreSQL-backed tests (store parity, migrations, provisioning) are skipped
unless `TEST_DATABASE_URL` points at a database; use PostgreSQL 16 to match production:

```bash
TEST_DATABASE_URL=postgresql://user:password@localhost:5432/incidents_test python3 -m pytest tests -q
```

## Layout

```text
app.py              FastAPI app, wiring from environment, API routes
engine/
  core.py           ingest, routing, state machine, timers, ticket and investigation scheduling
  states.py         states and legal transitions
  events.py         normalised Event, fingerprint, failure-family mapping
  sources.py        k8sengine and Alertmanager payload mapping
  policy.py         policy loading, per-workload overrides, content-hash version
  outbox.py         ADO and strands delivery, retries, ticket reconciler
  ado.py            Azure DevOps client and ticket/comment rendering
  bus.py            inline and SQS signal delivery
  runtime.py        background threads: timer, SQS consumer, outbox workers, reconciler
  store.py          in-memory store
  pg_store.py       PostgreSQL store
  migrate.py        SQL migration runner
  provision.py      role and schema provisioning for strands-agent
  redact.py         redaction and template normalisation
  model.py          Incident record
  config.py         environment settings
policy/default.yaml default lifecycle policy
migrations/         PostgreSQL schema
tests/
Dockerfile          python:3.12-slim image, port 8080
```
