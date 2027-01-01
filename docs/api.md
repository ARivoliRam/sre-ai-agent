# HTTP API

Three services of the product answer HTTP: `strands-agent` (chat, analysis, issues, runbooks and the Ask AI page), the incident engine and the code analyser. All three are FastAPI apps, so each serves its own interactive documentation at `/docs` and the machine-readable list of routes at `/openapi.json`. This page documents every route of the three, and says which components have no HTTP API at all.

| Service | Port | Who may call it | Reference |
| --- | --- | --- | --- |
| `strands-agent` | 8080. The Ask AI ingress exposes it under `/api` (`GET /issues/open` is `/api/issues/open` in the browser) | People through the ingress with the Entra sign-in; the incident engine (`/investigate`); Grafana (`/governance/query-log`) | [This page, from the top](#chat-and-analysis) |
| `incident-engine` | 8080 | In the cluster only: `k8sengine`, Alertmanager, `strands-agent` and the code analyser | [Incident engine API](#incident-engine-api) |
| `code-analyser` | 8080 | The incident engine and `strands-agent` (a NetworkPolicy allows nothing else, when your CNI enforces policies) | [Code analyser API](#code-analyser-api) |

Without an HTTP API: [`k8sengine`, the MCP servers and `k9s-terminal`](#components-without-an-http-api).

## Conventions

| Topic | Rule |
| --- | --- |
| Identity | The load balancer authenticates people with Entra ID and passes the claims in the `x-amzn-oidc-data` header. `strands-agent` reads the signed-in address from it; the engine and the analyser have no user concept |
| Runbook writes | Through `strands-agent`: the header `X-Requested-With: ask-ai-ui`, a signed-in address, membership of `RUNBOOK_EDITORS`. Straight to the engine: `Authorization: Bearer <RUNBOOK_WRITE_TOKEN>` and `X-Actor: <who>`. See [Runbooks](runbooks.md#who-can-change-runbooks) |
| Errors | `{"detail": "..."}` with the status; a validation error of a document has `{"detail": {"message": "...", "problems": [...]}}` |
| Statuses | `400` bad request, `401` and `403` not allowed, `404` unknown, `409` conflict (a duplicate, a stale `expected_version`), `422` the body is not valid, `429` too many (the analyser), `502` a dependency cannot be reached, `503` a dependency is not configured |
| Times | ISO 8601 in UTC |

Check this page against a running service at any time: `curl -s http://127.0.0.1:8080/openapi.json | jq -r '.paths | to_entries[] | .key as $p | .value | keys[] | "\(. | ascii_upcase) \($p)"'` lists every route (after a `kubectl port-forward` to the service).

## Chat and analysis

### `POST /agent/ask`

Ask a free-form question. The incident record, the issues lists and the last eight turns of the session are added to the question by the service when they apply.

Request:

```json
{"question": "Which pods restarted in the last hour?", "session_id": "demo"}
```

`session_id` defaults to `ad-hoc-query`.

Response:

| Field | Meaning |
| --- | --- |
| `answer` | The reply in markdown |
| `session_id` | The conversation |
| `models_used` | Bedrock models that ran |
| `agents_used` | Agents that took part, root first |
| `trace` | One entry per delegation: `from`, `to`, `mode`, `task`, `outcome`, `started_ms`, `duration_ms` |
| `charts` | Chart payloads for the UI, see [Chart payloads](#chart-payloads) |

A trace `outcome` is `ok`, `out_of_scope`, `unavailable`, `error` or `deadline` (the time budget stopped it, or kept it from starting). `started_ms` is the offset from the start of the request, so two delegations overlap when one starts before the other has finished.

#### Chart payloads

Each entry of `charts` is a ready-to-draw [Plotly](https://plotly.com/javascript/) figure that the platform built itself from Prometheus; the model never sees the data points. The answer text places a chart with a marker `<<<CHART:c1>>>` on its own line. Two kinds exist, told apart by `type`:

| Field | `timeseries_chart` (values over time) | `category_chart` (values at one moment) |
| --- | --- | --- |
| `chart_type` | `line`, `area`, `stacked_area`, `bar`, `stacked_bar`, `heatmap`, `histogram` | `hbar`, `bar`, `pie`, `donut`, `gauge`, `scatter` |
| `id`, `title`, `unit`, `queries`, `figure` | yes | yes |
| `window` | `{start, end, step_seconds}`; bars start and end on round UTC boundaries | not present |
| `as_of` | not present | The moment the values were read |
| `table` | not present | `{columns, rows}`: the data behind the chart, which the CSV button exports |
| `height` | not present | Plot height in pixels for charts that need more or less than the default |

`figure` is a Plotly `{data, layout}` object. Trace types used are `scatter`, `bar`, `histogram`, `heatmap`, `pie` and `indicator` (a gauge). A client that draws charts should check the shapes and sizes before it calls Plotly: the Ask AI page does, and shows a table of the numbers when a chart cannot be drawn. Charts are stored with the chat turn, so `GET /agent/history` returns them again.

### `POST /agent/cancel`

Stop the question a person has running in a chat. Request:

```json
{"session_id": "demo"}
```

Response: `{"cancelled": true}` when that session had a question running for the same signed-in person, otherwise `{"cancelled": false}` (nothing running, already finished, or someone else's session).

A cancelled question starts no further delegation or tool call, so the agents wrap up with what they have. A call that is already in flight still finishes, and the service has no way to interrupt it. The answer is dropped: the history keeps the question followed by the note `Stopped before an answer was ready.`, and the query log row has status `cancelled`. The Ask AI page calls this from its Stop button (the send button while an answer is running, or `Esc`) and aborts its own `/agent/ask` request at the same time. Only the replica that runs the question can cancel it: with more than one replica (the chart default is one) a cancel can land on another replica and answer `false`, and the question then runs to its end although the page has stopped waiting.

### `POST /renovate/run`

Starts one Renovate run now, which rebases and refreshes the open Renovate pull requests (the **Rebase with Renovate** button of the Pull requests page). Same caller rules as the runbook writes: the `X-Requested-With: ask-ai-ui` header and a signed-in person who may edit runbooks (403 otherwise). It relays to the analyser's `POST /v1/renovate/run` and returns its answer: `{"status": "started", "job": ...}`, or `rejected` / `disabled` / `unavailable` with a `detail` (`renovate.allow_trigger` off, a run active, a run less than 15 minutes ago, the next run due within 15 minutes). Answers 503 when `CODE_ANALYSER_MCP_URL` is not set and 502 when the analyser is unreachable.

### `GET /code-changes`

The pull requests the code analyser opened for incidents and those of Renovate, newest first (`?limit=`, default 10, at most 100), read from the incident engine's `/v1/code-changes`. The Pull requests page of the Ask AI UI lists them. Response: `{"count": 2, "pull_requests": [...]}`, each row with `source` (`incident` or `renovate`), `type` (`fix` or `dependency`), `app` (the application of the repository map, or the repository), `incident_id` and `namespace`/`workload` (empty for Renovate), `summary` (the title for Renovate), `status` (`pr_open`, `merged`, `verified` or `abandoned`), `pr_id`, `pr_url`, `repository`, `branch`, `recipe` (the update size for Renovate), `requested_at` (creation time for Renovate), `updated_at` (the latest change), `merged_at`, `verified_at` and `not_effective_at` times, `changes` (`{"files", "added", "removed"}`, or `null` while not read) and `comments` (a number, or `null`). Answers 502 when the engine cannot be reached.

### `GET /agent/history`

The full transcript of a session: `?session_id=<id>&limit=200`. The UI uses it to reload a conversation.

### `POST /investigate`

Called by the incident engine for one root-cause analysis. Request:

| Field | Type | Notes |
| --- | --- | --- |
| `incident_id` | string | Required |
| `cluster`, `namespace`, `workload` | string | Where the incident is |
| `severity` | string | Default `warning` |
| `failure_family` | string | For example `oom` |
| `summary` | string | One line |
| `affected_pods` | list of strings | |
| `evidence_hash` | string | Same incident and same hash share one model run for an hour |

Response: `root_causes`, `recommendations` and `short_title`, plus `confidence`, `evidence`, `agents_consulted` and `gaps` when the agents report them. An answer that cannot be parsed is a `5xx` so the engine retries.

## Incidents

| Endpoint | Purpose |
| --- | --- |
| `GET /issues/open?limit=100` | Open incidents from the incident engine, with root causes and recommended fixes |
| `GET /issues/closed?limit=100` | Closed incidents, with a `total` |
| `POST /issues/{incident_key}/create-pbi` | Ask the incident engine to open the ticket now. `404` if the engine does not track it, `409` if a ticket exists |

Both lists return `503` when `INCIDENT_ENGINE_URL` is not set and `502` when the engine cannot be reached.

An issue row is the engine's incident in the shape the page uses:

| Field | Meaning |
| --- | --- |
| `incident_key`, `incident_id` | The engine's id, `INC-YYYYMMDD-XXXXXXXX`. The key is the id |
| `cluster`, `namespace`, `workload`, `summary` | Where it is and one line about it |
| `last_severity`, `sev`, `state`, `failure_family` | The source severity, the engine severity (`SEV2` to `SEV4`), the lifecycle state and the failure family. The open list holds `CANDIDATE`, `ACTIVE`, `VERIFYING` and `MITIGATING`; the closed list `RESOLVED` and `CLOSED` |
| `occurrence_count`, `first_seen`, `last_seen` | Observations and times |
| `root_causes`, `recommended_fixes`, `last_review_note` | The findings of the analysis |
| `ticket_id`, `ticket_number`, `ticket_url` | The Azure DevOps ticket, or `null` |
| `resolved`, `resolved_at`, `resolution_reason` | Set on closed rows |

The open list is `{"count": n, "issues": [...]}`; the closed list is `{"count": n, "total": all closed, "issues": [...]}`, newest first.

`POST /issues/{incident_key}/create-pbi` answers `{"incident_key", "status": "requested", "detail"}`: the ticket is created by the engine and appears within a minute.

## Remediation

| Endpoint | Purpose |
| --- | --- |
| `POST /issues/{incident_key}/propose-fix` | Draft a fix and email the approver. `400` without `KUBERNETES_MCP_URL`, `404` for an unknown incident, `409` if one is already pending |
| `GET /issues/{incident_key}/approve?token=...` | The approve link in the email. Applies the fix, comments and closes the ticket |
| `GET /issues/{incident_key}/reject?token=...` | The reject link. Changes nothing in the cluster |

The token is one-time. See the [approval flow](guardrails.md). `propose-fix` answers `{"incident_key", "status": "pending_approval", "proposed_action"}`. The approve and reject links answer an HTML page, not JSON, because a person opens them from an email: a used link says the remediation is already `applied`, `failed` or `rejected` and changes nothing; an invalid or expired token is `404`.

## Status

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | Liveness: `{"status":"ok"}` |
| `GET /agents?connect=true` | The team topology and, per specialist and mode, the tools bound or withheld; see [Check that the agents are active](agents.md#check-that-the-agents-are-active). `connect=false` skips the MCP connections |
| `GET /ui/context` | Environment, cluster and the signed-in user, read from the load balancer's OIDC header; `runbooks` says whether the Runbooks page is available and whether this caller may edit |
| `GET /runbooks` | Every runbook, repository map and exception runbook with the engine's limits and policy, the `exception_hits` counters (what each exception rule has ignored), plus `can_edit` for the caller |
| `POST /runbooks/validate` | Check a runbook without saving it |
| `GET /runbooks/{name}/history` | Who changed a runbook and when |
| `PUT /runbooks/{name}`, `DELETE /runbooks/{name}` | Save or delete a runbook, a repository map or an exception runbook as the signed-in person. Needs the `X-Requested-With: ask-ai-ui` header (so another site cannot forge it), a signed-in address and, when `RUNBOOK_EDITORS` is set, membership of that list. The service forwards it to the engine with its write token |
| `GET /cluster/summary` | Node and pod counts from Prometheus or Kubernetes, cached for 15 seconds |
| `GET /llm/status` | Connectivity check cached for 15 seconds. Independent of process health. |
| `GET /alerts/active` | Firing alerts from Alertmanager, including silenced and inhibited ones. After a failed poll it keeps the last list and marks it stale |

Responses of the status routes:

| Route | Response |
| --- | --- |
| `GET /healthz` | `{"status": "ok"}` |
| `GET /ui/context` | `{"environment", "cluster", "user": {"id", "name", "email"}, "runbooks": {"available", "can_edit"}}`. `available` is false without `INCIDENT_ENGINE_URL` |
| `GET /cluster/summary` | `{"available": true, "nodes": {"ready", "total"}, "pods": {"running", "total"}, "updated_at"}`, or `{"available": false, "reason"}` with the reason `prometheus_not_configured`, `prometheus_unreachable`, `no_kube_state_metrics` or `kubernetes_unreachable`. When only one count is available, the other field is omitted. |
| `GET /llm/status` | `{"connected": true, "check": "local_model"}` checks the configured model in the local server’s list. `bedrock_tls` checks the runtime TLS connection only. Neither check runs inference or verifies permission to invoke a model. |
| `GET /alerts/active` | `{"available", "stale", "alerts": [...], "count", "updated_at"}`; polled every 60 seconds when `ALERTMANAGER_URL` is set |
| `GET /runbooks` | The engine's `GET /v1/runbooks` document plus `can_edit` for the caller, see [the engine API](#incident-engine-api) |

`/runbooks` answers `503` without `INCIDENT_ENGINE_URL`. A write answers `403` for a request that does not come from the Ask AI page or from a person who may edit, and `422` when the runbook name is not valid or the engine refuses the document.

## Governance

### `GET /governance/query-log`

`?limit=100` returns the latest rows of the query log, including each row's `trace_id`. A row has `created_at`, `endpoint` (`ask`, `analyze`, ...), `asked_by`, `session_id`, `question`, `model_id`, `input_tokens`, `output_tokens`, `cost_usd`, `duration_ms`, `tools_used`, `status` (`ok`, `cancelled`, ...), `agents_used` and `trace_id`. The Grafana governance dashboard reads it through the Infinity data source. The route has no application-level authentication. The chart's nginx proxies all `/api/` paths to the service, so `/api/governance/query-log` is also reachable through the ingress, subject to its configured authentication; protect direct in-cluster access separately.

## Incident engine API

The engine answers on port 8080 inside the cluster. The page above reaches it only through `strands-agent`; `k8sengine` and Alertmanager post to it directly.

### Health

| Route | Answer |
| --- | --- |
| `GET /healthz` | `{"status": "ok"}` |
| `GET /readyz` | `{"status": "ready", "mode", "policy_version"}`, or `503` `{"status": "database unavailable"}` |

### Signals in

Every signal is screened by the [exception runbook](runbooks.md#3-the-exception-runbook) first. A signal that is ignored answers `{"status": "ignored", "exception": "<runbook>/<rule>"}` and opens nothing. Otherwise it is published (processed in the request, or sent to SQS when `SIGNAL_QUEUE_URL` is set).

| Route | Body | Answer |
| --- | --- | --- |
| `POST /v1/signals` | One normalised `Event`: `source`, `source_id` (the idempotency key), `source_key`, `kind` (`unhealthy` or `healthy`), `event_time`, `cluster`, `environment`, `namespace`, `workload`, `pod`, `node`, `failure_family`, `severity`, `summary`, `error_template`, `dependency_id`, `evidence_uri`, `legacy_key`, `change_id` | The publish result, or `ignored` |
| `POST /v1/k8sengine` | A k8sengine incident: `incident_id`, `incident_key`, `cluster`, `namespace`, `workload`, `severity` (`info`, `warning` or `critical`), `summary`, `signals` (`name`, `node`, `phase`, `reasons`, `restart_count`, `log_error_matches`, `observed_at`) | The publish result, or `ignored` when every log line is covered. Lines that are only partly covered go on with the rest |
| `POST /v1/k8sengine/active` | `{"cluster", "reviewed_at", "active_issues": [{"incident_key", "signals", ...}]}`, k8sengine's full list every review pass | Refreshes the listed incidents and recovers the others, including those an exception rule now ignores |
| `POST /v1/alertmanager` | An Alertmanager webhook v4 notification | `{"accepted": n}`, plus `"ignored": n` when an exception rule covered firing alerts. `resolved` alerts are recoveries and always pass |

### Incidents and tickets

| Route | Purpose |
| --- | --- |
| `GET /v1/incidents?state=&limit=` | The list; `state` is repeatable, `limit` 1 to 500 (default 100) |
| `GET /v1/incidents/{id}` | One incident with its `events` timeline, its `findings` and, when the analyser was asked, its `code_change` (`status`, `recipe`, `runbook_version`, `selection`, `branch`, `pr_id`, `pr_url`, `repository`, `route`, `requested_at`, `merged_at`, `verified_at`, `not_effective_at`); `404` when unknown |
| `GET /v1/code-changes?limit=` | The pull requests of the code analyser and of Renovate (any state, from the analyser's `/v1/pull-requests`, remembered 15 s, left out when the analyser is unreachable), newest first, `limit` 1 to 100 (default 20): `source` (`incident` or `renovate`), `type` (`fix` or `dependency`), `app`, `incident_id`, `summary`, `namespace`, `workload`, `state`, `ado_id`, the `status`, `pr_id`, `pr_url`, `repository`, `branch`, `recipe`, `runbook_version` and times of its `code_change`, `updated_at`, and `changes` and `comments` from the analyser's `/stats` (`null` until read; at most 12 new pull requests per call) |
| `GET /v1/tickets?legacy_keys=` | A map from legacy k8sengine keys to tickets |
| `POST /v1/tickets/request` | Open a ticket now: `{"legacy_key"}` or `{"incident_id"}`; `{"status": "exists"}` when there is one, `404` when the incident is unknown |
| `POST /v1/incidents/{id}/code-change` | Ask the code analyser for a fix now: `{"requested_by", "instruction"}` (both optional; the instruction is passed to the analyser first among the recommendations). The policy's family and confidence gate is skipped, the analyser's runbooks are not. `{"status": "requested"}`, or `{"status": "exists", "pr_id", "pr_url"}` when a pull request is already open; `404` for an unknown incident, `409` when the analyser is not configured, the incident is not live or its analysis has not finished |
| `GET /v1/outbox?state=&limit=` | The outbox rows (ticket actions, `investigate`, `code_change`), `limit` 1 to 1000 (default 200); `?state=failed` finds the ones that need a look |
| `GET /v1/report` | `{"mode", "policy_version", "incidents_by_state", ...}`: counts by incident state and outbox state |
| `POST /v1/admin/adopt` | `{"tickets": [...]}`: attach tickets that existed before the engine, so it manages them instead of opening duplicates |
| `POST /v1/admin/import-legacy` | `{"incidents": [...]}`: load closed incidents from the retired SQLite store as `CLOSED` history, idempotent per legacy key |

### Vulnerability register

The [register](vulnerabilities.md) is filled by `vuln-collector` and read by `strands-agent`. A request that names another `cluster` than
the engine's own answers `409`. Reports are accepted only while vulnerability management is enabled (`{"status": "disabled"}` otherwise).

| Route | Body or query | Answer |
| --- | --- | --- |
| `POST /v1/vulnerabilities/images` | `{"image": {"ref", "digest", "class", "scanned_at", "counts", "workloads": [{"namespace", "kind", "name", "exposed"}]}, "findings": [{"id", "severity", "package", "package_class", "installed", "fixed", "cvss", "title", "url"}]}` | Replaces everything known about the image: `{"status": "stored", "added", "removed", "total", "below_register_severity"}`, or `{"status": "out_of_scope"}` (the image is removed). `package_class` is `os` or `library`. `422` for a malformed report |
| `POST /v1/vulnerabilities/sweep` | `{"complete", "running": [image keys], "images_running", "images_scanned"}` | Forgets images that no longer run (only when `complete` and `running` is not empty), records the pass time, then dispatches tickets: `{"removed_images", "dispatch": {"opened", "reopened", "deferred", "would_open", "recovered", "scope_comments", "task_actions", "superseded"}}` |
| `GET /v1/vulnerabilities/summary` | | Scope, `freshness` (`swept_at`, `stale`, `coverage`), image and application counts, `cves_by_severity`, `findings_by_severity` (every severity, from the reports), `fixable` and the ticket budget with `by_state` (per application) |
| `GET /v1/vulnerabilities` | `severity`, `image_class`, `namespace`, `fixable`, `status`, `q`, `limit` (1 to 500), `cursor` | `{"count", "total", "next_cursor", "vulnerabilities": [...]}` most important first; each row has `images` (at most ten), `images_total`, `fixed_versions`, `exposed`, `ticket` (the best state of the applications that run it) and `tickets` (one per application: `app`, `label`, `state`, `ado_id`, `ado_url`) |
| `GET /v1/vulnerabilities/apps` | `severity`, `image_class`, `namespace`, `status` (ticket state), `q` (application, owner, CVE or package), `limit` (1 to 500), `cursor`, `cves` (false drops the CVE list) | `{"count", "total", "next_cursor", "applications": [...]}` most important first; each application has `key` (the image repository), `label`, `class`, `owner`, `severity`, `counts`, `workloads`, `ticket` (`state`, `incident_id`, `ado_id`, `ado_url`), `tasks` and `cves` |
| `GET /v1/vulnerabilities/apps/detail` | `key` | One application; `404` when it is not in the register. A task has `key` (`os:base`, `pkg:<package>`, `image:update`), `title`, `kind`, `severity`, `cves`, `cves_total`, `packages`, `ado_id`, `ado_url`, `state` (`open`, `active`, `done`) and its `fixes` |
| `GET /v1/vulnerabilities/{cve_id}` | | One CVE with all its images and workloads and the tickets of the applications that run it; `404` when it is not in the register |
| `GET /v1/vulnerabilities/images` | | One row per scanned image: class, workloads, counts, findings kept |
| `GET /v1/vulnerabilities/fix-requests` | `app`, `task`, `status`, `limit` (1 to 500) | `{"count", "budget", "fix_requests": [...]}` newest first; `budget` has `enabled`, `max_prs_per_day`, `created_24h`, `max_open_prs`, `open` and `remaining`; each request has `app`, `task`, `image`, `status`, `detail`, `proposal` (the CVE Remediation Agent's one line), `repository`, `pr_id`, `pr_url`, `requested_by` |
| `POST /v1/vulnerabilities/fix-requests` | `{"app", "task"}` and optional `{"image", "requested_by", "instruction"}` | Asks the code analyser, through the engine's limits, for the pull request that carries out one task of an application, for every image that needs it (or the one `image`): `{"status", "requests": [{"image", "status", "detail", "fix_id"}]}` where a request is `requested`, `exists`, `cooldown`, `over_budget`, `capacity` or `out_of_scope`. `404` when the application or task is not in the register, `409` when fix requests are off, the application has no ticket or the image does not run the task, `422` without `app` and `task` |

The engine also serves the read-only tools of the CVE Remediation Agent as an MCP server (SSE at `/mcp/sse`): `vulnerability_summary`,
`list_applications`, `get_application`, `list_vulnerabilities`, `get_vulnerability`, `list_fix_requests`, `latest_image_release` and `latest_tool_release`. No tool
asks for a fix.

`strands-agent` passes the reads on as `GET /vulnerabilities/summary`, `GET /vulnerabilities` (same query, validated),
`GET /vulnerabilities/apps`, `GET /vulnerabilities/apps/detail`, `GET /vulnerabilities/images`, `GET /vulnerabilities/fix-requests` and
`GET /vulnerabilities/{cve_id}`; `502` when the engine is unreachable. `POST /vulnerabilities/fix-requests` is the one write: it needs a
signed-in person who may act (`VULNERABILITY_EDITORS`, `403` otherwise) and the header `X-Requested-With: ask-ai-ui` (`403` without it),
takes `{"app", "task", "image", "instruction"}` and sends the signed-in address as `requested_by`. `GET /ui/context` carries
`vulnerabilities.available` and `vulnerabilities.can_act`.

`POST /vulnerability-proposals` is called by the incident engine only (like `/investigate`): `{"fix_id", "app", "label", "kind", "title",
"image", "image_class", "change"}` gives one task to the CVE Remediation Agent as a directive and answers `{"status": "proposed",
"proposal"}`, `{"status": "none", "detail"}` (no version to move to) or `{"status": "remote", "detail"}` (the image comes from a registry the
platform cannot look into). Optional `ecosystem` and `provenance` say what the vulnerable package is part of (a Go program bundled in the
image); `round` 2 with `evidence` (what the code analyser found in the repository) and `first_proposal` asks for the second proposal after a
`revise`, and is not served from the first round's answer. `502` when the agent gave none of the three lines, so the engine retries; the same
`fix_id` and round are not answered by the model twice within an hour; `503` without the multi-agent mode.

### Runbooks

The engine stores the [runbooks, the repository map and the exception runbook](runbooks.md). Reads are open inside the cluster; writes need the bearer token.

| Route | Purpose |
| --- | --- |
| `GET /v1/runbooks?enabled=` | `{"runbooks": [...], "limits", "exception_hits", "engine_policy", "code_analyser_configured", "writable"}`. `limits` are the hard limits, `engine_policy` is what the engine asks the analyser (`enabled`, `failure_families`, `min_confidence`), `exception_hits` the counters of the exception rules, `writable` whether a write token is set |
| `GET /v1/dependency-scope` | `{"scopes": [...], "count"}`: the enabled scopes of the enabled dependency update runbooks (`repository`, `branch`, `paths.include`, `paths.exclude`, `ecosystems` and the Renovate `managers` they switch on). Read by every Renovate run and by the code analyser |
| `GET /v1/runbooks/{name}` | One entry; `404` when unknown |
| `GET /v1/runbooks/{name}/history?limit=` | Who created, changed or deleted it and when (`limit` 1 to 200, default 50) |
| `POST /v1/runbooks/validate` | Check a document without storing it: `{"valid": true, "runbook": {...}}` or `{"valid": false, "problems": [...]}` |
| `PUT /v1/runbooks/{name}` | Create or update. A new runbook always starts in `dry_run` (`"mode_forced": true` says so); a repository map and an exception runbook have a fixed mode. `expected_version` refuses a stale edit with `409` (`0` means create). Needs `Authorization: Bearer ...` and `X-Actor`; `403` when no token is configured |
| `DELETE /v1/runbooks/{name}?expected_version=` | Delete; the history is kept. Same headers |

Examples of every document are on the [Runbooks](runbooks.md) page.

## Code analyser API

Only the engine and `strands-agent` call it (a NetworkPolicy allows nothing else, when your CNI enforces policies). Without the settings of the Azure DevOps repository it answers `503` `the code analyser is not configured`.

| Route | Purpose |
| --- | --- |
| `GET /healthz` | `{"status": "ok"}` |
| `GET /readyz` | `{"status": "ready", "dry_run"}`, or `503` while the Azure DevOps settings are missing |
| `POST /v1/changes` | Ask for a change for one incident |
| `GET /v1/pull-requests/{id}?repository=` | The state of a pull request: `pr_open`, `merged` or `abandoned`. `repository` names the routed repository it lives in; the default is the analyser's own |
| `GET /v1/apps` | The apps of the repository map: `app`, `repository`, `branch`, `config_paths`, `namespaces`, `workloads`, `failure_families` and whether Renovate covers the repository |
| `GET /v1/pull-requests?repository=&status=&kind=&top=` | The pull requests of a defined repository (`status` active, completed, abandoned or all; `kind` renovate, sre-agent or other), each with `update_type`, `age_days`, `closed`, `merge_status`, labels and review votes, and `app`, the application of the repository map the repository belongs to (the repository name when it hosts several) |
| `GET /v1/pull-requests/{id}/stats?repository=` | What the Pull requests page shows beside a pull request: `comments` (people's comments, not system messages) and `changes` (`files`, `added`, `removed`; the lines are `null` over 25 files, a file over 300 KB or a binary file; `changes` is `null` when the diff cannot be read). The diff of two commits never changes, so it is counted once |
| `GET /v1/version-pins?repository=&with_latest=` | The Terraform pins of a defined repository (`required_version`, providers, registry modules) with file and line, and optionally the newest release |
| `GET /v1/latest-version?kind=&name=&source=` | The newest stable release of a `module`, `provider` or `terraform` |
| `GET /v1/renovate` | Repositories, schedule and dry run of the Renovate runner |
| `POST /v1/renovate/run` | Starts one Renovate run (body `{"reason", "requested_by"}`) through the same guards as `request_renovate_run`; answers `started` with the job name, or `rejected`, `disabled` or `unavailable` with a `detail` |
| `GET /v1/renovate/runs?with_log=` | The Renovate CronJob and its Jobs read from the cluster: live schedule, next run, recent runs, flags and, for a failed last run or with `with_log`, the masked log tail. The incident engine polls `/v1/renovate` only; this one asks the Kubernetes API |
| `GET /v1/reviews` | The automatic review of pull requests: `enabled`, `dry_run`, `kinds`, its limits and the 30 most recent reviews (`pr_id`, `kind` renovate or sre-agent, `mode` dependency or incident, `commit`, `result` posted, updated or dry_run, time and the full comment text). `{"enabled": false}` when it is off |
| `GET /v1/merges` | The loop that completes approved pull requests: `enabled`, `dry_run`, `poll_seconds`, `kinds`, `merge_strategy`, `resolve_conflicts`, its limits and the 30 most recent outcomes (`pr_id`, `kind`, `commit`, `result`: `completed`, `completion_requested`, `refused`, `dry_run`, `conflicts_resolved`, `conflicts_resolved_dry_run` or `conflict_needs_person`, with the approvers, the refusal text or the resolution it made). `{"enabled": false}` when it is off. See [Completing approved pull requests](renovate.md#completing-approved-pull-requests-off-by-default) |
| `POST /v1/updates` | Raise one Terraform pin: `repository`, `kind` (`module`, `provider`, `terraform`), `name`, `to_version` (full version) and optionally `reason`, `allow_major`, `dry_run`, `ado_id`, `requested_by`. Answers `pr_open`, `dry_run` (diff and plan), `no_change`, `rejected` (with the reasons), `repo_unresolved` or `repo_ambiguous`; `429` while too many agent pull requests are open |
| `GET /v1/latest-image?image=` | The newest release of a deployed image in its line (the CVE Remediation Agent reads it through the engine's `latest_image_release` tool): `status` `newer` with `target`, `bump` (`patch`, `minor`, `major`), `same_major` (the newest release of the current major when the target is another one) and, for an image pinned by digest, `digest`; `current` (already the newest of its line); or `unknown` (a moving tag such as `latest`, a digest only, a registry that wants a login), always with `image` and `detail` where there is something to say. `502` when the registry cannot be reached right now. Changes nothing. See [How the agent picks the version](vulnerabilities.md#how-the-agent-picks-the-version) |
| `GET /v1/latest-tool-release?name=&current=` | The newest stable release of each of the newest six minor lines of a tool a Dockerfile downloads (today `terraform`, from `releases.hashicorp.com`), newest first: `{"status", "tool", "newest", "releases": [{"version", "go"}]}` where `go` is the Go version the release is built with (its `.go-version` at the git tag; empty when unreadable). With `current` (the pinned release) `status` is `newer` or `current` and `bump` says how big the step is; without it `ok`. `unknown_tool` for a tool that is not covered, `unknown` when the source answered something unusable, `502` when it cannot be reached right now. The caller never names an address. Changes nothing. See [Where a package comes from](vulnerabilities.md#where-a-package-comes-from) |

The same data is served as MCP tools over SSE at `/mcp/sse` for the Code Analyser Agent; see [Dependency updates and Renovate](renovate.md#reference). An unknown or malformed request for `/v1/updates` is `422`.

`POST /v1/changes` takes `incident_id` (1 to 80 letters, digits and `_.:-`) and `evidence_hash` (4 to 64 lower-case hexadecimal characters), both required, and `source` (`incident`), `ado_id`, `environment`, `cluster`, `namespace`, `workload`, `failure_family`, `severity`, `summary`, `affected_pods` and `findings`. It answers the outcome of the request:

| `status` | Meaning |
| --- | --- |
| `pr_open`, `merged`, `abandoned` | A pull request exists (also when a repeat request finds the branch's pull request) |
| `dry_run` | The diff and plan are returned and nothing was pushed |
| `no_recipe` | No runbook matched, or the selector judged none relevant (with its reason) |
| `repo_unresolved`, `repo_ambiguous` | A runbook matched but the repository map names no single repository |
| `no_change` | The analysis found nothing to change, or its plan was out of bounds |
| `revise` | The analysis agent read the repository and the proposal in the request does not fit it; `detail` is what the repository shows (file and line, the pin, what supplies the package). Nothing was pushed; the engine asks the CVE Remediation Agent once more |
| `source_remote` | The version is not set in a repository the analyser may change: a module, chart or registry declared elsewhere supplies it; `detail` names it. Nothing was pushed |
| `rejected` | The checked diff broke a rule; nothing was pushed |

Errors: `429` with `Retry-After: 900` when the maximum number of agent pull requests is already open, `502` when a dependency (the runbook store, the model, Azure DevOps) cannot be reached and the call can be retried, `422` when it cannot, `503` when not configured.

## Components without an HTTP API

| Component | What it exposes |
| --- | --- |
| `k8sengine` | Nothing. It polls the cluster and posts to the engine (`/v1/k8sengine`, `/v1/k8sengine/active`) |
| MCP servers (`prometheus-mcp`, `grafana-mcp`, `kubernetes-mcp`, `azure-devops-mcp`) | The Model Context Protocol, for `strands-agent` and the analyser only; the Azure DevOps servers are served over SSE at `/sse`. They are third-party servers with their own documentation |
| `k9s-terminal` | A read-only browser terminal on port 7680 behind the same login: `/k9s/` (checked against the load balancer's token by an `auth_request`) and `/healthz` |


## What the UI calls

The Ask AI page makes these network calls, all with `fetch`. They were recovered by static analysis of the page's inline scripts with [REA](https://github.com/morluto/rea), and each one matches an endpoint on this page.

| Call from the page | Endpoint | Used for |
| --- | --- | --- |
| `/api/agent/ask` | [`POST /agent/ask`](#post-agentask) | Chat |
| `/api/agent/cancel` | [`POST /agent/cancel`](#post-agentcancel) | The Stop button |
| `/api/code-changes?limit=100` | [`GET /code-changes`](#get-code-changes) | The Pull requests page |
| `/api/agent/history?session_id=…&limit=200` | [`GET /agent/history`](#get-agenthistory) | Reload a conversation |
| `/api/alerts/active` | `GET /alerts/active` | Alerts view |
| `/api/issues/open?limit=200`, `/api/issues/closed?limit=200` | `GET /issues/open`, `GET /issues/closed` | Open and Closed issues |
| `/api/issues/{key}/create-pbi` | `POST /issues/{key}/create-pbi` | Create a ticket from an issue |
| `/api/cluster/summary` | `GET /cluster/summary` | Node and pod counts in the header |
| `/api/llm/status` | `GET /llm/status` | Green or red LLM indicator in the header |
| `/api/ui/context` | `GET /ui/context` | Environment, cluster and user in the header |
| `/api/agents?connect=false` | `GET /agents` | Team topology, without MCP connections |
| `/api/runbooks`, `/api/runbooks/validate`, `/api/runbooks/{name}`, `/api/runbooks/{name}/history` | `/runbooks` endpoints above | The Runbooks page |
| `/api/vulnerabilities` and `/api/vulnerabilities/{summary,images,apps,fix-requests}` | `/vulnerabilities` endpoints above | Load the vulnerability register; `/fix-requests` also accepts a person's request for a fix |
| `/k9s/` | not part of this API | The browser terminal, when enabled |

Static analysis shows what the page can call, not what a user does. The page is one `index.html` with two inline scripts, so REA needs them as separate files:

??? note "Reproduce this list"
    Copy each inline `<script>` body of `src/strands-agent/frontend/index.html` into a temporary folder as a `.js` file, then analyze the folder:

    ```bash
    npx -y rea-agents@latest analyze-javascript-application /absolute/path/to/folder --json > ui-analysis.json
    ```

    The output is large (around 13 MB). Endpoints appear as `endpoint` nodes with the mechanism `call:fetch`.
