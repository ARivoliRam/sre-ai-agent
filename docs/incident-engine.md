# Incident Manager and incident engine { #the-incident-engine }

The **incident engine** (`incident-engine`) owns the incident record. Its policy decides when signals confirm a failure, when to request an Azure DevOps ticket, and when the incident has recovered. None of those decisions requires a model.

## Incident Manager agent

In team mode, the engine calls `POST /investigate` to ask the **Incident Manager** what caused a failure. The agent reads the incident details, asks [specialists](agents.md#who-can-call-whom) for missing evidence, and returns likely causes and recommended actions. It does not open tickets or change the cluster.

The agent’s instruction file is `src/strands-agent/prompts/incident_manager.md`. For example, its first investigation step says:

> Read the incident payload first (signals, events, logs, reasons, restart count). If it already answers the question, do not call a specialist to double-check it.

| Agent | Can the Incident Manager call it? | How they interact |
| --- | --- | --- |
| Prometheus | ✅ | Asks for metrics such as restart counts or memory usage. |
| Grafana | ✅ | Asks for dashboards that show the affected workload. |
| Kubernetes | ✅ | Asks for pod state, events or logs. Investigation only; no cluster changes. |
| Azure DevOps | ✅ | Reads related work items through the specialist; cannot create or update them. |
| Prime | ❌ | Prime can call the manager in chat, not the reverse. Engine-triggered investigations bypass Prime. |
| Code Analyser Agent and CVE Remediation Agent | ❌ | Prime can call these agents separately. The manager cannot ask another specialist to relay a task to them. |

“Directly” means using a configured specialist’s delegation tool. The manager gets **indirect access to evidence**, not to more agents: for example, the Kubernetes specialist reads pod events and returns them to the manager.

```mermaid
flowchart LR
    K[k8sengine<br/>pod health] -->|POST /v1/k8sengine| X
    A[Alertmanager<br/>webhook v4] -->|POST /v1/alertmanager| X
    S[Any source<br/>POST /v1/signals] --> X
    X{exception runbook<br/>known noise?} -->|ignored and counted| N[no incident]
    X -->|everything else| E
    E[incident-engine<br/>correlate, state machine, policy]
    E <--> P[(PostgreSQL)]
    E -->|outbox: ado_*| ADO[Azure DevOps<br/>one bug per incident]
    E -->|outbox: investigate| ST[strands-agent<br/>POST /investigate]
    ST -->|Incident Manager findings in team mode| E
    E -->|outbox: code_change| CA[code-analyser<br/>reviewed pull request]
    CA -->|pull request, status| E
    VC[vuln-collector<br/>Trivy reports] -->|POST /v1/vulnerabilities/*| E
    UI[Ask AI] -->|GET /v1/incidents| E
```

## Connect Alertmanager

The Terraform module output `incident_engine_url` is the engine's in-cluster base URL. In your Alertmanager webhook receiver, append `/v1/alertmanager` and set `send_resolved` to `true` so the engine receives recoveries as well as firing alerts. For a module call named `sre_agent`, the Terraform expression for the receiver URL is:

```hcl
"${module.sre_agent.incident_engine_url}/v1/alertmanager"
```

Other useful module outputs are `incident_signals_queue_url` (SQS queue), `incident_store_endpoint` (PostgreSQL host), `role_arns` (IAM roles by service account), `chart_version` and `release_status` (Helm release status).

## How a signal becomes an incident

1. **Screen.** The [exception runbook](#exception-runbooks-known-noise-is-ignored) drops log lines and alerts that are known and harmless. Everything else goes on.
2. **Normalise.** Each k8sengine incident or Alertmanager alert becomes one event (source, cluster, namespace, workload, pod, failure family, severity). At ingestion the engine redacts recognised credentials and email addresses in the summary and error template. It also replaces volatile values such as timestamps and pod suffixes in the template before fingerprinting. With SQS enabled, transport precedes this normalisation.
3. **Count each event once.** The engine identifies an event by its sender (`source`) and the sender's event ID (`source_id`). If k8sengine sends `evt-42` twice because it retried delivery, that is one observation. If k8sengine later reports the failure again as `evt-43`, that is a second observation of what may still be the same incident.
4. **Fingerprint.** Environment, cluster, namespace, workload, failure family, dependency and error template; never the pod name. A generic symptom (`crashloop`, `restarts`, `unhealthy`, `alert:podnotready`, and similar) from any source joins a live incident of the same workload, so a crash loop seen by k8sengine and by an alert is one incident and one ticket. A specific cause such as `oom`, `image_or_config` or `scheduling` keeps its own.
5. **Track sources.** An incident remembers which emitters still report it. It recovers only when none still reports it unhealthy. By default a silent k8sengine source expires after 900 seconds, Alertmanager after 21600, and unlisted sources after 3600. Trivy does not expire on silence.
6. **Evaluate on a timer.** Every 30 seconds due incidents move through the state machine. Several replicas can share one database without a leader.

Incident ids look like `INC-YYYYMMDD-XXXXXXXX`.

## Exception runbooks: known noise is ignored

The engine screens unhealthy `log_error` and `alert:*` events against enabled exception rules before publishing the signal. A fully matched signal opens no incident, investigation or ticket. Pod-state failures such as OOM kills and crash loops bypass screening, as do recovery notifications.

k8sengine reports up to ten matched log lines. If only some match exceptions, the engine keeps the first remaining line as the error template and rebuilds the summary from up to three remaining lines. It keeps the original severity. If a new rule covers every line on the next active-issue refresh, that k8sengine source clears; other active sources and the normal stability window still apply. Older key-only refreshes cannot be screened.

To write or test a rule, see [The exception runbook](runbooks.md#3-the-exception-runbook). If an expected incident is missing, [check the rule's hit count and last sample](runbooks.md#read-what-was-ignored).

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> OBSERVED: first unhealthy signal
    OBSERVED --> CANDIDATE: confirmed
    OBSERVED --> TRANSIENT_RESOLVED: healthy before confirmation
    TRANSIENT_RESOLVED --> OBSERVED: returns within same_episode_seconds
    CANDIDATE --> ACTIVE: ticket requested
    CANDIDATE --> VERIFYING: all sources healthy
    ACTIVE --> VERIFYING: all sources healthy
    VERIFYING --> RESOLVED: healthy for stability_seconds
    VERIFYING --> ACTIVE: relapse, ticketed
    VERIFYING --> CANDIDATE: relapse, not ticketed
    RESOLVED --> ACTIVE: relapse inside reopen window, ticketed
    RESOLVED --> CANDIDATE: relapse inside reopen window, not ticketed
    RESOLVED --> CLOSED: reopen window elapsed
    CLOSED --> [*]
```

- A relapse after `CLOSED` starts a new episode with a new id, linked to the earlier one as `recurrence_of`.
- Reaching `promote_repeat_count` episodes of one fingerprint inside the repeat window makes the incident eligible for a ticket regardless of severity. It still needs active sources and the minimum observations; a shared-node group can hold a child ticket.
- While `ACTIVE`, the engine comments on the ticket at the configured heartbeat interval (none for SEV4 by default). A rise in severity also adds a comment.
- If someone closes the ticket in Azure DevOps the engine notices and stops updating it; a manual reopen is noticed too.
- `MITIGATING` and `SUPPRESSED_MAINTENANCE` exist in the transition table, but nothing enters them yet.

## Policy

The policy file is versioned by content hash and shown as `policy_version` in `/readyz`. In the cluster the chart value `incident-engine.policy` replaces the whole file. Defaults per engine severity:

|                          | SEV2 (critical) | SEV3 (warning) | SEV4 (info)                                 |
| ------------------------ | --------------- | -------------- | ------------------------------------------- |
| `confirm_seconds`      | 120             | 300            | 600                                         |
| `ticket_after_seconds` | 180             | 600            | none: only a repeated pattern gets a ticket |
| `min_observations`     | 2               | 2              | 2                                           |
| `heartbeat_seconds`    | 900             | 1800           | none                                        |

Other defaults: `same_episode_seconds` 600, `stability_seconds` 1800, `reopen_window_seconds` 3600, `promote_repeat_count` 5 within `repeat_window_seconds` 86400.

`overrides` can match namespace, workload or failure family. The shipped policy demotes Trivy scan jobs (`scan-*` and `node-collector*` in `trivy-system`) to SEV4; a single failed scan does not earn a ticket by severity alone.

### Use a custom policy with Terraform

Copy `src/incident-engine/policy/default.yaml` from the release you deploy to `incident-policy.yaml` beside your Terraform module call. Edit the copy, then add this argument inside `module "sre_agent"`:

```hcl
chart_extra_values = {
  "incident-engine" = {
    policy = yamldecode(file("${path.module}/incident-policy.yaml"))
  }
}
```

The chart uses the **entire file** instead of the shipped policy; it does not merge individual rules with the defaults. After applying, check `policy_version` at `GET /readyz` to verify which policy the engine loaded.

## Shared-node groups

When a node has a problem, every workload on it fails together. Instead of one ticket per workload, the engine links such failures under one parent incident titled "Suspected node disruption". Shared placement suggests a cause and does not prove it, and the parent says so.

| Decision             | Default                                                                                                                          |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Threshold            | At least 3 workloads in at least 2 namespaces unhealthy on one node, started within 300 seconds of each other                    |
| Direct node evidence | A live `NodeNotReady`, `NodeMemoryPressure`, `NodeDiskPressure` or `NodePIDPressure` alert lowers the bar to 2 workloads |
| Tickets              | One for the parent. A child waits for it, unless its severity is at or above `ticket_override_severity` (critical)             |
| Release              | The group ends when fewer than 2 of its workloads are unhealthy and no node evidence is live                                     |

Children keep their own lifecycle and recovery checks; the parent resolving does not resolve them. A child still unhealthy 600 seconds after node recovery regains its normal ticket policy by default.

## Root-cause analysis

For a confirmed incident with active sources and investigation budget remaining, the engine queues `investigate`. It queues another only when the evidence changes materially: failure family, error template, severity or the affected-pod count bucket (0, 1, 2–3, 4–7, 8+). Changing pod names without crossing a bucket does not trigger another analysis.

| Limit                                                                    | Default |
| ------------------------------------------------------------------------ | ------- |
| Minimum time between analyses of one incident                            | 900 s   |
| Analyses per incident                                                    | 5       |
| A new episode of an analysed fingerprint reuses the earlier findings for | 21600 s |

Findings are stored on the incident, written into the ticket description and added to an existing ticket as a comment. The engine waits up to 420 seconds for the answer. On the `strands-agent` side, one analysis runs per incident and evidence hash.

## Fixing the cause in code

The engine queues an automatic `code_change` only when the analyser is configured (`CODE_ANALYSER_URL`), the incident is live and ticketed, and the investigation returned root causes without a `partial` status. The enabled `code_change` policy must allow both the family and the confidence level. Without that policy block there is no automatic request.

To see what the code analyser did, open the incident's **Azure DevOps work item**. A dry run adds a comment showing the proposed edits without pushing them; if the analyser opens a pull request, the comment links to it. Rejected changes and routing failures also produce comments.

For the recorded result, even when there is no ticket comment, call `GET /v1/incidents/{id}` and look at `code_change.status` in the JSON response. For example, `no_recipe` means the analyser found no suitable runbook; `pr_open` means it opened a pull request, linked in `code_change.pr_url`. This is the status of the **code fix**.

The engine checks the pull request in its repository every `CODE_CHANGE_POLL_SECONDS` (default 20). It records a merge or abandonment as an event and ticket comment. A post-merge recovery that reaches `RESOLVED` or `CLOSED` marks the fix `verified` (`fix_verified`). If active sources remain after `verify_after_seconds`, the engine records `fix_not_effective` once; a later recovery can still verify the fix.

## Vulnerabilities

The engine also holds the vulnerability register of the cluster it serves (tables from migrations `008` to `012`, code in `engine/vulns.py`): `vuln-collector` posts one image at a time and a sweep at the end of each pass, the engine opens **one ticket per application** (a Product Backlog Item with a Task per remediation action, written through the `ado_task_create`, `ado_task_update` and `ado_task_state` outbox actions), and a person's fix request goes to the CVE Remediation Agent (`vuln_propose`) and then to the code analyser (`vuln_fix`). The engine follows those pull requests like incident ones and comments on the ticket when they change.

Vulnerability management is off by default. When enabled, it starts in dry run: the engine shows which tickets it would open without creating them. See [Vulnerability management](vulnerabilities.md) for setup and limits.

## Outbox

The engine writes outbound actions to `outbox` in the same transaction as the state change, with an idempotency key. Separate workers deliver ticket actions (`ado_create`, `ado_comment`, `ado_resolve`, `ado_reopen`, `ado_group_link`, `ado_task_create`, `ado_task_update`, `ado_task_state`), analyses (`investigate`, `vuln_propose`) and code changes (`code_change`, `vuln_fix`). Ticket creation first looks for the incident's `INC-...` tag to avoid creating a second ticket on retry.

Use `GET /v1/outbox?state=failed` for actions awaiting retry and `?state=dead` for actions that will not retry. By default retry delays back off from 30 seconds to 30 minutes. A non-retriable error or an eighth failed attempt marks the action `dead`.

## Modes

| `ENGINE_MODE`                | Behaviour                                                                                                                                                        |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `shadow` (the image default) | Tracks incidents and records what it would do as outbox rows in state `shadow`. Nothing is delivered. Use it to tune the policy on live data                   |
| `active`                     | Delivers tickets and analyses. On the first start in this mode, shadow rows are superseded and incidents that already asked for a ticket get their create queued |

The Terraform module example runs `active`, and the `strands-agent` chart refuses to render unless the engine is enabled in `active` mode.

## HTTP API

Start with `GET /readyz` for database readiness, mode and policy version. For a specific incident, `GET /v1/incidents/{id}` shows the timeline, findings and any code-change outcome. If an action is missing, check the [outbox](#outbox) before requesting it again.

- [Signal intake](api.md#signals-in): k8sengine, Alertmanager and normalised events. Without a queue, processing happens inside the request; with `SIGNAL_QUEUE_URL`, a queued response means accepted for processing, not confirmed as an incident.
- [Incidents and tickets](api.md#incidents-and-tickets): search incidents, follow pull requests, request a ticket or code change, inspect action counts, adopt legacy tickets or import closed history.
- [Vulnerability register](api.md#vulnerability-register): ingestion, findings, application tasks and fix requests.
- [Runbook API](api.md#runbooks): validation, writes, version checks and audit history. For a worked example, see [Manage runbooks from a pipeline](runbooks.md#manage-runbooks-from-a-pipeline).

## Try it locally

No database and no credentials are needed: without `DB_HOST` the engine keeps everything in memory, in `shadow` mode.

```bash
cd src/incident-engine
pip install -r requirements.txt
POLICY_PATH=$PWD/policy/default.yaml CLUSTER_NAME=local ENVIRONMENT_NAME=local \
  python3 -m uvicorn app:app --host 127.0.0.1 --port 8097
```

```bash
curl -s -X POST http://127.0.0.1:8097/v1/k8sengine -H 'Content-Type: application/json' -d '{
  "incident_id": "demo-1", "incident_key": "oom-test/api/oom",
  "namespace": "oom-test", "workload": "api", "severity": "critical",
  "summary": "Pod oom-test/api-x is failing",
  "signals": {"name": "api-x", "phase": "Running", "reasons": ["OOMKilled"], "restart_count": 4}
}'
curl -s http://127.0.0.1:8097/v1/incidents   # OBSERVED, SEV2, failure family oom
curl -s http://127.0.0.1:8097/v1/report
```

Send the same payload again with a **new `incident_id`**, for example `demo-2`: repeating `demo-1` does not count as another observation from k8sengine. The default SEV2 policy needs two observations. Its thresholds are 120 seconds to confirm and 180 seconds to request a ticket, **both measured from first seen**; the timer evaluates every 30 seconds. Inspect `/v1/incidents` and `/v1/outbox` after those intervals: the resulting `ado_create` is recorded in state `shadow`, not delivered. The engine's own configuration (database, Azure DevOps, queue, timeouts) is listed in `src/incident-engine/README.md`.
