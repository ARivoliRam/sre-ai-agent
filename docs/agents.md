# The agent team

Every agent, every delegation and every tool allowlist is declared in one place, `sre_agents/registry.py`. Prompts, delegation tools and the `GET /agents` report are all derived from it.

The team is eight model-driven agents. Around it sit services that are not agents and have no model: the [incident engine](incident-engine.md), `k8sengine` and the MCP servers. The [code analyser](code-analyser.md) is a separate service with two agents of its own, whose tools the Code Analyser Agent of the team uses; the panel of the UI shows it as one row:

![The Agent team panel of the Ask AI page: Prime, Incident Manager, four specialists and the Code Analyser, each with a status dot](img/agent-team-panel.png){ width="320" loading=lazy }

This screenshot predates the CVE Remediation Agent. The team shown by a running service depends on which specialist MCP sources are configured; use `GET /agents` to see the current team.

The dot of a specialist says that its MCP server is **configured**, not that it answers right now; [Check that the agents are active](#check-that-the-agents-are-active) shows how to test the rest. The chevron before the panel title folds the list to a row of status dots (hover a dot for the agent and its status) and unfolds it again; the browser remembers the choice.

## Agents

| Agent | Role | Reaches | Modes |
| --- | --- | --- | --- |
| Prime | Landing point. Routes chat questions and returns the answer | `ask_*` delegation tools only | none |
| Incident Manager | Root-cause analysis and coordination across metrics, dashboards, cluster state and tickets | `ask_*` delegation tools only | none |
| Prometheus Agent | Metric values and trends (PromQL), charts of every kind, firing alerts, alerting and recording rules, scrape target health | `prometheus-mcp` (`PROMETHEUS_MCP_URL`) | `read` |
| Grafana Agent | Dashboards and panels, datasources, Grafana alert routing and contact points | `grafana-mcp` (`GRAFANA_MCP_URL`) | `read` |
| Kubernetes Agent | Live cluster state: pods, events, logs, resource usage, nodes, workload and network resources allowed by RBAC | `kubernetes-mcp` (`KUBERNETES_MCP_URL`), or for `investigate` the hosted Amazon EKS MCP (`EKS_MCP_URL`) | `investigate`, `remediate` |
| Azure DevOps Agent | Work items (Bugs and PBIs): look up, comments, projects, teams | `azure-devops-mcp` (`AZURE_DEVOPS_MCP_URL`) | `read`, `write` |
| Code Analyser Agent | Which repository an app is deployed from, Terraform and module versions of a defined repository, the Renovate bot and its pull requests. Read-only in chat: it opens no pull request. See [Dependency updates and Renovate](renovate.md) | the code analyser's MCP server (`CODE_ANALYSER_MCP_URL`, SSE at `/mcp/sse`) | `read` in chat |
| CVE Remediation Agent | Vulnerabilities of the images that run in the cluster (from Trivy Operator): which CVEs are open per severity, which applications they affect, which are fixable, which application has a ticket (one PBI with an owner and a task per remediation action) or why not, how fresh the scan data is, which fix pull requests are open. Read-only: it cannot ask for a fix, a person does that on the Vulnerabilities page. See [Vulnerability management](vulnerabilities.md#the-cve-remediation-agent) | the incident engine's MCP server (`VULNERABILITY_MCP_URL`, SSE at `/mcp/sse`) | `read` in chat |

Parents never hold raw MCP tools. They hold one delegation tool per specialist (`ask_prometheus_agent`, `ask_grafana_agent`, `ask_kubernetes_agent`, `ask_azure_devops_agent`, `ask_code_analyser_agent`, `ask_cve_remediation_agent`) plus `ask_incident_manager`. There is no generic "delegate to agent X" tool.

A specialist's delegation tool takes a `task` and an optional `context`. The task must be self-contained, because the specialist cannot see the conversation: it names the entity, the time window and exactly what to return.

## Who can call whom

Read across each row: ✅ means the caller can ask that agent directly when configured; ❌ means it cannot. `--` marks the same agent (for example, Prime to Prime), so delegation does not apply. Returning an answer to a caller does not count as a new call.

| Caller ↓ / Target → | Prime | Incident Manager | Prometheus | Grafana | Kubernetes | Azure DevOps | Code Analyser | CVE Remediation |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Prime** | `--` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Incident Manager** | ❌ | `--` | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ |
| **Prometheus** | ❌ | ❌ | `--` | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Grafana** | ❌ | ❌ | ❌ | `--` | ❌ | ❌ | ❌ | ❌ |
| **Kubernetes** | ❌ | ❌ | ❌ | ❌ | `--` | ❌ | ❌ | ❌ |
| **Azure DevOps** | ❌ | ❌ | ❌ | ❌ | ❌ | `--` | ❌ | ❌ |
| **Code Analyser** | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | `--` | ❌ |
| **CVE Remediation** | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | `--` |

For example, Prime can ask Kubernetes directly or indirectly through the Incident Manager. The CVE Remediation Agent cannot call the Code Analyser Agent: the **incident engine** forwards a fix proposal to the code analyser **service** in a separate workflow.

The default delegation caps are 3 for Prime in chat (`PRIME_MAX_DELEGATIONS`) and 6 for the Incident Manager during investigation (`INCIDENT_MANAGER_MAX_DELEGATIONS`). A ✅ indicates a route, not permission to write; see [Modes](#modes).

A specialist whose MCP server URL is not set is left out of its parent's tools. `/investigate` has no Prime: the service starts the Incident Manager (`rca`) directly with the verbatim incident payload, because Prime would only relay the payload and re-type the findings (two model calls, each one more exposure to a slow provider).

## Modes

A mode decides which of a specialist's tools are bound.

| Mode | Tools |
| --- | --- |
| `read` | Read-only tools of the specialist's server |
| `investigate` | Kubernetes read tools: `pods_list`, `pods_get`, `pods_log`, `pods_top`, `resources_list`, `resources_get`, `events_list`, `namespaces_list`, nodes and projects |
| `remediate` | The `investigate` tools plus `resources_create_or_update`, `resources_patch`, `resources_scale` and `pods_delete`; only with a single-use grant (see [Guardrails](guardrails.md)) |
| `write` | Privileged tool set for an authorized service workflow. Chat binds Azure DevOps and Code Analyser tools in read mode |

## How agents communicate

Agents never talk to each other directly and share no memory. The only channel is the **delegation tool**: a parent agent calls `ask_<specialist>` like any other tool, the platform builds the specialist for that one call, and the specialist's answer comes back as the tool result.

```mermaid
sequenceDiagram
    autonumber
    participant U as Operator or incident engine
    participant S as strands-agent (service code)
    participant P as Prime
    participant M as Incident Manager
    participant K as Kubernetes Agent
    participant R as Prometheus Agent
    participant X as MCP servers

    U->>S: POST /agent/ask
    S->>S: RequestScope: deadline, budgets, trace
    S->>P: question, incident record, last 8 turns
    P->>M: ask_incident_manager(task, context)
    par independent specialists run at the same time
        M->>K: ask_kubernetes_agent(task, context)
        K->>X: allowlisted tool calls
        K-->>M: subagent_result (kubernetes)
    and
        M->>R: ask_prometheus_agent(task, context)
        R->>X: allowlisted tool calls
        R-->>M: subagent_result (prometheus)
    end
    M-->>P: subagent_result (incident_manager)
    P-->>S: answer
    S-->>U: answer, agents_used, trace
```

`POST /investigate` runs the same way without the Prime lane: the service starts the Incident Manager itself.

1. **Request.** `/agent/ask` (chat) or `/investigate` (the engine) creates a `RequestScope`: the deadline, the cancel flag, the tool-call counters, the MCP connections, the delegation trace and the usage totals of this one request. Every agent of the request shares it.
2. **Brief.** A parent calls the delegation tool of one child with a `task` and an optional `context`. The task is self-contained, because the child cannot see the conversation. Both are clipped to `MAX_BRIEF_CHARS`.
3. **Child.** The platform builds the child fresh for this call: its own model, its own system prompt, one MCP client and only the tools its mode allows. Nothing is kept from an earlier call or request.
4. **Work.** The child makes its tool calls (several at once when they are independent) and answers in text.
5. **Reply.** The answer reaches the parent wrapped in `<subagent_result agent="..." mode="...">`, clipped to `MAX_REPLY_CHARS`. A parent can call several children in one turn and they run in parallel, so the time is that of the slowest.
6. **Answer.** The root agent writes the final answer. When the Incident Manager was the only tool Prime called and it answered, a hook ends Prime's turn with that answer as it is, instead of paying for a second model call that rewrites it.

What travels in each direction:

| Part | Rule |
| --- | --- |
| Direction | Parent to child with a brief, child to parent with one reply. A child holds no delegation tool, so there is no call sideways or upwards |
| Depth | At most two levels: Prime, Incident Manager, specialist |
| Caller | A model, or platform code. A call issued by code starts with `DIRECTIVE (issued by platform code; ...)`, which is how the ticket update after an approved fix is told apart from a model's request |
| Reply markers | A reply starts with `OUT_OF_SCOPE` when the question is not the specialist's, `ERROR:` when it failed, `UNAVAILABLE:` when its server cannot be reached, `BUDGET_EXHAUSTED:` when the time budget stopped it (the raw results it had already collected follow, unreviewed); otherwise it is the answer |
| Failure | A failed or unreachable specialist never raises: the parent gets the marker and is told to continue without it and list it under gaps |
| Trace outcome | Each delegation is recorded as `ok`, `out_of_scope`, `unavailable`, `error` or `deadline` (the time budget stopped it, or kept it from starting) |
| Incident intake | `/investigate` starts the Incident Manager directly, so an analysis always sees the verbatim incident payload |

The incident engine, `k8sengine` and the code analyser are services outside this delegation channel. The engine calls `/investigate` and `/vulnerability-proposals` on `strands-agent`. The service can add incident records to a chat question; separately, the Code Analyser Agent and CVE Remediation Agent have read-only MCP tools backed by the analyser and incident engine respectively.

## How communication is protected

These properties hold whatever a model says, because code enforces them. The prompt is guidance, never the boundary.

| Property | How it is preserved |
| --- | --- |
| Fixed topology | The delegation graph is the `PROFILES` of the registry. A parent holds one `ask_*` tool per allowed child and no generic "delegate to agent X" tool. A specialist whose MCP URL is not set is left out of its parent's tools |
| No sideways or upward calls | Specialists hold their MCP tools only. Nothing a model writes can add an edge |
| Replies are data, not instructions | A reply is wrapped in `<subagent_result>` delimiters, an attempt to close or reopen the tag inside a reply is escaped (`&lt;`), and the parent's prompt treats the content as data |
| Bounded messages | Briefs and replies are clipped to `MAX_BRIEF_CHARS` and `MAX_REPLY_CHARS`; a tool result a specialist keeps is clipped to `TOOL_RESULT_MAX_CHARS` |
| Bounded fan-out | `PRIME_MAX_DELEGATIONS` (3) and `INCIDENT_MANAGER_MAX_DELEGATIONS` (6) per run; `SUBAGENT_MAX_TOOL_CALLS` (5) per specialist and `REQUEST_MAX_TOOL_CALLS` (60) per request, counted under a lock so parallel calls are exact. A call over the limit is cancelled with a message telling the model to answer with what it has |
| Bounded time | `CHAT_DEADLINE_SECONDS` (150) and `ANALYSIS_DEADLINE_SECONDS` (240) are shared by every agent of the request. The last `FINAL_ANSWER_RESERVE_SECONDS` (30) are kept for the final answer: after the rest no tool call, delegation or specialist model call starts, and a specialist runs at most `SPECIALIST_MAX_SECONDS` (90). See [Time budget](#time-budget-and-incomplete-investigations) |
| The user can stop it | `POST /agent/cancel` sets the flag on the request's scope: no further delegation or tool call starts, and the agents wrap up with what they have |
| Least tools per child | Each specialist is bound per mode to an allowlist; everything else is reported and never bound (see [Tool isolation](guardrails.md#tool-isolation)) |
| Scoped arguments | Hooks reject unscoped bulk reads, secret reads, writes outside the approved namespace and calls for another cluster before the call is made |
| Writes are not negotiated between agents | A write needs a platform-issued directive or a single-use grant from a human click (Kubernetes); nothing typed in the chat enables one. A reply from one agent to another can never enable it |
| Fail soft | An unreachable server or a failed child becomes a marker the parent reads and reports, never an exception that ends the request |
| A cut-off reply is not a failed one | When the model stops at its output limit, the agent is asked once more for a short final answer without tools. If that is cut off too, the text it had written is returned with a note. Only a reply with no text at all becomes `ERROR:`. A directive from platform code keeps failing loudly, because its exact format would not survive a shortened retry. `MAX_OUTPUT_TOKENS` raises the limit itself (see [Configuration](configuration.md#limits)) |
| One request, one answer | An identical read delegation (same child, mode, task and context) in one request reuses the completed reply, also when two arrive at the same moment. Writes and failed replies are never reused, and nothing is cached across requests |
| No memory | Every agent is built fresh per request and keeps nothing between requests; history is added to the question by the service from the database |
| Auditable | The `trace` of a response, the query log row (`agents_used`, tools, tokens, cost, trace id), the metric `sre_agent_delegations_total` (`caller`, `callee`, `mode`, `outcome`) and, with tracing on, one Tempo trace per request with the Strands spans nested under it |

The model can still choose badly inside these walls, for example put dependent calls in separate turns, or ask a specialist for something outside its scope. The result is `out_of_scope`, a gap in the answer or a rejected call, not a wider permission.

## Time budget and incomplete investigations

Every agent of a request shares one deadline (`CHAT_DEADLINE_SECONDS`, `ANALYSIS_DEADLINE_SECONDS`). The request moves through three phases, each reached once and never left:

| Phase | From | What stops |
| --- | --- | --- |
| `investigating` | the start | nothing |
| `wrapping_up` | the deadline minus `FINAL_ANSWER_RESERVE_SECONDS` | no new tool call, delegation or specialist model call; a specialist still running is cancelled (or, when stuck in a model call, given up on after one second) and returns the raw results it had collected, starting `BUDGET_EXHAUSTED:` |
| `budget_exhausted` | the deadline | no model call at all; the manager's answer is built in code from the specialists' replies (a tool-less chat answer, or low-confidence findings), or the request fails when nothing was collected, so the engine retries |

A specialist is also stopped after `SPECIALIST_MAX_SECONDS`, which is what keeps one slow source from holding the manager (and the fast sources' results) until the deadline: the manager's next model call starts when the slowest delegation of its turn returns.

The model call itself is bounded by the Bedrock client. Every request opens a fresh connection (`Connection: close`), because a keep-alive connection that sat idle for several minutes is dropped silently by the network and its first request then hangs until the read timeout; a connection that still goes quiet is abandoned after `BEDROCK_READ_TIMEOUT_SECONDS` and the call is retried on a new one. The wait is reported per call (`bedrock.time_to_response_ms`, `bedrock.attempts`, `bedrock.idle_before_call_s` on the model span, a `bedrock.attempt_failed` span event and the `sre_agent_bedrock_attempt_failures_total` and `sre_agent_bedrock_time_to_response_seconds` metrics). This replaced a 120 second silent wait (the SDK's default read timeout) that hit the first call after a connection had been idle for about seven minutes: one analysis lost 241 of its 283 seconds to two such waits.

The platform, not the model, records what an analysis established. The findings of `/investigate` carry:

| Field | Meaning |
| --- | --- |
| `investigation_status` | `complete`, or `partial` when a specialist failed outright, was unreachable, returned no tool result or had calls cut short by the time budget (a failed call beside successful ones only shows in `failed_calls`) |
| `budget_exhausted` | The time budget cut work short |
| `sources` | Per specialist: `status` (`ok`, `partial`, `budget_exhausted`, `unavailable`, `error`, `no_evidence`), `successful_calls`, `failed_calls`, `rejected_calls` |
| `missing_evidence` | One line per source that did not complete; the same lines head `gaps` |
| `elapsed_ms` | Time from the start of the request |

A `partial` investigation is capped at `confidence: low`, the ticket opens with an "Investigation incomplete" banner, and the incident engine never asks the code analyser for a fix from it. The span of the analysis carries `sre_agent.investigation_status`, `sre_agent.budget_exhausted` and per-source status attributes, because a run that finished can still be incomplete.

## Alert-driven incidents

The incident engine turns every Alertmanager alert into an incident of its own (family `alert:<alertname in lowercase>`, for example `alert:cputhrottlinghigh`) and applies its policy for tickets. The Incident Manager never opens or closes one: it analyses. So that it can analyse an alert it has not seen before, the service hands it the live alert instead of letting it rediscover it:

| Where | What the agents get |
| --- | --- |
| `POST /investigate` for an `alert:` incident | A `firing_alerts` block in the incident brief: alert name, severity, namespace and workload, the `container`, `pod` or `node` label, how long it has been firing and the rule's description (for example "27% throttling of CPU ... for container auth"). Prometheus is listed first in `suggested_agents` |
| A chat question that mentions alerts or what is firing | A "Firing alerts" block from the last Alertmanager snapshot (at most 15, live ones first), with a routing hint: "what is firing" is answered from the block without an agent, "why" and "what do we do" go to the Incident Manager with the alert rows as context. Without a snapshot the block says so and the Prometheus agent reads `list_alerts` |
| A chat question about an incident id | The alerts of that incident's workload, when there are any |

The Incident Manager's prompt carries a generic runbook for these cases: name the object from the labels, read the rule's value and threshold over the last hours, make one bundled Kubernetes read, and conclude with a class of cause backed by numbers. A table maps alert classes to what to establish and the usual fix: CPU throttling (per container throttled share against the limit, probes that start a process), pods and rollouts not ready, failed jobs, node conditions, volumes filling up, targets down, an autoscaler at its maximum, application error rate and latency, certificate expiry and the always-firing `Watchdog`. Any other alert follows the same procedure.

The agents cannot create tickets for an alert. The incident engine already does that by policy, and the chat is read-only, so it creates none on request either. To let the analyser fix a recurring alert in code, add a [runbook](runbooks.md#variation-raise-a-cpu-limit) for its family.

### The chat does not open pull requests

The chat is read-only: a message that asks for a pull request, a version update or a ticket is declined before any agent runs (see [Guardrails](guardrails.md#the-chat-is-read-only-and-on-topic)), and Prime has no `request_code_change` tool. The engine call behind that tool, `POST /v1/incidents/{id}/code-change`, still exists for other callers. The analyser opens a pull request only on the engine's own path, inside a runbook that matches the incident and a repository map entry that owns the file, so it can end as `no_recipe` or `repo_unresolved`; and an alert that is suppressed or inhibited (an `info` alert held back by `InfoInhibitor`, for example) is never reported to the engine, so it has no incident to attach a fix to.

## Bounded workflows

Two common questions are answered by code instead of letting the model plan the calls. This is faster, cheaper and predictable.

**Cluster health summary.** The standalone request "Give me a cluster health summary" runs the Kubernetes specialist with exactly three reads in one turn: Node `resources_list`, `pods_list` for pods that are not running or completed, and `events_list` for Pod warnings. Arguments are pinned in code, duplicate calls are rejected, rows are capped at ten per section with an explicit count of omitted rows, and anything that failed is reported as a gap, never as "zero".

**Pod restart inventory.** A plain "which pods restarted in the last 24 hours" request, for one namespace or the whole cluster and optionally with "why", runs two specialists in sequence:

1. The Prometheus specialist runs one instant query for restart increases (three queries when "why" is asked, to add the last termination reason and exit code).
2. Only if there are candidates, the Kubernetes specialist makes one `pods_list` call and joins the live status.

Neither workflow calls Prime's or the Incident Manager's model. Anything that names a pod or workload, asks for logs, events, limits or a fix, spans several namespaces or windows, or writes goes through normal routing. Both workflows pin `kubernetes-mcp` tool names, so they are skipped while the [hosted EKS backend](#hosted-eks-backend) answers investigations; those questions go through normal routing instead.

## Charts

The Prometheus Agent draws charts when `CHARTS_ENABLED` is on, `PROMETHEUS_URL` is set and the `plotly` package is installed. It has two tools, because a trend and a comparison are different questions. The platform queries Prometheus itself and builds the figure; the model only chooses the query, the chart type and the unit, and gets back a short summary and a marker to place in its answer, so no data point becomes a token.

| You ask for | Tool | `chart_type` |
| --- | --- | --- |
| How a value changes over time | `generate_timeseries_chart_payload` | `line` |
| A share or total over time, filled | `generate_timeseries_chart_payload` | `area`, `stacked_area` |
| Values per interval (hourly averages, restarts per 30 minutes) | `generate_timeseries_chart_payload` | `bar`, `stacked_bar` |
| Many similar series at a glance, or a latency distribution over time | `generate_timeseries_chart_payload` | `heatmap` |
| How sampled values are distributed | `generate_timeseries_chart_payload` | `histogram` |
| A ranking or comparison at one moment (top pods, delegations per caller, totals over the last 3 hours) | `generate_category_chart_payload` | `hbar` (default), `bar` |
| The share of a total | `generate_category_chart_payload` | `pie`, `donut` |
| A value against its limit | `generate_category_chart_payload` | `gauge` |
| Two metrics against each other | `generate_category_chart_payload` | `scatter` |

Usage rankings are charted without being asked, by the models and not by code. A question such as "Which namespaces use the most CPU and memory?" (which entities use the most or least of a resource, top N, a comparison on a metric) is routed by Prime to the Prometheus Agent with a brief that already asks for the charts. The agent draws one horizontal-bar ranking per resource (CPU in cores, memory working set in bytes, top 10, grouped by the entity named) and answers with the charts and one sentence naming the three largest values. Without a chart tool it answers with a short text ranking. The rule lives in `prompts/prime.md` (routing rule 6) and `prompts/prometheus.md` ("Usage rankings and comparisons are always charted"); a model can still ignore it, so check the answer after changing either prompt.

Rules worth knowing:

- **A total over a window is not a time series.** "Delegations per caller in the last 3 hours" is one instant query such as `sum by (caller) (increase(sre_agent_delegations_total[3h]))` drawn as horizontal bars. A bar chart with one three-hour bucket is the wrong tool, because bars start and end on round UTC boundaries and leave out the bucket that is still open.
- **Bars show which hours they cover.** Bar steps may be any of 15 s, 30 s, 1, 2, 5, 10, 15, 20, 30 minutes, 1, 2, 3, 4, 6, 8, 12 hours or a day. With 12 bars or fewer, the axis has a tick at every bucket boundary.
- **A latency heatmap** takes the `_bucket` series of a histogram aggregated as `sum by (le) (increase(<metric>_bucket[5m]))`: the cumulative buckets become per-bucket counts, one row per bucket, up to 40.
- **Limits:** 1 to 4 queries per chart, at most 8 series (40 for histogram buckets), 500 points per series, `top_n` of 10 by default and at most 25 categories, pies of at most 8 slices (the rest become "other"), up to 4 gauges, 100 scatter points, 3 charts per request over both tools, and 400 KB per chart. A request outside a limit gets a message that tells the model how to aggregate.
- **What the page offers:** every chart can be exported as CSV and as a PNG, is themed to the page, and falls back to a table of the numbers if plotly.js cannot load. Captions show the time zone, for example "12:00 GMT". The payload format is described under [Chart payloads](api.md#chart-payloads).

## Hosted EKS backend

The Kubernetes Agent has two backends. By default it uses the in-cluster `kubernetes-mcp`. When `EKS_MCP_URL` is set (chart value `global.mcp.eksHosted.enabled`, module input `mcp.eks_hosted.enabled`) it uses the AWS-hosted [Amazon EKS MCP server](https://docs.aws.amazon.com/eks/latest/userguide/eks-mcp-introduction.html) for `investigate` mode instead. `remediate` mode always stays on `kubernetes-mcp`, because its write access is pinned to the approved namespace by Kubernetes RBAC.

| | In-cluster `kubernetes-mcp` | Hosted Amazon EKS MCP |
| --- | --- | --- |
| Runs | A pod in the `sre-agent` namespace | AWS-managed, called over HTTPS with SigV4 (service `eks-mcp`) using the Pod Identity role of `strands-agent` |
| Reads | Pods, events, logs, resource usage, nodes, any resource | `list_k8s_resources`, `read_k8s_resource`, `get_pod_logs`, `get_k8s_events`, `list_api_versions`, `get_eks_insights`, `describe_eks_resource`, `list_eks_resources`, `get_eks_vpc_config`, `search_eks_troubleshooting_guide`, `search_eks_documentation` |
| Writes | Only in `remediate` mode | Never bound: `manage_k8s_resource`, `apply_yaml`, `manage_eks_stacks` and `add_inline_policy` are denied |
| Access control | The chart ClusterRole | IAM (`eks-mcp:InvokeMcp`, `eks-mcp:CallReadOnlyTool`) plus an EKS access entry with a read-only access policy |

Differences you will notice with the hosted backend:

- It is a preview service and can change or fail transiently. If it cannot be reached (an IAM or organization policy denial, an outage, or an empty `EKS_CLUSTER_NAME`), the agent uses `kubernetes-mcp` for that request, logs `hosted_backend_fallback`, and tries the hosted server again after 60 seconds. Without `kubernetes-mcp` the Kubernetes Agent is reported unavailable.
- There is no CPU or memory usage tool; use the Prometheus Agent for that.
- `get_k8s_events` needs the kind and name of one object. Cluster-wide warnings come from `list_k8s_resources` on `Event` with a `field_selector`.
- `list_k8s_resources` must be scoped by a namespace or a selector; only `Node` and `Namespace` may be listed without one.
- Every call must carry `cluster_name` equal to `EKS_CLUSTER_NAME`; code rejects any other cluster.
- Secrets are blocked the same way as before (`kind: Secret` is rejected), and the server redacts common secret patterns in its replies.

The agent's prompt is `prompts/kubernetes_eks.md` and `GET /agents` reports the backend per mode (`source`).

## Prompts

Each agent's system prompt is a Markdown file in `prompts/<agent>.md` (`prime`, `incident_manager`, `prometheus`, `grafana`, `kubernetes`, `kubernetes_eks`, `azure_devops`). At start-up a self-check confirms that every prompt exists. If one is missing, the service stays in single-agent mode instead of failing. Tool-specific gotchas belong in the prompt of the agent that owns the tool.

## Check that the agents are active

"Active" has four levels. Check them in this order:

| Question | How to answer it | Healthy |
| --- | --- | --- |
| Is the team switched on? | `active` in `GET /agents`; the chip above the team panel (**Multi-agent** or **Single agent**); the start-up log line `multi_agent_enabled` or `multi_agent_disabled` with its `problems` | `true`, **Multi-agent**, `multi_agent_enabled` |
| Is each specialist configured? | `subagents.<name>.configured`, which is true when its MCP URL is set; the dot in the team panel | `true`, green dot |
| Can each specialist reach its server, and with which tools? | `GET /agents?connect=true`: a connection per server, and per mode the tools bound and withheld | no `error`, the expected tools in `bound` |
| Does a real request use them? | `agents_used` and `trace` of a `POST /agent/ask`; the metric `sre_agent_delegations_total`; the query log | the specialist appears with outcome `ok` |

`active` is false when `MULTI_AGENT_ENABLED` is off, when the `sre_agents` package cannot be imported, or when a prompt file is missing. The service then stays in **single-agent mode** instead of failing, and every question is answered by one agent that holds all the tools.

### `GET /agents`

The endpoint is on `strands-agent`; through the Ask AI ingress it is `/api/agents`, and it needs the same sign-in as the page. From a terminal with cluster access:

```bash
kubectl -n sre-agent port-forward deploy/strands-agent 8080:8080 &

# Fast: no MCP connection, answers from configuration
curl -s 'http://127.0.0.1:8080/agents?connect=false' | jq '{active, subagents: (.subagents | map_values(.configured))}'

# Thorough: connects to every configured server and lists the tools per mode
curl -s 'http://127.0.0.1:8080/agents?connect=true' \
  | jq '.subagents | map_values(.modes | map_values({bound: (.bound | length), withheld: (.withheld | length), unlisted, allowlisted_but_missing}))'
```

A staging answer without connecting, trimmed:

```json
{
  "enabled": true,
  "active": true,
  "models": {"prime": "us.anthropic.claude-sonnet-5-5", "incident_manager": "us.anthropic.claude-sonnet-5-5", "subagents": "us.anthropic.claude-sonnet-5-5"},
  "prompt_cache": {"prime": true, "incident_manager": true, "subagents": true},
  "profiles": {
    "chat": {"parent": "prime", "delegates": [
      {"agent": "incident_manager", "mode": "rca"}, {"agent": "prometheus", "mode": "read"},
      {"agent": "grafana", "mode": "read"}, {"agent": "kubernetes", "mode": "investigate"},
      {"agent": "azure_devops", "mode": "gated"}]},
    "rca": {"parent": "incident_manager", "delegates": [
      {"agent": "prometheus", "mode": "read"}, {"agent": "grafana", "mode": "read"},
      {"agent": "kubernetes", "mode": "investigate"}, {"agent": "azure_devops", "mode": "read"}]}
  },
  "subagents": {
    "prometheus": {"display": "Prometheus Agent", "source": "prometheus", "configured": true, "model": "us.anthropic.claude-sonnet-5-5", "prompt_cache": true, "modes": {}},
    "kubernetes": {"display": "Kubernetes Agent", "source": "kubernetes", "configured": true, "model": "us.anthropic.claude-sonnet-5-5", "prompt_cache": true, "modes": {}}
  }
}
```

| Field | Meaning |
| --- | --- |
| `enabled` | The `MULTI_AGENT_ENABLED` setting |
| `active` | The team is really running: enabled, importable and every prompt present |
| `models`, `prompt_cache` | The model per role, and whether prompt caching is on for it |
| `profiles` | The delegation graph per request type: the parent, and the children it may call with the mode of each edge. The registry labels the Azure DevOps and Code Analyser edges `gated` and `gated_code`. The chat handler resolves both to `read` |
| `subagents.<name>.configured` | The MCP URL of that specialist is set. A specialist that is not configured is left out of its parent's tools |
| `subagents.<name>.error` | With `connect=true`: the server could not be reached; the message is shortened |
| `subagents.<name>.modes.<mode>` | With `connect=true`, the tools of that mode, see below |

Per mode with `connect=true`:

| Field | Meaning |
| --- | --- |
| `bound` | The tools the specialist holds in this mode |
| `withheld` | Write tools the registry lists, kept back because the mode is not a write mode |
| `denied` | Tools that are never bound, for example `pods_exec`, `pods_run` and `resources_delete` of the Kubernetes server |
| `dropped` | Tools removed because another configured source covers them, for example the Prometheus tools of the Grafana server |
| `unlisted` | Tools the server offers that the registry does not list. They stay unbound until someone adds them, and each is logged once as `tool_not_allowlisted` |
| `allowlisted_but_missing` | Tools the registry lists that the server no longer offers, logged once as `allowlisted_tool_missing` |

A non-empty `unlisted` or `allowlisted_but_missing` after an image upgrade is the signal that an MCP server changed. Nothing breaks, but a tool you expect may be missing, or a new one is unused.

### Live or dead: there is no endpoint per agent

The agents are not processes. Each one is built inside the `strands-agent` pod for the length of one request and discarded, so none of them has an address or a health check of its own. What can be alive or dead is the model call and the **MCP server** behind a specialist. Check them like this:

| What | Endpoint or probe | What it proves |
| --- | --- | --- |
| The team (Prime, Incident Manager) | `GET /agents` on `strands-agent`: `active` | The team is switched on and its prompts load. The pod's own probes call `GET /healthz` |
| Prometheus Agent | `GET /agents?connect=true`, entry `subagents.prometheus`; server `http://prometheus-mcp.<ns>.svc.cluster.local:8080/mcp` | The MCP handshake and the tool list worked. The pod only has a TCP probe on 8080 |
| Grafana Agent | `subagents.grafana`; server `http://grafana-mcp.<ns>.svc.cluster.local:8000/mcp` | The same. TCP probe on 8000 |
| Kubernetes Agent | `subagents.kubernetes`; server `http://kubernetes-mcp.<ns>.svc.cluster.local:8080/mcp`, or the AWS-hosted server (`EKS_MCP_URL`) for investigations, which falls back to the in-cluster one and logs `hosted_backend_fallback` | The same. TCP probe on 8080 |
| Azure DevOps Agent | `subagents.azure_devops`; server `http://azure-devops-mcp.<ns>.svc.cluster.local:8080/sse` (SSE, not `/mcp`) | The same. TCP probe on 8080 |
| Bedrock (the model of every agent) | No endpoint. A failed model call shows as `error` in the `trace` of a request, and `GET /agents` does not call the model | Use [a live test](#a-live-test-through-a-request) |
| Code Analyser | `GET /readyz` on `code-analyser` (`503` until its Azure DevOps settings exist) and `GET /healthz`; the Ask AI row comes from the engine's `GET /v1/runbooks` field `code_analyser_configured` | The service is up and configured; it says nothing about the model or Azure DevOps |
| Incident engine | `GET /healthz` (liveness), `GET /readyz` (pings the database) | Up, and the database answers |
| `k8sengine` | No HTTP server: its poll loop touches a heartbeat file, and the probe fails when the file is older than 120 seconds | The loop is running, not hung |

A Kubernetes probe on an MCP server only proves that the port is open. `GET /agents?connect=true` is the check that really talks to it: a server that is down, wrong or slow appears as `error` on that specialist's entry, and in a request as `unavailable` in the `trace`. In both cases the other specialists keep working and the answer lists the missing one as a gap.

### A live test through a request

`POST /agent/ask` reports who took part. A question that needs a specialist proves the whole path (the model, the delegation, the MCP server and the tool):

```bash
curl -s http://127.0.0.1:8080/agent/ask -H 'Content-Type: application/json' \
  -d '{"question": "What is the current value of the Prometheus up metric?", "session_id": "check"}' \
  | jq '{agents_used, trace: [.trace[] | {to, mode, outcome, duration_ms}]}'
```

```json
{"agents_used": ["prime", "prometheus"], "trace": [{"to": "prometheus", "mode": "read", "outcome": "ok", "duration_ms": 3200}]}
```

The example shows one possible response; routing is model-driven and may differ. An `outcome` of `unavailable` names a specialist whose server cannot be reached, `error` a failed run and `deadline` a request that ran out of time. Over time, `sum by (callee, outcome) (rate(sre_agent_delegations_total[5m]))` shows the same per specialist.

### In the UI

The team panel reads `GET /agents?connect=false` once, when the page loads (the 20 second refresh of the page does not repeat it, so reload the page to see a change). Its dots show **configuration**, not reachability: green is "configured", grey is "not configured", and no colour yet means the answer has not arrived or the endpoint failed. Prime and the Incident Manager are green when `active` is true; each specialist is green when its `configured` is true. The **Code Analyser** row comes from the incident engine (`GET /runbooks`: `code_analyser_configured` and whether the engine policy asks it); grey with the hint "Switched off in the incident engine policy" means the analyser exists but the policy does not ask it. Use `connect=true` for the reachability check.

## See the pull requests of the analyser

The **Pull requests** page of the Ask AI page (in the left menu, shown when an incident engine is configured) lists the pull requests that the [code analyser](code-analyser.md) opened and those of [Renovate](renovate.md), grouped by application:

![The Pull requests page: pull requests grouped by application, with source, type, changes, status, last update and comments](img/pull-requests-page.png){ width="900" loading=lazy }

It reads `GET /code-changes?limit=100` (the engine's `/v1/code-changes`), asks again every 10 seconds while it is the page on screen (every 20 seconds otherwise) and puts the number of open pull requests on its menu entry. Each application is a row that folds and unfolds, with the number of its pull requests in brackets. The application is the app of the repository map that the repository belongs to, or the repository name when it hosts several apps. The filter above the table shows All, Open, Merged or Abandoned. The columns:

| Column | Meaning |
| --- | --- |
| Application / PR | `#<pull request id>` and the incident summary or the Renovate update title, a link to the pull request. Hover a row for the repository, branch and runbook |
| Source | **Renovate**, or **SRE agent** for a fix the code analyser opened for an incident |
| Type | **Dependency** (Renovate) or **Fix** (an incident). Hover for the update size or the runbook |
| Changes | Lines added and removed (`+12 −4`), counted from both sides of every changed file. When the change is too big to count (more than 25 files, a file over 300 KB, a binary file) it shows the number of files, and a dash while the numbers are not read yet |
| Status | See the table below |
| Updated | When the pull request last changed: when it closed for Renovate's, the latest of opened, merged or verified for an incident fix. Click the heading to sort; the applications follow the sort |
| Comments | The comments people wrote on the pull request (system messages of Azure DevOps do not count) |

The statuses:

| Status | Meaning |
| --- | --- |
| Open | The pull request is waiting for a reviewer |
| Merged | It was merged; the engine now watches whether the incident recovers |
| Verified | The incident recovered after the merge |
| Not effective | The incident was still unhealthy `verify_after_seconds` after the merge |
| Abandoned | The pull request was closed without a merge |

A merge or an abandon shows within about a minute. The engine asks Azure DevOps about every open pull request of an incident every `CODE_CHANGE_POLL_SECONDS` (20 seconds), Renovate's are read from Azure DevOps when the page asks (remembered for 15 seconds), and the page asks every 10 seconds. The lines and comments cost several Azure DevOps calls per pull request, so they are read at most twelve pull requests per refresh and remembered: a minute for an open pull request, 15 minutes for a finished one. A long list therefore fills in over the first minute.

The page is not in the menu when there is no incident engine, and says it is unavailable when the engine is older than the page. A failed refresh keeps the last list on screen.
