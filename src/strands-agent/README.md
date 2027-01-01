# TARS

**T.A.R.S.** stands for **Technical Assistant for Reliable Service**. It provides AI-powered operational support in both single-agent and team modes.

See the [Python package map](sre_agents/README.md) to trace requests and find the modules that handle them.

> **Current architecture (since 2026-10-22).** The incident engine (`../incident-engine`) owns incidents, ADO tickets and root-cause
> scheduling; this service no longer has SQLite, a PVC, `/analyze` or `/issues/review`. It reads its Open/Closed lists from the engine,
> answers chat, runs root-cause analyses on request (`POST /investigate`) and handles remediation approvals, keeping chat history, the
> query log and approvals in PostgreSQL (schema `strands`). Where this file or DESIGN.md still describes the old incident-memory
> lifecycle, treat it as history; the up-to-date description is "Where state lives" in `.github/skills/sre-agent/SKILL.md`.

## Quick Summary

**Strands** is an AI-powered SRE analyst that:

- Reads incidents from the incident engine (which receives k8sengine and Alertmanager signals)
- Analyzes them using AWS Bedrock Claude LLM (model configurable via `BEDROCK_MODEL_ID`, chart value `strands-agent.agent.bedrock.modelId`)
- Keeps chat history, the query log and remediation approvals in PostgreSQL; incident state lives in the incident engine
- Explains incidents on request of the engine (`POST /investigate`) and proposes human-approved fixes
- Generates root causes and recommendations for each investigation

## Browser k9s (Optional)

Ask AI can expose the real k9s terminal at `/k9s/` under its existing hostname and Entra/ALB login. The Kubernetes navigation item appears only when `global.k9sTerminal.enabled` is true. No additional login or AWS SSO credentials are required. This is an interactive human-operated terminal, separate from AI/MCP tools and their write restrictions.

**Access boundary:** the terminal is read-only, enforced twice. k9s starts with `--readonly`, which removes edit, delete, kill, shell, attach and transfer from the UI. The dedicated `k9s-terminal` service account is bound to a ClusterRole that the chart creates and that grants get, list and watch only: no Secrets, no `pods/exec`, no port-forward, no custom resources. Kubernetes denies every write even if k9s were bypassed. Users can still read everything that role covers, including pod logs and ConfigMaps, so confirm that the Entra application's assigned audience is approved to view cluster state. These are shared permissions, not each user's AWS SSO identity. Kubernetes requests carry the shared service-account identity; this does not provide per-user Kubernetes audit attribution. EKS audit logs are a cluster setting that this chart does not control.

The pod exposes only a verifying nginx gateway on port 7680. ttyd and the authentication verifier bind to pod localhost. The gateway verifies the existing `x-amzn-oidc-data` signature, exact ALB ARN, OIDC issuer/client and expiry before accepting HTTP requests or WebSocket upgrades. This protects the terminal even if the frontend is reached without going through the ALB. Missing tokens, invalid signatures and key-fetch failures fail closed. The ALB public-key endpoint must be reachable over trusted HTTPS from the pod. The NetworkPolicy additionally restricts gateway ingress to Ask AI pods when the cluster enforces network policies; it is not the authentication boundary.

Each browser connection has its own k9s process, temporary home/config/cache and kubeconfig referencing the rotating projected service-account token. Leaving the view closes that connection and stops its process. Reconnect starts a new session. At most eight clients can connect, and each process is limited to `k9s-terminal.sessionSeconds` (default/max 3600). Login tokens are checked when opening connections, not continuously over already-open WebSockets; logout or token expiry does not immediately terminate an existing terminal, which remains bounded by that process lifetime. Terminal tokens never enter browser storage. The image includes kubectl only to build the session kubeconfig and has no editor; no local AWS credentials or host files are mounted. Port-forwards bind inside the pod, not on the user's laptop, and are not automatically exposed through Ask AI.

### Build and Verify

From the repository root:

```bash
docker build --platform linux/amd64 -t ask-ai-k9s-terminal:dev src/k9s-terminal
```

On a corporate-inspected network, add `--secret id=corporate_ca,src=/usr/local/share/ca-certificates/corporate_inspection_certificate_chain.crt`. The CA is installed into the image trust store; do not disable TLS verification. The base image is digest-pinned, and ttyd/k9s/kubectl downloads are checked against their published SHA256 checksums. Scan the built image using the approved registry pipeline before publishing. ARM64 is supported by the build recipe but has not been runtime-tested.

```bash
docker run --rm --entrypoint python3 -e PYTHONPATH=/opt/k9s-terminal:/opt/python \
  -v "$PWD/src/k9s-terminal/tests:/opt/k9s-terminal/tests:ro" \
  ask-ai-k9s-terminal:dev -m unittest discover -s /opt/k9s-terminal/tests -v
```

This runs signature/expiry/configuration rejection tests, actual nginx/ttyd HTTP and WebSocket authentication tests, and session isolation/disconnect tests using real kubectl and a test k9s executable. It does not mutate a cluster. Build and publish through the approved ECR/Artifactory image pipeline, then use the published digest, not the local image ID, in `k9s-terminal.image.ref`.

### Enable

The terminal is off by default. Opt in per environment with the published image and the exact ARN of the Ask AI application load balancer:

```yaml
global:
  k9sTerminal:
    enabled: true
k9s-terminal:
  image:
    ref: <registry>/k9s-terminal:<tag>@sha256:<published-digest>
  albArn: <exact ARN of the existing Ask AI application load balancer>
  sessionSeconds: 3600
  oidc:
    issuer: <Entra issuer URL>
    clientSecretName: <Secret holding the OIDC client id>
```

Resolve the existing ALB by matching the DNS name from `kubectl -n sre-agent get ingress strands-agent` to `aws elbv2 describe-load-balancers`; do not substitute an ingress ARN, listener ARN or IAM role. Verify k9s/kubectl version compatibility with the cluster's Kubernetes version. The chart refuses to render the terminal without the ALB ARN, the OIDC issuer, the client Secret name and an image reference, and the Ask AI ingress needs its hostname and OIDC annotations.

The terminal, its Service, NetworkPolicy and admin binding are the chart's `k9s-terminal` subchart; the Ask AI nginx ConfigMap and its checksum annotation are in the `strands-agent` subchart, so enabling the terminal rolls Ask AI as well. After an upgrade, verify both Deployments are Ready, an already logged-in user opens Kubernetes without another login, unauthenticated direct gateway requests fail, and logs/exec/edit/scale/restart/delete work on a disposable workload. Confirm two browsers use separate sessions and ordinary Chat/Issues are unaffected. Nonassigned Entra users must remain denied by the existing application assignment policy.

To roll back, set `global.k9sTerminal.enabled: false` and upgrade: the terminal Deployment, Service and admin binding are removed. `/k9s/` returns 404 and the navigation entry disappears; existing Ask AI authentication remains unchanged.

## Who I Am

### Alertmanager intake

Set `ALERTMANAGER_URL` to enable read-only polling of `/api/v2/alerts` every 60 seconds (chart value `strands-agent.observability.alertmanagerUrl`; the default is the in-cluster kube-prometheus-stack Alertmanager service). The Alerts view and `GET /alerts/active` show all firing alerts immediately, including silenced/inhibited alerts; critical/error/fatal labels display as Error, other severities as Warning. Failed polls keep the last known alerts and mark the snapshot unavailable/stale. This is a display snapshot only: it creates no incidents. Alertmanager also pushes to the incident engine (`/v1/alertmanager`), which correlates the alerts with k8sengine's signals into one incident per workload problem.

I am TARS, an SRE incident analyst deployed as a FastAPI microservice. I work in a Kubernetes cluster, in the namespace the chart is installed into (`sre-agent` by default). The incident engine decides which pods and alerts are a real incident (restarting excessively, Failed/Pending, crashing, degraded) and calls me when it wants an explanation:

- A newly confirmed incident → one root-cause analysis
- Materially changed evidence (different failure type, severity or pod count) → one more analysis, at most every 15 minutes
- Operators ask me about incidents in the Ask AI chat, and approve or reject proposed fixes

## My Purpose

Replace noisy, duplicate incident alerting with **intelligent deduplication** and **context-aware analysis**. Instead of creating 10 tickets for the same failing pod, I create 1 ticket, then update it if things get worse, and suppress heartbeats if nothing changes.

This means SRE teams get:

- ✅ Real incidents that need action
- ❌ No duplicate noise
- 📊 Context-aware root causes from AI
- 📈 Escalation tracking (when things get worse)

## Architecture

```mermaid
flowchart LR
    K8S["Kubernetes Workloads\nPods • Events • Logs • Metrics"]
    K8SENGINE["k8sengine + Alertmanager\nDetect incidents"]
    STRANDS["Strands SRE Agent\nRoot-cause analysis, chat, approvals"]
    ENGINE["Incident engine\nincident state, tickets, RCA scheduling"]
    MEMORY[("PostgreSQL\nchat history, query log, approvals")]
    BEDROCK["Amazon Bedrock\nClaude Analysis"]
    MCP["Grafana MCP Server\nread-only tools: search, dashboard,\ndatasource, prometheus, alerting"]
    GRAFANA[("Grafana / Prometheus\nkube-prometheus-stack")]
    K8SMCP["Kubernetes MCP Server\npods, resources, events, namespaces\nread-only cluster-wide + scoped write RBAC\nper-namespace (e.g. oom-test)"]
    AUTOMATION["Automation & SRE Tools\nADO/Jira • UI • Notifications"]

    K8S -->|"Observability signals"| K8SENGINE
    K8SENGINE -->|"Signals"| ENGINE
    ENGINE -->|"POST /investigate"| STRANDS
    STRANDS -->|"Chat history, approvals"| MEMORY
    STRANDS -->|"Analyze confirmed incidents"| BEDROCK
    BEDROCK -->|"Causes and recommendations"| STRANDS
    STRANDS <-->|"Live dashboard/metric context\n(MCP tools, read-only)"| MCP
    MCP -->|"Query dashboards, datasources,\nPrometheus alerts"| GRAFANA
    STRANDS <-->|"Live pod/resource/event lookups\n(read-only cluster-wide; write only\nin explicitly granted namespaces)"| K8SMCP
    K8SMCP -->|"K8s API calls"| K8S
    ENGINE -->|"Create, comment, resolve tickets"| AUTOMATION
```

The Grafana MCP server only comes into play when `GRAFANA_MCP_URL` is configured (chart value `global.mcp.grafana.enabled`) — it gives the Strands agent read-only tools to pull live Grafana dashboard/Prometheus/alert context during analysis, instead of relying solely on the incident payload text. Write tools are always disabled (`--disable-write`).

The Kubernetes MCP server (`kubernetes-mcp`) comes into play when `KUBERNETES_MCP_URL` is configured (`global.mcp.kubernetes.enabled: true`) — it gives the Strands agent tools to inspect live pod/resource/event state instead of relying on stale incident payload data. It is read-only cluster-wide by default (`kubernetes-mcp.readOnly: true`); write access (`--read-only` flag removed) can be enabled per environment via `kubernetes-mcp.rbac.writeNamespaces`, but a namespace-scoped Kubernetes `Role`/`RoleBinding` (not just the app flag) is the actual enforcement boundary — writes outside the listed namespaces are rejected by the Kubernetes API itself with a 403, regardless of the MCP server's own read-only state.

In the multi-agent team the Kubernetes specialist can investigate through the AWS-hosted Amazon EKS MCP server instead: set `EKS_MCP_URL` (`global.mcp.eksHosted.enabled: true`) and `EKS_CLUSTER_NAME`. Calls are signed with SigV4 using the pod's IAM role, only read tools are bound, every call is pinned to that cluster, and remediation still uses `kubernetes-mcp`. The single-agent path ignores it. See `docs/agents.md`.

## Multi-agent team (optional, `MULTI_AGENT_ENABLED=true`)

Instead of one agent holding every MCP tool, the service can run as a team of Strands agents in the same pod. **Prime** is the landing point for the chat and for the incident engine's investigations; it routes to the **Incident Manager** (the SRE analyst role described above), which coordinates four specialists that each reach exactly one MCP server. Flag off keeps the single-agent path above, which is also the automatic fallback when a prompt file is missing at pod start.

```mermaid
flowchart TB
    USER["Operator chat\n/agent/ask"] --> PRIME
    ENGINE["Incident engine\n/investigate"] --> PRIME
    PRIME["Prime Agent\nrouting + final answer"]
    IM["Incident Manager\nRCA and coordination"]
    PROM["Prometheus Agent"]
    GRAF["Grafana Agent"]
    ADO["Azure DevOps Agent"]
    K8S["Kubernetes Agent"]

    PRIME -->|"incidents, why / root-cause questions"| IM
    PRIME -->|"plain lookups"| PROM
    PRIME -->|"plain lookups"| GRAF
    PRIME -->|"plain lookups"| ADO
    PRIME -->|"plain lookups (read-only)"| K8S
    IM --> PROM
    IM --> GRAF
    IM -->|"read-only"| ADO
    IM -->|"read-only"| K8S
    PROM --> PMCP["prometheus-mcp"]
    GRAF --> GMCP["grafana-mcp"]
    ADO --> AMCP["azure-devops-mcp"]
    K8S --> KMCP["kubernetes-mcp"]
    IM -->|"findings / root cause"| PRIME
```

![SRE agent team architecture](../../docs/sre-agent-multi-agent-architecture.png)

Interactive version (open in a browser: light/dark, guided views for incident flow, chat routing, tool isolation and memory/cache): [docs/sre-agent-multi-agent-architecture.html](../../docs/sre-agent-multi-agent-architecture.html). The pre-team, single-agent pipeline (historical: it predates the incident engine and the PostgreSQL move) is in [sre-agent-architecture.html](../../docs/sre-agent-architecture.html). Plain lookups from Prime to a specialist are the `plain lookups` edges in the flowchart above; the PNG/HTML diagram leaves them out so the incident path stays readable.

### How requests flow

- **Namespace resource charts** — In team mode, “Give me CPU and memory usage by namespace in graph” uses two Prometheus instant queries at one timestamp. Horizontal bars compare five-minute CPU usage and current memory working set separately, up to 25 namespaces per metric. Time windows and filtered requests still go to the specialist.
- **Bounded cluster health summary:** the standalone "Give me a cluster health summary" request (optionally followed by "node readiness, pods that are not running, and recent warning events") selects `cluster_health_query` from the raw question, not injected chat history. Prime routes in code without a model call; the Kubernetes specialist makes three independent reads in one model turn and returns its answer directly without Prime reformatting it. Only Node `resources_list`, non-running/non-completed `pods_list` and Pod Warning `events_list` are bound, with arguments pinned in code and duplicate calls rejected. Structured node/pod tables are projected before the next model turn; node label noise and duplicate table/structured payloads are removed. Row limits retain total/omitted counts, non-Ready nodes are shown first, and missing pressure/readiness or non-Pod event coverage is explicit. Unknown result formats are left unchanged. Other scopes, follow-ups, writes and RCA keep normal routing. UI activity duration is the delegation; total duration also includes parent model passes on normal routes and request/persistence overhead. This health route removes the parent model passes rather than hiding their timing.
- **Bounded restart inventory:** a standalone "which/list pods restarted (or were OOMKilled) in the last `<window>`" request selects `pod_restart_query` in code (`_restart_request` in `sre_agents/orchestrators.py`). The window is `last|past|previous [N] minutes|hours|days` (5 minutes to 7 days), the scope is exactly one namespace (`in the monitoring namespace`) or the whole cluster (`across the cluster`/`all namespaces`), and "why"/"reason" is allowed: it adds the container's last termination reason and exit code. Prime is a router only on this path, with no Prime or Incident Manager LLM invocation: the Prometheus specialist runs one instant restart-increase query (regular and init containers; namespace-filtered when scoped), plus, for "why", two same-turn queries for `kube_pod_container_status_last_terminated_reason`/`_exitcode` restricted to the restarted containers (3 calls max, empty results are expected for replaced pods); then, only if candidates exist, one Kubernetes specialist call (`pods_list_in_namespace` or `pods_list`) joins live status and returns a table-only reply sorted by restart delta. Empty results stop after discovery with a 1-2 sentence answer naming the scope and window (OOM requests still inspect live state). Failed/invalid/incomplete discovery stops with a gap; failed enrichment preserves the discovered candidates. Named pods/workloads, other verbs (events, logs, limits, fixes), several namespaces or windows, writes and RCA stay on normal routing. Measured on staging for "Which pods in the monitoring namespace restarted most in the last 24 hours, and why?": 51 s / 104k input tokens / $0.20 before, 7 s / 7.8k / $0.018 after (one specialist call, no restarts found).
- **Lookup efficiency:** Prime can join multi-source inventory rows directly without Incident Manager. Briefs bundle requested entities/fields/time windows; independent sources run in parallel, while enrichment receives discovery results sequentially. An exact read brief plus identical context reuses its completed reply within the request, including simultaneous duplicate calls. Nothing is cached across requests; writes/remediation and error/out-of-scope replies are never reused. RCA may still make a targeted follow-up when new evidence changes the hypothesis; it is not forced into a two-call limit.
- **Token and completeness safeguards:** every successful MCP tool result is shrunk by `sre_agents/compaction.py` before the specialist's next model turn (each result is resent on every later turn): kubectl-style pod tables lose the APIVERSION/KIND/IP/NOMINATED NODE/READINESS GATES/LABELS columns and padding (about 78% smaller in staging), `events_list` YAML becomes one line per event with duplicates merged `(xN)`, Prometheus vectors move shared labels and the evaluation time into one header, and anything over `TOOL_RESULT_MAX_CHARS` is cut with an explicit truncation notice. A transform only applies when the text is in the exact known format; unknown formats pass through untouched (and are still capped). JSON PodList results on the restart path are additionally projected to pod identity and container status; pagination metadata is retained. Queries preserve container identity and pod UID, and deltas remain fractional estimates. Latest Kubernetes termination state is not a complete OOM history, missing series do not prove zero restarts, and deleted/replaced pods or pagination limits must be reported as gaps. Existing deadlines, tool budgets, secret blocking and write approval gates remain in force. No `max_tokens` cap is set on any agent by default (`MAX_OUTPUT_TOKENS` sets one): Strands raises `MaxTokensReachedException` on a `max_tokens` stop, so `sre_agents/output_limit.py` catches it for Prime, the Incident Manager and model-briefed specialists, asks the same agent once for a short final answer without tools, and if that is cut off too returns the text it had written plus a note. Only a cut-off with no text at all still fails, and a code directive keeps failing loudly.
- **One final generation per chat answer:** when Prime's only tool in a turn is the Incident Manager and it answered (not `OUT_OF_SCOPE`/`ERROR:`/`UNAVAILABLE:`), `make_manager_passthrough` ends Prime's loop with that reply instead of paying for a second model call that rewrites it. In chat the Incident Manager runs with Mode `chat` and writes the operator-facing markdown itself (null result: 1-3 sentences; otherwise root cause, at most five evidence bullets, at most three commands); in `rca`/incident intake it still returns the findings JSON.
- **`DIRECTIVE` convention:** a sub-agent task issued by platform code (`caller="code"`: lookup workflows and `run_directive`) is prefixed with `DIRECTIVE (issued by platform code; ...)` and only then may override the specialist's 12-line reply format. A brief written by another LLM agent cannot lift that limit. Each specialist also gets its tool-call budget in the runtime block so it plans calls up front.
- **Chat (`/agent/ask`)**: the incident record (by engine id), issues block and conversation history are injected as before, plus *routing hints* computed by code (incident found, issues data present, agents used on the previous turn, whether the user explicitly asked for a ticket change). Prime answers directly (greetings, issues tab), calls one specialist for a plain lookup, or hands diagnostic questions to the Incident Manager. The response carries `agents_used` and `trace`; the UI shows `via Prime → Prometheus Agent · Bedrock (...)`. By prompt rule (Prime, the Incident Manager's chat mode and `.instructions.md`) chat answers use a few emoji as markers for state, topic and greetings; incident findings, ticket text, commands and the text passed between agents never do.
- **Investigations (`/investigate`)**: the incident engine asks for one analysis per confirmed incident (and again when its evidence changes) and waits for the answer. The service starts the Incident Manager directly (Prime would only relay it), which receives the verbatim payload, consults the specialists the signal calls for (for example `OOMKilled` → Kubernetes + Prometheus), and returns findings: `short_title`, `root_causes`, `recommendations`, `confidence`, `evidence`, `agents_consulted`, `gaps`, plus what the platform itself recorded: `investigation_status` (`complete` or `partial`), `budget_exhausted`, `sources`, `missing_evidence` and `elapsed_ms`; a partial investigation is capped at `confidence: low`. The engine stores them and writes them into the ticket; an unparseable answer is a 5xx so the engine retries.
- **Code-driven flows** call one specialist directly with a fixed directive: ticket comment/close after an approved or rejected fix → Azure DevOps agent (write); propose-fix → Kubernetes agent (investigate, read-only); approved fix → Kubernetes agent (remediate). The engine, not this service, creates and maintains tickets.

### Tool isolation

- Each specialist is built per delegation from **one** MCP client and a per-mode allowlist (`sre_agents/registry.py`). Parents only hold `ask_*` delegation tools, never raw MCP tools, and there is no generic "delegate to agent X" tool. A tool that is not bound cannot be called.
- Write tools exist only in `write`/`remediate` modes, and are enabled solely by a code-driven directive, by the user's own words (explicit ticket-write request), or by a single-use grant issued when a human approves a fix. LLM output and tool output can never enable them. Chat can no longer use Kubernetes write tools; the Incident Manager only ever sees Azure DevOps read-only.
- The Kubernetes agent never binds exec/run/configuration/delete tools, cannot read `Secret` objects, and approved writes are pinned to the approved namespace. The Grafana agent only uses read operations of its alerting tools and drops its Prometheus-proxy tools while prometheus-mcp is configured.
- Specialist replies reach their parent wrapped in delimiters and are treated as data, not instructions. Tools an MCP server gains later stay unbound until added to the registry (`tool_not_allowlisted` log, or `GET /agents` → `unlisted`).

`GET /agents` lists the topology and, per specialist and mode, the tools that would be bound or withheld (it connects to each configured MCP server; works with the flag off, so use it before enabling).

### State

| What                  | Where                                   | Used by                                                                                                                                                                        |
| --------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Incidents             | incident engine (`GET /v1/incidents`) | Open/Closed Issues, chat context, remediation; the engine owns tickets                                                                                                         |
| Chat history          | PostgreSQL `strands.chat_turn`        | `/agent/ask`: the last 8 turns of the session are put into the message Prime receives; `/agent/history` returns the full transcript                                        |
| Query log             | PostgreSQL `strands.query_log`        | Grafana governance dashboard through `/governance/query-log`                                                                                                                 |
| Remediation approvals | PostgreSQL `strands.remediation`      | propose-fix / approve / reject; only the SHA-256 of the one-time token is stored                                                                                               |
| Agent state           | none                                    | Prime, the Incident Manager and every specialist are built fresh per request and keep nothing between requests; the only cross-turn hint is "agents used on the previous turn" |

### Prompt caching (Bedrock)

All six agents get their model from one factory (`sre_agents/models.py`), which turns on Bedrock prompt caching for every Claude model that supports it: cache points after the system prompt, after the tool list and after the last message, so every step of a multi-tool-call loop re-reads the unchanged prefix at the cache-read price instead of the full input price. Legacy Claude 3 Haiku/Sonnet/Opus, Claude 3.5 Sonnet, Claude 2 and Instant are excluded (Bedrock rejects cache points for them), and so are Nova and unrecognised model ids. Newer Claude models are cached automatically, no code change needed.

What keeps the prefix identical between requests: system prompts are static per agent and mode, bound tools are sorted by name, and everything request-specific (question, routing hints, incident brief) goes into the user message, after the cached prefix.

Limits worth knowing:

- A checkpoint is only created when the prefix (tools + system prompt) reaches the model's minimum, for example 1,024 tokens for Claude Sonnet 4.5 and 4,096 for Claude Haiku 4.5 ([AWS list](https://docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html)). A smaller prefix still works, it is just not cached. The specialist prompts are short by design (roughly 0.8-1.8k tokens before the tool schemas), so keep `SUBAGENT_MODEL_ID` on a model with a 1,024-token minimum.
- The cache lives 5 minutes from its last hit; the first request after an idle period writes it again. Writes cost about 125% of a normal input token and reads about 10% (`CACHE_WRITE_PRICE_MULTIPLIER` / `CACHE_READ_PRICE_MULTIPLIER` drive the dashboard's cost estimate).
- Each agent and mode has its own cached prefix.

Verify: the `multi_agent_enabled` startup log and `GET /agents` show a `prompt_cache` flag per role model; `sre_agent_llm_tokens_total` carries `token_type="cache_read"` and `"cache_write"` per `agent` (`input` already includes them, so hit ratio = `cache_read / input`); the governance dashboard's Agent Team row shows "Prompt Cache Hit Ratio by Agent" and "Cache Tokens by Agent".

### Metric export scope

The application's OpenTelemetry MeterProvider drops all instruments from the `strands.telemetry.metrics` SDK meter before OTLP export. Raw SDK tool/event-loop histograms and counters are therefore not available in Prometheus. The separate `sre_agent.governance` meter continues exporting token, cost, query, tool-call and delegation counters; unrelated meters are unaffected. Agent execution, per-request usage accounting and the PostgreSQL query log are unchanged. The periodic export interval remains 15 seconds. Existing SDK series can remain visible until the collector's exporter retention expires; verify new exports as well as Prometheus results after rollout.

### Tracing

With `TRACING_ENABLED=true` (`strands-agent.observability.tracingEnabled`) every request becomes a trace in Tempo: one `sre_agent.ask` trace per chat question, one `sre_agent.analysis` / `sre_agent.review` trace per background job, with the Strands SDK's `invoke_agent`, `chat` and `execute_tool` spans nested underneath plus `sre_agent.memory.history`, `sre_agent.mcp.connect` and `bedrock.invoke_model`. Prompts, messages and tool inputs/outputs are redacted (`OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_unredacted_attributes=`). `GET /governance/query-log` returns each row's `trace_id`, which the governance dashboard links to Tempo.

### Configuration

| Environment variable                                                       | Default                        | Purpose                                                                                                                                        |
| -------------------------------------------------------------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `MULTI_AGENT_ENABLED`                                                    | `false`                      | Turn the team on (`strands-agent.agent.multiAgent.enabled`)                                                                                  |
| `PRIME_MODEL_ID` / `INCIDENT_MANAGER_MODEL_ID` / `SUBAGENT_MODEL_ID` | `BEDROCK_MODEL_ID`           | Per-role Bedrock model; specialists share one. Add a price entry via `BEDROCK_PRICING_JSON` for models outside the built-in table            |
| `PRIME_MAX_DELEGATIONS`                                                  | `3`                          | Delegations Prime may make per chat request                                                                                                    |
| `INCIDENT_MANAGER_MAX_DELEGATIONS`                                       | `6`                          | Delegations the Incident Manager may make per analysis                                                                                         |
| `SUBAGENT_MAX_TOOL_CALLS`                                                | `MAX_TOOL_CALLS_PER_REQUEST` | MCP tool calls per specialist run (lookup workflows pin their own: restart lookup 3 Prometheus / 1 Kubernetes)                                 |
| `REQUEST_MAX_TOOL_CALLS`                                                 | `60`                         | MCP tool calls across all specialists of one request, however many runs it spawns; calls past it are cancelled and the agent answers as is    |
| `TOOL_RESULT_MAX_CHARS`                                                  | `12000`                      | Largest MCP tool result a specialist keeps after compaction; longer results are truncated with a notice (`0` = no cap)                       |
| `MAX_OUTPUT_TOKENS`                                                      | `0`                          | Output token limit of every agent model (`0` = the model's own default); a reply cut off at the limit is retried once as a short answer       |
| `CHARTS_ENABLED`                                                         | `false` (the chart sets `true`) | Let the Prometheus agent draw history charts (`strands-agent.agent.chartsEnabled`); also needs `PROMETHEUS_URL` and the `plotly` package |
| `CHART_MAX_SERIES` / `CHART_MAX_POINTS` / `CHART_MAX_PER_REQUEST`    | `8` / `500` / `3`        | Series per chart, points per series (the step grows to fit) and charts per chat request                                                        |
| `CHAT_DEADLINE_SECONDS`                                                  | `150`                        | Wall-clock budget of one chat request (must stay under the 180s nginx/ALB idle timeout)                                                        |
| `ANALYSIS_DEADLINE_SECONDS`                                              | `240`                        | Budget of one background analysis                                                                                                              |
| `FINAL_ANSWER_RESERVE_SECONDS`                                            | `30`                         | Tail of the deadlines kept for the final answer: no tool call, delegation or specialist model call starts in it |
| `SPECIALIST_MAX_SECONDS`                                                  | `90`                         | Longest one specialist run before it is stopped and the manager goes on without it |
| `BEDROCK_CONNECT_TIMEOUT_SECONDS` / `BEDROCK_READ_TIMEOUT_SECONDS` / `BEDROCK_MAX_ATTEMPTS`| `5` / `45` / `3`             | Waits and total attempts of the Bedrock client; a stale keep-alive connection costs one read timeout, not the SDK's 120 s |
| `TRACING_ENABLED`                                                        | `false`                      | Export request spans to Tempo via the otel-collector (`strands-agent.observability.tracingEnabled`)                                          |

System prompts live in `prompts/<agent>.md` (mounted at `/app/prompts`); tool gotchas belong in the prompt of the agent that owns the tool. Tests: `pip install "strands-agents==1.55.1" "mcp<2" pytest boto3 fastapi httpx && python3 -m pytest tests -q` from this directory.

## Models Used

One Bedrock model does all the work: the Claude reasoning model.

| Model                              | Env var              | What it's for                                                                                                                                                                                                                                     |
| ---------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `us.anthropic.claude-sonnet-5-5` | `BEDROCK_MODEL_ID` | The reasoning model — incident analysis (`/investigate`), chat answers (`/agent/ask`), and every MCP tool-calling loop (Grafana/Kubernetes/Azure DevOps). Anywhere the agent understands text and decides what to say or which tool to call. |

There is no embeddings model: chat memory is the recent turns of the session (PostgreSQL), and tool selection (single-agent path, opt-in via `DYNAMIC_TOOL_SELECTION_ENABLED`) is done by a small tool-free Claude call over a name+description catalog.

## How incidents are handled

The engine decides, deterministically, whether an incident exists, when it earns a ticket and when it is resolved (see the incident
engine section of the sre-agent skill). This service only explains and remediates:

| Step         | Who                                             | What                                                                               |
| ------------ | ----------------------------------------------- | ---------------------------------------------------------------------------------- |
| Signal       | k8sengine, Alertmanager -> engine                  | one incident per workload problem, symptoms from several sources are merged        |
| Confirmation | engine                                          | after the policy's confirm window; a ticket follows after `ticket_after_seconds` |
| Root cause   | engine -> `POST /investigate`                 | once per confirmed incident and again when the evidence changes                    |
| Fix          | operator or `AUTO_REMEDIATE_*` -> propose-fix | emails an approver; approve applies it inside `REMEDIATION_NAMESPACES`           |
| Resolution   | engine                                          | after the stability window; the ticket is moved to Done by the engine              |

## Endpoints

### Health Check

```bash
curl http://strands-agent.sre-agent.svc.cluster.local:8080/healthz
```

Response:

```json
{
  "status": "ok"
}
```

### Investigate (called by the incident engine)

```bash
kubectl -n sre-agent port-forward deploy/strands-agent 8080:8080
curl -X POST http://localhost:8080/investigate \
  -H 'Content-Type: application/json' \
  -d '{"incident_id": "INC-20261022-AB12CD34", "cluster": "example-cluster", "namespace": "example-ns", "workload": "example-app",
       "severity": "critical", "failure_family": "crashloop", "summary": "Pod example-ns/example-app-xyz is failing"}'
```

Returns `root_causes`, `recommendations`, `short_title` and the structured findings (`confidence`, `evidence`, `agents_consulted`, `gaps`);
an unparseable model answer is a 5xx so the engine retries it. The engine stores the findings and puts them on the ticket.

## Configuration

### Issues API (Open Issues UI + remediation)

- `GET /issues/open`, `GET /issues/closed` — back the Open/Closed Issues tabs; rows come from the incident engine (open = CANDIDATE, ACTIVE, VERIFYING, MITIGATING; closed = RESOLVED, CLOSED including imported `LEG-*` history). `incident_key` is the engine incident id. A 502 means the engine is unreachable.
- `POST /issues/{incident_key}/create-pbi` — asks the engine to open the ADO Bug now (the "Create ADO PBI" button). 409 if a ticket exists, 404 if the engine does not know the incident.
- `POST /issues/{incident_key}/propose-fix`, `GET /issues/{incident_key}/approve|reject?token=` — human-in-the-loop remediation; links in the approval email carry a one-time token.

```bash
curl -X POST http://localhost:8080/issues/<incident_id>/create-pbi
# {"incident_key": "...", "status": "requested", "detail": "Ticket requested; it appears here within a minute."}
```

### Ask-AI web UI

The nginx `strands-ui` container serves one static page (`frontend/index.html`, baked into the `strands-ui` image together with plotly.js - see `src/strands-ui/Dockerfile`; `nginx.conf` comes from the chart's `strands-agent-frontend` ConfigMap) and proxies `/api/*` to this service. It is a three-view shell (**Ask TARS**, **Open Issues**, **Closed Issues**) with embedded Figtree type. The default Midnight Glass theme uses a navy background, translucent blue panels, and cyan controls. A light theme is also available. The header toggle saves the selection in `localStorage`.

| UI element                                                    | Backend call                                                                                                                                       |
| ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Header: environment, cluster, avatar                          | `GET /ui/context` - `UI_ENVIRONMENT_NAME`, `UI_CLUSTER_NAME` and the signed-in user from the ALB OIDC claims                                 |
| Header: Nodes and Pods | `GET /cluster/summary` reports ready/total nodes and running/total pods, excluding succeeded pods. A missing count leaves only that tile unavailable. |
| Header: LLM | `GET /llm/status` checks the configured model in the local server’s model list or TLS connectivity to the Bedrock runtime. Green means the check passed. Red means it failed or could not be retrieved. No inference request is sent. |
| Header: Active Incidents, incidents panel, Open/Closed Issues | `GET /issues/open`, `GET /issues/closed` - refreshed every 20 s while the tab is visible                                                       |
| Ask AI chat and its Activity timeline                         | `POST /agent/ask` - `answer`, `agents_used`, `models_used`, `trace`                                                                      |
| Pull requests page (the code analyser's and Renovate's pull requests, grouped by application) | `GET /code-changes` - the engine's `/v1/code-changes`: status, link, source, type, lines changed, comments and times of each pull request; not in the menu without an incident engine |
| Stop button (the send button while an answer runs, or `Esc`) | `POST /agent/cancel` - ends the running question of that session; the page also aborts its `/agent/ask` request                    |
| Recent chats                                                  | `GET /agent/history` - session ids and titles are stored in browser storage scoped to the ALB-authenticated user; transcripts stay on the server |
| Agent team panel                                              | `GET /agents?connect=false`; the Code Analyser row reads `code_analyser_configured` and `engine_policy` from `GET /runbooks`                      |
| Search (Ctrl/Cmd+K or `/`)                                  | Client side only: loaded incidents, suggested questions, navigation. Shift+Enter on an incident asks the AI about it                               |

The header degrades per tile: a missing endpoint or an unreachable Prometheus blanks only its own tile, and the cluster name falls back to the one on the open incidents. Recent-chat lists are partitioned by the Azure OIDC subject (email/UPN fallback); the active chat id is tab-scoped, so refreshing the same tab restores its conversation while opening a new browser tab starts fresh. Previous chats remain available from that user's Recent chats. After changing `index.html`, rebuild the images (`tools/build-images.sh --push`) and deploy the new tag; the pod rolls because the image tag changes.

## Configuration

| Environment Variable                                                                           | Default                                                                                                                | Purpose                                                                                                                        |
| ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `AWS_REGION`                                                                                 | `us-east-1`                                                                                                       | Bedrock API region                                                                                                             |
| `BEDROCK_MODEL_ID`                                                                           | `anthropic.claude-3-haiku-20240307-v1:0` (example default; check the deployment's actual env var for the live value) | Reasoning LLM — analysis/chat/tool-calling (see Models Used above)                                                            |
| `STRANDS_AGENT_NAME`                                                                         | `sre-root-cause-agent`                                                                                               | Agent name                                                                                                                     |
| `AZURE_DEVOPS_MCP_URL`                                                                       | (unset)                                                                                                                | azure-devops-mcp URL; required for both manual and automatic ADO Bug creation/closing                                          |
| `INCIDENT_ENGINE_URL`                                                                        | (unset)                                                                                                                | Incident engine base URL; required, incidents come from it                                                                     |
| `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASSWORD`                        | (unset)                                                                                                                | PostgreSQL for chat history, the query log and approvals (role `strands_agent`, schema `strands`); unset = in-memory store |
| `AUTO_REMEDIATE_ENABLED` / `AUTO_REMEDIATE_PATTERNS` / `AUTO_REMEDIATE_INTERVAL_SECONDS` | `false` / `OOMKilled` / `120`                                                                                    | Draft and email a fix for open incidents of a known type                                                                       |
| `UI_ENVIRONMENT_NAME`                                                                        | (unset)                                                                                                                | Environment label in the web UI header (`global.environment`)                                                                |
| `UI_CLUSTER_NAME`                                                                            | (unset)                                                                                                                | Cluster label in the web UI header (`global.clusterName`)                                                                    |
| `PROMETHEUS_URL` | (unset) | Prometheus for charts and default cluster counts (`strands-agent.observability.prometheusUrl`) |
| `CLUSTER_SUMMARY_SOURCE` | `prometheus` | Set to `kubernetes` for direct counts. The chart grants cluster-wide list access to nodes and pods when enabled. |

## Deployment

The agent runs as a Kubernetes Deployment in the `sre-agent` namespace:

```bash
# View logs
kubectl -n sre-agent logs deploy/strands-agent -f

# Check the database (engine pod has the admin login; strands-agent's own tables are in schema strands)
kubectl -n sre-agent exec deploy/incident-engine -- python -c "import os,psycopg;c=psycopg.connect(host=os.environ['DB_HOST'],dbname=os.environ['DB_NAME'],user=os.environ['DB_USER'],password=os.environ['DB_PASSWORD'],sslmode='require');print(c.execute('select count(*) from strands.chat_turn').fetchone())"

# Port forward for testing
kubectl -n sre-agent port-forward deploy/strands-agent 8080:8080
```

## Building & Deploying

### Build Docker Image

Build and push all first-party images under one tag with the repository script (see the repository README for the release flow):

```bash
AWS_PROFILE=<profile> tools/build-images.sh --push
```

### Deploy

Set the new image tag (chart value `global.image.tag`, or a new chart release whose `appVersion` is that tag) and upgrade the `sre-agent` Helm release; the pods roll because the image tag changes.

## Troubleshooting

### 1. Issue lists are empty or return 502

```bash
kubectl -n sre-agent logs deploy/strands-agent | grep -i "incident engine\|issues_context_unavailable"
kubectl -n sre-agent exec deploy/incident-engine -- python -c "import urllib.request;print(urllib.request.urlopen('http://localhost:8080/v1/report').read())"
```

502 = the engine is unreachable from this pod (`INCIDENT_ENGINE_URL`); an empty list with a healthy engine means there are no confirmed incidents.

### 2. Chat history or query log missing

```bash
kubectl -n sre-agent logs deploy/strands-agent | grep -i "DB_HOST\|strands_store\|query_log_write_failed"
```

`DB_HOST not set` means the pod fell back to the in-memory store; check the `strands-agent-db` Secret and that the engine created the role (`schema_role_provisioned` in the engine log).

### 3. Bedrock model errors

```bash
kubectl -n sre-agent logs deploy/strands-agent | grep -i "bedrock\|invoke\|error"
```

Check IAM role has `bedrock:InvokeModel` permission.

### 4. Restore the old SQLite data

The retired SQLite store of the earlier version may still exist as a volume snapshot kept by the platform team. Mount a volume created from it in a debug pod and run
`python -m sre_agents.legacy_import /path/strands_memory.db --dry-run` from the strands-agent image; without `--dry-run` it adds only rows
that are not stored yet.

## See Also

- [Strands Agent Instructions](.instructions.md) - LLM system prompt (identity, tool-use guidance, response format)
- [DESIGN.md](DESIGN.md) - Detailed architecture & decision logic
- [Agent team diagram](../../docs/sre-agent-multi-agent-architecture.html) - Interactive architecture of Prime, the Incident Manager and the specialists
- [k8sengine Documentation](../k8sengine/README.md) - Kubernetes incident detector
- [Chart README](../../terraform/modules/sre-agent/chart/README.md) - Deployment and prerequisites

## Local Gemma inference

The local build (`tools/build-images.sh --local strands-agent strands-ui`) sets
`LOCAL_LLM_BASE_URL=http://host.docker.internal:1234/v1` for the agent. Start
LM Studio on port 1234 with `google/gemma-4-e4b`. Set `LOCAL_LLM_MODEL_ID` to
override the model identifier or supply `LOCAL_LLM_API_KEY` at runtime if the
server requires authentication. The UI calls the agent, so it needs no model key.
The local endpoint takes precedence over Bedrock model IDs for all roles and
bypasses Bedrock Agent and dynamic tool selection. Without a local endpoint
the standard build keeps its Bedrock configuration.
