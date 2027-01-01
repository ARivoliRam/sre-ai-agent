# Configuration

The service is configured with environment variables. In the cluster the Helm chart and the Terraform module set them; the chart values named below are the ones that map directly. For local runs, set the environment variables on the command line.

## Models and the team

| Variable | Default | Purpose |
| --- | --- | --- |
| `AWS_REGION` | `us-east-1` | Region of the Bedrock endpoint |
| `BEDROCK_MODEL_ID` | `anthropic.claude-3-5-sonnet-20241022-v2:0` | The model used when a role has no model of its own (chart value `strands-agent.agent.bedrock.modelId`) |
| `MULTI_AGENT_ENABLED` | `false` | Run the Prime, Incident Manager and specialist team (chart value `strands-agent.agent.multiAgent.enabled`) |
| `PRIME_MODEL_ID`, `INCIDENT_MANAGER_MODEL_ID`, `SUBAGENT_MODEL_ID` | `BEDROCK_MODEL_ID` | A model per role; the specialists share `SUBAGENT_MODEL_ID` |
| `PROMPTS_DIR` | `/app/prompts` | Where the agent prompt files are read from |
| `BEDROCK_PRICING_JSON` | built-in table | Extra prices as `{"<model id>": {"input": x, "output": y}}` per 1,000 tokens, for models the built-in table does not know |
| `CACHE_WRITE_PRICE_MULTIPLIER`, `CACHE_READ_PRICE_MULTIPLIER` | `1.25`, `0.1` | How cache tokens are priced in the cost estimate |
| `STRANDS_INSTRUCTIONS_PATH` | `/app/.instructions.md` | System prompt of the single-agent path (`MULTI_AGENT_ENABLED=false`) |
| `STRANDS_AGENT_NAME` | `sre-root-cause-agent` | The `agent.name` trace attribute of the single-agent path |
| `BEDROCK_AGENT_ID`, `BEDROCK_AGENT_ALIAS_ID` | empty | Single-agent path only: when both are set, the question goes to this Amazon Bedrock Agent (the Bedrock Agents API, not Amazon Bedrock AgentCore) before any other backend |

An unpriced model is shown with a cost of `0.0` on the dashboard rather than a guess.

## Limits

| Variable | Default | Purpose |
| --- | --- | --- |
| `PRIME_MAX_DELEGATIONS` | `3` | Delegations Prime may make per request |
| `INCIDENT_MANAGER_MAX_DELEGATIONS` | `6` | Delegations the Incident Manager may make per analysis |
| `SUBAGENT_MAX_TOOL_CALLS` | `MAX_TOOL_CALLS_PER_REQUEST` (`5`) | MCP tool calls per specialist run |
| `REQUEST_MAX_TOOL_CALLS` | `60` | MCP tool calls across all specialists of one request |
| `TOOL_RESULT_MAX_CHARS` | `12000` | Largest tool result a specialist keeps; `0` means no cap |
| `MAX_OUTPUT_TOKENS` | `0` | Output token limit of every agent model; `0` leaves it to the model's own default. A reply that still hits the limit is retried once as a short answer, see [Agent team](agents.md#how-communication-is-protected) |
| `MAX_BRIEF_CHARS`, `MAX_REPLY_CHARS` | `6000`, `6000` | Size of a task brief and of a specialist reply |
| `CHAT_DEADLINE_SECONDS` | `150` | Wall clock of one chat request. Keep it under the 180 second idle timeout of the load balancer |
| `ANALYSIS_DEADLINE_SECONDS` | `240` | Wall clock of one analysis |
| `FINAL_ANSWER_RESERVE_SECONDS` | `30` | Tail of the chat and analysis deadlines kept for the final answer (at most a quarter of the deadline): no tool call, delegation or specialist model call starts in it |
| `SPECIALIST_MAX_SECONDS` | `90` | Longest one specialist run: it is stopped and the manager goes on with what it collected |
| `BEDROCK_CONNECT_TIMEOUT_SECONDS`, `BEDROCK_READ_TIMEOUT_SECONDS`, `BEDROCK_MAX_ATTEMPTS` | `5`, `45`, `3` | Waits of the Bedrock client: a connection that goes quiet (typically an idle keep-alive connection dropped by the network) is abandoned after the read timeout and the call is retried on a new one, up to the total attempts |
| `DIRECTIVE_DEADLINE_SECONDS` | `120` | Wall clock of a code-driven call, such as a ticket update after a fix |
| `MCP_STARTUP_TIMEOUT_SECONDS` | `10` | How long to wait for an MCP server to accept a connection |

## MCP servers

| Variable | Specialist |
| --- | --- |
| `PROMETHEUS_MCP_URL` | Prometheus Agent |
| `GRAFANA_MCP_URL` | Grafana Agent |
| `KUBERNETES_MCP_URL` | Kubernetes Agent |
| `AZURE_DEVOPS_MCP_URL` | Azure DevOps Agent (an SSE endpoint) |
| `CODE_ANALYSER_MCP_URL` | Code Analyser Agent (an SSE endpoint: the analyser's `/mcp/sse`; set from `global.codeAnalyser`) |
| `VULNERABILITY_MCP_URL` | CVE Remediation Agent, served by the incident engine over SSE at `/mcp/sse` |
| `EKS_MCP_URL` | Kubernetes Agent, `investigate` mode only: the AWS-hosted Amazon EKS MCP server, for example `https://eks-mcp.us-east-1.api.aws/mcp`. When set it replaces `KUBERNETES_MCP_URL` for investigations (chart value `global.mcp.eksHosted`) |
| `EKS_CLUSTER_NAME` | The one EKS cluster the hosted server may be asked about. Required with `EKS_MCP_URL`; calls for any other cluster are rejected (set from `global.clusterName`) |

A specialist is only offered to its parent when its URL is set. `EKS_MCP_URL` is not a separate specialist: it is a second backend of the Kubernetes Agent, see [The agent team](agents.md#hosted-eks-backend).

## Data sources for the UI and chat

| Variable | Purpose |
| --- | --- |
| `INCIDENT_ENGINE_URL` | The incident engine. Without it the Open and Closed issue endpoints return `503` |
| `ALERTMANAGER_URL` | Enables the read-only poll of `/api/v2/alerts` every 60 seconds (chart value `strands-agent.observability.alertmanagerUrl`) |
| `PROMETHEUS_URL` | Used for charts and, by default, node and pod counts in the header |
| `CLUSTER_SUMMARY_SOURCE` | Defaults to Prometheus. Local Gemma uses `kubernetes`. Set `strands-agent.observability.kubernetesSummary=true` in Helm or `strands_agent.kubernetes_summary = true` in Terraform to use the Kubernetes API and grant cluster-wide list access to nodes and pods. |
| `UI_ENVIRONMENT_NAME`, `UI_CLUSTER_NAME` | The environment and cluster names shown in the UI header |

## Storage

The module creates the PostgreSQL instance and sets these variables; see [the database](database.md) for what is stored, the two logins (`incident_engine` for the engine, `strands_agent` with its own schema for this service) and who may connect.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DB_HOST` | unset | Use PostgreSQL. Unset keeps history, query log and approvals in memory |
| `DB_PORT`, `DB_NAME` | `5432`, `incidents` | Connection details |
| `DB_USER`, `DB_PASSWORD` | required with `DB_HOST` | Credentials |
| `DB_SSLMODE` | `require` | TLS mode |
| `PG_POOL_MAX` | `5` | Connection pool size |
| `QUERY_LOG_MAX_ROWS` | `20000` | Rows kept in the query log |

## Remediation

| Variable | Default | Purpose |
| --- | --- | --- |
| `SNS_TOPIC_ARN` | unset | Topic that receives the approval emails |
| `APPROVAL_BASE_URL` | unset | Base URL of the approve and reject links |
| `REMEDIATION_NAMESPACES` | unset | Comma-separated namespaces where an approved fix may be applied |
| `REMEDIATION_NAMESPACE_PATTERNS` | unset | Glob patterns for namespaces, for example `oom-*` |
| `AUTO_REMEDIATE_ENABLED` | `false` | Draft and email a fix automatically for known issue types |
| `AUTO_REMEDIATE_PATTERNS` | `OOMKilled` | Case-insensitive substrings of an incident summary that qualify |
| `AUTO_REMEDIATE_INTERVAL_SECONDS` | `120` | How often the automatic loop runs (minimum 30) |

These checks sit on top of Kubernetes RBAC, which is the real boundary. See [Guardrails](guardrails.md).

## k8sengine

Set on the `k8sengine` deployment (chart values `k8sengine.config.*`, module variable `k8sengine`).

| Variable | Default | Purpose |
| --- | --- | --- |
| `INCIDENT_ENGINE_URL` | unset | The incident engine. Each unhealthy pod is sent to it, and so is the full list of active issues |
| `POLL_INTERVAL_SECONDS` | `30` | How often pods are scanned |
| `REVIEW_INTERVAL_SECONDS` | `300` | How often the active list is sent to the engine (at least 60) |
| `INCIDENT_MIN_SEVERITY` | `warning` | Lowest severity that is reported |
| `CRASH_LOOP_GRACE_SECONDS`, `PENDING_GRACE_SECONDS` | `120`, `180` | How long a crash loop or a Pending pod must last before it is reported |
| `LOG_ERROR_SCAN_ENABLED` | `false` | Tail pod logs and report error lines even on a healthy pod |
| `LOG_ERROR_SCAN_TAIL_LINES` | `200` | Lines read per pod |
| `LOG_ERROR_SCAN_NAMESPACES`, `LOG_ERROR_SCAN_WORKLOADS` | all | Limit the scan; reading 200 lines of every pod is expensive |
| `LOG_ERROR_WARNING_PATTERNS`, `LOG_ERROR_CRITICAL_PATTERNS` | `ERROR,Exception,Traceback,Unhandled exception,Error:`, `FATAL,panic:,OutOfMemoryError,Segmentation fault` | Regular expressions that make a line a warning or critical; a structured JSON log is judged by its level field instead |
| `LOG_ERROR_EXCLUDE_PATTERNS` | none | Regular expressions for lines k8sengine drops before anything is sent. It is fixed per cluster; for known noise that people maintain, use the [exception runbook](incident-engine.md#exception-runbooks-known-noise-is-ignored), which the engine checks and counts |

## Incident engine

Set on the `incident-engine` deployment (chart values `incident-engine.*`, module variable `incident_engine`). The full list is in `src/incident-engine/README.md`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `ENGINE_MODE` | `shadow` | `shadow` records what it would do; `active` delivers tickets and analyses |
| `CLUSTER_NAME`, `ENVIRONMENT_NAME` | `unknown`, empty | Part of the fingerprint and of ticket titles |
| `POLICY_PATH` | `/app/policy/default.yaml` | The policy file (chart value `incident-engine.policy`) |
| `DB_HOST`, `DB_USER`, `DB_PASSWORD` | unset | PostgreSQL; without `DB_HOST` the engine keeps everything in memory, runbooks included |
| `SIGNAL_QUEUE_URL` | unset | SQS ingestion; without it signals are processed in the request |
| `ADO_ORG`, `ADO_PROJECT`, `ADO_PAT` | unset | Azure DevOps tickets |
| `STRANDS_URL` | unset | `strands-agent`; without it no analyses are requested |
| `CODE_ANALYSER_URL` | unset | The code analyser; without it no fix is asked for |
| `RUNBOOK_WRITE_TOKEN` | unset | Authorises writes to runbooks, the repository map and the exception runbook; unset makes the runbook API read-only |
| `RECONCILE_INTERVAL_SECONDS` | `600` | How often ticket state is read back |
| `CODE_CHANGE_POLL_SECONDS` | `20` | How often each open pull request is asked whether it was merged or abandoned (the Pull requests page shows what the engine knows) |
| `SIGNAL_RETENTION_DAYS` | `14` | Processed signals are purged after this |

## Code analyser

Set on the `code-analyser` deployment (chart values `code-analyser.config.*`, module variable `code_analyser`, whose inputs are listed under [Configure it with Terraform](code-analyser.md#configure-it-with-terraform)). What it may change is not configured here but in the [runbooks](runbooks.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `ADO_ORG`, `ADO_PROJECT`, `ADO_REPO`, `ADO_PAT` | required | The analyser's own repository, and the PAT. Other repositories of the same project are reached only when a [repository map](code-analyser.md#the-repository-map) names them, so the PAT's identity should have Code read and write on the routed repositories only |
| `TARGET_BRANCH` | `master` | Branch of the analyser's own repository that pull requests start from and target; an app of the map in another repository names its own branch |
| `BRANCH_PREFIX` | `sre-agent/` | Prefix of the branches it creates; also what counts toward `MAX_OPEN_PRS` |
| `DRY_RUN` | `true` | Produce the diff and report it, push nothing |
| `MAX_OPEN_PRS` | `3` | Agent pull requests that may be open at once; more requests wait (HTTP 429) |
| `REVIEWER_IDS` | unset | Identity ids added as required reviewers on the REST path |
| `RECIPES_PATH` | `/app/recipes/default.yaml` | The recipes document, used only when `RUNBOOKS_URL` is empty (chart `runbooksSource: file`) |
| `RUNBOOKS_URL` | unset | Base URL of the incident engine: runbooks come from its table (chart `runbooksSource: engine`, the default) |
| `RUNBOOKS_TTL_SECONDS` | `30` | How long the analyser keeps the runbooks it read before reading them again |
| `BEDROCK_MODEL_ID`, `AWS_REGION` | `us.anthropic.claude-sonnet-5-5`, `us-east-1` | The model of both agents |
| `AGENT_DEADLINE_SECONDS`, `AGENT_MAX_TOOL_CALLS` | `240`, `40` | Time and tool-call budget of the analysis agent |
| `AZURE_DEVOPS_MCP_URL` | unset | The repositories-domain MCP server; unset opens pull requests through REST |
| `WORKSPACE_ROOT` | `/workspace` | Where the throwaway checkouts live |
| `UPDATE_MAX_BUMP` | `minor` | The biggest step a requested Terraform or module version update may take (`patch`, `minor`, `major`); a request can lift it with `allow_major` only |
| `RENOVATE_REPOSITORIES`, `RENOVATE_SCHEDULE`, `RENOVATE_DRY_RUN`, `RENOVATE_BRANCH_PREFIX` | from `global.renovate` | What the Renovate runner is set up to do; informational, the agent reports it |
| `REGISTRY_PRIVATE_HOST`, `REGISTRY_TOKEN` | unset | A private Terraform registry for the newest-version lookups (module variable `terraform_registry`); the token is sent to that host only |

On the incident engine: `CODE_ANALYSER_URL` (unset means never ask), `CODE_TIMEOUT_SECONDS` (default `600`) and the policy block `code_change`. `RUNBOOK_WRITE_TOKEN` authorises runbook writes (from the `runbook-api` Secret the module creates; unset makes the runbook API read-only).

On `strands-agent` (the Runbooks page): `RUNBOOK_API_TOKEN` (the same token, so the page can save) and `RUNBOOK_EDITORS` (comma-separated sign-in addresses allowed to change runbooks; empty lets every signed-in person who can open the page; module variable `strands_agent.runbook_editors`).

## Vulnerability management

Off by default. The module variable is `vulnerability_manager` (chart values `global.vulnerability.*` and `vuln-collector.config.*`); the
engine reads its limits as one JSON document from `VULNERABILITY_CONFIG` and refuses to start on a bad one. The settings, their defaults and
what each limit does are on [Vulnerability management](vulnerabilities.md#limits). The collector (`vuln-collector`) takes `NAMESPACES_INCLUDE`,
`NAMESPACES_EXCLUDE`, `REGISTER_MIN_SEVERITY`, `OWN_REGISTRIES`, `ADDON_NAMESPACES` and `SCAN_INTERVAL_SECONDS` from the chart; it needs
no AWS access and no secret.

| Module input | Default | |
| --- | --- | --- |
| `vulnerability_manager.enabled` | `false` | Needs the incident engine; tickets need it in `active` mode with Azure DevOps |
| `vulnerability_manager.dry_run` | `true` | Record what would open, open nothing |
| `vulnerability_manager.scope` | nothing in scope | `namespaces_include`, `namespaces_exclude`, `image_classes`, `register_min_severity` |
| `vulnerability_manager.tickets` | Critical, 10 a day, 50 open | `enabled`, `min_severity`, `max_new_per_day`, `max_open`, `namespaces`, `owners` (namespace or repository pattern to the team named on an application's ticket) |
| `vulnerability_manager.remediation` | off, 3 a day, 3 open, 7 days cooldown | `enabled`, `max_prs_per_day`, `max_open_prs`, `cooldown_days_after_abandon`, `namespaces`, `editors` (who may click Request fix PR; `VULNERABILITY_EDITORS` on `strands-agent`) |
| `vulnerability_manager.stale_after_seconds` | `3600` | A register older than this stops recoveries |
| `vulnerability_manager.scan_interval_seconds` | `600` | Collector pass interval (at least 60) |
| `vulnerability_manager.own_registries` | none | Registry host globs of images your pipelines build |
| `vulnerability_manager.addon_namespaces` | `kube-system` | Images that run only there count as add-ons |

## Charts and telemetry

| Variable | Default | Purpose |
| --- | --- | --- |
| `CHARTS_ENABLED` | `false` (the chart sets `true`) | Let the Prometheus specialist draw charts (line, area, bar, heatmap, histogram, horizontal bar, pie, gauge, scatter); also needs `PROMETHEUS_URL` and the `plotly` package |
| `CHART_MAX_SERIES`, `CHART_MAX_POINTS`, `CHART_MAX_PER_REQUEST` | `8`, `500`, `3` | Series per time-series chart (a heatmap of histogram buckets may have 40 rows), points per series and charts per chat request, counted over both chart tools. Categories per chart are limited by the tool's `top_n` (default 10, at most 25) |
| `TRACING_ENABLED` | `false` | Export request spans to Tempo through the collector |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | the in-cluster collector | Where metrics and spans are sent |
| `OTEL_SERVICE_NAME` | `strands-agent` | Service name on metrics and spans |
| `OTEL_SDK_DISABLED` | unset | Set to `true` for a local run with no collector |

## Single-agent mode

These apply when `MULTI_AGENT_ENABLED` is off.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MAX_TOOL_CALLS_PER_REQUEST` | `5` | Tool-call cap for one request |
| `REQUEST_DEADLINE_SECONDS` | `40` | Wall-clock budget of the tool loop |
| `DYNAMIC_TOOL_SELECTION_ENABLED` | `false` | Let a small model call pick the most relevant tools first |
| `DYNAMIC_TOOL_TOP_K`, `TOOL_ALWAYS_INCLUDE` | `5`, a fixed set | How many tools to keep, and the tools that always stay |
| `ELASTIC_MCP_URL` | unset | An Elasticsearch MCP server, available only in this mode |
