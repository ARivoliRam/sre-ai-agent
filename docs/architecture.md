# Architecture

Each cluster runs its own services. Detection and incident correlation run without a model. The Strands service uses Bedrock for investigations, and the optional code analyser prepares changes in the owning repository.

## The incident loop

<iframe class="archify" src="../sre-agent-incident-loop.html?theme=dark" title="Incident Resolution Loop" height="820" loading="lazy"></iframe>

The [exception runbook](incident-engine.md#exception-runbooks-known-noise-is-ignored) drops known noise before the remaining signals become incidents. The agent team investigates an incident. A proposed live Kubernetes action follows a separate path: a person approves it before it runs. If the incident also meets the code-change policy and a runbook allows a fix, the engine may ask the [code analyser](code-analyser.md) for a bounded diff or pull request. A person reviews and merges any pull request (the dashed red line); the platform pipeline then deploys the change. The incident engine resolves the incident when the workload signals stay healthy.

The diagram above is the interactive view: the flow moves along the arrows (switch it with **Live** and **Still**), and you can pan, zoom, search, trace a route and switch between light and dark. [Open it full screen](sre-agent-incident-loop.html) or use the [static PNG](sre-agent-incident-loop.png).

## Components

| Component | What it does |
| --- | --- |
| `k8sengine` | A poll loop with no LLM: pod health, events, metrics and a log scan. It sends each unhealthy pod to the engine and, every few minutes, the full list of active issues |
| `incident-engine` | The deterministic incident lifecycle: confirmation, timers, tickets and resolution, and the exception runbook that ignores known noise before it becomes an incident; see [the incident engine](incident-engine.md) |
| `strands-agent` | Serves the Ask AI API, invokes Bedrock for chat and root-cause analysis, and handles remediation approvals |
| `strands-ui` | The Ask AI web page in front of `strands-agent` |
| `code-analyser` | Optional: turns an analysed incident into a reviewed pull request, inside the runbooks and the repository map kept by the engine; the pull requests are listed on the Pull requests page of the Ask AI page. See [the code analyser](code-analyser.md) and [Runbooks](runbooks.md) |
| MCP servers | `prometheus-mcp`, `grafana-mcp`, `kubernetes-mcp` and `azure-devops-mcp` serve tools to configured specialists. The CVE Remediation Agent reads the vulnerability register through the incident engine's MCP endpoint; the code analyser may use a second `azure-devops-mcp` instance with the repositories domain |
| `vuln-collector` | Reads live workloads and Trivy reports and posts image findings and completed sweeps to the incident engine. See [Vulnerability management](vulnerabilities.md). |
| Renovate | A CronJob scans dependencies and can open Azure DevOps PRs within the configured scope. See [Dependency updates](renovate.md). |
| OpenShell gateway | Optional sandbox infrastructure for the code analyser’s clone and Terraform checks. See [OpenShell](openshell.md). |
| `k9s-terminal` | An optional, read-only browser terminal behind the same login |
| RDS PostgreSQL | Holds incident records, vulnerability findings, runbooks, chat history and approval records. Only the engine and `strands-agent` connect to it, each with its own login; no agent does. See [the database](database.md) |

!!! note "Who owns what"
    The incident engine owns incidents and Azure DevOps tickets and decides when to ask for an analysis. `strands-agent` only explains and remediates. It keeps no incident state of its own.

## How a request flows

```mermaid
flowchart TD
    Chat["Operator question"] --> Prime["Prime"]
    Engine["Incident engine"] --> Manager["Incident Manager"]
    Prime -->|Diagnosis| Manager
    Prime -->|Lookup| Ops["Prometheus, Grafana, Kubernetes or Azure DevOps"]
    Manager -->|Investigate| Ops
    Prime -->|Repository or PR| Code["Code Analyser Agent"]
    Prime -->|Trivy findings| CVE["CVE Remediation Agent"]
    EngineFix["Incident engine: fix request"] -->|Proposal directive| CVE
    CVE -->|Fix requests only: public CVE IDs| OSV["OSV advisory API"]
```

In team mode each arrow to a specialist depends on its configured MCP source. The Kubernetes specialist can use the hosted EKS backend for investigations. The Code Analyser Agent reads repository data through the analyser service, and the CVE Remediation Agent reads the incident engine’s register.

On a CVE fix request, the CVE Remediation Agent also has a local `lookup_osv` tool. It sends only public CVE IDs to OSV, compares the response with Trivy locally, and returns its recommendation to the incident engine. The engine forwards a proposed change to the code analyser. Chat does not have the OSV tool. See the [CVE fix workflow](vulnerabilities.md#fix-pull-requests).

1. A question arrives at `/agent/ask`, or the incident engine posts an incident to `/investigate`.
2. A `RequestScope` is created. It holds the deadline, the MCP connections, the delegation trace and the usage totals for this one request.
3. For a question, Prime picks a route. An incident analysis from the engine skips Prime and starts at the Incident Manager. Plain lookups go straight to one specialist, diagnostic questions go to the Incident Manager. A few well-defined questions are routed by code without calling Prime's model; see [bounded workflows](agents.md).
4. Each specialist is built for that delegation with the tools of one MCP server, runs its tool calls (several at once when they are independent), and returns a short reply.
5. The answer travels back up. The response carries `agents_used` and the delegation `trace`, which the UI shows as for example `via Prime → Prometheus Agent`.

The interactive view below shows the same team, with guided views for the incident flow, chat routing, tool isolation and caching. The flow moves along the arrows, and you can pan, zoom and switch between light and dark. [Open it full screen](sre-agent-multi-agent-architecture.html).

<iframe class="archify" src="../sre-agent-multi-agent-architecture.html?theme=dark" title="The SRE agent team" height="1140" loading="lazy"></iframe>

Prime is the landing point: it answers greetings and simple questions itself and routes everything else. The Incident Manager investigates a failing workload end to end and returns root causes, evidence and the commands to run. [The agent team](agents.md) lists who does what, how the agents [communicate](agents.md#how-agents-communicate) and how to [check that they are active](agents.md#check-that-the-agents-are-active).

!!! note "The database in the diagram"
    The diagram draws the database under Prime with the label *history / approvals*. That is the `strands-agent` service around Prime, writing chat history and approvals while it serves a request. No agent has a database tool; see [the database](database.md#who-can-communicate-with-it).

## Where state lives

The module provisions one RDS PostgreSQL instance for the engine and Strands service. Azure DevOps holds the work items, branches and pull requests referenced by engine records. See [the database](database.md).

| What | Where | Used by |
| --- | --- | --- |
| Incidents and tickets | The incident engine | Open and Closed issues, chat context, remediation |
| Fix runbooks, the repository map, exception runbook and dependency update runbook | The incident engine's PostgreSQL, tables `runbook` and `runbook_history` (every change, with who made it) | The Runbooks page, code analyser, Renovate and the engine's own signal screening |
| Exception hits | The incident engine's PostgreSQL, table `exception_hit` | How often each exception rule ignored a signal, shown beside the rule |
| Vulnerability register and fix requests | The incident engine’s PostgreSQL | The Vulnerabilities page, ticket delivery and CVE Remediation Agent |
| Chat history | PostgreSQL, schema `strands`, table `chat_turn` | `/agent/ask` puts the last eight turns into the next question; `/agent/history` returns the transcript |
| Query log | PostgreSQL, `strands.query_log` | The Grafana governance dashboard, through `/governance/query-log` |
| Remediation approvals | PostgreSQL, `strands.remediation` | propose-fix, approve and reject. Only the SHA-256 of the one-time token is stored |
| Agent state | Nowhere | Every agent is built fresh per request and keeps nothing between requests |

Without `DB_HOST` the service keeps chat history, the query log and approvals in memory only, which is what a local run uses.

## Observability

- **Metrics.** Token, cost, query, tool-call and delegation counters go through OpenTelemetry to Prometheus: `sre_agent_llm_tokens_total` (with `token_type` `input`, `output`, `total`, `cache_read` and `cache_write`), `sre_agent_llm_cost_usd_total`, `sre_agent_queries_total`, `sre_agent_tool_calls_total` and `sre_agent_delegations_total`. The cache hit ratio is `cache_read / input`.
- **Tracing.** With `TRACING_ENABLED=true` every request becomes a trace in Tempo: one `sre_agent.ask` or `sre_agent.analysis` trace with the Strands `invoke_agent`, `chat` and `execute_tool` spans nested underneath. Prompts, messages and tool inputs and outputs are redacted.
- **Query log.** Every question and analysis is one row: user, tokens, cost, duration, tools and agents used, and the trace ID.
