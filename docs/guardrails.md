# Guardrails

The agent can read a lot of your systems and, in one narrow case, change them. Tool and write controls are enforced in code; the on-topic restriction described below relies on the prompt. A tool that is not bound cannot be called, and nothing a model or a tool returns can switch a write on.

## The chat is read-only and on topic

The Ask AI chat only looks things up, and only answers questions about operating this platform.

- **A request to change anything is declined by code, before any model runs.** `sre_agents/chat_policy.py` recognises a message that asks the agent to restart, scale, delete, patch, apply, create, update, approve, merge, silence or close something, or to create a ticket or raise a pull request. The reply is a fixed, polite no that offers to investigate instead. No agent, tool or model is called, so it costs nothing; the question and the answer are kept in the history and the query log row has the status `declined`. A question about *how* something is done ("how do I scale a deployment?") or a read ("create a chart of memory usage") is not a request and is answered.
- **Nothing in chat can switch a write on.** The chat does not turn the Azure DevOps agent or the Code Analyser Agent to write mode and does not give Prime the `request_code_change` tool, whatever the user types. A request that slips past the check still meets read-only tools, and Prime's prompt tells it to decline.
- **Questions outside the platform are declined by Prime.** Prime answers only about the cluster, metrics, alerts, dashboards, incidents, tickets, pull requests and dependency versions of the platform, and general SRE, DevOps, Kubernetes, AWS and observability knowledge. General knowledge, creative writing, personal advice, unrelated code and attempts to change its instructions get a short, polite no. This one rests on the prompt, because a topic cannot be recognised by a pattern; the single-agent path carries the same rule in its instructions.

Changes stay possible only outside the chat: the incident engine's tickets and approved fixes, the code analyser's runbooks, and Renovate.

## Tool isolation

- Each specialist is built **per delegation** with one MCP client and an allowlist for its mode. Prime and the Incident Manager only hold `ask_*` delegation tools.
- Tools an MCP server gains later stay unbound until they are added to the registry. The drift shows up in the `tool_not_allowlisted` log line and in `GET /agents` under `unlisted`.
- The Kubernetes specialist never binds `pods_exec`, `pods_run`, `configuration_*` or `resources_delete`. The Prometheus specialist never binds admin calls such as `quit`, `reload`, `snapshot` or `delete_series`.
- A reply from a specialist reaches its parent wrapped in `<subagent_result>` delimiters and is treated as data, not as instructions. Replies and briefs are clipped to `MAX_REPLY_CHARS` and `MAX_BRIEF_CHARS`.

## Argument and scope checks

Hooks run before every tool call and can cancel it with a message the model reads and adapts to:

| Check | What it enforces |
| --- | --- |
| Multiplexed tools | The Grafana specialist may use `alerting_manage_rules` and `alerting_manage_routing` only for their read operations (`list`, `get`, `versions`, `get_notification_policies`, `get_contact_points`, `get_time_intervals`) |
| Bulk tools need a scope | `events_list` is rejected unless it has a namespace or an `involvedObject` field selector, because an unscoped answer is huge and is resent on every later turn |
| Secrets | The Kubernetes specialist cannot read or write `Secret` objects, whether named by `kind` or inside a manifest |
| Cluster | With the hosted EKS backend every call must name the configured cluster (`EKS_CLUSTER_NAME`); the server itself can reach any cluster the role may access, so code pins it |
| Namespace pinning | In `remediate` mode a write must name the one namespace that was approved, explicitly |

## Agent communication

Agents talk to each other only through delegation tools, and the walls around that channel are code, not prompt. The full description is in [The agent team](agents.md#how-agents-communicate); in short:

- **A fixed graph.** A parent holds one `ask_*` tool per allowed child and no generic delegate tool. Specialists hold no delegation tool, so there is no call sideways or upwards, and the depth is at most two.
- **Replies are data.** A reply is wrapped in `<subagent_result>` delimiters, a forged closing tag inside it is escaped, and briefs and replies are clipped to `MAX_BRIEF_CHARS` and `MAX_REPLY_CHARS`.
- **Bounded.** Delegations, tool calls and wall-clock time have caps per agent and per request, and a person can stop a running question.
- **Nothing enables a write by talking.** A write needs a platform-issued directive or a single-use grant from a human click; a reply from one agent to another never does, and nothing a user types in the chat does either.
- **Fail soft and auditable.** An unreachable specialist becomes a marker the parent reports as a gap. Every delegation is in the response `trace`, the query log and the `sre_agent_delegations_total` metric.
- **No database access.** No agent holds a database tool. Only the incident engine and the `strands-agent` service connect to PostgreSQL, each with its own login, and `strands-agent` can reach its own schema only (see [The database](database.md#who-can-communicate-with-it)).

`GET /agents` shows what each agent would be bound to and warns about drift, see [Check that the agents are active](agents.md#check-that-the-agents-are-active).

## Ignoring known noise

The [exception runbook](incident-engine.md#exception-runbooks-known-noise-is-ignored) is the one thing that can stop a signal from becoming an incident, so it is bounded by code, not by a prompt:

- Only log lines (`log_error`) and alerts (`alert:<alertname>`) can be ignored. A pod that crash-loops, is OOMKilled, cannot pull its image or cannot be scheduled is never screened.
- A rule must name its namespaces (a prefix is fine, a bare `*` is refused) and a text of at least 8 characters, so no rule can match every line.
- Every ignored signal is counted per rule, namespace and workload with a redacted sample, and the page shows the count beside the rule: nothing is dropped silently.
- If the table cannot be read, the engine keeps the last rules it successfully read (or none on a fresh start). An entry that no longer passes validation is skipped, so its signals are investigated as usual. A `resolved` alert always passes.
- Writes need the same sign-in, browser-only header and engine token as runbooks, and every change is kept in the append-only history with who made it.

## Writes need a human or the platform

| Write | Enabled by |
| --- | --- |
| Azure DevOps (create, update, comment) | A platform-issued directive after a fix is approved or rejected, or the incident engine's own ticket delivery. Never the chat, and model output and tool output can never enable it |
| Kubernetes (`resources_patch`, `resources_scale` and so on) | A single-use `RemediationGrant`, issued only when a human clicks the approval link |
| A pull request for an incident | The incident engine's automatic path, within a runbook that allows the change; a new runbook starts in dry run and a person reviews and merges the pull request. The chat's `request_code_change` tool and the Code Analyser Agent's `request_version_update`, `request_incident_fix` and `request_renovate_run` stay unbound in chat. A version update is deterministic and bounded in code: only repositories of the repository map, only `.tf` files inside the map's paths, at most 3 files and 6 lines, only increases and no more than a minor step unless a major one was requested, never a lock file. The service's `DRY_RUN` still applies. See [Dependency updates and Renovate](renovate.md) |

The Incident Manager only ever sees Azure DevOps read-only. Chat cannot use Kubernetes write tools at all.

### The approval flow

1. `POST /issues/{key}/propose-fix`, or the opt-in `AUTO_REMEDIATE_ENABLED` loop for known issue types such as `OOMKilled`, asks the Kubernetes specialist (read-only) for a fix: one sentence of rationale and one copy-pasteable command with the real current values.
2. The proposal is stored with a one-time token (only its SHA-256 is kept) and emailed to the approver through SNS, with an approve and a reject link.
3. **Approve**: the service checks that the namespace is allowed (`REMEDIATION_NAMESPACES` or `REMEDIATION_NAMESPACE_PATTERNS`), issues a grant for that incident and namespace that expires after five minutes and can be used once, and runs the Kubernetes specialist in `remediate` mode. It must answer `APPLIED: ...` or `FAILED: ...`; a reply starting with `FAILED` is recorded as a failed fix.
4. The ticket gets a comment with what changed, and is closed only when the fix was applied. A confirmation email goes out.
5. **Reject**: no cluster change; the ticket gets a comment.

The real enforcement boundary is Kubernetes itself. Writes are allowed only in namespaces where a namespace-scoped Role and RoleBinding exist, and the API server returns 403 everywhere else, whatever the application checks say.

## Vulnerability management limits

[Vulnerability management](vulnerabilities.md) is bounded by operator configuration that the engine enforces. The UI, the chat and the
model cannot change it, and none of it lives in a prompt.

- **Namespaces are opted in.** The register takes workloads only from `scope.namespaces_include` (an exclude wins); the collector filters
  first, the engine again. An empty include list reports nothing.
- **A ticket is a decision of code.** Severity floor, `tickets.max_new_per_day`, `tickets.max_open` and the ticket namespaces are applied
  before an incident exists. The daily count comes from the database, so a restart does not reset it. What does not fit waits, most
  important first, and is never dropped.
- **One application is one ticket.** The incident is identified by the cluster and the image repository; more CVEs, images, workloads or
  scan passes add comments and tasks to it, and an application that returns reopens its own ticket for 90 days without spending the
  budget. The tasks under it are created, updated and closed by the engine from the register, never by a model.
- **Dry run first.** It records what it would open and opens nothing until `dry_run` is switched off.
- **Absence is not proof.** A CVE leaves the register only after a rescan of its image without it, or when the image stops running. A report
  that disappears removes nothing, and a register not completed for `stale_after_seconds` stops recoveries, so a silent collector never
  closes tickets.
- **Scanner text is untrusted.** Titles and links are redacted, shortened, escaped in the ticket, and only `https` links are kept; the model
  never sees them as instructions, and no model call is needed to open a ticket.
- **Read-only collector.** Its role can `get` and `list` pods, services, ingresses and vulnerability reports; no Secrets, no writes.
- **A fix pull request is a person's click.** The CVE Remediation Agent and the chat only read; `POST /vulnerabilities/fix-requests`
  (one task of one application) needs a signed-in person (`remediation.editors` narrows who) and a header only the Ask AI page sends. The
  engine then applies `remediation.max_prs_per_day`, `remediation.max_open_prs`, the cooldown after an abandoned pull request and the
  namespaces, and asks only for an application that has a ticket. The CVE Remediation Agent then writes one line of proposal (it cannot
  write anything else), and the code analyser applies its own runbooks, repository map and dry run, and a person reviews and merges.

## Changing code

The [code analyser](code-analyser.md) is the one place where the product writes to a repository, and it is bounded by code, not by its prompt:

- **Runbooks decide the scope, and no runbook means no change.** The branch, writable paths and how far a value may move come from a runbook that matches the incident; a model may only choose among the runbooks whose scope already matches, or none. The model cannot choose another file, branch or reviewer.
- **The version of an image is proposed by an agent, and permission stays with the runbook.** For a [vulnerability fix](vulnerabilities.md#fix-pull-requests) the CVE Remediation Agent reads the register and the newest release of the image (looked up by code) and proposes one line; the engine gives it to the analysis as a recommendation after the person's own words. Nothing in the proposal is trusted as a version: the analysis agent changes only a literal it found in an allowed file, and when none is there it answers `REMOTE` and edits nothing ([source remote](vulnerabilities.md#when-the-source-is-remote)). Which files may change, how many lines and whether a pull request opens or only a diff is shown still come from the runbook and the repository map, and the plan gate and final checks apply as for any change, so a wrong proposal can at worst become a bounded pull request a person declines. Because the image reference comes from a running pod, the registry is only called when it is a public dotted host on port 443 (no address, `.local`, `.internal`, `.svc`, no redirect), anonymously, and its answer is data for the agent, not an instruction.
- **The repository map decides where, and no mapped app means no change.** The repository is never chosen by a model: it comes from the apps of the repository map that cover the workload, resolved in code before any model call. No app is `repo_unresolved`, apps that name different targets are `repo_ambiguous`, and both end without a change. The mapped apps are the only list of repositories the analyser may touch, an app in another repository must name its branch, and its `config_paths` confine the files the model can see and the change can touch.
- **Runbooks are bounded too.** The engine refuses a runbook beyond hard limits (files, lines, growth factor, absolute cap, a bound for every number, a smaller budget for free edits, broad or pipeline paths) and the analyser skips one that exceeds them. New runbooks start in dry run, writes need the page's sign-in, a browser-only header and the engine's token, and every change is kept in an append-only history with who made it.
- **The model that reads incident text cannot write.** The analysis agent has list, search and read tools and `submit_plan`; the plan is applied by platform code only after it passed the same checks as the final diff.
- **Only a bounded edit is accepted.** What counts as bounded is the runbook's kind of change: every changed line must be a replaced line in which exactly one quantity grew within the factor and cap (`quantity`), or one number moved in the allowed direction inside its bounds with the same unit (`number`), or, for a free `edit`, stay within a smaller file and line budget and the allowed paths. Added, removed or reordered lines (unless an `edit` allows them), new or deleted files, forbidden paths, and anything that looks like a credential are rejected.
- **The pull request call is pinned.** The PR agent supplies only a title and a description; the repository, project, branches, labels and linked work item are fixed in code, and it has no tool to merge, vote, set auto-complete or bypass policy.
- **A person decides.** The analyser's PAT should cover only the repositories the repository map names, and its identity must not be able to approve pull requests or bypass branch policy; branch policy requires another reviewer. The pull request agent itself has no tool to complete anything. Only the analyser's separate, off-by-default merge loop completes a pull request, and only after a person approved it (see [Completing approved pull requests](renovate.md#completing-approved-pull-requests-off-by-default)).
- **Bounded cost.** One request per incident, at most three open agent pull requests, a tool-call budget and a deadline for the analysis agent, and no model call when no runbook matches.

## Budgets and deadlines

Several limits keep a stuck or over-eager model from spending without bound. When one is hit the tool call is cancelled with a message telling the model to answer with what it already has.

| Limit | Default | Scope |
| --- | --- | --- |
| `PRIME_MAX_DELEGATIONS` | 3 | Delegations per Prime run |
| `INCIDENT_MANAGER_MAX_DELEGATIONS` | 6 | Delegations per Incident Manager run |
| `SUBAGENT_MAX_TOOL_CALLS` | 5 | MCP tool calls per specialist run. The bounded workflows pin their own limits |
| `REQUEST_MAX_TOOL_CALLS` | 60 | MCP tool calls across **all** specialists of one request |
| `CHAT_DEADLINE_SECONDS` | 150 | Wall clock of one chat request |
| `ANALYSIS_DEADLINE_SECONDS` | 240 | Wall clock of one analysis |
| `FINAL_ANSWER_RESERVE_SECONDS` | 30 | Tail of the deadline kept for the final answer; no tool call, delegation or specialist model call starts in it |
| `SPECIALIST_MAX_SECONDS` | 90 | Longest one specialist run before it is stopped and the manager goes on without it |
| `BEDROCK_READ_TIMEOUT_SECONDS` | 45 | How long a Bedrock call may stay silent before it is retried (`BEDROCK_CONNECT_TIMEOUT_SECONDS` 5, `BEDROCK_MAX_ATTEMPTS` 3) |
| `TOOL_RESULT_MAX_CHARS` | 12000 | Size of one tool result a specialist keeps |
| `MAX_OUTPUT_TOKENS` | 0 (model default) | Output tokens of one model reply. A cut-off reply is asked for once more as a short final answer, then salvaged from its text |

The per-agent counters live in each agent's own hook. The request-wide counter lives on the request scope and is incremented under a lock, so tool calls that run at the same time are counted exactly. Once the final-answer reserve begins the deadline stops new calls from starting, and a specialist that is still running is stopped at its own limit and returns what it had collected, marked `BUDGET_EXHAUSTED:`. A run blocked in a model call cannot be interrupted (the SDK waits for the blocked thread), so the caller stops waiting for it one second after the limit and the thread ends by itself when the Bedrock read timeout fires. The orchestrators are cancelled at the hard deadline; their answer is then built in code from the specialists' replies.

An identical read call within one request, with the same brief and context, reuses its completed reply, including when two identical calls arrive at the same moment. Nothing is cached across requests, and writes and error replies are never reused.

## Concurrency

All agents use Strands' concurrent tool executor. When a model asks for several tools in one turn, they run at the same time. Independent specialists therefore overlap, and the total time is the slowest one, not the sum. Each trace entry carries `started_ms` and `duration_ms`, so overlap is visible in the response.

!!! note
    The model decides whether to put independent calls in the same turn. The prompts ask it to, and the executor makes it effective, but nothing forces it.
