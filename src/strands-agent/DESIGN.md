# Strands SRE Agent - Design & Architecture

> **Historical document.** Sections below describe the incident-memory lifecycle (`/analyze`, `/issues/review`, SQLite on an EBS PVC) that was
> retired on 2026-10-22: the incident engine now owns incident state, tickets and root-cause scheduling, and strands-agent keeps only chat
> history, the query log and remediation approvals in PostgreSQL. See "Where state lives" in `.github/skills/sre-agent/SKILL.md`.

## Overview

Strands is a stateful incident lifecycle manager that:

1. Receives incident payloads from k8sengine
2. Consults SQLite memory to determine action
3. Invokes Bedrock Claude for analysis (if needed)
4. Returns structured recommendations
5. Enables downstream automation (ADO ticket creation, etc.)

### Why one Bedrock model

`BEDROCK_MODEL_ID` (Claude Sonnet 5.5) is the only model: it reasons over text and calls MCP tools — every `/analyze`, `/agent/ask`, `propose-fix`/`apply-remediation`, and ADO create/close call goes through it (`_run_prompt`/`_fallback_with_strands`). An embeddings model (Titan Embed v2) used to rank older chat turns, pick tools and match similar incidents; it was removed. Chat memory is now the recent turns of the session, and an already-ticketed incident is not matched to a new one by text similarity (a new occurrence follows the normal incident key / Alertmanager fingerprint rules).

## Problem Statement

**Before Strands (Stateless):**

- Every incident gets a ticket created
- No deduplication → same failing pod = 10 tickets
- SRE teams overwhelmed with noise
- Unable to distinguish "new crisis" from "ongoing issue"

**After Strands (Stateful):**

- SQLite tracks incident state
- Only creates tickets for NEW incidents
- Updates tickets when situation escalates
- Suppresses heartbeats (no action)
- SREs get signal, not noise

## Architecture

### Current Status Architecture (2026-08-05)

```mermaid
flowchart TB
    subgraph NS["sre-agent namespace"]
        K8SENGINE["k8sengine (no LLM)\npoll 30s / review 5m"]
        subgraph POD["strands-agent pod"]
            API["FastAPI :8080"]
            UI["nginx UI :8081"]
        end
        GMCP["grafana-mcp\n(streamable-http, read-only)"]
        KMCP["kubernetes-mcp\n(read-only + scoped write RBAC)"]
        ADOMCP["azure-devops-mcp\n(mcp-proxy/SSE)"]
        DB[("SQLite on EBS PVC\nReadWriteOnce, 1 pod")]
    end
    ALB["Internal ALB\n+ optional Entra ID OIDC"]
    K8SAPI["K8s API"]
    BEDROCK["Bedrock Claude"]
    ADO["Azure DevOps"]
    GRAFANA["Grafana/Prometheus"]

    K8SENGINE -->|"unauthenticated POST\n/analyze, /issues/review"| API
    API <--> DB
    API --> BEDROCK
    API -->|"MCP over HTTP/SSE"| GMCP --> GRAFANA
    API --> KMCP --> K8SAPI
    API --> ADOMCP --> ADO
    ALB --> UI -->|"/api/* proxy_pass"| API
    K8SENGINE --> K8SAPI
```

### Runtime Behavior

- k8sengine sends incident payloads to `/analyze` for new or escalated issues.
- k8sengine sends currently observed active issues to `/issues/review` every 5 minutes.
- strands-agent compares active issues with SQLite open issues:
  - still observed: keeps issue open and stores AI review note + recommended fixes
  - no longer observed: marks issue resolved and keeps closed history
- UI sidecar exposes tabbed views for Open Issues and Closed Issues.
- When `GRAFANA_MCP_URL` is set (`grafana_mcp_enabled = true`), the `_run_prompt()` fallback chain routes through a Strands SDK agent wired with the Grafana MCP server's tools before falling back to a plain Bedrock `invoke_model` call — letting the model pull live dashboard/Prometheus/alert context instead of relying only on the incident payload text. The MCP server itself only exposes read-only tools (`--disable-write`) and enforces a `--allowed-hosts` allowlist for its in-cluster Service DNS name (its DNS-rebinding protection rejects any other Host header, including k8s `httpGet` probes — hence `tcpSocket` probes on that Deployment).
- When `KUBERNETES_MCP_URL` is also set (`global.mcp.kubernetes.enabled: true`), the same fallback chain is wired with `kubernetes-mcp` (`containers/kubernetes-mcp-server`) tools for live pod/resource/event/namespace lookups. It runs cluster-wide read-only by default (`kubernetes-mcp.readOnly: true` passes `--read-only`); when a test needs write access, `readOnly: false` drops that flag, but the real enforcement boundary is a namespace-scoped `Role`/`RoleBinding` created per entry in `kubernetes-mcp.rbac.writeNamespaces` (e.g. `["oom-test"]`), granting create/update/patch/delete only on `pods`/`deployments`/`replicasets` in that namespace — the Kubernetes API server itself rejects writes anywhere else with a 403, independent of the MCP server's own flag.
- When `AZURE_DEVOPS_MCP_URL` is set, the same fallback chain is wired with `azure-devops-mcp` tools. An open issue gets a Bug filed on it either via the UI's "Create ADO PBI" button (`POST /issues/{key}/create-pbi`) or automatically once it's stayed open past `AUTO_PBI_MINUTES` (default 20, requires `ADO_INTEGRATION_ENABLED=true`); if that issue later resolves itself, the linked Bug is automatically closed with a "fixed by itself" comment. See "ADO PBI/Bug Integration" below.

### Component Diagram

```
┌─────────────────────────────────────────────────────────────┐
│  Kubernetes Cluster (sre-agent namespace)                   │
│                                                              │
│  ┌────────────────┐         ┌──────────────────────┐        │
│  │   k8sengine pod   │────────→│  strands-agent pod   │        │
│  │ (30s poll)     │ POST    │  (FastAPI service)   │        │
│  └────────────────┘ /analyze└────────┬─────────────┘        │
│                                       │                      │
│                        ┌──────────────┴─────────────┐        │
│                        │                            │        │
│                        ▼                            ▼        │
│              ┌──────────────────┐        ┌─────────────────┐ │
│              │  SQLite Memory   │        │ AWS Bedrock     │ │
│              │ /tmp/incident_   │        │ (Claude Haiku)  │ │
│              │   memory.db      │        │                 │ │
│              └──────────────────┘        └─────────────────┘ │
│                                                              │
└─────────────────────────────────────────────────────────────┘
        │                    │
        │                    │
        ▼                    ▼
   ┌─────────┐         ┌──────────────────┐
   │ Logs    │         │  ADO (Bugs)      │
   │ (200 OK)│         │  via azure-devops-mcp │
   └─────────┘         │  Create + Close  │
                       └──────────────────┘
```

### Request Flow

```
1. k8sengine detects incident
   └─> POST /analyze with IncidentPayload
   
2. strands receives request
   └─> Calculate incident_key = md5(namespace:workload:summary)
   
3. Check SQLite memory
   ├─> NOT FOUND → Action: CREATE
   │   └─> Query SQLite: "SELECT * WHERE incident_key = ?"
   │   └─> Result: NULL → New incident
   │
   └─> FOUND → Check for escalation
       ├─> severity increased? → Action: UPDATE
       ├─> restart_count jumped? → Action: UPDATE
       └─> no change → Action: SUPPRESS

4. Run analysis (if CREATE or UPDATE)
   └─> Build prompt with incident data
   └─> Invoke Bedrock Claude Haiku
   └─> Parse JSON response
   └─> Extract root_causes + recommendations

5. Return AnalysisResponse
   ├─> action: "create" | "update" | "suppress" | "resolve"
   ├─> root_causes: [...]
   ├─> recommendations: [...]
   └─> ticket_draft: {...}
```

## Memory Model

### SQLite Schema

```sql
CREATE TABLE incident_memory (
    incident_key TEXT PRIMARY KEY,          -- pk
    incident_id TEXT,                       -- current from k8sengine
    cluster TEXT,                           -- example-cluster
    namespace TEXT,                         -- pod namespace
    workload TEXT,                          -- deployment/statefulset name
    first_seen TIMESTAMP,                   -- initial detection time
    last_seen TIMESTAMP,                    -- most recent update
    occurrence_count INTEGER DEFAULT 1,     -- total detections
    last_severity TEXT,                     -- previous state
    last_restart_count INTEGER DEFAULT 0,   -- previous restarts
    action_taken TEXT,                      -- last action enum
    last_ticket_id TEXT,                    -- raw ADO create/close reply (legacy/detail text)
    last_ticket_number TEXT,                -- ADO work item id, e.g. "43958"
    last_ticket_url TEXT,                   -- ADO work item URL (rendered as a link in the UI)
    resolved BOOLEAN DEFAULT 0              -- is closed?
);
```

### Incident Key Calculation

```python
incident_key = md5(f"{namespace}:{workload}:{summary}").hexdigest()[:16]

# Example:
namespace = "example-ns"
workload = "example-app"
summary = "Pod example-ns/xyz is failing"
incident_key = md5("example-ns:example-app:Pod example-ns/xyz is failing")[:16]
             = "a1b2c3d4e5f6g7h8"
```

**Rationale:** Deterministic, same pod+summary = same key, prevents duplicates.

### State Transitions

```
┌──────────────────────────────────────────────────────────────┐
│                     INCIDENT STATES                          │
└──────────────────────────────────────────────────────────────┘

    ┌─────────────┐
    │   NULL      │  (incident_key not in DB)
    │  (New)      │
    └──────┬──────┘
           │ first_seen()
           ▼
    ┌─────────────────────────────────────────┐
    │         ACTIVE                          │
    │  (incident_key exists, resolved=0)      │
    │  ├─ last_severity: previous state       │
    │  ├─ last_restart_count: tracking        │
    │  ├─ occurrence_count: how many times    │
    │  └─ last_seen: continuous monitoring    │
    └─────┬──────────────────────────────┬────┘
          │ escalation detected         │ no escalation
          │ (severity or restarts)      │ (same state)
          │                              │
    ┌─────▼────────┐           ┌────────▼──────┐
    │   UPDATE     │           │   SUPPRESS    │
    │   ACTION     │           │   ACTION      │
    │              │           │               │
    │  increment   │           │  increment    │
    │  occurrence  │           │  occurrence   │
    │  update      │           │  only         │
    │  severity    │           │               │
    │  restart     │           │               │
    │  count       │           │               │
    └──────────────┘           └───────────────┘
           │                          │
           │ (via manual or recovery) │
           └──────────────┬───────────┘
                          │ resolved=true
                          ▼
                  ┌──────────────┐
                  │   RESOLVED   │
                  │   (Closed)   │
                  └──────────────┘
```

## Decision Logic

### Create (New Incident)

```python
def check_and_record(payload: IncidentPayload) -> tuple[str, dict]:
    incident_key = _make_incident_key(
        payload.namespace,
        payload.workload,
        payload.summary
    )
  
    row = db.query("SELECT * FROM incident_memory WHERE incident_key = ?", incident_key)
  
    if not row:
        # NEW INCIDENT
        db.insert(incident_memory, {
            'incident_key': incident_key,
            'incident_id': payload.incident_id,
            'cluster': payload.cluster,
            'namespace': payload.namespace,
            'workload': payload.workload,
            'first_seen': now,
            'last_seen': now,
            'occurrence_count': 1,
            'last_severity': payload.severity,
            'last_restart_count': payload.signals['restart_count'],
            'action_taken': 'create',
            'resolved': False
        })
        return 'create', {'incident_key': incident_key, 'is_new': True}
```

**Actions:**

- ✅ Run full LLM analysis
- ✅ Create ticket draft
- ✅ Store in memory

### Update (Escalation)

```python
    else:
        # EXISTING INCIDENT
        severity_order = {'info': 0, 'warning': 1, 'critical': 2}
      
        new_severity_score = severity_order.get(payload.severity, 0)
        old_severity_score = severity_order.get(row['last_severity'], 0)
        new_restart_count = payload.signals.get('restart_count', 0)
        old_restart_count = row['last_restart_count'] or 0
      
        # Check escalation conditions
        is_escalation = (
            new_severity_score > old_severity_score or
            new_restart_count > old_restart_count + 1  # jumped by 2+
        )
      
        if is_escalation:
            # ESCALATED
            db.update(incident_memory, {
                'incident_id': payload.incident_id,
                'last_seen': now,
                'occurrence_count': row['occurrence_count'] + 1,
                'last_severity': payload.severity,
                'last_restart_count': new_restart_count,
                'action_taken': 'update'
            }, incident_key)
            return 'update', {
                'incident_key': incident_key,
                'is_escalation': True,
                'occurrence_count': row['occurrence_count'] + 1
            }
```

**Actions:**

- ✅ Run LLM analysis (focused on escalation)
- ✅ Update ticket (increase priority, add context)
- ✅ Update memory (new severity/restart count)

### Suppress (No Change)

```python
        else:
            # SAME STATE - NO CHANGE
            db.update(incident_memory, {
                'last_seen': now,
                'occurrence_count': row['occurrence_count'] + 1
            }, incident_key)
            return 'suppress', {
                'incident_key': incident_key,
                'occurrence_count': row['occurrence_count'] + 1
            }
```

**Actions:**

- ❌ Skip LLM analysis (save cost/latency)
- ❌ No ticket action (heartbeat only)
- ✅ Update last_seen timestamp
- ✅ Increment occurrence counter

## Escalation Detection

An incident is considered "escalated" if:

1. **Severity increased** (info → warning → critical)

   ```python
   new_severity_score > old_severity_score
   ```
2. **Restart count jumped**

   ```python
   new_restart_count > old_restart_count + 1  # jumped by 2 or more
   ```

**Example:**

```
Old state: severity=warning, restarts=4
New state: severity=critical, restarts=6

is_escalation = (
    severity_order['critical'] > severity_order['warning']  # 2 > 1 = True
    OR
    6 > 4 + 1  # 6 > 5 = True
)
# Result: ESCALATION DETECTED → UPDATE action
```

## Bedrock Integration

### Model Invocation Chain

```python
def analyze(payload):
    # 1. Check memory (get action type)
    action, memory_record = memory_manager.check_and_record(payload)
  
    # 2. Skip LLM for suppressed (same state, no new info)
    if action == "suppress":
        return response_no_analysis()  # Fast path
  
    # 3. Build prompt
    prompt = _build_prompt(payload)
  
    # 4. Try invoke Bedrock Agent (if configured)
    try:
        output = _invoke_bedrock_agentcore(prompt, payload.incident_id)
        if not output:
            # 5. Fall back to direct model invoke
            output = _invoke_bedrock_model(prompt)
        if not output:
            # 6. Last resort: Strands SDK
            output = _fallback_with_strands(prompt)
        return _safe_parse_response(output, payload, action)
    except Exception as exc:
        # Error handling
        raise HTTPException(status_code=500, detail=f"analysis failed: {exc}")
```

### Prompt Template

```
You are an SRE incident analyst. Analyze this Kubernetes incident and return JSON with 
root_causes (array), recommendations (array), and short_title.

incident_id: {payload.incident_id}
cluster: {payload.cluster}
namespace: {payload.namespace}
workload: {payload.workload}
severity: {payload.severity}
summary: {payload.summary}
signals: {payload.signals}
logs: {payload.logs[-30:]}  # Last 30 log lines
```

### Response Parsing

```python
def _safe_parse_response(raw_text, payload, action):
    # Default fallback
    root_causes = ["Unable to parse model output"]
    recommendations = ["Inspect pod events/logs manually"]
  
    # Skip analysis for suppressed (same state)
    if action == "suppress":
        root_causes = ["Previously analyzed - incident continues in same state"]
        recommendations = ["Monitor for escalation or changes"]
    else:
        # Try JSON parsing
        try:
            start = raw_text.find("{")
            end = raw_text.rfind("}")
            if start != -1 and end > start:
                parsed = json.loads(raw_text[start:end+1])
                root_causes = parsed.get("root_causes", root_causes)
                recommendations = parsed.get("recommendations", recommendations)
                short_title = parsed.get("short_title", "...")
        except Exception:
            pass  # Use defaults
  
    return AnalysisResponse(
        incident_id=payload.incident_id,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        action=action,
        root_causes=root_causes,
        recommendations=recommendations,
        ticket_draft={...}
    )
```

## Performance Characteristics

| Operation             | Latency | Cost | Notes                      |
| --------------------- | ------- | ---- | -------------------------- |
| **CREATE**      | ~2-3s   | High | LLM invocation + DB write  |
| **UPDATE**      | ~2-3s   | High | LLM invocation + DB update |
| **SUPPRESS**    | ~100ms  | Low  | DB query + update only     |
| **Memory hit**  | ~10ms   | Free | SQLite lookup              |
| **Memory miss** | ~50ms   | Free | SQLite insert              |

**Optimization:** Suppress actions save ~95% of latency & cost by skipping LLM.

## Failure Modes

### 1. SQLite Database Corruption

**Symptom:** "database disk image malformed"

**Mitigation:**

```bash
# Clear and reinitialize
rm /tmp/incident_memory.db
# Pod restart will recreate empty DB
kubectl -n sre-agent rollout restart deploy/strands-agent
```

### 2. Bedrock Model Unavailable

**Fallback chain:**

1. Try Bedrock Agent (if configured)
2. Try Bedrock model invoke
3. Try Strands SDK fallback
4. Return safe defaults (manual review recommended)

### 3. Memory Grows Unbounded

**Solution:** Periodic cleanup

```sql
DELETE FROM incident_memory 
WHERE resolved = 1 
AND last_seen < datetime('now', '-30 days');
```

Or mount EBS volume for persistence + external cleanup.

## Multi-agent team design (`MULTI_AGENT_ENABLED=true`)

The single agent above holds every MCP tool, one ~6k-token prompt and all the gotchas for every data source. The team splits that
up: each specialist sees one MCP server, a short prompt with only its own gotchas, and cannot do anything else. The incident
lifecycle (create/update/suppress/resolve, dedup, closure debounce, ADO triggers, approval flow) is unchanged deterministic code;
the team only replaces the LLM analysis step.

### Why in-process agents-as-tools

Prime, the Incident Manager and the specialists are ordinary Strands `Agent`s in the existing pod; a parent reaches a child only
through a `@tool` that builds and runs the child. No new pip dependency (so no image rebuild), the SQLite/PVC, ingress, Entra ID and
governance wiring are reused, and there is no extra network hop. The boundary is deliberately clean - `SubAgent`s take a brief and
return text - so a specialist can later be lifted into its own Deployment without redesign. The price: isolation is *logical*
(see Residual risk).

```mermaid
sequenceDiagram
    participant K as k8sengine
    participant API as FastAPI (app.py)
    participant DB as Incident memory
    participant P as Prime
    participant IM as Incident Manager
    participant KA as Kubernetes Agent
    participant PA as Prometheus Agent

    K->>API: POST /analyze
    API->>DB: check_and_record (create / update / suppress)
    API-->>K: 200 immediately (analysis queued)
    API->>P: incident summary (payload held in the request scope)
    P->>IM: ask_incident_manager
    Note over IM: verbatim payload attached by code
    par independent lookups
        IM->>KA: ask_kubernetes_agent (investigate)
        IM->>PA: ask_prometheus_agent (read)
    end
    KA-->>IM: STATUS + facts
    PA-->>IM: STATUS + facts
    IM-->>P: findings JSON
    P-->>API: findings JSON
    API->>DB: record_root_causes
```

### Capability matrix

`sre_agents/registry.py` is the single source of truth for what may call what; the LLM-visible delegation tools, the tool tables in
the prompts and the code-level checks are all derived from it.

| Profile (entry) | Parent | May delegate to (mode) |
| --- | --- | --- |
| `chat` (`/agent/ask`) | Prime | Incident Manager; Prometheus, Grafana (read); Kubernetes (investigate); Azure DevOps (read; write only on explicit user intent) |
| `rca` | Incident Manager | Prometheus, Grafana (read); Kubernetes (investigate); Azure DevOps (read) |
| `review` (`/issues/review`) | Incident Manager | Kubernetes (investigate); Prometheus (read) |
| code-driven (no LLM parent) | lifecycle code | Azure DevOps (write) for PBI create/close/status/reopen/comments; Kubernetes investigate for propose-fix, remediate for apply |

The graph is a static DAG: specialists have no delegation tools and nothing calls Prime, so there are no cycles. A delegation tool
is only offered when its MCP server is configured.

### Routing

1. **Static** - the endpoint fixes the intent: chat and incident intake enter at Prime, `/issues/review` enters at the Incident
   Manager (fixed task, verdict goes back to lifecycle code), ADO/remediation helpers call one specialist directly.
2. **Code hints** - appended to the user message before any LLM runs: stored incident found, issues data present, agents used on the
   previous turn (keeps pronoun-only follow-ups in the same domain), whether the user explicitly asked for a ticket change and, for
   incidents, `suggested_agents` derived from k8sengine's reason signature (for example `OOMKilled` → Kubernetes + Prometheus).
3. **LLM routing** - Prime picks direct answer / one specialist / Incident Manager by the precedence rules in `prompts/prime.md`
   (greeting, issues tab, cluster-change request, ticket write, causal question, single-domain lookup, two domains, ambiguous);
   the Incident Manager picks the minimum specialists per signal. Briefs are self-contained because specialists start blank.

Guards around the LLM: a specialist that is handed the wrong task replies `OUT_OF_SCOPE: <agent>` and the parent re-routes once;
an unreachable specialist yields `UNAVAILABLE:` and the parent answers with what it has and lists the gap; if Prime finishes an
incident intake without calling the Incident Manager, code calls it directly (an RCA is never skipped); caps per agent
(`PRIME_MAX_DELEGATIONS`, `INCIDENT_MANAGER_MAX_DELEGATIONS`, `SUBAGENT_MAX_TOOL_CALLS`) plus one wall-clock deadline per request.

### Tool isolation

Controls, strongest first:

1. **Construction-time binding.** A specialist is built from exactly one MCP client; the SDK's own tool registry rejects anything
   else ("tool not found"), so this is a hard boundary rather than a prompt rule.
2. **Per-mode allowlists** (`ToolPolicy`): bound tools = the server's tools ∩ the allowlist for that mode. Extra server tools stay
   unbound and are logged, allowlist entries missing on the server are logged - image upgrades cannot silently change access.
   Multiplexed tools (`alerting_manage_*`) are limited to their read-only operations by an argument guard.
3. **Trusted-source write gating.** Write tools exist only in `write`/`remediate` mode, granted by a code-driven directive, by the
   user's raw words (`write_intent()`), or by the single-use, namespace-bound `RemediationGrant` minted in `approve_remediation`.
   LLM output and tool output cannot enable them; a namespace guard pins remediation writes to the approved namespace.
4. **Data-scope guard.** The Kubernetes agent cannot read `Secret` objects (the kubernetes-mcp ClusterRole allows get/list/watch on
   `*/*`, so this is enforced by a call-time hook) and never binds exec/run/configuration/delete tools.
5. **Result-channel hygiene.** Specialist replies are wrapped in `<subagent_result>` delimiters (escaped, length capped) and the
   prompts treat them as data, because logs, dashboard titles and ticket text can carry injected instructions.
6. **Stateless, per-request scope.** A fresh `Agent` per delegation, MCP connections cached per request and closed afterwards,
   a separate scope for the approval flow, per-agent budgets.
7. **Server-side controls remain authoritative:** grafana `--disable-write`, the prometheus tool allowlist, Kubernetes RBAC/Kyverno
   write roles, the ADO PAT and domains. The agent pod holds no Grafana/ADO credentials.

**Residual risk.** This is isolation at the LLM level. The pod can still reach all four MCP services (no NetworkPolicy is enforced on
this cluster and the MCP servers are unauthenticated), so code execution inside the pod defeats it. Hardening path, as a separate
project: per-agent Deployments, VPC CNI network policy and MCP server auth.

### Machine traffic runs in the background

k8sengine only reads the HTTP status of `/analyze` (20s timeout) and `/issues/review` (30s), and a multi-hop analysis takes longer
than that. So with the team active, `/analyze` records the lifecycle decision and returns immediately while a bounded worker pool
(`ANALYSIS_WORKERS`, single-flight per incident key) runs Prime → Incident Manager → specialists and stores the root causes;
`?wait=true` runs it inline for debugging. A pod restart mid-analysis would otherwise leave an incident recorded but never analyzed
(the suppress path would skip it forever), so open incidents without root causes are re-queued on startup and on each review pass
(at most 3 attempts per incident per process). `/issues/review` is acknowledged immediately and only one pass runs at a time.

### Memory and state

Only code touches durable state. `IncidentMemoryManager` (SQLite on the PVC) decides create/update/suppress/resolve and stores the
root causes plus `ticket_draft.findings`; `ConversationMemoryManager` stores chat turns and puts the most recent
ones into the message Prime receives. The agents themselves are stateless: Prime, the Incident Manager and each
specialist are built per request (MCP connections are cached per request scope and closed afterwards), so a specialist can never
see another request's data. Cross-turn continuity comes from the conversation memory and the "agents used on the previous turn"
routing hint.

### Prompt caching

Every agent of the team (Prime, Incident Manager, four specialists) gets its `BedrockModel` from `sre_agents/models.get_model()`,
which keeps one instance per model id and enables `CacheConfig(strategy="auto", tools_ttl=True)` when the model can use it. Bedrock
then receives three cache points per request - after the system prompt, after the tool list and after the last message - so the
static prefix is re-read at the cache-read price on every step of a tool loop and on every request within the TTL.

- **Gating is a denylist, not an allowlist.** Bedrock rejects `cachePoint` blocks for legacy Claude (3 Haiku/Sonnet/Opus, 3.5 Sonnet,
  2.x, Instant), so those are excluded; every other Claude model, including ones released later, is cached. An allowlist would
  silently turn caching off for each new model name and show up only as a cost increase. Nova and unrecognised ids (for example an
  application inference profile ARN) get no cache points, which is also what the SDK's `auto` strategy does for them.
- **Prefix stability is engineered, not assumed.** System prompts are static per (agent, mode); Prime has two variants (with and
  without the gated Azure DevOps delegation); bound tools are sorted by name so an MCP server that lists tools in a different order
  cannot change the tool prefix; all per-request material (question, routing hints, incident brief, parent context) is in the user
  message. Specialists are built per delegation but share the cached prefix because their prompt, mode and tools are identical.
- **Minimum sizes apply per checkpoint** on the cumulative prefix (tools, then system, then messages): 1,024 tokens for Claude
  Sonnet 4.5, 4,096 for Haiku 4.5 (see the AWS prompt caching page). Below the minimum the request still succeeds without a cache
  entry. The team prompts are intentionally small (about 0.8-1.8k tokens), so the specialists depend on their tool schemas to clear
  1,024; use a model with that minimum for `SUBAGENT_MODEL_ID`, and read the per-agent hit ratio to confirm.
- **TTL is 5 minutes from the last hit.** k8sengine traffic and chat keep hot prefixes warm; after an idle period the next request
  pays a cache write (about 125% of input) once. Cost accounting already prices cache reads and writes separately
  (`CACHE_READ_PRICE_MULTIPLIER`, `CACHE_WRITE_PRICE_MULTIPLIER`).
- **Observability:** `sre_agent_llm_tokens_total` has `token_type` `cache_read` and `cache_write` next to `input`/`output`/`total`
  (input includes the cached tokens, so hit ratio = `cache_read / input`), always with the `agent` label. The governance dashboard
  shows "Prompt Cache Hit Ratio by Agent" and "Cache Tokens by Agent"; `GET /agents` and the `multi_agent_enabled` startup log show
  which role models are cache-eligible.
- **Tests** (`tests/test_models.py`): the gating per model id (including a future Claude name), and the request Bedrock would get
  for a cached and an uncached model (three cache points versus none), built offline with the SDK's own `format_request`.

### Governance

Nested agents report usage on their own result, not their parent's, so each agent records its own tokens and cost with an `agent`
label (`prime`, `incident_manager`, `prometheus`, `grafana`, `azure_devops`, `kubernetes`). `sre_agent_queries` still counts one
per request (the root agent), `sre_agent_delegations{caller,callee,mode,outcome}` shows routing in practice, and the query log
records `agents_used`. The governance dashboard has an "Agent Team" row for these, including the prompt-cache panels above.

### Failure modes and rollout

- Missing prompt file or package at pod start: logged as `multi_agent_disabled`, the single-agent path serves instead.
- MCP server down: its specialist answers `UNAVAILABLE:`; code-driven directives raise (and are logged) instead of guessing.
- Bedrock throttling: bounded by `ANALYSIS_WORKERS`; failures of a background analysis are logged and retried by the sweep.
- Rollout: apply with the flag off, smoke test (`GET /agents`), flip `multi_agent_enabled`, soak, compare latency and cost on the
  governance dashboard; flipping it back is the rollback.

## Future Enhancements

- [ ] Redis-backed incident memory (distributed)
- [ ] Automatic incident resolution webhooks
- [ ] Slack notifications on escalation
- [ ] Historical incident correlation
- [ ] Feedback loop: ticket resolution → ML training
- [ ] Cost tracking per incident type
- [ ] Integration with Grafana incident timeline
- [ ] Multi-cluster incident aggregation

## ADO PBI/Bug Integration (implemented)

Gated on `AZURE_DEVOPS_MCP_URL` (manual create + auto-close) and additionally
`ADO_INTEGRATION_ENABLED`/`AUTO_PBI_MINUTES` (auto-create). Work item type is
always Bug; all ADO calls go through the same `_fallback_with_strands()`
LLM+MCP-tools path as `/agent/ask` — no hand-crafted tool-call JSON.

- **Create** (`_create_pbi_for_incident`, shared by the manual
  `POST /issues/{incident_key}/create-pbi` endpoint and the automatic
  `_maybe_auto_create_pbi` trigger inside `review_open_issues()`): prompts the
  agent to create a Bug, comment root cause + recommended fix on it, then
  reply with strict JSON `{"work_item_id": <id>, "url": "<url>"}`, parsed by
  `_parse_pbi_result()` (regex fallback if the model doesn't comply) and
  stored as `last_ticket_number` / `last_ticket_url`.
- **Auto-create** fires once `(reviewed_at - first_seen) >= AUTO_PBI_MINUTES`
  (default 20) and no ticket exists yet.
- **Auto-close** (`_maybe_close_pbi` / `_close_pbi_for_incident`): when an
  issue is resolved because k8sengine no longer observes it (the deterministic
  RESOLVE path), and it has a `last_ticket_number`, the agent is prompted to
  update (not create) that same work item to Closed/Done/Resolved and
  comment `"Issue fixed by itself - k8sengine no longer observes this condition as of {resolved_at}."`
- All three paths catch and log failures (`auto_create_pbi_failed` /
  `auto_close_pbi_failed`) rather than raising, so one bad incident's ADO
  call can't break the rest of a review pass.

## Testing

### Unit Tests

```bash
pip install "strands-agents==1.55.1" "mcp<2" pytest boto3 fastapi httpx
python3 -m pytest tests -q   # runtime (fake Bedrock model + fake MCP servers) and app.py wiring
```

### Integration Tests

```bash
# Test inside pod
kubectl -n sre-agent exec -it deploy/strands-agent -- python -m pytest

# Test via port-forward
kubectl -n sre-agent port-forward deploy/strands-agent 8080:8080
curl -X POST http://localhost:8080/analyze -d '...'
```

### Scenario: Repeated Incident

```bash
# Send same incident 3 times
for i in {1..3}; do
  curl -X POST http://localhost:8080/analyze -d '{
    "incident_id": "test-'$i'",
    "cluster": "example-cluster",
    "namespace": "test",
    "workload": "test-app",
    "severity": "warning",
    "summary": "Same issue",
    "signals": {"restart_count": 2}
  }'
  echo "Request $i: $(date)"
  sleep 1
done

# Expected: create, suppress, suppress
# Check memory:
sqlite3 /tmp/incident_memory.db "SELECT action_taken, occurrence_count FROM incident_memory LIMIT 1;"
# Output: create|3
```

## See Also

- [README.md](README.md) - Quick start & deployment
- [.instructions.md](.instructions.md) - Agent system instructions (single-agent path)
- [prompts/](prompts/) - Per-agent system prompts (multi-agent team)
- [sre_agents/registry.py](sre_agents/registry.py) - Agents, tool allowlists and delegation profiles
- [Agent team diagram](../../docs/sre-agent-multi-agent-architecture.html) - Interactive architecture (static preview: [png](../../docs/sre-agent-multi-agent-architecture.png))
- [app.py](app.py) - Implementation code
