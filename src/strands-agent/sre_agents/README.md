# `sre_agents` project map

[app.py](../app.py) owns the HTTP routes and selects single-agent or team mode.
This package provides the team runtime and shared services for Ask AI, incident
investigations and remediation. See the [service README](../README.md) for setup
and [the frontend](../frontend/index.html) for the Ask AI page.

## Trace a request

| Entry point in `app.py` | Where to look |
| --- | --- |
| `POST /agent/ask` | [chat_policy.py](chat_policy.py) checks for write requests before model execution. In team mode, [hints.py](hints.py) helps route the question and [orchestrators.py](orchestrators.py) runs `prime_chat()`. |
| `POST /investigate` | In team mode, `prime_incident()` in [orchestrators.py](orchestrators.py) starts the investigation. [completeness.py](completeness.py) uses tool and delegation outcomes to qualify the findings. |
| `GET /agents` | [selfcheck.py](selfcheck.py) validates the team configuration and describes the agents and their tools. |

## Routing and tool access

When a specialist is missing a tool, start with [registry.py](registry.py).
Check whether the current profile can delegate to that specialist and whether
its mode permits the tool. Then follow the call through these modules.

| Module | Responsibility |
| --- | --- |
| [orchestrators.py](orchestrators.py) | Builds Prime and the Incident Manager. `run_directive()` lets application code select a specialist directly. |
| [delegation.py](delegation.py) | Exposes delegation tools to parent agents. |
| [subagent.py](subagent.py) | Builds a specialist for one delegation with tools from a single MCP server. |
| [mcp_sources.py](mcp_sources.py), [sigv4.py](sigv4.py) | Configure MCP clients and sign requests to the AWS-hosted EKS MCP server. |
| [isolation.py](isolation.py), [grants.py](grants.py) | Filter tools by mode, check calls and enforce single-use approval for Kubernetes writes. |

## Model runtime

| Module | Responsibility |
| --- | --- |
| [\_\_init\_\_.py](__init__.py), [config.py](config.py) | Expose the package API and load settings from the environment. |
| [models.py](models.py), [prompts.py](prompts.py) | Construct Bedrock models and assemble system prompts from [Markdown templates](../prompts/). |
| [scope.py](scope.py), [hooks.py](hooks.py) | Share request state across agents, enforce call budgets and track tool sources. |
| [compaction.py](compaction.py), [output_limit.py](output_limit.py) | Shrink tool results before subsequent model calls and recover truncated answers. |
| [telemetry.py](telemetry.py), [bedrock_timing.py](bedrock_timing.py) | Connect the runtime to application telemetry and measure Bedrock attempts and retries. |

## Data and workflows

The [incident engine](../../incident-engine/) owns incident state, ticketing and
investigation scheduling. The Strands service stores chat history, query logs
and remediation approvals in PostgreSQL.

| Module | Responsibility |
| --- | --- |
| [store.py](store.py), [legacy_import.py](legacy_import.py) | Persist service data and provide a one-time migration from the retired SQLite database. |
| [incidents.py](incidents.py), [vulnerabilities.py](vulnerabilities.py) | Read incidents and vulnerability records from the incident engine. |
| [runbooks.py](runbooks.py) | Calls the engine's runbook API and checks who may edit runbooks. |
| [code_change.py](code_change.py) | Routes explicit requests to open a pull request for a tracked incident through the incident engine. |
| [osv.py](osv.py) | Looks up affected package ranges for CVE fixes. |
| [charts.py](charts.py) | Queries Prometheus and resolves chart markers into Plotly figures for Ask AI. |

## Offline tests

Run the focused routing and policy checks from [the service directory](../).
The [test suite](../tests/) uses [fakes](../tests/fakes.py) for offline cases.

```sh
python3 -m pytest -q tests/test_chat_policy.py tests/test_isolation.py tests/test_agents.py tests/test_app_integration.py
```
