# Quickstart

This page runs the agent API on your machine, looks at the agent team and runs the test suite. You do not need a cluster, and nothing here calls AWS until you ask the agent a question.

## Prerequisites

- Python 3.10 or newer, with `pip` and virtual environment support
- A checkout of this repository; run the commands below from its root unless a step says otherwise

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
cd src/strands-agent
python3 -m pip install -r requirements.txt
python3 -m pip install pytest httpx   # only needed for the tests
```

Keep this shell in `src/strands-agent` for the tests and API. Run the `curl` commands in another terminal.

## Run the tests

```bash
python3 -m pytest tests -q
```

The suite uses a scripted model and fake MCP servers, so it needs no AWS credentials, no network and no cluster. It checks the wiring: routing, tool isolation, budgets, concurrency and the approval flow. It does not judge the quality of real model answers.

## Start the API

```bash
PROMPTS_DIR=$PWD/prompts \
MULTI_AGENT_ENABLED=true \
OTEL_SDK_DISABLED=true \
UI_ENVIRONMENT_NAME=local UI_CLUSTER_NAME=laptop \
python3 -m uvicorn app:app --host 127.0.0.1 --port 8080
```

`OTEL_SDK_DISABLED=true` stops the metrics exporter from retrying against a collector that does not exist on your machine. `PROMPTS_DIR` points at the agent prompts in the repository; the container image mounts them at `/app/prompts`.

On startup you should see that history is kept in memory, and that the team is enabled:

```text
DB_HOST not set: chat history, query log and approvals are kept in memory only
{"type": "multi_agent_enabled", "prime_model": "...", "incident_manager_model": "...", "subagent_model": "...", ...}
INFO:     Uvicorn running on http://127.0.0.1:8080
```

## Look around

Health:

```bash
curl -s http://127.0.0.1:8080/healthz
```

```json
{"status":"ok"}
```

The agent team, without connecting to any MCP server:

```bash
curl -s "http://127.0.0.1:8080/agents?connect=false"
```

The response lists the models of each role (`models`), the delegation graph of each request type (`profiles`: `chat` and `rca`) and, for every specialist, the tools it would bind or withhold in each mode (`subagents`).

The context the web UI shows in its header:

```bash
curl -s http://127.0.0.1:8080/ui/context
```

```json
{"environment":"local","cluster":"laptop","user":{"id":"","name":"","email":""},
 "runbooks":{"available":false,"can_edit":false},
 "vulnerabilities":{"available":false,"can_act":false}}
```

## What works without extras

| Endpoint                                               | Locally without configuration                                                                        |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `GET /healthz`, `GET /agents`, `GET /ui/context` | Work                                                                                                 |
| `GET /cluster/summary`                               | Returns `{"available":false,"reason":"prometheus_not_configured"}` until `PROMETHEUS_URL` is set |
| `GET /alerts/active`                                 | Returns an empty, unavailable snapshot until `ALERTMANAGER_URL` is set                             |
| `GET /issues/open`, `GET /issues/closed`           | Return `503` until `INCIDENT_ENGINE_URL` is set; incidents come from the incident engine         |
| `POST /agent/ask`                                    | Needs AWS credentials with access to Amazon Bedrock (see below)                                      |

## Ask a question

The model runs on Amazon Bedrock, so a question needs credentials your organisation allows for Bedrock in the region you use. Stop the first API with `Ctrl+C`, then restart it in the same shell with credentials available (a profile, SSO session or environment variables). Replace the example model ID with one available to you:

```bash
AWS_REGION=us-east-1 BEDROCK_MODEL_ID="your-bedrock-model-id" \
PROMPTS_DIR=$PWD/prompts MULTI_AGENT_ENABLED=true OTEL_SDK_DISABLED=true \
python3 -m uvicorn app:app --host 127.0.0.1 --port 8080
```

Then:

```bash
curl -s http://127.0.0.1:8080/agent/ask \
  -H 'Content-Type: application/json' \
  -d '{"question": "What can you help me with?", "session_id": "demo"}'
```

The answer comes back with the agents that took part and a trace of the delegations:

| Field           | Meaning                                                                                                      |
| --------------- | ------------------------------------------------------------------------------------------------------------ |
| `answer`      | The reply, in markdown                                                                                       |
| `session_id`  | The conversation; the last eight turns are part of the next question                                         |
| `models_used` | The Bedrock models that ran                                                                                  |
| `agents_used` | For example `["prime", "kubernetes"]`                                                                      |
| `trace`       | One entry per delegation: `from`, `to`, `mode`, `task`, `outcome`, `started_ms`, `duration_ms` |
| `charts`      | Chart payloads, when charts are enabled and the question asked for a history                                 |

## Connect data sources

A specialist is only offered to its parent when its MCP server URL is set. With none set, Prime can only reach the Incident Manager, which then has no specialists. Set any of these to a reachable MCP endpoint:

| Specialist   | Environment variable     |
| ------------ | ------------------------ |
| Prometheus   | `PROMETHEUS_MCP_URL`   |
| Grafana      | `GRAFANA_MCP_URL`      |
| Kubernetes   | `KUBERNETES_MCP_URL`   |
| Azure DevOps | `AZURE_DEVOPS_MCP_URL` |
| Code Analyser | `CODE_ANALYSER_MCP_URL` |
| CVE Remediation | `VULNERABILITY_MCP_URL` |

Restart the API and `GET /agents` shows the specialists that are now available.

!!! warning "Use a read-only Kubernetes MCP server locally"
    The Kubernetes specialist can write to the cluster only in `remediate` mode, which needs a human approval. Still, point a local run at a read-only MCP server.

## Stop

Press `Ctrl+C` in the terminal that runs the API. Chat history and approvals live in memory, so they are gone after a restart. Set `DB_HOST` (with `DB_USER` and `DB_PASSWORD`) to keep them in PostgreSQL. Run `deactivate` when finished with the virtual environment.

## Preview this documentation

These pages are built with [MkDocs Material](https://squidfunk.github.io/mkdocs-material/). From the repository root:

```bash
pip install mkdocs mkdocs-material
mkdocs serve
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). `mkdocs build --strict` fails on missing linked files and invalid navigation entries; with this site's default MkDocs settings, missing anchors are reported at info level rather than failing the build.
