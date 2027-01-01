# SRE Ops Agent 4.21.0

This project helps operators investigate Kubernetes failures on AWS and track work in Azure DevOps. Its strongest architectural choice is separating incident decisions from model output. The incident engine can correlate signals, evaluate timers and manage tickets independently of Bedrock. Operators can therefore investigate a missing ticket by checking policy and delivery history before looking at model behavior.

## How an incident moves through the system

| Stage | Responsibility | Entry point |
| --- | --- | --- |
| Detect | Poll pod health, enrich with events and metrics, group symptoms by workload and report the active set | [k8sengine](src/k8sengine/app.py) |
| Ingest | Process inline or send through SQS. Delete a queued message after successful processing | [Transport](src/incident-engine/engine/bus.py) |
| Decide | Deduplicate observations, apply severity and timing rules, group incidents and track recovery | [Core](src/incident-engine/engine/core.py) and [default policy](src/incident-engine/policy/default.yaml) |
| Deliver | Lease queued actions, contact Azure DevOps, request analysis and retry failures | [Outbox](src/incident-engine/engine/outbox.py) |
| Investigate | Use Bedrock and scoped MCP tools for Kubernetes, Prometheus, Grafana and Azure DevOps. Serve Ask AI and its read-only chat | [Strands service](src/strands-agent/app.py) and [guardrails](docs/guardrails.md) |
| Propose changes | Use repository mappings, runbooks and checks to prepare a pull request when configured | [Code analyser](src/code-analyser/analyser/service.py) |

The detector also has a direct Strands integration. Check the deployed settings when tracing which path produced a report. The [umbrella chart](terraform/modules/sre-agent/chart/values.yaml) defaults the incident engine to shadow mode. In shadow mode it records intended actions. Switching to active can queue ticket creation for existing incidents. Review outstanding incidents before enabling delivery.

## Vulnerability management

The [collector](src/vuln-collector/collector/collect.py) correlates Trivy reports with running images and workload exposure. The [incident engine](src/incident-engine/engine/vulns.py) maintains the register and can group remediation work into application tickets and tasks. Track a requested fix through PR review, deployment and a fresh observation of the running image. See the [workflow and limits](docs/vulnerabilities.md).

## Deployment and maintenance

The [Terraform module](terraform/modules/sre-agent) provisions AWS resources including IAM, Pod Identity, PostgreSQL and SQS and installs the bundled Helm chart. The module, chart and images share [VERSION](VERSION). The [development guide](docs/development.md) lists the six repository skills in [.github/skills](.github/skills). The [Ask AI frontend](src/strands-agent/frontend/index.html) lives beside the agent despite having a separate UI image.

## Review priorities

These findings come from source inspection. No production behavior was observed.

1. **Protect against stale worker completion.** [PostgreSQL delivery](src/incident-engine/engine/pg_store.py#L475) increments the attempt on claim, but completion matches only the row ID. If a worker outlives its lease, it can overwrite a newer worker's result. Verify the attempt under a row lock before applying incident updates, follow-ups and completion in the same transaction. Test two workers finishing in reverse order.
2. **Check comment replay.** [Comment delivery](src/incident-engine/engine/outbox.py#L245) appends to [Azure DevOps history](src/incident-engine/engine/ado.py#L145). A crash after the remote write and before local completion can repeat the comment. Simulate a lost acknowledgement and check a stable action identifier against remote history on retry.
3. **Align test dependencies.** The [README](README.md#L48) suggests Strands 1.55.1 while the [image requirements](src/strands-agent/requirements.txt) pin 1.69.0. The incident engine's psycopg pins also differ. Derive test environments from each service's requirements and keep test-only dependencies separate.

## Verification scope

All six skill files passed the skill-creator validator. Nine release-note tests and three k9s session tests passed locally. The service pytest suites, Helm renders, Terraform validation and live integrations remain unverified.
