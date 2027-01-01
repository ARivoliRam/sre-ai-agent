# SRE AI Agent

## Introduction

**SRE AI Agent** is a self-hosted SRE and DevOps platform for teams operating Kubernetes workloads on Amazon EKS. It combines incident management with optional vulnerability-triage and dependency-update capabilities in one operator workspace. Through **Ask AI**, operators can ask **TARS** (Technical Assistant for Reliable Service) to investigate issues, explain workload health, and review proposed fixes. TARS uses Amazon Bedrock. When multi-agent mode is enabled, questions can be routed to configured specialists.

The **incident engine** correlates Kubernetes health signals and Alertmanager alerts, manages incident state, and creates or updates Azure DevOps work items according to policy. The **Incident Manager** investigates likely causes using the configured Kubernetes, Prometheus, Grafana, and Azure DevOps sources.

**Renovate** proposes dependency updates within configured repository and ecosystem scopes; the **Code Analyser Agent** helps operators inspect versions and pull requests.

The **CVE Remediation Agent** uses Trivy findings to identify affected workloads and images. When an authorized operator selects **Request fix PR**, the agent looks up the findings’ public CVE IDs in the [Open Source Vulnerabilities (OSV) database](https://osv.dev/). Only the CVE IDs are sent to OSV. The agent compares the advisory’s affected package and version ranges with the Trivy findings. If OSV has no matching version range, the **CVE Remediation Agent** labels its recommendation “Trivy only.” The incident engine forwards any [proposed change](vulnerabilities.md#how-the-agent-picks-the-version) to the code analyser, which checks it against the repository before preparing a pull request.

Operators can ask, “Why is this deployment restarting?” and inspect Kubernetes events and logs through the read-only agent tools. An optional read-only K9s terminal is also available in the UI. Authorized operators can edit runbooks that constrain code fixes, along with repository maps and dependency scopes. Live cluster changes require human approval, and pull requests remain subject to human review.

## High-level architecture

This map shows how the operator workspace, agent and tool services, incident workflow, storage, and external systems fit together. Agent routing and integrations depend on the services configured in a deployment; the diagram shows their logical roles.

<iframe class="archify" src="sre-agent-high-level-architecture.html?theme=dark" title="SRE AI Agent high-level architecture" height="900" loading="lazy"></iframe>

## Start here

| If you want to… | Start with |
| --- | --- |
| Install the services in an existing EKS cluster | [Deploy with Terraform or Helm](deploy.md) |
| Understand the low-level architecture | [Architecture](architecture.md) |

## Single agent or the team?

- **Single-agent mode** (`MULTI_AGENT_ENABLED=false`): Ask AI works with limited functionality. One agent answers questions using the configured tools selected for each request. Incident investigations continue.
- **Team mode** (`MULTI_AGENT_ENABLED=true`): Prime routes chat questions to configured specialists, and the incident engine sends root-cause requests to the Incident Manager.

In both modes, the incident engine tracks incident state and manages tickets according to policy. See [the agent team](agents.md) and [model configuration](configuration.md#models-and-the-team).

For example, ask **“Why is the payments pod restarting in staging?”** to investigate. If the evidence points to an OOM kill, use the incident and its runbook to follow the proposed memory change through dry run or PR review. Asking the question itself performs a read-only investigation.
