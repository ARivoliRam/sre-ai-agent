---
name: aws-agentcore
description: Diagnose Bedrock routing, IAM, guardrails and model latency in this SRE agent or assess a proposed Amazon Bedrock AgentCore integration.
---
# Identify the AWS execution path

Read `docs/configuration.md` and trace effective settings through `src/strands-agent/app.py` and `sre_agents/config.py` within that service. Check team versus single-agent selection first. In single-agent mode a configured BEDROCK_AGENT_ID and BEDROCK_AGENT_ALIAS_ID pair selects the Bedrock Agents API. Those settings alone provide no evidence of an AgentCore deployment.

- For access failures, identify the calling workload, region, model or inference profile, guardrail configuration and exact failed operation. Compare the role and Pod Identity wiring in `terraform/modules/sre-agent/strands_agent.tf` or `code_analyser.tf` for the relevant caller. Avoid exposing credentials or broadening permissions speculatively.
- For slow investigations, compare `sre_agents/bedrock_timing.py` and the agent budget with the incident client's timeout and worker lease in `src/incident-engine/app.py`. Include retries and time spent in tools. Run the Strands tests for bedrock_timing, models and time_budget.
- For an AgentCore proposal, use current official AWS documentation. Map runtime hosting, identity, session storage, tool access and tracing to existing EKS responsibilities. Label proposed infrastructure separately from resources found in Terraform.
