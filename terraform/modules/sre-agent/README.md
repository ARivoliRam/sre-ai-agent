# sre-agent Terraform module

For Docker Desktop and Moto, use [the local Moto example](../../examples/local-moto/README.md)
in a separate state. Its provider configuration directs IAM, SQS and STS to the
local emulator. The `local_moto` input defaults to false. Enabling it skips RDS,
database credentials, EKS Pod Identity and the poller's unused IAM role. Never
switch an existing AWS deployment to this mode, as that would plan removals.

## EKS installation

The header shows ready nodes and running pods alongside their totals. Succeeded pods are excluded. Prometheus is the default source. Local Gemma reads the Kubernetes API directly. For other installations without kube-state-metrics, enable `strands-agent.observability.kubernetesSummary` in Helm or `strands_agent.kubernetes_summary` in Terraform. This grants the Strands service account permission to list nodes and pods across all namespaces. Only aggregate counts are returned to the UI.

Installs the SRE agent into an EKS cluster: the AWS side (IAM roles with Pod Identity, the incident store's PostgreSQL and SQS signal queue), the namespace and the Kubernetes Secrets the chart references, the Entra login secret for the Ask AI ingress, and the `sre-agent` Helm release. It is released together with the chart, which ships inside the module (`chart/`): the module version is the chart version, and `image_tag` stays empty so the images follow the chart `appVersion`.

The module does not configure providers. The caller supplies `aws`, `kubernetes` and `helm` (the cluster stack already has them) and keeps everything platform-owned: the SNS topic, Grafana and its Entra secret, the Alertmanager receiver for the engine (`<incident_engine_url>/v1/alertmanager`), the Infinity datasource `sre-agent-query-log`, admission policies. The contract with those is the chart README, section "Prerequisites".

Replace `registry.example.com` with the hostname of your Terraform registry.

```hcl
module "sre_agent" {
  source  = "registry.example.com/demo__demo/sre-agent/aws"
  version = "1.0.0"

  cluster_name = local.cluster_name
  environment  = var.environment
  tags         = local.tags

  vpc_id                 = data.aws_subnet.eks.vpc_id
  subnet_ids             = data.aws_subnets.eks.ids
  node_security_group_id = module.eks_cluster.node_security_group_id

  k8sengine       = { enabled = true }
  incident_engine = { enabled = true, mode = "active", ado_project = "MyProject" }
  strands_agent   = { enabled = true, hostname = "ask-ai.example.com", bedrock_model_id = "us.anthropic.claude-sonnet-5-5" }
  mcp             = { grafana = { enabled = true }, kubernetes = { enabled = true }, prometheus = { enabled = true } }
}
```

`../../examples/staging` shows a complete call and is validated by `tools/test-terraform.sh`.

## Where the module comes from

The module is published to the JFrog Terraform registry: repository `demo`, namespace `demo`, module `sre-agent`, provider `aws` (`registry.example.com/demo__demo/sre-agent/aws`). A version is a zip of this directory's contents (files at the root of the archive, from `git archive` so without `.terraform`) stored as `<version>.zip`, and the version is the product version: the zip carries the chart of the same version in `chart/`, so one artifact is both the infrastructure and the Helm chart (nothing is pushed to the Helm OCI mirror). The git tag `tf-v1.0.0` marks the source of module version 1.0.0, which still installed its chart from `oci://registry.example.com/demo-infra-eks-addons`; from the next product release on, the lock-step tag `vX.Y.Z` carries module, chart and images together. Whoever runs `terraform init` needs read access to the repository through the usual JFrog credentials.

## Inputs

| Input | Purpose |
|---|---|
| `cluster_name`, `environment`, `aws_region`, `tags`, `namespace` | Naming, tagging and the namespace the module creates (default `sre-agent`) |
| `vpc_id`, `subnet_ids`, `node_security_group_id` | Where the incident store runs and who may reach it; needed when the engine is enabled |
| `sns_notifications_enabled`, `sns_topic_arn` | Remediation approval emails; the first must be known at plan time |
| `grafana_admin_password` | Copied into the grafana-mcp credentials Secret (sensitive) |
| `monitoring_namespace` | Where the governance dashboard ConfigMap goes |
| `registry` | Optional image pull secret from a Secrets Manager secret |
| `observability` | Alertmanager and OTLP endpoints |
| `entra` | Entra ID OIDC login of the Ask AI ingress |
| `k8sengine`, `strands_agent`, `incident_engine`, `mcp`, `k9s_terminal` | Component switches and settings; every field has a default, see `variables.tf` |
| `vulnerability_manager` | Optional vulnerability management on top of Trivy Operator: a collector fills the engine's register and the engine opens one ticket per application (image repository) and cluster that has a CVE of `tickets.min_severity` or worse: a PBI that holds all its CVEs and names its owner (`tickets.owners`: namespace or repository pattern to team), with one child task per remediation action inside operator limits (`scope` namespaces are opted in, `tickets.max_new_per_day`, `tickets.max_open`, `min_severity`). With `remediation.enabled` a signed-in person (`remediation.editors`) can ask the code analyser for the pull request of a task on the Ask AI Vulnerabilities page, inside `max_prs_per_day`, `max_open_prs`, a cooldown and namespaces; the read-only CVE Remediation Agent answers questions about the register. Needs the engine; tickets need it in `active` mode with Azure DevOps; starts in `dry_run`. Needs the ECR repository `vuln-collector`; no AWS permissions or Secrets are created |
| `code_analyser` | Optional pull-request-producing analyser for ticketed incidents. Needs the engine in `active` mode, `mcp.azure_devops.org` and a separate PAT secret; starts in `dry_run`; `use_mcp` opens the pull request through a second, analyser-only Azure DevOps MCP server. What it may change is its runbooks (engine database, edited on the Ask AI Runbooks page); the module creates the `runbook-api` Secret that lets the page write them, and `strands_agent.runbook_editors` limits who may. `pr_review` (off by default, then `dry_run`) makes the analyser post one closed evidence comment on each Renovate pull request and on each pull request it opened itself (incident fixes included) once its builds have settled; it is posted as the identity of the PAT, so use a service account. `pr_merge` (off by default, then `dry_run`, polls every 10 minutes) completes the pull requests a person approved once their policies and builds passed, and when the target branch moved merges it into an approved pull request that conflicts (a model resolves the hunks, a person confirms the merge commit); it never bypasses branch policy and needs a PAT identity allowed to complete pull requests |
| `renovate` | Optional self-hosted Renovate (a CronJob) for `repositories` of the Azure DevOps project (`ado_project`, default the analyser's). One central configuration, one pull request per update (unless the repository's own `renovate.json` groups them), every 30 minutes by default (`schedule`), never merges (the analyser's `pr_merge` can complete an approved one). Starts in `dry_run` (logs only). The PAT defaults to the analyser's secret; the Code Analyser Agent reports on the bot and its pull requests, and reads the job in the cluster (runs, next run, last log) through a namespaced Role. `nuget_feed` (`url`, `secret_path`) makes Renovate look NuGet packages up in a private feed instead of nuget.org. `allow_trigger` (default `false`) adds the `create` verb on Jobs so the agent's `request_renovate_run` can start one run; leave it off unless wanted. No AWS access |
| `terraform_registry` | Optional private Terraform module registry (`host`) and the Secrets Manager secret with its read-only token, used by Renovate and the Code Analyser Agent to look up the newest private module versions |
| `image_tag`, `image_registry`, `chart_extra_values` | Image overrides and extra chart values; `chart_extra_values` is merged last |

## Outputs

`namespace`, `incident_engine_url`, `incident_signals_queue_url`, `incident_store_endpoint`, `role_arns`, `chart_version`, `release_status`.

## Adopting resources created outside the module

Resource names inside the module equal the ones an earlier stack used, so existing state moves with one `moved` block per resource (`from = aws_db_instance.incident_store`, `to = module.sre_agent.aws_db_instance.incident_store`). The plan must show moves only: zero destroys and zero replaces on the database, queues, roles and namespace.

## Notes

- `k8sengine` (called `kagent` in 3.x) needs no AWS access; its IAM role and Pod Identity association are unused. Moving from `kagent` replaces them: the `moved` blocks in `k8sengine.tf` keep the state entries, and the role name and service account change.
- `mcp.eks_hosted` (off by default) lets the Kubernetes Agent investigate through the AWS-hosted Amazon EKS MCP server instead of `kubernetes-mcp`; remediation stays on `kubernetes-mcp`. It needs `strands_agent.multi_agent_enabled = true`. With `enabled = true` the module attaches `iam_policy_arn` (default `arn:aws:iam::aws:policy/AmazonEKSMCPReadOnlyAccess`) to the `strands-agent` role and, unless `manage_access_entry = false`, creates an EKS access entry for that role with `access_policy_arn` (default `AmazonEKSViewPolicy`, cluster scope). `endpoint` defaults to `https://eks-mcp.<aws_region>.api.aws/mcp`. The cluster stack must use access entries (`API` or `API_AND_CONFIG_MAP` authentication mode). Set `manage_access_entry = false` if the platform stack already manages that principal.
- A module block's `version` must be a literal, so the module version is the contract: a change to IAM actions, Secret names, service account names or chart values is a major release.

### Individual Strands agents

With `strands_agent.multi_agent_enabled = true`, use `strands_agent.multi_agent_agents` to override individual roles. For example, `multi_agent_agents = { azure_devops = false, code_analyser = false }` removes those two specialists. The equivalent umbrella Helm path is `strands-agent.agent.multiAgent.agents`. Every role defaults to true. The available keys are `prime` (team chat), `incident_manager` (incident investigations), `kubernetes`, `prometheus`, `grafana`, `azure_devops`, `code_analyser` and `cve_remediation`. Disabling a specialist blocks both delegated and direct calls. It does not stop its backing service. Single-agent mode ignores the map. Deploy the chart with the matching Strands image. Check `GET /agents?connect=false` for the active mode and role settings.

### MCP service discovery and permissions

Enable each packaged server through the corresponding mcp object (kubernetes, prometheus, grafana or azure_devops). The chart supplies the service address to Strands. For direct DNS resolution of ready MCP pods, set Terraform `mcp.headless = true` or Helm `global.mcp.headless=true`. The default is a regular ClusterIP service. Changing this on existing services requires service replacement.

Kubernetes MCP reads diagnostic resources across namespaces, including pod logs, workloads, nodes, events and metrics. Its default role excludes Secrets, ConfigMaps and node proxy access. The previous wildcard read grant has been removed. Write bindings require both `read_only = false` and explicit write namespaces. Server enablement is independent of the individual Strands role switches.
