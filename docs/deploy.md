# Deploy to a cluster

The product is installed with one Terraform module. A platform stack that already owns the EKS cluster calls it once per cluster.

## What goes where

| Owner | What |
| --- | --- |
| The module | IAM roles with Pod Identity, the incident store (an RDS PostgreSQL instance, see [the database](database.md)) and the SQS signal queue, the namespace, the Kubernetes Secrets the chart references (including the `runbook-api` token that lets the Runbooks page save), the Entra login secret of the Ask AI ingress, and the `sre-agent` Helm release |
| The chart (inside the module) | One umbrella chart with one subchart per component: `k8sengine`, `incident-engine`, `strands-agent` with the Ask AI UI, the MCP servers (a second `azure-devops-mcp` serves the code analyser), the optional `code-analyser`, `vuln-collector`, Renovate CronJob and `k9s-terminal` |
| The platform stack | The SNS topic, Grafana and its Entra secret, the Alertmanager receiver for the engine, the Infinity data source `sre-agent-query-log`, admission policies, and provider configuration (AWS, Kubernetes, Helm and kubectl for OpenShell) |

The chart ships inside the module (`chart/`), so the module version is the chart version, and the images, tagged with the same version, follow the chart `appVersion`. The exact prerequisites, with IAM actions and Secret keys, are the **Prerequisites** section of the chart README.

## Call the module

This example enables in-cluster investigation and exposes Ask AI through an Application Load Balancer (ALB) with Microsoft Entra sign-in. `strands_agent.hostname` enables the ingress; the separate `entra` block configures authentication. Replace the example hostname and tenant ID, and point `oidc_client_secret_path` to an existing AWS Secrets Manager secret with the JSON keys `clientID` and `clientSecret`. Register `https://ask-ai.example.com/oauth2/idpresponse` as a Web redirect URI in Entra, using your actual hostname.

For in-cluster access only, omit both `hostname` and the `entra` block. In either case, use a Bedrock model available to the pod role and keep the incident engine in `active` mode when Strands is enabled.

Replace `registry.example.com` with the hostname of your Terraform registry.

```hcl
module "sre_agent" {
  source  = "registry.example.com/demo__demo/sre-agent/aws"
  version = "4.16.0"

  cluster_name = local.cluster_name
  environment  = var.environment
  tags         = local.tags

  vpc_id                 = data.aws_subnet.eks.vpc_id
  subnet_ids             = data.aws_subnets.eks.ids
  node_security_group_id = module.eks_cluster.node_security_group_id

  k8sengine       = { enabled = true }
  incident_engine = { enabled = true, mode = "active" }

  strands_agent = {
    enabled             = true
    multi_agent_enabled = true
    bedrock_model_id    = "<model id>"
    hostname            = "ask-ai.example.com"
  }

  entra = {
    enabled                 = true
    tenant_id               = "00000000-0000-0000-0000-000000000000"
    oidc_client_secret_path = "example/entra-id-oidc"
  }

  mcp = { kubernetes = { enabled = true }, prometheus = { enabled = true } }
}
```

For ticket delivery, also supply the Azure DevOps project, enable the Azure DevOps MCP integration and configure its organisation and PAT Secret, as shown in `terraform/examples/staging/main.tf`.

`version` must be a literal, so bumping it is how a cluster takes a new release; `CHANGELOG.md` lists the releases and, under "Breaking changes", what the platform stack has to change. A change to IAM actions, Secret names, service account names or chart values is a major release. Set `image_tag` only to try a dev build; empty means the chart `appVersion`.

To let people edit the runbooks, the repository map and the exception runbook on the Ask AI Runbooks page, set `strands_agent.runbook_editors` to the sign-in addresses that may save (empty lets every signed-in person who can open the page). The engine's write token is created by the module. How to write each kind of entry, in the console and as code, is on the [Runbooks](runbooks.md) page.

To add the code analyser, insert `code_analyser` in the module call above and replace its `mcp` argument with the expanded configuration:

```hcl
code_analyser = {
  enabled         = true
  ado_project     = "MyProject"
  ado_repository  = "my-repo"
  pat_secret_path = "example/code-analyser-pat"
}

mcp = {
  kubernetes = { enabled = true }
  prometheus = { enabled = true }
  azure_devops = {
    enabled         = true
    org             = "example-org"
    pat_secret_path = "example/azure-devops-pat"
  }
}
```

Replace the example organisation, project, repository and Secrets Manager paths with your own. Keep the incident engine in `active` mode.

1. **Tell the analyser where to look.** On the Ask AI **Runbooks** page, add the workload to the [repository map](code-analyser.md#the-repository-map). The map connects a workload to its repository and configuration paths. Setting `ado_repository` in Terraform alone does not make that repository eligible for fixes.
2. **Preview a fix on the Azure DevOps work item.** If a [runbook](runbooks.md) covers the incident, the work item shows the lines the analyser proposes to add or remove. In the default dry-run mode (`code_analyser.dry_run = true`), the analyser does not push a branch or open a pull request.

When you are ready to test real pull requests, follow the [staged rollout](code-analyser.md#rollout): use a non-deploying target branch, set `code_analyser.dry_run = false`, and set the matching runbook’s mode to `pr`. For branch names, PR limits, reviewers and other module inputs, see [Terraform settings](code-analyser.md#configure-it-with-terraform).

To let the Kubernetes Agent investigate through the AWS-hosted Amazon EKS MCP server instead of `kubernetes-mcp`, add `eks_hosted = { enabled = true }` to `mcp` and set `strands_agent.multi_agent_enabled = true`. The module then grants the `strands-agent` role the read-only `eks-mcp` permissions and an EKS access entry with `AmazonEKSViewPolicy`; remediation keeps using `kubernetes-mcp`. See [The agent team](agents.md#hosted-eks-backend) for what changes for the agent.

## Check the installation

With the default release and namespace, inspect the deployed components:

```bash
helm -n sre-agent status sre-agent
kubectl -n sre-agent get deployments,cronjobs
kubectl -n sre-agent rollout status deployment/strands-agent
```

For an application-level check, open **Ask AI** and inspect the agent team, or call `GET /agents?connect=true` on the Strands API to check the configured MCP connections. The incident engine exposes its own `GET /readyz`. See [HTTP API](api.md) for the two services’ routes.

## Optional capabilities

The staging module example (`terraform/examples/staging/main.tf`) shows the Terraform inputs for all three capabilities. Use the guides below for prerequisites and verification.

| Capability | In the staging example | Guide |
| --- | --- | --- |
| Vulnerability register and ticketing | `vulnerability_manager` selects a namespace and previews tickets without creating them. Trivy Operator must already produce reports. | [Vulnerability management](vulnerabilities.md#turn-it-on) |
| Dependency scans and PRs | `renovate` scans an example repository in dry run; no PRs are opened. | [Dependency updates](renovate.md) |
| Sandboxed clone and Terraform checks | The commented `openshell_gateway` and `code_analyser.openshell` blocks show the gateway and client settings. | [OpenShell setup](openshell.md) |

## Where the module comes from

The module is a zip of `terraform/modules/sre-agent` in the JFrog Terraform repository `demo` (namespace `demo`, module `sre-agent`, provider `aws`), stored as `<version>.zip`. One artifact carries the infrastructure and the Helm chart; nothing is pushed to the Helm OCI mirror. Whoever runs `terraform init` needs read access to that repository.

## Release

`tools/release.sh` does the whole release; the Release section of the repository README lists its stages and the commit conventions. In short:

1. Commit with [Conventional Commits](https://www.conventionalcommits.org): `feat:` is a minor release, `fix:` and `perf:` a patch, and `!` or a `BREAKING CHANGE:` footer a major one. The footer says what the platform stack has to change and becomes the "Breaking changes" text of `CHANGELOG.md`.
2. `tools/release.sh --dry-run` shows the next version and the release notes. `AWS_PROFILE=<profile> tools/release.sh` then runs the tests (`tools/test-chart.sh`, `tools/test-terraform.sh`), sets the version, writes the `CHANGELOG.md` section, commits and tags `vX.Y.Z`, builds and pushes the images, publishes the module zip to the JFrog repository above and pushes the branch and the tag. A stage that fails can be re-run: on a tagged `HEAD` the script resumes.
3. In the platform stack make the changes listed under "Breaking changes", bump the module `version`, then plan and apply. The pipeline deploys staging first, then production.

The version is SemVer for images, chart and module together. The ECR repositories are created by the platform team, and the images are built once per account that runs the product.

