# sre-agent chart

Deploys the SRE agent platform into one namespace:

| Subchart | Enabled by | What it runs |
|---|---|---|
| `k8sengine` | `k8sengine.enabled` | Poll loop that watches pod health, events, metrics and logs |
| `incident-engine` | `global.incidentEngine.enabled` | Incident correlation, lifecycle timers and ticket delivery (outbox) |
| `strands-agent` | `global.strands.enabled` | Bedrock-backed analyst and chat API, plus the nginx Ask AI UI sidecar and its ingress |
| `grafana-mcp`, `kubernetes-mcp`, `prometheus-mcp`, `azure-devops-mcp` | `global.mcp.<name>.enabled` | MCP servers the strands agent calls |
| `code-analyser` | `global.codeAnalyser.enabled` | Opens a reviewed pull request that fixes the cause of an incident; the engine asks it |
| `vuln-collector` | `global.vulnerability.enabled` | Reads the running images and Trivy Operator's reports into the engine's vulnerability register; the engine opens one ticket per application (image repository): a PBI with all its CVEs and one child task per remediation action, inside the limits of `global.vulnerability` (starts in dry run). Read-only cluster access, no AWS access, no Secret |
| `azure-devops-mcp-code` (alias of `azure-devops-mcp`) | `global.mcp.azureDevopsCode.enabled` | Second Azure DevOps MCP server with the repositories domain and its own PAT, reachable by the code analyser only |
| `k9s-terminal` | `global.k9sTerminal.enabled` | Read-only browser k9s behind the Ask AI login |

The subcharts read cross-component facts from `global`, so they install only through this chart.

Set `global.mcp.headless=true` to resolve enabled MCP services directly to their ready pods. Leave it false for conventional ClusterIP services. Kubernetes MCP grants diagnostic reads without wildcard access. Write roles require both `kubernetes-mcp.readOnly=false` and named write namespaces.

## Local Docker Desktop

See `terraform/examples/local` for the Terraform root and image setup. The opt-in
`incident-engine.config.localInMemory` setting runs one shadow replica with inline
signals and volatile storage. Leave the database host empty. The local product release explicitly enables global.strands.localGemma for LM Studio with ingress and automatic remediation disabled. The local-moto example supplies a Moto queue URL instead of processing signals inline.
The default installation still requires PostgreSQL and SQS.

## Install

```bash
# from a checkout of tf-infra-sre-ai-agent, or the unzipped module release
helm upgrade --install sre-agent terraform/modules/sre-agent/chart -n sre-agent -f my-values.yaml
```

`ci/example-values.yaml` is a complete, neutral values file: copy it and replace the placeholders.
The header shows ready nodes and running pods alongside their totals. Succeeded pods are excluded. Prometheus is the default source. Local Gemma reads the Kubernetes API directly. For other installations without kube-state-metrics, enable `strands-agent.observability.kubernetesSummary` in Helm or `strands_agent.kubernetes_summary` in Terraform. This grants the Strands service account permission to list nodes and pods across all namespaces. Only aggregate counts are returned to the UI.

Required values: `global.clusterName`, `global.image.registry` and, per enabled component, the values the chart
refuses to render without (queue URL, database host, secret names, OIDC issuer, ALB ARN, ...). The image tag defaults
to the chart `appVersion`, so a release installs the images built from the same version.

## Prerequisites

The chart creates Kubernetes objects only. Everything in this section is created by whoever installs the chart
(a platform Terraform stack, for example); `templates/NOTES.txt` prints the parts that apply to the enabled
components after each install.

### Cluster

| Need | Why | Where it is set |
|---|---|---|
| Amazon EKS with the **EKS Pod Identity Agent** add-on | AWS access for `strands-agent`, `incident-engine` | Pod Identity association per service account, see below |
| **AWS Load Balancer Controller** | The Ask AI ingress (`className: alb`, internal ALB with OIDC login) and the target of the k9s auth check | `strands-agent.ingress.*`, `k9s-terminal.albArn` |
| A CNI that enforces **NetworkPolicy** (VPC CNI with network policy enabled) | The k9s terminal accepts traffic from `strands-agent` only | none; without enforcement the policy is inert |
| **Prometheus**, **Alertmanager** and **Grafana** (kube-prometheus-stack layout) | Metrics, alerts and dashboards for k8sengine, the analyst and the MCP servers | `k8sengine.config.prometheusUrl`, `strands-agent.observability.*`, `prometheus-mcp.prometheusUrl`, `grafana-mcp.grafanaUrl` |
| Alertmanager **receiver** posting to `http://incident-engine.<ns>.svc.cluster.local:8080/v1/alertmanager` | Alerts become incidents | Alertmanager configuration (not part of this chart) |
| An OTLP/HTTP collector (optional) | Governance metrics and traces | `strands-agent.observability.otlpEndpoint`, `tracingEnabled` |
| Grafana dashboard sidecar and an Infinity datasource with uid `sre-agent-query-log` pointing at the `strands-agent` service (optional) | The AI usage governance dashboard, which the chart ships as a ConfigMap when `grafanaDashboard.enabled` is true | `grafanaDashboard.namespace` (default `monitoring`), the datasource is part of the Grafana configuration |
| The release **namespace**, and `global.imagePullSecrets` if the registry needs one | Objects are created in `.Release.Namespace` | `helm --create-namespace` or your own stack |
| Admission policy (for example Kyverno) that **admits** these workloads | Pods run non-root with a read-only root filesystem and set requests and limits; `k9s-terminal` binds a read-only ClusterRole that the chart creates (get, list and watch; no Secrets, no `pods/exec`) | your policy exceptions |

### AWS

Each IAM role trusts `pods.eks.amazonaws.com` (`sts:AssumeRole`, `sts:TagSession`) and is attached with an
`aws_eks_pod_identity_association` for the namespace and **service account name** below (the chart uses these names
unless `<subchart>.serviceAccount.name` is set).

| Component | Service account | Needs | Permissions |
|---|---|---|---|
| `strands-agent` | `strands-agent` | Amazon Bedrock with model access granted in `agent.bedrock.region` for `agent.bedrock.modelId` | `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream` on the model. `bedrock:InvokeAgent`, `bedrock:GetAgent`, `bedrock:Retrieve`, `bedrock:RetrieveAndGenerate` only when `agent.bedrock.agentId` is used. `aws-marketplace:ViewSubscriptions` and `aws-marketplace:Subscribe` for marketplace-metered models. `bedrock:ApplyGuardrail` on the exact guardrail ARNs when an account or organization guardrail is enforced |
| `strands-agent` | | SNS topic for approval emails (only when `remediation.snsTopicArn` is set) | `sns:Publish` on that topic |
| `strands-agent` | | AWS-hosted Amazon EKS MCP server (only when `global.mcp.eksHosted.enabled` is true) | `eks-mcp:InvokeMcp` and `eks-mcp:CallReadOnlyTool` (the AWS managed policy `AmazonEKSMCPReadOnlyAccess` has them, plus the read-only `eks:` actions the tools need). The hosted server also calls the cluster as this role: create an EKS access entry for it with a read-only access policy such as `AmazonEKSViewPolicy` (cluster scope). Do not grant `eks-mcp:CallPrivilegedTool`; the agent never binds the write tools |
| `incident-engine` | `incident-engine` | SQS signal queue (`incident-engine.config.signalQueueUrl`) | `sqs:SendMessage`, `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`, `sqs:GetQueueAttributes` on the queue |
| `code-analyser` | `code-analyser` | Amazon Bedrock with model access for `code-analyser.config.bedrock.modelId` | `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream`, and `bedrock:ApplyGuardrail` on the exact guardrail ARNs when one is enforced. Nothing else: the analyser reaches Azure DevOps with its PAT |
| `k8sengine` | `k8sengine` | nothing | none: it reads the Kubernetes API and Prometheus only |
| MCP servers, `k9s-terminal` | | nothing | none (Kubernetes RBAC is created by the chart) |

- **Signal queue.** Standard SQS queue with a dead-letter queue. The engine's timing assumes: visibility timeout 120 s
  (longer than one evaluation), long polling, redrive after 5 receives, retention 4 days on the queue and 14 days on the
  dead-letter queue.
- **PostgreSQL** (RDS PostgreSQL 16, `db.t4g.small` is plenty, TLS required: the engine connects with `sslmode=require`).
  One database (`incident-engine.config.database.name`, for example `incidents`). The engine runs its migrations and
  creates the `strands-agent` role and schema itself using the admin login. Allow port 5432 from the node or pod
  security group.
- **ECR (or another registry).** One repository each for `strands-sre-agent`, `strands-ui`, `k8sengine`, `incident-engine`,
  plus `code-analyser` when it is used, and `k9s-terminal` and `azure-devops-mcp` when those are used. Nodes need pull access.
- **ALB login (Entra ID / OIDC).** The ingress authenticates with `alb.ingress.kubernetes.io/auth-idp-oidc`; the ALB
  sets `x-amzn-oidc-data` and `x-amzn-oidc-identity`, which the UI reads. `k9s-terminal` also fetches the ALB public keys
  from `https://public-keys.auth.elb.<region>.amazonaws.com`, so the pods need outbound HTTPS to it.

### Secrets

Create these in the release namespace before installing. The chart only references them by name.

| Secret (default name) | Keys | Used by | Value |
|---|---|---|---|
| `incident-engine-db` | `DB_USER`, `DB_PASSWORD` | `incident-engine` | Database admin login |
| `strands-agent-db` | `DB_USER`, `DB_PASSWORD` | `incident-engine`, `strands-agent` | Login of the `strands-agent` role the engine creates (pick the password; the engine applies it) |
| `incident-engine-ado` | `ADO_PAT` | `incident-engine` | Azure DevOps PAT (work item read/write) |
| `runbook-api` (optional; `incident-engine.config.runbookTokenSecret`, `strands-agent.runbooks.tokenSecret`) | `RUNBOOK_API_TOKEN` | `incident-engine`, `strands-agent` | A random token. Without it the runbook API is read-only and the Ask AI Runbooks page cannot save |
| `code-analyser-ado` | `ADO_PAT` | `code-analyser` | Azure DevOps PAT with Code (read and write) on the one repository, owned by an identity that cannot approve or complete pull requests or bypass branch policy. Not the work item PAT |
| `azure-devops-mcp-code-credentials` | `PERSONAL_ACCESS_TOKEN` | `azure-devops-mcp-code` | `base64("<any>:<PAT>")` of that same PAT; only with `global.mcp.azureDevopsCode.enabled` |
| `grafana-mcp-credentials` | `username`, `password` | `grafana-mcp` | Grafana login the MCP server uses |
| `azure-devops-mcp-credentials` | `PERSONAL_ACCESS_TOKEN` | `azure-devops-mcp` | `base64("<any>:<PAT>")` as `@azure-devops/mcp` expects |
| OIDC client secret (name in `k9s-terminal.oidc.clientSecretName`) | `clientID` (and `clientSecret`) | ALB ingress, `k9s-terminal` | The Entra app registration of the Ask AI login |

### Verify the prerequisites

```bash
aws eks list-pod-identity-associations --cluster-name <cluster> --namespace sre-agent --no-cli-pager   # one per service account above
aws sqs get-queue-attributes --queue-url <signalQueueUrl> --attribute-names All --no-cli-pager        # VisibilityTimeout, RedrivePolicy
kubectl -n sre-agent get secret incident-engine-db strands-agent-db incident-engine-ado grafana-mcp-credentials azure-devops-mcp-credentials
kubectl get ingressclass alb                                                                          # AWS Load Balancer Controller
```

After the install, `kubectl -n sre-agent exec deploy/incident-engine -- python -c "import urllib.request as u; print(u.urlopen('http://localhost:8080/readyz').read().decode())"` reports `ready`, the mode and the policy version (503 while the database is unreachable).

## Images

`strands-sre-agent`, `strands-ui`, `k8sengine`, `incident-engine` and `code-analyser` contain their code (no ConfigMap overlays); they resolve
to `<global.image.registry>/<repository>:<global.image.tag>` and the tag falls back to the chart `appVersion`. Build and
push them with `tools/build-images.sh` (release builds are tagged with the `VERSION` file). The MCP servers and
`k9s-terminal` have their own `image` values; set `image.ref` for a complete reference. A running pod reports its build
in `/app/BUILD_INFO` (`/etc/BUILD_INFO` in the UI image).

## Behaviour worth knowing

- `strands-agent` refuses to render unless the engine is enabled in `active` mode: it no longer keeps an incident store of its own.
- `k8sengine` stops sending to strands (`STRANDS_INTEGRATION_ENABLED=false`) while the engine is active.
- Object names are fixed (not prefixed with the release name) so objects created by an earlier tool can be adopted without recreation.
- The code analyser starts in dry-run (`code-analyser.config.dryRun: true`): it puts the diff on the ticket and pushes nothing. The engine asks it only when `global.codeAnalyser.enabled` is true.
- The code analyser reads its runbooks (what it may change) from the incident engine's table, edited on the Ask AI Runbooks page (`code-analyser.config.runbooksSource: engine`, the default). With no matching runbook it changes nothing. `runbooksSource: file` uses the `code-analyser.recipes` document instead.
- The engine uses the policy baked into its image; set `incident-engine.policy` to a full policy document to mount a different one.

## Checks

```bash
tools/test-chart.sh                                                                   # lint, render, and the cases that must fail
helm template sre-agent terraform/modules/sre-agent/chart -n sre-agent -f <values> > /tmp/render.yaml
python3 tools/compare-live.py /tmp/render.yaml sre-agent                              # render versus the live objects (read only)
```

### Docker Desktop K9s

Enable global.k9sTerminal.enabled and global.k9sTerminal.localAuth only with local Gemma and ingress disabled. Supply k9s-terminal.image.tag and a k9s-local-auth Secret with an htpasswd key in the release namespace. Use localhost port forwarding only. The local gateway replaces ALB login with HTTP Basic authentication and retains read-only service account access.
