#!/usr/bin/env bash
# Offline checks for the sre-agent chart: lint, render with the example values, and the cases that must fail.
#   tools/test-chart.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART="$ROOT/terraform/modules/sre-agent/chart"
VALUES="$CHART/ci/example-values.yaml"
failures=0

render() { helm template sre-agent "$CHART" -n sre-agent -f "$VALUES" "$@" 2>&1; }

check() { # check <description> <command...>: passes when the command succeeds
  local description="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "ok    $description"; else echo "FAIL  $description"; failures=$((failures + 1)); fi
}

expect_error() { # expect_error <description> <expected message fragment> <helm --set args...>
  local description="$1" fragment="$2"; shift 2
  local output
  if output="$(render "$@")"; then
    echo "FAIL  $description (rendered without error)"; failures=$((failures + 1))
  elif grep -qF -- "$fragment" <<<"$output"; then
    echo "ok    $description"
  else
    echo "FAIL  $description (wrong error: $(tail -n1 <<<"$output"))"; failures=$((failures + 1))
  fi
}

expect_output() { # expect_output <description> <fixed string> <helm --set args...>
  local description="$1" fragment="$2"; shift 2
  local output; output="$(render "$@")"  # not piped: grep -q exiting early would SIGPIPE helm and fail the check under pipefail
  if grep -qF -- "$fragment" <<<"$output"; then echo "ok    $description"; else echo "FAIL  $description"; failures=$((failures + 1)); fi
}

expect_no_output() {
  local description="$1" fragment="$2"; shift 2
  local output; output="$(render "$@")"
  if grep -qF -- "$fragment" <<<"$output"; then echo "FAIL  $description"; failures=$((failures + 1)); else echo "ok    $description"; fi
}

check "helm lint passes" helm lint "$CHART" -f "$VALUES"
check "example values render" render

expect_output "disabled team members reach Strands" 'value: "grafana,kubernetes"' --set strands-agent.agent.multiAgent.enabled=true --set strands-agent.agent.multiAgent.agents.grafana=false --set strands-agent.agent.multiAgent.agents.kubernetes=false
expect_no_output "single mode ignores team switches" "MULTI_AGENT_DISABLED" --set strands-agent.agent.multiAgent.enabled=false --set strands-agent.agent.multiAgent.agents.grafana=false
expect_error "reject unknown team member" "Invalid multiAgent.agents switch" --set strands-agent.agent.multiAgent.agents.typo=false
expect_error "strands-agent needs the engine in active mode" "Enable the engine in active mode" --set global.incidentEngine.mode=shadow
expect_error "strands-agent needs the engine at all" "Enable the engine in active mode" --set global.incidentEngine.enabled=false --set global.vulnerability.enabled=false
expect_error "mode must be shadow or active" "value must be one of 'shadow', 'active'" --set global.incidentEngine.mode=sometimes
expect_error "clusterName is required" "clusterName" --set global.clusterName=
expect_error "local terminal rejects cloud profile" "localAuth requires local Strands" --set global.k9sTerminal.localAuth=true
expect_error "k9s needs the ALB ARN" "k9s-terminal.albArn is required" --set k9s-terminal.albArn=
expect_error "k9s needs the OIDC issuer" "k9s-terminal.oidc.issuer is required" --set k9s-terminal.oidc.issuer=
expect_error "grafana-mcp needs its credentials secret" "grafana-mcp.credentials.existingSecret is required" --set grafana-mcp.credentials.existingSecret=
expect_error "azure-devops-mcp needs the organization" "azure-devops-mcp.organization is required" --set azure-devops-mcp.organization=
expect_error "incident-engine needs the queue" "signalQueueUrl is required" --set incident-engine.config.signalQueueUrl=
expect_error "independently versioned images need a tag" "image.tag is required" --set azure-devops-mcp.image.ref=
expect_error "code-analyser needs the repository" "code-analyser.config.ado.repository is required" --set code-analyser.config.ado.repository=
expect_error "code-analyser needs its PAT secret" "code-analyser.config.ado.existingSecret is required" --set code-analyser.config.ado.existingSecret=
expect_error "code-analyser needs the region" "code-analyser.config.awsRegion is required" --set code-analyser.config.awsRegion=

expect_output "k8sengine stops posting to strands while the engine is active" 'STRANDS_INTEGRATION_ENABLED: "false"'
expect_output "k8sengine posts to strands while the engine is off" 'STRANDS_INTEGRATION_ENABLED: "true"' \
  --set global.incidentEngine.enabled=false --set global.strands.enabled=false --set global.vulnerability.enabled=false
expect_output "nginx proxies /k9s/ when the terminal is on" "proxy_pass http://k9s-terminal.sre-agent.svc.cluster.local:7680;"
expect_no_output "nginx has no k9s proxy when the terminal is off" "proxy_pass http://k9s-terminal" --set global.k9sTerminal.enabled=false
expect_output "nginx answers 404 on /k9s/ when the terminal is off" "return 404;" --set global.k9sTerminal.enabled=false

k9s_rbac="$(render --show-only charts/k9s-terminal/templates/rbac-service.yaml)"
if grep -qF "cluster-admin" <<<"$k9s_rbac"; then echo "FAIL  k9s terminal binds cluster-admin"; failures=$((failures + 1)); else echo "ok    k9s terminal does not bind cluster-admin"; fi
verb_lines="$(grep -c 'verbs:' <<<"$k9s_rbac")"
read_lines="$(grep -cF 'verbs: ["get","list","watch"]' <<<"$k9s_rbac")"
if [[ "$verb_lines" -gt 0 && "$verb_lines" -eq "$read_lines" ]]; then echo "ok    k9s terminal role grants get, list and watch only"; else echo "FAIL  k9s terminal role grants more than get, list and watch ($read_lines of $verb_lines rules)"; failures=$((failures + 1)); fi
if grep -Eq '(secrets|pods/exec|pods/portforward|"\*")' <<<"$k9s_rbac"; then echo "FAIL  k9s terminal role reaches Secrets, exec, port-forward or a wildcard"; failures=$((failures + 1)); else echo "ok    k9s terminal role has no Secrets, exec, port-forward or wildcard"; fi
code_deployment="$(render --show-only charts/code-analyser/templates/deployment.yaml)"
if grep -A1 'name: DRY_RUN' <<<"$code_deployment" | grep -qF 'value: "true"'; then echo "ok    the code analyser starts in dry-run"; else echo "FAIL  the code analyser does not start in dry-run"; failures=$((failures + 1)); fi
if grep -qF 'readOnlyRootFilesystem: true' <<<"$code_deployment" && grep -qF 'runAsNonRoot: true' <<<"$code_deployment"; then echo "ok    the code analyser runs non-root on a read-only root filesystem"; else echo "FAIL  the code analyser is not locked down"; failures=$((failures + 1)); fi
expect_output "the engine knows where the code analyser is" 'value: "http://code-analyser.sre-agent.svc.cluster.local:8080"'
expect_no_output "the engine asks nobody when the analyser is off" "http://code-analyser." --set global.codeAnalyser.enabled=false
expect_output "pull requests go through the code MCP instance" 'value: "http://azure-devops-mcp-code.sre-agent.svc.cluster.local:8080/sse"'
expect_no_output "no code MCP URL without the code MCP instance" "azure-devops-mcp-code.sre-agent" --set global.mcp.azureDevopsCode.enabled=false --set global.codeAnalyser.enabled=false
expect_output "only the engine may call the code analyser" "app.kubernetes.io/name: incident-engine"
if render --show-only charts/azure-devops-mcp-code/templates/networkpolicy.yaml | grep -qF 'app.kubernetes.io/name: code-analyser'; then echo "ok    the code MCP instance only serves the code analyser"; else echo "FAIL  the code MCP instance is open to other pods"; failures=$((failures + 1)); fi
if render --show-only charts/azure-devops-mcp-code/templates/deployment.yaml | grep -qF -- '- "core"' ; then echo "ok    the code MCP instance loads the configured domains"; else echo "FAIL  the code MCP instance ignores its domains"; failures=$((failures + 1)); fi
for instance in azure-devops-mcp azure-devops-mcp-code; do
  rendered="$(render --show-only "charts/$instance/templates/deployment.yaml")"
  if grep -qF -- '- "mcp-server-azuredevops"' <<<"$rendered" && ! grep -qF -- '- "npx"' <<<"$rendered"; then echo "ok    $instance runs the image's own server, not npx"; else echo "FAIL  $instance starts the server through npx"; failures=$((failures + 1)); fi
done
expect_output "a recipes value mounts the recipes ConfigMap" "name: code-analyser-recipes" --set code-analyser.recipes.recipes={}
expect_no_output "no recipes ConfigMap by default" "name: code-analyser-recipes"
engine_url='value: "http://incident-engine.sre-agent.svc.cluster.local:8080"'
if render --show-only charts/code-analyser/templates/deployment.yaml | grep -A1 'name: RUNBOOKS_URL' | grep -qF "$engine_url"; then echo "ok    the code analyser reads its runbooks from the incident engine"; else echo "FAIL  the code analyser does not read runbooks from the engine"; failures=$((failures + 1)); fi
if render --show-only charts/code-analyser/templates/deployment.yaml --set code-analyser.config.runbooksSource=file | grep -A1 'name: RUNBOOKS_URL' | grep -qF 'value: ""'; then echo "ok    the file source leaves the runbooks URL empty"; else echo "FAIL  the file source still points at the engine"; failures=$((failures + 1)); fi
expect_error "the runbooks source must be engine or file" "runbooksSource must be engine or file" --set code-analyser.config.runbooksSource=database
expect_no_output "runbook writes are off without a token secret" "RUNBOOK_WRITE_TOKEN"
expect_output "the engine takes its runbook write token from the Secret" "name: RUNBOOK_WRITE_TOKEN" --set incident-engine.config.runbookTokenSecret=runbook-api
expect_no_output "strands-agent cannot write runbooks without a token secret" "RUNBOOK_API_TOKEN"
expect_output "strands-agent takes the same token from the Secret" "name: RUNBOOK_API_TOKEN" --set strands-agent.runbooks.tokenSecret=runbook-api
expect_output "runbook editors reach strands-agent" 'value: "anna@example.com,ben@example.com"' --set 'strands-agent.runbooks.editors={anna@example.com,ben@example.com}'
expect_no_output "no MCP URL for a disabled server" "grafana-mcp.sre-agent" --set global.mcp.grafana.enabled=false
expect_error "the hosted EKS MCP needs its endpoint" "global.mcp.eksHosted.endpoint is required" --set global.mcp.eksHosted.enabled=true
expect_output "the hosted EKS MCP endpoint reaches strands-agent" 'value: "https://eks-mcp.us-east-1.api.aws/mcp"' \
  --set global.mcp.eksHosted.enabled=true --set global.mcp.eksHosted.endpoint=https://eks-mcp.us-east-1.api.aws/mcp
expect_output "the hosted EKS MCP is pinned to this cluster" 'value: "example-cluster"' \
  --set global.mcp.eksHosted.enabled=true --set global.mcp.eksHosted.endpoint=https://eks-mcp.us-east-1.api.aws/mcp
expect_no_output "no hosted EKS MCP endpoint by default" "eks-mcp."
expect_output "global tag reaches first-party images" "strands-sre-agent:v9" --set global.image.tag=v9
expect_output "image.ref wins" "example.com/custom:1" --set k8sengine.image.ref=example.com/custom:1
expect_output "write namespaces get a Role" "namespace: oom-test" --set kubernetes-mcp.readOnly=false --set 'kubernetes-mcp.rbac.writeNamespaces={oom-test}'
expect_no_output "read-only skips write bindings" "namespace: oom-test" --set kubernetes-mcp.readOnly=true --set 'kubernetes-mcp.rbac.writeNamespaces={oom-test}'
mcp_rbac=charts/kubernetes-mcp/templates/rbac.yaml
expect_no_output "no wildcard reads" 'resources: ["*"]' --show-only "$mcp_rbac"
expect_no_output "no Secret access" '"secrets"' --show-only "$mcp_rbac"
expect_output "read pod logs" '"pods/log"' --show-only "$mcp_rbac"
for server in kubernetes prometheus grafana azure-devops; do
  svc="charts/$server-mcp/templates/service.yaml"
  expect_output "$server direct DNS" "clusterIP: None" --show-only "$svc" --set global.mcp.headless=true
  expect_no_output "$server uses virtual IP by default" "clusterIP: None" --show-only "$svc"
done
expect_output "a policy value mounts the policy ConfigMap" "name: incident-engine-policy" --set incident-engine.policy.version=1
expect_no_output "no policy ConfigMap by default" "name: incident-engine-policy"
expect_output "two engine replicas add a PodDisruptionBudget" "kind: PodDisruptionBudget" --set incident-engine.replicaCount=2
expect_output "k8sengine receives the cluster name" 'CLUSTER_NAME: "example-cluster"'
expect_no_output "no dashboard ConfigMap by default" "name: grafana-dashboard-sre-agent-governance"
expect_output "the dashboard ConfigMap lands in the Grafana namespace" "namespace: monitoring" --set grafanaDashboard.enabled=true
expect_output "the dashboard ConfigMap carries the sidecar label" 'grafana_dashboard: "1"' --set grafanaDashboard.enabled=true
expect_output "the dashboard JSON is embedded" "sre-agent-query-log" --set grafanaDashboard.enabled=true

# Renovate and the Code Analyser Agent
renovate_config="$(render --show-only charts/renovate/templates/resources.yaml)"
cronjob="$(render --show-only charts/renovate/templates/cronjob.yaml)"
if grep -qF '"dryRun":"full"' <<<"$renovate_config"; then echo "ok    Renovate starts in dry run (it only logs)"; else echo "FAIL  Renovate does not start in dry run"; failures=$((failures + 1)); fi
if grep -qF '"repositories":["ExampleProject/example-repo"]' <<<"$renovate_config" && grep -qF '"onboarding":false' <<<"$renovate_config"; then echo "ok    Renovate covers exactly the listed repositories, without onboarding pull requests"; else echo "FAIL  Renovate covers more or onboards"; failures=$((failures + 1)); fi
if grep -qF '"automerge":false' <<<"$renovate_config" && grep -qF '"platformAutomerge":false' <<<"$renovate_config"; then echo "ok    Renovate merges nothing by itself"; else echo "FAIL  Renovate may merge by itself"; failures=$((failures + 1)); fi
if grep -qF '"matchUpdateTypes":["patch"],"prPriority":3' <<<"$renovate_config" && grep -qF '"matchUpdateTypes":["major"],"prPriority":0' <<<"$renovate_config"; then echo "ok    small updates open before major ones"; else echo "FAIL  Renovate does not order updates by size"; failures=$((failures + 1)); fi
if grep -qF '"groupSlug":"non-major"' <<<"$renovate_config" && grep -qF '"groupSlug":"all"' <<<"$renovate_config" && grep -qF 'group:monorepos' <<<"$renovate_config"; then echo "ok    Renovate groups minor and major updates for every repository"; else echo "FAIL  Renovate does not group updates centrally"; failures=$((failures + 1)); fi
if grep -qF '"token"' <<<"$renovate_config"; then echo "FAIL  the Renovate ConfigMap has a token key"; failures=$((failures + 1)); else echo "ok    the Renovate ConfigMap holds no token"; fi
if grep -qF 'runAsNonRoot: true' <<<"$cronjob" && grep -qF 'allowPrivilegeEscalation: false' <<<"$cronjob" && grep -qF 'concurrencyPolicy: Forbid' <<<"$cronjob" && grep -qF 'automountServiceAccountToken: false' <<<"$cronjob"; then echo "ok    the Renovate job is non-root, has no API token and never overlaps itself"; else echo "FAIL  the Renovate job is not locked down"; failures=$((failures + 1)); fi
expect_output "the Renovate token comes from the Secret" "name: renovate-credentials" 
expect_output "each Renovate run reads the dependency update scope from the engine first" "/v1/dependency-scope" --show-only charts/renovate/templates/cronjob.yaml
expect_output "an unreadable scope stops the run" "nothing is updated" --show-only charts/renovate/templates/resources.yaml
expect_no_output "no scope fetch when the runbook is not the source" "dependency-scope" --set global.renovate.scopeFromRunbook=false --show-only charts/renovate/templates/cronjob.yaml
expect_no_output "no scope fetch without the engine" "dependency-scope" --set global.incidentEngine.enabled=false --set global.strands.enabled=false --set global.vulnerability.enabled=false --show-only charts/renovate/templates/cronjob.yaml
expect_no_output "no dry run when it is switched off" '"dryRun"' --set global.renovate.dryRun=false --show-only charts/renovate/templates/resources.yaml
expect_error "Renovate needs at least one repository" "needs at least one repository" --set-json 'global.renovate.repositories=[]'
expect_error "Renovate needs a schedule" "global.renovate.schedule is required" --set global.renovate.schedule=
expect_error "Renovate needs the organization" "renovate.config.organization is required" --set renovate.config.organization=
expect_error "Renovate needs the project" "renovate.config.project is required" --set renovate.config.project=
expect_error "Renovate needs its token secret" "renovate.config.existingSecret is required" --set renovate.config.existingSecret=
expect_no_output "no Renovate when it is off" "kind: CronJob" --set global.renovate.enabled=false
expect_output "a private registry token reaches Renovate only through the Secret" "name: REGISTRY_TOKEN" --set renovate.config.registry.existingSecret=jfrog-token --set renovate.config.registry.host=registry.example.com
expect_output "a private NuGet feed reaches Renovate only through the Secret" "name: NUGET_PASSWORD" --set renovate.config.nuget.existingSecret=nuget-creds --set renovate.config.nuget.url=https://feed.example/nuget
expect_no_output "no NuGet credentials without a feed" "NUGET_PASSWORD" --show-only charts/renovate/templates/cronjob.yaml
expect_output "extra Renovate package rules are appended" '"allowedVersions":"\u003c11"' --set-json 'renovate.config.packageRules=[{"matchPackageNames":["Microsoft.EntityFrameworkCore*"],"allowedVersions":"<11"}]' --show-only charts/renovate/templates/resources.yaml
expect_output "the CodeQL sandbox image reaches the analyser" "name: OPENSHELL_CODEQL_IMAGE" --show-only charts/code-analyser/templates/deployment.yaml
expect_output "the analyser reads a private NuGet feed only through the Secret" "name: NUGET_PASSWORD" --set code-analyser.config.nuget.existingSecret=nuget-creds --set code-analyser.config.nuget.url=https://feed.example/nuget --show-only charts/code-analyser/templates/deployment.yaml
expect_no_output "the analyser has no NuGet credentials without a feed" "NUGET_PASSWORD" --show-only charts/code-analyser/templates/deployment.yaml
expect_output "the analyser knows which repositories Renovate covers" 'name: RENOVATE_REPOSITORIES' 
expect_output "strands-agent reaches the analyser's MCP server" 'value: "http://code-analyser.sre-agent.svc.cluster.local:8080/mcp/sse"'
expect_no_output "no analyser MCP URL without the analyser" "code-analyser.sre-agent.svc.cluster.local:8080/mcp/sse" --set global.codeAnalyser.enabled=false
analyser_policy="$(render --show-only charts/code-analyser/templates/resources.yaml)"
if grep -qF 'app.kubernetes.io/name: strands-agent' <<<"$analyser_policy" && grep -qF 'app.kubernetes.io/name: incident-engine' <<<"$analyser_policy"; then echo "ok    only the engine and strands-agent may reach the code analyser"; else echo "FAIL  the code analyser network policy is wrong"; failures=$((failures + 1)); fi
expect_no_output "strands-agent may not reach the analyser when it is off" "app.kubernetes.io/name: strands-agent" --set global.strands.enabled=false --show-only charts/code-analyser/templates/resources.yaml

# The analyser reads the Renovate job; starting a run is a separate verb that is off by default
analyser_rbac="$(render --show-only charts/code-analyser/templates/renovate-rbac.yaml)"
if grep -qF 'resourceNames: ["renovate"]' <<<"$analyser_rbac" && grep -qF 'pods/log' <<<"$analyser_rbac" && grep -qF 'kind: Role' <<<"$analyser_rbac" && ! grep -qF 'ClusterRole' <<<"$analyser_rbac"; then echo "ok    the analyser reads only the Renovate CronJob, its jobs and pod logs, in its own namespace"; else echo "FAIL  the analyser Role for Renovate is wrong"; failures=$((failures + 1)); fi
if grep -qE 'verbs: \["(create|update|patch|delete)"' <<<"$analyser_rbac"; then echo "FAIL  the analyser may change the cluster by default"; failures=$((failures + 1)); else echo "ok    the analyser cannot create, change or delete anything by default"; fi
if grep -A1 'name: RENOVATE_TRIGGER_ENABLED' <<<"$(render)" | grep -qF 'value: "false"'; then echo "ok    starting a Renovate run is off by default"; else echo "FAIL  starting a Renovate run is not off by default"; failures=$((failures + 1)); fi
expect_output "allowTrigger adds the create verb on jobs" 'verbs: ["create"]' --set global.renovate.allowTrigger=true --show-only charts/code-analyser/templates/renovate-rbac.yaml
expect_output "allowTrigger reaches the analyser" 'value: "true"' --set global.renovate.allowTrigger=true --show-only charts/code-analyser/templates/deployment.yaml
expect_no_output "no Renovate Role when Renovate is off" "kind: Role" --set global.renovate.enabled=false --show-only charts/code-analyser/templates/renovate-rbac.yaml

# The automatic review of pull requests is off by default and starts in dry run
review_on="$(render --set code-analyser.config.prReview.enabled=true --show-only charts/code-analyser/templates/deployment.yaml)"
review_no_renovate="$(render --set code-analyser.config.prReview.enabled=true --set global.renovate.enabled=false --show-only charts/code-analyser/templates/deployment.yaml)"
if grep -A1 'name: PR_REVIEW_ENABLED' <<<"$(render)" | grep -qF 'value: "false"'; then echo "ok    the pull request review is off by default"; else echo "FAIL  the pull request review is not off by default"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_REVIEW_DRY_RUN' <<<"$review_on" | grep -qF 'value: "true"'; then echo "ok    the pull request review starts in dry run"; else echo "FAIL  the pull request review does not start in dry run"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_REVIEW_ENABLED' <<<"$review_on" | grep -qF 'value: "true"'; then echo "ok    enabling the pull request review reaches the analyser"; else echo "FAIL  prReview.enabled does not reach the analyser"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_REVIEW_ENABLED' <<<"$review_no_renovate" | grep -qF 'value: "true"'; then echo "ok    the pull request review can cover the analyser's own pull requests without Renovate"; else echo "FAIL  the pull request review is tied to Renovate"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_REVIEW_KINDS' <<<"$review_on" | grep -qF 'value: "renovate,sre-agent"'; then echo "ok    the pull request review covers Renovate's and the analyser's pull requests"; else echo "FAIL  the pull request review kinds are wrong"; failures=$((failures + 1)); fi

# Completing approved pull requests is off by default, starts in dry run and reaches the analyser as set
merge_on="$(render --set code-analyser.config.prMerge.enabled=true --set code-analyser.config.prMerge.mergeStrategy=noFastForward --set code-analyser.config.prMerge.resolveConflicts=false --show-only charts/code-analyser/templates/deployment.yaml)"
if grep -A1 'name: PR_MERGE_ENABLED' <<<"$(render)" | grep -qF 'value: "false"'; then echo "ok    completing approved pull requests is off by default"; else echo "FAIL  completing approved pull requests is not off by default"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_MERGE_DRY_RUN' <<<"$merge_on" | grep -qF 'value: "true"'; then echo "ok    completing approved pull requests starts in dry run"; else echo "FAIL  completing approved pull requests does not start in dry run"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_MERGE_ENABLED' <<<"$merge_on" | grep -qF 'value: "true"'; then echo "ok    enabling the merge loop reaches the analyser"; else echo "FAIL  prMerge.enabled does not reach the analyser"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_MERGE_POLL_SECONDS' <<<"$merge_on" | grep -qF 'value: "600"'; then echo "ok    the merge loop polls every ten minutes"; else echo "FAIL  the merge loop poll interval is wrong"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_MERGE_STRATEGY' <<<"$merge_on" | grep -qF 'value: "noFastForward"' && grep -A1 'name: PR_MERGE_RESOLVE_CONFLICTS' <<<"$merge_on" | grep -qF 'value: "false"'; then echo "ok    the merge strategy and conflict resolution can be set"; else echo "FAIL  the merge strategy or conflict resolution does not reach the analyser"; failures=$((failures + 1)); fi
if grep -A1 'name: PR_MERGE_KINDS' <<<"$merge_on" | grep -qF 'value: "renovate,sre-agent"'; then echo "ok    the merge loop covers Renovate's and the analyser's pull requests"; else echo "FAIL  the merge loop kinds are wrong"; failures=$((failures + 1)); fi

# Vulnerability management: the engine gets its limits as one JSON document, the collector can only read, and it is off without opt-in
engine_vuln="$(render --show-only charts/incident-engine/templates/deployment.yaml)"
if grep -A1 'name: VULNERABILITY_CONFIG' <<<"$engine_vuln" | grep -qF '\"dry_run\":true' && grep -A1 'name: VULNERABILITY_CONFIG' <<<"$engine_vuln" | grep -qF '\"namespaces_include\":[\"example-app\",\"kube-system\"]'; then echo "ok    the engine gets the vulnerability scope and starts in dry run"; else echo "FAIL  the vulnerability config does not reach the engine as scope plus dry run"; failures=$((failures + 1)); fi
if grep -A1 'name: VULNERABILITY_CONFIG' <<<"$engine_vuln" | grep -qF '\"max_new_per_day\":10' && grep -A1 'name: VULNERABILITY_CONFIG' <<<"$engine_vuln" | grep -qF '\"min_severity\":\"critical\"'; then echo "ok    the ticket budget defaults to ten a day, Critical only"; else echo "FAIL  the ticket budget defaults are wrong"; failures=$((failures + 1)); fi
if grep -A1 'name: VULNERABILITY_CONFIG' <<<"$engine_vuln" | grep -qF '\"owners\":{\"*/legacy-*\":\"Platform Team\",\"example-app\":\"Example Team\"}'; then echo "ok    the owners of the applications reach the engine"; else echo "FAIL  the ticket owners do not reach the engine"; failures=$((failures + 1)); fi
expect_output "no owners is an empty map, not an error" '\"owners\":{}' --set-json 'global.vulnerability.tickets.owners={}' --show-only charts/incident-engine/templates/deployment.yaml
expect_output "the collector reports to the engine's service" 'INCIDENT_ENGINE_URL: "http://incident-engine.sre-agent.svc.cluster.local:8080"' --show-only charts/vuln-collector/templates/configmap.yaml
expect_output "the collector hears the namespace scope" 'NAMESPACES_INCLUDE: "example-app,kube-system"' --show-only charts/vuln-collector/templates/configmap.yaml
expect_no_output "no collector when vulnerability management is off" "vuln-collector" --set global.vulnerability.enabled=false
expect_output "the engine has an empty config when it is off" 'value: ""' --set global.vulnerability.enabled=false --show-only charts/incident-engine/templates/deployment.yaml
expect_error "namespaces are opted in" "must name at least one namespace" --set-json 'global.vulnerability.scope.namespacesInclude=[]'
expect_error "the collector needs the engine" "set global.incidentEngine.enabled" --set global.incidentEngine.enabled=false --set global.strands.enabled=false --set global.codeAnalyser.enabled=false
expect_error "a ticket cap cannot be negative" "maxNewPerDay" --set global.vulnerability.tickets.maxNewPerDay=-1
expect_error "the register floor must be a severity" "registerMinSeverity" --set global.vulnerability.scope.registerMinSeverity=urgent
collector_rbac="$(render --show-only charts/vuln-collector/templates/rbac.yaml)"
if grep -Eq 'verbs: \["(create|update|patch|delete|watch)"' <<<"$collector_rbac" || grep -qE '(secrets|pods/exec|"\*")' <<<"$collector_rbac"; then echo "FAIL  the collector may write, watch or reach Secrets"; failures=$((failures + 1)); else echo "ok    the collector role can only get and list pods, services, ingresses and vulnerability reports"; fi
collector_deployment="$(render --show-only charts/vuln-collector/templates/deployment.yaml)"
if grep -qF 'readOnlyRootFilesystem: true' <<<"$collector_deployment" && grep -qF 'runAsNonRoot: true' <<<"$collector_deployment"; then echo "ok    the collector runs non-root on a read-only root filesystem"; else echo "FAIL  the collector is not locked down"; failures=$((failures + 1)); fi
if grep -A1 'name: VULNERABILITY_CONFIG' <<<"$engine_vuln" | grep -qF '\"remediation\":{\"cooldown_days_after_abandon\":7,\"enabled\":false,\"max_open_prs\":3,\"max_prs_per_day\":3'; then echo "ok    fix pull requests are off by default and capped at three a day"; else echo "FAIL  the fix request defaults are wrong"; failures=$((failures + 1)); fi
expect_output "strands-agent reads the register through its MCP server" 'value: "http://incident-engine.sre-agent.svc.cluster.local:8080/mcp/sse"' --show-only charts/strands-agent/templates/deployment.yaml
expect_no_output "no register MCP server for strands-agent when vulnerability management is off" "incident-engine.sre-agent.svc.cluster.local:8080/mcp/sse" --set global.vulnerability.enabled=false --show-only charts/strands-agent/templates/deployment.yaml
expect_output "the fix editors reach strands-agent" 'value: "anna@example.com,ben@example.com"' --set 'global.vulnerability.remediation.editors={anna@example.com,ben@example.com}' --show-only charts/strands-agent/templates/deployment.yaml
expect_error "a fix limit cannot be negative" "maxPrsPerDay" --set global.vulnerability.remediation.maxPrsPerDay=-1

# Local Terraform profile must stay independent of AWS and external credentials.
local_chart() {
  helm template sre-local "$CHART" -n sre-local -f "$ROOT/terraform/examples/local/values.yaml" "$@"
}
local_render="$(local_chart)" || exit 1
if [[ $(grep -c '^kind: Deployment$' <<<"$local_render") -eq 2 ]] &&
   [[ $(grep -c 'imagePullPolicy: Never' <<<"$local_render") -eq 2 ]] &&
   grep -qF 'image: "localhost:8082/docker-local/k8sengine:dev"' <<<"$local_render" &&
   grep -qF 'image: "localhost:8082/docker-local/incident-engine:dev"' <<<"$local_render" &&
   grep -qF 'INCIDENT_ENGINE_URL: "http://incident-engine.sre-local.svc.cluster.local:8080"' <<<"$local_render" &&
   grep -qF 'STRANDS_INTEGRATION_ENABLED: "false"' <<<"$local_render" &&
   ! grep -Eq 'secretKeyRef:|name: (DB_HOST|SIGNAL_QUEUE_URL|AWS_REGION)|^kind: Ingress' <<<"$local_render"; then
  echo "ok    local polling and incident tracking need no external credentials"
else
  echo "FAIL  local profile has unexpected dependencies"
  failures=$((failures + 1))
fi
expect_no_output "default Strands has no summary ClusterRole" "-cluster-summary"
expect_output "direct cluster counts opt in to list access" 'resources: ["nodes", "pods"]' --set strands-agent.observability.kubernetesSummary=true
gemma_render="$(local_chart --set global.strands.enabled=true,global.strands.localGemma=true)" || exit 1
if ! grep -qF 'name: CLUSTER_SUMMARY_SOURCE' <<<"$gemma_render" || ! grep -qF 'resources: ["nodes", "pods"]' <<<"$gemma_render" || ! grep -qF 'verbs: ["list"]' <<<"$gemma_render"; then
  echo "FAIL  local Gemma needs read-only cluster counts"
  failures=$((failures + 1))
fi
if ! grep -qF 'value: "google/gemma-4-e4b"' <<<"$gemma_render" || grep -Eq 'name: DB_HOST|kind: Ingress' <<<"$gemma_render"; then
  echo "FAIL  Gemma shadow mode must stay local"
  failures=$((failures + 1))
fi
if local_chart --set global.strands.enabled=true,global.strands.localGemma=true,strands-agent.ingress.enabled=true,strands-agent.ingress.hostname=example.org >/dev/null 2>&1; then
  echo "FAIL  local Gemma must refuse ingress"
  failures=$((failures + 1))
fi
moto_endpoint=http://moto.aws-emulator.svc.cluster.local:4566
moto_queue="$moto_endpoint/123456789012/sre-moto-incident-signals"
moto_render="$(local_chart --set incident-engine.config.awsRegion=us-east-1 --set "incident-engine.config.signalQueueUrl=$moto_queue")" || exit 1
if grep -A1 'name: AWS_ENDPOINT_URL_SQS' <<<"$moto_render" | grep -qF "value: \"$moto_endpoint\"" &&
   grep -A1 'name: SIGNAL_QUEUE_URL' <<<"$moto_render" | grep -qF "$moto_queue" &&
   grep -qF 'name: AWS_EC2_METADATA_DISABLED' <<<"$moto_render" &&
   ! grep -Eq 'name: DB_HOST|secretKeyRef:' <<<"$moto_render"; then
  echo "ok    local Moto queue uses the cluster endpoint without database credentials"
else
  echo "FAIL  Moto queue configuration"
  failures=$((failures + 1))
fi
expect_no_output "cloud deployment has no Moto override" "AWS_ENDPOINT_URL_SQS"
for override in global.incidentEngine.mode=active incident-engine.replicaCount=2 incident-engine.config.database.host=db incident-engine.config.signalQueueUrl=queue; do
  if result="$(local_chart --set "$override" 2>&1)" || ! grep -qF 'localInMemory requires' <<<"$result"; then
    echo "FAIL  missing local guard for $override"
    failures=$((failures + 1))
  fi
done

github_demo() { local_chart -f "$ROOT/examples/github-demo/values.yaml" "$@"; }
if result="$(github_demo)" && grep -q 'name: GITHUB_TOKEN' <<<"$result" &&
   grep -q 'name: CODE_ANALYSER_GITHUB_REPOSITORY' <<<"$result" &&
   ! grep -Eq 'name: (ADO_PAT|GITHUB_PUBLISH_APPROVAL)' <<<"$result"; then
  echo "ok    local GitHub preview without ADO or publication credentials"
else
  echo "FAIL  local GitHub preview"
  failures=$((failures + 1))
fi
if github_demo --set code-analyser.config.openshell.required=false >/dev/null 2>&1; then
  echo "FAIL  GitHub without mandatory isolation"
  failures=$((failures + 1))
fi

echo
if [[ $failures -eq 0 ]]; then echo "all checks passed"; else echo "$failures check(s) failed"; exit 1; fi
