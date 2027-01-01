# Changelog

Release notes of the SRE agent product: images, Helm chart and Terraform module share one version.
New sections are written by `tools/release.sh` from Conventional Commits (`feat`, `fix`, `perf`, `!` or a `BREAKING CHANGE:` footer);
the text of a breaking change says what the platform stack has to change. See "Release" in the README.

<!-- releases -->

## [4.21.0] - 2026-12-10

Changes since v4.20.0.

### Features

- **analyser:** .NET dependency vulnerabilities from OSV and CodeQL scans in the OpenShell sandbox (20649da)
- **analyser:** draft pull requests for .NET major upgrades, build error explanations and Renovate package rules (dfa5972)


## [4.20.0] - 2026-12-10

Changes since v4.19.1.

### Features

- **renovate:** look NuGet packages up in a private feed instead of nuget.org (4827ddf)


## [4.19.1] - 2026-12-10

Changes since v4.19.0.

### Fixes

- **renovate:** put monorepo packages into the two update groups too (d403fe6)


## [4.19.0] - 2026-12-10

Changes since v4.18.0.

### Features

- **renovate:** group minor and major updates centrally for every covered repository (2ecc4f1)

### Other changes

- Update ghcr.io/renovatebot/renovate Docker tag to v45 (e081eac)
- src/code-analyser/Dockerfile: ARG TERRAFORM_VERSION 1.9.2 -> 1.16.7 (d21ccfc)


## [4.18.0] - 2026-12-10

Changes since v4.17.0.

### Features

- **renovate:** run every 30 minutes and add a Rebase with Renovate button to the Pull requests page (5cabb45)

### Other changes

- Update all non-major dependencies (c3c93a8)


## [4.17.0] - 2026-12-09

Changes since v4.16.0.

### Features

- **renovate:** group updates into one non-major and one major pull request, add OSV lookups for CVE remediation (4f77e5b)

### Fixes

- **code-analyser:** show the new digest of a digest update and drop the trailing dot of a branch in the scan results (5c78480)


## [4.16.0] - 2026-11-28

Changes since v4.15.0.

### Features

- **dependency-update:** scope Renovate and version updates by a dependency update runbook (796dd4d)


## [4.15.0] - 2026-11-28

Changes since v4.14.0.

### Features

- **code-analyser:** scan, trigger and read the results of Renovate for one repository on demand (04aae0f)

### Documentation

- describe the vulnerability collector in the incident engine, refresh the OpenShell status (df4382b)


## [4.14.0] - 2026-11-28

Changes since v4.13.0.

### Features

- **openshell:** deploy the OpenShell gateway and Agent Sandbox controller from the module (f098fa6)


## [4.13.0] - 2026-11-26

Changes since v4.12.0.

### Features

- **code-analyser:** clone in the sandbox through an OpenShell provider and mount the gateway client certificate (b46361b)


## [4.12.0] - 2026-11-25

Changes since v4.11.0.

### Features

- **code-analyser:** run the clone and checks in an OpenShell sandbox (b8a47a3)


## [4.11.0] - 2026-11-13

Changes since v4.10.0.

### Features

- **ui:** rename the web UI to Ask-AI-SRE-Ops (1c95e8e)


## [4.10.0] - 2026-11-13

Changes since v4.9.1.

### Features

- **vulnerabilities:** the code analyser corrects a fix proposal from what the repository shows (f95ffc9)


## [4.9.1] - 2026-11-12

Changes since v4.9.0.

### Fixes

- **vulnerabilities:** free the fix slot when a delivery gives up and say why a request was refused (cd41251)


## [4.9.0] - 2026-11-12

Changes since v4.8.0.

### Features

- **vulnerabilities:** the CVE Remediation Agent proposes the fix and the analyser says when the source is remote (fbfb229)


## [4.8.0] - 2026-11-11

Changes since v4.7.3.

### Features

- **vulnerabilities:** name the release an image task has to move to, so the runbook only says where (ce0b353)

### Fixes

- **agents:** bind alerting_rules_read, the Grafana MCP 2.x name of the alerting rules tool (024d458)


## [4.7.3] - 2026-11-11

Changes since v4.7.2.

### Fixes

- **code-analyser:** read the numeric pull request status that @azure-devops/mcp 2.11 answers (86b803f)


## [4.7.2] - 2026-11-11

Changes since v4.7.1.

### Fixes

- **code-analyser:** read pull request answers of @azure-devops/mcp 2.11, which wraps every result in untrusted-content markers (e7ffcf1)


## [4.7.1] - 2026-11-11

Changes since v4.7.0.

### Fixes

- **azure-devops-mcp:** run the installed server instead of npx, keep attachment upload and link out of read mode (6f3c24f)
- **vulnerabilities:** task descriptions show each CVE's package and fixed versions (cbd4239)


## [4.7.0] - 2026-11-11

Changes since v4.6.0.

### Features

- **vulnerabilities:** one ticket per application with a task per remediation action (6ac0ccb)


## [4.6.0] - 2026-11-10

Changes since v4.5.0.

### Features

- **vulnerabilities:** register, tickets, CVE Remediation Agent and Vulnerabilities page (a140e90)

### Other changes

- Merge pull request 11574 from renovate/grafana-mcp-grafana-2.x into main (c1f8413)
- Merge pull request 11575 from renovate/node-26.x into main (8f0eef2)


## [4.5.0] - 2026-11-10

Changes since v4.4.1.

### Features

- **code-analyser:** complete approved pull requests and resolve their conflicts (4bf11ac)

### Other changes

- latest update (a5dcad3)
- Update nginx:1.31-alpine Docker digest to 713fc2e (32a2cc3)


## [4.4.1] - 2026-11-09

Changes since v4.4.0.

### Fixes

- **code-analyser:** size == and ^ version steps in review comments and flag description-only dependencies once (bb032b8)


## [4.4.0] - 2026-11-09

Changes since v4.3.1.

### Features

- **code-analyser:** review the pull requests Renovate and the analyser open once their checks settle (67d5216)


## [4.3.1] - 2026-11-09

Changes since v4.3.0.

### Fixes

- **code-analyser:** read the log of a Renovate run (d9f03e3)


## [4.3.0] - 2026-11-09

Changes since v4.2.0.

### Features

- **code-analyser:** add pull request review tools and read the Renovate job live (8f3ce80)


## [4.2.0] - 2026-11-06

Changes since v4.1.0.

### Features

- **ui:** list pull requests on their own page, grouped by application, and follow them every 20 seconds (ec48de0)


## [4.1.0] - 2026-11-06

Changes since v4.0.0.

### Features

- **ui:** show the assistant mascot as a 3D-rendered picture (9b215f2)

### Documentation

- remove the superseded architecture page (dca8767)
- describe how the engine learns that a pull request was closed (6e19975)

### Build and tooling

- **renovate:** group minor updates into one pull request (be4a7c8)


## [4.0.0] - 2026-11-06

Changes since v3.18.1.

### Breaking changes

- rename kagent to k8sengine (6fc653e)
  In the platform stack rename the module input `kagent` to `k8sengine` (and the `moved` targets `module.sre_agent.aws_iam_role.kagent`, `aws_iam_role_policy.kagent` and `aws_eks_pod_identity_association.kagent` to `k8sengine`). Create the ECR repository `k8sengine` in every account before the images are pushed. The unused IAM role, its policy and the Pod Identity association are replaced because the role name and service account change. The Deployment, ConfigMap, ServiceAccount and ClusterRole `kagent` are replaced by `k8sengine`, and the engine routes are now `/v1/k8sengine` and `/v1/k8sengine/active`.

### Refactoring

- rename kagent to k8sengine (6fc653e)

### Other changes

- Update dependency requests to v2.34.2 (2b6becc)
- Update dependency psycopg-pool to v3.3.3 (c8b10fe)
- Update dependency fastapi to v0.162.0 (b6de79d)


## [3.18.1] - 2026-11-02

Changes since v3.18.0.

### Fixes

- **agents:** chart usage rankings by default and stop counting one failed call as partial (115a3f0)


## [3.18.0] - 2026-11-02

Changes since v3.17.0.

### Features

- **agents:** bound every wait of an incident analysis and report partial results (e503cd4)


## [3.17.0] - 2026-11-02

Changes since v3.16.2.

### Features

- **chat:** make the Ask AI chat read-only and decline off-topic questions (0e176dc)

### Fixes

- **ui:** label the runbook mode "Open pull request" (5a34cce)


## [3.16.2] - 2026-10-30

Changes since v3.16.1.

### Fixes

- **ui:** list Renovate pull requests in the Pull requests panel (a097e47)


## [3.16.1] - 2026-10-30

Changes since v3.16.0.

### Fixes

- **renovate:** open small updates first and do not grant write tools for the words "open pull requests" (82316e2)


## [3.16.0] - 2026-10-30

Changes since v3.15.0.

### Features

- **code-analyser:** Code Analyser Agent and a self-hosted Renovate for the defined repositories (c1a5da6)


## [3.15.0] - 2026-10-30

Changes since v3.14.0.

### Features

- **chat:** ask the code analyser for a pull request from the chat (23dacd4)

### Fixes

- **k9s-terminal:** raise the auth container CPU limit to 500m (7ea0c2f)


## [3.14.0] - 2026-10-30

Changes since v3.13.0.

### Features

- **agents:** all chart types, alert-aware incident analysis and output-limit recovery (ba5f270)


## [3.13.0] - 2026-10-30

Changes since v3.12.0.

### Features

- **ui:** animated 3D assistant mascot on the welcome screen (55d7295)

### Documentation

- add Runbooks and database pages, agent communication and API reference (869d7b0)


## [3.12.0] - 2026-10-29

Changes since v3.11.0.

### Features

- **ui:** list the pull requests of the code analyser under the agent team (a3399ea)


## [3.11.0] - 2026-10-29

Changes since v3.10.0.

### Features

- **ui:** line-mesh background on the dark theme and tables that fill the view (e438e77)


## [3.10.0] - 2026-10-29

Changes since v3.9.0.

### Features

- **ui:** set the page in a geometric sans at 16px (2585a96)


## [3.9.0] - 2026-10-29

Changes since v3.8.0.

### Features

- **ui:** dark gradient theme as the default and emoji markers in chat answers (568f15b)


## [3.8.0] - 2026-10-29

Changes since v3.7.0.

### Features

- **ui:** stop a running answer, show the code analyser in the team panel, simpler welcome tiles (eba41c8)

### Documentation

- describe the repository map, the exception runbook and the code analyser (99a621c)


## [3.7.0] - 2026-10-29

Changes since v3.6.0.

### Features

- **runbooks:** ignore known log lines and alerts with a central exception runbook (07680f2)


## [3.6.0] - 2026-10-29

Changes since v3.5.0.

### Features

- **runbooks:** keep the repository-to-app mapping in one central map (7991207)


## [3.5.0] - 2026-10-29

Changes since v3.4.0.

### Features

- **runbooks:** route workloads to the repository that owns them (5e53108)


## [3.4.0] - 2026-10-29

Changes since v3.3.0.

### Features

- **runbooks:** let a runbook allow any kind of fix, not only a resource increase (d33b9fd)


## [3.3.0] - 2026-10-29

Changes since v3.2.0.

### Features

- **runbooks:** keep the code analyser's runbooks in the engine's database, edited on the Ask AI Runbooks page (5a16333)


## [3.2.0] - 2026-10-28

Changes since v3.1.1.

### Features

- **code-analyser:** open a reviewed pull request that fixes the cause of an incident (08b8c07)


## [3.1.1] - 2026-10-28

Changes since v3.1.0.

### Fixes

- **k8s:** fall back to kubernetes-mcp when the hosted EKS MCP server is unreachable (fbaf484)


## [3.1.0] - 2026-10-28

Changes since v3.0.1.

### Features

- **k8s:** investigate through the AWS-hosted Amazon EKS MCP server (3293d5f)

### Documentation

- Get started page, diagram on the Architecture page and site title (b550dd6)


## [3.0.1] - 2026-10-28

Changes since v3.0.0.

### Fixes

- **ui:** fit the Kubernetes terminal to its container (956b7cf)
- **tools:** release.sh pushes without --atomic (f2afc85)


## [3.0.0] - 2026-10-28

Changes since v2.0.0.

### Breaking changes

- **k9s:** make the browser k9s terminal read-only (d1a85d8)
  the k9s terminal no longer binds cluster-admin. The chart creates the
  ClusterRole and ClusterRoleBinding `ask-ai-k9s-terminal-readonly` (get, list and watch; no
  Secrets, exec, port-forward or custom resources) and the value `k9s-terminal.rbac.clusterRole`
  is removed; the old binding `ask-ai-k9s-terminal` is deleted on upgrade.
  Platform stack: remove any `k9s-terminal.rbac.clusterRole` override from
  `sre_agent_chart_extra_values`, drop admission-policy exceptions that exist only for the
  cluster-admin binding, and point `k9s_terminal_image` at a k9s-terminal image built from this
  release (`tools/build-images.sh -v <tag> k9s-terminal`); an older image still has the k9s
  write actions in its UI, although Kubernetes now refuses them.

### Features

- **k9s:** make the browser k9s terminal read-only (d1a85d8)

### Fixes

- **tools:** stop test-chart.sh failing at random on a SIGPIPE (2c44e15)

### Documentation

- document the incident engine, deployment, agent skills and the release process (b396f8e)

### Build and tooling

- **release:** add the semantic release script and CHANGELOG.md (437a567)


## [2.0.0] - 2026-10-28

### Breaking changes

- **chart:** the Helm chart ships inside the Terraform module (`terraform/modules/sre-agent/chart`); the module version is the chart version.
  The module inputs `chart_repository` and `chart_version` are removed and nothing is pushed to the Helm OCI mirror.
  Platform stack: bump the module `version` to 2.0.0 and drop `sre_agent_chart_repository` and `sre_agent_chart_version`.

## [1.0.0] - 2026-10-23

### Features

- Imported the SRE agent (kagent, incident engine, strands-agent with the Ask AI UI, MCP servers, k9s terminal), its Helm chart
  and the `sre-agent` Terraform module into a standalone product repository.
