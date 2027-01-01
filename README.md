# T.A.R.S. — Technical Assistant for Reliable Service

```text
 _______________________________
|       |       |       |       |
|       | [:::] | [===] |       |
|_______|_______|_______|_______|
| _____ |   _   | ____  |  ____ |
|   |   |  / \  | |   | | |     |
|   |   | /___\ | |__/  | |___  |
|   |   | |   | | |  \  |     | |
|   |   | |   | | |   \ | ____| |
|_______|_______|_______|_______|
```

**T.A.R.S.** helps teams operate applications on Kubernetes. Operators can investigate incidents, track issues in Azure Boards, and request fixes for review from one workspace.

This product repository contains the web UI, agent API, monitoring and remediation services, Helm chart, and Terraform module.

[Prerequisites](#prerequisites) · [Run locally](#quick-start) · [Deploy on AWS](#deploy-on-aws) · [Explore the architecture](docs/architecture.md) · [Release notes](CHANGELOG.md)

![T.A.R.S. demo showing the chat interface, cluster health, and active incidents](docs/img/tars-demo.gif)

## What T.A.R.S. can do

- **Investigate incidents.** Ask TARS why a workload is failing. It groups related alerts and uses logs, metrics, and Kubernetes events to explain likely causes.
- **[Track issues in Azure Boards](docs/incident-engine.md).** The incident engine creates Azure DevOps work items according to policy, posts status and severity updates, and links proposed fixes to the issue.
- **[Explore Kubernetes with K9s](src/strands-agent/README.md#browser-k9s-optional).** Open the optional read-only terminal in your browser to inspect pods, workloads, and logs.
- **[Manage dependency updates](docs/renovate.md).** Configure Renovate to check repositories on a schedule and open pull requests for eligible upgrades. Ask TARS which versions are pinned and which updates are awaiting review.
- **[Fix CVEs in running applications](docs/vulnerabilities.md).** Review Trivy findings grouped by application and request a fix pull request for a remediation task. After deployment, check the next scan to confirm the affected image is clear of the CVE.

## Prerequisites

Choose the setup that matches what you want to try.

| Setup | What you need |
| --- | --- |
| [Local API and UI preview](#quick-start) | Git and Python 3.10+ with `pip` and `venv` on macOS, Linux, or WSL 2. Use LM Studio, Ollama, or [Amazon Bedrock (optional)](#amazon-bedrock-optional) for chat. You can explore the UI without a cluster or AWS credentials. |
| [Local Kubernetes on Docker Desktop](terraform/examples/local/README.md) | Docker Desktop with Kubernetes enabled, the `docker-desktop` context, `kubectl`, Terraform, and the local container images. This example runs the poller and incident engine in memory, without the UI or ticket delivery. |
| [Amazon EKS deployment](docs/deploy.md) (optional) | An existing EKS cluster with the EKS Pod Identity Agent, Terraform, `kubectl`, and access to the container registry. The Terraform module provisions PostgreSQL, Amazon SQS, and IAM roles. Enable Amazon Bedrock model access for Ask TARS. |

For a standalone Helm installation, use Helm 3.x and prepare the [cluster resources, AWS services, and secrets](terraform/modules/sre-agent/chart/README.md#prerequisites) before installing the chart.

### Integrations by feature

| Feature | What to configure |
| --- | --- |
| Metrics and dashboards | Connect **Prometheus** for workload metrics and **Grafana** for dashboards. Provide Grafana credentials for dashboard queries. |
| Alert ingestion | Configure **Alertmanager** to send alerts to the incident engine at `/v1/alertmanager`. |
| [Azure DevOps integration](docs/incident-engine.md) (optional) | Supply the organization, project, and a token with work item read/write access for Azure Boards. Use separate repository credentials for pull requests. |
| [CVE tracking and fixes](docs/vulnerabilities.md) | Install **Trivy Operator** and enable `VulnerabilityReport` generation. Enable the vulnerability collector. Fix requests also need the Code Analyser, a repository map, and a vulnerability runbook. |
| [Dependency updates](docs/renovate.md) | Enable **Renovate**, select the repositories it may update in Azure Repos, and configure its credentials. Start in dry-run mode to review proposed changes. |
| [Browser K9s](terraform/modules/sre-agent/chart/README.md#docker-desktop-k9s) | For EKS, configure the AWS Load Balancer Controller, OIDC sign-in, and network policy enforcement. The local K9s option uses a password secret and localhost port forwarding. |

## Quick start

Run the API and web UI locally in two terminals. To explore the UI without chat, skip ahead to [Start the API](#start-the-api).

### Choose a model for chat

**LM Studio (default)** — Start the local server on port `1234` with `google/gemma-4-e4b` loaded. For another model, run `export LOCAL_LLM_MODEL_ID="your-model-id"` in Terminal 1. See [local inference settings](src/strands-agent/README.md#local-gemma-inference).

**Ollama on Linux or WSL 2** — [Install Ollama for Linux](https://docs.ollama.com/linux) in the same Linux environment where you run T.A.R.S. On WSL 2, use the same distribution for both terminals. If the Ollama service is not already running, start `ollama serve` in a separate terminal and leave it open.

In Terminal 1, download [Qwen3 4B](https://ollama.com/library/qwen3:4b) and point T.A.R.S. at [Ollama’s OpenAI-compatible API](https://docs.ollama.com/api/openai-compatibility).

```bash
ollama pull qwen3:4b
export LOCAL_LLM_BASE_URL=http://127.0.0.1:11434/v1
export LOCAL_LLM_MODEL_ID=qwen3:4b
curl -fsS "$LOCAL_LLM_BASE_URL/models"
```

Check that the response lists `qwen3:4b`, then continue in the same terminal so the API inherits both settings.

### Amazon Bedrock (optional)

To run the API and UI on your machine with inference in AWS, choose a Bedrock model or inference profile that supports tool use in your Region. Your AWS identity needs permission for [Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html) and [ConverseStream](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html). Chat requests send data to AWS and may incur charges.

In Terminal 1, replace the example profile, Region, and model ID with your own. The first two lines assume a [configured AWS IAM Identity Center profile](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html). Skip them if your environment already supplies AWS credentials.

```bash
export AWS_PROFILE=my-sso-profile
aws sso login --profile "$AWS_PROFILE"
export AWS_REGION=us-east-1
export BEDROCK_MODEL_ID="your-model-or-inference-profile-id"
export LOCAL_LLM_BASE_URL=""
unset LOCAL_LLM_MODEL_ID
aws sts get-caller-identity
```

Continue in the same terminal. The empty URL selects Bedrock. To return to the LM Studio default, run `unset LOCAL_LLM_BASE_URL` before restarting the API.

### Start the API

**Terminal 1 — Clone the repository and start the API**

```bash
git clone https://github.com/ARivoliRam/sre-ai-agent.git sre-ops-agent
cd sre-ops-agent
python3 -m venv .venv
source .venv/bin/activate
cd src/strands-agent
python3 -m pip install -r requirements.txt

PROMPTS_DIR="$PWD/prompts" \
STRANDS_INSTRUCTIONS_PATH="$PWD/.instructions.md" \
MULTI_AGENT_ENABLED=true \
OTEL_SDK_DISABLED=true \
UI_ENVIRONMENT_NAME=local UI_CLUSTER_NAME=laptop \
LOCAL_LLM_BASE_URL="${LOCAL_LLM_BASE_URL-http://127.0.0.1:1234/v1}" \
python3 -m uvicorn app:app --host 127.0.0.1 --port 8080
```

**Terminal 2 — Start the web UI**

From the directory where you ran `git clone`, wait for the API to start, then run the following commands.

```bash
cd sre-ops-agent
curl -fsS http://127.0.0.1:8080/healthz
.venv/bin/python3 tools/local-ui.py
```

Open [Ask TARS](http://127.0.0.1:8090) or inspect the [agent team](http://127.0.0.1:8080/agents?connect=false). The health check should return `{"status":"ok"}`.

> [!NOTE]
> For chat, check [model connectivity](http://127.0.0.1:8080/llm/status). For LM Studio and Ollama, this checks the model list. For Bedrock, it checks only the TLS connection to the runtime endpoint. Send a message in Ask TARS to verify model access and inference.
>
> This preview runs the API and UI only. Live incident data requires the [platform services](docs/deploy.md). Chat history stays in memory by default. Press Ctrl+C in each terminal to stop the preview.

### Try the GitHub code analyser

Use the [local GitHub and OpenShell guide](docs/code-analyser.md#local-github-and-openshell) to connect your personal repository and preview a simulated memory fix in [demo-api](examples/github-demo/). The default configuration is read-only. Draft publication requires separate approval. The quick start above runs the chat API and UI only.

## Components

| Component | What it does | Source |
|---|---|---|
| `k8sengine` | LLM-free poll loop: pod health, events, metrics, log scan | [src/k8sengine](src/k8sengine) |
| `incident-engine` | Tracks incidents, updates Azure Boards work items, and manages runbooks and the repository map | [src/incident-engine](src/incident-engine) |
| `code-analyser` | Proposes incident and CVE fixes through pull requests within runbook limits | [src/code-analyser](src/code-analyser) |
| `vuln-collector` | Collects Trivy findings for container images running in the cluster | [src/vuln-collector](src/vuln-collector) |
| Renovate | Checks dependencies on a schedule and proposes eligible upgrades | [Renovate chart](terraform/modules/sre-agent/chart/charts/renovate) |
| `strands-agent` + `strands-ui` | Bedrock analyst/chat (single agent or a Prime / Incident Manager / specialist team) and the Ask AI page | [src/strands-agent](src/strands-agent), [src/strands-ui](src/strands-ui) |
| MCP servers | grafana-mcp, kubernetes-mcp, prometheus-mcp (upstream images, configured by the chart), azure-devops-mcp | [src/azure-devops-mcp](src/azure-devops-mcp) |
| `k9s-terminal` | Provides a read-only Kubernetes explorer in the browser | [src/k9s-terminal](src/k9s-terminal) |
| Helm chart | One umbrella chart, one subchart per component; bundled in the Terraform module | [terraform/modules/sre-agent/chart](terraform/modules/sre-agent/chart) |
| Terraform module | AWS side (IAM, Pod Identity, PostgreSQL, SQS), Secrets and the chart install in one call | [terraform/modules/sre-agent](terraform/modules/sre-agent) |

Architecture: [docs/sre-agent-multi-agent-architecture.html](docs/sre-agent-multi-agent-architecture.html) (open in a browser).

## Repository layout

```
src/            one folder per image (Dockerfile, code, tests, README)
terraform/      modules/sre-agent (AWS side, the chart in chart/ and the chart install) and examples/staging (validated, never applied)
tools/          release.sh, release_notes.py, build-images.sh, test-chart.sh, test-terraform.sh, set-version.sh, compare-live.py
docs/           documentation site (MkDocs, see docs/development.md) and architecture diagrams
CHANGELOG.md    release notes, one section per version (written by tools/release.sh)
VERSION         the product version: image tags, chart version, appVersion and the module release
.github/skills  agent guidance for working on this repository (sre-agent, strands-agent-development, sre-incident-management, kubernetes-operations, aws-agentcore, product-docs)
```

## Deploy on AWS

For live Kubernetes monitoring and incident management, deploy T.A.R.S. to an existing Amazon EKS cluster. The [Terraform module](terraform/modules/sre-agent/README.md) provisions IAM roles, PostgreSQL, an SQS queue, and Kubernetes Secrets, then installs the bundled Helm chart.

1. Check [EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html), registry access, and the [chart prerequisites](terraform/modules/sre-agent/chart/README.md#prerequisites). The pods use IAM roles for AWS access.
2. Follow the [deployment guide](docs/deploy.md) and adapt the [staging example](terraform/examples/staging/main.tf) in your cluster’s Terraform stack. Supply the AWS, Kubernetes, and Helm providers, cluster name, VPC, subnets, and node security group.
3. Enable `k8sengine`, `incident_engine`, and `strands_agent`. Set `incident_engine.mode` to `active` for the analyst. Set `strands_agent.bedrock_region` and `strands_agent.bedrock_model_id` to match your Bedrock access.
4. Configure the integrations you need and review the Terraform plan for resources, permissions, and costs before deployment.

### Standalone Helm installation

The chart can also be installed on its own; its exact prerequisites, with IAM actions and Secret keys, are the **Prerequisites** section of the [chart README](terraform/modules/sre-agent/chart/README.md), and `helm install` prints the part that applies to the enabled components.

```bash
helm upgrade --install sre-agent terraform/modules/sre-agent/chart -n sre-agent -f values.yaml
```

Images are tagged with the same version and live in the per-account ECR (`<account>.dkr.ecr.<region>.amazonaws.com/{strands-sre-agent,strands-ui,k8sengine,incident-engine,code-analyser}`).

## Develop

Python 3.10+ for the services, `helm` 3.x for the chart, Docker for images. No cluster is needed for the tests.

```bash
# strands-agent (run without OTEL_SDK_DISABLED set)
python3 -m pip install -r src/strands-agent/requirements.txt pytest httpx
(cd src/strands-agent && python3 -m pytest tests -q)

# incident-engine (in-memory store; add TEST_DATABASE_URL to run the same tests against PostgreSQL 16)
python3 -m pip install -r src/incident-engine/requirements.txt pytest httpx
(cd src/incident-engine && python3 -m pytest tests -q)

tools/test-chart.sh                       # chart lint, render and negative cases
tools/test-terraform.sh                   # module fmt and validate, example validate
tools/build-images.sh --local             # local JFrog tags, no upload
tools/build-images.sh                     # ECR tags <VERSION>-dev.<sha>
```

More detail per component is in the READMEs under `src/` and in [.github/skills/sre-agent/SKILL.md](.github/skills/sre-agent/SKILL.md). Preview the docs site with `PYTHONPATH=/tmp/mkdocslib python3 -m mkdocs serve` (setup in [docs/development.md](docs/development.md)).

## Release

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org): `feat:` (minor), `fix:` and `perf:` (patch), and `!` after the type or a `BREAKING CHANGE:` footer (major). The footer says what the platform stack has to change; it becomes the "Breaking changes" text of [CHANGELOG.md](CHANGELOG.md).

```bash
tools/release.sh --dry-run              # next version and release notes, nothing changes
AWS_PROFILE=<profile> tools/release.sh  # asks, then runs the stages below
```

With an explicit level or version (`tools/release.sh minor`, `tools/release.sh 2.3.0`) the commits only supply the notes. The script stops unless the tree is clean, on `main` and not behind `origin/main`, and runs these stages (re-running on a tagged HEAD resumes the release):

1. Tests: `tools/tests` (release notes), `tools/test-chart.sh` and `tools/test-terraform.sh`. Run the service unit tests (above) first.
2. `tools/set-version.sh X.Y.Z`, the new section in `CHANGELOG.md`, commit `chore(release): X.Y.Z` and the annotated tag `vX.Y.Z`.
3. `tools/build-images.sh --release --push`, once per account that runs the product; release tags are immutable.
4. Publish `terraform/modules/sre-agent` (chart included) at version `X.Y.Z` to the JFrog Terraform repository `demo` (namespace `demo`, module `sre-agent`, provider `aws`) as a zip from `git archive` of the tag, refusing an existing version and verifying the checksum after the upload. One artifact carries the module and the chart; nothing is pushed to the Helm OCI mirror. Set `JFROG_HOST` to the registry hostname and authenticate with `JFROG_ACCESS_TOKEN` or `terraform login` for that host.
5. `git push origin main vX.Y.Z`.

Then, in the platform stack, make the changes listed under "Breaking changes" and bump the module `version` (the staging deploy runs first, then prod). `k9s-terminal` and `azure-devops-mcp` are versioned independently: `tools/build-images.sh -v <tag> <name>`, and the platform stack points at the new image.

A change to the contract with the platform (values keys, Secret names, IAM actions, service account names) is a major release. A dev build can be tried in one environment by pushing a dev tag (`tools/build-images.sh --push`) and setting `global.image.tag` next to the released chart version.

## Provenance

This product repository began as a snapshot of the SRE agent on 2026-10-23. Earlier commit history was not imported.

### Local JFrog release

With Helm 3, regctl, Python 3 and authenticated access to the HTTP registry on localhost:8082, run the following from the repository root. Use a new local sequence number for each publication.

```bash
version="$(cat VERSION)-local.2"
tools/release-local.sh "$version" --publish
```

Omit --publish to package locally. The script uses seven existing dev image digests including `code-analyser-sandbox`, adds version tags on publish and pushes one OCI Helm chart to oci://localhost:8082/docker-local/sre-ops-agent/sre-agent. The chart includes files/release.json, files/local.yaml, files/github.yaml, the OpenShell runtime helpers and files/terraform.zip. Copy the version and printed package SHA-256 into ../infrastructure/sre-ops-agent/release.json and follow that directory's README. The local profile requires LM Studio with google/gemma-4-e4b on port 1234.
