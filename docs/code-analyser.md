# Code analyser

The code analyser turns a finding into a proposed change in Azure DevOps or GitHub. The following workflow describes Azure DevOps. By default it returns a preview: look on the incident ticket for the plan and the lines that would change. In PR mode it pushes a branch and opens a pull request. **It does not apply the change to the cluster.**

## Local GitHub and OpenShell

The GitHub provider works with one repository per analyser. The [demo files](https://github.com/ARivoliRam/sre-ai-agent/tree/main/examples/github-demo) target `ARivoliRam/sre-ai-agent` on `main`. The example simulates an OOM in `tars-demo/demo-api`. It needs no running demo workload, real alert, Azure DevOps ticket or AWS account. The only permitted edit changes the memory limit in `examples/github-demo/deployment.yaml` from `128Mi` to `256Mi`. The Service and every other file stay unchanged.

### Enable the analyser and gateway together

For Docker Desktop use **one Terraform switch**, `github_analyser_enabled = true`. The Code Analyser provisions OpenShell 0.1.12 in its own namespace before starting. It waits for the controller and gateway, copies the mTLS bundle into the application namespace, and keeps private keys out of Terraform state. Disabling the switch uninstalls the gateway and removes the managed client Secret. It leaves the cluster-wide Agent Sandbox API, controller, persistent volumes and user-supplied GitHub credentials alone. Run this configuration only on a dedicated local cluster with one owner for the gateway.

Use the companion local Terraform project for the pinned product release, or `terraform/examples/local` for a source installation. Choose one. The packaged release needs the `managed_openshell` manifest flag. Its pull script loads the exact analyser and sandbox images on the worker. For a source installation build and load the local images first, including `code-analyser-sandbox` with `tools/build-images.sh --local --load-kind code-analyser code-analyser-sandbox strands-agent strands-ui`. Substitute `sre-local` for `sre-ops-agent` in the source example.

### Configure credentials

Use two [fine-grained GitHub tokens](https://github.com/settings/personal-access-tokens/new) restricted to the selected repository. The analyser needs **Contents read** and **Pull requests read** for preview. The sandbox clone token needs **Contents read** only. Keep both out of chat, files, Terraform state, shell history and Helm values.

Before enabling the analyser, create its Secret in the existing product namespace if it is missing. Run in Bash with shell tracing disabled.

```bash
export CONTEXT=docker-desktop
(
  read -rs -p 'GitHub analyser token: ' token
  test -n "$token" || exit 1
  printf '%s' "$token" | kubectl --context "$CONTEXT" -n sre-ops-agent \
    create secret generic tars-github --from-file=GITHUB_TOKEN=/dev/stdin
)
```

Set `github_analyser_enabled = true` in the chosen root's `terraform.tfvars`. For a new installation, run `terraform init`, review `terraform plan -out=deploy.tfplan`, then run `terraform apply deploy.tfplan`. The preflight tests Landlock, seccomp, ingress and egress with temporary workloads. A failed check stops installation. The controller is installed only when its cluster API is absent. The runtime uses the standard storage class and expects a working Docker Desktop service network.

**Existing standalone gateway** — Before applying either root, move the existing Helm resource between the two local state files. Stop concurrent Terraform operations, back up both states securely, and verify the destination release supports managed OpenShell. Run from the destination root and set `OLD_STATE` to the absolute path of the product's `terraform/examples/openshell/terraform.tfstate`. This is a one-time migration for local state only. The old root retains the shared controller.

```bash
terraform init
terraform state mv -state="${OLD_STATE:?set OLD_STATE}" -state-out=terraform.tfstate \
  'helm_release.gateway' 'helm_release.analyser_gateway[0]'
terraform plan -out=deploy.tfplan
```

Confirm there is no gateway replacement or deletion before applying the plan. Keep the existing CLI registration and read-only provider. Only the first installation needs a new provider.

### Register the read-only clone provider

Connect OpenShell CLI 0.1.12 to the installed gateway with its mTLS client bundle. Check `openshell status`. Use the default workspace. For another repository, change both paths in the profile and both repository settings in the overlay.

```bash
profile=src/code-analyser/sandbox/github-readonly.yaml
openshell profile lint -f "$profile"
openshell profile import -f "$profile"
(
  read -rs -p 'GitHub clone token: ' GITHUB_TOKEN
  test -n "$GITHUB_TOKEN" || exit 1
  export GITHUB_TOKEN
  openshell provider create --name github-readonly --type github-readonly --credential GITHUB_TOKEN
)
```

### Verify the analyser

For a source checkout, the following renders the same settings offline. Actual installation needs matching application images available on the nodes. LM Studio must serve a tool-capable model at `http://host.docker.internal:1234/v1`. For Ollama change both `global.strands.localModelUrl` and `code-analyser.config.localLLM.baseUrl` to the reachable OpenAI-compatible URL such as `http://host.docker.internal:11434/v1` and both `global.strands.localModelId` and `code-analyser.config.localLLM.modelId` to the installed model name.

```bash
helm template sre-ops-agent terraform/modules/sre-agent/chart -n sre-ops-agent \
  -f terraform/examples/local/values.yaml -f examples/github-demo/values.yaml
```

Check that the demo deployment file is on GitHub's target branch before previewing. T.A.R.S. reads the remote snapshot, so uncommitted local edits are invisible. Open **Pull requests** to see the repository, target branch, publication mode and last clone result. Select **View diff** for a PR or **Preview demo-api OOM fix** for the simulation. In chat try “List open pull requests in sre-ai-agent” or “Preview the demo-api OOM fix in tars-demo”. Verify the clone reports `openshell`, the YAML check passes and only one limit changes. An unreachable gateway, invalid certificate or missing provider stops the operation. PR metadata and diffs are read directly through the GitHub API.

### Publish a reviewed draft

The default `dryRun: true` never creates a branch. For draft publication only, grant the analyser token **Contents write** and **Pull requests write**, keep the gateway token read-only, and supply a separate randomly generated `GITHUB_PUBLISH_APPROVAL` value of at least 32 printable non-space characters in the analyser Secret. Set `code-analyser.config.dryRun=false` and restart the analyser with the updated Secret. Use a trusted loopback or HTTPS connection to the UI. Preview again, review the exact diff and checks, enter the operator key and confirm. Never enter a GitHub token in the UI.

The analyser retains up to eight validated previews for 15 minutes in one process. Restarting requires another preview. Publication checks the target revision and file contents, creates a `tars/` branch and opens a draft PR. A retry can reuse a matching branch. An existing PR for the incident is returned even if closed. Review and merge on GitHub. GitHub Issues, Actions checks, automatic reviews, merges, Renovate and CodeQL are outside this provider. Azure DevOps remains the default provider.

## When it runs

- **Incident fix:** The incident engine requests a change when the incident is live, has a work item and root-cause findings, and the engine's `code_change` policy accepts the failure family and confidence. A partial investigation does not trigger an automatic fix. The analyser must be configured (`CODE_ANALYSER_URL`). The engine records one automatic code-change outcome per incident. See [Incident management](incident-engine.md#fixing-the-cause-in-code).
- **CVE fix:** When a person requests a fix, the incident engine asks the CVE Remediation Agent for a proposal. The agent replies to the engine; it does not call the analyser directly. If the agent proposes a change, the engine sends the proposal and findings to the **code analyser service** (`POST /v1/changes`). If the agent reports no fix, the engine records the reason and stops. The analyser checks the proposal against the repository; it does not query OSV or verify the rebuilt image. See [CVE fix requests](vulnerabilities.md#fix-pull-requests).
- **Dependency updates** have a different trigger and scope. For Renovate, version lookups, PR review and optional completion of approved PRs, see [Dependency updates](renovate.md).

## Stages

The analyser pod owns the change. With [OpenShell](openshell.md) enabled, it hands two jobs to the sandbox:

```mermaid
sequenceDiagram
    participant P as Analyser pod
    participant S as OpenShell sandbox
    Note over P: Match runbook and repository
    P->>S: Clone the repository
    S-->>P: Return the checkout
    Note over P: Inspect the checkout<br/>list_files · search_files · read_file
    Note over P: Propose edits with submit_plan<br/>Pod checks the plan, diff and YAML
    opt Changed .tf or .tfvars files
        P->>S: Check Terraform formatting
        S-->>P: Return pass or fail
    end
```

Without OpenShell, the pod clones the repository and runs `terraform fmt -check` locally.

**What happens next:**

- **A check fails:** Reject the change. No PR is opened.
- **Checks pass, dry run:** Return the plan and diff as a preview. No branch is pushed.
- **Checks pass, PR mode:** Push the branch from the pod and open a PR for review.

### Tools used during a fix

| Who uses it | Tool | What it does |
| --- | --- | --- |
| Analysis agent | `list_files`, `search_files`, `read_file` | Browse folders, find matching text and read numbered lines in the checkout. |
| Analysis agent | `submit_plan` | Propose exact replacements with a cause, summary and risk. The service checks the plan before applying edits. |
| PR agent | `show_change` | Read the validated plan, check results and pushed diff before writing the PR. |
| PR agent | `open_pull_request`, `get_pull_request` | Open the PR for the pushed branch, then confirm it exists and read its status. |

Cloning, `terraform fmt -check` and pushing the branch are service operations, not tools the analysis agent can call. It has no shell or Trivy scan tool.

??? info "Tools available to the separate Code Analyser chat agent"
    The chat agent uses MCP tools, not the checkout tools above.

    | Purpose | Tools |
    | --- | --- |
    | Find apps, incidents and versions | `list_apps`, `resolve_app`, `find_incidents`, `list_version_pins`, `latest_version` |
    | Inspect PRs and dependency changes | `list_pull_requests`, `get_pull_request`, `get_pr_diff`, `get_pr_checks`, `get_pr_build_errors`, `get_dependency_vulnerabilities`, `get_dependency_change` |
    | Read Renovate activity | `renovate_status`, `renovate_runs`, `renovate_get_results` |
    | Request changes or runs **(write mode only)** | `request_version_update`, `request_major_upgrade`, `codeql_scan`, `request_incident_fix`, `request_renovate_run`, `renovate_scan`, `renovate_trigger` |

### Stage details

| Step | What happens |
| --- | --- |
| Select | Code filters runbooks by failure family, namespace and workload and resolves the repository. A model can select a matching runbook or decline; it cannot grant permission to edit another file. |
| Inspect | The Code Analysis Agent lists, searches and reads files from a checkout. It submits a plan with exact edits, a root cause, a summary and a risk assessment. If the proposed version is controlled by an external module or chart, the analyser can report the source instead of editing an unrelated pin. |
| Check | The analyser tests the plan in memory, applies accepted edits to the checkout, then checks the actual diff against path restrictions, change limits and credential rules. File checks include YAML parsing and Terraform formatting for applicable files. These are not a Terraform apply or an image scan. |
| Preview or publish | If either the analyser or the runbook is in `dry_run`, a new change stops at the preview. Otherwise, code commits and pushes the reviewed diff; the PR agent uses the validated plan to prepare the PR. The analyser verifies that the PR exists in Azure DevOps before reporting it open. |
| Review and verify | Reviewers and the repository's branch policies govern the merge. Deployment depends on the target repository's pipeline. For incident fixes, the engine follows the PR and checks for recovery after merge; a merge alone is not proof of recovery. |

## Runbooks

A **fix runbook** decides *what may change*. Without a relevant one, the analyser returns `no_recipe`. The default database-backed configuration reads the engine's runbooks; a store error fails the request rather than granting broader access.

### Kinds of change

The final diff must satisfy the selected runbook's rule: a bounded resource increase (`quantity`), a bounded numeric change (`number`), or an edit within approved paths (`edit`). For examples, field definitions and hard limits, use the [Runbooks guide](runbooks.md#1-a-runbook-that-fixes-code).

### The repository map

The **repository map** decides *where the change belongs*: repository, target branch and optional configuration paths. With database-backed runbooks, no mapping means `repo_unresolved`; conflicting targets mean `repo_ambiguous`. Neither outcome calls the analysis model or changes a file. When an app has configuration paths, the diff must satisfy **both** those paths and the fix runbook's restrictions.

Use [the repository map guide](runbooks.md#2-the-repository-map) to add or edit a mapping. The optional [file-based runbook source](runbooks.md#terraform-runbooks-from-a-file) uses the analyser's configured repository instead.

## See what it did

| Where to look | What it tells you |
| --- | --- |
| Azure DevOps incident ticket | The dry-run plan and diff, a PR link, or a comment about a rejected change or unresolved repository. |
| **Pull requests** in Ask AI | PRs and their review status. Strands `GET /code-changes` wraps the engine's `GET /v1/code-changes` list. A dry run does not create a PR. |
| Incident engine | `GET /v1/incidents/{id}` shows the incident's `code_change`, including outcomes without a PR. For CVE tasks, look at the fix request on the **Vulnerabilities** page instead. |

The engine polls open incident PRs (`CODE_CHANGE_POLL_SECONDS`, default 20). It records a merge or abandonment and comments on the ticket. For a merged incident PR, recovery can mark it `verified`; if the incident remains unhealthy beyond `verify_after_seconds` (3,600 seconds in the shipped policy), the engine records a **Not effective** note. Abandoning a PR does not automatically request a replacement.

## Configure it with Terraform

Start with the [deployment example](deploy.md#call-the-module). The `code_analyser` module input configures the service, not the workload-to-repository map.

| Input | Default | Purpose |
| --- | --- | --- |
| `enabled` | `false` | Requires an active incident engine and Azure DevOps organisation, project, repository and PAT configuration. |
| `ado_project`, `ado_repository` | empty | Project and home repository. With database-backed runbooks, a workload still needs a repository mapping. |
| `pat_secret_path`, `pat_secret_key` | empty, `token` | Secrets Manager location and JSON key for the code PAT. Restrict its permissions to the intended repositories. |
| `target_branch`, `branch_prefix` | `master`, `sre-agent/` | Default target branch and prefix for generated branches. A mapped app can specify its own target branch. |
| `dry_run`, `max_open_prs` | `true`, `3` | Preview new changes without pushing; limit active PRs with the configured prefix in the target repository. |
| `reviewer_ids` | `[]` | Required reviewer identities for PRs created through REST. |
| `bedrock_model_id` | Strands model | Model used by the analyser agents. |
| `use_mcp` | `false` | Use the Azure DevOps MCP integration for PR creation instead of REST. |
| `port` | `8080` | Analyser service port. |
| `openshell` | disabled | Optional external workspace for clone and Terraform formatting; see [OpenShell setup](openshell.md). |

## Rollout

1. Keep `code_analyser.dry_run = true`. Check that the ticket preview edits the expected file in the correct repository.
2. Before testing publication, restrict the PAT to the intended repositories, require independent review, and configure PR validation that **does not deploy**. Point the workload's mapped target at a non-deploying branch. Set the runbook to `pr` and `code_analyser.dry_run` to `false`; changing only one leaves new changes in preview.
3. After reviewing test PRs, switch the mapped branch to its intended target. Keep approval and policy bypass unavailable to the analyser. [Automatic completion after approval](renovate.md#completing-approved-pull-requests-off-by-default) is separate and off by default.

## OpenShell sandbox

By default the checkout lives in the analyser pod. OpenShell can handle cloning and `terraform fmt -check`; analysis, YAML checks, diff validation and publication remain in the pod. A gateway or transfer failure can fall back to a local checkout, but a completed formatting check that reports invalid Terraform rejects the change. See [OpenShell setup and verification](openshell.md).

## Failure behaviour

| Outcome | What to do |
| --- | --- |
| `no_recipe` | Check scope and selection reason. No matching candidate means no model was called; a selector may also decline all candidates. |
| `repo_unresolved`, `repo_ambiguous` | Correct the missing or conflicting entry in the repository map. |
| `no_change`, `rejected` | Read the reason and any diff. No accepted plan or a failed final check means nothing new is pushed. |
| `source_remote` | Check the named module, chart or registry. The setting is not controlled by an allowed file in this checkout. |
| `revise` | For a CVE fix, the engine can send repository evidence back to the proposing agent for one revision. |
| `429` | The configured open-PR limit was reached; the engine retries later. |
| `502` | Check the reported upstream error, such as an unavailable runbook store or model. Retriable failures are handled by the engine's outbox. |

The branch name is derived from the incident and its evidence. On retry the analyser checks Azure DevOps first: it returns an existing PR, or repairs an interrupted publication if the branch was pushed without a PR.

## HTTP API

See the [code analyser API](api.md#code-analyser-api) for readiness, change requests, PR status and release lookups.
