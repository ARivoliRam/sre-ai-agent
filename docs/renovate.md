# Dependency updates and the Code Analyser Agent

Two parts work together on the code of the defined repositories:

- **Renovate**, the dependency update bot, is off by default. When enabled it runs on a schedule in dry run; disable its dry run to let it open pull requests for eligible updates. Repository rules can group or suppress updates.
- The **Code Analyser Agent** is a specialist of the chat team. It knows which repository each app is deployed from, what the repositories pin and how the Renovate pull requests are doing. The chat is read-only, so it never opens a pull request.

The platform pipeline validates and deploys. Neither Renovate nor the analyser votes or approves. The analyser can complete an approved pull request or resolve conflicts when its target branch moves: that is off by default, see [Completing approved pull requests](#completing-approved-pull-requests-off-by-default).

```mermaid
flowchart LR
    R["Renovate<br/>CronJob, central configuration"] -->|"eligible updates<br/>renovate/ branch"| P["Pull requests<br/>Azure DevOps"]
    A["Code Analyser Agent<br/>chat team"] -->|"MCP tools"| S["Code analyser service<br/>repository map, pins, PR lifecycle"]
    S -->|"version update PR<br/>sre-agent/update/ branch"| P
    S -->|"fix request"| E["Incident engine<br/>runbooks decide what may change"]
    E --> S
    S -.->|"reads"| P
    P --> H["Review, merge, pipeline"]
```

## What the agent knows and does

| Role | How |
| --- | --- |
| Uses the code analyser tools | It is bound to the analyser's MCP server (`/mcp/sse`) with the read tools only. The write tools stay unbound in chat, whatever the user types |
| Knows which app is deployed from which repository | `list_apps` and `resolve_app(namespace, workload)` read the [repository map](runbooks.md#2-the-repository-map) for the application, repository, branch and allowed paths. The analyser requires the map for code changes; Renovate's CronJob has its own scope |
| Handles Renovate for the defined repositories | `renovate_status` tells how the bot is set up (repositories, schedule, dry run); `list_pull_requests` and `get_pull_request` show its pull requests with age, update size, merge status, review votes and build validation, and its prompt explains how to read them and what each state needs |
| Gives a reviewer the evidence for one pull request | `get_dependency_change` (package, source, old and new version, files, and flags for grouped or ambiguous updates), `get_pr_checks` (each policy and build with run id, link, times and the commit it tested, and whether that is still the current one) and `get_pr_diff` (changed files with bounded hunks and line numbers). The agent reports it as evidence and never as a verdict: it has no release notes, plan output or build log to read |
| Reviews pull requests | Optional background loop; previews comments by default. See [Automatic review](#automatic-review-of-pull-requests) |
| Completes approved pull requests | Separate optional background loop; previews completion and conflict resolution by default. See [Completing approved pull requests](#completing-approved-pull-requests-off-by-default) |
| Opens a pull request for a fix | Not from the chat. The incident engine does it on its own path, within a runbook that allows the change. The analyser's MCP server offers `request_incident_fix` and `request_version_update` to other clients |
| Tells whether the Renovate job itself is healthy | `renovate_runs` reads the CronJob and its Jobs live: schedule and next run, suspended or running, the latest runs (scheduled or manual, state, start, finish, duration), a flag for a failed last run and, for a failed run (or on request), the last 30 log lines with credentials masked and the pod's exit code. `renovate_status` stays the configured values |
| Scans or runs Renovate for one repository on demand | `renovate_scan`, `renovate_trigger` and `renovate_get_results` (the scan runs in dry run and shows the updates with their pull requests). Both start tools are **off** with the next row: see [On demand for one repository](#on-demand-for-one-repository-scan-trigger-results) |
| Starts a Renovate run | `request_renovate_run` exists but is **off** (`renovate.allow_trigger = false`): it answers `disabled` and the chart grants no permission to create a Job. See [Starting a run](#starting-a-run-off-by-default) |
| Updates Terraform and module versions | `list_version_pins` lists `required_version`, providers and registry modules with file and line and, with `with_latest`, the newest release. Raising a pin in a pull request (`request_version_update`) is not available from the chat |

## Ask it in the chat

| You write | What happens |
| --- | --- |
| "Which repository is the monitoring namespace deployed from?" | Prime asks the agent; it answers from the repository map |
| "Which Terraform and module versions are behind in demo?" | `list_version_pins` with the newest releases, as a short list |
| "Show the Renovate pull requests of tf-infra-sre-ai-agent" | The active ones, oldest first, with what each needs |
| "Update the terraform module example-eks-cert-manager to 4.3.0 in demo" | Declined politely: the chat is read-only. Ask for the list of pins instead, and let Renovate or a person raise the pull request |
| "Raise a PR for INC-... using the code analyser" | Declined politely: the chat is read-only. "Which pull requests are open for INC-...?" is answered |

A question is a read, also when it contains the word "update": "is there a newer version of the aws provider?" opens nothing.

## What Renovate works on: the dependency update runbook

Use the [dependency update runbook](runbooks.md#4-the-dependency-update-runbook) to set repositories, branches, path filters and ecosystems. `renovate_status` reports `scope.source`: `runbook`, `settings` (static fallback) or `unavailable` (scope lookup failed; do not start an update). Terraform still requires at least one fallback `renovate.repositories` entry when enabling the CronJob.

## Terraform and module version updates

The update is deterministic: no model writes the change.

1. The [repository map](runbooks.md#2-the-repository-map) must resolve the repository to one branch. With enabled dependency scopes, one must cover that repository and `terraform`; a nonempty scope branch or include list overrides the corresponding map value, and excluded paths are never edited.
2. The analyser looks for literal pins in those `*.tf` files: `required_version`, the providers of `required_providers`, and `module` blocks with a `source` and `version`. Expressions such as `var.x`, compound constraints such as `>= 1.0, < 2.0`, upper bounds and pre-release pins are left alone.
3. The new constraint keeps the operator, the width and a `v` prefix of the old one: `>= 6.37` to `6.51.0` becomes `>= 6.51`, `v4.3.0` to `4.4.0` becomes `v4.4.0`.
4. The change is checked in code: only `.tf` files inside the configuration path, at most 3 files and 6 changed lines, only replaced lines, `terraform fmt`, no credentials, and every version must increase. The default allows patch and minor updates within the same major, not just the next minor. `UPDATE_MAX_BUMP` can restrict this to `patch`; `allow_major` explicitly permits a major update.
5. The branch is `sre-agent/update/<repository>-<subject>-<version>`, so the same request finds the pull request it already opened. The pull request is labelled `sre-agent` and `dependency-update`, its description has a table of the changes, the reason, the risk and how to roll back.

What it never does: edit `.terraform.lock.hcl` (for a provider or Terraform bump the description tells the reviewer to run `terraform init -upgrade` and commit it), apply anything, or change another file type. A module bump can change resources: the pipeline plan is what to read.

The newest version comes from the public Terraform registry and HashiCorp's release check. A private registry (for example JFrog) is looked up only when `terraform_registry` names its host and a read-only token; otherwise the newest version of a private module is reported as unknown and the person names the version.

## Renovate

Renovate runs as a CronJob in the release namespace (default `sre-agent`, image pinned by version and digest). The module generates its central configuration. Onboarding is off; a repository can supply an optional `renovate.json`.

| Setting | Value |
| --- | --- |
| Repositories | The enabled dependency update scopes, or `renovate.repositories` (project `ado_project`) when no dependency update runbook is enabled; nothing is discovered |
| Schedule | `renovate.schedule`, cron in UTC (default every 30 minutes, which also rebases the open pull requests soon after a merge); a run never overlaps the previous one |
| Managers | From the scope's ecosystems; the static defaults are Terraform, Dockerfiles, `requirements.txt`, Helm values and charts |
| Grouping | The central configuration (`renovate.config.groupUpdates`, default on) puts every minor, patch, digest and pin update of every covered repository on `renovate/non-major` and every major update on `renovate/major-all`, so a repository without its own `renovate.json` is not flooded with single-update pull requests. The `group:monorepos` and `group:recommended` presets of `config:recommended` are switched off so that monorepo packages (for example the .NET ones) join the two groups too. A repository's own `renovate.json` can still add rules |
| Pull requests | one per update on `renovate/` branches (this repository puts all non-major updates into one and all major updates into another, see [below](#two-pull-requests-all-non-major-updates-and-all-major-updates)), labelled `dependencies` and `major`, `minor`, `patch`, `digest` or `pin`; at most 5 open and 2 new per hour, small updates first (pin, patch, minor, digest, then major) |
| Merging | never: `automerge` and `platformAutomerge` are off |
| Dry run | `renovate.dry_run` (default `true`): Renovate only logs what it would propose; no branch, no pull request |
| Credentials | a PAT with Code (read and write) on those repositories (default: the analyser's secret), a read-only registry token if `terraform_registry` is set; both only from Kubernetes Secrets |

```hcl
module "sre_agent" {
  # ...

  renovate = {
    enabled      = true
    repositories = ["infra-ai-agent"]
    schedule     = "*/30 * * * *"
    dry_run      = true # switch to false to open pull requests
  }

  terraform_registry = {
    host              = "registry.example.com"
    token_secret_path = "arn:aws:secretsmanager:us-east-1:111111111111:secret:staging/terraform-registry-token"
  }
}
```

### Try it in dry run, then switch it on

```bash
kubectl -n sre-agent create job --from=cronjob/renovate renovate-manual-1
kubectl -n sre-agent logs -f job/renovate-manual-1
```

With `dry_run = true` the log lists, per repository, the updates Renovate found and the branches it would create (`DRY-RUN: Would commit files to branch renovate/...`). Once the list is right, set `dry_run = false` and apply; subsequent runs can open PRs subject to package rules and limits.

What to expect in that log:

- The Dependency Dashboard is disabled in the central configuration. A `401` on an issue-list request alone does not establish that repository access failed; check the repository and branch operations separately.
- `GitHub token is required for some dependencies`: without a `GITHUB_COM_TOKEN` Renovate cannot fetch release notes of GitHub-hosted dependencies and is rate limited on GitHub lookups. The pull requests are still opened, without those notes.
- A repository can keep deliberate pins out of the noise with a `renovate.json` of its own, which adds to the central configuration. This repository does: `mcp` stays below 2 and `plotly` moves together with the UI's plotly.js. It also groups the updates into two pull requests, see [Two pull requests](#two-pull-requests-all-non-major-updates-and-all-major-updates).

### Two pull requests: all non-major updates and all major updates

This repository's `renovate.json` groups the updates, whatever the manager, into at most two pull requests:

| Pull request | Branch | Carries |
| --- | --- | --- |
| Update all non-major dependencies | `renovate/non-major` | every minor, patch, digest and pin update |
| Update all major dependencies | `renovate/major-all` | every major update |

The branch names never change, which is what lets Renovate keep each pull request current. Majors have their own pull request so that a failing major does not block the small updates.

| Situation | What Renovate does on its next run (every 30 minutes by default) |
| --- | --- |
| No pull request yet | Opens it from the target branch with every update of its kind that is available |
| The pull request is open, waiting for review | Updates the same branch and pull request to the newest versions: if version 2 was proposed yesterday and version 3 came out, the pull request now shows 3 (title and description table included). Nothing is opened next to it |
| The target branch moved and the pull request conflicts | Rebases it. With `pr_merge` on, the analyser may merge the target in first; Renovate ignores that commit (see below) and refreshes the branch anyway |
| A person merged it | Opens a new pull request on the same branch from the target branch with whatever is outdated at that moment. When to merge stays a person's decision; nothing merges by itself |
| A person closed it without merging | Opens it again on the next run (a closed group is recreated; it is not skipped like a closed single update) |
| The earlier one-pull-request-per-update PRs are still open | Renovate no longer produces their branches, prunes them and closes the pull requests with the suffix "- autoclosed" |

Points to know:

- **Do not push to these branches.** When another author has added a commit to a branch, Renovate treats it as edited and stops all further commits to it, version updates included. To hand the branch back to Renovate, tick the rebase box in the pull request description (or delete the branch). The analyser's conflict-resolution commit (`sre-agent@invalid`, see [below](#when-the-target-branch-moved)) is listed in `gitIgnoredAuthors` so it does not freeze the pull requests; a different `GIT_AUTHOR_EMAIL` has to be added there.
- **One failing update blocks the rest of its pull request.** Read the update table and the pipeline result for the risky ones first (`get_dependency_change` lists each package with its old and new version and flags the grouped update), and take a package out with a `packageRules` entry (`enabled: false`) in `renovate.json` when it cannot move yet, as done for `mcp` and `plotly`.
- **If a package has both a minor and a major update**, the minor goes into the non-major pull request and the major into the major one.
- **Every refresh is a new push.** A branch policy that resets approvals on new changes resets them after each refresh that changes the branch, and the build runs again. The analyser's evidence comment is replaced for each new commit, so a pull request carries one.
- **Dry run.** Nothing of this opens a branch or pull request while `renovate.dry_run` is `true`.
- **Check it.** `renovate_scan` for this repository logs `DRY-RUN: Would commit files to branch renovate/non-major` and `renovate/major-all`; `renovate_get_results` lists the updates, and the open pull requests appear under `pull_requests_without_update` because no single package name matches their titles.

### The lifecycle of a Renovate pull request

| State | Meaning | Who acts |
| --- | --- | --- |
| Open, mergeable | ready for review | A person reviews; patch and digest are low risk, minor needs the release notes, major is its own pull request on purpose (in this repository all majors share one, apart from the non-major one) |
| Conflicts | the branch conflicts with the target | Renovate rebases it on its next run. If it is approved meanwhile and `pr_merge` is on, the analyser merges the target in and a model resolves the hunks, see [below](#when-the-target-branch-moved) |
| Review or build validation rejected | a policy failed | A person reads the failing check; after a bump it usually points at a breaking change |
| Older than 14 days | stale | A person merges, closes or ignores the update |
| Abandoned | closed without merging | Renovate does not reopen it for the same version (a closed grouped pull request is recreated on the next run) |

Chat reports PR IDs, links and counts by update size. The analyser’s background loop can complete approved PRs when configured. Starting a Renovate Job is a separate service operation.

### Is Renovate itself running?

The lifecycle above is about pull requests. When there are none, or they stopped coming, the agent reads the job: `renovate_runs` answers from the Kubernetes API, so it shows what `kubectl -n sre-agent get cronjob,job` and `logs` would.

| It reports | Meaning |
| --- | --- |
| `schedule`, `next_run`, `suspended` | The live CronJob (the next run is computed from the cron expression in UTC; empty when it is suspended or the expression is not a plain five-field one) |
| `runs` | Up to 5 Jobs of the CronJob, newest first: `trigger` scheduled or manual (also those made with `kubectl create job --from`), `state` running, succeeded or failed, times, duration, the failure reason |
| `flags` | A suspended job, no run on record, a failed last run |
| `log_tail` | For a failed last run, or with `with_log`: the last 30 lines, 240 characters each, with tokens, passwords, `Bearer` and `Basic` values and credentials in URLs masked, plus the pod's `exit_code` and `termination_reason` (137 and `OOMKilled` is the memory limit) |

The analyser's service account has a **Role in the release namespace only** (`code-analyser-renovate`): `get` on the named CronJob, `list` on Jobs and pods, and `get` on pod logs. The default Role grants no writes. Its list and log permissions also cover other workloads in that namespace; the code selects pods for Renovate Jobs. Without the Role, `renovate_runs` returns `unavailable`; configuration and PR reads still work.

### On demand for one repository: scan, trigger, results

`renovate_scan` and `renovate_trigger` start a Job for **one** scoped repository (or one of `renovate.repositories` when no scope is enabled). Both require `renovate.allow_trigger = true` and refuse while a run is active or the CronJob is suspended. An MCP client with access to the analyser can start them. Ask AI chat can read job status and scan results without enabling the trigger.

| Step | Tool | What happens |
| --- | --- | --- |
| 1 | `renovate_scan(repository)` | Sets `RENOVATE_REPOSITORIES` for that repository (including branch, paths and managers when scoped), `RENOVATE_DRY_RUN=full`, `LOG_LEVEL=debug`, `LOG_FORMAT=json`. It opens no branch or pull request, whatever the CronJob's `dry_run`. The minimum interval and next scheduled run do not block scans |
| 2 | `renovate_status(job)` | The state of that Job, and the end of its log when it failed |
| 3 | `renovate_get_results(repository)` | Reads the last 3000 log lines of the latest scan or targeted run (or the named job). From `packageFiles with updates` it returns up to 100 updates, matches open Renovate PRs by package name in the title or branch, and lists unmatched PRs |
| - | `renovate_trigger(repository)` | The same Job without the dry-run and log overrides: Renovate runs for that repository only and opens real pull requests unless the CronJob is in dry run. The minimum interval and next-schedule checks apply |

For a digest-only update, the results show the shortened new digest even when the image tag stays the same.

The results parser reads Renovate's debug JSON log (`packageFiles with updates`, `DRY-RUN: Would commit files to branch`). Check it against the Renovate version in `values.yaml` after every Renovate upgrade: a log without the record gives an empty list with a `note`, never an error.

### Starting a run (off by default)

`request_renovate_run(reason)` is built but switched off. With `renovate.allow_trigger = false` (the default) it answers `disabled` before it touches the cluster, and the chart does not grant `create` on Jobs, so neither the code nor the permissions allow it. Switching it on is two things in one setting:

```hcl
renovate = {
  # ...
  allow_trigger = true # the analyser's Role gets `create` on Jobs; the tool starts a run
}
```

What it does when on: it creates one Job from the CronJob's own `jobTemplate` (what `kubectl create job --from=cronjob/renovate` does), owned by the CronJob and annotated `cronjob.kubernetes.io/instantiate: manual` with the reason and who asked. It uses the same configuration, so a Renovate in dry run stays in dry run and the answer says so. It refuses (`rejected`, with the reason) when the CronJob is suspended, a run is active, a run started less than `triggerMinIntervalSeconds` (900) ago, or the next scheduled run is due within that interval. This operation is available to other MCP clients. Ask AI chat binds the read tools.

### Major upgrades by the analyser

Renovate cannot move a project to a new framework. For .NET the analyser can: with a dependency update scope that covers `dotnet` and has `upgrade.enabled` (Runbooks page, Dependencies), the `request_major_upgrade` tool opens a **draft** pull request that retargets the projects and moves the framework-bound packages (see [Runbooks](runbooks.md#4-the-dependency-update-runbook)). Hold the same packages below the new major with `package_rules` (below) until the draft is merged, then remove the rule.

Package versions are looked up in the private NuGet feed of `renovate.nuget_feed` when it is set (the analyser reads the same credentials), otherwise on nuget.org. The edits are deterministic: no model writes them. The result is not tested by the analyser; the repository's pipeline builds the draft and a person reviews, approves and merges it.

### Holding a package family below a major

`renovate.package_rules` appends Renovate `packageRules` to the central configuration (they come after the grouping rules, so they win). Use it for packages that a project cannot take yet, for example the .NET 11 packages in a project that still targets `net10.0` (restore fails with `NU1202`):

```hcl
renovate = {
  # ...
  package_rules = [
    { matchDatasources = ["nuget"], matchPackageNames = ["Microsoft.EntityFrameworkCore*", "Microsoft.Extensions.*", "Microsoft.AspNetCore.*", "System.*"], allowedVersions = "<11" }
  ]
}
```

Remove the rule when the project moves to the new framework (the [major upgrade](code-analyser.md) path of the analyser does that move).

### A private NuGet feed

By default Renovate looks NuGet packages up on nuget.org, while a build that restores from a private feed can fail on a version the feed does not have yet. `renovate.nuget_feed` makes Renovate use that feed instead, so it only proposes versions the build can restore:

```hcl
renovate = {
  # ...
  nuget_feed = {
    url         = "https://registry.example.com/artifactory/api/nuget/mdata-mix-nuget-prod"
    secret_path = "jfrog/helm-oci-auth" # JSON secret; username_key and password_key default to username and password
  }
}
```

The credentials go into the `renovate-nuget-credentials` Secret and only reach the job as environment variables; Renovate sends them to that URL only. Use a read-only account.

### Rebase button on the Pull requests page

After one Renovate pull request is merged, the others are behind the target branch until Renovate runs again. The **Rebase with Renovate** button of the Pull requests page (shown to the people who may edit runbooks) starts one Renovate run at once, which rebases and refreshes every open Renovate pull request in about a minute. It calls `POST /renovate/run` of the Ask AI service, which relays to `POST /v1/renovate/run` of the analyser and so has the same guards as `request_renovate_run`: `renovate.allow_trigger` must be on, and a run is refused while one is active, within `triggerMinIntervalSeconds` of another, or when the next scheduled run is due within that interval. The page shows the reason when it is refused.

### Automatic review of pull requests

The review tools above run when someone asks. With `code_analyser.pr_review.enabled = true` the analyser also reviews **on its own**, in a background loop (every `poll_seconds`, default 120). It needs no chat. `pr_review.kinds` (default both) says which pull requests:

- **`renovate`**: Renovate's, in repositories covered by the dependency scopes or the fallback `renovate` input. The analyser also needs to resolve the repository in its map to read its pull requests.
- **`sre-agent`**: the ones the analyser opened itself, in the repositories of the [repository map](code-analyser.md#the-repository-map): the **incident fixes** the incident engine asked for (branch `sre-agent/<incident>-<evidence>`) and the version updates raised through `request_version_update` (branch `sre-agent/update/...`).

1. It looks at the active pull requests of those kinds (the classification described in the tools above). Drafts and pull requests with a merge conflict are left alone; Renovate rebases those, and the new commit is reviewed.
2. It waits `min_wait_seconds` (180) after it first sees a commit, because the policies appear a little after the pull request does, and then while the build validation is queued or running, for at most `settle_timeout_seconds` (1800). After that it reviews anyway and says the builds were still running.
3. It writes one comment from the tools' own data, and there are two shapes of it:
   - **A dependency update** (Renovate's, or a version update of the analyser): the packages and versions that move, the step, the files and lines, each check with the commit it tested, the size, the flags and *Points for the reviewer*.
   - **An incident fix**: the incident (found through the `**Incident**` footer the analyser writes into the description of every fix, then read from the incident engine), the root causes its analysis reported, the runbook used, the diff itself in a code block (bounded, a diff cannot break out of the block), each check, and points such as an incident that has ended meanwhile, no root cause on record, or low confidence. If the engine is briefly unreachable the review waits (up to the timeout below); if it is not configured or the incident is unknown, the comment says it could not compare the change with a root cause.

   A model adds one short paragraph, labelled as model-written. For a dependency update it sees structured facts only, never the pull request description or the diff (they come from third parties). For an incident fix it also sees the root causes and the diff and says whether they match; it has no tools, the text it reads is framed as data, and the paragraph is dropped when it reads like a verdict (safe, approve, ready to merge). If the model fails, the comment is posted without it.
4. The comment is a **closed** thread, so it never blocks a comment-resolution policy. It carries a hidden marker with the commit it reviewed, which is the only record: a restart or a second replica finds it and posts nothing twice, and a new commit by Renovate updates the same comment instead of adding another.
5. At most `max_per_hour` (6) comments are written per hour, so a burst of pull requests is spread out.

The review itself never votes, approves, completes or abandons a pull request, and every comment ends with what it did not read: release notes (dependency updates) or whether the change fixes the incident (the engine checks that after the merge), Terraform plan output and build logs.

It is off by default and, when switched on, starts in `dry_run`: the comment is only recorded. Read a few with `GET /v1/reviews` on the analyser, then set `dry_run = false`:

```hcl
code_analyser = {
  # ...
  pr_review = {
    enabled = true
    dry_run = true # false posts the comments
    # kinds = ["renovate", "sre-agent"]   # the default; ["renovate"] leaves the analyser's own pull requests alone
  }
}
```

```bash
kubectl -n sre-agent exec deploy/code-analyser -c code-analyser -- python3 -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8080/v1/reviews').read().decode())"
```

The comment is posted as the identity of the analyser's PAT. Use a service account for it instead of a person, with Code (read and write); add Build (read) so the comment can say which commit each build tested.

### Completing approved pull requests (off by default)

With `code_analyser.pr_merge.enabled = true` the analyser looks at the same pull requests (`kinds`, default Renovate's and its own) every `poll_seconds` (default 600, so every 10 minutes) and does one of three things. A person's approval is always the starting point: a pull request nobody approved is not touched.

| Situation | What the analyser does |
| --- | --- |
| Approved, merges cleanly, checks passed | Completes it |
| Approved, conflicts with the target branch | Merges the target into the branch and resolves the conflicts, then waits for a person to confirm |
| Anything else (not approved, rejected, checks pending or failing, draft, auto-complete already set) | Waits; nothing is written |

**It completes a pull request only when all of this holds**, checked again at every poll:

- The PR is active, not a draft, and targets the branch in the repository map. A non-author, non-group reviewer voted *approved* or *approved with suggestions*; no such reviewer cast a negative vote. Use branch policy to require human approval.
- Azure DevOps reports the merge as `succeeded`. The checks response must match the source commit, with no pending or failing policy and no build **known** to have tested an older commit. No applicable policies or an unknown tested commit do not by themselves block completion; configure required build validation in Azure DevOps.
- Nobody set auto-complete themselves (Azure DevOps then completes it by itself).
- If the head commit is one the analyser wrote while resolving conflicts, a person resolved the confirmation thread (see below).
- The hourly action budget (`max_per_hour`, default 4) has room. Successful completion requests and pushed conflict resolutions share this budget.

The request is a single call that names the commit it evaluated (`lastMergeSourceCommit`), uses the merge strategy of `merge_strategy` (default `squash`; it must be one the branch policy allows), deletes the source branch (`delete_source_branch`) and **never bypasses branch policy**: if Azure DevOps refuses (a policy, a push in between, a merge type that is not allowed), the analyser records the refusal, leaves the pull request alone and tries again after an hour. After a successful request it adds a closed comment that names the approvers, the checks and the commit.

#### When the target branch moved

Say pull request 11561 is approved and, meanwhile, someone pushes to `master` so that the two now conflict. Renovate would rebase it on its next scheduled run; for an **approved** pull request the analyser does not wait for that:

1. It clones the pull request branch and merges the target into it. This is an ordinary merge commit pushed without force, so no history is rewritten and a push made meanwhile by someone else makes the push fail instead of being overwritten.
2. If git merges it without conflicts, that merge commit is all there is. Otherwise it reads the conflict hunks of each file (at most 3 files and 6 hunks, text files only) and asks a model, for each hunk, to keep the pull request's lines, the target's lines, both, or a combination. A combination may use only lines that already exist on one of the two sides, so a resolution cannot invent a version, a value or a comment. If the model is unsure, answers badly, or the conflict is something else (a file deleted on one side, a renamed file, a lock file, a pipeline file, a key, a file that is not text), the pull request is left to a person and one closed comment says why.
3. Code applies the choices, runs the checks that apply (YAML parses, `terraform fmt`) and pushes.
4. Because that commit is the analyser's own work, it opens an **active thread** on the pull request with a table of what it kept for each conflict, and **completes nothing until a person resolves that thread**. If your policy resets votes on a new push, the person also approves again. A new commit by someone else (Renovate, a person) is not covered by the thread and goes through the normal checks.

The analyser resolves at most two conflicts per pull request; after that it leaves it to a person. Only approved pull requests are handled this way: an unapproved one stays with Renovate or its author.

All of it starts in `dry_run`: the analyser records what it would complete (and, for a conflict, the resolution it would make, without pushing) and `GET /v1/merges` shows it. Read a few, then set `dry_run = false`:

```hcl
code_analyser = {
  # ...
  pr_merge = {
    enabled           = true
    dry_run           = true     # false completes pull requests and pushes merges
    merge_strategy    = "squash" # squash, noFastForward, rebase or rebaseMerge
    resolve_conflicts = true     # false: a conflict is only reported
    # kinds = ["renovate", "sre-agent"], poll_seconds = 600, max_per_hour = 4, delete_source_branch = true
  }
}
```

```bash
kubectl -n sre-agent exec deploy/code-analyser -c code-analyser -- python3 -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8080/v1/merges').read().decode())"
```

The PAT's identity needs Code (read and write) and permission to complete pull requests; the branch policy must not stop it (for example a *minimum number of reviewers* policy that does not allow the author to approve is what you want: the analyser's identity authors these pull requests, so a person has to approve). Use a service account, and give it no permission to bypass policy.

## Guardrails

- Ask AI chat never binds the write tools. [Version update rules](#terraform-and-module-version-updates) govern analyser pin changes, not Renovate's separate CronJob.
- The analyser's `DRY_RUN` stays in force for new version changes: a request can add a dry run, never remove one. Renovate, review comments and PR completion each have their own dry-run setting.
- A new version update is refused at `MAX_OPEN_PRS` active agent pull requests in its target repository (`sre-agent/` branches by default). Retry after a slot opens.
- Renovate and the analyser use PATs, which act as the identity that owns them: give them Code (read and write) on the listed repositories and nothing else, and make sure that identity cannot approve pull requests or bypass branch policy (it may complete them only if you switched the merge loop on). The analyser's PAT may also carry Build (read), only so `get_pr_checks` can show which commit a build tested.

## Reference

The analyser serves the same data over HTTP (see [the API](api.md#code-analyser-api)) and as MCP tools at `/mcp/sse`:

| Tool | Mode | Purpose |
| --- | --- | --- |
| `list_apps`, `resolve_app` | read | The repository map; which repository a workload comes from |
| `list_version_pins`, `latest_version` | read | Terraform pins of a repository; the newest release of a module, provider or Terraform |
| `list_pull_requests`, `get_pull_request` | read | Pull requests classified `renovate`, `sre-agent` or `other`, with age, labels, merge status, votes and policies |
| `get_dependency_change` | read | Per dependency of one pull request: name, source, old and new version, bump size, files and lines. Read from the Terraform pins in the diff; other file types come from Renovate's description table and are marked `evidence: description`. `flags` name what is ambiguous (grouped update, range or operator change, files no dependency explains, incomplete diff) |
| `request_major_upgrade` | write | A draft pull request that moves a .NET repository to a new target framework and the packages versioned with it (needs a `dotnet` scope with `upgrade` enabled; deterministic; bounded by the scope's paths and budget) |
| `get_dependency_vulnerabilities` | read | Known vulnerabilities (OSV) of the NuGet packages of a defined repository inside its `dotnet` scope: severity, CVE aliases, fixed versions, counts; only package names and versions leave the cluster |
| `codeql_scan` | write-class | CodeQL security-extended queries in the OpenShell sandbox (needs `openshell.codeql_image`): counts, rules and the first findings; no build, long, changes nothing |
| `get_pr_build_errors` | read | Why the builds of one pull request failed: failed steps, distinct error lines with their codes (NU, CS, MSB, NETSDK), a hint per common code and, for NU1202, the packages that need a newer target framework than the project targets. Needs the Build (read) scope of the PAT |
| `get_pr_checks` | read | Build validation and other policies of one pull request: state, blocking, times, and per build the run id, link, tested commit and `current` (the commit tested is the merge or source commit the pull request has now). Reading the tested commit needs the Build (read) scope; without it the run id and link are still given |
| `get_pr_diff` | read | Base and source commit ids and per changed file the added and removed lines and the diff hunks with line numbers, within a character budget (lock files last; `path` reads one file with the whole budget) |
| `renovate_status` | read | Repositories, schedule and dry run of the bot |
| `renovate_runs` | read | The Renovate CronJob and its Jobs in the cluster: live schedule, next run, recent runs with state and times, flags, and the masked log tail of a failed (or requested) run |
| `find_incidents` | read | The live incidents of a workload and whether their analysis finished |
| `request_version_update` | write | Open a pull request that raises one Terraform pin |
| `request_incident_fix` | write | Ask for the fix of an incident through the incident engine |
| `request_renovate_run` | write | Start one Renovate run from the CronJob; answers `disabled` unless `renovate.allow_trigger` is true |
| `renovate_scan` | write | Discover the updates of one repository: a run in forced dry run with a debug JSON log, no pull request; `disabled` unless `renovate.allow_trigger` is true |
| `renovate_trigger` | write | Run Renovate for one repository only, with the CronJob's own dry run setting; same switch and refusals as `request_renovate_run` |
| `renovate_get_results` | read | The updates a finished scan found (manager, file, package, current and new version, update type), each with the open Renovate pull request that carries it |
| `renovate_status(job)` | read | With a job name: mode, repository, state, times and the log tail of a failed run (without it: the setup, as above) |
