# Runbooks

Use **Runbooks** in the Ask AI console to author and test the rules for code fixes, repository routing, incident exceptions and dependency updates. This page shows the console forms, their API documents and the Terraform alternative for code-fix recipes. For what happens after a rule matches, see the [incident engine](incident-engine.md), [code analyser](code-analyser.md) or [dependency update workflow](renovate.md).

## The four kinds of entry

| Kind | Type in the form | Mode shown in the list | What it decides | Who reads it |
| --- | --- | --- | --- | --- |
| **Runbook** | Runbook: fixes code through a pull request | `Dry run` or `Open pull request` | Which failures may be fixed in code, in which files, by how much | The code analyser |
| **Repository map** | Repository map: which repository owns each app | `Map` | Which repository and branch hold the code of each app | The code analyser |
| **Exception runbook** | Exceptions: ignore known log lines and alerts | `Ignore` | Which log lines and alerts are known and harmless | The incident engine |
| **Dependency update** | Dependency update: which repositories, paths and ecosystems the dependency bot may update | `Dependencies` | Per repository: the paths and the ecosystems (terraform, docker, python, ...) Renovate and the analyser's version updates may work on | Renovate, the code analyser |

All four are rows in the engine's PostgreSQL `runbook` table, with an append-only `runbook_history` (see [the database](database.md)). Engine-backed readers refresh on lookup, with a default 30-second cache; scheduled Renovate jobs read scopes at startup. Anyone who can open the page can read the entries. Writes require [editor access](#who-can-change-runbooks).

!!! note "The map, the exceptions and the dependency update are central"
    The page offers **New repository map**, **New exception runbook** and **New dependency update** only while no entry of that kind exists; after that you edit the existing entry. The engine API can store multiple entries of each kind. There can be any number of fix runbooks.

## Who can change runbooks

Reading is open to everyone who can open the Ask AI page. Saving, disabling and deleting need all of these:

| Check | Where it comes from |
| --- | --- |
| A signed-in address | The load balancer's OIDC header; the address is written to the history as the author |
| The `X-Requested-With: ask-ai-ui` header | Added by the page, so another site cannot forge a save |
| Membership of the editors list | `strands_agent.runbook_editors` in the module (`RUNBOOK_EDITORS`); empty lets every signed-in person who can open the page |
| The engine's write token | The module's `runbook-api` Secret (`RUNBOOK_API_TOKEN` in `strands-agent`, `RUNBOOK_WRITE_TOKEN` in the engine). Without a write token configured in the engine, the runbook API is read-only |

On the page the **New ...** buttons are hidden and the row action says **View** instead of **Edit** when you may not change anything.

## The Runbooks page

Open **Runbooks** in the left menu of the Ask AI page. The page offers **New dependency update** when no dependency update entry exists. The PostgreSQL migration seeds `oom-memory-increase` in `pr` mode for selected platform namespaces, with a 2× and 8Gi cap. This seed is not a new console entry: routine console/API creation starts in dry run. The analyser's global dry-run switch still applies.

The **i** next to the title explains the entry types.

Every kind opens the same side panel. It has **Validate** (ask the engine to check the document without saving it), **Save**, **Close**, and for a saved entry **Delete** and a **History** section. The panel on the right, **As a recipe block**, shows what you typed as the HCL block used in the examples below.

## Three ways to manage them

| | Console (the Runbooks page) | Terraform | The engine API |
| --- | --- | --- | --- |
| Runbooks | Yes, all three kinds of change | Yes, through the file source, see [below](#terraform-runbooks-from-a-file) | Yes |
| Repository map | Yes | No: the file source has no map, it uses the analyser's own repository | Yes |
| Exception runbook | Yes, with a tester | No | Yes |
| Dependency update | Yes | No | Yes |
| Validation | Validate button and live checks | The analyser fails to start with an invalid recipe | `POST /v1/runbooks/validate` |
| History and author | Yes, per entry | Git history of the Terraform | `GET /v1/runbooks/{name}/history` |
| Takes effect | On the next lookup after cache refresh, or the next Renovate run | After `terraform apply` rolls the analyser pod | Same as the console |

!!! warning "Terraform and the console are alternatives for runbooks"
    The module has no input for runbooks. The file source reads a recipes document from the chart and ignores the table, so with it the change runbooks you save on the Runbooks page have no effect on the analyser, and there is no repository map. Use the console, or the engine API from a pipeline, unless you need the runbooks in a Terraform review. Exceptions work either way, because they are read by the engine, not the analyser.

## 1. A runbook that fixes code

A runbook is the whole permission to change code: **without a runbook that matches the incident, the analyser changes nothing.** It has five parts, top to bottom in the form:

| Part | Fields | Purpose |
| --- | --- | --- |
| Identity | Name, When to use it, Mode, Enabled | The model reads **When to use it** to decide whether the runbook fits an incident, so say what problem it solves and what it does not |
| Match | Failure families, Namespaces, Workloads | The deterministic scope. Families are `oom`, `crashloop`, `image_or_config`, `scheduling`, `restarts`, `log_error`, `unhealthy` and `alert:<alertname>` |
| Files | Allowed files, Denied files, Max files, Max changed lines | Where the change may be and how large it may be. Deny wins |
| What may change | Kind of change | `quantity`, `number` or `edit`, see below |
| Instructions | What to find and change | The task of the analysis model. The limits above are enforced in code whatever this says |

A new runbook always starts in **Dry run**: the proposed diff goes on the ticket and nothing is pushed. Once the diffs look right you edit the runbook and set **Mode** to **Open a pull request**.

### 1a. Raise a memory limit (`quantity`)

The case: a platform container is OOMKilled and its memory limit is too low. The runbook may raise one memory value by at most 2x and never beyond 1Gi.

**Console**

1. Open **Runbooks** and click **New runbook**. Leave **Type** on *Runbook*.
2. Give it a name, say when to use it, and match the incident: family `oom`, namespaces `oom-*`. Leave **Workloads** empty for every workload in those namespaces.

    ![The identity and match fields of the oom-mock-memory-increase runbook](img/rb-10-quantity-1-identity.png){ width="520" loading=lazy }

3. Say which files may change and how much. One file and one line is the tightest budget for a single limit.

    ![Allowed files eks/files/oom-test/**, maximum 1 file and 1 changed line](img/rb-10-quantity-2-files.png){ width="520" loading=lazy }

4. Under **What may change** choose *Raise a resource quantity*, the resource `memory`, the key pattern `memory` (the changed line must contain it), a **Max factor** of 2 and an **Absolute max** of `1Gi`. Write the **Instructions**, then click **Validate**. The engine answers "The runbook is valid", or lists what to fix.

    ![The quantity settings, the instructions and the message The runbook is valid](img/rb-10-quantity-3-change.png){ width="520" loading=lazy }

5. Click **Save**. The list shows the runbook in **Dry run**, with its limits (`1 file, 1 line; memory up to 2x, at most 1Gi`) and the version. The red notice is expected until a [repository map](#2-the-repository-map) names the repository: without it the analyser takes no action.

6. When a dry run on a real ticket shows the diff you want, open the row with **Edit**, set **Mode** to *Open a pull request* and open **History** to see who changed what.

    ![The mode selector set to Open a pull request](img/rb-12-quantity-mode.png){ width="520" loading=lazy }

    ![The History section of a runbook](img/rb-12-quantity-history.png){ width="520" loading=lazy }

7. Click **Save**. The row now says **Open pull request** and its version is v2. **Disable** switches it off without deleting it; **Delete** removes it and keeps its history.

**What it produces.** For a mock workload killed at a 64Mi limit the analyser changed one line and opened a pull request:

```diff
-              memory: 64Mi
+              memory: 96Mi
```

#### Terraform: runbooks from a file

The same runbook as a recipe in the Terraform that calls the module. The shape is the **As a recipe block** preview of the page:

```hcl
module "sre_agent" {
  # ...

  code_analyser = {
    enabled         = true
    ado_project     = "demo"
    ado_repository  = "demo"
    pat_secret_path = "arn:aws:secretsmanager:us-east-1:111111111111:secret:staging/code-analyser-pat"
    target_branch   = "sre-agent-sandbox"
    dry_run         = true
  }

  chart_extra_values = {
    "code-analyser" = {
      config = { runbooksSource = "file" }
      recipes = {
        recipes = [
          {
            name        = "oom-mock-memory-increase"
            description = "A container of the mock workload in an oom-* namespace is OOMKilled because its memory limit is too low."
            mode        = "dry_run"
            enabled     = true
            match = {
              failure_families = ["oom"]
              namespaces       = ["oom-*"]
            }
            paths = {
              allow = ["eks/files/oom-test/**"]
            }
            max_files         = 1
            max_changed_lines = 1
            quantity = {
              resource     = "memory"
              key_patterns = ["memory"]
              max_factor   = 2
              absolute_max = "1Gi"
            }
            instructions = <<-EOT
              A container of the failing mock workload is killed for exceeding its memory limit. The Deployment manifest
              under eks/files/oom-test sets that limit: raise only the limit (the line under `limits:`), not the request.
              Choose the new value from the evidence: roughly 1.5 times the old limit, rounded to a common size.
            EOT
          },
        ]
      }
    }
  }
}
```

Things to know about the file source:

- `chart_extra_values` is the last values document of the Helm release, so it wins over everything the module sets. The chart puts `recipes` in a ConfigMap and mounts it at `/app/recipes`.
- `recipes` is the whole document, so it must contain every runbook you want, under the key `recipes`.
- A recipe without `mode` is `pr`, unlike the table, where a new runbook starts in `dry_run`. The module's `code_analyser.dry_run` (default `true`) still applies on top: while it is `true` nothing is pushed, whatever a recipe says.
- Changing the recipes rolls the `code-analyser` pod (the chart hashes the document). Merging the Terraform is the review.
- The analyser then ignores console fix runbooks and maps. Incident fixes target only `ado_repository` at `target_branch`. File mode also disconnects the analyser's dependency-scope reader; it does not switch off the engine's exception rules or a scheduled Renovate job's own scope lookup.

#### The same runbook through the API

The same entry as JSON (see [Manage runbooks from a pipeline](#manage-runbooks-from-a-pipeline) for the call):

```json
{
  "name": "oom-mock-memory-increase",
  "description": "A container of the mock workload in an oom-* namespace is OOMKilled because its memory limit is too low.",
  "enabled": true,
  "mode": "pr",
  "match": {"failure_families": ["oom"], "namespaces": ["oom-*"], "workloads": ["*"]},
  "paths": {"allow": ["eks/files/oom-test/**"], "deny": []},
  "max_files": 1,
  "max_changed_lines": 1,
  "quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "1Gi"},
  "instructions": "A container of the failing mock workload is killed for exceeding its memory limit. Raise only the limit, not the request."
}
```

A first `PUT` always stores it as `dry_run` (the response says `"mode_forced": true`). A second `PUT` with `"expected_version": 1` and `"mode": "pr"` promotes it.

#### Variation: raise a CPU limit

The case: an alert such as `CPUThrottlingHigh` keeps firing for a platform container because its CPU limit is below its bursts. The kind is the same as above with the resource `cpu`: the runbook may raise one CPU value by at most 2x and never beyond 2 cores. The family is the alert's own, `alert:` plus its name in lowercase. The values are cores (`2`) or millicores (`500m`).

```json
{
  "name": "cpu-limit-increase-sre-agent",
  "description": "A container in the sre-agent namespace fires CPUThrottlingHigh because its CPU limit is below its bursts. Not for alerts about node CPU.",
  "enabled": true,
  "mode": "pr",
  "match": {"failure_families": ["alert:cputhrottlinghigh"], "namespaces": ["sre-agent"], "workloads": ["*"]},
  "paths": {"allow": ["eks/files/sre-agent/**"], "deny": []},
  "max_files": 1,
  "max_changed_lines": 1,
  "quantity": {"resource": "cpu", "key_patterns": ["cpu"], "max_factor": 2, "absolute_max": "2"},
  "instructions": "The alert names a container whose CPU limit is throttled. Raise only that container's `cpu` under `limits:`, not the request. Choose a value from the evidence: the observed peak usage plus about 25%, rounded to a common size."
}
```

The console form is the same as above: choose *Raise a resource quantity*, the resource `cpu`, the key pattern `cpu`, a **Max factor** of 2 and an **Absolute max** of `2`. The runbook is stored in **Dry run** first, and the paths above are placeholders for where that workload's manifest lives in your repository map.

### 1b. Change one number (`number`)

The case: a workload is unhealthy because its replica count is too low. The runbook may raise one number, keeping its unit, never above 4.

**Console.** New runbook, as above, with these differences: family `unhealthy` and `restarts`, namespaces `demo-*`, allowed files `eks/files/**` and `eks/env/{environment}/vars.tfvars` (`{environment}` becomes the environment of the incident), denied files `eks/docs/**`, and under **What may change** the kind *Change one number* with the key pattern `replicas`, direction *Increase only* and **Maximum** 4. **Minimum** is required only when the number may decrease.

![The number settings: key pattern replicas, increase only, maximum 4](img/rb-20-number-change.png){ width="520" loading=lazy }

**Terraform (file source).** Replace the `quantity` block, the rest of the recipe is as before:

```hcl
{
  name        = "replica-increase"
  description = "A workload is unhealthy under load and its replica count is too low: add replicas, never more than 4."
  mode        = "dry_run"
  match = {
    failure_families = ["unhealthy", "restarts"]
    namespaces       = ["demo-*"]
  }
  paths = {
    allow = ["eks/files/**", "eks/env/{environment}/vars.tfvars"]
    deny  = ["eks/docs/**"]
  }
  max_files         = 1
  max_changed_lines = 1
  number = {
    key_patterns = ["replicas"]
    direction    = "increase"   # increase, decrease or either
    max          = 4            # required when it may increase
  }
  instructions = "Find the replica count of the failing workload and raise it by one."
}
```

**API.** Send `"number": {"key_patterns": ["replicas"], "direction": "increase", "max": 4}` in place of `quantity`.

### 1c. Edit the allowed files (`edit`)

The case: anything that is not a quantity or a number, such as a wrong image tag. There is no per-line condition, so the budget is smaller (at most 3 files and 10 lines) and the review of the pull request carries more weight.

**Console.** New runbook with family `image_or_config`, namespaces `demo-*`, allowed files `eks/files/**`, 1 file and 2 lines, and under **What may change** the kind *Edit the allowed files* with **Lines** *Replace existing lines only*. *Lines may also be added or removed* lets the line count change.

![The edit settings: replace existing lines only](img/rb-30-edit-change.png){ width="520" loading=lazy }

**Terraform (file source).**

```hcl
{
  name        = "image-tag-fix"
  description = "A pod cannot start because its image tag does not exist: correct the tag in the file that sets it."
  mode        = "dry_run"
  match = {
    failure_families = ["image_or_config"]
    namespaces       = ["demo-*"]
  }
  paths = {
    allow = ["eks/files/**"]
  }
  max_files         = 1
  max_changed_lines = 2
  edit = {
    line_changes = "replace"   # or "any"
  }
  instructions = "The failing container cannot pull its image. Replace the image tag with the one named in the evidence. Change nothing else."
}
```

**API.** Send `"edit": {"line_changes": "replace"}` in place of `quantity`.

### What every kind enforces

| Kind | Every changed line must be... |
| --- | --- |
| `quantity` | A replaced line that names a key pattern, in which exactly one memory or cpu quantity grew by at most `max_factor` and ended at or below `absolute_max` |
| `number` | A replaced line that names a key pattern, in which one number moved in the allowed direction, kept its unit and stayed inside `min` and `max` |
| `edit` | Inside the allowed files, within 3 files and 10 lines; lines are only added or removed when `line_changes` is `any` |

For all three kinds, the analyser rejects recognised credential patterns on added lines, files outside the allowed paths, added or deleted files, and protected paths such as `.terraform/`, Terraform locks and state, `backend_config.tfvars`, `.pipeline/`, `.github/` and keys. See [the hard limits](#limits-that-no-runbook-can-exceed).

## 2. The repository map

A runbook says what may change; the map says where the code lives. The analyser resolves the repository from the map **before any model is called**: no app that covers the workload is `repo_unresolved`, apps that disagree are `repo_ambiguous`, and both end without a change.

**Console**

1. Click **New repository map** (it is offered only while no map exists). Name it, for example `workload-repo-routing`.

    ![The repository map form: type Repository map, name and notes](img/rb-40-map-1-name.png){ width="520" loading=lazy }

2. Fill the first app. It covers the platform namespaces, lives in the analyser's own repository, so **Branch** stays empty (the analyser's `target_branch` is used), and may only change files under `eks/**`.

    ![The eks-infra app: namespaces, repository demo, configuration path eks/**](img/rb-40-map-2-app1.png){ width="440" loading=lazy }

3. Click **Add app** for each further application. An app in **another** repository must name its branch, otherwise it is skipped. **Workloads** and **Failure families** narrow what it covers; empty means everything.

    ![The payments app: workload payments-*, family oom, repository demo-payments, branch release/2](img/rb-40-map-3-app2.png){ width="440" loading=lazy }

4. **Validate**, then **Save**. The list shows each app with its target and its configuration path.

| Apps covering the workload | Result |
| --- | --- |
| None, or the only ones were skipped as invalid | `repo_unresolved`: no action, the ticket names the skipped apps and why |
| Two or more naming a different repository, branch or path | `repo_ambiguous`: no action, the ticket lists the candidates |
| One, or several naming the same target | That repository, branch and configuration path are used |

**Terraform.** Not possible: the file source has no map, and the analyser works only in `ado_repository`.

**API.** Note that the document carries the apps under `route`, and the mode is fixed (`analysis`), so the first `PUT` is stored as sent:

```json
{
  "name": "workload-repo-routing",
  "description": "The one place that says which repository owns which app.",
  "enabled": true,
  "mode": "analysis",
  "route": {
    "apps": [
      {"name": "eks-infra", "enabled": true, "namespaces": ["monitoring", "kyverno", "keda", "oom-*"],
       "repository": "demo", "config_paths": ["eks/**"]},
      {"name": "payments", "enabled": true, "namespaces": ["payments"], "workloads": ["payments-*"],
       "failure_families": ["oom"], "repository": "demo-payments", "branch": "release/2", "config_paths": ["deploy/**"]}
    ]
  }
}
```

The map routes a request; it does not grant Azure DevOps access. Give the analyser identity Code permissions only on repositories it needs.

## 3. The exception runbook

The exception runbook lists known, harmless **log lines** and **alerts**. The engine checks it before it stores a signal: a signal that a rule covers is ignored, so there is no incident, no investigation and no ticket. A pod that crash-loops, is OOMKilled, cannot pull its image or cannot be scheduled is never ignored, whatever its log says.

A rule has these parts:

| Field | Meaning |
| --- | --- |
| Rule name | Lowercase letters, digits, dots, dashes, underscores; unique in the entry |
| Namespaces | Named, or a prefix such as `demo-*`. A bare `*` is refused |
| Workloads | Optional globs; empty means every workload in those namespaces |
| Failure families | Empty means `log_error` (a log line k8sengine found). An alert is `alert:<alertname>` in lower case |
| The line must contain | One text per line; the line must contain **all** of them, ignoring case. At least one text must have 8 characters or more, so a rule cannot match every line |
| Enabled, Description | Turn a rule off without deleting it; optionally record why it is safe to ignore |

### 3a. Ignore one known log line

The case: a harmless warning that an application prints at every start.

**Console**

1. Click **New exception runbook**. Name it `known-noise` (one entry holds every rule).
2. In the first rule give the name, the namespace of the application and the stable part of the line: not the timestamp, not an id, not a pod name.

    For example, name the rule `kestrel-address-override`, set **Namespaces** to `demo-importer`, and enter these two lines under **The line must contain**.

        Overriding address(es)
        Binding to endpoints defined via IConfiguration

3. Paste a real line into **Try a log line**, with its namespace. This preview checks the typed terms and optional namespace. It does not evaluate workload, failure family or enabled flags; check those fields before treating a preview match as a production match.

    For a matching line in `demo-importer`, the preview should say `kestrel-address-override: this line would be ignored`.

4. Click **Validate**. If the rule is too broad, replace a bare `*` with a namespace or prefix, then check that at least one search term has eight or more characters.

5. **Save**. From now on `POST /v1/k8sengine` answers `{"status": "ignored", "exception": "known-noise/kestrel-address-override"}` for that line, and the engine counts it.

**API / HCL shape.** The page's preview of the same rule, and the JSON the API takes:

```hcl
{
  name = "known-noise"
  mode = "ignore"
  exceptions = [
    {
      name        = "kestrel-address-override"
      description = "Harmless Kestrel warning at start-up"
      namespaces  = ["demo-importer"]
      contains    = ["Overriding address(es)", "Binding to endpoints defined via IConfiguration"]
    },
  ]
}
```

```json
{
  "name": "known-noise",
  "enabled": true,
  "mode": "ignore",
  "exceptions": [
    {"name": "kestrel-address-override", "enabled": true, "description": "Harmless Kestrel warning at start-up",
     "namespaces": ["demo-importer"], "failure_families": ["log_error"],
     "contains": ["Overriding address(es)", "Binding to endpoints defined via IConfiguration"]}
  ]
}
```

### 3b. Ignore a known stack trace

k8sengine sends matched log lines, not necessarily the whole trace. A `log_error` signal is dropped only when **all the reported lines** are covered. For a known stack trace you may need distinct rules for the error itself, an `---> Inner.Exception: ...` line and `--- End of inner exception stack trace ---`.

```hcl
exceptions = [
  { name = "import-send-request-error", namespaces = ["demo-importer"], contains = ["An error occurred while sending the request"] },
  { name = "import-inner-http-io",      namespaces = ["demo-importer"], contains = ["System.Net.Http.HttpIOException"] },
  { name = "import-end-inner-trace",    namespaces = ["demo-importer"], contains = ["End of inner exception stack trace"] },
]
```

If a line remains uncovered, the engine processes the signal using the first remaining line as the error template. Test the original line in **Try a log line** before adding another rule; incident text may already have identifiers normalised.

### 3c. Ignore a known alert

An alert rule uses the family `alert:<alertname>` in lower case. Its terms match the alert's summary annotation, or the description if no summary was supplied, or the alert name if neither was supplied.

```hcl
{
  name             = "nightly-import-alert"
  description      = "Planned restart during the nightly import"
  namespaces       = ["demo-*"]
  failure_families = ["alert:kubepodnotready"]
  contains         = ["nightly import"]
}
```

A firing alert that is ignored opens nothing. Its `resolved` notification always passes, so an incident that was opened before the rule existed still recovers.

Four alert names map to the engine's own families and so can never be ignored: `PodOOMKilled` (`oom`), `PodCrashLooping` (`crashloop`), `PodStuckInPending` (`scheduling`) and `HighPodRestartRate` (`restarts`). Every other alert keeps the family `alert:<lower-case alertname>`.

### 3d. Narrow a rule to a workload

Add **Workloads** (a glob such as `demo-importer-*`) so the rule applies to one application inside a shared namespace. Empty means every workload in the namespaces.

### Read what was ignored

Check the rule's hit count and last hit time on the Runbooks page. The engine counts one hit per matching rule per signal, even if several lines matched that rule. A hit can therefore mean that only **part** of a signal was ignored. `GET /v1/runbooks` returns `exception_hits` by rule, namespace and workload, with first and last seen times and a redacted sample (up to 300 characters). Look for `signal_ignored` in the engine log.

**Terraform.** Not possible: exception rules live only in the engine's table, whichever source the analyser uses.

A few behaviours to remember:

- The engine combines the enabled rules from all enabled exception entries. A save or delete invalidates the cache on the replica handling the write; other replicas refresh on their next lookup after the 30-second cache expires. The analyser skips exception entries.
- If an incident is already open, [normal source reconciliation and recovery](incident-engine.md#exception-runbooks-known-noise-is-ignored) still apply. A rule does not close a ticket on save.
- An unreadable table keeps the last rules read (or none on a fresh start), so those rules may still ignore signals. An entry that no longer passes validation is skipped whole (`exception_runbook_skipped`).
- History identifies the signed-in console editor or the actor supplied by an API client.

## 4. The dependency update runbook

Use a dependency update entry to configure Renovate and the analyser's own version updates (`request_version_update`). Each scope names a repository, optional branch, path filters and ecosystems. Prefer one scope per repository: the engine permits different branches in one document, but analyser tools that take only a repository use its first matching scope. The entry does not itself run an update.

```hcl
{
  name = "dependency-update"
  mode = "dependency"
  dependencies = {
    scopes = [
      {
        name       = "shared-infra"
        repository = "demo"
        branch     = "master"                       # empty: the default branch
        paths      = { include = ["eks/**"], exclude = ["**/examples/**"] }   # empty include: the whole repository
        ecosystems = ["terraform", "docker", "helm"]
      },
      {
        name       = "agent"
        repository = "sre-ops-agent"
        paths      = { include = [], exclude = [] }
        ecosystems = ["terraform", "docker", "python", "helm"]
      },
    ]
  }
}
```

| Scope field | Meaning |
| --- | --- |
| `name` | Lowercase letters, digits, dots, dashes, underscores; unique in the entry |
| `repository`, `branch` | A repository of the Azure DevOps project and the branch to work on (empty: the default branch). One scope per repository and branch |
| `paths.include`, `paths.exclude` | Glob patterns relative to the repository root. Renovate only reads package files under `include` (empty: everywhere) and never under `exclude`; the analyser's version updates apply the same filters |
| `ecosystems` | What may be updated. Each switches on Renovate managers: `terraform` (terraform), `docker` (dockerfile, docker-compose), `python` (pip_requirements, pep621, poetry, pipenv), `helm` (helm-values, helmv3), `dotnet` (nuget), `npm` (npm), `github-actions` (github-actions), `azure-pipelines` (azure-pipelines) |
| `upgrade` | Optional. `{ "enabled": true, "max_files": 40, "max_changed_lines": 400 }` lets the analyser open **draft** pull requests that move this repository to a new major version (`request_major_upgrade`, see below). Without it the analyser takes no major upgrade there. The budget is its own, larger than a fix's: at most 60 files and 600 changed lines |
| `enabled` | Switch one scope off without deleting it |

**What it controls**

- **Major upgrades by the analyser (`upgrade`).** For a scope that covers `dotnet` and has `upgrade.enabled`, `request_major_upgrade(repository, target_framework)` opens a draft pull request that moves the target framework of the projects (`net10.0` to `net11.0`) and the packages versioned with the framework (Microsoft.EntityFrameworkCore, Microsoft.Extensions, Microsoft.AspNetCore, System, ...) to the newest stable release of the new major in the NuGet feed. It edits only `*.csproj`, `*.fsproj`, `*.vbproj`, `Directory.Build.props` and `Directory.Packages.props` inside the scope's paths and budget; it changes no code, `global.json`, pipeline or Dockerfile (the pull request lists what a person still has to do). The repository's pipeline builds the draft; `get_pr_build_errors` explains a failing build.

- **Scheduled Renovate runs.** With the engine enabled and `global.renovate.scopeFromRunbook` on (the chart default), an init container reads `GET /v1/dependency-scope`. If there are enabled scopes, `config.js` replaces the static repository list with per-scope settings (`repository`, `includePaths`, `ignorePaths`, `enabledManagers`, `baseBranchPatterns`). These are Renovate configuration, not repository access controls.
- **On-demand tools of the Code Analyser Agent.** With active scopes, `renovate_scan` and `renovate_trigger` refuse an unscoped repository and pass its paths and managers to the job. `request_version_update` requires the `terraform` ecosystem in the matching scope. Without a scope reader in file mode, these tools do not consult the entry.
- **Review and merge of Renovate's pull requests** cover the repositories that have a scope.

**Three states, never mixed up**

| State | When | Effect |
| --- | --- | --- |
| Runbook | At least one enabled scope | The scopes are the whole permission; `renovate.repositories` of the module is ignored |
| None | The engine answers with **no enabled scopes**, including when the last scope is disabled | Renovate falls back to `renovate.repositories`; the analyser does not apply an extra dependency scope to version updates. An empty scope list is **not** a stop switch |
| Unavailable | The engine cannot be read | Fail closed: the scheduled run stops before it touches a repository, the tools and updates answer `unavailable`, the loops skip |

**Console.** Click **New dependency update**, add a scope per repository, tick the ecosystems, **Validate**, **Save**. It takes effect for the next Renovate run and within 30 seconds for the analyser. **Terraform.** Not possible: like the map, the module has no input for it; use the console or the engine API.

Ecosystems other than terraform, docker, python and helm need what their managers need at run time (tools in the Renovate image, registry access and tokens for private feeds such as an internal NuGet or npm registry); check a first run with `renovate_scan` before relying on one.

## Manage runbooks from a pipeline

Use the engine API for all four entry types. Validation, reads and history do not require the write token. For writes, supply the token from `runbook-api` and identify the person or pipeline in `X-Actor`. The example assumes `kubectl` access to the `sre-agent` namespace and `jq` on the client. Save the JSON from [Ignore one known log line](#3a-ignore-one-known-log-line) as `known-noise.json`. Start `kubectl -n sre-agent port-forward svc/incident-engine 8080:8080` in a separate terminal and wait for the forwarding message.

```bash
set -euo pipefail
API=http://127.0.0.1:8080/v1/runbooks
curl -fsS "$API/validate" -H 'Content-Type: application/json' \
  -d @known-noise.json | jq -e 'if .valid then true else error(.problems | join("; ")) end'

TOKEN=$(kubectl -n sre-agent get secret runbook-api -o jsonpath='{.data.RUNBOOK_API_TOKEN}' | base64 -d)
# Create only. For an update, use the version read from GET /v1/runbooks/known-noise.
jq '. + {expected_version: 0}' known-noise.json |
  curl -fsS -X PUT "$API/known-noise" -H "Authorization: Bearer $TOKEN" \
    -H 'X-Actor: pipeline@example.com' -H 'Content-Type: application/json' --data-binary @-
curl -fsS "$API/known-noise/history"
unset TOKEN
```

Do not print the token or enable shell tracing. Stop the port-forward when finished. To delete deliberately, send `DELETE /v1/runbooks/{name}?expected_version=<current-version>` with the same write headers; history is retained. For `PUT`/`DELETE`, `400` means missing actor, `401` a missing or wrong token, `403` no token configured on the engine, `404` an unknown entry on delete and `409` a version conflict. An invalid `PUT` returns `422`; **validation alone returns `200` with `valid: false`**, so a pipeline must inspect the body.

The page's own routes (`/api/runbooks...`) do the same for a signed-in person; see the [HTTP API](api.md#runbooks).

## Check that a runbook works

1. **Dry run first.** Keep a new runbook in `dry_run`. For a ticketed incident that passes the [engine's request gates](incident-engine.md#fixing-the-cause-in-code), a successful proposal puts the diff on the ticket instead of opening a pull request.
2. **Look at the outcome of an incident.** `GET /v1/incidents/{id}` carries `code_change`: `status`, `recipe` (the runbook), `runbook_version`, `selection` (why the model chose it) and, with a map, `repository` and `route`.
3. **Read the analyser log.** `runbook_selected` names the candidates and the choice, `pull_request_opened` the branch and the pull request.
4. **Watch the Pull requests page**: each pull request with its status and link, see [the agent team](agents.md#see-the-pull-requests-of-the-analyser).

| Outcome | Meaning | What to do |
| --- | --- | --- |
| `no_recipe` | No runbook matched, or the model judged none relevant (the reason is on the incident) | Check the family, namespace and **When to use it**. A later edit does not automatically retry the incident |
| `repo_unresolved` | A runbook matched but no app of the map covers the workload | Add or fix an app in the repository map |
| `repo_ambiguous` | Several apps name different targets | Make the apps disjoint, or give them the same target |
| `no_change` | The analysis found nothing to change, or its plan was out of bounds | Read `code_change.detail` on the incident before adjusting the instructions or allowed files |
| `source_remote` | The analysis agent found that a module, chart or registry declared outside the allowed files supplies the version | The change belongs to the team that owns that source (the detail names it and where it is declared); a runbook cannot change it |
| `revise` | The analysis agent read the repository and the vulnerability proposal in the request does not fit it (nothing is pushed) | Nothing: the engine asks the CVE Remediation Agent once more with the detail, which says what the repository shows; the runbook only has to allow the file the detail names |
| `rejected` | The checked diff broke a rule | Widen the runbook only if the rule was wrong, not the model |
| `dry_run` | The diff is on the ticket, nothing was pushed | Promote the runbook, and check `code_analyser.dry_run` is `false` |
| `pr_open`, `merged`, `verified`, `abandoned` | The pull request and what became of it | Review and merge it |

## Limits that no runbook can exceed

These limits apply to **engine-backed entries** (console or API). The engine rejects documents outside them, and the analyser rechecks code-fix recipes read from the engine. A trusted Terraform file recipe uses a separate parser, not the engine's write-time validation; review it in Git rather than relying on these authoring caps.

| Limit | Value |
| --- | --- |
| Files changed, lines changed | At most 5 and 20; for an `edit` at most 3 and 10 |
| Quantity | Growth of at most 4x, at most 64Gi of memory or 64 cores |
| Number | A bound in the direction it may move is required |
| Allowed paths | Start with a folder name (`eks/files/**`, never `**` or `*.tf`); never `.git`, `.github`, `.pipeline` |
| Namespaces of a runbook or exception | Named or a prefix such as `oom-*`, never a bare `*` |
| Exception text | At least one text of 8 characters, at most 10 texts per rule and 200 rules |
| Map | At most 100 apps |
| Dependency update | At most 100 scopes, 20 path patterns per list, ecosystems from the table above; one scope per repository and branch |

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| No **New ...** buttons, the row says **View** | You are not in `RUNBOOK_EDITORS`, or the engine has no write token |
| The page says "INCIDENT_ENGINE_URL is not configured" | `strands-agent` has no engine to talk to; the Runbooks page needs it |
| Red notice "No app is mapped to a repository" | Runbooks exist but the repository map has no enabled app |
| Save answers 422 | The document broke a limit; the list under the form names the problem |
| An incident got `no_recipe` although a runbook exists | Check whether the recipe is enabled and matches family, namespace and workload; if there were candidates, check why the selector declined them. If the engine policy never requested analysis, there is no `no_recipe` result |
| A dry run never becomes a pull request | The runbook is still `dry_run`, or `code_analyser.dry_run` is `true` in the module |
| A line is still investigated | The line has a part no rule covers (a stack trace), the namespace differs, or the family is not `log_error` |
| An alert is still investigated | The family must be `alert:<alertname>` in lower case, and the text must be in the alert's summary |
