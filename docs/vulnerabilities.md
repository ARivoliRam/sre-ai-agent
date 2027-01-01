# Vulnerability management

The agent team can keep a register of the vulnerabilities in the images that run in a cluster, open **one ticket per application** that
holds every one of its CVEs (a Product Backlog Item with a child Task for each remediation action), show the status of the cluster on a
**Vulnerabilities page** of the Ask AI UI, answer questions about it through the **CVE Remediation Agent**, and, when a person asks, have
the [code analyser](code-analyser.md) open **the pull request that carries out one task**. It builds on
[Trivy Operator](https://aquasecurity.github.io/trivy-operator/), which already scans the running images of the cluster, and on the
[incident engine](incident-engine.md), which already owns tickets. Off by default; it starts in dry run.

!!! note "What is built, what is not"
    Built: the collector, the register and its read API, ticket opening inside the limits below, fix requests per task, the CVE Remediation
    Agent (read-only) and the Vulnerabilities page. Not built: a cap on fix pull requests per repository, a cap on analyses per day,
    exception (VEX) suggestions and a Grafana dashboard. A person requests the fix; opening a PR does not merge it, deploy it or prove the running image is fixed.

```mermaid
flowchart LR
    T[Trivy Operator<br/>VulnerabilityReports] --> C[vuln-collector]
    P[Pods, Services,<br/>Ingresses] --> C
    C -- one image at a time<br/>POST /v1/vulnerabilities/images --> E[incident engine<br/>register]
    C -- end of pass<br/>POST /v1/vulnerabilities/sweep --> E
    E -- one incident per application,<br/>inside the limits --> A[Azure DevOps PBI<br/>with a Task per action]
    E -- GET /v1/vulnerabilities --> S[strands-agent]
    E -- /mcp/sse tools --> G[CVE Remediation Agent]
    S --> U[Vulnerabilities page and chat]
    U -- person clicks<br/>Request fix PR --> S
    S -- POST fix-requests --> E
    E -- POST /vulnerability-proposals --> S
    S -- directive --> G
    G -- lookup_osv<br/>public CVE IDs only --> O[OSV advisory API]
    O -. package ranges or lookup status .-> G
    G -. proposal or reason for no fix .-> E
    E -- change request<br/>if a fix was proposed --> K[code analyser]
    K --> R[pull request, or<br/>source remote]
```

## What the collector reads

Every pass (default every ten minutes) the collector lists the pods, services and ingresses of the cluster and Trivy's
`VulnerabilityReport` objects. It has read access only (`get` and `list`; no Secrets, no writes).

- **What runs** comes from the live pods, not from the reports: a report of an image that no longer runs (an old ReplicaSet) is ignored.
  Each image is identified by its digest when the pod reports one, else by its reference.
- **Who runs it**: the pod's controller. The collector infers a Deployment from a ReplicaSet name and pod-template hash, and a CronJob from a Job name with a schedule suffix; otherwise it keeps the reported owner or the pod itself.
- **Exposure**: a workload behind a `LoadBalancer` or `NodePort` service, or a service an ingress routes to, is marked exposed. Exposed
  CVEs are ranked first.
- **Class**: `own` (the registry host matches `own_registries`), `addon` (an EKS add-on image, or an image that runs only in
  `addon_namespaces`), otherwise `third_party`. The class tells a ticket how to fix it: rebuild, bump the chart or image pin, or update the
  add-on.
- **Package class**: from the package URL Trivy reports for each finding, an operating-system package (`deb`, `apk`, `rpm`) is `os` and
  anything else a `library`. It decides which task a CVE belongs to.

It sends each scanned image to the engine, then closes the pass with a sweep that lists everything that runs. A list that fails sends
nothing at all, so a half-read cluster is never swept.

## The register

The engine keeps one row per finding and image (`vuln_image`, `vuln_finding`). A report replaces **one whole image** at a time, so a
finding disappears only after a rescan without it, or when the image stops running (the sweep). A report that merely vanishes (Trivy
Operator deleted it, a scan failed) removes nothing, and an empty list of running images is never believed.

The register keeps findings from `scope.register_min_severity` up (default `high`) and the counts of every severity. Text from scanners
(titles, links) is untrusted: it is redacted, shortened, shown escaped, and only `https` links are kept.

## One ticket per application

An **application** is an image repository: every tag or digest it ran with belongs to it. An application becomes an incident of the failure
family `vulnerability`, identified by the cluster and the repository, so **one application in one cluster is one incident and one Azure
DevOps ticket**, however many CVEs, images, workloads and scan passes it has. The ticket is written from the register (no model).

```text
PBI #4501  payment-api vulnerability remediation          Application owner: Payments Team
 ├─ Task #4502  Upgrade the base image (OS packages)       Resolves 5 CVEs     Pull request raised
 └─ Task #4503  Upgrade openssl to 3.0.14                  Resolves 2 CVEs
```

- **The PBI** (Product Backlog Item) holds **all registered** CVEs of the application, not only the ones that qualified: title, severity, score,
  packages, fixed versions and the task each belongs to, plus where the application runs and how to fix its class of image. It names the
  **owner**: the team that `tickets.owners` maps the namespace or the repository to (the longest matching pattern wins; without a match
  the ticket says no owner is set).
- **The Tasks** are the remediation actions. For an image the team builds (`own`) every operating-system package is cleared by one task,
  *rebuild on a patched base image*, and every library gets its own, *upgrade this package to the fixed version*. For any other image
  the one task is *update it to a release that fixes these CVEs*. Each task lists the CVEs it resolves, the packages and versions, and
  the images that need it. A CVE without a fixed version belongs to no task: it is in the PBI only, and says so.
- **When a ticket opens**: when the application has a CVE of `tickets.min_severity` or worse, inside the limits. It opens at once, because
  scope, severity and the budget were applied before the incident exists. The PBI is created first and its tasks follow in the same pass.
- **While it is open**: when the CVEs or tasks of an application change, a comment says so once per change and the tasks follow: a new
  task is created, a changed task gets a comment, a task whose CVEs are all gone is moved to *Done* with the reason, and one whose CVEs
  came back is reopened. A fix pull request moves its task to *In Progress* with the link.
- **Under the default incident policy**, the PBI is resolved after six hours without a CVE of `tickets.min_severity` or worse. An
  application that returns within 90 days **reopens its own ticket** and spends no budget; after that a new ticket links back to the old
  one.
- A register that was not completed for `stale_after_seconds` **stops recoveries**: a silent collector never closes tickets. Open
  incidents are not pruned as stale either.
- No root-cause analysis is requested for these incidents.

!!! note "Moving from one ticket per CVE"
    An earlier design opened one Bug per Critical CVE. Those tickets are not touched by the new dispatcher except for one comment each,
    saying that tracking moved to the application tickets (with their numbers); they then recover like any CVE that vanished and the Bug
    is resolved. They do not count against `tickets.max_new_per_day`. Migration `010` renames the fix request column `cve_id` to
    `task_key`; fix requests of the earlier design stay as history.

## Limits

All limits are operator configuration (Terraform `vulnerability_manager`, rendered into the engine's `VULNERABILITY_CONFIG`). The engine
enforces them; the UI and the chat cannot change them. They are also listed on [Guardrails](guardrails.md#vulnerability-management-limits).

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` / `dry_run` | `false` / `true` | In dry run the engine records what it would open (`dry_run` in the register, `would_open` in the pass) and opens nothing |
| `scope.namespaces_include` | none | Namespaces are opted in; an empty list reports nothing and is refused when enabled. Globs; an exclude wins |
| `scope.namespaces_exclude` | none | Namespaces that never enter the register |
| `scope.image_classes` | own, third_party, addon | Images of other classes are dropped |
| `scope.register_min_severity` | `high` | Lowest severity whose findings are kept |
| `tickets.enabled` | `true` | Switch the tickets off and keep the register |
| `tickets.min_severity` | `critical` | Lowest severity that gets a ticket: an application qualifies when it has a CVE this bad; its ticket then lists all its CVEs |
| `tickets.max_new_per_day` | 10 | New application tickets in a rolling 24 hours, counted from the database, so a restart does not reset it |
| `tickets.max_open` | 50 | Application tickets open at once |
| `tickets.namespaces` | all in scope | Narrows the scope for tickets only |
| `tickets.owners` | none | Pattern (glob) to team: the namespace or the image repository of an application names the owner written on its ticket; the longest matching pattern wins |
| `remediation.enabled` | `false` | Switch fix requests on. Needs `enabled` and an engine in `active` mode |
| `remediation.max_prs_per_day` | 3 | Requests made in the last 24 hours that are still in flight or resulted in a merged or abandoned PR; a terminal request without a PR no longer counts |
| `remediation.max_open_prs` | 3 | Fix pull requests open or in progress at once |
| `remediation.cooldown_days_after_abandon` | 7 | Days before a task whose pull request was abandoned may be asked for again on that image |
| `remediation.namespaces` | all in scope | Namespaces whose workloads a fix request may touch |
| `remediation.editors` | empty | Sign-in addresses allowed to click Request fix PR; empty lets every signed-in person (`VULNERABILITY_EDITORS` on `strands-agent`) |
| `stale_after_seconds` | 3600 | See above |

When the ticket budget is exhausted, qualifying applications show as `deferred_budget` and are reconsidered on later passes. Fix requests work differently: a request outside the remediation budget is refused, not queued.

## Fix pull requests

A person asks for a fix; nothing asks on its own. On the Vulnerabilities page, open an application: each of its tasks shows **Request fix PR**
(when fix requests are on, the person may act and the application has its ticket). The engine checks eligibility for each affected image before asking for a proposal or a code change:

1. **The proposal.** The engine asks `strands-agent` (`POST /vulnerability-proposals`), which gives the task to the
   [CVE Remediation Agent](#the-cve-remediation-agent) as a directive. The agent checks the register and, for public CVE IDs, [compares OSV with Trivy](#how-the-agent-picks-the-version). For an image task it also checks the newest
   release of the image. It answers with one line: `PROPOSAL:` (what to change, from -> to, the CVEs it clears, the risk), `NO_PROPOSAL:`
   (there is no version to move to) or `REMOTE:` (the image comes from a registry the platform cannot look into). The engine keeps the
   line on the fix request and cuts it to 340 characters. Without `strands-agent` the task's own advice goes straight to the analyser.
2. **The change.** The engine hands the code analyser a change request shaped like an incident: the task, the CVEs it clears, the
   packages and fixed versions, the image and one workload that runs it, anchored to the application's ticket, with the agent's proposal as a
   recommendation (after the person's own words). The analyser applies its own rules (a runbook for the failure family `vulnerability`, a
   repository map app for the workload, its own dry run). Its analysis agent finds the file that sets the version and changes only that, to
   the version the proposal names, or says the version is supplied from outside the repository (see
   [When the source is remote](#when-the-source-is-remote)). Only a permitted diff that passes the analyser's checks can open a new PR, and only when its own dry run is off. Human review and the repository's merge policy still apply.
3. **A second look, when the repository disagrees.** The agent wrote its proposal without seeing the repository, so the analysis agent checks it
   against the files. When the proposal names the wrong kind of change (a Go builder for a Go runtime that really comes from a binary a
   Dockerfile downloads, a package that no file installs), it edits nothing and answers `REVISE:` with what the repository shows: the file
   and line, the pin and its current value, and what supplies the package. The outcome is `revise`. The engine then puts the request back
   to `proposing` and asks the agent **once more**, with that evidence (marked as data) and its first proposal; the second answer goes to the
   analyser as a *Revised fix* and, when the repository confirms it, becomes the pull request. A second `REVISE` ends the request as
   `no_change` with both texts; there is never a third round, and the slot stays held only while a round runs. The analyser never picks a
   version itself: the agent does, from the evidence and its tools. The ticket comment shows the first proposal, what the analyser found and
   the revised proposal; the Fix requests table shows *Code analyser found* and *Revised proposal*.

- **One request per task and affected image.** An image that already has a fix in progress for that task answers `exists`.
- **A ticket is required.** The application must have an open ticket; the proposal and the pull request are linked back to it with a
  comment, and the task moves to *In Progress*.
- **Limits** (the [`remediation` settings](#limits)): requests per rolling 24 hours, fix pull requests open or in progress at once, a cooldown
  after a pull request was abandoned, and the namespaces a request may touch. What does not fit is refused with the reason
  (`over_budget`, `capacity`, `cooldown`, `out_of_scope`), not queued. A request that ends without a pull request (`no_proposal`,
  `source_remote`) frees its slot at once.
- **Who may ask**: signed-in people only, and only the `remediation.editors` when that list is set (empty lets every signed-in person).
  The page sends a custom header, so another website cannot forge the click; the chat never asks.
- **Prerequisites the product does not create**: a [code-fix runbook](runbooks.md#1-a-runbook-that-fixes-code) that allows a vulnerability fix, and an app of the [repository map](runbooks.md#2-the-repository-map)
  that owns the workload. Without them the request ends as `no_recipe`, `repo_unresolved` or `repo_ambiguous` and nothing changes.
- The engine follows each open pull request until it is merged or abandoned and says so on the ticket.

A request goes through these states: `proposing` (the agent writes its proposal, again after a `revise`), `requested` (the analyser works on it), then `pr_open`,
`dry_run` (the analyser only showed the diff), `merged` or `abandoned`. It can also end without a pull request: `no_proposal`,
`source_remote`, `no_recipe`, `repo_unresolved`, `repo_ambiguous`, `no_change`, `rejected` or `error` (the proposal or the change request could not
be delivered after the retries, so the slot is freed and the task may be asked for again).

### When the source is remote

The version of an image is not always set in the repositories the analyser may change. A third-party image can come with a chart or a
Terraform module from the platform team (for example a module served from JFrog), or from a registry that wants a login. Then nothing in an
allowed file holds a literal version to raise, and editing something else would not change what runs. The request ends as
**`source_remote`** and says what it found instead of guessing:

- **From the agent** (`REMOTE:`): the image is served from a registry the release lookup cannot reach (a private or JFrog host). No
  analysis is spent; the detail names the registry.
- **From the analysis agent** (`REMOTE:`): it searched the repository for the image, chart or package, followed variables to the
  line that holds the version, and found none because a `module` source, a `helm_release` repository (a registry, an OCI chart, a git source)
  or a chart default supplies it. The detail names what supplies it and the file and line that declares it, for example *chart
  kube-prometheus-stack 92.3.0 from oci://registry.example.com/demo-infra-eks-addons (eks/observability.tf:107)*.

Nothing is pushed. The ticket gets a comment with the proposal and that detail, and the fix request shows **Source remote**; the change has
to be made by the team that owns the source (the application's owner is on the ticket). `no_proposal` is different: the agent found no
version to move to (the image already is the newest release, or no fixed version exists yet). An unmapped workload is `repo_unresolved`: there
was no repository to look in.

### How the agent picks the version

On **Request fix PR**, the CVE Remediation Agent itself calls `lookup_osv` before returning a proposal for findings with public CVE IDs. This is a local Strands tool, not an engine prefetch or a browser. Its only outbound request is a TLS-verified GET to `https://api.osv.dev/v1/vulns/{CVE-ID}`; no redirects, credentials, repository, image or ticket data. OSV can observe the IDs and timing. IDs come only from the engine's first 20 scanner findings, not operator instructions. The tool is unavailable in chat. Repeated reads within the same directive reuse its results.

The agent is instructed to compare package, ecosystem, installed version and release line locally. With no usable matching range (including missing, inaccessible, withdrawn or commit-only records), it labels the recommendation **Trivy only**; on disagreement it reports the discrepancy rather than guessing a version. Skipping a required lookup fails the proposal (`502`); an unavailable advisory is a lookup result, not a failed proposal. OSV neither grants PR permissions nor verifies a replacement image.

`latest_image_release` reads the image's tags through the public registry's OCI distribution API and compares numeric tags **of the same line**: the same `v` prefix, the same variant suffix
(`-alpine` stays `-alpine`) and the same number of version parts. When the newest
release is another **major**, it is still the target; the answer also names a newer release within the current major if one exists, and the
proposal states the risk. Only public registries on port 443 are asked; an address, a name that is not a dotted public host and a redirect
are refused. A list of more than 40,000 tags is never used in part (the answer is `unknown`), and a registry that needs more than 30
seconds is retried later, because a partial list cannot say which release is the newest. The answer is one of:

| `status` | Meaning | What the agent does |
| --- | --- | --- |
| `newer` | `target`, `bump` and, for an image pinned by digest, the new `digest` | `PROPOSAL:` with that release |
| `current` | The deployed tag is already the newest of its line | `NO_PROPOSAL:`; the CVEs wait for a new release of the image |
| `unknown` | A moving tag such as `latest`, a digest only, or a registry that wants a login | `REMOTE:` for a private registry, otherwise `NO_PROPOSAL:` with the reason |

For a package task the target is the highest fixed version of the task; for an operating-system task the proposal is a rebuild on a patched
base image. Whether the new release really contains the fixed packages is settled by the next scan after the rollout; the ticket updates
itself.

### Where a package comes from

Trivy Operator's report names no file for a finding, only the package and its package URL, so the collector sends the package URL type as
the finding's **ecosystem** (`pypi`, `golang`, `deb`, ...). The engine uses it to tell the agent what it is proposing a change for. A Go
runtime (`stdlib`) or Go module (`golang.org/x/...`) finding in an image of the team's own is **a Go program bundled in the image**: a binary
that a Dockerfile downloads or copies in, not a package that requirements or a lock file install. Its task is titled *Upgrade the Go runtime
(stdlib) bundled in `<application>` to `<version>`*, the request says to find the Dockerfile step that adds the program, and the agent is told
to propose a new release of that program, never a Go builder. The report does not name the program; the analysis agent finds it in the
repository and, when the proposal missed it, says so with `REVISE:` (above). The task key stays `pkg:<package>`, so existing work items keep
their identity.

When repository evidence identifies a supported downloaded tool (currently Terraform), `latest_tool_release` gives the agent candidate releases and their declared Go versions. It looks for a release built with at least the fixed Go version; the next Trivy scan, not this lookup, shows whether the finding cleared. See the [code analyser API](api.md#code-analyser-api) for response fields and limits.

What the runbook has to say is **where**, never a version: nothing in it should name an image or a release. For example: *the
recommendations name the release a third-party image must move to; find where this repository pins that image (a variable in
`eks/env/<environment>/vars.tfvars`, or the image tag of a chart's `values.yaml`) and raise only that pin to that release; if no file
you may use sets it, answer REMOTE and say what supplies it.* The repository map decides which repository that is. When a chart default
lives in one repository and the platform repository overrides it in an environment file, route the workload to the repository that holds
the override, because that is the value that runs.

For OS-package findings in an `own` image, rebuild on a patched base. For images built by others, the task is to update the deployed image or the chart/add-on that supplies it; the platform does not rebuild the upstream image.

## The CVE Remediation Agent

A specialist of the [agent team](agents.md#agents) that answers questions about the register: what is critical, what is fixable, which
applications have a ticket and who owns it, what its tasks are, why an application has no ticket, which fix pull requests are open. It is
**read-only**: its tools read the register, the fix requests and the registries and cannot ask for a fix. When a person clicks Request fix PR
the engine also gives it one task as a directive and it answers with a proposal (see [Fix pull requests](#fix-pull-requests)); it never
opens a pull request itself. The tools are served by the engine itself as an
MCP server on `/mcp/sse` and reached by `strands-agent` through `VULNERABILITY_MCP_URL`:

| Tool | Answers |
| --- | --- |
| `vulnerability_summary` | Counts per severity, freshness and coverage of the scan data, ticket and fix budgets |
| `list_applications` | The applications most important first with owner, CVE counts, ticket, tasks and their pull requests, filtered by severity, class, namespace, ticket state or text (50 at most) |
| `get_application` | One application by its key with its ticket, tasks and every CVE |
| `list_vulnerabilities` | The CVEs most important first, filtered by severity, class, namespace, fixability, ticket state or text (50 at most) |
| `get_vulnerability` | One CVE with every affected image, the tickets of the applications that run it and their fix pull requests |
| `list_fix_requests` | The fix requests (per application and task), newest first, with their status, proposal and pull request links |
| `latest_image_release` | The newest release of an image in its public registry (`newer`, `current` or `unknown`), through the code analyser |
| `latest_tool_release` | The newest releases of a tool a Dockerfile downloads (today `terraform`) with the Go version each is built with, through the code analyser |

The specialist is offered only when vulnerability management is on. Scanner text reaches it as data, and chat stays read-only by policy.

## The Vulnerabilities page

The **Vulnerabilities** entry of the Ask AI sidebar appears when the engine has vulnerability management on. It shows, for the cluster:

- the status line (CVEs, scanned images, when the last scan pass completed, how much of what runs has a report) and a notice when the data
  is stale, only partly covered, or in dry run;
- the Trivy Operator report as three charts: findings by severity, findings by image class, and the images with the most findings;
- the vulnerabilities in two views, switched above the table and remembered per browser. **By application** is the default and the one for
  owners and fixes: one row per application (an image repository, whatever tags it ran with) with its owner, where it runs, its CVEs by
  severity, its ticket (the PBI number, linked) and how many tasks and fix pull requests it has; a row opens to list its **tasks** (what
  each resolves, its work item and state, its pull requests, and a **Request fix PR** button) and then **all its CVEs**, each with its
  package, fixed version and task. **By CVE** is the one for security teams: one row per CVE, most important first, with the ticket of
  every application that runs it, that opens to show every affected image, which makes a flaw that runs in many applications visible.
  Both have the same filters (Critical, High, Fixable, Exposed) and search (application, owner, CVE, package or image);
- **Request fix PR** on a task, after a confirmation. It is offered when fix requests are on, the person may act, the application has
  its ticket and the task has no fix in progress;
- the fix pull requests with their application, task, status, repository and who asked, and the scanned images with their counts.

The page lists the 200 most important CVEs and applications and says so when there are more.

## Read API

See the [vulnerability register API](api.md#vulnerability-register) for engine routes, UI proxy routes, filters, pagination, fix-request permissions and response fields.

An application's `ticket.state` is one of `ticketed`, `ticketing` (opened, ticket not delivered yet), `reopening`, `pending`, `dry_run`,
`deferred_budget`, `below_threshold` (no CVE reaches the ticket severity), `out_of_scope` (outside the ticket namespaces) or `disabled`. A
CVE shows the ticket of each application that runs it. A task's `state` is `open` (To Do), `active` (In Progress) or `done`.

## Turn it on

1. Create the ECR repository `vuln-collector` in the account (the release builds and pushes the image with the others).
2. Enable Trivy Operator in the cluster (it must produce `VulnerabilityReport` objects).
3. Set `vulnerability_manager` on the module: `enabled = true`, `scope.namespaces_include`, `own_registries` and `tickets.owners` (which team
   owns which namespace or repository). It starts in dry run.
4. Look at `GET /v1/vulnerabilities/summary` on the engine: `freshness.coverage` (scanned images out of running images) and
   `tickets.by_state` (per application) show what would open; `GET /v1/vulnerabilities/apps` shows each application with its tasks.
5. Set `dry_run = false` once the list is what you want. The engine must be in `active` mode with Azure DevOps configured for tickets
   to be delivered.
6. To let people ask for fix pull requests, add a code-analyser runbook for the failure family `vulnerability` and cover the workloads in
   the repository map, then set `remediation.enabled = true` (with `remediation.namespaces` and `remediation.editors` as narrow as you
   can). Keep the code analyser in dry run first: the request then ends as `dry_run` with the diff and no pull request.
