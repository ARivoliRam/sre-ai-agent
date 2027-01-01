############### Cluster and shared inputs #################

variable "cluster_name" {
  description = "EKS cluster name. Prefixes the IAM roles, the RDS instance, the queues and the Secrets Manager secret."
  type        = string
}

variable "environment" {
  description = "Environment label shown in the Ask AI header and used by the incident engine."
  type        = string
}

variable "aws_region" {
  description = "Region of the cluster, the queue and the database."
  type        = string
  default     = "us-east-1"
}

variable "tags" {
  description = "Tags for every AWS resource the module creates."
  type        = map(string)
  default     = {}
}

variable "namespace" {
  description = "Namespace the module creates and installs the chart into."
  type        = string
  default     = "sre-agent"
}

variable "vpc_id" {
  description = "VPC of the cluster. Needed when the incident engine is enabled (database security group)."
  type        = string
  default     = ""
}

variable "subnet_ids" {
  description = "Subnets for the incident store's DB subnet group. Needed when the incident engine is enabled."
  type        = list(string)
  default     = []
}

variable "node_security_group_id" {
  description = "Node security group of the cluster: it is allowed to reach PostgreSQL on 5432. Needed when the incident engine is enabled."
  type        = string
  default     = ""
}

variable "sns_notifications_enabled" {
  description = "Let strands-agent publish remediation approval emails to sns_topic_arn. Must be known at plan time, so it is separate from the ARN."
  type        = bool
  default     = false
}

variable "sns_topic_arn" {
  description = "SNS topic for remediation approval emails (strands-agent gets sns:Publish on it). Used when sns_notifications_enabled is true."
  type        = string
  default     = ""
}

variable "grafana_admin_password" {
  description = "Grafana admin password copied into the grafana-mcp credentials Secret. Needed when the Grafana MCP server is enabled."
  type        = string
  default     = ""
  sensitive   = true
}

variable "monitoring_namespace" {
  description = "Namespace of Grafana: the governance dashboard ConfigMap is created there (the Grafana sidecar loads it)."
  type        = string
  default     = "monitoring"
}

variable "registry" {
  description = "Private registry pull secret: Secrets Manager secret (JSON with username and token) copied into an imagePullSecret. Empty secret_path creates none."
  type = object({
    secret_path      = optional(string, "")
    pull_secret_name = optional(string, "sre-agent-registry-auth")
  })
  default = {}
}

variable "observability" {
  description = "In-cluster endpoints the agent uses."
  type = object({
    alertmanager_url = optional(string, "http://kube-prometheus-stack-alertmanager.monitoring.svc.cluster.local:9093")
    otlp_endpoint    = optional(string, "http://opentelemetry-collector.kube-system.svc.cluster.local:4318")
  })
  default = {}
}

variable "entra" {
  description = "Entra ID OIDC login of the Ask AI ingress (ALB authenticate-oidc). The client id and secret come from the Secrets Manager secret oidc_client_secret_path (JSON with clientID and clientSecret)."
  type = object({
    enabled                 = optional(bool, false)
    tenant_id               = optional(string, "")
    oidc_client_secret_path = optional(string, "")
    session_timeout_seconds = optional(number, 3600)
  })
  default = {}
}

############### Components #################

variable "k8sengine" {
  description = "k8sengine pod-health detector. It needs no AWS access."
  type = object({
    enabled                        = optional(bool, false)
    prometheus_url                 = optional(string, "http://kube-prometheus-stack-prometheus.monitoring.svc:9090")
    watch_all_namespaces           = optional(bool, true)
    ignore_label_selector          = optional(string, "sre-agent.io/ignore!=true")
    poll_interval_seconds          = optional(number, 30)
    incident_min_severity          = optional(string, "warning")
    enable_log_context_on_incident = optional(bool, true)
    strands_integration_enabled    = optional(bool, true)
    log_error_scan_enabled         = optional(bool, false)
    log_error_scan_tail_lines      = optional(number, 200)
    log_error_scan_namespaces      = optional(list(string), [])
    log_error_scan_workloads       = optional(list(string), [])
    log_error_warning_patterns     = optional(string, "ERROR,Exception,Traceback,Unhandled exception,Error:")
    log_error_critical_patterns    = optional(string, "FATAL,panic:,OutOfMemoryError,Segmentation fault")
    log_error_exclude_patterns     = optional(string, "")
    incident_rate_limit_per_day    = optional(number, 0)
    crash_loop_grace_seconds       = optional(number, 120)
    pending_grace_seconds          = optional(number, 180)
  })
  default = {}
}

variable "strands_agent" {
  description = "strands-agent (Bedrock analyst, Ask AI UI and ingress). Needs the incident engine in active mode."
  type = object({
    enabled                          = optional(bool, false)
    name                             = optional(string, "sre-root-cause-agent")
    port                             = optional(number, 8080)
    hostname                         = optional(string, "")
    bedrock_region                   = optional(string, "us-east-1")
    bedrock_model_id                 = optional(string, "anthropic.claude-3-haiku-20240307-v1:0")
    bedrock_agent_id                 = optional(string, "")
    bedrock_agent_alias_id           = optional(string, "")
    bedrock_pricing_json             = optional(string, "")
    guardrail_arn                    = optional(string, "")
    additional_guardrail_arns        = optional(list(string), [])
    multi_agent_enabled              = optional(bool, false)
    multi_agent_agents               = optional(map(bool), {})
    prime_model_id                   = optional(string, "")
    incident_manager_model_id        = optional(string, "")
    subagent_model_id                = optional(string, "")
    prime_max_delegations            = optional(number, 3)
    incident_manager_max_delegations = optional(number, 6)
    chat_deadline_seconds            = optional(number, 150)
    analysis_deadline_seconds        = optional(number, 240)
    # Seconds of the deadline kept for the final answer: no tool call or specialist model call starts after it.
    final_answer_reserve_seconds = optional(number, 30)
    # Longest one specialist may work before its run is stopped and the manager goes on without it.
    specialist_max_seconds = optional(number, 90)
    # Bedrock client waits: a connection that goes quiet is abandoned after these and retried, up to max attempts in total.
    bedrock_connect_timeout_seconds = optional(number, 5)
    bedrock_read_timeout_seconds    = optional(number, 45)
    bedrock_max_attempts            = optional(number, 3)
    dynamic_tool_selection_enabled  = optional(bool, false)
    dynamic_tool_top_k              = optional(number, 5)
    max_tool_calls_per_request      = optional(number, 5)
    charts_enabled                  = optional(bool, true)
    kubernetes_summary              = optional(bool, false)
    tracing_enabled                 = optional(bool, false)
    auto_remediate_enabled          = optional(bool, false)
    auto_remediate_patterns         = optional(list(string), ["OOMKilled"])
    # Sign-in addresses allowed to change runbooks on the Ask AI Runbooks page; empty lets every signed-in person who can open the page.
    runbook_editors = optional(list(string), [])
  })
  default = {}
}

variable "incident_engine" {
  description = "Incident engine and its PostgreSQL store and SQS signal queue."
  type = object({
    enabled                  = optional(bool, false)
    mode                     = optional(string, "shadow")
    port                     = optional(number, 8080)
    replicas                 = optional(number, 1)
    ado_project              = optional(string, "")
    ado_resolved_state       = optional(string, "Done")
    ado_reopened_state       = optional(string, "Approved")
    ado_resolution           = optional(string, "Cannot Reproduce")
    db_engine_version        = optional(string, "16")
    db_instance_class        = optional(string, "db.t4g.small")
    db_allocated_storage     = optional(number, 20)
    db_max_allocated_storage = optional(number, 50)
    db_multi_az              = optional(bool, false)
    db_backup_retention_days = optional(number, 7)
    db_deletion_protection   = optional(bool, false)
  })
  default = {}

  validation {
    condition     = contains(["shadow", "active"], var.incident_engine.mode)
    error_message = "incident_engine.mode must be shadow or active."
  }
}

variable "vulnerability_manager" {
  description = <<-EOT
    Vulnerability management on top of Trivy Operator. A collector reports the running images and Trivy's findings to the incident
    engine's register; the engine opens ONE ticket per application (an image repository) and cluster that has a CVE of tickets.min_severity
    or worse: a PBI that holds all CVEs of the application and names its owner, with one child task per remediation action (rebuild on a
    patched base image, upgrade one library, update a third-party image) and the CVEs each task resolves, inside the limits
    below. Needs the incident engine (and, to deliver tickets, an active engine with Azure DevOps). Starts in dry_run: it records what it
    would open and opens nothing. The limits are enforced by the engine and cannot be changed from the UI or the chat.

    scope: namespaces are opted in. An empty namespaces_include reports nothing (and is refused when enabled); patterns are globs and an
    exclude wins. image_classes picks which images count (own, third_party, addon, unknown); register_min_severity is the lowest severity
    whose findings are kept (counts of every severity are always kept).
    tickets: min_severity decides which applications get a ticket; max_new_per_day and max_open cap how many are opened (the rest wait, most
    important first, and show as deferred); namespaces narrows the scope for tickets only; owners maps a namespace or image repository
    glob to the team written on the ticket (the longest matching pattern wins; no match means no owner is named).
    remediation: a person asks for fix pull requests on the Vulnerabilities page (editors limits who; empty lets every signed-in person). The
    engine allows at most max_prs_per_day requests in 24 hours and max_open_prs open or in progress, waits cooldown_days_after_abandon after an
    abandoned pull request, and asks only for workloads in namespaces (empty: all in scope). The code analyser still needs a runbook for the
    failure family vulnerability and a repository map app for the workload, and a person reviews and merges.
    stale_after_seconds: a register not completed for this long stops recoveries, so a silent collector never closes tickets.
    own_registries: registry host globs whose images your pipelines build; addon_namespaces: images that run only there count as add-ons.
  EOT
  type = object({
    enabled = optional(bool, false)
    dry_run = optional(bool, true)
    scope = optional(object({
      namespaces_include    = optional(list(string), [])
      namespaces_exclude    = optional(list(string), [])
      image_classes         = optional(list(string), ["own", "third_party", "addon"])
      register_min_severity = optional(string, "high")
    }), {})
    tickets = optional(object({
      enabled         = optional(bool, true)
      min_severity    = optional(string, "critical")
      max_new_per_day = optional(number, 10)
      max_open        = optional(number, 50)
      namespaces      = optional(list(string), [])
      owners          = optional(map(string), {})
    }), {})
    remediation = optional(object({
      enabled                     = optional(bool, false)
      max_prs_per_day             = optional(number, 3)
      max_open_prs                = optional(number, 3)
      cooldown_days_after_abandon = optional(number, 7)
      namespaces                  = optional(list(string), [])
      editors                     = optional(list(string), [])
    }), {})
    stale_after_seconds   = optional(number, 3600)
    scan_interval_seconds = optional(number, 600)
    own_registries        = optional(list(string), [])
    addon_namespaces      = optional(list(string), ["kube-system"])
  })
  default = {}

  validation {
    condition     = !var.vulnerability_manager.enabled || length(var.vulnerability_manager.scope.namespaces_include) > 0
    error_message = "vulnerability_manager.scope.namespaces_include must name at least one namespace when it is enabled: namespaces are opted in."
  }

  validation {
    condition = alltrue([
      contains(["unknown", "low", "medium", "high", "critical"], var.vulnerability_manager.scope.register_min_severity),
      contains(["unknown", "low", "medium", "high", "critical"], var.vulnerability_manager.tickets.min_severity),
    ])
    error_message = "vulnerability_manager severities must be one of unknown, low, medium, high, critical."
  }

  validation {
    condition     = alltrue([for c in var.vulnerability_manager.scope.image_classes : contains(["own", "third_party", "addon", "unknown"], c)])
    error_message = "vulnerability_manager.scope.image_classes may only contain own, third_party, addon and unknown."
  }

  validation {
    condition = alltrue([
      var.vulnerability_manager.tickets.max_new_per_day >= 0,
      var.vulnerability_manager.tickets.max_open >= 0,
      var.vulnerability_manager.remediation.max_prs_per_day >= 0,
      var.vulnerability_manager.remediation.max_open_prs >= 0,
      var.vulnerability_manager.remediation.cooldown_days_after_abandon >= 0,
      var.vulnerability_manager.stale_after_seconds >= 0,
      var.vulnerability_manager.scan_interval_seconds >= 60,
    ])
    error_message = "vulnerability_manager ticket limits must not be negative and scan_interval_seconds must be at least 60."
  }
}

variable "code_analyser" {
  description = <<-EOT
    Code analyser: opens a pull request that fixes the cause of an incident in code, for a person to review and merge. Needs the incident
    engine in active mode. GitHub uses github.existing_secret and required OpenShell. Azure DevOps needs mcp.azure_devops.org, and a PAT with Code (read and write) on the repository kept in Secrets Manager apart
    from the work item PAT (a JSON secret; pat_secret_key names the key). dry_run (default) puts the diff on the ticket without pushing.
    use_mcp opens the pull request through a second Azure DevOps MCP server (repositories domain, reachable by the analyser only)
    instead of REST. What it may change (paths, bounds, instructions) is its runbooks, kept in the incident engine's database and edited on
    the Ask AI Runbooks page; with no matching runbook nothing is changed.

    pr_review turns on the automatic review of pull requests: Renovate's (the repositories of the renovate input) and the ones the analyser opens
    itself, incident fixes and version updates (the repositories of the repository map); kinds limits it to renovate or sre-agent. Once the
    build validation has settled, the analyser posts one closed comment per pull request and commit: for a dependency update the packages and
    versions, for an incident fix the incident, the root causes its analysis reported and the diff, and for both the checks and what to look at.
    It reads no release notes and never votes. It is off by default and, when on, starts in dry_run (it only records what it would post,
    GET /v1/reviews on the analyser). The comment is posted as the identity of the PAT, so use a service account PAT with Code (read and
    write) and, to show which commit a build tested, Build (read).

    pr_merge makes the analyser complete the pull requests a person approved (kinds as for pr_review), polling every poll_seconds (default 600).
    It completes one only when a person other than its author approved it, nobody rejected it, Azure DevOps says it merges cleanly, its policies
    and builds passed and nobody set auto-complete; it names the commit it checked and never bypasses branch policy. When the target branch
    moved and an approved pull request conflicts, and resolve_conflicts is true, it merges the target into the pull request branch (a normal
    push), lets a model choose how to resolve each conflict hunk (only lines that exist on one of the two sides; lock files, pipelines and keys
    are never touched) and then waits until a person resolves the thread that asks them to confirm the merge commit. merge_strategy must be one the
    target branch policy allows. It is off by default and, when on, starts in dry_run (it records what it would do, GET /v1/merges on the
    analyser). The PAT's identity needs Code (read and write) and permission to complete pull requests (a branch policy that does not block it).
  EOT
  type = object({
    enabled        = optional(bool, false)
    port           = optional(number, 8080)
    ado_project    = optional(string, "")
    ado_repository = optional(string, "")
    provider       = optional(string, "ado")
    github = optional(object({
      owner           = optional(string, "")
      repository      = optional(string, "")
      existing_secret = optional(string, "")
    }), {})
    local_llm = optional(object({
      enabled  = optional(bool, false)
      base_url = optional(string, "")
      model_id = optional(string, "")
    }), {})
    pat_secret_path  = optional(string, "")
    pat_secret_key   = optional(string, "token")
    target_branch    = optional(string, "master")
    branch_prefix    = optional(string, "sre-agent/")
    dry_run          = optional(bool, true)
    max_open_prs     = optional(number, 3)
    reviewer_ids     = optional(list(string), [])
    bedrock_model_id = optional(string, "")
    use_mcp          = optional(bool, false)
    pr_review = optional(object({
      enabled                = optional(bool, false)
      dry_run                = optional(bool, true)
      kinds                  = optional(list(string), ["renovate", "sre-agent"])
      poll_seconds           = optional(number, 120)
      min_wait_seconds       = optional(number, 180)
      settle_timeout_seconds = optional(number, 1800)
      max_per_hour           = optional(number, 6)
    }), {})
    pr_merge = optional(object({
      enabled              = optional(bool, false)
      dry_run              = optional(bool, true)
      kinds                = optional(list(string), ["renovate", "sre-agent"])
      poll_seconds         = optional(number, 600)
      max_per_hour         = optional(number, 4)
      merge_strategy       = optional(string, "squash")
      delete_source_branch = optional(bool, true)
      resolve_conflicts    = optional(bool, true)
    }), {})
    # Runs the clone and the checks of a change in an OpenShell sandbox instead of in the analyser pod. The gateway is deployed separately
    # (OpenShell Helm chart); endpoint is its gRPC address (host:port). providers name OpenShell providers that hold the Azure DevOps credential,
    # so the sandbox never sees the PAT. If the sandbox fails the analyser falls back to its local checkout. codeql_image is a sandbox image with the
    # CodeQL bundle (src/code-analyser/sandbox/Dockerfile.codeql): it switches on the codeql_scan tool.
    openshell = optional(object({
      required     = optional(bool, false)
      enabled      = optional(bool, false)
      endpoint     = optional(string, "")
      workspace    = optional(string, "default")
      image        = optional(string, "")
      codeql_image = optional(string, "")
      providers    = optional(list(string), [])
      tls_secret   = optional(string, "")
    }), {})
  })
  default = {}

  validation {
    condition = contains(["ado", "github"], var.code_analyser.provider) && (var.code_analyser.provider != "github" || (
      var.code_analyser.github.owner != "" && var.code_analyser.github.repository != "" && var.code_analyser.github.existing_secret != "" &&
      var.code_analyser.openshell.required && var.code_analyser.openshell.enabled && !var.code_analyser.use_mcp &&
      !var.code_analyser.pr_review.enabled && !var.code_analyser.pr_merge.enabled
    ))
    error_message = "Select ado or github. GitHub requires an owner, repository, existing Secret and required OpenShell without ADO MCP, auto review or merge."
  }

  validation {
    condition     = alltrue([for kind in var.code_analyser.pr_review.kinds : contains(["renovate", "sre-agent"], kind)])
    error_message = "code_analyser.pr_review.kinds may only contain renovate and sre-agent."
  }

  validation {
    condition     = alltrue([for kind in var.code_analyser.pr_merge.kinds : contains(["renovate", "sre-agent"], kind)])
    error_message = "code_analyser.pr_merge.kinds may only contain renovate and sre-agent."
  }

  validation {
    condition     = contains(["squash", "noFastForward", "rebase", "rebaseMerge"], var.code_analyser.pr_merge.merge_strategy)
    error_message = "code_analyser.pr_merge.merge_strategy must be squash, noFastForward, rebase or rebaseMerge."
  }
}

variable "renovate" {
  description = <<-EOT
    Renovate: the self-hosted dependency update bot (a CronJob) for the repositories listed here, which live in the Azure DevOps project
    ado_project (default: the code analyser's project) of mcp.azure_devops.org. One central configuration, no file in the repositories;
    it opens one pull request per update on a renovate/ branch (unless the repository's own renovate.json groups them), labelled dependencies
    and major, minor, patch, digest or pin, and never merges. schedule (cron, UTC) defaults to every 30 minutes. dry_run (default) only
    logs what it would propose, so nothing is opened until it is switched off. The PAT (a JSON secret in
    Secrets Manager; pat_secret_key names the key, default: the code analyser's secret and key) needs Code (read and write) on those
    repositories and nothing else. The Code Analyser Agent reports on the bot and its pull requests; repositories also have to be in the
    repository map for the agent to work on them. The agent also reads the job in the cluster (runs, next run, last log) through a Role
    limited to this namespace. allow_trigger (default false) adds the one verb that lets it start a single run from the CronJob when a
    person asks for it; leave it false unless you want that. nuget_feed (url and a JSON secret in Secrets Manager with username_key and
    password_key, read access only) makes Renovate look NuGet packages up in that private feed instead of nuget.org, so it only proposes
    versions the build can restore; the credentials only ever go to that URL. package_rules is a list of Renovate packageRules appended to
    the central configuration, for example allowedVersions to hold a package family below a major its project cannot use yet.
  EOT
  type = object({
    enabled             = optional(bool, false)
    ado_project         = optional(string, "")
    repositories        = optional(list(string), [])
    schedule            = optional(string, "*/30 * * * *")
    dry_run             = optional(bool, true)
    allow_trigger       = optional(bool, false)
    pat_secret_path     = optional(string, "")
    pat_secret_key      = optional(string, "")
    branch_prefix       = optional(string, "renovate/")
    pr_concurrent_limit = optional(number, 5)
    pr_hourly_limit     = optional(number, 2)
    package_rules       = optional(any, [])
    nuget_feed = optional(object({
      url          = optional(string, "")
      secret_path  = optional(string, "")
      username_key = optional(string, "username")
      password_key = optional(string, "password")
    }), {})
  })
  default = {}

  validation {
    condition     = !var.renovate.enabled || length(var.renovate.repositories) > 0
    error_message = "renovate.repositories needs at least one repository when renovate.enabled is true."
  }
}

variable "terraform_registry" {
  description = <<-EOT
    A private Terraform module registry (for example JFrog) whose newest module versions Renovate and the Code Analyser Agent look up:
    its host and a JSON secret in Secrets Manager (token_secret_key names the key) that holds a read-only bearer token. The token only
    ever goes to that host. Empty looks up the public registry only; the newest version of a private module is then reported unknown.
  EOT
  type = object({
    host              = optional(string, "")
    token_secret_path = optional(string, "")
    token_secret_key  = optional(string, "token")
  })
  default = {}
}

variable "mcp" {
  description = "MCP servers strands-agent calls. They only run together with strands-agent."
  type = object({
    headless = optional(bool, false)
    grafana = optional(object({
      enabled       = optional(bool, false)
      image         = optional(string, "grafana/mcp-grafana:2.7.0@sha256:e01df3c489fd9efcc93c768b0bcc6db7d4884e2b814bd64a7c61f97f8249d67b")
      grafana_url   = optional(string, "http://kube-prometheus-stack-grafana.monitoring.svc.cluster.local")
      enabled_tools = optional(string, "search,dashboard,datasource,prometheus,alerting")
    }), {})
    kubernetes = optional(object({
      enabled                  = optional(bool, false)
      image                    = optional(string, "ghcr.io/containers/kubernetes-mcp-server:v0.2.0@sha256:5df586e2c7ced2a3125f6e78923388d80b69de0a2ad1470325b05318f12725bd")
      toolsets                 = optional(string, "core")
      read_only                = optional(bool, true)
      write_namespaces         = optional(list(string), [])
      write_namespace_patterns = optional(list(string), ["oom-*"])
    }), {})
    prometheus = optional(object({
      enabled        = optional(bool, false)
      image          = optional(string, "ghcr.io/tjhop/prometheus-mcp-server:v0.18.0@sha256:f36084c0b510b8cfb43e03cdaaa83011f3618884b37a4ffe89a46f6241ada0fc")
      prometheus_url = optional(string, "http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090")
      enabled_tools  = optional(string, "build_info,config,flags,healthy,ready,list_alerts,list_rules,list_targets,alertmanagers,label_names,label_values,metric_metadata,targets_metadata,series,query,range_query,exemplar_query,runtime_info,tsdb_stats,wal_replay_status,docs_list,docs_read,docs_search")
    }), {})
    azure_devops = optional(object({
      enabled         = optional(bool, false)
      image           = optional(string, "000000000000.dkr.ecr.us-east-1.amazonaws.com/azure-devops-mcp:unset@sha256:0000000000000000000000000000000000000000000000000000000000000000")
      org             = optional(string, "")
      domains         = optional(string, "core")
      pat_secret_path = optional(string, "")
      pat_secret_key  = optional(string, "token")
    }), {})
    eks_hosted = optional(object({
      enabled             = optional(bool, false)
      endpoint            = optional(string, "")
      iam_policy_arn      = optional(string, "arn:aws:iam::aws:policy/AmazonEKSMCPReadOnlyAccess")
      manage_access_entry = optional(bool, true)
      access_policy_arn   = optional(string, "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy")
    }), {})
  })
  default = {}
}

variable "k9s_terminal" {
  description = "Browser k9s behind the Ask AI login. Needs strands-agent with its ingress, Entra login, a digest-pinned image and the ALB ARN."
  type = object({
    enabled         = optional(bool, false)
    image           = optional(string, "")
    alb_arn         = optional(string, "")
    session_seconds = optional(number, 3600)
  })
  default = {}
}

############### Chart #################

variable "image_tag" {
  description = "Tag of the first-party images. Empty uses the chart appVersion (the images released together with the chart); set it only to trial a dev build."
  type        = string
  default     = ""
}

variable "image_registry" {
  description = "Registry holding the first-party images. Empty derives the account's ECR registry in aws_region."
  type        = string
  default     = ""
}

variable "chart_extra_values" {
  description = "Chart values merged over the ones the module computes, for example { \"incident-engine\" = { policy = {...} } } to replace the engine policy."
  type        = any
  default     = {}
}

variable "openshell_gateway" {
  description = "Deploys the OpenShell gateway and the Agent Sandbox controller it needs, so the code analyser can run its clone and checks in a sandbox (code_analyser.openshell points the analyser at it). Needs network_policy_enforced (the platform runs the VPC CNI network policy agent), a node kernel with Landlock ABI 3 (files/openshell/landlock-probe.yaml) and the chart and images mirrored by files/openshell/mirror.sh. See docs/openshell.md."
  type = object({
    enabled                        = optional(bool, false)
    network_policy_enforced        = optional(bool, false)
    chart_repository               = optional(string, "")
    chart_version                  = optional(string, "0.1.10")
    image_registry                 = optional(string, "quay.io")
    agent_sandbox_controller_image = optional(string, "registry.k8s.io/agent-sandbox/agent-sandbox-controller:v1.0.12")
  })
  default = {}

  validation {
    condition     = !var.openshell_gateway.enabled || trimspace(var.openshell_gateway.chart_repository) != ""
    error_message = "Set openshell_gateway.chart_repository to the OCI repository used by mirror.sh when enabling the gateway."
  }
}

variable "local_moto" {
  description = "Use the dedicated local-moto root with Moto endpoints, one shadow engine and volatile incident storage."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = !var.local_moto || data.aws_caller_identity.current.account_id == "123456789012"
    error_message = "Use the Moto provider configuration in examples/local-moto and the default emulator account."
  }

  validation {
    condition = !var.local_moto || (
      var.environment == "local" && var.k8sengine.enabled && !var.k8sengine.strands_integration_enabled &&
      var.incident_engine.enabled && var.incident_engine.mode == "shadow" && var.incident_engine.replicas == 1 &&
      !var.strands_agent.enabled && !var.code_analyser.enabled && !var.openshell_gateway.enabled &&
      !var.entra.enabled && !var.renovate.enabled && !var.vulnerability_manager.enabled &&
      !var.k9s_terminal.enabled && var.registry.secret_path == "" && var.image_registry != ""
    )
    error_message = "local_moto requires the local polling and single shadow engine profile in examples/local-moto."
  }
}
