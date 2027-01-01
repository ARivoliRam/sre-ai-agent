############### sre-agent Helm chart #################
# Installs the sre-agent chart: k8sengine, incident-engine, strands-agent, the MCP servers and the k9s terminal. This module keeps
# everything AWS-side and every Secret that holds real data; the chart only references those by name. The contract (IAM actions,
# Secret keys, service account names) is the chart README, section "Prerequisites".

locals {
  chart_values = {
    global = {
      clusterName = var.cluster_name
      environment = var.environment
      image = {
        registry = local.image_registry
        tag      = var.image_tag
      }
      imagePullSecrets = var.registry.secret_path != "" ? [kubernetes_secret_v1.sre_agent_registry[0].metadata[0].name] : []

      strands = {
        enabled = local.strands_agent_enabled
        port    = var.strands_agent.port
      }
      incidentEngine = {
        enabled = local.incident_engine_enabled
        port    = var.incident_engine.port
        mode    = var.incident_engine.mode
      }
      codeAnalyser = {
        githubRepository = var.code_analyser.provider == "github" ? var.code_analyser.github.repository : ""
        enabled          = local.code_analyser_enabled
        port             = var.code_analyser.port
      }
      renovate = {
        enabled      = local.renovate_enabled
        repositories = var.renovate.repositories
        schedule     = var.renovate.schedule
        dryRun       = var.renovate.dry_run
        branchPrefix = var.renovate.branch_prefix
        allowTrigger = var.renovate.allow_trigger
      }
      k9sTerminal = {
        enabled = var.k9s_terminal.enabled
      }
      vulnerability = {
        enabled = local.vulnerability_enabled
        dryRun  = var.vulnerability_manager.dry_run
        scope = {
          namespacesInclude   = var.vulnerability_manager.scope.namespaces_include
          namespacesExclude   = var.vulnerability_manager.scope.namespaces_exclude
          imageClasses        = var.vulnerability_manager.scope.image_classes
          registerMinSeverity = var.vulnerability_manager.scope.register_min_severity
        }
        tickets = {
          enabled      = var.vulnerability_manager.tickets.enabled
          minSeverity  = var.vulnerability_manager.tickets.min_severity
          maxNewPerDay = var.vulnerability_manager.tickets.max_new_per_day
          maxOpen      = var.vulnerability_manager.tickets.max_open
          namespaces   = var.vulnerability_manager.tickets.namespaces
          owners       = var.vulnerability_manager.tickets.owners
        }
        remediation = {
          enabled                  = var.vulnerability_manager.remediation.enabled
          maxPrsPerDay             = var.vulnerability_manager.remediation.max_prs_per_day
          maxOpenPrs               = var.vulnerability_manager.remediation.max_open_prs
          cooldownDaysAfterAbandon = var.vulnerability_manager.remediation.cooldown_days_after_abandon
          namespaces               = var.vulnerability_manager.remediation.namespaces
          editors                  = var.vulnerability_manager.remediation.editors
        }
        staleAfterSeconds = var.vulnerability_manager.stale_after_seconds
      }
      mcp = {
        headless        = var.mcp.headless
        grafana         = { enabled = local.grafana_mcp_enabled }
        kubernetes      = { enabled = local.kubernetes_mcp_enabled }
        prometheus      = { enabled = local.prometheus_mcp_enabled }
        azureDevops     = { enabled = local.azure_devops_mcp_enabled }
        azureDevopsCode = { enabled = local.code_analyser_mcp_enabled }
        eksHosted = {
          enabled  = local.eks_hosted_enabled
          endpoint = local.eks_hosted_enabled ? local.eks_hosted_endpoint : ""
        }
      }
    }

    # The governance dashboard is shipped by the chart into the Grafana namespace.
    grafanaDashboard = {
      enabled   = local.strands_agent_enabled
      namespace = var.monitoring_namespace
    }

    "grafana-mcp" = {
      image        = { ref = var.mcp.grafana.image }
      grafanaUrl   = var.mcp.grafana.grafana_url
      enabledTools = var.mcp.grafana.enabled_tools
      credentials = {
        existingSecret = local.grafana_mcp_enabled ? kubernetes_secret_v1.grafana_mcp_credentials[0].metadata[0].name : ""
      }
    }

    "kubernetes-mcp" = {
      image    = { ref = var.mcp.kubernetes.image }
      toolsets = var.mcp.kubernetes.toolsets
      readOnly = var.mcp.kubernetes.read_only
      rbac = {
        writeNamespaces = var.mcp.kubernetes.write_namespaces
      }
    }

    "prometheus-mcp" = {
      image         = { ref = var.mcp.prometheus.image }
      prometheusUrl = var.mcp.prometheus.prometheus_url
      enabledTools  = var.mcp.prometheus.enabled_tools
    }

    "azure-devops-mcp" = {
      image        = { ref = var.mcp.azure_devops.image }
      organization = var.mcp.azure_devops.org
      domains      = var.mcp.azure_devops.domains
      credentials = {
        existingSecret = local.azure_devops_mcp_enabled ? kubernetes_secret_v1.azure_devops_mcp_credentials[0].metadata[0].name : ""
      }
    }

    # Second instance of the same image: repositories domain, its own PAT, reachable by the analyser only.
    "azure-devops-mcp-code" = {
      image        = { ref = var.mcp.azure_devops.image }
      organization = var.mcp.azure_devops.org
      domains      = "core,repositories"
      networkPolicy = {
        allowFromApp = "code-analyser"
      }
      credentials = {
        existingSecret = local.code_analyser_mcp_enabled ? kubernetes_secret_v1.azure_devops_mcp_code_credentials[0].metadata[0].name : ""
      }
    }

    "code-analyser" = {
      config = {
        provider = var.code_analyser.provider
        github = {
          owner          = var.code_analyser.github.owner
          repository     = var.code_analyser.github.repository
          existingSecret = var.code_analyser.github.existing_secret
        }
        localLLM = {
          enabled = var.code_analyser.local_llm.enabled
          baseUrl = var.code_analyser.local_llm.base_url
          modelId = var.code_analyser.local_llm.model_id
        }
        awsRegion = var.strands_agent.bedrock_region
        bedrock = {
          modelId = var.code_analyser.bedrock_model_id != "" ? var.code_analyser.bedrock_model_id : var.strands_agent.bedrock_model_id
        }
        ado = {
          organization   = var.mcp.azure_devops.org
          project        = var.code_analyser.ado_project
          repository     = var.code_analyser.ado_repository
          existingSecret = local.code_analyser_ado_enabled ? kubernetes_secret_v1.code_analyser_ado[0].metadata[0].name : ""
        }
        targetBranch = var.code_analyser.target_branch
        nuget = {
          url            = local.code_analyser_enabled && local.renovate_nuget_enabled ? var.renovate.nuget_feed.url : ""
          existingSecret = local.code_analyser_enabled && local.renovate_nuget_enabled ? kubernetes_secret_v1.renovate_nuget[0].metadata[0].name : ""
        }
        branchPrefix = var.code_analyser.branch_prefix
        dryRun       = var.code_analyser.dry_run
        maxOpenPrs   = var.code_analyser.max_open_prs
        reviewerIds  = var.code_analyser.reviewer_ids
        prReview = {
          enabled              = var.code_analyser.pr_review.enabled
          dryRun               = var.code_analyser.pr_review.dry_run
          kinds                = var.code_analyser.pr_review.kinds
          pollSeconds          = var.code_analyser.pr_review.poll_seconds
          minWaitSeconds       = var.code_analyser.pr_review.min_wait_seconds
          settleTimeoutSeconds = var.code_analyser.pr_review.settle_timeout_seconds
          maxPerHour           = var.code_analyser.pr_review.max_per_hour
        }
        prMerge = {
          enabled            = var.code_analyser.pr_merge.enabled
          dryRun             = var.code_analyser.pr_merge.dry_run
          kinds              = var.code_analyser.pr_merge.kinds
          pollSeconds        = var.code_analyser.pr_merge.poll_seconds
          maxPerHour         = var.code_analyser.pr_merge.max_per_hour
          mergeStrategy      = var.code_analyser.pr_merge.merge_strategy
          deleteSourceBranch = var.code_analyser.pr_merge.delete_source_branch
          resolveConflicts   = var.code_analyser.pr_merge.resolve_conflicts
        }
        openshell = {
          required    = var.code_analyser.openshell.required
          enabled     = var.code_analyser.openshell.enabled
          endpoint    = var.code_analyser.openshell.endpoint
          workspace   = var.code_analyser.openshell.workspace
          image       = var.code_analyser.openshell.image
          codeqlImage = var.code_analyser.openshell.codeql_image
          providers   = var.code_analyser.openshell.providers
          tlsSecret   = var.code_analyser.openshell.tls_secret
        }
        registry = {
          host           = var.terraform_registry.host
          existingSecret = local.terraform_registry_token_enabled ? kubernetes_secret_v1.terraform_registry_token[0].metadata[0].name : ""
        }
      }
    }

    "renovate" = {
      config = {
        organization   = var.mcp.azure_devops.org
        project        = local.renovate_project
        existingSecret = local.renovate_enabled ? kubernetes_secret_v1.renovate[0].metadata[0].name : ""
        registry = {
          host           = var.terraform_registry.host
          existingSecret = local.terraform_registry_token_enabled ? kubernetes_secret_v1.terraform_registry_token[0].metadata[0].name : ""
        }
        prConcurrentLimit = var.renovate.pr_concurrent_limit
        prHourlyLimit     = var.renovate.pr_hourly_limit
        packageRules      = var.renovate.package_rules
        nuget = {
          url            = local.renovate_nuget_enabled ? var.renovate.nuget_feed.url : ""
          existingSecret = local.renovate_nuget_enabled ? kubernetes_secret_v1.renovate_nuget[0].metadata[0].name : ""
        }
      }
    }

    "vuln-collector" = {
      config = {
        scanIntervalSeconds = var.vulnerability_manager.scan_interval_seconds
        ownRegistries       = var.vulnerability_manager.own_registries
        addonNamespaces     = var.vulnerability_manager.addon_namespaces
      }
    }

    "k9s-terminal" = {
      image          = { ref = var.k9s_terminal.image }
      sessionSeconds = var.k9s_terminal.session_seconds
      albArn         = var.k9s_terminal.alb_arn
      oidc = {
        issuer           = local.entra_issuer
        clientSecretName = local.entra_secret_name
      }
    }

    k8sengine = {
      enabled = local.k8sengine_enabled
      config = {
        prometheusUrl              = var.k8sengine.prometheus_url
        watchAllNamespaces         = var.k8sengine.watch_all_namespaces
        ignoreLabelSelector        = var.k8sengine.ignore_label_selector
        pollIntervalSeconds        = var.k8sengine.poll_interval_seconds
        incidentMinSeverity        = var.k8sengine.incident_min_severity
        enableLogContextOnIncident = var.k8sengine.enable_log_context_on_incident
        strandsIntegrationEnabled  = var.k8sengine.strands_integration_enabled
        logErrorScanEnabled        = var.k8sengine.log_error_scan_enabled
        logErrorScanTailLines      = var.k8sengine.log_error_scan_tail_lines
        logErrorScanNamespaces     = var.k8sengine.log_error_scan_namespaces
        logErrorScanWorkloads      = var.k8sengine.log_error_scan_workloads
        logErrorWarningPatterns    = var.k8sengine.log_error_warning_patterns
        logErrorCriticalPatterns   = var.k8sengine.log_error_critical_patterns
        logErrorExcludePatterns    = var.k8sengine.log_error_exclude_patterns
        incidentRateLimitPerDay    = var.k8sengine.incident_rate_limit_per_day
        crashLoopGraceSeconds      = var.k8sengine.crash_loop_grace_seconds
        pendingGraceSeconds        = var.k8sengine.pending_grace_seconds
      }
    }

    "incident-engine" = {
      replicaCount = var.incident_engine.replicas
      config = {
        awsRegion     = var.aws_region
        localInMemory = var.local_moto
        signalQueueUrl = local.incident_engine_enabled ? (
          var.local_moto ? "http://moto.aws-emulator.svc.cluster.local:4566/${data.aws_caller_identity.current.account_id}/${aws_sqs_queue.incident_signals[0].name}" : aws_sqs_queue.incident_signals[0].url
        ) : ""
        database = {
          host           = local.incident_store_enabled ? aws_db_instance.incident_store[0].address : ""
          port           = local.incident_store_enabled ? aws_db_instance.incident_store[0].port : 5432
          name           = local.incident_store_enabled ? aws_db_instance.incident_store[0].db_name : ""
          existingSecret = local.incident_store_enabled ? kubernetes_secret_v1.incident_engine_db[0].metadata[0].name : ""
        }
        strandsDatabaseSecret = local.strands_db_enabled ? kubernetes_secret_v1.strands_agent_db[0].metadata[0].name : ""
        runbookTokenSecret    = local.runbook_api_enabled ? kubernetes_secret_v1.runbook_api[0].metadata[0].name : ""
        ado = {
          organization  = var.mcp.azure_devops.org
          project       = var.incident_engine.ado_project
          resolvedState = var.incident_engine.ado_resolved_state
          reopenedState = var.incident_engine.ado_reopened_state
          resolution    = var.incident_engine.ado_resolution
          # Secret with the raw PAT; empty keeps ticket delivery off.
          existingSecret = local.incident_engine_ado_enabled ? kubernetes_secret_v1.incident_engine_ado[0].metadata[0].name : ""
        }
      }
    }

    "strands-agent" = {
      agent = {
        name = var.strands_agent.name
        bedrock = {
          region       = var.strands_agent.bedrock_region
          modelId      = var.strands_agent.bedrock_model_id
          agentId      = var.strands_agent.bedrock_agent_id
          agentAliasId = var.strands_agent.bedrock_agent_alias_id
          pricingJson  = var.strands_agent.bedrock_pricing_json
        }
        multiAgent = {
          enabled                       = var.strands_agent.multi_agent_enabled
          agents                        = var.strands_agent.multi_agent_agents
          primeModelId                  = var.strands_agent.prime_model_id
          incidentManagerModelId        = var.strands_agent.incident_manager_model_id
          subagentModelId               = var.strands_agent.subagent_model_id
          primeMaxDelegations           = var.strands_agent.prime_max_delegations
          incidentManagerMaxDelegations = var.strands_agent.incident_manager_max_delegations
        }
        chatDeadlineSeconds     = var.strands_agent.chat_deadline_seconds
        analysisDeadlineSeconds = var.strands_agent.analysis_deadline_seconds
        timeBudget = {
          finalAnswerReserveSeconds = var.strands_agent.final_answer_reserve_seconds
          specialistMaxSeconds      = var.strands_agent.specialist_max_seconds
        }
        bedrockClient = {
          connectTimeoutSeconds = var.strands_agent.bedrock_connect_timeout_seconds
          readTimeoutSeconds    = var.strands_agent.bedrock_read_timeout_seconds
          maxAttempts           = var.strands_agent.bedrock_max_attempts
        }
        dynamicToolSelection = {
          enabled = var.strands_agent.dynamic_tool_selection_enabled
          topK    = var.strands_agent.dynamic_tool_top_k
        }
        maxToolCallsPerRequest = var.strands_agent.max_tool_calls_per_request
        chartsEnabled          = var.strands_agent.charts_enabled
      }
      remediation = {
        snsTopicArn       = var.sns_notifications_enabled ? var.sns_topic_arn : ""
        namespaces        = var.mcp.kubernetes.write_namespaces
        namespacePatterns = var.mcp.kubernetes.write_namespace_patterns
        autoRemediate = {
          enabled  = var.strands_agent.auto_remediate_enabled
          patterns = var.strands_agent.auto_remediate_patterns
        }
      }
      observability = {
        kubernetesSummary = var.strands_agent.kubernetes_summary
        prometheusUrl     = var.mcp.prometheus.prometheus_url
        alertmanagerUrl   = var.observability.alertmanager_url
        otlpEndpoint      = var.observability.otlp_endpoint
        tracingEnabled    = var.strands_agent.tracing_enabled
      }
      database = {
        host           = local.strands_db_enabled ? aws_db_instance.incident_store[0].address : ""
        port           = local.strands_db_enabled ? aws_db_instance.incident_store[0].port : 5432
        name           = local.strands_db_enabled ? aws_db_instance.incident_store[0].db_name : ""
        existingSecret = local.strands_db_enabled ? kubernetes_secret_v1.strands_agent_db[0].metadata[0].name : ""
      }
      runbooks = {
        tokenSecret = local.runbook_api_enabled ? kubernetes_secret_v1.runbook_api[0].metadata[0].name : ""
        editors     = var.strands_agent.runbook_editors
      }
      ingress = {
        enabled  = var.strands_agent.hostname != ""
        hostname = var.strands_agent.hostname
        annotations = local.entra_enabled ? merge(local.entra_ingress_auth_annotations, {
          "alb.ingress.kubernetes.io/auth-idp-oidc" = local.entra_idp_oidc
        }) : {}
      }
    }
  }
}

resource "helm_release" "sre_agent" {
  count = local.sre_agent_enabled ? 1 : 0

  name             = "sre-agent"
  namespace        = var.namespace
  create_namespace = false

  # The chart ships inside this module, so the module version is the chart version.
  chart = "${path.module}/chart"

  # Later documents win: chart_extra_values overrides anything above (for example incident-engine.policy).
  values = [yamlencode(local.chart_values), yamlencode(var.chart_extra_values)]

  # Adopts live objects of the same name that exist outside the release, without Helm ownership annotations (it only matters
  # on the first install of a component).
  take_ownership  = !var.local_moto
  cleanup_on_fail = true
  wait            = true
  timeout         = 600

  depends_on = [
    kubernetes_namespace_v1.sre_agent,
    aws_iam_role_policy.incident_engine_sqs,
    aws_eks_pod_identity_association.k8sengine,
    aws_eks_pod_identity_association.strands_agent,
    aws_eks_pod_identity_association.incident_engine,
    aws_iam_role_policy_attachment.strands_agent_eks_mcp,
    aws_eks_access_policy_association.strands_agent_eks_mcp,
    aws_vpc_security_group_ingress_rule.incident_store_from_nodes,
    kubernetes_secret_v1.entra_id_oidc_strands,
    kubernetes_role_binding_v1.entra_id_lbc_read_strands_secret,
  ]

  lifecycle {
    precondition {
      condition     = !local.strands_agent_enabled || local.incident_engine_active
      error_message = "strands-agent no longer keeps its own incident store: it reads incidents from the incident engine and keeps chat history in the engine's PostgreSQL. Enable the engine in active mode (incident_engine.enabled = true, incident_engine.mode = \"active\") first."
    }
    precondition {
      condition     = !local.eks_hosted_enabled || var.strands_agent.multi_agent_enabled
      error_message = "mcp.eks_hosted only serves the multi-agent team: set strands_agent.multi_agent_enabled = true."
    }
    precondition {
      condition     = !var.k9s_terminal.enabled || (local.strands_agent_enabled && local.entra_enabled && var.strands_agent.hostname != "")
      error_message = "k9s requires the Ask AI hostname and configured Entra ALB authentication."
    }
    precondition {
      condition     = !var.k9s_terminal.enabled || (var.k9s_terminal.image != "" && var.k9s_terminal.alb_arn != "")
      error_message = "Set a digest-pinned k9s terminal image and the actual Ask AI ALB ARN before enabling k9s."
    }
    precondition {
      condition     = !var.k9s_terminal.enabled || var.k9s_terminal.session_seconds <= var.entra.session_timeout_seconds
      error_message = "Terminal sessions must not exceed the Ask AI login session timeout."
    }
  }
}
