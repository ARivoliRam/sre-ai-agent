data "aws_caller_identity" "current" {}

locals {
  k8sengine_enabled     = var.k8sengine.enabled
  strands_agent_enabled = var.strands_agent.enabled
  sre_agent_enabled     = local.k8sengine_enabled || local.strands_agent_enabled

  # The MCP servers only make sense next to strands-agent.
  grafana_mcp_enabled      = var.mcp.grafana.enabled && local.strands_agent_enabled
  kubernetes_mcp_enabled   = var.mcp.kubernetes.enabled && local.strands_agent_enabled
  prometheus_mcp_enabled   = var.mcp.prometheus.enabled && local.strands_agent_enabled
  azure_devops_mcp_enabled = var.mcp.azure_devops.enabled && local.strands_agent_enabled && var.mcp.azure_devops.pat_secret_path != ""

  # The AWS-hosted Amazon EKS MCP server replaces kubernetes-mcp for Kubernetes investigations (multi-agent mode only).
  eks_hosted_enabled  = var.mcp.eks_hosted.enabled && local.strands_agent_enabled
  eks_hosted_endpoint = var.mcp.eks_hosted.endpoint != "" ? var.mcp.eks_hosted.endpoint : "https://eks-mcp.${var.aws_region}.api.aws/mcp"

  incident_engine_enabled = var.incident_engine.enabled && local.sre_agent_enabled
  incident_store_enabled  = local.incident_engine_enabled && !var.local_moto
  # The collector and the register live next to the engine; without it there is nothing to report to.
  vulnerability_enabled = var.vulnerability_manager.enabled && local.incident_engine_enabled

  incident_engine_url = "http://incident-engine.${var.namespace}.svc.cluster.local:${var.incident_engine.port}"
  # strands-agent hands ticket and analysis scheduling to the engine only once the engine's decisions are deliverable.
  incident_engine_active = local.incident_engine_enabled && var.incident_engine.mode == "active"
  # Ticket delivery needs the project, the azure-devops-mcp PAT and its org.
  incident_engine_ado_enabled = local.incident_engine_enabled && local.azure_devops_mcp_enabled && var.incident_engine.ado_project != ""
  code_analyser_ado_enabled = (
    var.code_analyser.provider == "ado" && var.code_analyser.enabled && local.incident_engine_active && var.mcp.azure_devops.org != "" && var.code_analyser.pat_secret_path != ""
    && var.code_analyser.ado_project != "" && var.code_analyser.ado_repository != ""
  )
  code_analyser_enabled = local.code_analyser_ado_enabled || (
    var.code_analyser.enabled && local.incident_engine_active && var.code_analyser.provider == "github"
  )
  code_analyser_mcp_enabled = local.code_analyser_ado_enabled && var.code_analyser.use_mcp

  # Renovate runs from the chart with the analyser's PAT unless it is given its own; it needs no AWS access at all.
  renovate_pat_secret_path = var.renovate.pat_secret_path != "" ? var.renovate.pat_secret_path : var.code_analyser.pat_secret_path
  renovate_pat_secret_key  = var.renovate.pat_secret_key != "" ? var.renovate.pat_secret_key : var.code_analyser.pat_secret_key
  renovate_project         = var.renovate.ado_project != "" ? var.renovate.ado_project : var.code_analyser.ado_project
  renovate_enabled = (
    var.renovate.enabled && local.sre_agent_enabled && var.mcp.azure_devops.org != "" && local.renovate_pat_secret_path != ""
    && local.renovate_project != "" && length(var.renovate.repositories) > 0
  )
  renovate_nuget_enabled = local.renovate_enabled && var.renovate.nuget_feed.url != "" && var.renovate.nuget_feed.secret_path != ""
  # The registry token reaches whoever looks up private modules: Renovate and the analyser.
  terraform_registry_token_enabled = var.terraform_registry.host != "" && var.terraform_registry.token_secret_path != "" && (local.renovate_enabled || local.code_analyser_enabled)
  # strands-agent keeps its chat history, query log and approvals in its own schema of the engine's instance.
  strands_db_enabled = local.incident_engine_enabled && local.strands_agent_enabled
  # The Ask AI Runbooks page edits the engine's runbook table through strands-agent, which needs the engine's write token.
  runbook_api_enabled = local.incident_engine_active && local.strands_agent_enabled

  image_registry = var.image_registry != "" ? var.image_registry : "${data.aws_caller_identity.current.account_id}.dkr.ecr.${var.aws_region}.amazonaws.com"
  chart_version  = yamldecode(file("${path.module}/chart/Chart.yaml")).version

  entra_enabled = var.entra.enabled && var.entra.tenant_id != "" && var.entra.oidc_client_secret_path != ""

  entra_issuer                 = "https://login.microsoftonline.com/${var.entra.tenant_id}/v2.0"
  entra_authorization_endpoint = "https://login.microsoftonline.com/${var.entra.tenant_id}/oauth2/v2.0/authorize"
  entra_token_endpoint         = "https://login.microsoftonline.com/${var.entra.tenant_id}/oauth2/v2.0/token"
  entra_user_info_endpoint     = "https://graph.microsoft.com/oidc/userinfo"

  # The ALB's auth-idp-oidc secretName must live in the same namespace as the Ingress it protects.
  entra_secret_name = "entra-id-oidc-strands"

  entra_ingress_auth_annotations = {
    "alb.ingress.kubernetes.io/auth-type"                       = "oidc"
    "alb.ingress.kubernetes.io/auth-scope"                      = "openid profile email"
    "alb.ingress.kubernetes.io/auth-session-cookie"             = "AWSELBAuthSessionCookie"
    "alb.ingress.kubernetes.io/auth-session-timeout"            = tostring(var.entra.session_timeout_seconds)
    "alb.ingress.kubernetes.io/auth-on-unauthenticated-request" = "authenticate"
  }

  entra_idp_oidc = jsonencode({
    issuer                = local.entra_issuer
    authorizationEndpoint = local.entra_authorization_endpoint
    tokenEndpoint         = local.entra_token_endpoint
    userInfoEndpoint      = local.entra_user_info_endpoint
    secretName            = local.entra_secret_name
  })
}
