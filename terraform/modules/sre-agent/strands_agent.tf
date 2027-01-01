# strands-agent and the MCP servers run from the chart; this file keeps their AWS side and the Secrets the chart references.

resource "aws_iam_role" "strands_agent" {
  count = local.strands_agent_enabled ? 1 : 0

  name = "${var.cluster_name}-strands-agent"
  tags = var.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "pods.eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  })
}

resource "aws_iam_role_policy" "strands_agent" {
  count = local.strands_agent_enabled ? 1 : 0

  name = "${var.cluster_name}-strands-agent-bedrock"
  role = aws_iam_role.strands_agent[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid    = "BedrockRuntime"
        Effect = "Allow"
        Action = [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream",
          "bedrock:Retrieve",
          "bedrock:RetrieveAndGenerate",
          "bedrock:GetAgent",
          "bedrock:InvokeAgent"
        ]
        Resource = "*"
      },
      {
        # Some marketplace-metered Bedrock models (e.g. certain Anthropic Claude releases) need the invoking principal to be
        # able to view/create the model's AWS Marketplace subscription on first use.
        Sid    = "BedrockMarketplaceModelAccess"
        Effect = "Allow"
        Action = [
          "aws-marketplace:ViewSubscriptions",
          "aws-marketplace:Subscribe"
        ]
        Resource = "*"
      }
      ],
      # Organization-enforced and account-local guardrails can both require ApplyGuardrail. Grant only their exact ARNs and
      # omit the statement when none are configured.
      var.strands_agent.guardrail_arn != "" || length(var.strands_agent.additional_guardrail_arns) > 0 ? [{
        Sid      = "BedrockGuardrail"
        Effect   = "Allow"
        Action   = ["bedrock:ApplyGuardrail"]
        Resource = distinct(compact(concat([var.strands_agent.guardrail_arn], var.strands_agent.additional_guardrail_arns)))
      }] : []
    )
  })
}

# Remediation approval and confirmation emails go through the topic the caller passes in.
resource "aws_iam_role_policy" "strands_agent_sns" {
  count = local.strands_agent_enabled && var.sns_notifications_enabled ? 1 : 0

  name = "${var.cluster_name}-strands-agent-sns"
  role = aws_iam_role.strands_agent[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PublishRemediationNotifications"
      Effect   = "Allow"
      Action   = ["sns:Publish"]
      Resource = var.sns_topic_arn
    }]
  })
}

resource "aws_eks_pod_identity_association" "strands_agent" {
  count = local.strands_agent_enabled ? 1 : 0

  cluster_name    = var.cluster_name
  namespace       = var.namespace
  service_account = "strands-agent"
  role_arn        = aws_iam_role.strands_agent[0].arn
  tags            = var.tags
}

############### Grafana MCP server credentials #################
# The grafana-mcp workload reuses the Grafana admin credentials; a scoped Viewer service account token would be tighter
# least-privilege for an unattended agent.

resource "kubernetes_secret_v1" "grafana_mcp_credentials" {
  count = local.grafana_mcp_enabled ? 1 : 0

  metadata {
    name      = "grafana-mcp-credentials"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "grafana-mcp"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    username = "admin"
    password = var.grafana_admin_password
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

############### Azure DevOps MCP server credentials #################
# @azure-devops/mcp is stdio-only; the chart bridges it to HTTP with mcp-proxy. Access control is the PAT's own ADO
# permissions plus the enabled domains: the local server has no read-only flag.

data "aws_secretsmanager_secret_version" "azure_devops_mcp_pat" {
  count = local.azure_devops_mcp_enabled ? 1 : 0

  secret_id = var.mcp.azure_devops.pat_secret_path
}

# PAT auth for @azure-devops/mcp requires PERSONAL_ACCESS_TOKEN to be base64("<any-non-empty-string>:<raw-pat>").
resource "kubernetes_secret_v1" "azure_devops_mcp_credentials" {
  count = local.azure_devops_mcp_enabled ? 1 : 0

  metadata {
    name      = "azure-devops-mcp-credentials"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "azure-devops-mcp"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    PERSONAL_ACCESS_TOKEN = base64encode(
      "sre-agent:${jsondecode(data.aws_secretsmanager_secret_version.azure_devops_mcp_pat[0].secret_string)[var.mcp.azure_devops.pat_secret_key]}"
    )
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}
