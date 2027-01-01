# The code analyser runs from the chart; this file keeps its AWS side (Bedrock only) and the Secrets the chart references.
# Its PAT is not the work item PAT: it needs Code (read and write) on one repository and nothing else, and the identity that owns
# it must not be able to approve or complete pull requests or bypass branch policy.

data "aws_secretsmanager_secret_version" "code_analyser_pat" {
  count = local.code_analyser_ado_enabled ? 1 : 0

  secret_id = var.code_analyser.pat_secret_path
}

# Raw PAT for the analyser's git and REST calls.
resource "kubernetes_secret_v1" "code_analyser_ado" {
  count = local.code_analyser_ado_enabled ? 1 : 0

  metadata {
    name      = "code-analyser-ado"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "code-analyser"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    ADO_PAT = jsondecode(data.aws_secretsmanager_secret_version.code_analyser_pat[0].secret_string)[var.code_analyser.pat_secret_key]
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

# The same PAT for the repositories-domain MCP instance, in the base64 "user:pat" form @azure-devops/mcp expects.
resource "kubernetes_secret_v1" "azure_devops_mcp_code_credentials" {
  count = local.code_analyser_mcp_enabled ? 1 : 0

  metadata {
    name      = "azure-devops-mcp-code-credentials"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "azure-devops-mcp-code"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    PERSONAL_ACCESS_TOKEN = base64encode(
      "sre-agent:${jsondecode(data.aws_secretsmanager_secret_version.code_analyser_pat[0].secret_string)[var.code_analyser.pat_secret_key]}"
    )
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

resource "aws_iam_role" "code_analyser" {
  count = local.code_analyser_enabled ? 1 : 0

  name = "${var.cluster_name}-code-analyser"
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

resource "aws_iam_role_policy" "code_analyser" {
  count = local.code_analyser_enabled ? 1 : 0

  name = "${var.cluster_name}-code-analyser-bedrock"
  role = aws_iam_role.code_analyser[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "BedrockRuntime"
        Effect   = "Allow"
        Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
        Resource = "*"
      },
      {
        Sid      = "BedrockMarketplaceModelAccess"
        Effect   = "Allow"
        Action   = ["aws-marketplace:ViewSubscriptions", "aws-marketplace:Subscribe"]
        Resource = "*"
      }
      ],
      # The organization's guardrail also reads these prompts; grant only the exact ARNs, as for strands-agent.
      var.strands_agent.guardrail_arn != "" || length(var.strands_agent.additional_guardrail_arns) > 0 ? [{
        Sid      = "BedrockGuardrail"
        Effect   = "Allow"
        Action   = ["bedrock:ApplyGuardrail"]
        Resource = distinct(compact(concat([var.strands_agent.guardrail_arn], var.strands_agent.additional_guardrail_arns)))
      }] : []
    )
  })
}

resource "aws_eks_pod_identity_association" "code_analyser" {
  count = local.code_analyser_enabled ? 1 : 0

  cluster_name    = var.cluster_name
  namespace       = var.namespace
  service_account = "code-analyser"
  role_arn        = aws_iam_role.code_analyser[0].arn
  tags            = var.tags
}
