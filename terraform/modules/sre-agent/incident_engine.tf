# The incident engine runs from the chart; this file keeps its AWS side and the Secrets the chart references. Its code and
# migrations are baked into the incident-engine image.

resource "aws_iam_role" "incident_engine" {
  count = local.incident_engine_enabled ? 1 : 0

  name = "${var.cluster_name}-incident-engine"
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

resource "aws_iam_role_policy" "incident_engine_sqs" {
  count = local.incident_engine_enabled ? 1 : 0

  name = "${var.cluster_name}-incident-engine-sqs"
  role = aws_iam_role.incident_engine[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "SignalQueue"
      Effect = "Allow"
      Action = [
        "sqs:SendMessage",
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:ChangeMessageVisibility",
        "sqs:GetQueueAttributes",
      ]
      Resource = aws_sqs_queue.incident_signals[0].arn
    }]
  })
}

resource "aws_eks_pod_identity_association" "incident_engine" {
  count = local.incident_engine_enabled && !var.local_moto ? 1 : 0

  cluster_name    = var.cluster_name
  namespace       = var.namespace
  service_account = "incident-engine"
  role_arn        = aws_iam_role.incident_engine[0].arn
  tags            = var.tags
}

resource "kubernetes_secret_v1" "incident_engine_db" {
  count = local.incident_store_enabled ? 1 : 0

  metadata {
    name      = "incident-engine-db"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "incident-engine"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    DB_USER     = aws_db_instance.incident_store[0].username
    DB_PASSWORD = random_password.incident_db[0].result
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

# strands-agent's database role. The engine (which holds the instance's admin login) creates the role and its private schema
# at start-up (engine/provision.py); strands-agent then connects as this role and sees nothing of the engine's tables.
resource "kubernetes_secret_v1" "strands_agent_db" {
  count = local.strands_db_enabled ? 1 : 0

  metadata {
    name      = "strands-agent-db"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "strands-agent"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    DB_USER     = "strands_agent"
    DB_PASSWORD = random_password.strands_db[0].result
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

# Raw PAT for the engine's direct REST calls (the azure-devops-mcp secret holds a base64 "user:pat" pair instead).
resource "kubernetes_secret_v1" "incident_engine_ado" {
  count = local.incident_engine_ado_enabled ? 1 : 0

  metadata {
    name      = "incident-engine-ado"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "incident-engine"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    ADO_PAT = jsondecode(data.aws_secretsmanager_secret_version.azure_devops_mcp_pat[0].secret_string)[var.mcp.azure_devops.pat_secret_key]
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}
