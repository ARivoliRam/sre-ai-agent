# k8sengine runs from the chart; this file keeps its AWS side. k8sengine calls no AWS API today (no boto3), so the role below is
# unused. It was called kagent: the moved blocks keep the state entries, but the role name and the service account change, so
# AWS replaces the role, its policy and the Pod Identity association.

moved {
  from = aws_iam_role.kagent
  to   = aws_iam_role.k8sengine
}

moved {
  from = aws_iam_role_policy.kagent
  to   = aws_iam_role_policy.k8sengine
}

moved {
  from = aws_eks_pod_identity_association.kagent
  to   = aws_eks_pod_identity_association.k8sengine
}

resource "aws_iam_role" "k8sengine" {
  count = local.k8sengine_enabled && !var.local_moto ? 1 : 0

  name = "${var.cluster_name}-k8sengine"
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

resource "aws_iam_role_policy" "k8sengine" {
  count = local.k8sengine_enabled && !var.local_moto ? 1 : 0

  name = "${var.cluster_name}-k8sengine-observability-read"
  role = aws_iam_role.k8sengine[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "CloudWatchRead"
        Effect = "Allow"
        Action = [
          "cloudwatch:GetMetricData",
          "cloudwatch:GetMetricStatistics",
          "cloudwatch:ListMetrics",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams",
          "logs:GetLogEvents",
          "logs:FilterLogEvents",
          "logs:StartQuery",
          "logs:GetQueryResults"
        ]
        Resource = "*"
      }
    ]
  })
}

resource "aws_eks_pod_identity_association" "k8sengine" {
  count = local.k8sengine_enabled && !var.local_moto ? 1 : 0

  cluster_name    = var.cluster_name
  namespace       = var.namespace
  service_account = "k8sengine"
  role_arn        = aws_iam_role.k8sengine[0].arn
  tags            = var.tags
}
