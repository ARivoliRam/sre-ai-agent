############### AWS-hosted Amazon EKS MCP server #################
# strands-agent signs every call to the hosted server (SigV4, service eks-mcp) with its Pod Identity role. The server then reaches
# the cluster as that same role, so two things must allow it: IAM (the eks-mcp actions) and the cluster (an access entry with a
# read-only access policy). Write tools are never bound by the agent; both grants here are read-only as well.

resource "aws_iam_role_policy_attachment" "strands_agent_eks_mcp" {
  count = local.eks_hosted_enabled ? 1 : 0

  role       = aws_iam_role.strands_agent[0].name
  policy_arn = var.mcp.eks_hosted.iam_policy_arn
}

resource "aws_eks_access_entry" "strands_agent_eks_mcp" {
  count = local.eks_hosted_enabled && var.mcp.eks_hosted.manage_access_entry ? 1 : 0

  cluster_name  = var.cluster_name
  principal_arn = aws_iam_role.strands_agent[0].arn
  type          = "STANDARD"
  tags          = var.tags
}

resource "aws_eks_access_policy_association" "strands_agent_eks_mcp" {
  count = local.eks_hosted_enabled && var.mcp.eks_hosted.manage_access_entry ? 1 : 0

  cluster_name  = var.cluster_name
  principal_arn = aws_eks_access_entry.strands_agent_eks_mcp[0].principal_arn
  policy_arn    = var.mcp.eks_hosted.access_policy_arn

  access_scope {
    type = "cluster"
  }
}
