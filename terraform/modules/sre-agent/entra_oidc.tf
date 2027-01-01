# Entra ID OIDC login for the Ask AI ingress: ALB-native authenticate-oidc has no login page of its own, so the hop is transparent.
# Access is limited to an AD group through the app registration's "Assignment required" setting.

data "aws_secretsmanager_secret_version" "entra_oidc_client" {
  count = local.entra_enabled && local.sre_agent_enabled ? 1 : 0

  secret_id = var.entra.oidc_client_secret_path
}

# Kubernetes Secrets are namespace-scoped: the client id and secret sit next to the Ingress they protect.
resource "kubernetes_secret_v1" "entra_id_oidc_strands" {
  count = local.entra_enabled && local.sre_agent_enabled ? 1 : 0

  metadata {
    name      = local.entra_secret_name
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "entra-id-oidc"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    clientID     = jsondecode(data.aws_secretsmanager_secret_version.entra_oidc_client[0].secret_string)["clientID"]
    clientSecret = jsondecode(data.aws_secretsmanager_secret_version.entra_oidc_client[0].secret_string)["clientSecret"]
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

# The AWS Load Balancer Controller reads the auth-idp-oidc secretName from the Kubernetes API to build the ALB listener rule, so
# its service account needs read access to this one Secret (resourceNames keeps the grant to just it).
resource "kubernetes_role_v1" "entra_id_lbc_read_strands_secret" {
  count = local.entra_enabled && local.sre_agent_enabled ? 1 : 0

  metadata {
    name      = "entra-id-lbc-read-secret"
    namespace = var.namespace
  }

  rule {
    api_groups     = [""]
    resources      = ["secrets"]
    resource_names = [local.entra_secret_name]
    verbs          = ["get", "list", "watch"]
  }

  depends_on = [kubernetes_secret_v1.entra_id_oidc_strands]
}

resource "kubernetes_role_binding_v1" "entra_id_lbc_read_strands_secret" {
  count = local.entra_enabled && local.sre_agent_enabled ? 1 : 0

  metadata {
    name      = "entra-id-lbc-read-secret"
    namespace = var.namespace
  }

  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.entra_id_lbc_read_strands_secret[0].metadata[0].name
  }

  subject {
    kind      = "ServiceAccount"
    name      = "load-balancer-controller"
    namespace = "kube-system"
  }
}
