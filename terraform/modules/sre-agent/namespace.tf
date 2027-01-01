# Shared namespace for every SRE agent component, and the optional image pull secret.

data "aws_secretsmanager_secret_version" "sre_agent_registry" {
  count = local.sre_agent_enabled && var.registry.secret_path != "" ? 1 : 0

  secret_id = var.registry.secret_path
}

resource "kubernetes_namespace_v1" "sre_agent" {
  count = local.sre_agent_enabled ? 1 : 0

  metadata {
    name = var.namespace
  }
}

# Secrets Manager JSON must contain: username, token.
resource "kubernetes_secret_v1" "sre_agent_registry" {
  count = local.sre_agent_enabled && var.registry.secret_path != "" ? 1 : 0

  metadata {
    name      = var.registry.pull_secret_name
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/managed-by" = "terraform"
      "app.kubernetes.io/part-of"    = "sre-agent"
    }
  }

  data = {
    ".dockerconfigjson" = jsonencode({
      auths = {
        "ghcr.io" = {
          username = jsondecode(data.aws_secretsmanager_secret_version.sre_agent_registry[0].secret_string)["username"]
          password = jsondecode(data.aws_secretsmanager_secret_version.sre_agent_registry[0].secret_string)["token"]
          auth     = base64encode("${jsondecode(data.aws_secretsmanager_secret_version.sre_agent_registry[0].secret_string)["username"]}:${jsondecode(data.aws_secretsmanager_secret_version.sre_agent_registry[0].secret_string)["token"]}")
        }
      }
    })
  }

  type = "kubernetes.io/dockerconfigjson"

  depends_on = [kubernetes_namespace_v1.sre_agent]
}
