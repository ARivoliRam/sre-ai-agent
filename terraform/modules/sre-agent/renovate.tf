# Renovate runs from the chart (a CronJob). This file keeps the Secrets it references: the PAT it opens pull requests with and, when a
# private Terraform registry is configured, the read-only token it looks private modules up with. Renovate needs no AWS access.

data "aws_secretsmanager_secret_version" "renovate_pat" {
  count = local.renovate_enabled ? 1 : 0

  secret_id = local.renovate_pat_secret_path
}

resource "kubernetes_secret_v1" "renovate" {
  count = local.renovate_enabled ? 1 : 0

  metadata {
    name      = "renovate-credentials"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "renovate"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    RENOVATE_TOKEN = jsondecode(data.aws_secretsmanager_secret_version.renovate_pat[0].secret_string)[local.renovate_pat_secret_key]
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

data "aws_secretsmanager_secret_version" "terraform_registry_token" {
  count = local.terraform_registry_token_enabled ? 1 : 0

  secret_id = var.terraform_registry.token_secret_path
}

resource "kubernetes_secret_v1" "terraform_registry_token" {
  count = local.terraform_registry_token_enabled ? 1 : 0

  metadata {
    name      = "terraform-registry-token"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "terraform-registry"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    REGISTRY_TOKEN = jsondecode(data.aws_secretsmanager_secret_version.terraform_registry_token[0].secret_string)[var.terraform_registry.token_secret_key]
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}

data "aws_secretsmanager_secret_version" "renovate_nuget" {
  count = local.renovate_nuget_enabled ? 1 : 0

  secret_id = var.renovate.nuget_feed.secret_path
}

resource "kubernetes_secret_v1" "renovate_nuget" {
  count = local.renovate_nuget_enabled ? 1 : 0

  metadata {
    name      = "renovate-nuget-credentials"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "renovate"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    NUGET_USERNAME = jsondecode(data.aws_secretsmanager_secret_version.renovate_nuget[0].secret_string)[var.renovate.nuget_feed.username_key]
    NUGET_PASSWORD = jsondecode(data.aws_secretsmanager_secret_version.renovate_nuget[0].secret_string)[var.renovate.nuget_feed.password_key]
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}
