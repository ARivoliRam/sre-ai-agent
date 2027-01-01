# Runbooks (what the code analyser may change) live in the incident engine's database and are edited on the Ask AI Runbooks page.
# That page reaches the engine through strands-agent, which authenticates its writes with this token: a random value kept only in
# this Secret, mounted into the engine (RUNBOOK_WRITE_TOKEN) and strands-agent (RUNBOOK_API_TOKEN). Without it the engine's runbook
# API is read-only. Rotating it is `terraform apply -replace=...random_password.runbook_api[0]`.

resource "random_password" "runbook_api" {
  count = local.runbook_api_enabled ? 1 : 0

  length  = 48
  special = false
}

resource "kubernetes_secret_v1" "runbook_api" {
  count = local.runbook_api_enabled ? 1 : 0

  metadata {
    name      = "runbook-api"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = "incident-engine"
      "app.kubernetes.io/managed-by" = "terraform"
    }
  }

  data = {
    RUNBOOK_API_TOKEN = random_password.runbook_api[0].result
  }

  depends_on = [kubernetes_namespace_v1.sre_agent]
}
