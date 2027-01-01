variable "github_analyser_enabled" {
  type        = bool
  default     = false
  description = "Install the GitHub Code Analyser with its OpenShell gateway."
}
locals {
  manage_analyser    = var.github_analyser_enabled
  openshell_files    = "${path.module}/../../modules/sre-agent/files/openshell"
  analyser_namespace = "sre-local"
}

# OpenShell belongs to the Code Analyser. The cluster-scoped sandbox API can
# also serve other clients and must survive disabling this particular analyser.
resource "terraform_data" "analyser_preflight" {
  count            = local.manage_analyser ? 1 : 0
  triggers_replace = local.manage_analyser ? [filesha256("${local.openshell_files}/preflight.sh"), filesha256("${local.openshell_files}/landlock-probe.yaml")] : []
  provisioner "local-exec" {
    command     = "bash \"$RUNTIME/local-analyser.sh\" prepare \"$NAMESPACE\""
    environment = { RUNTIME = local.openshell_files, NAMESPACE = local.analyser_namespace }
  }
}

resource "helm_release" "analyser_gateway" {
  count            = local.manage_analyser ? 1 : 0
  name             = "openshell"
  namespace        = "openshell"
  create_namespace = true
  repository       = "oci://quay.io/ai-openshell/charts"
  chart            = "openshell"
  version          = "0.1.12"
  cleanup_on_fail  = true
  wait             = true
  values = local.manage_analyser ? [templatefile("${local.openshell_files}/openshell_values.yaml.tmpl", {
    image_registry = "quay.io"
    mirrored       = false
    storage_class  = "standard"
  })] : []
  depends_on = [terraform_data.analyser_preflight]
}

resource "terraform_data" "analyser_tls" {
  count            = local.manage_analyser ? 1 : 0
  input            = { namespace = local.analyser_namespace, runtime = local.openshell_files }
  triggers_replace = local.manage_analyser ? [filesha256("${local.openshell_files}/local-analyser.sh")] : []
  lifecycle {
    replace_triggered_by = [helm_release.analyser_gateway[0]]
  }
  provisioner "local-exec" {
    command     = "bash \"$RUNTIME/local-analyser.sh\" tls \"$NAMESPACE\""
    environment = { RUNTIME = self.input.runtime, NAMESPACE = self.input.namespace }
  }
  provisioner "local-exec" {
    when        = destroy
    command     = "bash \"$RUNTIME/local-analyser.sh\" remove-tls \"$NAMESPACE\""
    environment = { RUNTIME = self.input.runtime, NAMESPACE = self.input.namespace }
  }
}
