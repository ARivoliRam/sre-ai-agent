############### OpenShell gateway (sandboxes for the code analyser) ##############
# The SRE agent's code analyser can run its clone and checks in an OpenShell sandbox instead of its own pod (module input
# code_analyser.openshell). This file deploys what that needs: the Agent Sandbox controller and CRD, then the OpenShell gateway.
# Off by default. Order of work: files/openshell/landlock-probe.yaml (the node kernel must support it), network policy enforcement
# in the cluster (without it a sandbox can reach the network around its policy), files/openshell/mirror.sh, then openshell_gateway.enabled.
# See docs/openshell.md in the repository root.

locals {
  openshell_mirrored = var.openshell_gateway.image_registry != "quay.io"
}

resource "kubernetes_namespace_v1" "openshell" {
  count = var.openshell_gateway.enabled ? 1 : 0

  metadata {
    name = "openshell"
  }
}

# Agent Sandbox (kubernetes-sigs) provisions the sandbox pods for the gateway. The manifest of one release is vendored (namespace, CRD,
# RBAC, controller); the controller image is swapped for the mirrored one. Server-side apply: the CRD is too large for a client-side apply.
data "kubectl_file_documents" "agent_sandbox" {
  count = var.openshell_gateway.enabled ? 1 : 0

  content = replace(
    file("${path.module}/files/openshell/agent-sandbox-v1.0.12.yaml"),
    "registry.k8s.io/agent-sandbox/agent-sandbox-controller:v1.0.12",
    var.openshell_gateway.agent_sandbox_controller_image,
  )
}

resource "kubectl_manifest" "agent_sandbox" {
  for_each = var.openshell_gateway.enabled ? data.kubectl_file_documents.agent_sandbox[0].manifests : {}

  yaml_body         = each.value
  server_side_apply = true
  wait              = true
}

resource "helm_release" "openshell" {
  count = var.openshell_gateway.enabled ? 1 : 0

  name = "openshell"
  # Mirrored into the configured repository (OCI) by files/openshell/mirror.sh - avoids the public registry dependency.
  repository       = var.openshell_gateway.chart_repository
  chart            = "openshell"
  namespace        = kubernetes_namespace_v1.openshell[0].metadata[0].name
  create_namespace = false
  version          = var.openshell_gateway.chart_version
  cleanup_on_fail  = true

  values = [templatefile("${path.module}/files/openshell/openshell_values.yaml.tmpl", {
    image_registry = var.openshell_gateway.image_registry
    mirrored       = local.openshell_mirrored
    storage_class  = "ebs-gp3"
  })]

  depends_on = [kubectl_manifest.agent_sandbox]

  lifecycle {
    precondition {
      condition     = var.openshell_gateway.network_policy_enforced
      error_message = "openshell_gateway.enabled needs openshell_gateway.network_policy_enforced = true (VPC CNI network policy enforcement): without enforcement a sandbox can reach the network around its policy."
    }
  }
}
