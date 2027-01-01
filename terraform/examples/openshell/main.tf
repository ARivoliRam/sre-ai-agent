terraform {
  required_version = ">= 1.9.2"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = ">= 3.0.0"
    }
    kubectl = {
      source  = "alekc/kubectl"
      version = ">= 2.1.3"
    }
  }
}

variable "context" {
  type    = string
  default = "docker-desktop"
  validation {
    condition     = contains(["docker-desktop", "kind-tars-openshell"], var.context)
    error_message = "Use a dedicated local Kubernetes context."
  }
}

variable "isolation_verified" {
  type    = bool
  default = false
  validation {
    condition     = var.isolation_verified
    error_message = "Verify arm64 images, Landlock ABI >= 3 and enforced ingress and egress NetworkPolicy before enabling this root."
  }
}

provider "helm" {
  kubernetes = {
    config_path    = pathexpand("~/.kube/config")
    config_context = var.context
  }
}

provider "kubectl" {
  config_path    = pathexpand("~/.kube/config")
  config_context = var.context
}

locals {
  files = "${path.module}/../../modules/sre-agent/files/openshell"
}

data "kubectl_file_documents" "controller" {
  content = file("${local.files}/agent-sandbox-v1.0.12.yaml")
}

moved {
  from = kubectl_manifest.controller["/api/v1/namespaces/agent-sandbox-system"]
  to   = kubectl_manifest.controller_namespace
}

resource "kubectl_manifest" "controller_namespace" {
  yaml_body         = data.kubectl_file_documents.controller.manifests["/api/v1/namespaces/agent-sandbox-system"]
  server_side_apply = true
}

resource "kubectl_manifest" "controller" {
  for_each          = { for id, body in data.kubectl_file_documents.controller.manifests : id => body if id != "/api/v1/namespaces/agent-sandbox-system" }
  depends_on        = [kubectl_manifest.controller_namespace]
  yaml_body         = each.value
  server_side_apply = true
  wait              = true
}

# Legacy installations move the gateway state to the Code Analyser root
# before applying here. Never uninstall the gateway as part of the handoff.
removed {
  from = helm_release.gateway
  lifecycle {
    destroy = false
  }
}
