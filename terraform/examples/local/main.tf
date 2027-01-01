terraform {
  required_version = ">= 1.9.2"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "= 3.3.0"
    }
  }
}

provider "helm" {
  kubernetes = {
    config_path    = pathexpand("~/.kube/config")
    config_context = "docker-desktop"
  }
}

resource "helm_release" "local" {
  name             = "sre-local"
  namespace        = "sre-local"
  create_namespace = true
  chart            = abspath("${path.module}/../../modules/sre-agent/chart")
  depends_on       = [terraform_data.analyser_tls]
  values           = concat([file("${path.module}/values.yaml")], local.manage_analyser ? [file("${path.module}/../../../examples/github-demo/values.yaml")] : [])
  wait             = true
  timeout          = 300
}
