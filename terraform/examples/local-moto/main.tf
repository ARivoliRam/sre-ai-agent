terraform {
  required_version = ">= 1.9.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.74.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "= 3.6.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "= 3.3.0"
    }
    kubectl = {
      source  = "alekc/kubectl"
      version = "= 3.0.2"
    }
  }
}

locals {
  moto = "http://127.0.0.1:4566"
  kube = {
    config_path    = pathexpand("~/.kube/config")
    config_context = "docker-desktop"
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_metadata_api_check     = true
  skip_credentials_validation = true
  allowed_account_ids         = ["123456789012"]
  endpoints {
    iam = local.moto
    sqs = local.moto
    sts = local.moto
  }
}

provider "kubernetes" {
  config_path    = local.kube.config_path
  config_context = local.kube.config_context
}

provider "kubectl" {
  config_path    = local.kube.config_path
  config_context = local.kube.config_context
}

provider "helm" {
  kubernetes = local.kube
}

module "sre_agent" {
  source         = "../../modules/sre-agent"
  local_moto     = true
  cluster_name   = "sre-moto"
  namespace      = "sre-moto"
  environment    = "local"
  aws_region     = "us-east-1"
  image_registry = "localhost:8082/docker-local"
  image_tag      = "dev"

  k8sengine = {
    enabled                     = true
    prometheus_url              = ""
    strands_integration_enabled = false
  }
  incident_engine = {
    enabled = true
    mode    = "shadow"
  }
  chart_extra_values = {
    k8sengine       = { image = { pullPolicy = "Never" } }
    incident-engine = { image = { pullPolicy = "Never" } }
  }
}

output "signal_queue_url" {
  value = module.sre_agent.incident_signals_queue_url
}
