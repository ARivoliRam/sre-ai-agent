mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
}
mock_provider "helm" {}
mock_provider "kubernetes" {}
mock_provider "kubectl" {}
mock_provider "random" {}

variables {
  cluster_name    = "sre-moto"
  environment     = "local"
  aws_region      = "us-east-1"
  image_registry  = "localhost:8082/docker-local"
  k8sengine       = { enabled = true, strands_integration_enabled = false }
  incident_engine = { enabled = true }
}

run "local_moto" {
  command = plan
  variables {
    local_moto = true
  }
  assert {
    condition = (
      length(aws_sqs_queue.incident_signals_dlq) == 1 &&
      length(aws_iam_role_policy.incident_engine_sqs) == 1 &&
      local.chart_values["incident-engine"].config.localInMemory &&
      local.chart_values["incident-engine"].config.signalQueueUrl == "http://moto.aws-emulator.svc.cluster.local:4566/123456789012/sre-moto-incident-signals"
    )
    error_message = "Route the incident engine to the in-cluster Moto queue with a DLQ and IAM policy."
  }
  assert {
    condition = (
      length(aws_db_instance.incident_store) == 0 && length(aws_db_subnet_group.incident_store) == 0 &&
      length(aws_secretsmanager_secret.incident_db) == 0 && length(kubernetes_secret_v1.incident_engine_db) == 0 &&
      length(aws_iam_role.k8sengine) == 0 && length(aws_eks_pod_identity_association.incident_engine) == 0 &&
      length(aws_eks_pod_identity_association.k8sengine) == 0 && output.incident_store_endpoint == ""
    )
    error_message = "Local mode must skip the cloud database, credentials and EKS identity bindings."
  }
}

run "reject_active" {
  command = plan
  variables {
    local_moto      = true
    incident_engine = { enabled = true, mode = "active" }
  }
  expect_failures = [var.local_moto]
}

run "default_aws" {
  command = plan
  variables {
    vpc_id                 = "vpc-0123456789abcdef0"
    node_security_group_id = "sg-0123456789abcdef0"
    subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
  }
  assert {
    condition     = length(aws_db_instance.incident_store) == 1 && length(aws_eks_pod_identity_association.incident_engine) == 1 && !local.chart_values["incident-engine"].config.localInMemory
    error_message = "Default deployments must retain RDS and EKS Pod Identity."
  }
}

run "gateway_requires_chart_repository" {
  command = plan
  variables {
    openshell_gateway = { enabled = true, network_policy_enforced = true }
  }
  expect_failures = [var.openshell_gateway]
}
