module "sre_agent" {
  source = "../../modules/sre-agent"

  cluster_name = "example-cluster"
  environment  = "Example"
  aws_region   = "us-east-1"
  tags         = { environment = "example" }

  vpc_id                 = "vpc-0123456789abcdef0"
  subnet_ids             = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
  node_security_group_id = "sg-0123456789abcdef0"

  sns_notifications_enabled = true
  sns_topic_arn             = "arn:aws:sns:us-east-1:111111111111:example-platform-alerts"
  grafana_admin_password    = var.grafana_admin_password

  entra = {
    enabled                 = true
    tenant_id               = "00000000-0000-0000-0000-000000000000"
    oidc_client_secret_path = "example/entra-id-oidc"
  }

  k8sengine = {
    enabled                = true
    log_error_scan_enabled = true
  }

  incident_engine = {
    enabled     = true
    mode        = "active"
    ado_project = "ExampleProject"
  }

  strands_agent = {
    enabled             = true
    hostname            = "ask-ai.example.com"
    bedrock_model_id    = "us.anthropic.claude-sonnet-5-5"
    multi_agent_enabled = true
  }

  mcp = {
    grafana    = { enabled = true }
    kubernetes = { enabled = true }
    prometheus = { enabled = true }
    azure_devops = {
      enabled         = true
      org             = "example-org"
      pat_secret_path = "example/azure-devops-pat"
    }
  }

  # Opens pull requests that fix incidents; dry_run (the default) only puts the diff on the ticket.
  code_analyser = {
    enabled         = true
    ado_project     = "ExampleProject"
    ado_repository  = "example-repo"
    pat_secret_path = "example/code-analyser-pat"
    use_mcp         = true

    # After provisioning the gateway, provider and client TLS Secret, enable the sandbox connection.
    # openshell = {
    #   enabled   = true
    #   endpoint  = "openshell.openshell.svc.cluster.local:8080"
    #   image     = "000000000000.dkr.ecr.us-east-1.amazonaws.com/code-analyser-sandbox:1.0.0"
    #   providers = ["azure-devops"]
    #   tls_secret = "openshell-client-tls"
    # }
  }

  # Requires Trivy Operator VulnerabilityReports in the selected namespace.
  vulnerability_manager = {
    enabled = true
    dry_run = true
    scope   = { namespaces_include = ["example-app"] }
    tickets = { owners = { "example-app" = "ExampleTeam" } }
  }

  # Uses the Azure DevOps organisation and code analyser PAT configured above.
  renovate = {
    enabled      = true
    repositories = ["example-repo"]
    dry_run      = true
  }

  # Optional: provision the gateway after verifying network policy enforcement
  # and preparing the chart and image mirrors described in the OpenShell guide.
  # openshell_gateway = {
  #   enabled                 = true
  #   network_policy_enforced = true
  # }
}

variable "grafana_admin_password" {
  type      = string
  sensitive = true
  default   = "example"
}

# Only validated and planned, never applied: the provider settings stand in for the ones the cluster stack configures.
provider "aws" {
  region = "us-east-1"
}

provider "kubernetes" {
  host = "https://example.invalid"
}

provider "helm" {
  kubernetes = {
    host = "https://example.invalid"
  }
}
