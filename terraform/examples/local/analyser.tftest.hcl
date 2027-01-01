mock_provider "helm" {}

run "no_analyser" {
  command = plan
  assert {
    condition     = length(helm_release.analyser_gateway) == 0 && length(terraform_data.analyser_tls) == 0 && length(terraform_data.analyser_preflight) == 0 && length(helm_release.local.values) == 1
    error_message = "Default local deployment must not install OpenShell."
  }
}

run "bundled_analyser" {
  command = plan
  variables {
    github_analyser_enabled = true
  }
  assert {
    condition = (
      length(terraform_data.analyser_preflight) == 1 && length(terraform_data.analyser_tls) == 1 &&
      helm_release.analyser_gateway[0].namespace == "openshell" && helm_release.analyser_gateway[0].version == "0.1.12" &&
      yamldecode(helm_release.local.values[1]).global.codeAnalyser.enabled &&
      yamldecode(helm_release.local.values[1])["code-analyser"].config.openshell.required &&
      yamldecode(helm_release.local.values[1])["code-analyser"].config.openshell.endpoint == "openshell.openshell.svc.cluster.local:8080"
    )
    error_message = "One switch must provision the gateway and connect the analyser with required isolation."
  }
}
