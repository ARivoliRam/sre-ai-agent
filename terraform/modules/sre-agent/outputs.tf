output "namespace" {
  description = "Namespace the chart is installed into (empty when no component is enabled)."
  value       = local.sre_agent_enabled ? kubernetes_namespace_v1.sre_agent[0].metadata[0].name : ""
}

output "incident_engine_url" {
  description = "In-cluster base URL of the incident engine. Alertmanager's webhook receiver posts to <url>/v1/alertmanager."
  value       = local.incident_engine_url
}

output "incident_signals_queue_url" {
  description = "URL of the SQS signal queue (empty when the incident engine is disabled)."
  value       = local.incident_engine_enabled ? aws_sqs_queue.incident_signals[0].url : ""
}

output "incident_store_endpoint" {
  description = "Address of the incident store PostgreSQL instance (empty when the incident engine is disabled)."
  value       = local.incident_store_enabled ? aws_db_instance.incident_store[0].address : ""
}

output "role_arns" {
  description = "IAM roles by service account. Local Moto roles have no Pod Identity binding."
  value = {
    k8sengine       = local.k8sengine_enabled && !var.local_moto ? aws_iam_role.k8sengine[0].arn : ""
    strands-agent   = local.strands_agent_enabled ? aws_iam_role.strands_agent[0].arn : ""
    incident-engine = local.incident_engine_enabled ? aws_iam_role.incident_engine[0].arn : ""
    code-analyser   = local.code_analyser_enabled ? aws_iam_role.code_analyser[0].arn : ""
  }
}

output "chart_version" {
  description = "Chart version the release installs."
  value       = local.chart_version
}

output "release_status" {
  description = "Status of the Helm release (empty when no component is enabled)."
  value       = local.sre_agent_enabled ? helm_release.sre_agent[0].status : ""
}
