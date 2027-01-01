{{- define "vuln-collector.clusterRoleName" -}}
{{- .Values.rbac.clusterRoleName | default (printf "%s-vuln-collector" (required "global.clusterName is required" .Values.global.clusterName)) -}}
{{- end -}}

{{- define "vuln-collector.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}
