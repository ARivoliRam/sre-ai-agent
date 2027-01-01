{{- define "kubernetes-mcp.clusterRoleName" -}}
{{- .Values.rbac.clusterRoleName | default (printf "%s-kubernetes-mcp" (required "global.clusterName is required" .Values.global.clusterName)) -}}
{{- end -}}

{{- define "kubernetes-mcp.writeRoleName" -}}
{{- .Values.rbac.writeRoleName | default (printf "%s-kubernetes-mcp-write" (required "global.clusterName is required" .Values.global.clusterName)) -}}
{{- end -}}

{{- define "kubernetes-mcp.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}
