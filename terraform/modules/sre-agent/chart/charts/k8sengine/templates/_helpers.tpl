{{- define "k8sengine.clusterRoleName" -}}
{{- .Values.rbac.clusterRoleName | default (printf "%s-k8sengine" (required "global.clusterName is required" .Values.global.clusterName)) -}}
{{- end -}}

{{- define "k8sengine.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}
