{{- define "code-analyser.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}
