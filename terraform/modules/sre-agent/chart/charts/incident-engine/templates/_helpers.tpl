{{- define "incident-engine.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}

{{- define "incident-engine.adoEnabled" -}}
{{- if and .Values.config.ado.organization .Values.config.ado.project .Values.config.ado.existingSecret -}}true{{- end -}}
{{- end -}}
