{{/* Pod labels (selector label plus component) shared by the Deployment and the NetworkPolicy target. */}}
{{- define "k9s-terminal.podLabels" -}}
{{ include "sre-agent.selectorLabels" . }}
app.kubernetes.io/component: terminal
app.kubernetes.io/part-of: sre-agent
{{- end -}}
