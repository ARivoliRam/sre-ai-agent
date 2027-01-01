{{- define "strands-agent.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}

{{/* Annotations for the internal ALB ingress; user values win over these defaults. */}}
{{- define "strands-agent.ingressAnnotations" -}}
{{- $defaults := dict
  "alb.ingress.kubernetes.io/scheme" "internal"
  "alb.ingress.kubernetes.io/target-type" "ip"
  "alb.ingress.kubernetes.io/listen-ports" "[{\"HTTPS\": 443}]"
  "alb.ingress.kubernetes.io/healthcheck-path" "/" -}}
{{- if .Values.agent.multiAgent.enabled -}}
{{- /* Chat waits on Prime -> Incident Manager -> specialists, which can exceed the ALB's 60s default. */ -}}
{{- $_ := set $defaults "alb.ingress.kubernetes.io/load-balancer-attributes" "idle_timeout.timeout_seconds=180" -}}
{{- end -}}
{{- toYaml (mergeOverwrite $defaults .Values.ingress.annotations) -}}
{{- end -}}
