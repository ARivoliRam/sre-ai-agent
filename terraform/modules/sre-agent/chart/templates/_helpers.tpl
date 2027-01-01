{{/*
Shared helpers. Helm compiles subchart templates together with these, so every subchart calls them by name;
that is why the subcharts are only installable through this umbrella chart.
*/}}

{{/* Object names are fixed (not release-prefixed) so the Terraform-created objects can be adopted unchanged. */}}
{{- define "sre-agent.name" -}}
{{- .Values.fullnameOverride | default .Chart.Name -}}
{{- end -}}

{{- define "sre-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sre-agent.name" . }}
{{- end -}}

{{- define "sre-agent.labels" -}}
{{ include "sre-agent.selectorLabels" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: sre-agent
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/*
Image reference. Arguments: dict "root" <context> "image" <image values> plus optional "globalRegistry" and
"globalTag" bools. `ref` wins verbatim; otherwise [registry/]repository:tag[@digest]. Images built from this
repo inherit the global registry (globalRegistry) and, when released together, the global tag (globalTag, which
falls back to the chart appVersion). Third-party images set neither.
*/}}
{{- define "sre-agent.image" -}}
{{- $image := .image -}}
{{- if $image.ref -}}
{{- $image.ref -}}
{{- else -}}
{{- $registry := $image.registry -}}
{{- $tag := $image.tag -}}
{{- if .globalRegistry -}}
{{- $registry = $image.registry | default .root.Values.global.image.registry -}}
{{- end -}}
{{- if .globalTag -}}
{{- $tag = $image.tag | default .root.Values.global.image.tag | default .root.Chart.AppVersion -}}
{{- end -}}
{{- $ref := printf "%s:%s" $image.repository (required (printf "%s: image.tag is required" $image.repository) $tag) -}}
{{- if $registry -}}{{- $ref = printf "%s/%s" $registry $ref -}}{{- end -}}
{{- if $image.digest -}}{{- $ref = printf "%s@%s" $ref $image.digest -}}{{- end -}}
{{- $ref -}}
{{- end -}}
{{- end -}}

{{- define "sre-agent.imagePullSecrets" -}}
{{- with .Values.global.imagePullSecrets }}
imagePullSecrets:
{{- range . }}
  - name: {{ . }}
{{- end }}
{{- end }}
{{- end -}}

{{/* True when the incident engine is deployed and owns ticketing and root-cause scheduling. */}}
{{- define "sre-agent.engineActive" -}}
{{- if and .Values.global.incidentEngine.enabled (eq .Values.global.incidentEngine.mode "active") -}}true{{- end -}}
{{- end -}}

{{/* The engine's VULNERABILITY_CONFIG document (JSON); empty while vulnerability management is off. */}}
{{- define "sre-agent.vulnerabilityConfig" -}}
{{- $v := .Values.global.vulnerability -}}
{{- if $v.enabled -}}
{{- if not $v.scope.namespacesInclude -}}{{- fail "global.vulnerability.scope.namespacesInclude must name at least one namespace: namespaces are opted in" -}}{{- end -}}
{{- $scope := dict "namespaces_include" $v.scope.namespacesInclude "namespaces_exclude" $v.scope.namespacesExclude "image_classes" $v.scope.imageClasses "register_min_severity" $v.scope.registerMinSeverity -}}
{{- $tickets := dict "enabled" $v.tickets.enabled "min_severity" $v.tickets.minSeverity "max_new_per_day" $v.tickets.maxNewPerDay "max_open" $v.tickets.maxOpen "namespaces" $v.tickets.namespaces "owners" ($v.tickets.owners | default dict) -}}
{{- $fix := dict "enabled" $v.remediation.enabled "max_prs_per_day" $v.remediation.maxPrsPerDay "max_open_prs" $v.remediation.maxOpenPrs "cooldown_days_after_abandon" $v.remediation.cooldownDaysAfterAbandon "namespaces" $v.remediation.namespaces -}}
{{- dict "enabled" true "dry_run" $v.dryRun "scope" $scope "tickets" $tickets "remediation" $fix "stale_after_seconds" $v.staleAfterSeconds "dispatch_interval_seconds" $v.dispatchIntervalSeconds | toJson -}}
{{- end -}}
{{- end -}}

{{- define "sre-agent.podSecurityContext" -}}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "sre-agent.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "sre-agent.scheduling" -}}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
