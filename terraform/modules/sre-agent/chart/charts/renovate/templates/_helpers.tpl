{{- define "renovate.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default (include "sre-agent.name" .) -}}
{{- end -}}

{{/* The generated Renovate configuration (global configuration of a self-hosted run), as a dict. */}}
{{- define "renovate.config" -}}
{{- $c := .Values.config -}}
{{- $g := .Values.global.renovate -}}
{{- $org := required "renovate.config.organization is required" $c.organization -}}
{{- $project := required "renovate.config.project is required" $c.project -}}
{{- $cfg := dict
  "platform" "azure"
  "endpoint" (printf "https://dev.azure.com/%s/" $org)
  "repositories" (list)
  "onboarding" false
  "requireConfig" "optional"
  "extends" (list "config:recommended")
  "enabledManagers" $c.enabledManagers
  "branchPrefix" ($g.branchPrefix | default "renovate/")
  "labels" (list "dependencies")
  "prConcurrentLimit" $c.prConcurrentLimit
  "prHourlyLimit" $c.prHourlyLimit
  "rebaseWhen" "conflicted"
  "automerge" false
  "platformAutomerge" false
  "dependencyDashboard" false
  "semanticCommits" "disabled"
  "packageRules" (list
    (dict "matchUpdateTypes" (list "pin") "addLabels" (list "pin") "prPriority" 4)
    (dict "matchUpdateTypes" (list "patch") "addLabels" (list "patch") "prPriority" 3)
    (dict "matchUpdateTypes" (list "minor") "addLabels" (list "minor") "prPriority" 2)
    (dict "matchUpdateTypes" (list "digest") "addLabels" (list "digest") "prPriority" 1)
    (dict "matchUpdateTypes" (list "major") "addLabels" (list "major") "prPriority" 0)
  ) -}}
{{- if $c.groupUpdates -}}
{{- $rules := get $cfg "packageRules" -}}
{{- $rules = append $rules (dict "matchPackageNames" (list "*") "matchUpdateTypes" (list "minor" "patch" "digest" "pin") "groupName" "all non-major dependencies" "groupSlug" "non-major") -}}
{{- $rules = append $rules (dict "matchPackageNames" (list "*") "matchUpdateTypes" (list "major") "groupName" "all major dependencies" "groupSlug" "all") -}}
{{- $_ := set $cfg "packageRules" $rules -}}
{{- /* config:recommended groups monorepo packages by itself; without this a repository with .NET packages gets one pull request per monorepo besides the two groups. */ -}}
{{- $_ := set $cfg "ignorePresets" (list "group:monorepos" "group:recommended" "group:allNonMajor") -}}
{{- end -}}
{{- if $c.packageRules -}}
{{- $_ := set $cfg "packageRules" (concat (get $cfg "packageRules") $c.packageRules) -}}
{{- end -}}
{{- $repos := list -}}
{{- if not $g.repositories -}}{{- fail "global.renovate.repositories needs at least one repository when Renovate is enabled" -}}{{- end -}}
{{- range $g.repositories -}}
{{- $repos = append $repos (printf "%s/%s" $project .) -}}
{{- end -}}
{{- $_ := set $cfg "repositories" $repos -}}
{{- if $g.dryRun -}}{{- $_ := set $cfg "dryRun" "full" -}}{{- end -}}
{{- toJson (mergeOverwrite $cfg $c.extra) -}}
{{- end -}}
