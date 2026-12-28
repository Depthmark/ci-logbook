{{- define "ci-logbook.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* The release name alone when it already contains the chart name. */}}
{{- define "ci-logbook.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "ci-logbook.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "ci-logbook.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ci-logbook.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ci-logbook.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "ci-logbook.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ci-logbook.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "ci-logbook.image" -}}
{{- $repo := .Values.image.repository -}}
{{- with .Values.image.registry }}{{ $repo = printf "%s/%s" . $repo }}{{ end -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $repo .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{/* Audience of the ServiceAccount token the chosen token source presents.
Empty for a PEM key, which needs no such token. */}}
{{- define "ci-logbook.tokenAudience" -}}
{{- if eq .Values.token.source "sts" -}}
{{- .Values.token.sts.audience -}}
{{- else if .Values.token.app.keyVault.keyId -}}
api://AzureADTokenExchange
{{- end -}}
{{- end }}

{{/* logbook's configuration file: `config`, plus what the chart mounts. */}}
{{- define "ci-logbook.config" -}}
{{- $config := deepCopy .Values.config -}}
{{- $_ := set $config "server" (merge (dict "port" 8080) ($config.server | default dict)) -}}
{{- $webhook := merge (dict "secret_file" "/etc/ci-logbook/webhook/current") ($config.webhook | default dict) -}}
{{- if .Values.webhook.nextSecretKey -}}
{{- $_ := set $webhook "next_secret_file" "/etc/ci-logbook/webhook/next" -}}
{{- end -}}
{{- $_ := set $config "webhook" $webhook -}}
{{- $_ := set $config "policy" (dict "file" "/etc/ci-logbook/config/policy.yaml") -}}
{{- $_ := set $config "storage" (dict "fs" (dict "dir" "/var/lib/ci-logbook")) -}}
{{- $token := dict "source" .Values.token.source -}}
{{- if eq .Values.token.source "sts" -}}
{{- with .Values.token.sts -}}
{{- $sts := dict "url" .url "identity" .identity "token_dir" "/var/run/secrets/ci-logbook" -}}
{{- if .app }}{{ $_ := set $sts "app" .app }}{{ end -}}
{{- $_ := set $token "sts" $sts -}}
{{- end -}}
{{- else -}}
{{- with .Values.token.app -}}
{{- $app := dict -}}
{{- if .id }}{{ $_ := set $app "id" (int64 .id) }}{{ end -}}
{{- if .clientId }}{{ $_ := set $app "client_id" .clientId }}{{ end -}}
{{- if .existingSecret -}}
{{- $_ := set $app "private_key_file" "/etc/ci-logbook/app/private-key.pem" -}}
{{- else -}}
{{- $_ := set $app "key_vault" (dict "key_id" .keyVault.keyId "client_id" .keyVault.clientId "tenant_id" .keyVault.tenantId "token_file" "/var/run/secrets/ci-logbook/token") -}}
{{- end -}}
{{- $_ := set $token "app" $app -}}
{{- end -}}
{{- end -}}
{{- $_ := set $config "token" $token -}}
{{- if .Values.scanners -}}
{{- $scanners := list -}}
{{- range (include "ci-logbook.scanners" . | fromYaml).scanners -}}
{{- $scanners = append $scanners (dict "name" .name "version" .version "image" .image "results_dir" (printf "/var/spool/ci-logbook-results/%s" .name)) -}}
{{- end -}}
{{- $_ := set $config "scan" (dict "spool_dir" "/var/spool/ci-logbook" "timeout" (printf "%ds" (int .Values.scanTimeoutSeconds)) "decode" .Values.scanDecode "scanners" $scanners) -}}
{{- end -}}
{{- toYaml $config -}}
{{- end }}

{{/* `scanners`, each complete: its template filled in, its defaults set. */}}
{{- define "ci-logbook.scanners" -}}
{{- $templates := .Files.Get "files/scanners.yaml" | fromYaml -}}
{{- $scanners := list -}}
{{- $names := dict "logbook" "logbook's own container" -}}
{{- $readsRules := "" -}}
{{- range $i, $s := .Values.scanners -}}
{{- $at := printf "scanners[%d]" $i -}}
{{- $scanner := deepCopy $s -}}
{{- if $s.template -}}
{{- if not (hasKey $templates $s.template) -}}
{{- fail (printf "%s.template %q is unknown: use one of %s, or set name, version, image and command" $at $s.template (keys $templates | sortAlpha | join ", ")) -}}
{{- end -}}
{{- range list "name" "version" "image" "command" "okExitCodes" -}}
{{- if hasKey $s . -}}
{{- fail (printf "%s.%s cannot be set with %s.template, whose image and command were tested together: leave template out to run your own" $at . $at) -}}
{{- end -}}
{{- end -}}
{{- $scanner = merge $scanner (dict "name" $s.template) (get $templates $s.template) -}}
{{- if not $.Values.scanHonorIgnoreComments -}}
{{- $_ := set $scanner "command" (concat $scanner.command $scanner.noIgnoreComments) -}}
{{- end -}}
{{- else -}}
{{- range list "name" "version" "image" "command" -}}
{{- if not (get $s .) -}}
{{- fail (printf "%s.%s is required without %s.template" $at . $at) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- with get $names $scanner.name -}}
{{- fail (printf "%s.name %q is taken by %s" $at $scanner.name .) -}}
{{- end -}}
{{- $_ := set $names $scanner.name $at -}}
{{- $scanner = merge $scanner (dict "okExitCodes" (list 0) "resources" (dict "requests" (dict "cpu" "10m" "memory" "64Mi") "limits" (dict "cpu" "1" "memory" "1Gi"))) -}}
{{- $scanners = append $scanners $scanner -}}
{{- $readsRules = or $readsRules $scanner.rulesEnv -}}
{{- end -}}
{{- if and .Values.scanLeakRules (not $readsRules) -}}
{{- fail "scanLeakRules needs the template betterleaks or gitleaks in scanners: no other one reads these rules" -}}
{{- end -}}
{{- toYaml (dict "scanners" $scanners) -}}
{{- end }}

{{/* What logbook would refuse at startup, refused here with the value's name.
values.schema.json covers types and unknown values; required ones are here,
since a schema would also refuse a bare `helm lint`. */}}
{{- define "ci-logbook.validate" -}}
{{- with .Values.webhook -}}
{{- if not .existingSecret -}}
{{- fail "webhook.existingSecret is required: the Secret that holds the webhook secret GitHub signs deliveries with" -}}
{{- end -}}
{{- if eq .secretKey .nextSecretKey -}}
{{- fail "webhook.nextSecretKey must differ from webhook.secretKey" -}}
{{- end -}}
{{- end -}}
{{- if not .Values.policy -}}
{{- fail "policy is required: a logbook/v1 CapturePolicy document" -}}
{{- end -}}
{{- if not .Values.storage.existingClaim -}}
{{- fail "storage.existingClaim is required: the PersistentVolumeClaim job logs are stored on" -}}
{{- end -}}
{{- if eq .Values.token.source "app" -}}
{{- with .Values.token.app -}}
{{- if and .id .clientId -}}
{{- fail "set token.app.id or token.app.clientId, not both" -}}
{{- end -}}
{{- if not (or .id .clientId) -}}
{{- fail "token.app.id or token.app.clientId is required when token.source is app" -}}
{{- end -}}
{{- if and .existingSecret .keyVault.keyId -}}
{{- fail "set token.app.existingSecret or token.app.keyVault.keyId, not both" -}}
{{- end -}}
{{- if not (or .existingSecret .keyVault.keyId) -}}
{{- fail "token.app.existingSecret or token.app.keyVault.keyId is required when token.source is app" -}}
{{- end -}}
{{- if and .keyVault.keyId (not (and .keyVault.clientId .keyVault.tenantId)) -}}
{{- fail "token.app.keyVault.clientId and token.app.keyVault.tenantId are required with token.app.keyVault.keyId" -}}
{{- end -}}
{{- end -}}
{{- else if eq .Values.token.source "sts" -}}
{{- with .Values.token.sts -}}
{{- if not (and .url .identity .audience) -}}
{{- fail "token.sts.url, token.sts.identity and token.sts.audience are required when token.source is sts" -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- fail "token.source is required: app or sts" -}}
{{- end -}}
{{- if .Values.httproute.enabled -}}
{{- if not (and .Values.httproute.parentRefs .Values.httproute.hostnames) -}}
{{- fail "httproute.parentRefs and httproute.hostnames are required when httproute.enabled is true" -}}
{{- end -}}
{{- end -}}
{{- end }}
