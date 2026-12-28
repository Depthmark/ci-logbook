# ci-logbook

Deploys [ci-logbook](https://github.com/Depthmark/ci-logbook): it receives GitHub's signed `workflow_job` webhooks, decides from your capture policy which job logs to keep, and stores each one once on a volume.

## Install

[Install logbook](https://depthmark.io/ci-logbook/get-started/install/) says what the chart needs: a GitHub App, a Secret, a volume and a capture policy. Then:

```bash
helm install ci-logbook oci://ghcr.io/depthmark/charts/ci-logbook -n ci-logbook -f values.yaml
```

| You want to | Go to |
| --- | --- |
| Choose where GitHub tokens come from | [GitHub tokens](https://depthmark.io/ci-logbook/integrations/github-tokens/) |
| Look for secrets in the stored logs | [Secret scanners](https://depthmark.io/ci-logbook/integrations/secret-scanners/) |
| Load the dashboards, or read the metrics | [Grafana and Prometheus](https://depthmark.io/ci-logbook/integrations/grafana-and-prometheus/) |
| Read a stored log | [Read a stored log](https://depthmark.io/ci-logbook/operations/read-a-stored-log/) |
| Rotate the webhook secret | [Rotate the webhook secret](https://depthmark.io/ci-logbook/operations/rotate-the-webhook-secret/) |

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` | Affinity rules |
| config | object | `{}` | Other `logbook` settings, written as in its own configuration file: `server.log_level`, `server.shutdown_timeout`, `webhook.max_body_bytes`, `queue.capacity`, `github.api_url` and `runner.classes` |
| fullnameOverride | string | `""` | Replaces the full resource name |
| grafanaDashboards.annotations | object | `{}` | ConfigMap annotations, such as the one your Grafana's sidecar reads a folder's name from |
| grafanaDashboards.enabled | bool | `false` | Create a ConfigMap with the Grafana dashboards, labelled `grafana_dashboard: "1"`. They read logbook's logs from Loki |
| httproute.annotations | object | `{}` | HTTPRoute annotations |
| httproute.enabled | bool | `false` | Create an HTTPRoute that publishes `POST /webhook`, and nothing else |
| httproute.hostnames | list | `[]` | Hostnames the route answers on. Required when enabled |
| httproute.parentRefs | list | `[]` | Gateways the route attaches to. Required when enabled |
| image.digest | string | `""` | Image digest (`sha256:...`). When set, it replaces the tag |
| image.pullPolicy | string | `"IfNotPresent"` | Image pull policy |
| image.registry | string | `"ghcr.io"` | Image registry |
| image.repository | string | `"depthmark/ci-logbook"` | Image repository |
| image.tag | string | `""` | Image tag (defaults to the chart's appVersion) |
| imagePullSecrets | list | `[]` | Image pull secrets for a private registry |
| monitoring.enabled | bool | `false` | Create a PodMonitor, so that the Prometheus Operator reads the metrics |
| monitoring.labels | object | `{}` | PodMonitor labels, such as the one your Prometheus selects by |
| nameOverride | string | `""` | Replaces the chart name in resource names |
| networkPolicy.enabled | bool | `false` | Create a NetworkPolicy: in on the webhook port, out to DNS and port 443 |
| networkPolicy.extraEgress | list | `[]` | Egress rules added to DNS and port 443 |
| networkPolicy.ingressFrom | list | `[]` | Peers that may reach the webhook port. Empty lets every peer in |
| networkPolicy.metricsFrom | list | `[]` | Peers that may reach the metrics port, such as Prometheus. Empty lets none in |
| nodeSelector | object | `{}` | Node selector |
| podAnnotations | object | `{}` | Pod annotations |
| podLabels | object | `{}` | Pod labels |
| podSecurityContext.fsGroup | int | `65532` |  |
| podSecurityContext.fsGroupChangePolicy | string | `"OnRootMismatch"` |  |
| podSecurityContext.runAsGroup | int | `65532` |  |
| podSecurityContext.runAsNonRoot | bool | `true` |  |
| podSecurityContext.runAsUser | int | `65532` |  |
| podSecurityContext.seccompProfile.type | string | `"RuntimeDefault"` |  |
| policy | object | `{}` | The capture policy, a `logbook/v1` `CapturePolicy` document. Required. A `runner.class` it names is `github-hosted`, `self-hosted`, `unknown`, `none` or one of `config.runner.classes` |
| replicaCount | int | `1` | Number of pods. Each keeps its own queue, in memory |
| resources.limits.cpu | string | `"500m"` |  |
| resources.limits.memory | string | `"128Mi"` |  |
| resources.requests.cpu | string | `"10m"` |  |
| resources.requests.memory | string | `"32Mi"` |  |
| scanDecode | bool | `true` | Decode what a log holds as hex or as a list of numbers, the way stolen secrets are printed past GitHub's masking, so that the scanners can find it. The stored log does not change |
| scanHonorIgnoreComments | bool | `false` | Let a comment such as `gitleaks:allow` hide a secret from the scanner `template`s. Any job can print one, so leave it off unless you trust every job |
| scanLeakRules | bool | `false` | Also report how a job looks when it hands out secrets: a text printed as hex or numbers, a script that calls a tunnel or a bare IP address, or `toJSON(secrets)`. Read by the templates `betterleaks` and `gitleaks` only. Off, since such a finding is a reason to look at the job, not always a secret |
| scanTimeoutSeconds | int | `600` | Seconds the scanners get for one log, all together. A log that needs longer is stored, and reported as not scanned |
| scanners | list | `[]` | Secret scanners that read each stored log, each in a container of its own. An entry is `template: betterleaks`, `gitleaks`, `kingfisher` or `trufflehog`, or your own `name`, `version`, `image` with its digest, `command` and `okExitCodes`. `resources` replaces the defaults: a limit of 1 CPU and 1Gi |
| securityContext.allowPrivilegeEscalation | bool | `false` |  |
| securityContext.capabilities.drop[0] | string | `"ALL"` |  |
| securityContext.readOnlyRootFilesystem | bool | `true` |  |
| service.annotations | object | `{}` | Service annotations |
| service.port | int | `8080` | Service port |
| service.type | string | `"ClusterIP"` | Service type |
| serviceAccount.annotations | object | `{}` | ServiceAccount annotations |
| serviceAccount.create | bool | `true` | Create a ServiceAccount |
| serviceAccount.name | string | `""` | ServiceAccount name (defaults to the full name) |
| storage.existingClaim | string | `""` | Existing PersistentVolumeClaim job logs are stored on. Required. The chart never makes or deletes it, so uninstalling the chart keeps the logs |
| terminationGracePeriodSeconds | int | `30` | Seconds a stopping pod gets. Keep it over 13 plus `config.server.shutdown_timeout` (15 by default) |
| token.app.clientId | string | `""` | Client ID. Set this or `id` |
| token.app.existingSecret | string | `""` | Existing Secret that holds the App's private key. Set this or `keyVault.keyId` |
| token.app.id | int | `0` | App ID. Set this or `clientId` |
| token.app.keyVault.clientId | string | `""` | Client ID of the managed identity that may sign with it |
| token.app.keyVault.keyId | string | `""` | URL of the App's key in Azure Key Vault, which signs without giving the key out |
| token.app.keyVault.tenantId | string | `""` | Microsoft Entra tenant ID of that identity |
| token.app.secretKey | string | `"private-key.pem"` | Key of the PEM in that Secret |
| token.source | string | `""` | Where installation tokens come from: `app` (logbook's own GitHub App) or `sts` (a github-sts broker). Required |
| token.sts.app | string | `""` | GitHub App github-sts uses. Leave empty when it has only one |
| token.sts.audience | string | `"github-sts"` | Audience of the ServiceAccount tokens shown to github-sts |
| token.sts.identity | string | `""` | Trust policy github-sts selects |
| token.sts.tokenFiles | int | `20` | How many ServiceAccount tokens the pod holds. github-sts accepts each one once, and Kubernetes renews them after about 9 minutes. Set as many as repositories run jobs in the same 10 minutes: with fewer, some logs wait for the renewal |
| token.sts.url | string | `""` | github-sts URL, `https` only |
| tolerations | list | `[]` | Tolerations |
| webhook.existingSecret | string | `""` | Existing Secret that holds the webhook secret GitHub signs deliveries with. Required |
| webhook.nextSecretKey | string | `""` | Key of the secret that replaces it, in the same Secret. Set it during a rotation only: both are then accepted |
| webhook.secretKey | string | `"webhook-secret"` | Key of the webhook secret in that Secret |
