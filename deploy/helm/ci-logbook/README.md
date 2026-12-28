# ci-logbook

Deploys [ci-logbook](https://github.com/Depthmark/ci-logbook): it receives GitHub's signed `workflow_job` webhooks, decides from your capture policy which job logs to keep, and stores each one once on a volume.

## Install

Needs Kubernetes 1.30 or later, and a GitHub App with Actions (read) and Metadata (read), subscribed to `workflow_job`.

1. Put the App's private key and its webhook secret in a Secret. The chart never holds either one:
   ```bash
   kubectl -n ci-logbook create secret generic ci-logbook \
     --from-file=private-key.pem --from-file=webhook-secret
   ```
2. Create a PersistentVolumeClaim for the logs, here `ci-logbook-logs`. The chart never makes or deletes it. Two pods share its volume during an update, so with more than one node use a `ReadWriteMany` volume or one tied to a node. The volume must support hard links, as local disks and NFS do and SMB shares do not.
3. Write `values.yaml`:
   ```yaml
   webhook:
     existingSecret: ci-logbook
   storage:
     existingClaim: ci-logbook-logs
   token:
     source: app
     app:
       id: 123456
       existingSecret: ci-logbook
   policy:
     apiVersion: logbook/v1
     kind: CapturePolicy
     rules:
       - name: hosted-raw
         match:
           runner.class: github-hosted
         capture: {mode: raw, class: ops}
   ```
4. Install the chart:
   ```bash
   helm install ci-logbook oci://ghcr.io/depthmark/charts/ci-logbook -n ci-logbook -f values.yaml
   ```
5. Let GitHub reach `POST /webhook`, with `httproute` or your own route, and set that URL on the App.

## Read a stored log

Each stored log has a `log stored` line, with its `key` and the SHA-256 of its content, `content_sha256`. The logbook image has no shell, so read the volume from a pod of your own:

1. Start it, as the user that owns the files:
   ```bash
   kubectl -n ci-logbook apply -f - <<'EOF'
   apiVersion: v1
   kind: Pod
   metadata: {name: read-logs}
   spec:
     automountServiceAccountToken: false
     securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
     containers:
       - name: read-logs
         image: busybox:1.37
         command: [sleep, "3600"]
         securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
         volumeMounts: [{name: logs, mountPath: /logs, readOnly: true}]
     volumes: [{name: logs, persistentVolumeClaim: {claimName: ci-logbook-logs}}]
   EOF
   ```
2. Read a log, or check it against `content_sha256`:
   ```bash
   kubectl -n ci-logbook exec read-logs -- gunzip -c "/logs/$KEY"
   kubectl -n ci-logbook exec read-logs -- sh -c 'gunzip -c "/logs/$1" | sha256sum' sh "$KEY"
   ```
3. Delete the pod: `kubectl -n ci-logbook delete pod read-logs`.

When a job has no log, its `log not stored` line says why in `code`:

| Code | Means |
| --- | --- |
| `log_missing` | GitHub had no log for 30 minutes after the job ended |
| `capture_failed` | Another error lasted 30 minutes: `error` names it |
| `log_too_large` | The log is over 5 GiB |
| `stopped` | logbook stopped first: redeliver the delivery `delivery_id` from the App's settings |

Until then, logbook tries again. Each failed attempt is a `log not stored yet` warning, whose `error` names the cause, such as a blocked connection. A log GitHub has not published yet is not one: it shows at `log_level: debug` only.

## Look for secrets in the stored logs

Name one scanner or more. Each runs its vendor's own image beside logbook, and reads every log once it is stored:

```yaml
scanners:
  - template: betterleaks
```

A finding is a `secret found in a job log` line, with the scanner, its rule and the line number, never the secret. A log a scanner could not read whole, or in `scanTimeoutSeconds`, is a `log not scanned` line, and never counts as clean.

| Template | Found, of 585 fake secrets | Real job logs with a false alarm, of 65 | Time for 100 MB |
| --- | --- | --- | --- |
| `betterleaks` | 91% | 1 | 3 s |
| `gitleaks` | 85% | 5 | 69 s |
| `trufflehog` | 72% | 5 | 5 s |
| `kingfisher` | 70% | 0 | 11 s |

Measured on 2026-12-26 with 13 kinds of secret, written plainly and in base64 up to three times over. No scanner finds most passwords that have no known format.

To run another scanner, leave `template` out and set `name`, `version`, `image` with its digest, and `command`, to which the log's path is added. It must write SARIF 2.1.0 on its standard output, and its image needs `sh` and `timeout`. The [contract](../../../spec/scanner-v1.md) says the rest.

The templates' commands call no outside service. A scanner shares the pod's network all the same, so limit it with a network policy. The chart's own, `networkPolicy.enabled`, leaves port 443 open to every address: with Cilium, write a policy that names the hosts instead.

## Choose where tokens come from

| Source | Set | logbook holds |
| --- | --- | --- |
| The App's key in a Secret | `token.source: app`, `token.app.existingSecret` | The key |
| The App's key in Azure Key Vault | `token.source: app`, `token.app.keyVault` | Nothing: it asks Key Vault to sign, as the pod's ServiceAccount |
| A github-sts broker | `token.source: sts`, `token.sts` | Nothing: it shows github-sts each of the pod's ServiceAccount tokens once, and revokes GitHub's token a minute after its last use, or later when few of them are left |

## See whether logbook keeps up

Set `grafanaDashboards.enabled: true`. Grafana's dashboard sidecar then loads every dashboard of [`dashboards/`](dashboards/):

| Dashboard | Shows |
| --- | --- |
| CI Logbook overview | Jobs that arrive and finish, the time spent in each stage, jobs with no log, and possible secrets |
| CI Logbook scans | Whether the scanners keep up, what limits them, and the logs that were not scanned |

They read logbook's logs from Loki, so your log collector must set the labels `namespace` and `container`. The second one also reads the metrics below from Prometheus. Without the sidecar, import the files in Grafana.

To group them in a Grafana folder, set `grafanaDashboards.annotations: {grafana_folder: CI Logbook}`. Grafana's own chart needs `sidecar.dashboards.folderAnnotation: grafana_folder` and `sidecar.dashboards.provider.foldersFromFilesStructure: true` for that.

## See whether the scanners keep up

Set `monitoring.enabled: true`. The Prometheus Operator then reads the pod's metrics, on port 9090, which neither the Service nor the route serves. With `networkPolicy.enabled`, name Prometheus in `networkPolicy.metricsFrom` too.

| Metric | Answers |
| --- | --- |
| `logbook_jobs{stage}` | How many logs wait for a scan (`scan_waiting`), and is one being scanned (`scanning`) |
| `logbook_scan_wait_seconds` | How long logs wait |
| `logbook_scan_duration_seconds{scanner}` | How long each scanner takes. The `rate` of its `_sum` is the share of time it is busy: at 1, logs pile up |
| `logbook_scan_log_bytes` | How big the logs are |
| `logbook_scan_failures_total{scanner,reason}` | Why logs were not scanned |

One log is scanned at a time, by all the scanners at once. The log is stored whatever happens to its scan. Its `log not scanned` line and its trace have the same reason, as `code`:

| Reason | Means | Do |
| --- | --- | --- |
| `backlog` | 1,000 logs were waiting already | Give the busiest scanner more CPU, or remove it |
| `timeout` | The scanner ran out of time | The same, or raise the time a scan may take |
| `scanner_failed` | The scanner broke, mostly for lack of memory | Read its container's log, and raise its memory |
| `stopped` | `logbook` stopped first | Redeliver the job's delivery from the App's settings |
| `copy_failed`, `bad_answer` | The log could not be passed on, or the answer not be read | Read the line's `error` |

## Rotate the webhook secret

1. Add the new secret to the same Secret, under another key, and set `webhook.nextSecretKey` to that key. Both secrets are now accepted.
2. Change the secret on the GitHub App.
3. Set `webhook.secretKey` to the new key, clear `webhook.nextSecretKey`, then remove the old key.

A pod reads its Secrets when it starts. A change to the values restarts it; a change to a Secret alone does not.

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
