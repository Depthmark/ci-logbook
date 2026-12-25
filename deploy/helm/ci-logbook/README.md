# ci-logbook

Deploys [ci-logbook](https://github.com/Depthmark/ci-logbook): it receives GitHub's signed `workflow_job` webhooks and decides, from your capture policy, which job logs to keep.

**Preview:** `logbook` 0.1.0 logs each decision but stores no log yet.

## Install

Needs Kubernetes 1.30 or later, and a GitHub App with Actions (read) and Metadata (read), subscribed to `workflow_job`.

1. Put the App's private key and its webhook secret in a Secret. The chart never holds either one:
   ```bash
   kubectl -n ci-logbook create secret generic ci-logbook \
     --from-file=private-key.pem --from-file=webhook-secret
   ```
2. Write `values.yaml`:
   ```yaml
   webhook:
     existingSecret: ci-logbook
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
3. Install the chart:
   ```bash
   helm install ci-logbook oci://ghcr.io/depthmark/charts/ci-logbook -n ci-logbook -f values.yaml
   ```
4. Let GitHub reach `POST /webhook`, with `httproute` or your own route, and set that URL on the App.

## Choose where tokens come from

| Source | Set | logbook holds |
| --- | --- | --- |
| The App's key in a Secret | `token.source: app`, `token.app.existingSecret` | The key |
| The App's key in Azure Key Vault | `token.source: app`, `token.app.keyVault` | Nothing: it asks Key Vault to sign, as the pod's ServiceAccount |
| A github-sts broker | `token.source: sts`, `token.sts` | Nothing: it exchanges the pod's ServiceAccount token |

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
| nameOverride | string | `""` | Replaces the chart name in resource names |
| networkPolicy.enabled | bool | `false` | Create a NetworkPolicy: in on the webhook port, out to DNS and port 443 |
| networkPolicy.extraEgress | list | `[]` | Egress rules added to DNS and port 443 |
| networkPolicy.ingressFrom | list | `[]` | Peers that may reach the webhook port. Empty lets every peer in |
| nodeSelector | object | `{}` | Node selector |
| podAnnotations | object | `{}` | Pod annotations |
| podLabels | object | `{}` | Pod labels |
| podSecurityContext.fsGroup | int | `65532` |  |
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
| securityContext.allowPrivilegeEscalation | bool | `false` |  |
| securityContext.capabilities.drop[0] | string | `"ALL"` |  |
| securityContext.readOnlyRootFilesystem | bool | `true` |  |
| service.annotations | object | `{}` | Service annotations |
| service.port | int | `8080` | Service port |
| service.type | string | `"ClusterIP"` | Service type |
| serviceAccount.annotations | object | `{}` | ServiceAccount annotations |
| serviceAccount.create | bool | `true` | Create a ServiceAccount |
| serviceAccount.name | string | `""` | ServiceAccount name (defaults to the full name) |
| terminationGracePeriodSeconds | int | `30` | Seconds a stopping pod gets. Keep it over 5 plus `config.server.shutdown_timeout` (15 by default) |
| token.app.clientId | string | `""` | Client ID. Set this or `id` |
| token.app.existingSecret | string | `""` | Existing Secret that holds the App's private key. Set this or `keyVault.keyId` |
| token.app.id | int | `0` | App ID. Set this or `clientId` |
| token.app.keyVault.clientId | string | `""` | Client ID of the managed identity that may sign with it |
| token.app.keyVault.keyId | string | `""` | URL of the App's key in Azure Key Vault, which signs without giving the key out |
| token.app.keyVault.tenantId | string | `""` | Microsoft Entra tenant ID of that identity |
| token.app.secretKey | string | `"private-key.pem"` | Key of the PEM in that Secret |
| token.source | string | `""` | Where installation tokens come from: `app` (logbook's own GitHub App) or `sts` (a github-sts broker). Required |
| token.sts.app | string | `""` | GitHub App github-sts uses. Leave empty when it has only one |
| token.sts.audience | string | `"github-sts"` | Audience of the ServiceAccount token shown to github-sts |
| token.sts.identity | string | `""` | Trust policy github-sts selects |
| token.sts.url | string | `""` | github-sts URL, `https` only |
| tolerations | list | `[]` | Tolerations |
| webhook.existingSecret | string | `""` | Existing Secret that holds the webhook secret GitHub signs deliveries with. Required |
| webhook.nextSecretKey | string | `""` | Key of the secret that replaces it, in the same Secret. Set it during a rotation only: both are then accepted |
| webhook.secretKey | string | `"webhook-secret"` | Key of the webhook secret in that Secret |
