---
title: Configuration
description: "Every setting of logbook, its default and the environment variable that replaces it."
translationKey: configuration
weight: 1
---

The Helm chart writes these settings from its own values. Read this page to run logbook without the chart, or to know what a value of `config` means.

logbook reads the YAML file that its `-config` flag names, then the environment. A variable wins over the file, and its name is the setting's: `server.log_level` is `LOGBOOK_SERVER_LOG_LEVEL`. `runner.classes` and `scan.scanners` can only be set in the file.

A mistake stops the start: a key logbook does not know, a value out of its range, or a missing file.

## Server and webhook {#server-and-webhook}

| Setting | Default | Says |
| --- | --- | --- |
| `server.host` | `0.0.0.0` | The address logbook listens on |
| `server.port` | `8080` | The port of `POST /webhook`, `/health` and `/ready` |
| `server.log_level` | `info` | `debug`, `info`, `warn` or `error` |
| `server.shutdown_timeout` | `15s` | How long a stop waits for requests, from `1s` to `5m` |
| `webhook.secret_file` | Required | The file of the webhook secret |
| `webhook.next_secret_file` | None | The file of the secret that replaces it, [during a rotation](../../operations/rotate-the-webhook-secret/) |
| `webhook.max_body_bytes` | `1048576` | The largest delivery accepted, from 1 KiB to 25 MiB |

## Jobs and storage {#jobs-and-storage}

| Setting | Default | Says |
| --- | --- | --- |
| `policy.file` | Required | The file of the [capture policy](../../concepts/capture-policy/) |
| `runner.classes` | None | Your [runner classes](../../concepts/capture-policy/#runner-classes), each with a `name` and `labels`, `groups` or both |
| `queue.capacity` | `10000` | How many jobs can wait, up to 1,000,000. A job over it is refused, and GitHub shows its delivery as failed |
| `storage.fs.dir` | Required | The absolute path of the folder the logs are stored in |
| `github.api_url` | `https://api.github.com` | The REST API. On GitHub Enterprise Server: `https://<host>/api/v3` |

## Tokens {#tokens}

[GitHub tokens](../../integrations/github-tokens/) says which source to choose.

| Setting | With source | Says |
| --- | --- | --- |
| `token.source` | | `app` or `sts`. Required |
| `token.app.id`, `token.app.client_id` | `app` | The App. Set one of them |
| `token.app.private_key_file` | `app` | The file of the App's key. Set this or `key_vault.key_id` |
| `token.app.key_vault.key_id` | `app` | The URL of the App's key in Azure Key Vault |
| `token.app.key_vault.client_id`, `tenant_id` | `app` | The managed identity that may sign with it |
| `token.app.key_vault.token_file` | `app` | The identity's token file. `AZURE_FEDERATED_TOKEN_FILE` when empty |
| `token.sts.url` | `sts` | The address of github-sts |
| `token.sts.identity` | `sts` | The trust policy github-sts selects |
| `token.sts.app` | `sts` | The App github-sts uses, when it has more than one |
| `token.sts.token_dir` | `sts` | The folder of the ServiceAccount tokens, one file each |

## Scans and alerts {#scans-and-alerts}

| Setting | Default | Says |
| --- | --- | --- |
| `scan.spool_dir` | None | The folder scanners read logs from. Required with a scanner |
| `scan.timeout` | `10m` | The time all the scanners get for one log, from `1s` to `1h` |
| `scan.decode` | `true` | [Decode hex and numbers](../../integrations/secret-scanners/#hidden-secrets) for the scanners |
| `scan.scanners` | None | Each scanner's `name`, `version`, `image` with its digest, and `results_dir` |
| `alert.check_run.enabled` | `false` | Write [a check run](../../operations/found-secrets/#the-check-run) when a secret is found |
| `alert.check_run.sts_identity` | None | The trust policy that allows `checks: write`. Required with `token.source: sts` |

## Metrics and traces {#metrics-and-traces}

| Setting | Default | Says |
| --- | --- | --- |
| `metrics.port` | `9090` | The port of `GET /metrics`. Keep it private |
| `tracing.endpoint` | None | The collector's OTLP over HTTP address. Empty, nothing is traced |
| `tracing.sample_ratio` | `1` | The share of the jobs traced, over 0 and up to 1 |

A header the collector needs goes in `OTEL_EXPORTER_OTLP_HEADERS`.
