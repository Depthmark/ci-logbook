# ci-logbook

Runner-agnostic evidence archive for CI job logs. It records every workflow run, writes selected job logs once to WORM storage on Azure, AWS or GCP with signed manifests, and reconciles the archive against the GitHub audit log.

Status: preview. `logbook` decides which job logs to keep and stores each one once, on a Kubernetes volume. The cloud sinks, the signed manifests and the reconciliation are not built yet.

## Deploy

Install it with the [Helm chart](deploy/helm/ci-logbook/README.md), which has the same version as `logbook`. It also says how to [read a stored log](deploy/helm/ci-logbook/README.md#read-a-stored-log).

## Alert on found secrets

`logbook` has the [scanners you configure](spec/scanner-v1.md) read each stored log. When one finds a secret, no check fails, and an alert names the scanner, the rule and the line, never the secret:

| Who | Gets | Setting |
| --- | --- | --- |
| The platform team | One JSON log line per job, with `"event":"depthmark.logbook.security"`, and the metrics below | Always on |
| The repository | One `logbook / secrets in logs (<job>)` check run on the commit, which ends `neutral`. A public repository gets none, since everyone could then find the secret | `alert.check_run.enabled: true` |

`GET /metrics` answers on `metrics.port`, 9090 by default. Keep that port private.

| Metric | Counts |
| --- | --- |
| `logbook_scan_findings_total{scanner}` | Possible secrets found |
| `logbook_scans_total{scanner,status}` | Scans, by status: `ok`, `failed` or `timeout` |
| `logbook_check_runs_total{result}` | Check runs `written` or `failed` |

The check run takes a token of its own, for `checks: write` on the job's repository only:

- With `token.source: app`, add Checks (write) to the App, and have each organization approve it.
- With `token.source: sts`, set `alert.check_run.sts_identity` to a second trust policy, which allows `checks: write` and nothing else.

## Develop

| To | Run |
| --- | --- |
| Check the service | `make ci` |
| Check the chart without a cluster | `make -C deploy/helm ci` (needs `helm` and its `unittest` plugin) |
| Regenerate the chart's README | `make -C deploy/helm helm-docs` |
| Test the chart in `kind` | `make -C deploy/helm integration IMAGE=<local logbook image>` |

Merging the release pull request tags `v<version>`, and the Release workflow publishes the signed image, then the signed chart.

## License

[MIT](LICENSE)
