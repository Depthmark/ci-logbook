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

[More metrics](deploy/helm/ci-logbook/README.md#see-whether-the-scanners-keep-up) say whether the scanners keep up, and why a log was not scanned.

The check run takes a token of its own, for `checks: write` on the job's repository only:

- With `token.source: app`, add Checks (write) to the App, and have each organization approve it.
- With `token.source: sts`, set `alert.check_run.sts_identity` to a second trust policy, which allows `checks: write` and nothing else.

## Follow a job

`logbook` logs JSON on stdout. Every line about a job has the `trace_id` that GitHub got in the answer to its delivery, and each job to store ends with one `job finished` line:

| Key | Says |
| --- | --- |
| `result` | `stored` or `already_stored`. Otherwise there is no log: `log_missing`, `log_too_large`, `capture_failed` or `stopped` |
| `queued_ms`, `captured_ms` | The time in the queue, then until the log was stored or given up |
| `scan_wait_ms`, `scanned_ms` | The time until its scan started, then the scan |
| `scan_status`, `findings` | `ok` when every scanner read the whole log, and the possible secrets found |
| `attempts`, `content_bytes` | The downloads tried, and the size of the log |

In Loki, with `logbook` in the namespace `ci-logbook`:

| To find | Query |
| --- | --- |
| One job, from the answer GitHub shows for its delivery | `{namespace="ci-logbook"} \| json \| trace_id="<trace_id>"` |
| Jobs that waited over a minute for a scan | `{namespace="ci-logbook"} \| json \| msg="job finished" \| scan_wait_ms > 60000` |
| Jobs with no stored log | `{namespace="ci-logbook"} \| json \| msg="job finished" \| result!~"stored\|already_stored"` |

Metrics say that a stage is slow, and a trace says why for one job. Set `tracing.endpoint` to an OTLP over HTTP address, such as `http://tempo.monitoring:4318`, and each job to store becomes one trace, whose ID is its `trace_id`. Its spans are the queue, each attempt with its GitHub calls and its download, the wait for a scan, each scanner and the check run. With many jobs, `tracing.sample_ratio: 0.1` traces one in ten. No job waits for the collector.

GitHub does not retry a delivery. To get the log of a `stopped` job, redeliver its `delivery_id` from the App's Advanced page.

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
