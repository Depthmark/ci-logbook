---
title: Metrics
description: "Every Prometheus series that logbook exports on /metrics, with its type and labels."
translationKey: metrics
weight: 3
---

`GET /metrics` answers on `metrics.port`, 9090 by default. [Grafana and Prometheus](../../integrations/grafana-and-prometheus/#metrics) says how to read it.

| Metric | Type | Labels | Says |
| --- | --- | --- | --- |
| `logbook_jobs` | gauge | `stage`: `scan_waiting` or `scanning` | Logs in each stage now |
| `logbook_scans_total` | counter | `scanner`, `status`: `ok`, `failed` or `timeout` | Scans |
| `logbook_scan_findings_total` | counter | `scanner` | Possible secrets found |
| `logbook_scan_failures_total` | counter | `scanner`, [`reason`](../../operations/scan-backlog/#why-a-log-was-not-scanned) | Logs that were not scanned |
| `logbook_scan_wait_seconds` | histogram | | How long a stored log waited for its scan |
| `logbook_scan_duration_seconds` | histogram | `scanner` | How long a scanner took |
| `logbook_scan_log_bytes` | histogram | | The size of the logs given to the scanners |
| `logbook_check_runs_total` | counter | `result`: `written` or `failed` | Check runs about a found secret |

The time a log takes to be stored is not a metric yet. It is in the [`job finished`](../log-lines/#job-finished) line, which the overview dashboard reads.
