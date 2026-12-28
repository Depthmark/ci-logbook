---
title: Scan backlog
description: "See whether the scanners keep up, and what to change when they do not."
translationKey: scan-backlog
weight: 4
---

One log is scanned at a time, by all the scanners at once. The log is stored whatever happens to its scan.

## See it {#see-it}

With [the metrics](../../integrations/grafana-and-prometheus/#metrics) on, these three say whether the scanners keep up:

| Metric | Answers |
| --- | --- |
| `logbook_jobs{stage}` | How many logs wait for a scan (`scan_waiting`), and is one being scanned (`scanning`) |
| `logbook_scan_wait_seconds` | How long logs wait |
| `logbook_scan_duration_seconds{scanner}` | How long each scanner takes. The `rate` of its `_sum` is the share of time it is busy: at 1, logs pile up |

## Why a log was not scanned {#why-a-log-was-not-scanned}

The `log not scanned` line and the job's trace have the reason, as `code`:

| Reason | Means | Do |
| --- | --- | --- |
| `backlog` | 1,000 logs were waiting already | Give the busiest scanner more CPU, or remove it |
| `timeout` | The scanner ran out of time | The same, or raise `scanTimeoutSeconds` |
| `scanner_failed` | The scanner broke, mostly for lack of memory | Read its container's log, and raise its memory |
| `stopped` | logbook stopped first | [Redeliver the job](../follow-a-job/#redeliver-a-job) |
| `copy_failed`, `bad_answer` | The log could not be passed on, or the answer not be read | Read the line's `error` |

Redelivering a job always scans its log again, stored or not.
