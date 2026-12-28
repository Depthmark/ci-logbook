---
title: Follow a job
description: "Find what became of a job's log, and get back one that logbook missed."
translationKey: follow-a-job
weight: 2
---

logbook logs JSON on stdout. Every line about a job has the `trace_id` that GitHub got in the answer to its delivery, and each job to store ends with one [`job finished`](../../reference/log-lines/#job-finished) line.

## Find it in Loki {#find-it-in-loki}

With logbook in the namespace `ci-logbook`:

| To find | Query |
| --- | --- |
| One job, from the answer GitHub shows for its delivery | `{namespace="ci-logbook"} \| json \| trace_id="<trace_id>"` |
| Jobs that waited over a minute for a scan | `{namespace="ci-logbook"} \| json \| msg="job finished" \| scan_wait_ms > 60000` |
| Jobs with no stored log | `{namespace="ci-logbook"} \| json \| msg="job finished" \| result!~"stored\|already_stored"` |

## Why there is no log {#why-there-is-no-log}

A `log not stored` line says why in `code`:

| Code | Means |
| --- | --- |
| `log_missing` | GitHub had no log for 30 minutes after the job ended |
| `capture_failed` | Another error lasted 30 minutes: `error` names it |
| `log_too_large` | The log is over 5 GiB |
| `stopped` | logbook stopped first: [redeliver the job](#redeliver-a-job) |

Until then, logbook tries again. Each failed attempt is a `log not stored yet` warning, whose `error` names the cause, such as a blocked connection. A log GitHub has not published yet is not one: it shows at `log_level: debug` only.

No line at all? The policy did not select the job: its `capture decided` line has `"mode":"metadata"`, and names the rules that matched. Without that line either, the delivery never arrived or was [refused](../../reference/log-lines/#answers-to-github): look at it on the App's Advanced page.

## Redeliver a job {#redeliver-a-job}

GitHub does not retry a delivery. To get the log of a job that logbook missed, find its `delivery_id` on the App's Advanced page and choose Redeliver.
