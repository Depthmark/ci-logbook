---
title: Log lines
description: "The lines logbook writes about each job, and the answers it gives GitHub."
translationKey: log-lines
weight: 2
---

logbook writes one JSON object per line on stdout. Match on `msg`, `code` and `event`, which keep their meaning.

## Lines about a job {#lines-about-a-job}

| `msg` | When |
| --- | --- |
| `capture decided` | The job is in the queue. `mode`, `class`, `rule` and `rules` say what the policy decided |
| `capture not queued` | The job was refused, with `queue_full` or `queue_unavailable` as `code` |
| `log stored`, `log already stored` | The log is on the volume, at `key` |
| `log not stored yet` | An attempt failed. Another one follows, after `retry_in` |
| `log not stored` | There is no log. [`code`](../../operations/follow-a-job/#why-there-is-no-log) says why |
| `log scanned`, `log not scanned` | One line for each scanner. [`code`](../../operations/scan-backlog/#why-a-log-was-not-scanned) says why a log was not scanned |
| `secret found in a job log` | A scanner found a secret. `event` is `depthmark.logbook.security` |
| `job finished` | The last line of the job |

## `job finished` {#job-finished}

| Key | Says |
| --- | --- |
| `result` | `stored` or `already_stored`. Otherwise there is no log: `log_missing`, `log_too_large`, `capture_failed` or `stopped` |
| `queued_ms`, `captured_ms` | The time in the queue, then until the log was stored or given up |
| `scan_wait_ms`, `scanned_ms` | The time until its scan started, then the scan |
| `scan_status`, `findings` | `ok` when every scanner read the whole log, and the possible secrets found |
| `attempts`, `content_bytes` | The downloads tried, and the size of the log |

## Answers to GitHub {#answers-to-github}

Each answer has a `trace_id`. A refusal is a `webhook refused` or `webhook payload refused` line, with the reason that GitHub does not get.

| Status | `status` or `code` | Means |
| --- | --- | --- |
| 202 | `queued` | The policy decided on the job |
| 202 | `ignored` | Not the end of a job, so there is nothing to do |
| 400 | `malformed_delivery`, `malformed_payload` | The delivery can't be read |
| 401 | `invalid_signature` | The webhook secrets of GitHub and logbook differ |
| 405, 413, 415 | `method_not_allowed`, `body_too_large`, `unsupported_media_type` | The request is not a delivery logbook accepts |
| 503 | `queue_full`, `queue_unavailable` | The job was not queued. [Redeliver it](../../operations/follow-a-job/#redeliver-a-job) later |
