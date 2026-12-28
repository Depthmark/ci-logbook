---
title: Found secrets
description: "Who learns that a job printed a secret, and what the alert says."
translationKey: found-secrets
weight: 3
---

When a [scanner](../../integrations/secret-scanners/) finds a secret, no check fails. An alert names the scanner, the rule and the line, never the secret:

| Who | Gets | Setting |
| --- | --- | --- |
| The platform team | One JSON log line per job, with `"event":"depthmark.logbook.security"`, and [metrics](../../reference/metrics/) | Always on |
| The repository | One `logbook / secrets in logs (<job>)` check run on the commit, which ends `neutral` | `alert.check_run.enabled: true` |

A public repository gets no check run, since everyone could then find the secret.

## What to do {#what-to-do}

1. Open the job at the line the alert names.
2. If it is a secret, revoke it where it was issued. Deleting the log is not enough: others may have read it.
3. Stop the job from printing it, then delete the run's logs on GitHub.

The copy on the volume keeps the secret. Limit who can read the volume.

## The check run {#the-check-run}

This is a setting of [logbook itself](../../reference/configuration/). The chart has no value for it yet.

The check run takes a token of its own, for `checks: write` on the job's repository only:

- With `token.source: app`, add Checks (write) to the App, and have each organization approve it.
- With `token.source: sts`, set `alert.check_run.sts_identity` to a second trust policy, which allows `checks: write` and nothing else.
