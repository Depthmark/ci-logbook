---
title: How it works
description: "What logbook does with a job, from the webhook to the stored and scanned log."
translationKey: how-it-works
weight: 1
---

1. **A job ends.** GitHub sends a `workflow_job` webhook. logbook checks its signature before it reads anything else.
2. **The policy decides.** logbook names the class of the job's runner, and the [capture policy](../capture-policy/) says whether to keep the log. The job goes in a queue, and GitHub gets its answer.
3. **The log is stored.** logbook downloads the log and writes it, compressed, on the volume. It works on 8 logs at once.
4. **The scanners read it.** Each [secret scanner](../../integrations/secret-scanners/) reads the stored log, and an [alert](../../operations/found-secrets/) follows when one finds a secret.
5. **One line closes the job.** `job finished` says what became of the log, and how long each stage took.

## Stored once {#stored-once}

A log's place comes from GitHub's own numbers, so a job delivered twice finds its log already there:

```text
<class>/v1/github.com/<owner ID>/<repository ID>/<year>/<month>/run-<run ID>.<attempt>/job-<job ID>/log.raw.gz
```

The content is what GitHub serves, byte for byte. Its SHA-256 is in the `log stored` line.

## When something fails {#when-something-fails}

- **GitHub has no log yet, or an error comes back.** logbook tries again for 30 minutes, first after 10 seconds, then ever later, up to 5 minutes apart.
- **A scan fails.** The log stays stored. No scan delays or undoes the storage of a log.
- **logbook stops.** The queue is in memory, so the jobs in it are lost. logbook names each one in its log, and you can [redeliver](../../operations/follow-a-job/#redeliver-a-job) them from GitHub.

## What is not built yet {#not-built-yet}

- Storage that can't be rewritten, on Azure, AWS or Google Cloud.
- A signed manifest for each log.
- The comparison with GitHub's audit log, to show what is missing.
