---
title: ci-logbook
description: "Keep the CI job logs you choose, on your own storage. Each one is stored once, and scanned for secrets."
translationKey: home
---

# Keep the job logs you choose, before they expire

logbook receives GitHub's webhooks, stores each log your rules select once, on your own volume, and has secret scanners read it.

[Get started](get-started/) [View on GitHub](https://github.com/Depthmark/ci-logbook)

- **[You choose which logs.](concepts/capture-policy/)** Rules in one file select jobs by their runner and its labels. With a mistake in the file, logbook does not start, so no log is skipped in silence.
- **[Stored once.](concepts/how-it-works/)** A job delivered twice has one log. Storing never waits for a scan.
- **[Scanned for secrets.](integrations/secret-scanners/)** Betterleaks, Gitleaks, Kingfisher, TruffleHog or your own scanner reads each stored log, inside the pod.
- **[Alerts without the secret.](operations/found-secrets/)** An alert names the scanner, the rule and the line. It fails no check.
- **[A missing log has a reason.](operations/follow-a-job/)** Each job ends with one line that says whether its log is stored, and why not.
- **[Narrow tokens.](integrations/github-tokens/)** A token that reads logs can do nothing else. With Azure Key Vault or github-sts, logbook holds no App key.
