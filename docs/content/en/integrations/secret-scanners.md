---
title: Secret scanners
description: "Have Betterleaks, Gitleaks, Kingfisher, TruffleHog or your own scanner read each stored log."
translationKey: secret-scanners
weight: 2
---

Name one scanner or more. Each runs its vendor's own image beside logbook, and reads every log once it is stored:

```yaml
scanners:
  - template: betterleaks
```

A finding is a `secret found in a job log` line, with the scanner, its rule and the line number, never the secret. A log that a scanner could not read whole, or in `scanTimeoutSeconds`, is a `log not scanned` line, and never counts as clean.

## Which one {#which-one}

| Template | Found, of 585 fake secrets | Real job logs with a false alarm, of 65 | Time for 100 MB |
| --- | --- | --- | --- |
| `betterleaks` | 91% | 1 | 3 s |
| `gitleaks` | 85% | 5 | 69 s |
| `trufflehog` | 72% | 5 | 5 s |
| `kingfisher` | 70% | 0 | 11 s |

Measured on 2026-12-26 with 13 kinds of secret, written plainly and in base64 up to three times over. No scanner finds most passwords that have no known format.

## Comments that hide a secret {#ignore-comments}

Each scanner skips a line that holds a comment of its own, such as `gitleaks:allow` or `trufflehog:ignore`. That suits reviewed code, but any job can print one beside a secret. The templates therefore ignore these comments. To honour them on every log, set `scanHonorIgnoreComments: true`.

## Secrets printed as hex or numbers {#hidden-secrets}

GitHub masks a secret in a log, but not its hex form or its bytes as a list of numbers. Someone who can run a job prints a secret that way to read it. logbook decodes both before the scanners read the log, and the line number they give stays right. The stored log does not change.

A secret printed backwards, with spaces between its letters, or encrypted is not found.

To pass each log on as it is, set `scanDecode: false`.

## Jobs that hand out secrets {#leak-rules}

A stolen secret often leaves a job without a trace of it in the log, or has no format that a scanner knows. `scanLeakRules: true` adds three rules about the job itself to `betterleaks` and `gitleaks`:

| Rule | Reports |
| --- | --- |
| `encoded-text-in-log` | Any text printed as hex or numbers, so also a password with no known format. Needs `scanDecode` |
| `script-dumps-or-sends-data` | A step whose script runs `xxd`, `hexdump` or `od`, or calls a tunnel, a request catcher or a bare public IP address |
| `all-secrets-in-one-step` | A step that was given `toJSON(secrets)` |

They are off by default: such a finding is a reason to look at the job, and not always a secret. They miss a secret that a program sends out without showing it in its script.

## Your own scanner {#your-own-scanner}

Leave `template` out and set `name`, `version`, `image` with its digest, and `command`, to which the log's path is added. The scanner must write SARIF 2.1.0 on its standard output, and its image needs `sh` and `timeout`. Turn off its ignore comments in `command`: the chart does not know them. The [scanner contract](https://github.com/Depthmark/ci-logbook/blob/main/spec/scanner-v1.md) says the rest.

## Keep the logs in the pod {#keep-the-logs-in-the-pod}

The templates' commands call no outside service. A scanner shares the pod's network all the same, so limit it with a network policy. The chart's own, `networkPolicy.enabled`, leaves port 443 open to every address: with Cilium, write a policy that names the hosts instead.
