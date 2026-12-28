# Scanner contract, version 1

How `logbook` has a secret scanner read a job log, and what it keeps of the answer. A scanner runs in a container of its own beside `logbook`. The two share two folders and nothing else: no network call, no secret, no code.

## Folders

| Folder | Setting | `logbook` | The scanner |
| --- | --- | --- | --- |
| The spool | `scan.spool_dir` | Writes one decompressed log at a time | Reads |
| Its results | `scan.scanners[].results_dir` | Reads, then empties | Writes. No other scanner uses this folder |

`logbook` and the scanner run as the same user, since a log has mode `0600`.

## One scan

`<id>` is 26 characters among `A` to `Z` and `2` to `7`, new for each scan.

1. `logbook` writes the log, then renames it to `<spool>/<id>.log`. A file with that name is whole.
2. The scanner reads it and leaves one of two files in its results folder. It writes to `<id>.tmp` first, then renames, so that either one is whole:
   - `<id>.sarif`: it read the whole log. The file is SARIF 2.1.0, with an empty `results` list when it found nothing.
   - `<id>.failed`: it did not read the whole log. The content is the word `timeout` when the scanner ran out of time, and is ignored when it is anything else. The scanner says why on its own standard error, with the `<id>` and without the secret.
3. `logbook` reads the answer, then removes the log and every answer. Once `<spool>/<id>.log` is gone, the scanner drops what it has.

A scanner must never leave a `.sarif` file for a log it skipped, for its size for example: that log would look clean.

## Decoded text

GitHub masks a secret and its base64 form, not its hex form or its bytes as numbers. Unless `scan.decode` is `false`, `logbook` looks for both in the log, on one line or over several, and writes the text they hold on the last of their lines, in the scanners' copy only:

```text
2026-12-24T14:36:03.0000000Z 103 104 112 95 … 52 decoded_secret="ghp_…"
```

It adds and removes no line, so a line number is right in the stored log too. Of a log with over 256 MiB of such text, the rest is not decoded.

## What `logbook` keeps

| Field | From | When it is missing |
| --- | --- | --- |
| The rule | `runs[].results[].ruleId` | `unknown`, also when it is not 1 to 128 letters, digits, spaces and `._:/-` |
| The line | `runs[].results[].locations[0].physicalLocation.region.startLine` | No line, also when it is under 1 |

Nothing else is read: `message`, `snippet` and `partialFingerprints` can hold the secret. The scanner's name, version and image digest come from the settings, because scanners misreport their version.

## Status

| Status | Means |
| --- | --- |
| `ok` | The scanner read the whole log, whatever it found |
| `failed` | A `.failed` file, an answer that is not SARIF 2.1.0 with a `results` list or is over 16 MiB, or a log that could not be passed on |
| `timeout` | A `.failed` file that says `timeout`, or no answer within `scan.timeout` |
| `none` | No scanner is configured |

A scan never delays or undoes the storage of a log. A log that was not scanned is scanned when its delivery is redelivered.

## Settings

```yaml
scan:
  spool_dir: /var/spool/ci-logbook
  timeout: 10m # the default; from 1s to 1h, for all scanners together
  decode: true # the default; false passes each log on as it is
  scanners:
    - name: gitleaks
      version: 8.30.1
      image: ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
      results_dir: /var/spool/ci-logbook-results/gitleaks
```

`logbook` does not start the container: `image` and `version` record what runs in it. A scanner limits its own scans to a little less than `scan.timeout`, so that a slow log ends before it, and the next one gets its turn.
