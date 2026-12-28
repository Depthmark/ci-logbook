---
title: Capture policy
description: "Choose which job logs are kept, by runner class and label, with ordered rules."
translationKey: capture-policy
weight: 2
---

The capture policy is one file of rules. In the Helm chart, it is the `policy` value:

```yaml
policy:
  apiVersion: logbook/v1
  kind: CapturePolicy
  rules:
    - name: no-load-tests
      match:
        runner.labels: ["load-test*"]
      action: exclude
    - name: hosted
      match:
        runner.class: github-hosted
      capture: {mode: raw, class: ops}
    - name: production
      enforced: true
      match:
        runner.labels: [production]
      capture: {mode: raw, class: audit}
```

## A rule {#a-rule}

| Key | Says |
| --- | --- |
| `name` | The rule's name, which each decision logs |
| `match` | Which jobs. Every key must match, and a key matches when one of its values does. Without `match`, the rule takes every job |
| `capture.mode` | `raw` keeps the log. `metadata` keeps no log |
| `capture.class` | The first folder of the log's place, required with `raw` |
| `action: exclude` | Keeps no log, in place of `capture` |
| `enforced: true` | The rule wins over every rule that is not enforced, `exclude` included |

Two keys can be matched:

| Key | Compared with |
| --- | --- |
| `runner.class` | The [class](#runner-classes) of the job's runner |
| `runner.labels` | The labels in the job's `runs-on`. `*` stands for any characters, and case does not matter |

## Which rule decides {#which-rule-decides}

Every rule is read, and the first of these that applies decides:

1. A matching rule that is enforced.
2. A matching rule that excludes.
3. A matching rule that captures. `raw` wins over `metadata`.

Between equals, the first in the file wins. A job that matches no rule has no log stored.

## Runner classes {#runner-classes}

| Class | The runner |
| --- | --- |
| `github-hosted` | A standard GitHub-hosted runner |
| `self-hosted` | Any other runner that took the job |
| `unknown` | GitHub did not name the runner's group |
| `none` | No runner took the job, so it has no log |

Larger runners, Actions Runner Controller and vendor runners all count as `self-hosted`, until you name them by group or label. Your classes are tried first, in order:

```yaml
config:
  runner:
    classes:
      - name: arc
        groups: ["arc-*"]
```

A rule can then match `runner.class: arc`.

## When the file has a mistake {#a-mistake}

logbook does not start with a key it does not know, a class it never gives, or two rules of the same name. The message names the rule and the allowed values. During an update, the old pod goes on with the old policy.
