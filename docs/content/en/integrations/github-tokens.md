---
title: GitHub tokens
description: "Choose where logbook gets the tokens that read job logs: the App key, Azure Key Vault or github-sts."
translationKey: github-tokens
weight: 1
---

logbook reads logs with short-lived GitHub App tokens that allow `actions: read` and nothing else. It refuses a token that can do more. Choose where they come from:

| Source | Set | logbook holds |
| --- | --- | --- |
| The App's key in a Secret | `token.source: app`, `token.app.existingSecret` | The key |
| The App's key in Azure Key Vault | `token.source: app`, `token.app.keyVault` | Nothing: it asks Key Vault to sign, as the pod's ServiceAccount |
| A github-sts broker | `token.source: sts`, `token.sts` | Nothing: it shows github-sts the pod's ServiceAccount tokens |

## With github-sts {#with-github-sts}

[github-sts](https://depthmark.io/github-sts/) holds the App's key, and gives a token to a pod its trust policy allows. The policy must allow `actions: read` for the pod's ServiceAccount:

```yaml
token:
  source: sts
  sts:
    url: https://github-sts.example.com
    identity: ci-logbook
```

- github-sts accepts each ServiceAccount token once, so the pod holds `token.sts.tokenFiles` of them, 20 by default. Kubernetes renews them after about 9 minutes.
- Set as many as repositories run jobs in the same 10 minutes. With fewer, some logs wait for the renewal.
- logbook revokes a GitHub token a minute after its last use, or later when few ServiceAccount tokens are left.
