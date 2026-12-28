---
title: Jetons GitHub
description: "Choisissez d'où viennent les jetons qui lisent les journaux de tâches : la clé de l'App, Azure Key Vault ou github-sts."
translationKey: github-tokens
weight: 1
translationStatus: pending-review
---

logbook lit les journaux avec des jetons de GitHub App de courte durée, qui permettent `actions: read` et rien d'autre. Il refuse un jeton qui peut en faire plus. Choisissez d'où ils viennent :

| Source | À régler | logbook détient |
| --- | --- | --- |
| La clé de l'App dans un Secret | `token.source: app`, `token.app.existingSecret` | La clé |
| La clé de l'App dans Azure Key Vault | `token.source: app`, `token.app.keyVault` | Rien : il demande à Key Vault de signer, en tant que ServiceAccount du pod |
| Un courtier github-sts | `token.source: sts`, `token.sts` | Rien : il montre à github-sts les jetons du ServiceAccount du pod |

## Avec github-sts {#with-github-sts}

[github-sts](https://depthmark.io/github-sts/fr/) détient la clé de l'App, et donne un jeton au pod que sa politique de confiance autorise. Cette politique doit permettre `actions: read` au ServiceAccount du pod :

```yaml
token:
  source: sts
  sts:
    url: https://github-sts.example.com
    identity: ci-logbook
```

- github-sts accepte chaque jeton de ServiceAccount une seule fois : le pod en détient donc `token.sts.tokenFiles`, 20 par défaut. Kubernetes les renouvelle après environ 9 minutes.
- Mettez-en autant que de dépôts qui exécutent des tâches dans les mêmes 10 minutes. Avec moins, certains journaux attendent le renouvellement.
- logbook révoque un jeton GitHub une minute après son dernier usage, ou plus tard quand il reste peu de jetons de ServiceAccount.
