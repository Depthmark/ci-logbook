---
title: Changer le secret du webhook
description: "Remplacez le secret du webhook sans perdre de livraison."
translationKey: rotate-the-webhook-secret
weight: 5
translationStatus: pending-review
---

1. Ajoutez le nouveau secret au même Secret, sous une autre clé, et réglez `webhook.nextSecretKey` sur cette clé. Les deux secrets sont maintenant acceptés.
2. Changez le secret dans la GitHub App.
3. Réglez `webhook.secretKey` sur la nouvelle clé, videz `webhook.nextSecretKey`, puis retirez l'ancienne clé.

Un pod lit ses Secrets au démarrage. Un changement des valeurs le redémarre ; un changement du seul Secret ne le redémarre pas.
