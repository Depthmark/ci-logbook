---
title: Rotate the webhook secret
description: "Replace the webhook secret without losing a delivery."
translationKey: rotate-the-webhook-secret
weight: 5
---

1. Add the new secret to the same Secret, under another key, and set `webhook.nextSecretKey` to that key. Both secrets are now accepted.
2. Change the secret on the GitHub App.
3. Set `webhook.secretKey` to the new key, clear `webhook.nextSecretKey`, then remove the old key.

A pod reads its Secrets when it starts. A change to the values restarts it; a change to a Secret alone does not.
