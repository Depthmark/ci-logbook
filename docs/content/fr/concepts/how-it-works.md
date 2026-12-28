---
title: Fonctionnement
description: "Ce que logbook fait d'une tâche, du webhook au journal stocké et analysé."
translationKey: how-it-works
weight: 1
translationStatus: pending-review
---

1. **Une tâche se termine.** GitHub envoie un webhook `workflow_job`. logbook vérifie sa signature avant de lire quoi que ce soit d'autre.
2. **La politique décide.** logbook nomme la classe de l'exécuteur de la tâche, et la [politique de capture](../capture-policy/) dit s'il faut garder le journal. La tâche entre dans une file, et GitHub reçoit sa réponse.
3. **Le journal est stocké.** logbook télécharge le journal et l'écrit, compressé, sur le volume. Il traite 8 journaux à la fois.
4. **Les analyseurs le lisent.** Chaque [analyseur de secrets](../../integrations/secret-scanners/) lit le journal stocké, et une [alerte](../../operations/found-secrets/) suit quand l'un d'eux trouve un secret.
5. **Une ligne clôt la tâche.** `job finished` dit ce qu'est devenu le journal, et combien de temps chaque étape a pris.

## Stocké une seule fois {#stored-once}

La place d'un journal vient des numéros de GitHub : une tâche livrée deux fois y trouve donc déjà son journal.

```text
<class>/v1/github.com/<owner ID>/<repository ID>/<year>/<month>/run-<run ID>.<attempt>/job-<job ID>/log.raw.gz
```

Le contenu est ce que GitHub sert, octet pour octet. Son SHA-256 est dans la ligne `log stored`.

## Quand quelque chose échoue {#when-something-fails}

- **GitHub n'a pas encore de journal, ou répond par une erreur.** logbook réessaie pendant 30 minutes, d'abord après 10 secondes, puis de plus en plus tard, jusqu'à 5 minutes d'écart.
- **Une analyse échoue.** Le journal reste stocké. Aucune analyse ne retarde ni n'annule le stockage d'un journal.
- **logbook s'arrête.** La file est en mémoire : les tâches qu'elle contient sont donc perdues. logbook nomme chacune dans son journal, et vous pouvez les [livrer de nouveau](../../operations/follow-a-job/#redeliver-a-job) depuis GitHub.

## Ce qui n'est pas encore construit {#not-built-yet}

- Le stockage impossible à réécrire, sur Azure, AWS ou Google Cloud.
- Un manifeste signé pour chaque journal.
- La comparaison avec le journal d'audit de GitHub, pour montrer ce qui manque.
