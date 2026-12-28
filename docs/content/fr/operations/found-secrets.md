---
title: Secrets trouvés
description: "Qui apprend qu'une tâche a affiché un secret, et ce que dit l'alerte."
translationKey: found-secrets
weight: 3
translationStatus: pending-review
---

Quand un [analyseur](../../integrations/secret-scanners/) trouve un secret, aucune vérification n'échoue. Une alerte nomme l'analyseur, la règle et la ligne, jamais le secret :

| Qui | Reçoit | Paramètre |
| --- | --- | --- |
| L'équipe de la plateforme | Une ligne JSON par tâche, avec `"event":"depthmark.logbook.security"`, et des [métriques](../../reference/metrics/) | Toujours actif |
| Le dépôt | Un check run `logbook / secrets in logs (<job>)` sur le commit, qui se termine en `neutral` | `alert.check_run.enabled: true` |

Un dépôt public ne reçoit aucun check run, car tout le monde pourrait alors trouver le secret.

## Quoi faire {#what-to-do}

1. Ouvrez la tâche à la ligne que l'alerte nomme.
2. Si c'est un secret, révoquez-le là où il a été émis. Supprimer le journal ne suffit pas : d'autres ont pu le lire.
3. Empêchez la tâche de l'afficher, puis supprimez les journaux de l'exécution sur GitHub.

La copie sur le volume garde le secret. Limitez qui peut lire le volume.

## Le check run {#the-check-run}

C'est un paramètre de [logbook lui-même](../../reference/configuration/). Le chart n'a pas encore de valeur pour lui.

Le check run prend son propre jeton, pour `checks: write` sur le dépôt de la tâche seulement :

- Avec `token.source: app`, ajoutez Checks (write) à l'App, et faites-le approuver par chaque organisation.
- Avec `token.source: sts`, réglez `alert.check_run.sts_identity` sur une deuxième politique de confiance, qui permet `checks: write` et rien d'autre.
