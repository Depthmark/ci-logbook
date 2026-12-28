---
title: Suivre une tâche
description: "Trouvez ce qu'est devenu le journal d'une tâche, et récupérez celui que logbook a manqué."
translationKey: follow-a-job
weight: 2
translationStatus: pending-review
---

logbook journalise en JSON sur la sortie standard. Chaque ligne sur une tâche porte le `trace_id` que GitHub a reçu dans la réponse à sa livraison, et chaque tâche à stocker se termine par une ligne [`job finished`](../../reference/log-lines/#job-finished).

## La trouver dans Loki {#find-it-in-loki}

Avec logbook dans l'espace de noms `ci-logbook` :

| Pour trouver | Requête |
| --- | --- |
| Une tâche, depuis la réponse que GitHub montre pour sa livraison | `{namespace="ci-logbook"} \| json \| trace_id="<trace_id>"` |
| Les tâches qui ont attendu une analyse plus d'une minute | `{namespace="ci-logbook"} \| json \| msg="job finished" \| scan_wait_ms > 60000` |
| Les tâches sans journal stocké | `{namespace="ci-logbook"} \| json \| msg="job finished" \| result!~"stored\|already_stored"` |

## Pourquoi il n'y a pas de journal {#why-there-is-no-log}

Une ligne `log not stored` dit pourquoi dans `code` :

| Code | Signifie |
| --- | --- |
| `log_missing` | GitHub n'avait aucun journal pendant les 30 minutes après la fin de la tâche |
| `capture_failed` | Une autre erreur a duré 30 minutes : `error` la nomme |
| `log_too_large` | Le journal dépasse 5 Gio |
| `stopped` | logbook s'est arrêté avant : [livrez la tâche de nouveau](#redeliver-a-job) |

D'ici là, logbook réessaie. Chaque tentative échouée est un avertissement `log not stored yet`, dont `error` nomme la cause, comme une connexion bloquée. Un journal que GitHub n'a pas encore publié n'en est pas une : il ne paraît qu'avec `log_level: debug`.

Aucune ligne ? La politique n'a pas choisi la tâche : sa ligne `capture decided` porte `"mode":"metadata"`, et nomme les règles qui correspondent. Sans cette ligne non plus, la livraison n'est jamais arrivée ou a été [refusée](../../reference/log-lines/#answers-to-github) : regardez-la dans la page Advanced de l'App.

## Livrer une tâche de nouveau {#redeliver-a-job}

GitHub ne réessaie pas une livraison. Pour obtenir le journal d'une tâche que logbook a manquée, trouvez son `delivery_id` dans la page Advanced de l'App et choisissez Redeliver.
