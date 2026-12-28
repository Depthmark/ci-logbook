---
title: Lignes du journal
description: "Les lignes que logbook écrit sur chaque tâche, et les réponses que GitHub reçoit."
translationKey: log-lines
weight: 2
translationStatus: pending-review
---

logbook écrit un objet JSON par ligne sur la sortie standard. Fiez-vous à `msg`, `code` et `event`, dont le sens ne change pas.

## Lignes sur une tâche {#lines-about-a-job}

| `msg` | Quand |
| --- | --- |
| `capture decided` | La tâche est dans la file. `mode`, `class`, `rule` et `rules` disent ce que la politique a décidé |
| `capture not queued` | La tâche a été refusée, avec `queue_full` ou `queue_unavailable` dans `code` |
| `log stored`, `log already stored` | Le journal est sur le volume, à la place `key` |
| `log not stored yet` | Une tentative a échoué. Une autre suit, après `retry_in` |
| `log not stored` | Il n'y a pas de journal. [`code`](../../operations/follow-a-job/#why-there-is-no-log) dit pourquoi |
| `log scanned`, `log not scanned` | Une ligne pour chaque analyseur. [`code`](../../operations/scan-backlog/#why-a-log-was-not-scanned) dit pourquoi un journal n'a pas été analysé |
| `secret found in a job log` | Un analyseur a trouvé un secret. `event` vaut `depthmark.logbook.security` |
| `job finished` | La dernière ligne de la tâche |

## `job finished` {#job-finished}

| Clé | Dit |
| --- | --- |
| `result` | `stored` ou `already_stored`. Sinon, il n'y a pas de journal : `log_missing`, `log_too_large`, `capture_failed` ou `stopped` |
| `queued_ms`, `captured_ms` | Le temps dans la file, puis jusqu'à ce que le journal soit stocké ou abandonné |
| `scan_wait_ms`, `scanned_ms` | Le temps jusqu'au début de son analyse, puis l'analyse |
| `scan_status`, `findings` | `ok` quand chaque analyseur a lu tout le journal, et les secrets possibles trouvés |
| `attempts`, `content_bytes` | Les téléchargements tentés, et la taille du journal |

## Réponses à GitHub {#answers-to-github}

Chaque réponse porte un `trace_id`. Un refus est une ligne `webhook refused` ou `webhook payload refused`, avec la raison que GitHub ne reçoit pas.

| Statut | `status` ou `code` | Signifie |
| --- | --- | --- |
| 202 | `queued` | La politique a décidé pour la tâche |
| 202 | `ignored` | Ce n'est pas la fin d'une tâche, il n'y a donc rien à faire |
| 400 | `malformed_delivery`, `malformed_payload` | La livraison ne peut pas être lue |
| 401 | `invalid_signature` | Les secrets du webhook de GitHub et de logbook diffèrent |
| 405, 413, 415 | `method_not_allowed`, `body_too_large`, `unsupported_media_type` | La requête n'est pas une livraison que logbook accepte |
| 503 | `queue_full`, `queue_unavailable` | La tâche n'est pas entrée dans la file. [Livrez-la de nouveau](../../operations/follow-a-job/#redeliver-a-job) plus tard |
