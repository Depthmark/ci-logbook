---
title: Retard d'analyse
description: "Voyez si les analyseurs suivent le rythme, et quoi changer sinon."
translationKey: scan-backlog
weight: 4
translationStatus: pending-review
---

Un journal est analysé à la fois, par tous les analyseurs en même temps. Le journal est stocké quoi qu'il arrive à son analyse.

## Le voir {#see-it}

Avec [les métriques](../../integrations/grafana-and-prometheus/#metrics) actives, ces trois-là disent si les analyseurs suivent le rythme :

| Métrique | Répond |
| --- | --- |
| `logbook_jobs{stage}` | Combien de journaux attendent une analyse (`scan_waiting`), et si l'un est en cours d'analyse (`scanning`) |
| `logbook_scan_wait_seconds` | Combien de temps les journaux attendent |
| `logbook_scan_duration_seconds{scanner}` | Combien de temps prend chaque analyseur. Le `rate` de son `_sum` est la part du temps où il est occupé : à 1, les journaux s'accumulent |

## Pourquoi un journal n'a pas été analysé {#why-a-log-was-not-scanned}

La ligne `log not scanned` et la trace de la tâche portent la raison, dans `code` :

| Raison | Signifie | Faites |
| --- | --- | --- |
| `backlog` | 1 000 journaux attendaient déjà | Donnez plus de CPU à l'analyseur le plus occupé, ou retirez-le |
| `timeout` | L'analyseur a manqué de temps | La même chose, ou augmentez `scanTimeoutSeconds` |
| `scanner_failed` | L'analyseur s'est arrêté, le plus souvent par manque de mémoire | Lisez le journal de son conteneur, et augmentez sa mémoire |
| `stopped` | logbook s'est arrêté avant | [Livrez la tâche de nouveau](../follow-a-job/#redeliver-a-job) |
| `copy_failed`, `bad_answer` | Le journal n'a pas pu être transmis, ou la réponse n'a pas pu être lue | Lisez le champ `error` de la ligne |

Livrer une tâche de nouveau analyse toujours son journal, qu'il soit déjà stocké ou non.
