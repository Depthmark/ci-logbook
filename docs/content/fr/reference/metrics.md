---
title: Métriques
description: "Chaque série Prometheus que logbook exporte sur /metrics, avec son type et ses étiquettes."
translationKey: metrics
weight: 3
translationStatus: pending-review
---

`GET /metrics` répond sur `metrics.port`, 9090 par défaut. [Grafana et Prometheus](../../integrations/grafana-and-prometheus/#metrics) dit comment le lire.

| Métrique | Type | Étiquettes | Dit |
| --- | --- | --- | --- |
| `logbook_jobs` | jauge | `stage` : `scan_waiting` ou `scanning` | Les journaux à chaque étape en ce moment |
| `logbook_scans_total` | compteur | `scanner`, `status` : `ok`, `failed` ou `timeout` | Les analyses |
| `logbook_scan_findings_total` | compteur | `scanner` | Les secrets possibles trouvés |
| `logbook_scan_failures_total` | compteur | `scanner`, [`reason`](../../operations/scan-backlog/#why-a-log-was-not-scanned) | Les journaux qui n'ont pas été analysés |
| `logbook_scan_wait_seconds` | histogramme | | Combien de temps un journal stocké a attendu son analyse |
| `logbook_scan_duration_seconds` | histogramme | `scanner` | Combien de temps un analyseur a pris |
| `logbook_scan_log_bytes` | histogramme | | La taille des journaux donnés aux analyseurs |
| `logbook_check_runs_total` | compteur | `result` : `written` ou `failed` | Les check runs sur un secret trouvé |

Le temps que prend le stockage d'un journal n'est pas encore une métrique. Il est dans la ligne [`job finished`](../log-lines/#job-finished), que lit le tableau de bord d'ensemble.
