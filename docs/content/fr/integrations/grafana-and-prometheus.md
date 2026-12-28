---
title: Grafana et Prometheus
description: "Chargez les tableaux de bord dans Grafana, lisez les métriques avec Prometheus et tracez chaque tâche."
translationKey: grafana-and-prometheus
weight: 3
translationStatus: pending-review
---

## Tableaux de bord {#dashboards}

Réglez `grafanaDashboards.enabled: true`. Le sidecar de tableaux de bord de Grafana charge alors chaque tableau de bord du chart :

| Tableau de bord | Montre |
| --- | --- |
| CI Logbook overview | Les tâches qui arrivent et se terminent, le temps passé à chaque étape, les tâches sans journal et les secrets possibles |
| CI Logbook scans | Si les analyseurs suivent le rythme, ce qui les limite, et les journaux qui n'ont pas été analysés |

- Ils lisent les journaux de logbook dans Loki : votre collecteur de journaux doit donc poser les étiquettes `namespace` et `container`.
- Le second lit aussi les métriques ci-dessous dans Prometheus.
- Sans le sidecar, importez [les fichiers](https://github.com/Depthmark/ci-logbook/tree/main/deploy/helm/ci-logbook/dashboards) dans Grafana.

Pour les grouper dans un dossier de Grafana, réglez `grafanaDashboards.annotations: {grafana_folder: CI Logbook}`. Le chart de Grafana a besoin pour cela de `sidecar.dashboards.folderAnnotation: grafana_folder` et de `sidecar.dashboards.provider.foldersFromFilesStructure: true`.

## Métriques {#metrics}

Réglez `monitoring.enabled: true`. Le Prometheus Operator lit alors les [métriques](../../reference/metrics/) du pod, sur le port 9090, que ni le Service ni la route ne servent. Avec `networkPolicy.enabled`, nommez aussi Prometheus dans `networkPolicy.metricsFrom`.

## Traces {#traces}

Les métriques disent qu'une étape est lente, et une trace dit pourquoi pour une tâche. Réglez `tracing.endpoint` sur une adresse OTLP sur HTTP, comme `http://tempo.monitoring:4318`, et chaque tâche à stocker devient une trace, dont l'ID est son `trace_id`.

- Ses segments sont la file, chaque tentative avec ses appels à GitHub et son téléchargement, l'attente d'une analyse, chaque analyseur et le check run.
- Avec beaucoup de tâches, `tracing.sample_ratio: 0.1` en trace une sur dix.
- Aucune tâche n'attend le collecteur.

C'est un paramètre de [logbook lui-même](../../reference/configuration/). Le chart n'a pas encore de valeur pour lui.
