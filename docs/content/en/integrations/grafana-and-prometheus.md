---
title: Grafana and Prometheus
description: "Load the dashboards in Grafana, read the metrics with Prometheus, and trace each job."
translationKey: grafana-and-prometheus
weight: 3
---

## Dashboards {#dashboards}

Set `grafanaDashboards.enabled: true`. Grafana's dashboard sidecar then loads every dashboard of the chart:

| Dashboard | Shows |
| --- | --- |
| CI Logbook overview | Jobs that arrive and finish, the time spent in each stage, jobs with no log, and possible secrets |
| CI Logbook scans | Whether the scanners keep up, what limits them, and the logs that were not scanned |

- They read logbook's logs from Loki, so your log collector must set the labels `namespace` and `container`.
- The second one also reads the metrics below from Prometheus.
- Without the sidecar, import [the files](https://github.com/Depthmark/ci-logbook/tree/main/deploy/helm/ci-logbook/dashboards) in Grafana.

To group them in a Grafana folder, set `grafanaDashboards.annotations: {grafana_folder: CI Logbook}`. Grafana's own chart needs `sidecar.dashboards.folderAnnotation: grafana_folder` and `sidecar.dashboards.provider.foldersFromFilesStructure: true` for that.

## Metrics {#metrics}

Set `monitoring.enabled: true`. The Prometheus Operator then reads the pod's [metrics](../../reference/metrics/), on port 9090, which neither the Service nor the route serves. With `networkPolicy.enabled`, name Prometheus in `networkPolicy.metricsFrom` too.

## Traces {#traces}

Metrics say that a stage is slow, and a trace says why for one job. Set `tracing.endpoint` to an OTLP over HTTP address, such as `http://tempo.monitoring:4318`, and each job to store becomes one trace, whose ID is its `trace_id`.

- Its spans are the queue, each attempt with its GitHub calls and its download, the wait for a scan, each scanner and the check run.
- With many jobs, `tracing.sample_ratio: 0.1` traces one in ten.
- No job waits for the collector.

This is a setting of [logbook itself](../../reference/configuration/). The chart has no value for it yet.
