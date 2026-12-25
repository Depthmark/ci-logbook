# ci-logbook

Runner-agnostic evidence archive for CI job logs. It records every workflow run, writes selected job logs once to WORM storage on Azure, AWS or GCP with signed manifests, and reconciles the archive against the GitHub audit log.

Status: preview. `logbook` decides which job logs to keep and stores each one once, on a Kubernetes volume. The cloud sinks, the signed manifests and the reconciliation are not built yet.

## Deploy

Install it with the [Helm chart](deploy/helm/ci-logbook/README.md), which has the same version as `logbook`. It also says how to [read a stored log](deploy/helm/ci-logbook/README.md#read-a-stored-log).

## Develop

| To | Run |
| --- | --- |
| Check the service | `make ci` |
| Check the chart without a cluster | `make -C deploy/helm ci` (needs `helm` and its `unittest` plugin) |
| Regenerate the chart's README | `make -C deploy/helm helm-docs` |
| Test the chart in `kind` | `make -C deploy/helm integration IMAGE=<local logbook image>` |

Merging the release pull request tags `v<version>`, and the Release workflow publishes the signed image, then the signed chart.

## License

[MIT](LICENSE)
