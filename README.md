# ci-logbook

Runner-agnostic evidence archive for CI job logs. It records every workflow run, writes selected job logs once to WORM storage on Azure, AWS or GCP with signed manifests, and reconciles the archive against the GitHub audit log.

Status: preview. `logbook` decides which job logs to keep and stores each one once, on a Kubernetes volume. The cloud sinks, the signed manifests and the reconciliation are not built yet.

## Documentation

Everything is on [depthmark.io/ci-logbook](https://depthmark.io/ci-logbook/), in English and [French](https://depthmark.io/ci-logbook/fr/):

| You want to | Go to |
| --- | --- |
| Install it with the Helm chart, which has the same version as `logbook` | [Get started](https://depthmark.io/ci-logbook/get-started/) |
| Choose which logs are kept | [Capture policy](https://depthmark.io/ci-logbook/concepts/capture-policy/) |
| Have secret scanners read them | [Secret scanners](https://depthmark.io/ci-logbook/integrations/secret-scanners/) |
| Read a log, or find out why there is none | [Operations](https://depthmark.io/ci-logbook/operations/) |
| Look up a setting, a log line or a metric | [Reference](https://depthmark.io/ci-logbook/reference/) |

## Develop

| To | Run |
| --- | --- |
| Check the service | `make ci` |
| Check the chart without a cluster | `make -C deploy/helm ci` (needs `helm` and its `unittest` plugin) |
| Regenerate the chart's README | `make -C deploy/helm helm-docs` |
| Read or check the [docs](docs/README.md) | `make docs-serve`, `make docs-check` (needs Hugo) |
| Test the chart in `kind` | `make -C deploy/helm integration IMAGE=<local logbook image>` |

Merging the release pull request tags `v<version>`, and the Release workflow publishes the signed image, then the signed chart.

## License

[MIT](LICENSE)
