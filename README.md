# ci-logbook

Runner-agnostic evidence archive for CI job logs. It records every workflow run, writes selected job logs once to WORM storage on Azure, AWS or GCP with signed manifests, and reconciles the archive against the GitHub audit log.

Status: design. Nothing here is usable yet.

## License

[MIT](LICENSE)
