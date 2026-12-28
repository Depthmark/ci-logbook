---
title: Get started
description: "Three steps from nothing to the first stored job log."
translationKey: get-started
weight: 1
---

Three steps from nothing to the first stored job log.

1. [Create the GitHub App](create-the-app/): its permissions, its webhook and its key.
2. [Install logbook](install/): a Secret, a volume, a capture policy and the Helm chart.
3. [Read a stored log](../operations/read-a-stored-log/): run a workflow, then open its log on the volume.

Then have [a secret scanner](../integrations/secret-scanners/) read each log.

logbook is a preview. It stores logs on a Kubernetes volume, and anyone who can write to that volume can change or delete one. Storage that can't be rewritten, on Azure, AWS or Google Cloud, and signed manifests are not built yet.
