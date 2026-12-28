---
title: Install logbook
description: "Install logbook on Kubernetes with its Helm chart."
translationKey: install
weight: 2
---

You need Kubernetes 1.30 or later, Helm, and [the GitHub App](../create-the-app/).

1. Put the App's private key and its webhook secret in a Secret. The chart never holds either one:

   ```bash
   kubectl create namespace ci-logbook
   kubectl -n ci-logbook create secret generic ci-logbook \
     --from-file=private-key.pem --from-file=webhook-secret
   ```

2. Create a PersistentVolumeClaim for the logs, here `ci-logbook-logs`. See [the volume](#the-volume) below.
3. Write `values.yaml`:

   ```yaml
   webhook:
     existingSecret: ci-logbook
   storage:
     existingClaim: ci-logbook-logs
   token:
     source: app
     app:
       id: 123456
       existingSecret: ci-logbook
   policy:
     apiVersion: logbook/v1
     kind: CapturePolicy
     rules:
       - name: hosted-raw
         match:
           runner.class: github-hosted
         capture: {mode: raw, class: ops}
   ```

4. Install the chart:

   ```bash
   helm install ci-logbook oci://ghcr.io/depthmark/charts/ci-logbook \
     -n ci-logbook -f values.yaml
   ```

5. Let GitHub reach `POST /webhook`, with the chart's `httproute` or your own route.
6. Run a workflow on a GitHub-hosted runner, then look for its `log stored` line:

   ```bash
   kubectl -n ci-logbook logs deploy/ci-logbook -c logbook \
     | grep '"log stored"'
   ```

No line? [Follow the job](../../operations/follow-a-job/) says why.

## The volume {#the-volume}

- The chart never makes or deletes the claim, so uninstalling the chart keeps the logs.
- Two pods share the volume during an update. With more than one node, use a `ReadWriteMany` volume, or one tied to a node.
- The volume must support hard links, as local disks and NFS do and SMB shares do not.

## The network {#the-network}

`networkPolicy.enabled` lets webhooks in, and lets the pod reach DNS and port 443 of every address. To name the hosts instead, write a policy of your own, with Cilium for example.

[Every value of the chart](https://github.com/Depthmark/ci-logbook/blob/main/deploy/helm/ci-logbook/README.md#values) is listed in its README.
