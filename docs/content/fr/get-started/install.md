---
title: Installer logbook
description: "Installez logbook sur Kubernetes avec son chart Helm."
translationKey: install
weight: 2
translationStatus: pending-review
---

Il vous faut Kubernetes 1.30 ou plus récent, Helm et [la GitHub App](../create-the-app/).

1. Mettez la clé privée de l'App et le secret de son webhook dans un Secret. Le chart ne contient jamais ni l'un ni l'autre :

   ```bash
   kubectl create namespace ci-logbook
   kubectl -n ci-logbook create secret generic ci-logbook \
     --from-file=private-key.pem --from-file=webhook-secret
   ```

2. Créez un PersistentVolumeClaim pour les journaux, ici `ci-logbook-logs`. Voyez [le volume](#the-volume) plus bas.
3. Écrivez `values.yaml` :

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

4. Installez le chart :

   ```bash
   helm install ci-logbook oci://ghcr.io/depthmark/charts/ci-logbook \
     -n ci-logbook -f values.yaml
   ```

5. Laissez GitHub joindre `POST /webhook`, avec la valeur `httproute` du chart ou votre propre route.
6. Lancez un workflow sur un exécuteur hébergé par GitHub, puis cherchez sa ligne `log stored` :

   ```bash
   kubectl -n ci-logbook logs deploy/ci-logbook -c logbook \
     | grep '"log stored"'
   ```

Aucune ligne ? [Suivre une tâche](../../operations/follow-a-job/) dit pourquoi.

## Le volume {#the-volume}

- Le chart ne crée ni ne supprime jamais le claim : désinstaller le chart garde donc les journaux.
- Deux pods partagent le volume pendant une mise à jour. Avec plus d'un nœud, utilisez un volume `ReadWriteMany`, ou un volume lié à un nœud.
- Le volume doit accepter les liens physiques, comme les disques locaux et NFS, et contrairement aux partages SMB.

## Le réseau {#the-network}

`networkPolicy.enabled` laisse entrer les webhooks, et laisse le pod joindre le DNS et le port 443 de toute adresse. Pour nommer plutôt les hôtes, écrivez votre propre politique, avec Cilium par exemple.

[Chaque valeur du chart](https://github.com/Depthmark/ci-logbook/blob/main/deploy/helm/ci-logbook/README.md#values) est décrite dans son README.
