---
title: Lire un journal stocké
description: "Ouvrez un journal stocké sur le volume, et comparez-le à son SHA-256."
translationKey: read-a-stored-log
weight: 1
translationStatus: pending-review
---

Chaque journal stocké a une ligne `log stored`, avec sa place, `key`, et le SHA-256 de son contenu, `content_sha256`. L'image de logbook n'a pas de shell : lisez donc le volume depuis votre propre pod.

1. Démarrez-le, avec l'utilisateur à qui les fichiers appartiennent :

   ```bash
   kubectl -n ci-logbook apply -f - <<'EOF'
   apiVersion: v1
   kind: Pod
   metadata: {name: read-logs}
   spec:
     automountServiceAccountToken: false
     securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
     containers:
       - name: read-logs
         image: busybox:1.37
         command: [sleep, "3600"]
         securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
         volumeMounts: [{name: logs, mountPath: /logs, readOnly: true}]
     volumes: [{name: logs, persistentVolumeClaim: {claimName: ci-logbook-logs}}]
   EOF
   ```

2. Lisez un journal, ou comparez-le à `content_sha256` :

   ```bash
   KEY="<la valeur key de la ligne log stored>"
   kubectl -n ci-logbook exec read-logs -- gunzip -c "/logs/$KEY"
   kubectl -n ci-logbook exec read-logs -- sh -c 'gunzip -c "/logs/$1" | sha256sum' sh "$KEY"
   ```

3. Supprimez le pod : `kubectl -n ci-logbook delete pod read-logs`.

Aucune ligne `log stored` ? [Suivez la tâche](../follow-a-job/) pour voir pourquoi.
