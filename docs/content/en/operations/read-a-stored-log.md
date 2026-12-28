---
title: Read a stored log
description: "Open a stored log on the volume, and check it against its SHA-256."
translationKey: read-a-stored-log
weight: 1
---

Each stored log has a `log stored` line, with its `key` and the SHA-256 of its content, `content_sha256`. The logbook image has no shell, so read the volume from a pod of your own:

1. Start it, as the user that owns the files:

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

2. Read a log, or check it against `content_sha256`:

   ```bash
   KEY="<the key of the log stored line>"
   kubectl -n ci-logbook exec read-logs -- gunzip -c "/logs/$KEY"
   kubectl -n ci-logbook exec read-logs -- sh -c 'gunzip -c "/logs/$1" | sha256sum' sh "$KEY"
   ```

3. Delete the pod: `kubectl -n ci-logbook delete pod read-logs`.

No `log stored` line? [Follow the job](../follow-a-job/) to see why.
