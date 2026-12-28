---
title: Démarrer
description: "Trois étapes pour arriver au premier journal de tâche stocké."
translationKey: get-started
weight: 1
translationStatus: pending-review
---

Trois étapes pour partir de rien et arriver au premier journal de tâche stocké.

1. [Créer la GitHub App](create-the-app/) : ses permissions, son webhook et sa clé.
2. [Installer logbook](install/) : un Secret, un volume, une politique de capture et le chart Helm.
3. [Lire un journal stocké](../operations/read-a-stored-log/) : lancez un workflow, puis ouvrez son journal sur le volume.

Faites ensuite lire chaque journal par [un analyseur de secrets](../integrations/secret-scanners/).

logbook est un aperçu. Il stocke les journaux sur un volume Kubernetes, et quiconque peut écrire sur ce volume peut modifier ou supprimer un journal. Le stockage impossible à réécrire, sur Azure, AWS ou Google Cloud, et les manifestes signés ne sont pas encore construits.
