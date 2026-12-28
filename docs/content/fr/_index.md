---
title: ci-logbook
description: "Gardez les journaux de tâches CI que vous choisissez, sur votre propre stockage. Chacun est stocké une seule fois et analysé pour y trouver des secrets."
translationKey: home
translationStatus: pending-review
---

# Gardez les journaux de tâches que vous choisissez, avant qu'ils expirent

logbook reçoit les webhooks de GitHub, stocke une seule fois chaque journal que vos règles choisissent, sur votre propre volume, et le fait lire par des analyseurs de secrets.

[Démarrer](get-started/) [Voir sur GitHub](https://github.com/Depthmark/ci-logbook)

- **[Vous choisissez les journaux.](concepts/capture-policy/)** Les règles d'un seul fichier choisissent les tâches selon leur exécuteur et ses étiquettes. Avec une erreur dans le fichier, logbook ne démarre pas : aucun journal n'est donc omis en silence.
- **[Stocké une seule fois.](concepts/how-it-works/)** Une tâche livrée deux fois n'a qu'un journal. Le stockage n'attend jamais une analyse.
- **[Des secrets recherchés.](integrations/secret-scanners/)** Betterleaks, Gitleaks, Kingfisher, TruffleHog ou votre propre analyseur lit chaque journal stocké, dans le pod.
- **[Des alertes sans le secret.](operations/found-secrets/)** Une alerte nomme l'analyseur, la règle et la ligne. Elle ne fait échouer aucune vérification.
- **[Un journal manquant a une raison.](operations/follow-a-job/)** Chaque tâche se termine par une ligne qui dit si son journal est stocké, et sinon pourquoi.
- **[Des jetons limités.](integrations/github-tokens/)** Un jeton qui lit les journaux ne peut rien faire d'autre. Avec Azure Key Vault ou github-sts, logbook ne détient aucune clé d'App.
