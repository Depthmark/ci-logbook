---
title: Créer la GitHub App
description: "Les permissions, l'événement et le webhook de la GitHub App avec laquelle logbook travaille."
translationKey: create-the-app
weight: 1
translationStatus: pending-review
---

logbook apprend l'existence de chaque tâche par le webhook d'une GitHub App, et lit le journal avec un jeton de cette App.

1. [Enregistrez une GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) dans votre organisation, avec ces paramètres :

   | Paramètre | Valeur |
   | --- | --- |
   | Webhook URL | `https://<votre hôte>/webhook` |
   | Webhook secret | Une longue valeur aléatoire, comme la sortie de `openssl rand -hex 32` |
   | Repository permissions | Actions (read) et Metadata (read) |
   | Subscribe to events | Workflow job |

2. Notez l'App ID, et enregistrez le secret du webhook dans un fichier nommé `webhook-secret`.
3. Générez une clé privée, et enregistrez-la sous le nom `private-key.pem`. Sautez cette étape si [Azure Key Vault ou github-sts](../../integrations/github-tokens/) détient la clé.
4. Installez l'App sur les dépôts dont vous voulez les journaux.

Le webhook doit être celui de l'App. logbook refuse une livraison du webhook d'un dépôt ou d'une organisation, car elle ne nomme aucune installation.

Ensuite : [installez logbook](../install/).
