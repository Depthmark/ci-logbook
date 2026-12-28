---
title: Create the GitHub App
description: "The permissions, the event and the webhook of the GitHub App that logbook works through."
translationKey: create-the-app
weight: 1
---

logbook learns of each job from the webhook of a GitHub App, and reads the log with a token of that App.

1. [Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) in your organization, with these settings:

   | Setting | Value |
   | --- | --- |
   | Webhook URL | `https://<your host>/webhook` |
   | Webhook secret | A long random value, such as the output of `openssl rand -hex 32` |
   | Repository permissions | Actions (read) and Metadata (read) |
   | Subscribe to events | Workflow job |

2. Note the App ID, and save the webhook secret in a file named `webhook-secret`.
3. Generate a private key, and save it as `private-key.pem`. Skip this when [Azure Key Vault or github-sts](../../integrations/github-tokens/) holds the key.
4. Install the App on the repositories whose logs you want.

The webhook must be the App's own. logbook refuses a delivery from a repository's or an organization's webhook, since it names no installation.

Next: [install logbook](../install/).
