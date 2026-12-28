---
title: Configuration
description: "Chaque paramètre de logbook, sa valeur par défaut et la variable d'environnement qui le remplace."
translationKey: configuration
weight: 1
translationStatus: pending-review
---

Le chart Helm écrit ces paramètres à partir de ses propres valeurs. Lisez cette page pour utiliser logbook sans le chart, ou pour savoir ce que signifie une valeur de `config`.

logbook lit le fichier YAML que nomme son option `-config`, puis l'environnement. Une variable l'emporte sur le fichier, et son nom est celui du paramètre : `server.log_level` devient `LOGBOOK_SERVER_LOG_LEVEL`. `runner.classes` et `scan.scanners` ne se règlent que dans le fichier.

Une erreur empêche le démarrage : une clé que logbook ne connaît pas, une valeur hors limites ou un fichier manquant.

## Serveur et webhook {#server-and-webhook}

| Paramètre | Défaut | Dit |
| --- | --- | --- |
| `server.host` | `0.0.0.0` | L'adresse où logbook écoute |
| `server.port` | `8080` | Le port de `POST /webhook`, `/health` et `/ready` |
| `server.log_level` | `info` | `debug`, `info`, `warn` ou `error` |
| `server.shutdown_timeout` | `15s` | Combien de temps un arrêt attend les requêtes, de `1s` à `5m` |
| `webhook.secret_file` | Obligatoire | Le fichier du secret du webhook |
| `webhook.next_secret_file` | Aucun | Le fichier du secret qui le remplace, [pendant un changement](../../operations/rotate-the-webhook-secret/) |
| `webhook.max_body_bytes` | `1048576` | La plus grande livraison acceptée, de 1 Kio à 25 Mio |

## Tâches et stockage {#jobs-and-storage}

| Paramètre | Défaut | Dit |
| --- | --- | --- |
| `policy.file` | Obligatoire | Le fichier de la [politique de capture](../../concepts/capture-policy/) |
| `runner.classes` | Aucune | Vos [classes d'exécuteur](../../concepts/capture-policy/#runner-classes), chacune avec un `name` et des `labels`, des `groups` ou les deux |
| `queue.capacity` | `10000` | Combien de tâches peuvent attendre, jusqu'à 1 000 000. Une tâche de plus est refusée, et GitHub montre l'échec de sa livraison |
| `storage.fs.dir` | Obligatoire | Le chemin absolu du dossier où les journaux sont stockés |
| `github.api_url` | `https://api.github.com` | L'API REST. Sur GitHub Enterprise Server : `https://<hôte>/api/v3` |

## Jetons {#tokens}

[Jetons GitHub](../../integrations/github-tokens/) dit quelle source choisir.

| Paramètre | Avec la source | Dit |
| --- | --- | --- |
| `token.source` | | `app` ou `sts`. Obligatoire |
| `token.app.id`, `token.app.client_id` | `app` | L'App. Réglez l'un des deux |
| `token.app.private_key_file` | `app` | Le fichier de la clé de l'App. Réglez celui-ci ou `key_vault.key_id` |
| `token.app.key_vault.key_id` | `app` | L'URL de la clé de l'App dans Azure Key Vault |
| `token.app.key_vault.client_id`, `tenant_id` | `app` | L'identité gérée qui peut signer avec elle |
| `token.app.key_vault.token_file` | `app` | Le fichier de jeton de l'identité. `AZURE_FEDERATED_TOKEN_FILE` s'il est vide |
| `token.sts.url` | `sts` | L'adresse de github-sts |
| `token.sts.identity` | `sts` | La politique de confiance que github-sts choisit |
| `token.sts.app` | `sts` | L'App que github-sts utilise, quand il en a plusieurs |
| `token.sts.token_dir` | `sts` | Le dossier des jetons du ServiceAccount, un fichier pour chacun |

## Analyses et alertes {#scans-and-alerts}

| Paramètre | Défaut | Dit |
| --- | --- | --- |
| `scan.spool_dir` | Aucun | Le dossier où les analyseurs lisent les journaux. Obligatoire avec un analyseur |
| `scan.timeout` | `10m` | Le temps que tous les analyseurs ont pour un journal, de `1s` à `1h` |
| `scan.decode` | `true` | [Décoder l'hexadécimal et les nombres](../../integrations/secret-scanners/#hidden-secrets) pour les analyseurs |
| `scan.scanners` | Aucun | Pour chaque analyseur : `name`, `version`, `image` avec son empreinte, et `results_dir` |
| `alert.check_run.enabled` | `false` | Écrire [un check run](../../operations/found-secrets/#the-check-run) quand un secret est trouvé |
| `alert.check_run.sts_identity` | Aucune | La politique de confiance qui permet `checks: write`. Obligatoire avec `token.source: sts` |

## Métriques et traces {#metrics-and-traces}

| Paramètre | Défaut | Dit |
| --- | --- | --- |
| `metrics.port` | `9090` | Le port de `GET /metrics`. Gardez-le privé |
| `tracing.endpoint` | Aucune | L'adresse OTLP sur HTTP du collecteur. Vide, rien n'est tracé |
| `tracing.sample_ratio` | `1` | La part des tâches tracées, au-dessus de 0 et jusqu'à 1 |

Un en-tête dont le collecteur a besoin va dans `OTEL_EXPORTER_OTLP_HEADERS`.
