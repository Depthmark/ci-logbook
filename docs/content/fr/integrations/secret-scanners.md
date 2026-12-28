---
title: Analyseurs de secrets
description: "Faites lire chaque journal stocké par Betterleaks, Gitleaks, Kingfisher, TruffleHog ou votre propre analyseur."
translationKey: secret-scanners
weight: 2
translationStatus: pending-review
---

Nommez un ou plusieurs analyseurs. Chacun utilise l'image de son éditeur à côté de logbook, et lit chaque journal une fois stocké :

```yaml
scanners:
  - template: betterleaks
```

Un secret trouvé est une ligne `secret found in a job log`, avec l'analyseur, sa règle et le numéro de ligne, jamais le secret. Un journal qu'un analyseur n'a pas pu lire en entier, ou pas dans le délai `scanTimeoutSeconds`, est une ligne `log not scanned`, et ne compte jamais comme propre.

## Lequel choisir {#which-one}

| Modèle | Trouvés, sur 585 faux secrets | Vrais journaux avec une fausse alerte, sur 65 | Temps pour 100 Mo |
| --- | --- | --- | --- |
| `betterleaks` | 91 % | 1 | 3 s |
| `gitleaks` | 85 % | 5 | 69 s |
| `trufflehog` | 72 % | 5 | 5 s |
| `kingfisher` | 70 % | 0 | 11 s |

Mesuré le 2026-12-26 avec 13 sortes de secrets, écrits en clair et en base64 jusqu'à trois fois de suite. Aucun analyseur ne trouve la plupart des mots de passe sans format connu.

## Les commentaires qui cachent un secret {#ignore-comments}

Chaque analyseur saute une ligne qui contient son propre commentaire, comme `gitleaks:allow` ou `trufflehog:ignore`. Cela convient à du code relu, mais n'importe quelle tâche peut en afficher un à côté d'un secret. Les modèles ne tiennent donc pas compte de ces commentaires. Pour les respecter dans tous les journaux, réglez `scanHonorIgnoreComments: true`.

## Les secrets affichés en hexadécimal ou en nombres {#hidden-secrets}

GitHub masque un secret dans un journal, mais pas sa forme hexadécimale ni la liste de ses octets en nombres. Une personne qui peut lancer une tâche affiche un secret ainsi pour le lire. logbook décode les deux formes avant que les analyseurs lisent le journal, et le numéro de ligne qu'ils donnent reste juste. Le journal stocké ne change pas.

Un secret affiché à l'envers, avec des espaces entre ses lettres, ou chiffré n'est pas trouvé.

Pour transmettre chaque journal tel quel, réglez `scanDecode: false`.

## Les tâches qui livrent des secrets {#leak-rules}

Un secret volé quitte souvent une tâche sans laisser de trace dans le journal, ou n'a aucun format qu'un analyseur connaît. `scanLeakRules: true` ajoute à `betterleaks` et à `gitleaks` trois règles sur la tâche elle-même :

| Règle | Signale |
| --- | --- |
| `encoded-text-in-log` | Tout texte affiché en hexadécimal ou en nombres, donc aussi un mot de passe sans format connu. Demande `scanDecode` |
| `script-dumps-or-sends-data` | Une étape dont le script lance `xxd`, `hexdump` ou `od`, ou appelle un tunnel, un collecteur de requêtes ou une adresse IP publique sans nom |
| `all-secrets-in-one-step` | Une étape qui a reçu `toJSON(secrets)` |

Elles sont inactives par défaut : un tel résultat est une raison de regarder la tâche, et pas toujours un secret. Elles manquent un secret qu'un programme envoie sans que son script le montre.

## Votre propre analyseur {#your-own-scanner}

Omettez `template` et réglez `name`, `version`, `image` avec son empreinte, et `command`, à laquelle le chemin du journal est ajouté. L'analyseur doit écrire du SARIF 2.1.0 sur sa sortie standard, et son image doit contenir `sh` et `timeout`. Désactivez ses commentaires d'exclusion dans `command` : le chart ne les connaît pas. Le [contrat des analyseurs](https://github.com/Depthmark/ci-logbook/blob/main/spec/scanner-v1.md) dit le reste.

## Garder les journaux dans le pod {#keep-the-logs-in-the-pod}

Les commandes des modèles n'appellent aucun service externe. Un analyseur partage tout de même le réseau du pod : limitez-le donc avec une politique réseau. Celle du chart, `networkPolicy.enabled`, laisse le port 443 ouvert vers toute adresse. Avec Cilium, écrivez plutôt une politique qui nomme les hôtes.
