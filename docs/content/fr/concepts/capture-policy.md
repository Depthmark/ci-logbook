---
title: Politique de capture
description: "Choisissez les journaux de tâches à garder, par classe d'exécuteur et par étiquette, avec des règles ordonnées."
translationKey: capture-policy
weight: 2
translationStatus: pending-review
---

La politique de capture est un fichier de règles. Dans le chart Helm, c'est la valeur `policy` :

```yaml
policy:
  apiVersion: logbook/v1
  kind: CapturePolicy
  rules:
    - name: no-load-tests
      match:
        runner.labels: ["load-test*"]
      action: exclude
    - name: hosted
      match:
        runner.class: github-hosted
      capture: {mode: raw, class: ops}
    - name: production
      enforced: true
      match:
        runner.labels: [production]
      capture: {mode: raw, class: audit}
```

## Une règle {#a-rule}

| Clé | Dit |
| --- | --- |
| `name` | Le nom de la règle, que chaque décision journalise |
| `match` | Quelles tâches. Chaque clé doit correspondre, et une clé correspond quand l'une de ses valeurs correspond. Sans `match`, la règle prend toutes les tâches |
| `capture.mode` | `raw` garde le journal. `metadata` ne garde aucun journal |
| `capture.class` | Le premier dossier de la place du journal, obligatoire avec `raw` |
| `action: exclude` | Ne garde aucun journal, à la place de `capture` |
| `enforced: true` | La règle l'emporte sur toute règle qui n'est pas imposée, `exclude` compris |

Deux clés peuvent être comparées :

| Clé | Comparée avec |
| --- | --- |
| `runner.class` | La [classe](#runner-classes) de l'exécuteur de la tâche |
| `runner.labels` | Les étiquettes du `runs-on` de la tâche. `*` remplace n'importe quels caractères, et la casse ne compte pas |

## Quelle règle décide {#which-rule-decides}

Chaque règle est lue, et la première de ces lignes qui s'applique décide :

1. Une règle qui correspond et qui est imposée (`enforced`).
2. Une règle qui correspond et qui exclut.
3. Une règle qui correspond et qui capture. `raw` l'emporte sur `metadata`.

À égalité, la première du fichier l'emporte. Aucun journal n'est stocké pour une tâche qui ne correspond à aucune règle.

## Classes d'exécuteur {#runner-classes}

| Classe | L'exécuteur |
| --- | --- |
| `github-hosted` | Un exécuteur standard hébergé par GitHub |
| `self-hosted` | Tout autre exécuteur qui a pris la tâche |
| `unknown` | GitHub n'a pas nommé le groupe de l'exécuteur |
| `none` | Aucun exécuteur n'a pris la tâche, elle n'a donc pas de journal |

Les grands exécuteurs, ceux d'Actions Runner Controller et ceux des fournisseurs comptent tous comme `self-hosted`, tant que vous ne les nommez pas par groupe ou par étiquette. Vos classes sont essayées en premier, dans l'ordre :

```yaml
config:
  runner:
    classes:
      - name: arc
        groups: ["arc-*"]
```

Une règle peut alors comparer `runner.class: arc`.

## Quand le fichier contient une erreur {#a-mistake}

logbook ne démarre pas avec une clé qu'il ne connaît pas, une classe qu'il ne donne jamais ou deux règles du même nom. Le message nomme la règle et les valeurs permises. Pendant une mise à jour, l'ancien pod continue avec l'ancienne politique.
