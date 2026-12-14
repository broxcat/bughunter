---
description: Index des commandes projet bh-* (wrappers minces de la CLI bughunter) et rappel du pipeline recon → notebook → hunt → validate → report.
---

Affiche cet index à l'humain, puis attends sa commande. N'enchaîne rien de toi-même.

## Commandes

| Commande | Enveloppe | Rôle |
|---|---|---|
| `/bh-recon <cible> [--nuclei] [--no-crawl] [--katana-jsluice]` | `bughunter recon` | Recon déterministe sans modèle. Liste ensuite les params du workspace et donne un verdict fit / non-fit. |
| `/bh-notebook <cible> [--show-mutating]` | `bughunter notebook` | Hors ligne. Régénère `hunt.md`, `leads.json` et les brouillons `findings/`, affiche les leads et résume le routage. |
| `/bh-hunt <cible> [--max-leads N] [--max-per-class N]` | `bughunter hunt` | Auto-hunt déterministe uniquement, et seulement si ses conditions sont réunies. Sinon, explique pourquoi et s'arrête. |
| `/bh-validate <cible> [--max-leads N] [--max-per-class N]` | `bughunter validate` | Auto-validate déterministe uniquement. Affiche ensuite `findings.jsonl`. |
| `/bh-report <cible>` | `bughunter report` | Présente la sortie réelle de `report` et liste les brouillons `findings/*.md`. |

## Pipeline

`/bh-recon` → `/bh-notebook` → (surface*) → `/bh-hunt` → `/bh-validate` → `/bh-report`

\* `bughunter surface <cible>` existe, mais c'est le modèle qui y classe la surface : il faut une carte modèle. C'est hors du périmètre de ces commandes, et il n'existe donc pas de `/bh-surface`. Le chemin modèle (`--model`, `--routing`, `--goal`, verticales `accounts.json`) et `bughunter campaign` sont lancés par l'humain, pas par ces commandes.

Ces commandes sont distinctes du plugin MCP S9-D (`packaging/claude/bughunter-plugin/`, commandes `/scope` … `/campaign`). Ne mélange pas les deux dans une même console. Mode d'emploi : `.claude/README.md`, avec une console Claude Code par cible.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce sont des wrappers minces. Chacun lance la commande, lit sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Aucun ne réimplémente une logique de `src/bughunter/`, n'écrit de requête ou de payload, ni n'ajoute un flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin. Rien n'est jamais soumis nulle part.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

Le dépôt ne définit encore aucun `reason_code` pour ce contrat. N'en invente pas et décris la situation en clair. Quand le futur registre d'escalade fera émettre à bughunter un `reason_code` structuré, relaie-le tel quel.
