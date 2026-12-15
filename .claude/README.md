# Commandes projet `bh-*` : bughunter piloté depuis Claude Code

Les fichiers de `.claude/commands/bh*.md` sont des commandes projet Claude Code. Ce sont des **wrappers minces** de la CLI `bughunter`. Chacune lance la vraie commande via Bash, lit sa sortie et décide d'une seule chose : l'étape suivante, ou l'arrêt avec une demande humaine précise. Elles ne réimplémentent rien de `src/bughunter/`. Le scope, le pacing et le User-Agent restent appliqués par bughunter lui-même.

| Commande | CLI enveloppée |
|---|---|
| `/bh` | index et rappel du pipeline |
| `/bh-recon <cible> [--nuclei] [--no-crawl] [--katana-jsluice]` | `bughunter recon` |
| `/bh-notebook <cible> [--show-mutating]` | `bughunter notebook` (hors ligne) |
| `/bh-hunt <cible> [--max-leads N] [--max-per-class N]` | `bughunter hunt` (chemin auto seulement) |
| `/bh-validate <cible> [--max-leads N] [--max-per-class N]` | `bughunter validate` (chemin auto seulement) |
| `/bh-report <cible>` | `bughunter report` (hors ligne) |
| `/bh-escalations <cible> [--all]` | `bughunter escalations` (hors ligne) |

Pipeline : `/bh-recon` → `/bh-notebook` → (surface : carte modèle requise, hors périmètre) → `/bh-hunt` → `/bh-validate` → `/bh-report`.

À tout moment : `/bh-escalations <cible>` (hors ligne).

## Une console Claude Code par cible

1. **Prérequis.** Vous êtes autorisé à tester la cible, `bughunter` est installé et `bughunter doctor` est vert.
2. **Lancer la console.** Ouvrez Claude Code **à la racine de ce dépôt** : les workspaces vivent dans `./workspaces/bughunter_<cible>/`, relatif au dossier courant, ou sous `$BUGHUNTER_STATE_DIR` si cette variable est définie.
3. **Dérouler le pipeline.** Pour cette cible uniquement, enchaînez `/bh-recon <cible>`, `/bh-notebook <cible>`, `/bh-hunt <cible>`, `/bh-validate <cible>` puis `/bh-report <cible>`, en lisant chaque résumé avant l'étape suivante.
4. **Une autre cible, une autre console.** Les commandes repèrent le workspace « le plus récent » (`ls -dt`) et vérifient que son nom correspond à la cible. Avec plusieurs cibles dans une même console, ou plusieurs consoles en parallèle, ce workspace peut être celui d'une autre cible : les commandes s'arrêtent alors et le signalent plutôt que de lire le mauvais workspace.

Une même cible sous deux formes (IP nue, puis URL `http://hôte:port`) donne **deux** workspaces. Restez sur celui que la dernière recon a imprimé.

## Ce que ces commandes ne font pas

- **Pas de chemin modèle.** `/bh-hunt` et `/bh-validate` vérifient avant tout envoi que le chemin auto déterministe s'applique. Il faut pour cela : pas de `accounts.json`, pas de `--goal`, et des leads éligibles. Sinon, elles s'expliquent et s'arrêtent. Le chemin modèle (`bughunter --model <carte> hunt <cible>`, verticales `accounts.json`, `surface`, `campaign`) est lancé par l'humain.
- **Pas d'opt-in implicite.** `--enable-mutation`, `--enable-timing` et `--enable-second-order` ne sont jamais ajoutés par les commandes.
- **Pas de rapport gouverné.** `/bh-report` montre la sortie réelle de `bughunter report` et liste les brouillons `findings/*.md` du notebook. Rien n'est soumis nulle part.
- **Escalades enregistrées, jamais décidées à la place de l'humain.** Chaque commande porte le même bloc « Escalade humaine » : s'arrêter et formuler la demande humaine au lieu de forcer. bughunter enregistre lui-même six situations dans `escalations.jsonl` avec un `reason_code` (`SCOPE_AMBIGUOUS_ASSET`, `ACCESS_ENV_OR_SECRET_MISSING`, `AUTH_SECOND_ACCOUNT_NEEDED`, `LOGIC_INTENDED_BEHAVIOR_UNCLEAR`, `SCOPE_AUTOMATION_POLICY_CONFLICT`, `RISK_AVAILABILITY_OR_RATE_LIMIT`) ; les commandes les relaient tels quels (`/bh-escalations <cible>`) et n'en inventent aucun. `ack`, `resolve` et `dismiss` ne sont lancés que sur demande explicite de l'humain. Les deux paragraphes communs du bloc sont identiques dans chaque fichier ; certaines commandes y ajoutent un paragraphe qui leur est propre.

Ces commandes sont distinctes du plugin MCP S9-D, qui reste inchangé : `packaging/claude/bughunter-plugin/`, avec les commandes `/scope` … `/campaign` et des outils MCP model-free. Ne mélangez pas les deux dans une même console.
