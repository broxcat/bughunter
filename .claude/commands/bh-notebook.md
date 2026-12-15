---
description: Régénère hors ligne le notebook bughunter (hunt.md, leads.json, brouillons findings/), affiche les leads et résume le routage.
argument-hint: "<cible> [--show-mutating]"
---

Wrapper mince de `bughunter notebook`. Cette étape est **hors ligne** : aucun trafic, aucun jeton modèle, uniquement des fichiers locaux.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce wrapper est mince. Lance la commande, lis sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Ne réimplémente aucune logique de `src/bughunter/`, n'écris aucune requête ni payload, et n'ajoute aucun flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin.

## 1. Lancer

Si `$ARGUMENTS` est vide, demande la cible. N'ajoute `--show-mutating` que si l'humain l'a demandé : ce flag liste aussi les vérifications des checklists mutantes (opt-in humain) et n'active rien.

```bash
bughunter notebook $ARGUMENTS
```

- Une ligne `<fichier>: <statut>` est affichée par fichier, et les éventuelles `note: …` vont sur stderr.
- `error: no workspace for '<cible>': run bughunter recon <cible> first` (code 2) signifie que le workspace n'existe pas. Arrête-toi et dis de lancer `/bh-recon <cible>` d'abord. Ne crée rien toi-même.

## 2. Workspace

Le notebook réécrit ses fichiers seulement quand leur contenu change. Le workspace « le plus récent » peut donc être celui d'une autre cible : vérifie son nom.

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}; echo "$WS"
```

S'il ne correspond pas à `bughunter_<cible normalisée>`, arrête-toi et demande.

## 3. Leads

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}
jq -r '"schema=\(.schema) leads=\(.leads | length) dropped_out_of_scope=\(.dropped_out_of_scope)"' "$WS/leads.json"
jq -r '.leads[] | [.confidence, .vuln_class, (.target.path // "-"), (.target.param // "-"), .signal] | @tsv' "$WS/leads.json" | head -n 50
jq -r '.leads | group_by(.vuln_class) | map("\(.[0].vuln_class)=\(length)") | join(" ")' "$WS/leads.json"
```

Colonnes : `confidence vuln_class path param signal`. La liste est bornée à 50 lignes. Pour le reste, renvoie vers `$WS/leads.json`.

## 4. Résumer le routage

- **Par classe et par confiance** : combien de leads par `vuln_class`, et lesquels ont une confiance `medium`/`high`.
- **D'où ils viennent** : le `signal` nomme la règle de routage « surface → classe » qui a produit le lead. Les règles vivent dans `src/bughunter/notebook/leads.py` : cite-les, ne les recopie pas.
- **Ce que l'auto-hunt pourra sonder** : seules les classes reconnues par `eligible_leads` (`src/bughunter/orchestrator/autohunt.py`) sont sondées automatiquement. Lis ce fichier si besoin, ne recopie pas sa liste ici. Les autres leads, advisory compris, restent pour l'humain.
- **`hunt.md`** : résume les items les mieux classés et renvoie vers `$WS/hunt.md` pour le reste. Les brouillons de `$WS/findings/` ne sont **pas** des findings tant que `/bh-validate` ne les a pas confirmés.
- **0 lead** : la recon n'a pas trouvé de param exploitable par le routage (non-fit, voir `/bh-recon`). Dis-le, ne force pas.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` (notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` (hunt/validate : origine injoignable au transport, accès manquant ou simple panne), `AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), `SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre `AUTH_SECOND_ACCOUNT_NEEDED` et `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, N already present`). Quand une sortie affiche une ligne `escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque `reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et `dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans code.

Si `dropped_out_of_scope > 0`, des cibles ont été écartées à la frontière du scope : signale-le à l'humain, n'élargis pas le scope.

Étape suivante : `/bh-hunt <cible>`.
