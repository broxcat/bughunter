---
description: Lance l'auto-validate déterministe de bughunter (re-test indépendant, sans modèle) quand ses conditions sont réunies, puis affiche findings.jsonl du workspace.
argument-hint: "<cible> [--max-leads N] [--max-per-class N]"
---

Wrapper mince de `bughunter validate`. Cette commande ne couvre **que** le chemin auto déterministe, sans modèle ni clé. Elle invoque validate sans rien changer à son comportement.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce wrapper est mince. Lance la commande, lis sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Ne réimplémente aucune logique de `src/bughunter/`, n'écris aucune requête ni payload, et n'ajoute aucun flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin.

## 1. Pré-vol

`bughunter validate <cible>` ne prend le chemin auto que si deux conditions sont réunies : **pas** de `accounts.json`, **et** un `leads.json` non vide. Sinon, il prend le chemin modèle (carte requise, verticales `accounts.json`).

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}; echo "$WS"
ls -1 "$WS"/accounts.json "$WS"/leads.json "$WS"/findings.jsonl 2>&1
```

- **Mauvais workspace** : si le nom ne correspond pas à `bughunter_<cible normalisée>`, arrête-toi et demande.
- **`--model`, `--routing` ou un flag `--enable-*` dans `$ARGUMENTS`** : arrête-toi. Les flags de carte sont globaux et se placent avant la sous-commande. Les `--enable-*` ne concernent que le chemin modèle. Ce chemin n'est pas de ton ressort : explique-le à l'humain.
- **`accounts.json` présent** : arrête-toi. C'est le chemin modèle : dis-le à l'humain.
- **`leads.json` absent ou vide** : arrête-toi. Dis de lancer `/bh-notebook <cible>`.
- **Pas de `findings.jsonl`** : il n'y a rien à re-tester. Dis de lancer `/bh-hunt <cible>` d'abord.

## 2. Lancer

```bash
bughunter validate $ARGUMENTS
```

- La première ligne doit être `target=<cible> model=(auto, deterministic) mode=auto-validate`. Si elle affiche une carte, dis-le tel quel et arrête-toi.
- Chaque finding re-testé donne une ligne `  <id>: <titre> -> <verdict> (status=…)`.
- Viennent ensuite `findings: <workspace>/findings.jsonl` et `auto-validate: probed=… findings=… skipped(…)`, avec éventuellement `auto-validate: rate_limit waits=… skipped_rate_limited=…` puis `auto-validate: availability breaker skipped_quarantined=…`. Ces compteurs `rate_limit` mesurent le pacing **local** de bughunter, pas des 429/503 du serveur ; `skipped_quarantined` compte les findings non re-testés (laissés en brouillon) parce que leur origine a dépassé 15 % de 429/503 sur au moins 8 réponses (quarantaine jusqu'à la fin de la commande).
- En dernière ligne de son flux, s'il y en a une : `escalations: N recorded, M already present -> escalations.jsonl` (parfois suivie de ` (K not recorded)`), ou sur stderr `note: escalations: not recorded (<Classe>); no existing escalations.jsonl line rewritten`. Relaie-la telle quelle, puis applique « Escalade humaine ».

## 3. Afficher findings.jsonl

`findings.jsonl` est append-only : le dernier enregistrement d'un même `id` fait foi, comme pour `bughunter report`. N'affiche que des champs bornés. Ne colle jamais `diff` ni `repro_steps` en brut : cite les refs de preuve.

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}
jq -rs 'reduce .[] as $f ({}; .[$f.id] = $f) | .[]
  | [.severity, .status, (.validator.verdict // "unvalidated"), .id, .title,
     "captured=\(.evidence.captured)", .evidence.request_ref, .evidence.response_ref] | @tsv' "$WS/findings.jsonl"
```

Un finding n'est confirmé que si validate l'a confirmé **avec** une preuve capturée (`captured=true` et des refs réelles). Pour tout le reste, dis « non confirmé ». N'invente rien et ne relève aucune sévérité.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` (notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` (hunt/validate : origine injoignable au transport, accès manquant ou simple panne), `AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), `SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre `AUTH_SECOND_ACCOUNT_NEEDED` et `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, N already present`). Quand une sortie affiche une ligne `escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque `reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et `dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans code.

Un finding confirmé HIGH/CRITICAL se présente à l'humain et l'on s'arrête là : pas de re-test supplémentaire, pas d'exploration plus loin.

Étape suivante : `/bh-report <cible>`.
