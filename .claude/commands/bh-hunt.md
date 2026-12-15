---
description: Lance l'auto-hunt déterministe de bughunter (sans modèle ni clé) quand ses conditions sont réunies, rapporte probed/findings/skipped/rate_limit, et s'arrête sinon.
argument-hint: "<cible> [--max-leads N] [--max-per-class N]"
---

Wrapper mince de `bughunter hunt`. Cette commande ne couvre **que** le chemin auto déterministe, sans modèle ni clé. Le chemin modèle n'est pas de son ressort : c'est l'humain qui le lance.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce wrapper est mince. Lance la commande, lis sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Ne réimplémente aucune logique de `src/bughunter/`, n'écris aucune requête ni payload, et n'ajoute aucun flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin.

## 1. Pré-vol : décider avant d'envoyer quoi que ce soit

`bughunter hunt <cible>` ne prend le chemin auto que si trois conditions sont réunies : aucune verticale configurée dans `accounts.json`, pas de `--goal`, et des leads éligibles. Sinon, il prend le chemin modèle. Si `bughunter setup` a configuré une carte par défaut, il l'utilise alors **sans prévenir**, et consomme des jetons API. Vérifie donc avant de lancer :

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}; echo "$WS"
ls -1 "$WS"/accounts.json "$WS"/leads.json 2>&1; jq '.leads | length' "$WS/leads.json"
```

- **Mauvais workspace** : si le nom ne correspond pas à `bughunter_<cible normalisée>`, arrête-toi et demande.
- **`--goal`, `--model` ou `--routing` dans `$ARGUMENTS`** : arrête-toi.
  - `--goal` force le chemin modèle.
  - `--model` et `--routing` sont des flags **globaux**, placés avant la sous-commande (`bughunter --model <carte> hunt <cible>`). Ne les injecte jamais après `hunt`.
  - Le chemin modèle n'est pas de ton ressort : explique-le à l'humain.
- **`accounts.json` présent** : arrête-toi. Les verticales qu'il configure sont prioritaires et passent par le chemin modèle. Dis-le à l'humain : c'est lui qui décide de lancer ce chemin.
- **`leads.json` absent, ou `leads` vide** : arrête-toi. Dis de lancer `/bh-notebook <cible>`. Si les leads restent vides, la recon n'a trouvé aucun param (non-fit).
- **Leads présents** : vérifie qu'au moins un est éligible selon `eligible_leads`, dans `src/bughunter/orchestrator/autohunt.py`. C'est la source de vérité : lis-la, ne la recopie pas. Si aucun lead n'est éligible, arrête-toi pour la même raison.

N'ajoute jamais de toi-même `--enable-mutation`, `--enable-timing` ou `--enable-second-order`. Ce sont des opt-in humains qui ne concernent que les verticales de `accounts.json`, donc le chemin modèle. Si `$ARGUMENTS` en contient un, arrête-toi : il serait sans effet sur le chemin auto, et ce chemin modèle n'est pas de ton ressort. Les seuls réglages du chemin auto sont `--max-leads` et `--max-per-class`, et seulement si l'humain les donne. `--max-steps` ne règle que la boucle modèle.

## 2. Lancer

```bash
bughunter hunt $ARGUMENTS
```

- La première ligne doit être `target=<cible> model=(auto, deterministic) mode=auto-hunt`.
- Si elle affiche `model=<id de carte>`, c'est le chemin modèle qui a été pris. Dis-le tel quel, ne le présente pas comme de l'auto-hunt, et arrête-toi.
- Si la CLI répond `this command needs a model card`, le chemin auto ne s'applique pas. Explique pourquoi à l'aide du pré-vol, et arrête-toi.

## 3. Rapporter les lignes réellement imprimées

- `  draft <id>: <titre> (status=…)`, puis `draft findings: N -> <workspace>/findings.jsonl`.
- `auto-hunt: probed=… findings=… skipped(non_pilotable=… out_of_scope=… no_config_room=… unreachable=…)`.
- S'il y en a une : `auto-hunt: rate_limit waits=… skipped_rate_limited=…`.
- S'il y en a une : `auto-hunt: availability breaker skipped_quarantined=…`.
- Sur stderr : `auto-hunt: skipped unreachable lead: family=… origin=… (<erreur>)`.
- En dernière ligne de son flux, s'il y en a une : `escalations: N recorded, M already present -> escalations.jsonl` (parfois suivie de ` (K not recorded)`), ou sur stderr `note: escalations: not recorded (<Classe>); no existing escalations.jsonl line rewritten`. Relaie-la telle quelle, puis applique « Escalade humaine ».

Les compteurs `rate_limit` mesurent le budget de requêtes **local** de bughunter (son pacing), pas des 429/503 du serveur. Au-delà de 15 % de 429/503 sur au moins 8 réponses d'une même origine (fenêtre de 30 s), bughunter met cette origine en quarantaine jusqu'à la fin de la commande et saute les leads restants vers elle (`skipped_quarantined`) ; sous ce seuil, bughunter ne réagit à aucun 429/503, et ce résumé n'en compte aucun. `unreachable` ne compte que les échecs de transport : connexion refusée ou coupée, délai dépassé. Une vague de 429/403/503 apparaît comme des leads `probed` sans finding, si bien que ce résumé ne permet **pas** d'exclure un pic de rejets côté serveur. Dans le doute, arrête-toi.

## 4. Suite

- **findings > 0** : passe à `/bh-validate <cible>`. Un brouillon n'est pas un finding : seul validate le confirme.
- **findings = 0** : dis-le. Ne relance pas en boucle et ne change pas les budgets de toi-même.
- **`out_of_scope` > 0, `unreachable` en série, ou `skipped_rate_limited` > 0** : escalade, ne martèle pas.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` (notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` (hunt/validate : origine injoignable au transport, accès manquant ou simple panne), `AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), `SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre `AUTH_SECOND_ACCOUNT_NEEDED` et `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, N already present`). Quand une sortie affiche une ligne `escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque `reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et `dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans code.
