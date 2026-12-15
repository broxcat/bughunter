---
description: Liste hors ligne les escalades humaines enregistrées par bughunter (escalations.jsonl) et relaie chaque reason_code et son ask tels quels. ack / resolve / dismiss uniquement sur demande explicite de l'humain.
argument-hint: "<cible> [--all] | <cible> ack <id> | <cible> resolve <id> [--note TEXTE] | <cible> dismiss <id> [--note TEXTE]"
---

Wrapper mince de `bughunter escalations`. Cette commande est hors ligne : aucun trafic, aucun hunt, aucune carte ; elle ne lit et n'écrit que `escalations.jsonl` dans le workspace de la cible. Elle invoque escalations sans rien changer à son comportement.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce wrapper est mince. Lance la commande, lis sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Ne réimplémente aucune logique de `src/bughunter/`, n'écris aucune requête ni payload, et n'ajoute aucun flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin.

## 1. Lancer

Si `$ARGUMENTS` est vide, demande la cible. La cible est passée à la CLI, qui trouve elle-même son workspace : ne cherche pas de workspace toi-même.

```bash
bughunter escalations $ARGUMENTS
```

- Sans action (`<cible>` ou `<cible> --all`), la commande est en **lecture seule** : elle liste les escalades ouvertes (toutes avec `--all`) et n'écrit rien.
- `ack`, `resolve` et `dismiss` sont des décisions humaines. Ne les lance **que** s'ils figurent dans les `$ARGUMENTS` tapés par l'humain : ne les ajoute jamais, ne compose jamais de `--note` toi-même. bughunter refuse une note contenant `@`, `%` ou un retour à la ligne, et nettoie les secrets connus avant de l'enregistrer.
- Relaie telles quelles les erreurs : `error: no workspace for '<cible>': run bughunter recon <cible> first` (code 2 : dis de lancer `/bh-recon <cible>` d'abord, ne crée rien toi-même), `no escalation with this id`, `note refused`, `cannot become`. Ne relance pas avec un autre id ni une autre note.

## 2. Rapporter

La liste affiche une ligne par escalade, triée par date de première observation :

```
<id> <state> <reason_code> <family> <sujet> dedup_key=<clé> ask=<demande>
```

Relaie chaque ligne **telle quelle** : le `reason_code` et l'`ask` ne se réinterprètent pas, ne se traduisent pas et ne se complètent pas. La dernière ligne est toujours `escalations: N open, M total -> escalations.jsonl`. Une action affiche `escalations: <id> <ancien> -> <nouveau>`, ou `escalations: <id> already <état>; nothing written` si l'escalade est déjà dans cet état.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` (notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` (hunt/validate : origine injoignable au transport, accès manquant ou simple panne), `AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), `SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre `AUTH_SECOND_ACCOUNT_NEEDED` et `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, N already present`). Quand une sortie affiche une ligne `escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque `reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et `dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans code.
