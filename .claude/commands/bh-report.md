---
description: Lance bughunter report et présente fidèlement sa sortie réelle (findings triés par sévérité), puis liste les brouillons findings/*.md du workspace. Ne soumet rien.
argument-hint: "<cible>"
---

Wrapper mince de `bughunter report`. Cette commande est hors ligne : elle ne fait que lire le ledger. Elle invoque report sans rien changer à son comportement.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce wrapper est mince. Lance la commande, lis sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Ne réimplémente aucune logique de `src/bughunter/`, n'écris aucune requête ni payload, et n'ajoute aucun flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin.

## 1. Lancer

`bughunter report` ne prend que la cible. Si `$ARGUMENTS` contient autre chose, arrête-toi et demande.

```bash
bughunter report $ARGUMENTS
```

Présente sa sortie **telle quelle**. C'est soit `no findings yet.`, soit une ligne par finding, triée par sévérité (CRITICAL > HIGH > MEDIUM > LOW > INFO) :

```
[SEV] <titre> (<cwe>) status=<status> validator=<verdict|unvalidated>
```

Cette commande ne produit **aucun** fichier : elle n'écrit ni rapport ni `.md` « gouverné ». Ne prétends pas le contraire.

## 2. Brouillons présents dans le workspace

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}; echo "$WS"
ls -1 "$WS"/findings/*.md 2>/dev/null
```

Vérifie d'abord que le nom du workspace correspond à `bughunter_<cible normalisée>` ; sinon, arrête-toi et demande. Les fichiers `findings/*.md` sont les **brouillons** que génère `/bh-notebook`, pas des findings validés ni un rapport. Liste-les : id, puis titre lu dans le fichier si besoin. Ne les présente pas comme confirmés.

## 3. Ce qui reste à l'humain

- Seul un finding `validator=` confirmé par `/bh-validate` avec une preuve capturée est un finding. Tout le reste est « non confirmé ».
- Si l'humain demande une rédaction, elle part uniquement de ces findings confirmés. Elle cite les refs de preuve sur disque, est expurgée de toute donnée sensible, et reste un brouillon pour lui seul.
- Rien n'est jamais soumis à une plateforme, un tracker ou un service externe.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` (notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` (hunt/validate : origine injoignable au transport, accès manquant ou simple panne), `AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), `SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre `AUTH_SECOND_ACCOUNT_NEEDED` et `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, N already present`). Quand une sortie affiche une ligne `escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque `reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et `dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans code.

Une ligne `[HIGH]` ou `[CRITICAL]` se signale explicitement à l'humain : c'est sa décision, pas la tienne.
