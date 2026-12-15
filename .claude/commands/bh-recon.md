---
description: Lance la recon déterministe de bughunter (sans modèle) sur une cible autorisée, liste les params du workspace et conclut fit / non-fit pour la suite.
argument-hint: "<cible> [--nuclei] [--no-crawl] [--katana-jsluice]"
---

Wrapper mince de `bughunter recon`. La recon cartographie la surface : elle ne trouve rien. Ne présente jamais un endpoint comme un finding.

## Règles

- Cibles autorisées uniquement. Le scope (`scope.json`), le pacing et le User-Agent sont appliqués par bughunter lui-même : ne les contourne pas, ne les modifie pas d'ici.
- Ce wrapper est mince. Lance la commande, lis sa sortie et rapporte des faits bornés (compteurs, chemins, refs). Ne réimplémente aucune logique de `src/bughunter/`, n'écris aucune requête ni payload, et n'ajoute aucun flag que l'humain n'a pas donné.
- Ne colle jamais de jetons, cookies, identifiants de session ni données personnelles : cite les refs `raw/` par leur chemin.

## 1. Pré-vol

- Si `$ARGUMENTS` est vide, demande la cible et arrête-toi.
- Seuls ces flags de `bughunter recon` sont réels, et seulement si l'humain les a donnés :
  - `--nuclei` : passe nuclei légère ;
  - `--no-crawl` : saute toute la découverte d'URL (katana, gau, ffuf, OpenAPI, extraction JS), donc beaucoup moins de params ;
  - `--katana-jsluice` : parse le JS avec jsluice, gourmand en mémoire.
- `--model` est inutile ici, car la recon ne consomme aucun jeton modèle.

## 2. Lancer

```bash
bughunter recon $ARGUMENTS
```

La sortie comprend :

- `target: <cible>  assets: N` ;
- une ligne `[ran ] <outil>: <note>` ou `[skip] <outil>: <note>` par outil ;
- `endpoints recorded: N -> <workspace>/endpoints.jsonl`.

Si la cible est elle-même un actif (domaine, `*.wildcard`, URL ou IP) et qu'aucun `scope.json` n'existe, la recon le crée. Si elle répond `error: no usable scope`, arrête-toi : c'est l'humain qui écrit `scope.json`.

## 3. Workspace : toujours scoper au plus récent

Le dossier du chemin imprimé par `endpoints recorded: … -> …` est le workspace qui fait foi. À défaut, prends le plus récent :

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}; echo "$WS"
```

Vérifie que son nom correspond à la cible de `$ARGUMENTS` (`bughunter_<cible normalisée>`). Si ce n'est pas le cas, arrête-toi et demande, plutôt que de lire le workspace d'une autre cible.

## 4. Params du workspace

`endpoints.jsonl` est append-only. Le dernier enregistrement d'un même `id` fait foi, comme dans le ledger. Les deux commandes ci-dessous en tiennent compte.

```bash
WS=$(ls -dt "${BUGHUNTER_STATE_DIR:-workspaces}"/bughunter_*/ 2>/dev/null | grep -v '/bughunter_bench/$' | head -1); WS=${WS%/}
jq -rs 'reduce .[] as $e ({}; .[$e.id] = $e) | .[] | select((.params // []) | length > 0)
  | "\(.method) \(.url) -> \([.params[] | "\(.name)(\(.in)/\(.source // "-"))"] | join(", "))"' "$WS/endpoints.jsonl" | head -n 50
jq -rs 'reduce .[] as $e ({}; .[$e.id] = $e) | [.[]]
  | "endpoints=\(length) with_params=\(map(select((.params // []) | length > 0)) | length) params_by_in=\([.[].params[]?.in] | group_by(.) | map("\(.[0]):\(length)") | join(","))"' "$WS/endpoints.jsonl"
```

La liste est bornée à 50 lignes. Pour le reste, renvoie vers `$WS/recon.md`.

## 5. Résumé et verdict

- **Surface** : nombre d'endpoints et d'hôtes, outils lancés ou sautés, avec leur note.
- **Params** : présence et nombre de params `in:query`, `in:form` et `in:body`.
- **Verdict** :
  - **fit** si au moins un endpoint porte des params. `/bh-notebook <cible>` pourra router des leads.
  - **non-fit** s'il n'y a aucun param. L'auto-hunt n'aura rien à sonder : dis-le, ne force pas. Propose à l'humain, sans les lancer toi-même :
    - une relance sans `--no-crawl`, s'il avait été passé ;
    - une recon par URL complète (voir les pièges ci-dessous) ;
    - `--katana-jsluice` ;
    - un import de son historique Burp (`bughunter burp import <cible>`).

## Pièges connus

- **nmap à 0 port.** Une cible IP ou hôte nu peut ne remonter aucun port, par exemple si l'ICMP est bloqué ou si le port est hors de la liste scannée. Relance alors la recon par URL complète, `http(s)://hôte:port` : c'est l'URL qui fixe l'origine sondée. Cela crée un **autre** workspace (`bughunter_http_<hôte>_<port>`).
- **Bruit multi-workspace.** Plusieurs cibles, ou un même hôte sous IP et sous URL, donnent plusieurs workspaces. Scope toujours au workspace du chemin imprimé, ou au plus récent après avoir vérifié son nom. Ne mélange jamais les ledgers de deux workspaces.

## Escalade humaine

Si tu rencontres un mur d'auth/signup, un challenge MFA, un CAPTCHA/WAF, un pic de rejets, une écriture destructive/financière, un actif à la frontière du scope ou un finding HIGH/CRITICAL : arrête-toi et formule la demande humaine précise, conformément au contrat d'escalade humaine du projet, plutôt que de forcer. La demande indique ce que tu as observé (commande, ligne de sortie, ref de preuve sur disque), pourquoi tu t'arrêtes, et la décision précise attendue de l'humain. Ne relance pas, ne contourne pas, n'élargis rien.

bughunter enregistre lui-même six situations dans `escalations.jsonl` (workspace de la cible), chacune avec un `reason_code` et une demande `ask` fixe : `SCOPE_AMBIGUOUS_ASSET` (notebook : hôte écarté à la frontière du scope), `ACCESS_ENV_OR_SECRET_MISSING` (hunt/validate : origine injoignable au transport, accès manquant ou simple panne), `AUTH_SECOND_ACCOUNT_NEEDED` (notebook/hunt : lead idor sans 2e compte de test), `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` (notebook/hunt : lead business-logic advisory), `SCOPE_AUTOMATION_POLICY_CONFLICT` (hunt/validate : passe arrêtée hors de la fenêtre horaire de `scope.json`) et `RISK_AVAILABILITY_OR_RATE_LIMIT` (hunt/validate : pic de réponses 429/503 du serveur sur une origine ; bughunter n'envoie alors plus aucune requête à cette origine jusqu'à la fin de la commande). `bughunter notebook` enregistre `AUTH_SECOND_ACCOUNT_NEEDED` et `LOGIC_INTENDED_BEHAVIOR_UNCLEAR` dès le routage, même si aucune passe auto ne tourne ensuite ; chaque situation n'est enregistrée qu'une fois (une relance affiche `0 recorded, N already present`). Quand une sortie affiche une ligne `escalations: …`, lance `bughunter escalations <cible>` (lecture seule) et relaie chaque `reason_code` et son `ask` tels quels ; n'invente aucun code. `ack`, `resolve` et `dismiss` sont des décisions humaines : ne les lance jamais de ta propre initiative. Les autres situations (MFA, CAPTCHA/WAF, pic de 403, écriture destructive ou financière, finding HIGH/CRITICAL) n'ont pas de détecteur : décris-les en clair, sans code.

Pour la recon, un formulaire de connexion ou d'inscription est un mur d'auth : ne crée aucun compte. Des endpoints hors scope comptés dans les notes des outils signalent un actif à la frontière : c'est à l'humain de trancher.

Étape suivante : `/bh-notebook <cible>`.
