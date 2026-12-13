---
name: nosqli
vuln_class: nosqli
wstg: [WSTG-INPV-05]
surface: [query-param, json-body, form-body]
param_hints: [filter, search]
endpoint_hints: []
risk: active
testability: deterministic
hunt: []
budget_tokens: 1500
version: 1
source: ["https://portswigger.net/web-security/nosql-injection", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"]
---
# NoSQL injection — detection skill

## Priorisation & signaux de surface
Points où une valeur atteint une requête de base documentaire, lecture seule :
- Params requête : `filter, search, q, query, where, find, sort, lookup`.
- Params identité/auth : `username, user, email, login, uid, userid, pwd, password`.
- Chemins `/search, /find, /query, /login, /signin, /authenticate, /lookup` ; corps JSON vers base documentaire ; tech MongoDB/CouchDB/Elasticsearch.
Entrée auto = recherche/filtre LECTURE SEULE ; auth = escalade humaine (§5). Routage : §7.

## Méthodo de détection
1. [active] Un caractère cassant la requête dans `<PARAM>` change-t-il la réponse capturée vs baseline ? YES: delta statut/corps capturé. NO: identique.
2. [active] Une condition toujours vraie renvoie-t-elle le jeu complet quand une toujours-fausse le vide, reproductiblement ? YES: deux réponses différant selon vrai/faux. NO: identiques.
3. [active] Un opérateur de non-égalité, au lieu d'une chaîne simple, élargit-il le jeu capturé sur un filtre lecture seule ? YES: jeu plus large sous forme opérateur. NO: aucun changement.

## Sondes de confirmation bénignes (par contexte / moteur)
Seule confirmation = différentiel booléen bénin, reproductible, capturé :
- `nosqli_probe` enveloppe un marqueur réservé dans un opérateur de non-égalité (VRAI, élargit le jeu) puis d'égalité (FAUX, le vide), sur essais indépendants, en query ou corps JSON (`body`).
- POSITIF : différentiel reproductible à CHAQUE essai — VRAI diffère de FAUX et plus long. AUCUNE extraction.
- FP : champ lié sûrement, opérateur traité comme chaîne littérale (négatif).
- FP : différentiel dû à pagination/tri, pas à la condition.
- Page de login hors périmètre ici (lecture seule) ; son contournement d'opérateur est une note humaine (§5).

## Notes filtres / WAF (détection, bénin)
Côté DÉTECTION, séparer BLOCAGE et interprétation :
- Binding sûr : l'opérateur reste une chaîne littérale (négatif, pas un contournement).
- Une erreur/page vide différente de la baseline peut être un leurre ; seul le différentiel reproductible prouve l'interprétation.
- Mode corps (JSON) vs crochet de query selon où l'opérateur passe.
- BÉNIN : encodage HTTP de la notation d'opérateur, jamais une sonde armée.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Analyste humain autorisé, DANS LE PÉRIMÈTRE — DÉCRIT, jamais automatisé. Un opérateur confirmé peut, selon le point, s'enchaîner en contournement d'authentification sur un login, divulgation plus large, ou chemin d'évaluation JavaScript côté serveur — sévérité à coter. `nosqli_probe` ne pilote jamais cela : il s'arrête au différentiel bénin, n'extrait rien, n'envoie aucune charge d'évaluation JavaScript, refuse login et formulaires mutatifs.

## Burp MCP vs proxy — quand / pourquoi
Burp quand le sink filtre/recherche n'est atteignable qu'après navigation/état applicatif, ou pour capturer la forme réelle de la requête JSON plutôt que la deviner. Proxy / import MCP (LECTURE SEULE) : OBSERVE ; objectif = atteindre le sink en lecture seule.

## Crochets de routage « surface → classe »
Signaux mappés sur `_class_map.json` (lead ADVISORY, rien envoyé) :
- Param requête → `nosqli-param`, `param_name`.
- Param identité/auth → `nosqli-param-hint`, `param_name`, `medium`.
- Chemin documentaire → `nosqli-findpath`, `path`, `medium` (défaut), SEGMENT-BORNÉ.
- Tech documentaire → `nosqli-tech`, `tech`.
- Content-type JSON → `nosqli-json-request` : NON routé (corps non observés par le recon passif).
Voir §S13F.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-INPV-05 (Testing for NoSQL Injection). CWE-943 (NoSQL Injection).
- Couche DÉTECTION uniquement ; aucun texte WSTG ni payload armé copié.
- POSITIF ⇒ `Finding{cwe:["CWE-943"], wstg:["WSTG-INPV-05"]}` + `evidence{request_ref, response_ref, diff, captured:true}` ; pas d'octets bruts capturés ⇒ pas de finding ; FP ⇒ `Hypothesis(state="rejected")`, STOP.
- Sources (= clé `source:`) : PortSwigger — NoSQL injection ; OWASP WSTG-INPV-05.
