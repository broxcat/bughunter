---
name: cors
vuln_class: cors
wstg: [WSTG-CLNT-07]
surface: [header, api]
param_hints: []
endpoint_hints: [/api, /rest, /graphql]
risk: active
testability: deterministic
hunt: [cors]
budget_tokens: 1500
version: 1
source: ["https://portswigger.net/web-security/cors", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"]
---
# Cross-origin resource sharing — detection skill

## Priorisation & signaux de surface
Endpoint qui RETOURNE des données (API JSON/REST/GraphQL, identité/session/jeton) ou dont la réponse capturée porte des en-têtes CORS.
- Chemins `/api, /rest, /vN, /graphql, /json, /auth, /token, /me, /session`.
- En-têtes Access-Control-Allow-Origin (ACAO), -Allow-Credentials (ACAC). Routage : §7.

## Méthodo de détection
1. [active] GET lecture seule, Origin = `<FOREIGN_ORIGIN>` : l'ACAO capturé vaut-il `<FOREIGN_ORIGIN>` ? YES: ACAO == Origin envoyé. NO: absent ou fixe.
2. [active] La MÊME réponse porte-t-elle ACAC `true` ? YES: ACAO reflété et ACAC `true` ensemble. NO: ACAC absent ou `false`.
3. [active] Un second `<FOREIGN_ORIGIN>` distinct est-il reflété ? YES: l'ACAO suit tout Origin (arbitraire). NO: seules des origines connues (allow-list).
4. [active] Origin = `null` : l'ACAO capturé vaut-il `null` ? YES: `null` lu. NO: absent ou autre.
5. [active] L'ACAO capturé est-il `*` ? YES: `*` lu, classé par §3. NO: autre ou absent.
6. [active] La baseline sans Origin diffère-t-elle ? YES: ACAO absent en baseline, présent avec le canari (noter Vary: Origin). NO: ACAO constant.
7. [active] Le prévol OPTIONS reflète-t-il `<FOREIGN_ORIGIN>` ? YES: reflet dans l'ACAO du prévol. NO: refus ou ACAO fixe.

## Sondes de confirmation bénignes (par contexte / moteur)
Canari = `<FOREIGN_ORIGIN>`, origine du testeur, jamais contactée ; seul Origin varie ; aucune requête cross-origin authentifiée émise.
- EXPLOITABLE SSI une réponse CAPTURÉE (lecture seule) reflète `<FOREIGN_ORIGIN>` ou `null` dans l'ACAO AVEC ACAC `true` ; noter le vecteur.
- Reflet sans ACAC `true` : piste basse pour l'humain, pas un finding.
- BÉNIN : `*` sans ACAC ; les navigateurs refusent `*` avec credentials.
- FP : ACAO fixe, indépendant de l'Origin envoyé.
- FP : origine reflétée = partenaire de confiance documenté.
- FP : réponse publique, sans donnée propre à la session.
- FP : en-têtes CORS absents de la réponse capturée.

## Notes filtres / WAF (détection, bénin)
Côté DÉTECTION, trois négatifs.
- BLOCAGE : Origin étranger refusé (erreur, page WAF).
- Allow-list stricte : ACAO absent ou fixé sur `<TARGET_HOST>`.
- Sélectif : ACAO pour certaines origines seulement.
Une validation naïve (préfixe/suffixe de `<TARGET_HOST>`) se DÉTECTE par la variation de l'ACAO capturé ; aucun catalogue de contournement.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Reflet + ACAC `true` prouve la politique permissive. HORS sonde, un analyste autorisé évalue l'impact : une page d'origine tierce lirait, via le navigateur d'une victime connectée, sa réponse d'API authentifiée (compte, jetons) ; sévérité selon données, mode d'auth (cookie vs en-tête), SameSite. Rapport : endpoint, Origin, ACAO/ACAC/Vary capturés. `cors_probe` n'envoie QUE des canaris. DÉCRIT ABSTRAITEMENT : aucune page de démonstration.

## Burp MCP vs proxy — quand / pourquoi
Burp quand l'API n'est atteignable qu'après login. Proxy / import MCP (LECTURE SEULE) : OBSERVE ACAO/ACAC/Vary capturés, jamais de rejeu cross-site.

## Crochets de routage « surface → classe »
Signaux mappés sur `_class_map.json` (lead endpoint ADVISORY, rien envoyé) :
- `/api` → `cors-path`, `path`, `medium`.
- `/rest`, `/vN`, `/graphql`, `/json`, auth/session hors `/api` → `cors-apipath`, `path`, `medium`, complémentaire.
- En-têtes → `cors-acao` (`*`, origine, `null`), `cors-acac` (`true`).
Voir §S13I.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-CLNT-07. CWE-942 (Permissive Cross-domain Policy), CWE-346 (Origin Validation Error). DÉTECTION seule ; aucun texte WSTG copié.
- POSITIF ⇒ `Finding{cwe:["CWE-942","CWE-346"], wstg:["WSTG-CLNT-07"]}` + `evidence{request_ref, response_ref, diff, captured:true}` ; pas d'octets bruts capturés ⇒ pas de finding ; FP ⇒ `Hypothesis(state="rejected")`, STOP.
- Sources (= clé `source:`) : PortSwigger — CORS ; OWASP WSTG-CLNT-07.
