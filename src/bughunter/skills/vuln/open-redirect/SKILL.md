---
name: open-redirect
vuln_class: open-redirect
wstg: [WSTG-CLNT-04]
surface: [redirect-param, query-param, auth-flow]
param_hints: [redirect, next]
endpoint_hints: []
risk: active
testability: deterministic
hunt: [open-redirect]
budget_tokens: 1500
version: 1
source: ["https://portswigger.net/web-security/dom-based/open-redirection", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect", "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"]
---
# Open redirect — detection skill

## Priorisation & signaux de surface
`<PARAM>` fournit une destination de navigation : retour post-login, cible de logout, lien sortant.
- Params : `redirect, next, url, return, dest, goto, to` (+ hints `target, redirect_to, return_url`).
- Chemins `/redirect, /out, /go, /link, /login, /logout`. Routage : §7.

## Méthodo de détection
1. [active] Avec `<PARAM>` = `<FOREIGN_HOST>`, une 3xx capturée porte-t-elle un en-tête Location d'hôte `<FOREIGN_HOST>` ? YES: Location capturé, non suivi. NO: pas de 3xx ou cible sur `<TARGET_HOST>`.
2. [active] Meta refresh : le corps capturé a-t-il un meta refresh ciblant `<FOREIGN_HOST>` ? YES: cible lue dans le corps. NO: absent ou interne.
3. [active] DOM/JS : un script du corps affecte-t-il une valeur d'URL (`<PARAM>`, fragment) à la navigation (location) ? YES: `<FOREIGN_HOST>` lu dans l'affectation, sans exécution. NO: cible constante.
4. [active] La cible suit-elle `<PARAM>` ? YES: baseline même-site sans `<FOREIGN_HOST>`, variante avec. NO: cible identique quelle que soit l'entrée.
5. [active] La preuve tient-elle dans la seule réponse capturée ? YES: en-tête ou corps nomme déjà `<FOREIGN_HOST>`. NO: il faudrait la suivre.

## Sondes de confirmation bénignes (par contexte / moteur)
Canari = `<FOREIGN_HOST>`, hôte EXTERNE du testeur, jamais contacté ; redirection JAMAIS suivie.
- CONFIRMÉ : une réponse capturée nomme `<FOREIGN_HOST>` comme HÔTE de la cible, absent d'une baseline même-site ; noter le vecteur (location/meta/js).
- Fragment lu par script, `<FOREIGN_HOST>` absent du corps : piste DOM pour l'humain, pas un finding.
- FP : cible fixe allow-listée.
- FP : valeur reflétée dans la page sans piloter de redirection.
- FP : seul un chemin relatif est repris ; hôte non contrôlable.
- FP : cible sur `<TARGET_HOST>`, ou `<FOREIGN_HOST>` hors position d'hôte.

## Notes filtres / WAF (détection, bénin)
Côté DÉTECTION, trois négatifs.
- BLOCAGE : refus (statut d'erreur, page WAF).
- Allow-list : cible ramenée sur `<TARGET_HOST>` ou une page par défaut.
- Même-site seul : seuls les chemins relatifs passent.
Une allow-list naïve (préfixe/sous-chaîne d'hôte) se DÉTECTE par la variation de la cible capturée ; aucun catalogue d'encodages.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Une cible externe confirmée prouve le redirecteur ouvert. HORS périmètre de la sonde, un analyste autorisé évalue l'aggravation : fuite de jeton/code d'un flux d'auth (OAuth/SSO) ou exfiltration via la cible, phishing crédible sous un domaine de confiance, enchaînement vers XSS/SSRF ; sévérité cotée par l'analyste. `open_redirect_probe` ne vise QUE `<FOREIGN_HOST>` et ne suit rien. DÉCRIT ABSTRAITEMENT : aucun littéral de contournement ni de chaîne.

## Burp MCP vs proxy — quand / pourquoi
Burp quand le redirecteur n'est atteignable qu'après navigation/état (login, SSO). Proxy / import MCP (LECTURE SEULE) : OBSERVE ; but = capturer la redirection, jamais la suivre.

## Crochets de routage « surface → classe »
Signaux mappés sur `_class_map.json` (lead ADVISORY, rien envoyé) :
- Param de destination → `or-param`, `param_name`, `high`.
- Hint de destination → `or-param-hint`, `param_name`, `medium`.
- Chemin de redirection/auth → `or-redirpath`, `path`, `medium` (défaut), SEGMENT-BORNÉ.
Voir §S13H.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-CLNT-04 (Client-side URL Redirect). CWE-601 (Open Redirect). Couche DÉTECTION uniquement ; aucun texte WSTG ni payload armé copié.
- POSITIF ⇒ `Finding{cwe:["CWE-601"], wstg:["WSTG-CLNT-04"]}` + `evidence{request_ref, response_ref, diff, captured:true}` ; pas d'octets bruts capturés ⇒ pas de finding ; FP ⇒ `Hypothesis(state="rejected")`, STOP.
- Sources (= clé `source:`) : PortSwigger — DOM-based open redirection ; OWASP WSTG-CLNT-04 ; OWASP Unvalidated Redirects and Forwards Cheat Sheet.
