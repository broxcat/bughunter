---
name: jwt
vuln_class: jwt
wstg: [WSTG-SESS-10]
surface: [header, cookie, auth-flow]
param_hints: [id_token]
endpoint_hints: [/.well-known/jwks.json]
risk: active
testability: deterministic
hunt: []
budget_tokens: 1800
version: 1
source: ["https://portswigger.net/web-security/jwt", "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html", "https://book.hacktricks.wiki/en/pentesting-web/hacking-jwt-json-web-tokens.html", "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/JSON%20Web%20Token"]
---
# JSON Web Token handling — detection skill

## Priorisation & signaux de surface
Endpoint qui CONSOMME un jeton — en-tête `Authorization: Bearer` ou cookie de session JWT — et renvoie l'identité de l'appelant ; plus un endpoint `jwks`.
- Chemins `/me, /userinfo, /token, /refresh`, endpoints `auth`/`oauth`/`introspect`/`revoke`/`whoami`/`session`.
- Le jeton (3 segments base64url) et `/.well-known/jwks.json`. Routage : §7.

## Méthodo de détection
1. [passive] Le header décodé (base64url) expose-t-il un algorithme de signature faible ou une durée de vie trop longue ? YES: valeur décodée capturée le montrant. NO: algorithme fort et durée courte.
2. [passive] Le header nomme-t-il un algorithme symétrique là où un asymétrique est attendu, ou un `kid` à valeur influençable de l'extérieur ? YES: header capturé montrant la confusion ou un `kid` de forme externe. NO: algorithme asymétrique fixe et `kid` statique.
3. [active] Sur l'endpoint d'identité, un jeton à algorithme non signé de style « none » (payload INCHANGÉ) est-il accepté ? YES: acceptation capturée du jeton à algorithme abaissé. NO: rejet capturé.
4. [active] Un jeton dont le segment de signature est retiré (payload INCHANGÉ) est-il accepté ? YES: succès capturé sans signature. NO: rejet capturé.
5. [active] Un jeton à signature altérée est-il accepté alors qu'une requête sans jeton est rejetée ? YES: variante cassée acceptée ET sans-jeton rejeté (jeton requis, signature non vérifiée). NO: sans-jeton aussi accepté (endpoint sur cookie de session) ou variante rejetée.

## Sondes de confirmation bénignes (par contexte / moteur)
Seul l'en-tête `Authorization` varie ; les autres cookies de l'identité sont retirés pour isoler la vérification du jeton ; aucun secret n'est récupéré, aucun champ de payload n'est modifié.
- CONFIRMÉ SSI une réponse CAPTURÉE d'un endpoint d'identité accepte un jeton à signature cassée ou à algorithme abaissé (payload INCHANGÉ) ET le rejette quand l'intégrité tient.
- Trois variantes bénignes : « none » à signature vide, signature retirée, signature altérée fixe ; payload jamais touché.
- FP : l'endpoint s'appuie sur un cookie de session et ignore le jeton.
- FP : le décodage n'expose qu'une métadonnée publique, sans changement d'acceptation.
- FP : la variante cassée est rejetée — la signature est bien vérifiée.

## Notes filtres / WAF (détection, bénin)
Une passerelle peut retirer ou normaliser l'en-tête `Authorization`, ou renvoyer un non-2xx très tôt.
- BLOCAGE : page d'erreur / challenge WAF, distincte d'un vrai rejet d'intégrité (lire statut/corps capturés).
- Normalisation : l'en-tête est réécrit en amont — comparer le jeton envoyé au jeton vu côté application.
Côté DÉTECTION seule ; aucun catalogue de contournement.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
La non-vérification prouvée (par les variantes bénignes ci-dessus), un analyste autorisé évalue l'impact HORS sonde : éditer un champ de payload (le sujet, le rôle) pour usurper un utilisateur à privilège supérieur ; confusion d'algorithme (clé publique asymétrique employée comme secret symétrique) ; secret de signature faible ou devinable ; `kid` fabriqué pour détourner la résolution de clé. Gravité selon les champs de payload et le modèle de clé. Rapport : endpoint, header/algorithme capturés, variante cassée acceptée. `jwt_probe` ne rejoue QUE des variantes à signature cassée, payload INCHANGÉ — l'escalade n'est JAMAIS tirée par l'outil. DÉCRIT ABSTRAITEMENT : aucun PoC.

## Burp MCP vs proxy — quand / pourquoi
Burp (MCP) quand l'endpoint d'identité n'est atteignable qu'après login : OBSERVER le vrai jeton dans l'historique capturé (LECTURE SEULE, opt-in). Proxy / historique MCP : OBSERVE requêtes/réponses capturées ; aucun rejeu d'un jeton forgé.

## Crochets de routage « surface → classe »
Signaux mappés sur `_class_map.json` (lead ADVISORY, rien envoyé) :
- params nommés jeton → `jwt-param`, `param_name`, high.
- `/.well-known/jwks.json` / openid-configuration → `jwt-path`, `path`, medium.
- chemins d'endpoint consommant un jeton (`me`, `userinfo`, `session`, `token`, `refresh`, `auth`, `oauth`, `introspect`, `revoke`, `whoami`) → `jwt-authpath`, `path`, medium, complémentaire (co-s'applique avec cors).
Voir §S13J.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-SESS-10. CWE-347 (Improper Verification of Cryptographic Signature), CWE-345 (Insufficient Verification of Data Authenticity). DÉTECTION seule ; aucun texte WSTG copié.
- POSITIF ⇒ `Finding{cwe:["CWE-347"], wstg:["WSTG-SESS-10"]}` + `evidence{request_ref, response_ref, diff, captured:true}` ; pas d'octets bruts capturés ⇒ pas de finding ; FP ⇒ `Hypothesis(state="rejected")`, STOP.
- Sources (= clé `source:`) : PortSwigger — JWT ; OWASP — JSON Web Token Cheat Sheet ; HackTricks — JWT ; PayloadsAllTheThings — JSON Web Token.
