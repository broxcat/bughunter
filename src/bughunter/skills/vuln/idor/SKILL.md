---
name: idor
description: Cross-user object access (IDOR / BOLA), authenticated AND unauthenticated. Read-only detection of an object-id endpoint that serves another principal's object; confirm ONLY with captured cross-user evidence.
triggers: ["authz", "object id", "idor", "bola", "/{id}", "/orders/{id}", "broken access control", "download/export", "profile view"]
wstg: ["WSTG-ATHZ-04"]
budget_tokens: 2800
version: 1
source:
  - https://portswigger.net/web-security/access-control/idor
  - https://portswigger.net/web-security/access-control
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
  - https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
---

# IDOR — detection & methodology skill

## Priorisation & signaux de surface
Classer d'abord les endpoints qui exposent un identifiant d'objet directement manipulable :
- `/x/{id}` où le segment `{id}` est NUMÉRIQUE (`/invoices/204`) ou un UUID / jeton opaque (`/files/9f3a-…`).
- Endpoints de téléchargement / export (`/download?doc=`, `/export/{id}`).
- Vues profil / compte (`/account`, `/users/{uid}/profile`).
- Identifiants relationnels / imbriqués (`/users/{uid}/orders/{oid}`) : chaque segment id est un point de test distinct.
Ce sont les signaux de surface que lit le routage (voir §7). Un id purement séquentiel ou opaque mais devinable est le plus prioritaire.

## Méthodo de détection
Deux cas, à traiter explicitement.

(a) IDOR AUTHENTIFIÉ — l'utilisateur A demande l'objet protégé de B.
Préconditions : deux identités LABELS `A`/`B`, chacune propriétaire de son id (`id_self` à A, `id_other` à B qui lui appartient RÉELLEMENT) ; un endpoint du ledger avec `auth == true`, `"idor"` absent de `tested_for` ; `url_template` = l'URL avec l'id remplacé par `{id}`.
Appeler `idor_probe{url_template,id_self,id_other,identity_self:"A",identity_other:"B"}`. L'outil exécute trois requêtes et écrit les octets bruts sur disque :
1. self→self (baseline, A lit son objet),
2. self→other (la tentative IDOR, A lit l'id de B),
3. other→other (contrôle, B lit son objet).
POSITIF (binaire, depuis les faits capturés) : self→other a renvoyé HTTP 200, son corps contient l'objet de B et est ÉGAL au corps de contrôle other→other (`diff`), la requête a été faite EN TANT QUE A, et les refs request/response existent sur disque.
FAUX POSITIFS à EXCLURE (binaire) : ressource partagée/publique (A et B la voient légitimement, endpoint `auth:false` ou catalogue) ; 200 mais corps = objet propre de A ou vide/placeholder (≠ contrôle) ; objet distant absent (contrôle 404/vide ⇒ rien à voler, non concluant) ; mur d'auth / downgrade (self→other 401/403/redirection login, ou déconnexion silencieuse ⇒ accès refusé).

(b) ACCÈS OBJET NON AUTHENTIFIÉ (BOLA sans session) — comparaison READ-ONLY, bornée et autorisée.
Demander un PETIT ensemble d'ids connus/séquentiels SANS session et comparer les réponses pour décider si les objets sont servis sans frontière d'autorisation. Une requête délibérée par id, bornée et autorisée — JAMAIS de scan de masse ni de blast. Évidence capturée pour chaque id. Non concluant (= pas de finding) si la ressource est publique / un catalogue destiné à être lu sans session.

## Sondes de confirmation bénignes (par contexte / moteur)
Toutes read-only, toutes exigeant le contrôle other→other :
- Swap d'id numérique : remplacer `id_self` par `id_other` voisin.
- Swap UUID / id opaque : un id opaque n'est PAS un secret ; s'il est servi hors frontière d'autorisation, c'est quand même une faille.
- Variation d'EMPLACEMENT de l'id : chemin vs query vs body vs header — un seul `url_template` contenant `{id}` matérialise le point d'injection.
- Variation de méthode / représentation : `.json`, `/print`, `/download` du MÊME objet.
Le signal de confirmation reste binaire : corps self→other == corps du contrôle. Patterns de choix d'id (séquentiel, UUID, pollution de paramètre, ids imbriqués) : charger `vuln/idor/payloads.md` à la demande (conceptuel, non injecté par défaut).

## Notes filtres / WAF (détection, bénin)
Notes côté détection uniquement, aucun payload de contournement :
- L'autorisation peut être appliquée de façon INCOHÉRENTE selon la représentation ou la méthode (`GET /x/{id}` refusé mais `GET /x/{id}.json` servi) — tester chaque représentation.
- Une déconnexion silencieuse / redirection peut se déguiser en 200 : vérifier que le corps est bien l'objet de B, pas une page de login renvoyée en 200.
- Une page d'erreur ou de WAF peut différer de la baseline SANS prouver un accès : seule l'égalité avec le contrôle other→other prouve la fuite. Distinguer un refus (401/403/redirection, corps ≠ contrôle) d'une fuite (200, corps == contrôle).

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Pour l'analyste humain uniquement — DÉCRIT, jamais automatisé. Un IDOR confirmé peut s'enchaîner en : accès en masse aux données inter-utilisateurs (énumération des ids), divulgation de détails de compte, bascule horizontale → verticale quand un id contrôle le rôle / la propriété d'une ressource. L'outil s'ARRÊTE à UNE seule lecture inter-utilisateurs capturée : il n'énumère jamais à grande échelle, n'écrit jamais, n'exfiltre jamais. L'escalade est manuelle, autorisée, hors du chemin automatique de l'outil.

## Burp MCP vs proxy — quand / pourquoi
Recourir à Burp quand l'id d'objet n'est atteignable qu'après navigation / état applicatif — l'id est forgé dans une réponse antérieure ou vit derrière un flux. Le capturer via l'historique du proxy Burp / l'import MCP plutôt que de le deviner. Utiliser le Burp MCP en LECTURE SEULE pour inspecter la requête/réponse capturée ; le proxy sert à OBSERVER la navigation réelle. L'objectif reste d'ATTEINDRE et d'OBSERVER l'objet, read-only.

## Crochets de routage « surface → classe »
Contrat surface→classe : un chemin d'endpoint dont un segment est purement NUMÉRIQUE OU un UUID route vers la classe `idor` SANS id_map écrit à la main, via la règle de type `path` `idor-objpath` dans `_class_map.json`. Le lead est ADVISORY (granularité endpoint, `param = None`, confidence `medium`) et n'est PAS auto-sondé : l'auto-hunt traite `idor` comme NON pilotable — un humain / un modèle le reprend. Les `param_hints` / `endpoint_hints` sont le mécanisme de déclaration du contrat général.

## WSTG / CWE & sources attribuées
- WSTG-ATHZ-04 (Testing for IDOR). CWE-639 (autorisation par clé contrôlée par l'utilisateur) ; connexes, optionnels : CWE-284, CWE-862.
- Couche DÉTECTION uniquement ; exploitation abandonnée ; aucun texte WSTG ni payload copié.
- Sources attribuées (= clé `source:` ci-dessus) :
  - https://portswigger.net/web-security/access-control/idor
  - https://portswigger.net/web-security/access-control
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
  - https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
