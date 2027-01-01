---
name: cors
wstg_id: WSTG-CLNT-07
category: CLNT
cwe: ["CWE-942", "CWE-346"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"
tags: ["cors", "access-control-allow-origin", "credentials", "same-origin"]
signal: passive_observation
scope: in-band
lead_selector:
  vuln_classes: ["cors"]
  require_param: false
  require_path: true
  require_config: false
  param_hints: []
  tags: ["cors", "api endpoint", "authenticated"]
prerequisites: ["recon"]
chains_with: []
severity: MEDIUM
benign: true
model: null
budget_tokens: 2600
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"
  - "https://portswigger.net/web-security/cors"
  - "https://cwe.mitre.org/data/definitions/942.html"
---

# Lane CLNT-07 — CORS Misconfiguration (CWE-942/CWE-346)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

Une mauvaise configuration CORS survient quand un serveur reflète une origine arbitraire dans
`Access-Control-Allow-Origin` tout en autorisant les identifiants
(`Access-Control-Allow-Credentials: true`), permettant à un site attaquant de lire, dans le
navigateur d'une victime authentifiée, des réponses réservées à une origine de confiance. On
cherche uniquement à PROUVER ce reflet par observation passive — jamais à émettre une requête
cross-origin créditée ni à lire de donnée de victime.

## Sélection de lead

Le CORS porte sur un CHEMIN, pas un paramètre : on ne traite que les leads de vuln_class `cors`
qui portent un chemin (`require_path`), `require_param` étant faux. Les points d'API
authentifiés sont prioritaires (tags). Le lead désigne un point déjà re-vérifié dans le scope ;
la lane ne voit que ses propres leads.

## Sonde INERTE

La sonde `cors_probe` envoie un GET en LECTURE SEULE portant un en-tête `Origin` arbitraire
RÉSERVÉ (hôte RFC-2606, p. ex. un `.example`, jamais contacté). Deux origines arbitraires
DISTINCTES sont essayées pour distinguer un écho de TOUTE origine d'une allow-list fixe
légitime. Rien n'est injecté, aucun changement d'état : on ne varie QUE l'en-tête `Origin` et on
lit les en-têtes de réponse. Aucune requête cross-origin créditée n'est jamais émise.

## Signal de confirmation

Signal `passive_observation` (signal DÉJÀ supporté, présent dans l'enum SIGNALS ; le scope reste
`in-band` car la sonde émet bien une requête et la provabilité est adossée à la sonde `cors`
existante). `facts.reflected_with_credentials` vaut vrai UNIQUEMENT quand l'origine arbitraire
est reflétée VERBATIM dans `Access-Control-Allow-Origin` (`facts.acao_reflected`) ET couplée à
`Access-Control-Allow-Credentials: true` (`facts.acac_true`) dans la MÊME réponse — combinaison
exploitable par un navigateur. Un `ACAO: *` SANS credentials n'est explicitement PAS un finding
(donnée publique non créditée). Pas de preuve capturée ⇒ pas de finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve d'observation du reflet crédité. Toute démonstration via une
requête cross-origin réelle, la lecture de données d'une victime ou le chaînage relève de
l'humain : on escalade avec les étapes de repro, on n'automatise jamais au-delà de
l'observation des en-têtes.

## Références

- OWASP WSTG 4.2 — WSTG-CLNT-07 Testing Cross Origin Resource Sharing (CC BY-SA).
- PortSwigger Web Security Academy — Cross-origin resource sharing (CORS).
- CWE-942 — Permissive Cross-domain Policy with Untrusted Domains.

