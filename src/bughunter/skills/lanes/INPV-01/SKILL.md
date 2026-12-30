---
name: reflected-xss
wstg_id: WSTG-INPV-01
category: INPV
cwe: ["CWE-79"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting"
tags: ["xss", "reflected", "search param", "echo", "html injection"]
signal: marker_raw_reflection
scope: in-band
lead_selector:
  vuln_classes: ["xss"]
  require_param: true
  require_path: false
  require_config: false
  param_hints: ["q", "search", "query", "message", "name", "keyword", "s"]
prerequisites: ["recon"]
chains_with: []
severity: MEDIUM
benign: true
model: null
budget_tokens: 2900
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting"
  - "https://portswigger.net/web-security/cross-site-scripting/reflected"
  - "https://cwe.mitre.org/data/definitions/79.html"
---

# Lane INPV-01 — Reflected Cross-Site Scripting (CWE-79)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

Le XSS réfléchi survient quand une application renvoie, dans sa réponse HTTP immédiate, une
valeur contrôlée par le client sans l'encoder pour le contexte HTML où elle atterrit. Si les
caractères structurants `<` et `>` (ou le contexte d'un attribut, d'une URL ou d'un gestionnaire
d'événement) traversent la réponse sans échappement, un attaquant peut faire exécuter du script
dans le navigateur de la victime. Ici on NE cherche qu'une preuve de réflexion non échappée ;
l'exécution navigateur réelle n'est jamais démontrée en bande.

## Sélection de lead

On ne traite que les leads de vuln_class `xss` qui portent un paramètre (`require_param`). Les
noms à fort signal (`param_hints` : q, search, query, message, name, …) priorisent, sans jamais
exclure : tout paramètre réfléchi est candidat. Le lead désigne un point (hôte + chemin +
paramètre) déjà re-vérifié dans le scope ; la lane ne voit que ses propres leads (contexte
filtré).

## Sonde INERTE

La sonde `xss_probe` injecte un marqueur BÉNIN à nonce (jamais un payload armé) sur le
paramètre, à travers plusieurs contextes (balise brute, sortie d'attribut, casse mixte,
gestionnaire d'événement sur une balise non-script). Aucun changement d'état, aucune
exfiltration : une lecture comparée à une ligne de base. Le marqueur est choisi pour être
distinctif et sans effet s'il n'est pas interprété.

## Signal de confirmation

Signal `marker_raw_reflection` : `facts.reflected_unescaped` vaut vrai UNIQUEMENT quand les
`<`/`>` du marqueur reviennent NON échappés dans une réponse HTML et étaient absents de la ligne
de base. C'est une réflexion prouvée, pas une exécution vérifiée par un navigateur. Pas de
preuve capturée (evidence) ⇒ pas de finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve de réflexion inerte en bande. Construire un exploit, démontrer le
vol de session, enchaîner vers un XSS stocké ou toute action modifiant l'état relèvent de
l'humain : on escalade avec les étapes de repro, on n'automatise pas au-delà.

## Références

- OWASP WSTG 4.2 — WSTG-INPV-01 Testing for Reflected Cross Site Scripting (CC BY-SA).
- PortSwigger Web Security Academy — Reflected XSS.
- CWE-79 — Improper Neutralization of Input During Web Page Generation.
