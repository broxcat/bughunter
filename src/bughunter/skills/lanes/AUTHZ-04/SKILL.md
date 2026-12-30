---
name: idor
wstg_id: WSTG-ATHZ-04
category: ATHZ
cwe: ["CWE-639"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"
tags: ["idor", "authz", "object id", "broken access control", "bola"]
signal: config_vertical
scope: config-driven
lead_selector:
  vuln_classes: ["idor"]
  require_param: false
  require_path: true
  require_config: true
  param_hints: ["id"]
prerequisites: ["recon"]
chains_with: []
severity: HIGH
benign: true
model: null
budget_tokens: 2800
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"
  - "https://portswigger.net/web-security/access-control/idor"
  - "https://cwe.mitre.org/data/definitions/639.html"
---

# Lane AUTHZ-04 — Insecure Direct Object References (CWE-639)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

Un IDOR survient quand une application expose une référence directe à un objet interne
(identifiant dans une URL ou un paramètre) et autorise l'accès sur la seule base de cette
référence, sans vérifier que l'appelant a le droit d'accéder à CET objet. Un utilisateur peut
alors lire ou modifier l'objet d'un autre. La preuve exige deux identités de test et une
comparaison d'accès ; elle est donc config-driven, pas une simple sonde en bande.

## Sélection de lead

On ne traite que les leads de vuln_class `idor` qui portent un chemin (`require_path`) à
référence d'objet. La lane a besoin d'une config (`require_config`) : l'id_map de
`accounts.json` qui fournit, par endpoint, l'identifiant de l'objet « soi » et celui d'un
« autre ». SANS cet id_map, le signal n'est pas prouvable et la lane N'EST PAS routée (gate de
pertinence). La lane ne voit que ses propres leads.

## Sonde INERTE

Le vertical IDOR existant (`run_hunt`, piloté par le modèle via `idor_probe`) effectue, dans le
scope et avec les identités déclarées, trois lectures : soi-comme-soi, autre-comme-soi (la
tentative IDOR) et autre-comme-autre (le contrôle). Lecture seule : aucune écriture, aucune
exfiltration de valeur de secret. Les identités restent des LABELS, jamais un jeton en clair.

## Signal de confirmation

Signal `config_vertical` : accès cross-utilisateur confirmé UNIQUEMENT quand la tentative
autre-comme-soi renvoie l'objet de l'autre (statut et contenu alignés sur le contrôle
autre-comme-autre) alors que l'autorisation aurait dû refuser. La confirmation vient du vertical
déterministe et d'une preuve capturée ; pas de preuve ⇒ pas de finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve de lecture cross-utilisateur dans le scope, avec les identités
fournies. Toute écriture, énumération massive, escalade de privilège ou chaînage relève de
l'humain : on escalade avec les étapes de repro, on n'automatise jamais au-delà.

## Références

- OWASP WSTG 4.2 — WSTG-ATHZ-04 Testing for Insecure Direct Object References (CC BY-SA).
- PortSwigger Web Security Academy — Insecure direct object references (IDOR).
- CWE-639 — Authorization Bypass Through User-Controlled Key.
