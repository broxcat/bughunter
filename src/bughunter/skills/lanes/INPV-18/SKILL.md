---
name: ssti
wstg_id: WSTG-INPV-18
category: INPV
cwe: ["CWE-1336", "CWE-94"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"
tags: ["ssti", "template injection", "jinja", "freemarker", "expression language"]
signal: marker_raw_reflection
scope: in-band
lead_selector:
  vuln_classes: ["ssti"]
  require_param: true
  require_path: false
  require_config: false
  param_hints: ["name", "template", "tpl", "lang", "locale", "search", "q", "msg", "subject", "content"]
  tags: ["ssti", "template injection"]
prerequisites: ["recon"]
chains_with: []
severity: HIGH
benign: true
model: null
budget_tokens: 2900
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"
  - "https://portswigger.net/web-security/server-side-template-injection"
  - "https://cwe.mitre.org/data/definitions/1336.html"
---

# Lane INPV-18 — Server-Side Template Injection (CWE-1336/CWE-94)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

L'injection de template côté serveur survient quand une entrée contrôlée par le client est
concaténée dans un template rendu par le serveur (Jinja, Twig, FreeMarker, Expression Language,
etc.) au lieu d'être passée en donnée, laissant le moteur ÉVALUER l'entrée. On cherche uniquement
à PROUVER cette évaluation par un différentiel inerte — jamais à franchir l'arithmétique, ni à
atteindre un gadget de code, un objet interne, le système de fichiers ou le réseau.

## Sélection de lead

On ne traite que les leads de vuln_class `ssti` qui portent un paramètre (`require_param`). Les
noms à fort signal (`param_hints` : name, template, tpl, lang, locale, search, q, msg, subject,
content) priorisent sans exclure. Le lead désigne un point déjà re-vérifié dans le scope ; la
lane ne voit que ses propres leads.

## Sonde INERTE

La sonde `ssti_probe` injecte sur le paramètre une EXPRESSION ARITHMÉTIQUE ENTIÈRE BÉNIGNE
(p. ex. le produit `1337*7331`) dans les délimiteurs de chaque moteur, essayés dans l'ordre
(échelonnement) : `{{…}}` (Jinja/Twig), `${…}` (FreeMarker/EL), et leurs équivalents
(Ruby/Thymeleaf, Razor). Les champs co-requis (`extra_params`) accompagnent chaque requête.
Arithmétique entière UNIQUEMENT : aucun gadget de code ni traversée d'objet — pas de `__`, ni
`config`, `self`, `lipsum`, `cycler`, `exec`, `eval`, `system`, `getClass`, `popen`, ni accès
fichier/réseau.

## Signal de confirmation

Signal `marker_raw_reflection` : `facts.evaluated` vaut vrai UNIQUEMENT quand le PRODUIT CALCULÉ
par le moteur apparaît dans la réponse, alors qu'il n'était PAS présent dans l'expression envoyée
(on envoie les facteurs, jamais le produit) et qu'il était ABSENT de la ligne de base — c'est une
ÉVALUATION prouvée, pas un simple reflet et pas une exécution de code. Le variant ayant
fonctionné est rapporté (`variant_used`). Pas de preuve capturée ⇒ pas de finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve d'évaluation inerte (le produit entier calculé). Toute lecture
d'objet interne, évasion de bac à sable, accès fichier/réseau ou exécution de code relève de
l'humain : on escalade avec les étapes de repro, on n'automatise jamais au-delà de l'arithmétique
entière.

## Références

- OWASP WSTG 4.2 — WSTG-INPV-18 Testing for Server-side Template Injection (CC BY-SA).
- PortSwigger Web Security Academy — Server-side template injection.
- CWE-1336 — Improper Neutralization of Special Elements Used in a Template Engine.
