---
name: sql-injection
wstg_id: WSTG-INPV-05
category: INPV
cwe: ["CWE-89"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection"
tags: ["sqli", "sql injection", "boolean", "error-based", "timing"]
signal: boolean_differential
scope: in-band
lead_selector:
  vuln_classes: ["sqli"]
  require_param: true
  require_path: false
  require_config: false
  param_hints: ["id", "user", "search", "filter", "sort", "order", "category"]
prerequisites: ["recon"]
chains_with: []
severity: HIGH
benign: true
model: null
budget_tokens: 2900
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection"
  - "https://portswigger.net/web-security/sql-injection"
  - "https://cwe.mitre.org/data/definitions/89.html"
---

# Lane INPV-05 — SQL Injection (CWE-89)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

L'injection SQL survient quand une entrée contrôlée par le client est concaténée dans une
requête SQL sans paramétrage ni échappement, laissant l'attaquant altérer la structure de la
requête. On cherche uniquement à PROUVER l'injectabilité par un différentiel inerte — jamais à
extraire des données, contourner une authentification ni modifier l'état.

## Sélection de lead

On ne traite que les leads de vuln_class `sqli` qui portent un paramètre (`require_param`). Les
noms à fort signal (`param_hints` : id, user, search, filter, sort, …) priorisent sans exclure.
Le lead désigne un point déjà re-vérifié dans le scope ; la lane ne voit que ses propres leads.

## Sonde INERTE

La sonde `sqli_probe` envoie un différentiel booléen BÉNIN (`AND 1=1` vs `AND 1=2`) et une
rupture de syntaxe (apostrophe) à travers plusieurs contextes (chaîne, numérique, styles de
commentaire). Aucune extraction (pas d'UNION, pas d'`information_schema`, pas de requête
empilée/destructive). Le signal temporel (`SLEEP` borné) n'est utilisé qu'en option explicite.

## Signal de confirmation

Signal `boolean_differential` : `facts.confirmed` vaut vrai UNIQUEMENT quand une charge VRAIE
reproduit la ligne de base pendant qu'une charge FAUSSE diverge de façon REPRODUCTIBLE, OU
qu'une signature d'erreur SQL connue apparaît alors qu'elle était absente de la ligne de base
(error-based) ; `timing_differential` est le signal temporel optionnel. Pas de preuve capturée
⇒ pas de finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve d'injectabilité inerte. L'exploitation (extraction de données,
bypass d'auth, écriture, second ordre) relève de l'humain : on escalade avec les étapes de
repro, on n'automatise jamais au-delà du différentiel bénin.

## Références

- OWASP WSTG 4.2 — WSTG-INPV-05 Testing for SQL Injection (CC BY-SA).
- PortSwigger Web Security Academy — SQL injection.
- CWE-89 — Improper Neutralization of Special Elements used in an SQL Command.
