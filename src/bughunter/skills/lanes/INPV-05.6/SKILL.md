---
name: nosql-injection
wstg_id: WSTG-INPV-05.6
category: INPV
cwe: ["CWE-943"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"
tags: ["nosqli", "nosql injection", "mongodb", "operator", "$ne", "$eq"]
signal: operator_differential
scope: in-band
lead_selector:
  vuln_classes: ["nosqli"]
  require_param: true
  require_path: false
  require_config: false
  param_hints: ["id", "user", "username", "filter", "search", "q", "query", "email", "role"]
  tags: ["nosqli", "mongodb", "operator injection"]
prerequisites: ["recon"]
chains_with: []
severity: HIGH
benign: true
model: null
budget_tokens: 2900
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"
  - "https://portswigger.net/web-security/nosql-injection"
  - "https://cwe.mitre.org/data/definitions/943.html"
---

# Lane INPV-05.6 — NoSQL Injection (CWE-943)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

L'injection NoSQL survient quand une entrée contrôlée par le client est interprétée comme un
OPÉRATEUR de requête (p. ex. `$ne`, `$eq` en MongoDB) plutôt que comme une valeur, laissant
l'attaquant altérer la logique du filtre. On cherche uniquement à PROUVER cette injectabilité
par un différentiel booléen inerte et reproductible — jamais à extraire de donnée, contourner une
authentification ni modifier l'état.

## Sélection de lead

On ne traite que les leads de vuln_class `nosqli` qui portent un paramètre (`require_param`). Les
noms à fort signal (`param_hints` : id, user, username, filter, search, q, query, email, role)
priorisent sans exclure. Le champ visé est un champ de filtre/recherche en lecture seule,
JAMAIS un login ni un formulaire mutant. La lane ne voit que ses propres leads.

## Sonde INERTE

La sonde `nosqli_probe` enveloppe un MARQUEUR RÉSERVÉ bénin (qui ne matche aucune donnée réelle)
dans un opérateur de comparaison : `$ne` (VRAI, doit ÉLARGIR l'ensemble de résultats) versus
`$eq` (FAUX, doit VIDER l'ensemble), sur des essais indépendants. Un gabarit JSON de corps
(`body`, optionnel sur POST) bascule en injection par corps. Seul un opérateur de comparaison est
varié : aucune extraction (pas de projection, pas de `$where`, pas de dump par expression
régulière, pas de bypass d'authentification).

## Signal de confirmation

Signal `operator_differential` : `facts.confirmed` vaut vrai UNIQUEMENT quand le différentiel
booléen est REPRODUCTIBLE sur plusieurs essais — la réponse `$ne` diffère de et est plus longue
que la réponse `$eq` à chaque fois (`$ne` élargit, `$eq` vide) ; l'opérateur et l'emplacement
utilisés sont rapportés (`facts.operator_used`, `facts.location` query/body). La confirmation
vient du différentiel d'opérateur, jamais d'une extraction. Pas de preuve capturée ⇒ pas de
finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve d'injectabilité d'opérateur inerte. Toute exploitation (extraction
de données, bypass d'authentification, `$where`, dump par regex, second ordre) relève de
l'humain : on escalade avec les étapes de repro, on n'automatise jamais au-delà du différentiel
bénin.

## Références

- OWASP WSTG 4.2 — WSTG-INPV-05.6 Testing for NoSQL Injection (CC BY-SA).
- PortSwigger Web Security Academy — NoSQL injection.
- CWE-943 — Improper Neutralization of Special Elements in Data Query Logic.
