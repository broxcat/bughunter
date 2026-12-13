---
name: cmdi
description: Test one injectable parameter for OS command injection. Confirm only with a captured, server-COMPUTED benign marker that was never in the payload (execution, not reflection).
triggers: ["command injection", "cmdi", "os command", "rce", "shell", "WSTG-INPV-12", "ping", "lookup", "exec", "CWE-78"]
wstg: ["WSTG-INPV-12"]
budget_tokens: 2900
version: 1
source:
  - https://portswigger.net/web-security/os-command-injection
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection
  - https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
---

# Command injection — detection & methodology skill

## Priorisation & signaux de surface
Classer d'abord les points où une valeur utilisateur atteint une commande OS invoquant un shell :
- NOMS de params évocateurs : `cmd, exec, command, run, ping, host, hostname, ip, addr, domain, target, url, dns, lookup`.
- CHEMINS à sémantique commande : `/ping, /exec, /cmd, /dns, /nslookup, /traceroute, /ip, /netstat, /whois…` — même quand le nom du param est hors-liste (`/ip?search=`).
- Fonctionnalités typiques : diagnostic réseau, processeurs média (ImageMagick/FFmpeg/ExifTool), convertisseurs PDF, utilitaires archive/backup, champs webhook/host/filename.
Ce sont les signaux de surface que lit le routage (voir §7).

## Méthodo de détection
Préconditions : un endpoint du ledger avec un param injectable, `"cmdi"` absent de `tested_for` ; point donné comme `{url, param, method}` ; `method` = `GET` (param en query) ou `POST` (param en body) ; identité optionnelle en LABEL si le sink est derrière auth (jamais le token brut).
Démarche, read-only, pilotée par l'outil :
1. Appeler `cmdi_probe{url, param, method:"GET|POST", identity:"<label ou omis>", extra_params:{"<champ co-requis>":"<valeur>"}}`. `extra_params` = champs de formulaire co-requis (ex. `{"Submit":"Submit"}`) envoyés avec le param injecté à CHAQUE requête, baseline incluse ; omettre s'il n'y en a pas.
2. L'outil envoie une BASELINE bénigne, puis escalade les séparateurs du plus simple au plus évasif ; le premier qui fait CALCULER le produit gagne. Phase A : `echo $((A*B))` à travers chaque séparateur (`;` `|` `&` `&&` newline `$()` backticks). Phase B (filtres durs retirant `$ ( ) ; & backtick`) : un `expr A '*' B` sans `$()` (et un `e''xpr` quote-split) via les séparateurs survivants (`|` nu, newline). Octets bruts requête/réponse de la baseline et de chaque tentative écrits sur disque.
3. Lire `facts.executed` (bool), `facts.separator_used`, `facts.marker_form` (arith/expr/expr-split), `facts.status`, et le `diff` fourni.
4. Appliquer §3 (POSITIF) et §4 (faux positifs) aux FAITS capturés, jamais à une intuition. Marquer l'endpoint `tested_for += ["cmdi"]` quel que soit le résultat.
Référence conceptuelle bénigne chargeable à la demande : `vuln/cmdi/payloads.md` (variantes séparateur/encodage, forme argument-injection ; aucune commande armée).

## Sondes de confirmation bénignes (par contexte / moteur)
La SEULE confirmation est un marqueur inerte que le serveur CALCULE et n'aurait pu refléter :
- Produit arithmétique : `echo $((A*B))` ; le payload ne porte que l'EXPRESSION `A*B`, jamais le PRODUIT — un produit en réponse ne peut venir que d'un shell.
- Echo d'un nonce aléatoire frais quand l'arithmétique est filtrée (marqueur équivalent, bénin).
- Variante par forme : `arith`, `expr`, `expr-split` selon ce que le filtre laisse passer.
Marqueur POSITIF binaire : produit CALCULÉ présent dans la réponse, absent du payload, absent de la baseline.
Note temporelle (POUR L'HUMAIN, PAS tiré par cet outil) : `cmdi_probe` n'a AUCUN canal temporel. Un différentiel blind time-based BORNÉ et bénin ne se décrit que comme méthode manuelle, explicitement opt-in derrière un `--enable-timing`, JAMAIS par défaut ; la confirmation automatique reste le marqueur arithmétique/echo inerte.

## Notes filtres / WAF (détection, bénin)
Côté DÉTECTION uniquement, pour distinguer un BLOCAGE d'une VULN et obtenir un marqueur bénin malgré un filtre d'entrée :
- Un filtre qui bloque un séparateur mais pas un autre est quand même traversé : l'échelonnement A→B capte le premier séparateur survivant (ex. DVWA medium blackliste `;`/`&&`, laisse `|`/newline/`$()`).
- Variation BÉNIGNE pour faire passer le MÊME marqueur arithmétique (comme dans `payloads.md`) : séparateur alternatif, `${IFS}` à la place d'un espace, split de mot (`e''cho`), encodage HTTP du métacaractère (`%0a`). Jamais un bypass armé offensif.
- Reconnaître un leurre : une page d'erreur/403/WAF peut DIFFÉRER de la baseline SANS prouver l'exécution — seul le produit calculé prouve l'exécution. Un payload reflété (expression visible, produit absent) est de la réflexion, pas une RCE.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Pour l'analyste humain uniquement — DÉCRIT, jamais automatisé. Un cmdi confirmé peut s'enchaîner en RCE complète, mouvement latéral, accès aux données/secrets de l'hôte — de quoi coter la gravité (CRITICAL). L'outil s'ARRÊTE au SEUL marqueur bénin calculé : il n'exécute JAMAIS de payload armé, reverse shell, chaîne destructive, exfiltration, lecture/écriture de fichier, ni commande de divulgation (`whoami`/`id`). L'escalade est manuelle, autorisée, hors du chemin automatique de l'outil.

## Burp MCP vs proxy — quand / pourquoi
Recourir à Burp quand le sink n'est atteignable qu'après navigation / état applicatif — le champ injecté vit derrière un flux multi-étapes ou un formulaire à champs co-requis. Capturer la requête réelle via l'historique du proxy Burp / l'import MCP (LECTURE SEULE) plutôt que de deviner les `extra_params`. Le proxy sert à OBSERVER la navigation réelle ; l'objectif reste d'atteindre le sink et d'y obtenir le marqueur bénin, read-only.

## Crochets de routage « surface → classe »
cmdi déclare DEUX familles de signaux de surface, chacune mappée sur une règle de `_class_map.json` (lead ADVISORY, routé depuis le recon, rien n'est envoyé) :
- NOM de param (`cmd, exec, command, run, ping, host, hostname, ip, addr, domain, target, url, dns, lookup`) → règle `cmdi-param`, kind `param_name`, confiance `medium`.
- CHEMIN à sémantique commande (`/ping, /exec, /cmd, /dns, /nslookup, /traceroute, /ip, /netstat, /whois…`) → règle `cmdi-cmdpath`, kind `path`, confiance `medium` (défaut path-kind), SEGMENT-BORNÉ. Règle context-aware : route cmdi même quand le nom du param est hors-liste (ex. `/ip?search=`).
Voir le contrat de routage §S13B.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-INPV-12 (Testing for Command Injection). CWE-78 (OS Command Injection).
- Couche DÉTECTION uniquement ; aucun texte WSTG ni payload armé copié.
- Sortie : POSITIF ⇒ `Hypothesis(family="cmdi", state="confirmed")` + `Finding{cwe:["CWE-78"], wstg:["WSTG-INPV-12"], severity:"CRITICAL", evidence:{request_ref, response_ref, diff, captured:true}}`. Pas de preuve brute capturée ⇒ pas de finding (la façade mémoire rejette `evidence.captured != true`). Faux positif ⇒ `Hypothesis(state="rejected")` et STOP.
- Sources attribuées (= clé `source:` ci-dessus) :
  - https://portswigger.net/web-security/os-command-injection
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection
  - https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
