---
name: command-injection
wstg_id: WSTG-INPV-12
category: INPV
cwe: ["CWE-78"]
owasp_wstg_ref: "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection"
tags: ["cmdi", "command injection", "os command", "shell", "rce"]
signal: marker_raw_reflection
scope: in-band
lead_selector:
  vuln_classes: ["cmdi"]
  require_param: true
  require_path: false
  require_config: false
  param_hints: ["cmd", "exec", "ping", "host", "ip", "domain", "file", "name", "action"]
  tags: ["cmdi", "command injection", "os command", "rce"]
prerequisites: ["recon"]
chains_with: []
severity: HIGH
benign: true
model: null
budget_tokens: 2900
version: 1
source:
  - "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection"
  - "https://portswigger.net/web-security/os-command-injection"
  - "https://cwe.mitre.org/data/definitions/78.html"
---

# Lane INPV-12 — OS Command Injection (CWE-78)

Méthodologie GÉNÉRALE de la classe, rédigée depuis des sources libres (OWASP WSTG 4.2 CC
BY-SA, PortSwigger, CWE). Jamais réglée pour une cible précise.

## Classe de vuln (générale)

L'injection de commande système survient quand une entrée contrôlée par le client est passée à
un interpréteur de commandes du système d'exploitation (shell) sans neutralisation, laissant
l'attaquant juxtaposer sa propre commande à celle prévue. On cherche uniquement à PROUVER que le
serveur EXÉCUTE l'entrée injectée par un différentiel inerte — jamais à exécuter une commande
armée, lire/écrire un fichier, ouvrir un canal ni exfiltrer quoi que ce soit.

## Sélection de lead

On ne traite que les leads de vuln_class `cmdi` qui portent un paramètre (`require_param`). Les
noms à fort signal (`param_hints` : cmd, exec, ping, host, ip, domain, file, name, action)
priorisent sans exclure. Le lead désigne un point déjà re-vérifié dans le scope ; la lane ne
voit que ses propres leads.

## Sonde INERTE

La sonde `cmdi_probe` injecte sur le paramètre une EXPRESSION ARITHMÉTIQUE BÉNIGNE — le produit
de deux nonces renvoyé par un simple `echo` — à travers plusieurs séparateurs shell
(`;`, `|`, `&`, `&&`, saut de ligne, `$()`, backticks). Les champs co-requis du formulaire
(`extra_params`) accompagnent chaque requête pour que le gestionnaire s'exécute réellement.
Aucune commande armée : pas de `whoami`/`id`, pas de lecture ni d'écriture de fichier, pas de
reverse shell, pas d'exfiltration, pas de canal temporel ni hors-bande.

## Signal de confirmation

Signal `marker_raw_reflection` : `facts.executed` vaut vrai UNIQUEMENT quand le PRODUIT CALCULÉ
par le serveur apparaît dans la réponse, alors qu'il n'était PAS présent dans la charge envoyée
(on envoie les deux facteurs, jamais le produit) et qu'il était ABSENT de la ligne de base —
c'est une EXÉCUTION prouvée, pas un simple reflet de l'entrée. Le séparateur ayant fonctionné est
rapporté (`separator_used`). Pas de preuve capturée ⇒ pas de finding.

## Frontière — escalade humaine

La lane s'arrête à la preuve d'exécution inerte (le produit calculé). Toute commande réelle,
lecture/écriture de fichier, mouvement latéral, persistance ou exfiltration relève de l'humain :
on escalade avec les étapes de repro, on n'automatise jamais au-delà de l'arithmétique bénigne.

## Références

- OWASP WSTG 4.2 — WSTG-INPV-12 Testing for Command Injection (CC BY-SA).
- PortSwigger Web Security Academy — OS command injection.
- CWE-78 — Improper Neutralization of Special Elements used in an OS Command.
