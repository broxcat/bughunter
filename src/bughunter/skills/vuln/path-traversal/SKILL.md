---
name: path-traversal
vuln_class: path-traversal
wstg: [WSTG-ATHZ-01]
surface: [query-param, url-path]
param_hints: [file, path]
endpoint_hints: []
risk: active
testability: deterministic
hunt: [path-traversal]
budget_tokens: 1500
version: 1
source: ["https://portswigger.net/web-security/file-path-traversal", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include"]
---
# Path traversal — detection skill

## Priorisation & signaux de surface
`<PARAM>` (ou segment url-path) nomme un fichier lu sur disque, lecture seule : download handler, include de template, image servie par nom.
- Params : `file, filename, path, doc, document, download, dir, folder, template, include` (+ hints `load, read, img, image, attachment`).
- Chemins `/download, /file, /read, /view, /fetch, /include`.
Entrée = un champ/segment qui sélectionne le contenu par nom et le sert. Routage : §7.

## Méthodo de détection
1. [active] Une séquence de remontée de répertoire dans `<PARAM>` pointant sur l'actif public `<KNOWN_FILE>` renvoie-t-elle les octets de cet actif ? YES: corps capturé égal à un fetch direct de `<KNOWN_FILE>`. NO: introuvable ou chemin normalisé.
2. [active] Ces octets sont-ils identiques à un GET direct de `<KNOWN_FILE>` sur le même hôte ? YES: réponses capturées égales octet pour octet. NO: toute différence.
3. [active] La séquence atteint-elle `<KNOWN_FILE>` dans un répertoire frère que le paramètre normal ne peut nommer ? YES: réponse capturée pour cet actif public, inatteignable autrement. NO: seuls les chemins internes se résolvent.

## Sondes de confirmation bénignes (par contexte / moteur)
Seule confirmation = correspondance d'octets bénigne, reproductible, capturée.
- CONFIRMÉ : les octets renvoyés pour une séquence pointant sur `<KNOWN_FILE>` correspondent octet pour octet à un fetch direct du même fichier, pendant qu'une baseline sans remontée diffère ; seul ce fichier servi, non sensible, sert de repère ; rien d'autre n'est récupéré.
- FP : le serveur normalise et sert le fichier voulu quelle que soit la séquence.
- FP : une page introuvable amicale ou par défaut est renvoyée, pas les octets repère.
- FP : les octets qui correspondent viennent d'un template d'erreur, pas de l'actif demandé.

## Notes filtres / WAF (détection, bénin)
Côté DÉTECTION, séparer BLOCAGE et assainissement.
- BLOCAGE : un WAF/filtre rejette la séquence (statut de refus).
- Assainissement : chemin normalisé, serveur sert le fichier voulu (négatif, pas un contournement).
- La couche HTTP porte la séquence de façon bénigne ; la profondeur s'escalade du moins au plus profond pour un sink imbriqué.
- Seule l'identité d'octets prouve, jamais le statut seul.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Une remontée bénigne confirmée prouve le sink traversable. HORS périmètre de cette sonde, un analyste autorisé peut pointer un sink confirmé vers du matériel de configuration/identifiants sensible, ou du contenu incluable s'enchaînant en exécution côté serveur ; sévérité cotée par l'analyste. `path_traversal_probe` ne vise QUE le repère public déclaré : jamais un chemin sensible, un enchaînement vers exécution ou un empoisonnement de journaux. DÉCRIT ABSTRAITEMENT : aucun chemin littéral, aucun encodage de remontée, aucun gadget d'exécution.

## Burp MCP vs proxy — quand / pourquoi
Burp quand le sink n'est atteignable qu'après navigation/état applicatif, ou pour capturer la forme réelle de la requête. Proxy / import MCP (LECTURE SEULE) : OBSERVE ; but = atteindre le sink en lecture seule.

## Crochets de routage « surface → classe »
Signaux mappés sur `_class_map.json` (lead ADVISORY, rien envoyé) :
- Param file/path → `pt-param`, `param_name`.
- Hint fichier/ressource → `pt-param-hint`, `param_name`, `medium`.
- Chemin d'endpoint servant un fichier → `pt-filepath`, `path`, `medium` (défaut), SEGMENT-BORNÉ.
Voir §S13G.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-ATHZ-01 (Testing Directory Traversal / File Include). CWE-22 (Path Traversal). Couche DÉTECTION uniquement ; aucun texte WSTG ni payload armé copié.
- POSITIF ⇒ `Finding{cwe:["CWE-22"], wstg:["WSTG-ATHZ-01"]}` + `evidence{request_ref, response_ref, diff, captured:true}` ; pas d'octets bruts capturés ⇒ pas de finding ; FP ⇒ `Hypothesis(state="rejected")`, STOP.
- Sources (= clé `source:`) : PortSwigger — File path traversal ; OWASP WSTG-ATHZ-01.
