---
name: xss
description: Test one parameter for reflected XSS. Confirm only with a captured, benign, inert marker whose '<' '>' are reflected UN-escaped in a rendered-HTML context (reflection, not browser-verified execution).
triggers: ["xss", "cross-site scripting", "reflected", "reflection", "html injection", "WSTG-INPV-01", "CWE-79", "search param", "echo", "script", "onerror", "unescaped"]
wstg: ["WSTG-INPV-01"]
budget_tokens: 2900
version: 1
source:
  - https://portswigger.net/web-security/cross-site-scripting
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting
  - https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
---

# Reflected XSS — detection & methodology skill

## Priorisation & signaux de surface
Classer d'abord les points où une valeur utilisateur est RÉFLÉCHIE dans la réponse :
- NOMS de params à HAUT signal (souvent reflétés) : `search, q, query, keyword, name, message, comment, msg, title, subject, text, content, lang, ref, redirect, return, url, callback, jsonp, input, value`. Ce sont les noms que lit le routage (voir §7).
- CONTEXTES d'injection où la valeur reflétée peut atterrir, à identifier pour choisir la bonne sonde : TEXTE HTML (`… vous avez cherché HERE …`), ATTRIBUT HTML entre guillemets simples/doubles, attribut NON quoté, attribut d'URL / `href`, à l'intérieur d'une CHAÎNE JS dans `<script>`, attribut gestionnaire d'événement, JSON/JSONP, sinks client-side / DOM.
- DISTINGUER les trois formes : REFLECTED (valeur renvoyée dans la même réponse — ce que la sonde teste), STORED (stockée puis rendue ailleurs), DOM (sink client-side). Seul reflected est auto-confirmé ; stored/DOM → §2/§6.
Ces signaux de surface sont ce que lit le routage (voir §7).

## Méthodo de détection
Préconditions : un endpoint du ledger avec un param qui reflète, `"xss"` absent de `tested_for` ; point donné comme `{url, param, method}` ; `method` = `GET` (param en query) ou `POST` (param en body) ; identité optionnelle en LABEL si le sink est derrière auth (le reflected XSS est souvent NON authentifié ; jamais le token brut) ; `extra_params` = champs co-requis que le handler attend (ex. `{"Submit":"Submit"}`), envoyés à CHAQUE requête, baseline incluse.
Démarche, read-only, pilotée par l'outil :
1. Appeler `xss_probe{url, param, method:"GET|POST", identity:"<label ou omis>", extra_params:{…}}`.
2. L'outil envoie une BASELINE bénigne (un nonce nu, SANS métacaractère), puis injecte un marqueur inerte UNIQUE (`bhxNNNNNNNN`) à travers les variantes du plus simple au plus évasif, et s'ARRÊTE au premier reflet NON échappé : `raw` (`<nonce>`), `attr` (`"><nonce>`), `case` (`<NONCE>` majuscules), `img-onerror` (`<nonceimg src=x onerror=1>`), `svg-onload` (`<noncesvg onload=1>`) — `onerror=1`/`onload=1` sont des no-ops INERTES. Octets bruts requête/réponse de la baseline ET de chaque tentative écrits sur disque.
3. Lire `facts.reflected_unescaped` (bool, décision du CODE), `facts.variant_used`, `facts.reflected_escaped` (le marqueur est revenu MAIS entity-encodé → PAS un finding), `facts.status`, et le `diff` fourni.
4. La confirmation = les `<`/`>` du marqueur apparaissent VERBATIM (pas `&lt;`/`&gt;` ni entité numérique) dans une réponse typée HTML/XML ET absents de la baseline. La décision `contains_unescaped` DÉCODE d'abord les entités du corps PUIS exige les `<`/`>` VERBATIM ; un reflet échappé `&lt;…&gt;` est NÉGATIF. Un reflet en JSON ou dans un header n'est PAS un finding.
5. Appliquer §3 (sondes positives) et §4 (faux positifs) aux FAITS capturés, jamais à une intuition. Marquer l'endpoint `tested_for += ["xss"]` quel que soit le résultat.

HONNÊTETÉ / ce qui est prouvé. bughunter n'a PAS de DOM/navigateur : un positif est un REFLET SANS ÉCHAPPEMENT — une condition NÉCESSAIRE, PAS une exécution navigateur vérifiée. L'input a cassé son contexte sans encodage ; un HUMAIN le rejoue dans un navigateur pour confirmer l'exécution. STORED et DOM XSS sont une forme DIFFÉRENTE que la sonde de reflet-serveur ne confirme PAS automatiquement : les consigner comme hypothèse avec une note ; confirmer exige un navigateur/DOM (voir §6).

## Sondes de confirmation bénignes (par contexte / moteur)
La SEULE confirmation est un marqueur inerte nommé par nonce dont les `<`/`>` NON échappés prouvent le breakout, par CONTEXTE :
- TEXTE HTML : une balise nue `<bhxNNNN>` casse le texte.
- ATTRIBUT quoté : fermer d'abord — `"><bhxNNNN>` (exige le `"` non échappé).
- ATTRIBUT non quoté : espace de tête + attribut.
- ATTRIBUT d'URL / `href` : prouver le breakout du guillemet / `>` — JAMAIS affirmer un payload de schéma `javascript:`.
- Dans `<script>` : casser la chaîne JS (`";` ou `"-bhxNNNN-"`) ; la confirmation est le `"` / `</script>` NON échappé reflété.
- COMMENTAIRE HTML / `<style>` : fermer — `--><bhxNNNN>`.
Variantes évasives mais INERTES : casse, balise non-`<script>`, gestionnaire d'événement sur un élément NON-script avec `onerror=1`/`onload=1` (no-op), encodage HTTP des métacaractères (`%3C`/`%3E`).
POSITIF = marqueur NON échappé dans une réponse HTML, absent de la baseline, en entity-decode-puis-match.
Référence complète per-contexte (bénigne) : `vuln/xss/payloads.md`.

## Notes filtres / WAF (détection, bénin)
DÉTECTION uniquement, pour distinguer un BLOCAGE d'une VULN :
- La BARRE DURE des faux positifs : un reflet ÉCHAPPÉ (`&lt;bhxNNNN&gt;` / entité numérique) est NÉGATIF — l'encodage a fait son travail ; traiter `&lt;` comme non échappé est FAUX.
- Un contexte attribut / chaîne JS correctement quoté ET échappé est NÉGATIF.
- Un contexte NON rendu (`application/json`, fichier téléchargé, header de réponse) n'est PAS du XSS HTML.
- Reconnaître un leurre : une page WAF/403 peut DIFFÉRER de la baseline SANS prouver le reflet ; seuls les `<`/`>` NON échappés du marqueur en HTML le prouvent.
- Notes de bypass (casse / balise non-script / gestionnaire d'événement / encodage) = DÉTECTION avec marqueurs inertes, JAMAIS un bypass armé offensif.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Pour l'analyste humain uniquement — DÉCRIT, jamais automatisé. Un reflet confirmé, REJOUÉ dans un navigateur, peut exécuter du JS attaquant dans la session de la victime — vol de session/cookie, action-au-nom-de, UI redress — de quoi coter la gravité. L'outil s'ARRÊTE au marqueur bénin NON échappé : il n'envoie JAMAIS de payload armé — aucun `document.cookie` / vol de cookie, aucun beacon / exfiltration / appel vers une autre origine, aucune redirection-comme-attaque, aucun keylogger. La vérification d'exécution navigateur et l'escalade sont manuelles, autorisées, hors du chemin automatique de l'outil.

## Burp MCP vs proxy — quand / pourquoi
Recourir à Burp quand le param qui reflète n'est atteignable qu'après navigation / état applicatif / auth : capturer la requête RÉELLE via l'historique du proxy Burp / l'import MCP (LECTURE SEULE) plutôt que de deviner les `extra_params`. CRUCIAL pour STORED et DOM XSS : le flux stocke-puis-rend (et les sinks DOM client-side) exigent le proxy/navigateur pour être observés — la sonde de reflet-serveur seule ne peut pas les auto-confirmer. Le proxy sert à OBSERVER la navigation réelle ; l'objectif reste d'atteindre le sink et d'y obtenir le reflet bénin NON échappé, read-only.

## Crochets de routage « surface → classe »
xss déclare des signaux de surface de NOM de param, mappés sur DEUX règles de `_class_map.json` (lead ADVISORY, routé depuis le recon, rien n'est envoyé) :
- NOMS à HAUT signal (`search, q, query, keyword, name, message, comment, msg, title, subject, text, content, lang, ref, redirect, return, url, callback, jsonp, input, value`) → règle `xss-param-hint`, kind `param_name`, confiance `medium`.
- Catch-all universel — TOUT nom de param non vide → règle `xss-param`, kind `param_name`, confiance `low`.
L'identité d'un lead étant `(host, path, param, vuln_class, rule_id)`, un nom à haut signal produit DEUX leads xss distincts (même classe, signal différent). Voir le contrat de routage §S13D.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-INPV-01 (Testing for Reflected Cross Site Scripting) ; WSTG-INPV-02 (Testing for Stored Cross Site Scripting — contexte stocké DÉCRIT pour l'humain). CWE-79.
- Couche DÉTECTION uniquement ; aucun texte WSTG ni payload armé copié.
- Sortie : POSITIF ⇒ `Hypothesis(family="xss", state="confirmed")` + `Finding{cwe:["CWE-79"], wstg:["WSTG-INPV-01"], severity:"MEDIUM", evidence:{request_ref, response_ref, diff, captured:true}}`, labellisé exactement comme REFLET (PAS une exécution navigateur vérifiée — rejouer dans un navigateur pour confirmer). Pas de preuve brute capturée ⇒ pas de finding (la façade mémoire rejette `evidence.captured != true`). Faux positif (reflet échappé / contexte JSON-ou-header / métacaractère strippé) ⇒ `Hypothesis(state="rejected")` et STOP.
- Sources attribuées (= clé `source:` ci-dessus) :
  - https://portswigger.net/web-security/cross-site-scripting
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting
  - https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- La méthodo de détection adapte aussi les deux collections open-source de skills Claude (Claude-Red, Claude-BugHunter) créditées dans les Acknowledgements du README ; leurs URLs de dépôt ne sont PAS dans `source:`.
