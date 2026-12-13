---
name: sqli
description: Test one parameter for SQL injection. Confirm only with a captured, benign injectability signal — a reproducible boolean differential, or a known SQL error signature absent from the baseline (never data extraction).
triggers: ["sql injection", "sqli", "WSTG-INPV-05", "CWE-89", "boolean blind", "error-based", "time-based", "second-order", "stored", "union", "id param", "sleep", "' OR", "database error", "mysql", "postgres", "mssql", "oracle", "sqlite"]
wstg: ["WSTG-INPV-05"]
budget_tokens: 3000
version: 1
source:
  - https://portswigger.net/web-security/sql-injection
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
---

# SQL injection — detection & methodology skill

## Priorisation & signaux de surface
Classer d'abord les points où une valeur utilisateur atteint une requête SQL :
- NOMS de params à HAUT signal : `id, pid, uid, cat, category, search, q, query, filter, sort, order, name, user, page, item, product, year` (+ `orderby`, `username`). Ce sont les noms que lit le routage (voir §7).
- CONTEXTES d'injection où la valeur peut atterrir, à identifier pour choisir la bonne sonde : NUMÉRIQUE non quoté (`WHERE id=HERE`), CHAÎNE entre quotes simples (`WHERE id='HERE'`), `ORDER BY` (seul un différentiel numérique / ordinal de colonne s'applique, pas de quote), et LIKE / contexte parenthésé à double-parenthèse (`WHERE (id=…)`, `LIKE ('%…%')`).
Ces signaux de surface sont ce que lit le routage (voir §7).

## Méthodo de détection
Préconditions : un endpoint du ledger avec un param injectable, `"sqli"` absent de `tested_for` ; point donné comme `{url, param, method}` ; `method` = `GET` (param en query) ou `POST` (param en body) ; identité optionnelle en LABEL si le sink est derrière auth (jamais le token brut) ; `extra_params` = champs co-requis que le handler attend (ex. DVWA `{"Submit":"Submit"}`), envoyés à CHAQUE requête, baseline incluse ; `enable_timing` OFF par défaut (le time-based charge le serveur).
Démarche, read-only, pilotée par l'outil :
1. Appeler `sqli_probe{url, param, method:"GET|POST", identity:"<label ou omis>", extra_params:{…}, enable_timing:false}`.
2. L'outil récupère une BASELINE bénigne (la valeur brute, ex. `1`), puis, par variante de contexte (chaîne / numérique / commentaire `-- -` / `#`), envoie une quote qui casse la syntaxe et une paire booléenne inerte TRUE/FALSE, du plus simple au plus évasif, et s'ARRÊTE au premier signal confirmé. Octets bruts requête/réponse de la baseline ET de chaque tentative écrits sur disque.
3. Lire `facts.confirmed` (bool, décision du CODE), `facts.signal_type` (`boolean`/`error`/`timing`), `facts.variant_used`, `facts.engine`, `facts.status`, et le `diff` fourni.
4. Appliquer §3 (sondes positives) et §4 (faux positifs) aux FAITS capturés, jamais à une intuition. Marquer l'endpoint `tested_for += ["sqli"]` quel que soit le résultat.

SECOND-ORDRE (stocké-puis-exécuté, DVWA-high). Certains sinks n'exécutent pas la valeur là où elle est soumise : elle est STOCKÉE à un *setter* (écriture d'état serveur) puis interpolée dans une requête SQL à un *reader* distinct qui la rend. GATÉ derrière `--enable-second-order` (car le setter écrit un état) ; le point porte alors un `setter{url,param,method,extra_params}` optionnel, ses propres `url`/`param` décrivant le reader. Démarche : `sqli_probe` POSTe chaque payload bénin au setter, PUIS lit le reader, et applique la confirmation binaire à la réponse du READER. La paire setter→reader s'exécute dans UN SEUL contexte de session : CHAQUE requête porte l'identité ENTIÈRE — le cookie de session ET tout autre cookie d'identité (ex. DVWA `security=high`) — fusionnée avec toute session émise par le setter en UN seul en-tête `Cookie`. `facts.setter_cookie_names`/`facts.reader_cookie_names` reportent les NOMS de cookies envoyés (noms seulement, jamais de valeur — redaction-safe) : sur un DVWA-high réel `reader_cookie_names` DOIT contenir `PHPSESSID` ET `security`, sinon le reader lit au mauvais niveau et un résultat nul est un artefact de mesure, pas un vrai négatif. La divergence est mesurée de façon INDÉPENDANTE DE LA TAILLE (on compte les caractères qui diffèrent, pas un ratio de page entière), car le reader ne surface qu'au plus UNE ligne bornée par `LIMIT` au milieu d'une page de chrome.

## Sondes de confirmation bénignes (par contexte / moteur)
La SEULE confirmation est un signal d'INJECTABILITÉ bénin, reproductible et absent de la baseline (`facts.confirmed == true` encode exactement ceci) :
- Différentiel BOOLÉEN : `… AND 1=1` se comporte comme la baseline ET `… AND 1=2` diverge, et ce sur les DEUX essais indépendants (reproductible, jamais un coup unique). Jamais un `OR 1=1` mono-requête. La paire ÉLARGISSANTE `OR '1'='1'` / `OR '1'='2'` sert UNIQUEMENT d'oracle 0/1 en second-ordre, BORNÉE à UNE ligne par `LIMIT`, jamais un contournement d'auth/login.
- Par CONTEXTE : CHAÎNE quote-simple (`1' AND '1'='1` / `1' AND '1'='2`, quotes rééquilibrées par le littéral de fin) ; NUMÉRIQUE / non quoté (`1 AND 1=1` / `1 AND 1=2`, sans quote) ; COMMENTAIRE-terminé pour jeter une clause de fin (`-- -` avec l'espace final, ou MySQL `#`). Le contexte LIKE / double-parenthèse et les autres contextes parenthésés (`WHERE (id=…)`, `LIKE ('%…%')`) sont atteints par la variante parenthésée de la sonde d'erreur `1')`. `ORDER BY` : contexte où seul un différentiel numérique / ordinal de colonne s'applique (pas de quote).
- ERREUR : une quote isolée `'` (et `')`) fait apparaître une erreur SQL per-moteur CONNUE, ABSENTE de la baseline. Signatures résumées (regex exactes dans `payloads.md`) : MySQL/MariaDB (`error in your SQL syntax`, `com.mysql.jdbc`), PostgreSQL (`syntax error at or near`, `PSQLException`), MSSQL (`Unclosed quotation mark`, `Microsoft SQL Server`), Oracle (`ORA-#####`, `quoted string not properly terminated`), SQLite (`unrecognized token`, `sqlite3.OperationalError`).
- TEMPS (GATÉ, `--enable-timing` seul, OFF par défaut — charge le serveur) : UN `SLEEP` borné ≤3s plus un contrôle `SLEEP(0)` ; forme MySQL mono-instruction UNIQUEMENT ; confirmé seulement si le `SLEEP` est lent ET le contrôle ET la baseline sont rapides. JAMAIS un délai par requête empilée.
Référence complète per-contexte / per-moteur (bénigne) : `vuln/sqli/payloads.md`.

## Notes filtres / WAF (détection, bénin)
DÉTECTION uniquement, pour distinguer un BLOCAGE d'une VULN :
- Quote vs sans quote : si `'` est strippé/échappé, le contexte NUMÉRIQUE (`1 AND 1=1`) prouve l'injection SANS aucune quote.
- Style de commentaire : échanger `-- -` ↔ `#` selon le moteur et pour jeter une clause de fin ; casse (`aNd`) et espacement `/**/` — conceptuel, payloads inertes.
- Reconnaître un leurre : une page 403/WAF peut DIFFÉRER de la baseline SANS prouver l'injection ; seuls un différentiel booléen reproductible ou une erreur SQL absente de la baseline la prouvent. Un payload reflété (valeur visible, aucun changement de comportement) est de la réflexion, pas du SQLi. Aucun bypass armé offensif.

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Pour l'analyste humain uniquement — DÉCRIT, jamais automatisé. Un SQLi confirmé peut s'enchaîner en contournement d'auth, vol de données inter-comptes, lecture/écriture complète de la base, et via des primitives fichier/commande en compromission de l'hôte — de quoi coter la gravité (HIGH). L'outil s'ARRÊTE au SEUL signal bénin d'injectabilité : il n'extrait JAMAIS de lignes, ne lit JAMAIS `information_schema`/`pg_catalog`/`sqlite_master`, ne lance aucun dump de colonnes par `UNION`, aucun contournement d'auth `OR 1=1`, aucune instruction empilée `;`, ni aucun `DROP`/`UPDATE`/`DELETE`/`INSERT`/`INTO OUTFILE`/`LOAD_FILE`. L'escalade est manuelle, autorisée, hors du chemin automatique de l'outil.

## Burp MCP vs proxy — quand / pourquoi
Recourir à Burp quand le sink n'est atteignable qu'après navigation / état applicatif / auth. Capturer la requête RÉELLE via l'historique du proxy Burp / l'import MCP (LECTURE SEULE) plutôt que de deviner les `extra_params`. Le proxy sert à OBSERVER la navigation réelle ; l'objectif reste d'atteindre le sink et d'y obtenir le signal bénin d'injectabilité, read-only.

## Crochets de routage « surface → classe »
sqli déclare des signaux de surface de NOM de param, mappés sur DEUX règles de `_class_map.json` (lead ADVISORY, routé depuis le recon, rien n'est envoyé) :
- NOMS à HAUT signal (`id, pid, uid, cat, category, search, q, query, filter, sort, order, orderby, name, user, username, page, item, product, year`) → règle `sqli-param-hint`, kind `param_name`, confiance `medium`.
- Catch-all universel — TOUT nom de param non vide → règle `sqli-param`, kind `param_name`, confiance `low`.
L'identité d'un lead étant `(host, path, param, vuln_class, rule_id)`, un param-hint produit DEUX leads sqli distincts (même classe, signal différent). Voir le contrat de routage §S13C.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-INPV-05 (Testing for SQL Injection). CWE-89 (SQL Injection).
- Couche DÉTECTION uniquement ; aucun texte WSTG ni payload armé copié.
- Sortie : POSITIF ⇒ `Hypothesis(family="sqli", state="confirmed")` + `Finding{cwe:["CWE-89"], wstg:["WSTG-INPV-05"], severity:"HIGH", evidence:{request_ref, response_ref, diff, captured:true}}`. Un finding second-ordre est titré `Second-order SQL injection on <reader> [<param>]` et son `repro_steps[0]` nomme le couple setter→reader. Pas de preuve brute capturée ⇒ pas de finding (la façade mémoire rejette `evidence.captured != true`). Faux positif ⇒ `Hypothesis(state="rejected")` et STOP.
- Sources attribuées (= clé `source:` ci-dessus) :
  - https://portswigger.net/web-security/sql-injection
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- La méthodo de détection adapte aussi les deux collections open-source de skills Claude (Claude-Red, Claude-BugHunter) créditées dans les Acknowledgements du README ; leurs URLs de dépôt ne sont PAS dans `source:` (hors allowlist du frontmatter — le README porte ce crédit).
