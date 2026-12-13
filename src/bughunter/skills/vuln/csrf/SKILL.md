---
name: csrf
description: Test a state-changing action for Cross-Site Request Forgery. Confirm only with a captured, BENIGN, REVERSIBLE change replayed WITHOUT a valid anti-CSRF token, then restored.
triggers: ["csrf", "cross-site request forgery", "state change", "no token", "anti-csrf", "SameSite", "referer check", "WSTG-SESS-05", "CWE-352", "change password", "update profile", "transfer"]
wstg: ["WSTG-SESS-05"]
budget_tokens: 3000
version: 1
source:
  - https://portswigger.net/web-security/csrf
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery
---

# Cross-Site Request Forgery — detection & methodology skill

## Priorisation & signaux de surface
Classer d'abord les actions changeant l'état, atteignables cross-site :
- CHEMINS d'état : `/account, /settings, /profile, /password, /email, /change, /update, /edit, /delete, /remove, /create, /add, /transfer, /admin…` (bornés segment).
- Actions MUTANTES typiques : changer mot de passe/email, mettre à jour le profil, transférer, supprimer, lier des comptes, actions d'admin ; formulaires POST.
- Signaux de FAIBLESSE : pas de jeton anti-CSRF dans le formulaire, jeton non validé, changement d'état en GET, cookie de session sans `SameSite`.
Ce sont les signaux de surface que lit le routage (§7).

## Méthodo de détection
Préconditions : un endpoint changeant l'état avec `"csrf"` absent de `tested_for`, donné `{url, method, fields, success, restore, identity-LABEL}` ; `method` = `GET` (query) ou `POST` (body) ; `fields` = la/les nouvelle(s) valeur(s) BÉNIGNE(s) réversible(s) ; `success` = chaîne présente SEULEMENT quand le changement a eu lieu (absente de la page du formulaire) ; `restore` = champ(s) remettant la valeur antérieure (REQUIS pour ce vertical mutant — un point sans restore est rejeté) ; identité en LABEL (jamais le cookie/bearer brut).
Démarche derrière `--enable-mutation`, scope-gated, compte de test jetable, pilotée par l'outil :
1. Appeler `csrf_probe{url, method:"GET|POST", fields:{…}, success:"<signal>", restore:{…}, identity:"<label>"}`. L'outil : (a) GET le formulaire avec la session et MOISSONNE ses champs ; (b) DÉTECTE le champ jeton anti-CSRF et le RETIRE (un attaquant cross-site ne peut pas le connaître) ; (c) rejoue le changement bénin SANS le jeton — d'abord sans Referer, puis avec un Referer/Origin forgé qui CONTIENT seulement l'hôte (défait une vérification substring faible) ; (d) vérifie que `success` apparaît (et était absent de la page du formulaire) ; (e) RESTAURE la valeur antérieure. Octets bruts du formulaire, de chaque tentative et du restore écrits sur disque.
2. Lire `facts.confirmed` (bool — décision du CODE), `facts.state_changed`, `facts.bypass_used` (`none`/`referer`), `facts.token_detected`, `facts.samesite_protected`, `facts.restore_attempted`, et le `diff`.
3. Appliquer §3 (POSITIF) et §4 (faux positifs / régimes) aux FAITS capturés, jamais à une intuition.
4. Marquer l'endpoint `tested_for += ["csrf"]` quel que soit le résultat.
Référence conceptuelle bénigne chargeable à la demande : `vuln/csrf/payloads.md` (formes de bypass Referer/Origin, notes réutilisation/prédictibilité de jeton, nuances SameSite, astuces méthode/Content-Type ; conceptuel, rien d'armé).

## Sondes de confirmation bénignes (par contexte / moteur)
La SEULE confirmation est un changement d'état BÉNIN & RÉVERSIBLE capturé. POSITIF binaire (= `facts.confirmed == true`), TOUT doit tenir :
- l'action est MUTANTE et `success` apparaît dans la réponse d'une requête rejouée SANS jeton anti-CSRF valide (et, pour un formulaire GET, `success` n'était PAS déjà sur la page — vrai changement, pas réflexion), ET
- aucun autre garde-fou ne l'a bloqué : aucun jeton imprévisible requis n'a survécu au retrait, et aucun cookie `SameSite=Strict|Lax` n'empêcherait la requête cross-site (`facts.samesite_protected == false`), ET
- les octets bruts requête/réponse écrits sur disque (refs existent), ET
- le changement a été RESTAURÉ (`facts.restore_attempted == true`).

## Notes filtres / WAF (détection, bénin)
Distinguer une PROTECTION d'une VULN — faux positifs à EXCLURE (chacun ⇒ `facts.confirmed == false`) :
- Jeton imprévisible exigé & vérifié : le formulaire porte un jeton, la requête sans jeton est REJETÉE → protection OK, PAS un finding (régime DVWA-high ; zéro faux positif = la barre dure).
- `SameSite` Strict/Lax : le cookie de session ne part pas sur une requête cross-site → la prémisse de forgerie échoue (Lax autorise une navigation GET top-level — noter la nuance, défaut « protégé »).
- Action non-mutante : rien n'a changé (réponse = même page) ; un « success » qui n'est que la valeur soumise RÉFLÉCHIE n'est pas un changement d'état.
- Vérification Origin/Referer correcte : le changement n'opère qu'avec un Referer/Origin de première partie authentique, le Referer forgé (contenant l'hôte) est rejeté → vérification saine.
Régimes attendus (p.ex. DVWA) : low = aucun jeton → succès sans jeton (`bypass=none`) ; medium = vérification Referer substring faible → succès avec Referer forgé contenant l'hôte (`bypass=referer`) ; high = `user_token` imprévisible requis → retiré → REJET → pas de finding (vrai négatif).

## Escalade — notes POUR L'HUMAIN (décrites, jamais tirées par l'outil)
Pour l'analyste humain uniquement — DÉCRIT, jamais automatisé. Un CSRF confirmé laisse un attaquant faire exécuter l'action par une victime connectée à son insu : changer son mot de passe/email (puis prise de contrôle du compte), transférer des fonds, supprimer des données, lier des comptes ; chaînage avec d'autres faiblesses pour aggraver l'impact — de quoi coter la gravité. L'outil s'ARRÊTE au SEUL changement BÉNIN & RÉVERSIBLE, RESTAURÉ, sur un compte de test autorisé : il n'exécute JAMAIS d'action destructrice, n'exploite JAMAIS une vraie victime, ne laisse aucun état modifié. L'escalade est manuelle, autorisée, hors du chemin automatique de l'outil.

## Burp MCP vs proxy — quand / pourquoi
Recourir à Burp quand l'action n'est atteignable qu'après login / flux multi-étapes — le formulaire vit derrière un état applicatif authentifié. Capturer le formulaire réel et ses champs via l'historique du proxy Burp / l'import MCP (LECTURE SEULE) plutôt que de deviner `fields`/`success`. Le proxy sert à OBSERVER ; la confirmation reste le changement réversible restauré de l'opérateur, derrière `--enable-mutation`.

## Crochets de routage « surface → classe »
csrf déclare ses signaux de surface, mappés sur `_class_map.json` (lead ADVISORY routé depuis le recon, rien n'est envoyé ; csrf jamais auto-sondé, mutation off par défaut) :
- CHEMIN à sémantique de changement d'état (`account|settings|profile|password|passwd|email|change|update|edit|delete|remove|create|add|transfer|admin`) → règle `csrf-statepath`, kind `path`, confiance `medium` (défaut path-kind), SEGMENT-BORNÉ. Distinct d'idor (id numérique/UUID) et d'open-redirect (redirect/login/logout).
Voir le contrat de routage §S13K.3 / §S13A.3.

## WSTG / CWE & sources attribuées
- WSTG-SESS-05 (Testing for Cross Site Request Forgery). CWE-352 (Cross-Site Request Forgery).
- Couche DÉTECTION uniquement ; mutation bénigne et réversible (restore), jamais destructrice, jamais contre une vraie victime.
- Sortie : POSITIF (refs capturées) ⇒ `Hypothesis(family="csrf", wstg=["WSTG-SESS-05"], state="confirmed")` + `Finding{cwe:["CWE-352"], wstg:["WSTG-SESS-05"], severity:"MEDIUM", status:"draft", evidence:{request_ref, response_ref, diff, captured:true}}` + `repro_steps` rejouables (url, method, champs bénins, jeton retiré, bypass Referer éventuel, signal success, valeur restaurée). Pas de preuve brute capturée ⇒ pas de finding (la façade mémoire rejette `evidence.captured != true`) ; POSITIF non tenu ⇒ `Hypothesis(state="rejected")` et STOP.
- Sources attribuées (= clé `source:` ci-dessus) :
  - https://portswigger.net/web-security/csrf
  - https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery
