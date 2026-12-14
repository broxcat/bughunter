---
name: business-logic
vuln_class: business-logic
wstg: [WSTG-BUSL-01, WSTG-BUSL-02, WSTG-BUSL-03, WSTG-BUSL-04, WSTG-BUSL-05, WSTG-BUSL-06, WSTG-BUSL-07, WSTG-BUSL-08, WSTG-BUSL-09]
surface: [url-path, query-param, form-body, json-body]
param_hints: [price, quantity, coupon]
endpoint_hints: [/checkout, /cart, /orders]
risk: passive
testability: hitl
hunt: []
budget_tokens: 2600
version: 1
source: ["https://portswigger.net/web-security/logic-flaws", "https://portswigger.net/web-security/logic-flaws/examples", "https://portswigger.net/web-security/race-conditions", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/00-Introduction_to_Business_Logic", "https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html"]
---
# Business logic — advisory methodology skill

> ADVISORY — méthodologie seule. L'outil n'envoie, ne rejoue, ne modifie et ne confirme RIEN pour cette classe : aucune sonde, jamais auto-sondée, aucun finding automatique. Le modèle de hunt LIT des flux déjà capturés et n'envoie aucune requête tirée de ce catalogue ; tout test décrit ici est mené, s'il l'est, par un humain autorisé, hors de l'outil.

## Priorisation & surfaces candidates
La faille viole l'INTENTION métier, pas une syntaxe : le serveur suppose à tort que le client suit l'interface (ordre des étapes, valeurs inchangées, usage unique). Prioriser les flux transactionnels et multi-étapes DÉJÀ capturés.
- Règles : `bl-flowpath` (`medium`, lead endpoint, segment transactionnel : checkout, cart, order…) ; `bl-param` (`medium`, lead param, montant ou quantité : price, qty, total…) ; `bl-stateparam` (`low`, lead param : `status`, `state`, `step`).
- Lead ADVISORY, jamais auto-sondé ; co-tir voulu avec csrf (transfer) et idor (collection à id).

## Catalogue de motifs (décrits, jamais exécutés)
1. Manipulation de prix / quantité / identifiant — le serveur croit un prix, une quantité ou un id d'article fourni par le client (champ caché compris) au lieu de sa propre valeur (WSTG-BUSL-01, WSTG-BUSL-03 ; CWE-472).
2. Contournement d'étape / de workflow — une étape est acceptée sans que les précédentes (paiement, vérification) aient abouti, ou un flux abandonné n'est pas défait (WSTG-BUSL-06 ; CWE-841).
3. Rejeu — une action à usage unique (confirmation, bon, jeton de transaction) n'est pas marquée consommée et reste acceptée (WSTG-BUSL-05 ; CWE-837).
4. Condition de course — des traitements concurrents passent tous la vérification d'une limite (solde, stock, usage unique) avant sa mise à jour (WSTG-BUSL-04 ; CWE-362).
5. Abus de machine à états — un état fixé par le client fait accepter une transition que le processus interdit (WSTG-BUSL-06 ; CWE-642).
6. Coupons / quotas — le serveur ne compte pas les usages d'une fonction limitée (coupon, remise, essai) par compte ou par transaction (WSTG-BUSL-05 ; CWE-799).
7. Autorisation décidée par un paramètre client — un droit (rôle, niveau d'offre, option cachée ou de débogage) dépend d'une valeur modifiable par le client (WSTG-BUSL-02 ; CWE-807).
8. Valeurs négatives / débordement — seul le type d'un montant ou d'une quantité est validé : négatif, fractionnaire ou démesuré, il inverse ou fait déborder le calcul (WSTG-BUSL-01 ; CWE-1284, CWE-190).

## Détection par motif — POUR L'HUMAIN / LE MODÈLE (observation seule)
1. [passive] Une requête capturée porte-t-elle un prix ou un total que le serveur pourrait calculer ? YES: valeur fournie par le client. NO: seules des références serveur transitent.
   Humain : vérifier, sur un panier de test sans paiement réel, si le total suit la valeur fournie ou est recalculé.
2. [passive] Dans un flux multi-étapes capturé, la requête finale omet-elle tout jeton émis aux étapes précédentes ? YES: étape finale isolable. NO: elle reprend une référence émise avant.
   Humain : vérifier, sur une commande de test, si l'étape finale passe sans les précédentes.
3. [passive] Une action à usage unique capturée (confirmation, bon) est-elle sans jeton dédié, hors anti-CSRF de session ? YES: aucun jeton dédié visible. NO: jeton dédié transmis.
   Humain : vérifier si sa propre confirmation de test est acceptée une seconde fois.
4. [passive] Une requête capturée consomme-t-elle une ressource limitée (solde, stock, bon à usage unique) ? YES: candidat de dépassement de limite. NO: rien de limité.
   Humain : si le programme l'autorise, vérifier sur son compte de test si la limite tient face à des soumissions concurrentes.
5. [passive] Un param `status`, `state` ou `step` envoyé par le client (hors OAuth) fixe-t-il l'état d'un objet métier ? YES: transition pilotée par le client. NO: état lu ou dérivé côté serveur.
   Humain : vérifier, sur son objet de test, si une transition absente de l'interface est acceptée.
6. [passive] Le flux capturé applique-t-il un coupon, une remise ou un essai annoncé comme limité ? YES: fonction limitée identifiée. NO: aucune fonction limitée.
   Humain : vérifier si la limite tient sur son compte de test après l'usage permis, même en revenant en arrière.
7. [passive] Un rôle, un niveau d'offre, un drapeau ou une option cachée transite-t-il dans une requête capturée ? YES: droit porté par le client. NO: droit tiré de la seule session.
   Humain : vérifier si le droit de son compte de test suit ce champ ou la seule session.
8. [passive] Un montant ou une quantité transite-t-il comme nombre libre saisi par l'utilisateur ? YES: champ numérique libre. NO: choix parmi des valeurs du serveur.
   Humain : vérifier, sur un panier de test, si une valeur négative, nulle, fractionnaire ou démesurée est rejetée.

## Signaux d'une faille & faux positifs
Signaux lus dans les captures (ref de chaque YES notée) ; chacun reste une HYPOTHÈSE jusqu'au jugement humain de l'intention métier.
- Total, solde ou statut final incohérent avec le flux capturé.
- Étape finale acceptée sans les précédentes.
- Même jeton, bon ou remise accepté deux fois ; crédit conservé après annulation.
- FP : `state` d'un flux OAuth, jeton anti-CSRF de la redirection, pas un état métier.
- FP : `status` ou `step` de filtre, de tri, d'affichage.
- FP : valeur client recalculée et vérifiée par le serveur.
- FP : écart voulu, documenté par le programme.

## Escalade — POUR L'HUMAIN seul (décrite, jamais tirée par l'outil)
Impact : perte financière, contournement de paiement, abus de quota, élévation de droits métier. Test humain : comptes et paniers de test du testeur, sans débit réel, sans tiers ni autre utilisateur, dans le périmètre et les règles du programme ; tout changement est annulé.
HITL: un humain autorisé décide de mener ou non chaque test décrit ici ; l'outil ne le lance jamais.
Rapport : endpoint, étapes du flux, intention violée, refs de requêtes et réponses capturées ; sans octets bruts capturés, pas de finding. La réaction de l'application à l'abus (WSTG-BUSL-07) se note, jamais provoquée par l'outil.

## Burp — observer les flux (lecture seule)
Historique du proxy ou import MCP en LECTURE SEULE : reconstituer l'ordre des étapes, les params métier, champs cachés et jetons d'un flux parcouru par le testeur. Rien n'est renvoyé depuis l'outil.

## WSTG / CWE & sources attribuées
- CWE-840 (Business Logic Errors) pour la classe ; CWE par motif au catalogue.
- WSTG-BUSL-01 à WSTG-BUSL-07 distillés. WSTG-BUSL-08 et WSTG-BUSL-09 (upload) HORS catalogue : l'outil ne téléverse rien ; une étape d'upload est signalée à l'humain.
- Sortie : `Hypothesis` ouverte pour l'humain, jamais de finding automatique ; sans octets bruts capturés, pas de finding.
- Sources (clé `source:`) : PortSwigger Academy, Business logic vulnerabilities (et exemples), Race conditions ; OWASP WSTG, Business Logic Testing ; OWASP Business Logic Security Cheat Sheet.
