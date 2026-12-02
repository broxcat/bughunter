# PLAN.md — `bughunter` (CLI)

> **Statut : v1.25.6 — S4-9a LIVRÉ, S4-9c recalé sur main `0f37fe7` (2026-12-02)** : PLAN seul, aucun
> commit. S4-9a : docs `6ed694e`, feat `0f37fe7`, gate 7099 passed, 1 skipped (§S4.18.14). S4-9c :
> §S4.18.3 réécrit (ordre kill > stop > arrêt LLM > fenêtre/plafonds > tokens > coût, P1–P7, relance
> bornée), sonde complète rejouée : C1 et C2 seules. Prochaine étape : commit `docs(plan)`, puis S4-9c.
>
> **Historique — v1.25.5 — S4-9a, 3e passage de revue PASS (2026-12-02)** : PLAN seul, aucun commit. Gate
> 7093 passed au passage. Compteur racine CONTENEUR désormais parcouru, `casefold` épinglé, choix de
> l'ingénieur et mutants équivalents enregistrés, historique de revue (§S4.18.13). Saut d'horloge
> > 24 h : posé à l'utilisateur le 2026-12-02, réponse en attente (défaut conservé).
>
> **Historique — v1.25.4 — S4-9a, lecture de l'usage réécrite (BLOCK-2bis, 2026-12-02)** : PLAN seul, aucun
> commit. U5–U9 remplacées par UNE règle structurelle (toute feuille sous une clé contenant « token »)
> et une inégalité jointe ; RÈGLE D'ARRÊT sur les formes d'usage ; §S4.18.12 ; aucune exception
> nominative nouvelle. Saut d'horloge > 24 h : toujours à poser à l'utilisateur.
>
> **Historique — v1.25.3 — S4-9a amendé après le BLOCK du relecteur (2026-12-02)** : PLAN seul, aucun
> commit. Réserve par APPEL (outils natifs, octets des messages, `req.max_tokens`), lecture de coût de
> l'usage (contradictions ⇒ jamais moins que la réserve), `cost.json` absent ou fichier régulier,
> quatre mutants survivants, garantie reformulée (§S4.18.11) ; aucune exception nominative nouvelle.
> Saut d'horloge > 24 h : accepté par l'architecte/orchestrateur, PAS encore par l'utilisateur.
>
> **Historique — v1.25.2 — S4-9a amendé en cours d'implémentation (2026-12-02)** : PLAN seul, aucun
> commit. S4-9a implémentée, NON commitée (gate 6602 passed, A1/A2 seules, mutants 91/91). Défaut de
> contrat corrigé : montants = chaînes décimales QUOTÉES seulement, sans zéro de tête (un entier YAML
> non quoté sous-comptait : `010` ⇒ 8) ; choix de l'ingénieur acceptés, résiduels, règle de
> processus `pkill` (§S4.18.10). Reste : correction + tests, revue, commit de S4-9a.
>
> **Historique — v1.25.1 — S4-9 FIGÉ (2026-12-02)** : base main `6e9acec` ; PLAN seul, aucun code,
> aucun commit. Décisions utilisateur et défauts orchestrateur en §S4.18.9 ; ordre S4-9a → S4-9c →
> S4-9b, commits directs sur `main` ; sonde jetable ÉTENDUE (S4-9a et S4-9c câblées) : coût = code
> **20** (et non 16), aucun libellé existant modifié, exceptions A1, A2, C1, C2, B1. Prochaine
> étape : commit `docs(plan)` v1.25.1 SEUL, puis S4-9a.
>
> **Historique — v1.25 — S4-9 PROPOSÉ (2026-12-02)** : base main
> `6e9acec` (gate 6153 passed, 1 skipped) ; PLAN seul, aucun code, aucun commit. Nouveau §S4.18,
> trois sous-unités sans Burp, opt-in : S4-9a budget de coût (tarif optionnel par carte,
> réservation avant l'appel, `HALT`), S4-9c arrêt LLM (`runner kill --llm`, code 19 — remplace le
> terme « kill du solver »), S4-9b outil MCP `runner_status` en lecture seule ; invariants
> I93–I108, exceptions A1, C1, C2, B1 ; questions Q1–Q10 (§S4.18.9) ; hyp. 267–280.
>
> **Historique — v1.24.4 — D.24a LIVRÉ (2026-12-02)** : main `b62b012` → `67c75bf` (docs `32a0a9c`
> v1.24.2–v1.24.3, fix `67c75bf`) ; gate 6153 passed, 1 skipped. subfinder / httpx / katana / gau
> lancés isolés comme nuclei (liste blanche + `HOME`/XDG/`TMPDIR`/cwd privés, stdin `DEVNULL`,
> `-duc`, katana `-fs fqdn -dr`, fichier de fournisseurs subfinder analysé strictement et rendu
> canoniquement) ; D.24(a) et D.24(c) SOLDÉS ; revue PASS au 4e passage, vérifiée sur les vrais
> binaires (§S4.17.10). Ouverts : D.24(b), D.24(d), D.24(e), D.24(f). PLAN seul, aucun code.
>
> **Historique — v1.24.3 — D.24a FIGÉ, amendé après le BLOCK du 3e passage (2026-12-02)** : PLAN
> seul, aucun code, aucun commit. Différentiel d'analyseurs reproduit sur le vrai subfinder
> (`<<` fusion : PyYAML garde la DERNIÈRE valeur, Go yaml.v3 la PREMIÈRE) ⇒ ceinture et
> bretelles : règle 11 = analyse STRICTE par événements (ni ancre, ni alias, ni étiquette, ni
> directive, un seul document, clés simples `[a-z][a-z0-9]*` uniques, listes de chaînes) ; règle
> 13 = bughunter ÉCRIT sa propre rendition canonique (jamais les octets de l'opérateur) ; I88/I92,
> tests et protocole amendés ; hyp. 264–266.
>
> **Historique — v1.24.2 — D.24a FIGÉ, amendé après BLOCK B1 du relecteur (2026-12-02)** : PLAN seul,
> aucun code, aucun commit. §S4.17.4 règle 12 étendue aux TROIS sources qui prennent un hôte dans
> la clé (intelx, redhuntlabs — source par défaut, contournement reproduit sur le vrai binaire —,
> zoomeyeapi), `re.fullmatch`, sans mise en minuscules ; lecture du fichier de fournisseurs
> `O_NOFOLLOW|O_NONBLOCK` + re-contrôles `fstat` sur le descripteur ; `TMPDIR=<home>` ajouté à
> `tool_env` (I86, exception E10) ; D.24(c) soldé par l'unité ; hyp. 261–263.
>
> **Historique — v1.24.1 — D.24a FIGÉ (2026-12-02)** : base main `9a8d60a` (gate 5850 passed,
> 1 skipped) ; PLAN seul, aucun code, aucun commit. Isolation de httpx / subfinder / katana / gau
> (et nuclei via l'aide commune) : `launch_isolated` (environnement en liste blanche, `HOME`/XDG/cwd
> privés retirés), stdin `DEVNULL`, `-duc` épinglé, katana `-fs fqdn -dr`, fichier de fournisseurs
> subfinder validé (Q1 = A), gau sans clé (Q2 = C), golden S3-0 édité à la main (E5-g, I52
> préservé) ; invariants I86–I92 ; exceptions E1–E9 + E5-g ; décisions §S4.17.9 ; hyp. 248–260.
> Prochaine étape : commit `docs(plan)` v1.24.1 seul, puis `fix(recon)` (commits sur `main`).
>
> **Historique — v1.24 — D.24a PROPOSÉ (2026-12-02)** : contrat proposé en §S4.17, questions
> Q1–Q6 (tranchées en v1.24.1).
>
> **Historique — v1.23.2 — opérations (2026-12-01)** : main `a6e3161` → `0043b5b` — `Dockerfile` Go
> 1.27.4 (`7b7f9cb`, D.21 SOLDÉ) ; nuclei toujours `-duc -ni -ept whois -ud <dir>`, lancé isolé
> (environnement en liste blanche, `HOME` temporaire sans config, `.nuclei-ignore` appliqué)
> (`0043b5b`, D.20 SOLDÉ) ; gate 5850 passed, 1 skipped. Ouvert : isoler httpx/subfinder/katana
> (même classe de contournement, §S4.15.D.24(a)). S4 tranche 2 LIVRÉE ; S3-2..S3-4 EN PAUSE.
>
> **Historique — v1.23.1 — opérations (2026-12-01)** : main `f556cf3` → `96eea8d` — `.gitignore` des
> dossiers d'outils (`6124bba`), installeur reproductible des outils de recon + tests anti-dérive +
> SHAKEDOWN (`96eea8d`, gate 5796 / 1 skipped) ; Go `go1.27.4` épinglé (SHA256), modèles nuclei
> `v10.5.3` épinglés ; **défaut ouvert** : `Dockerfile:13` Go 1.23 (§S4.15.D.19–22). `src/`
> inchangé ; S4 tranche 2 LIVRÉE ; S3-2..S3-4 EN PAUSE.
>
> **Historique — v1.23 — S4 tranche 2 LIVRÉE (2026-12-01)** : S4-6 `e9aecda` (journal par requête),
> S4-5 `679e465` (webhook), S4-7a `de319d4` (e-mail), S4-7b `ca31dff` (drop-in d'égression),
> S4-7c `f353e81` (durcissement du rendu), S4-8 `43496fe` (gating par gate, opt-in) ; main
> `d23b13f` → `43496fe` ; gate final 5758 passed, 1 skipped ; invariants I77–I85 VERTS ; suivis et
> résiduels consolidés en §S4.16.21 (§S4.15.D.2–18). **S3-2..S3-4 toujours EN PAUSE.** Aucun code
> dans cette version ; prochaine étape : commit `docs(plan)` v1.23 seul.
>
> **Historique — Amendement v1.22.14 (2026-12-01)** : revue S4-8 1er passage (BLOCK B1/B2 corrigés) — N2/N4/N5
> enregistrés, I84 épinglé, résiduel N3 accepté (§S4.16.5 *(v1.22.14)*, §S4.15.D.17).
>
> **Amendement v1.22.13 (2026-12-01)** : S4-8 en cours (non commité) — défaut de contrat corrigé
> (pas d'empreinte d'attente sous `per_gate` quand du travail reste), commandes de revue avec id,
> dérive et cas limite acceptés (§S4.16.5 *(v1.22.13)*, hyp. 246 corrigée, 247).
>
> **Livraison v1.22.12 (2026-12-01)** : **S4-7c LIVRÉ** — fix `f353e81` (gate 5648, BLOCK puis
> PASS) ; §S4.16.20(c) réécrit (jeton `#` ignoré, aucune parité glibc). Prochaine unité : S4-8.
>
> **Livraison v1.22.11 (2026-12-01)** : **S4-7b LIVRÉ** — docs `20c9eab`, feat `ca31dff` (gate
> 5608, PASS au 2e passage) : §S4.16.19 ; **S4-7c FIGÉ** (§S4.16.20, un commit avant S4-8) ;
> contrat S4-8 relu (`may_progress` / fonctions exactes du moteur). Prochaine unité : S4-7c.
>
> **Amendement v1.22.10 (2026-12-01)** : revue S4-7b PASS — dérive approuvée (`--egress-mode`…)
> et lacune corrigée avant commit : aucune source ne rouvre une plage jamais autorisée
> (`NEVER_ALLOW`, métadonnées) ; runbook durci (§S4.16.4(b) *(v1.22.10)*, hyp. 240–242).
>
> **Livraison v1.22.9 (2026-12-01)** : **S4-7a LIVRÉ** — feat `de319d4` (gate 5425, PASS au 1er
> passage) : §S4.16.18 ; contrat S4-7b relu (§S4.16.4(b) *(v1.22.9)* : résolveurs DNS, sémantique
> systemd vérifiée, secrets). Prochaine unité : S4-7b.
>
> **Livraison v1.22.8 (2026-12-01)** : **S4-5 LIVRÉ** — docs `7a0d7b6`, feat `679e465` (gate 5252,
> PASS au 2e passage) : §S4.16.16 ; notes de revue §S4.16.17 ; contrat S4-7a relu (§S4.16.4
> *(v1.22.8)*, deux exceptions nominatives). Prochaine unité : S4-7a.
>
> **Addendum v1.22.7 (2026-12-01)** : revue S4-5 BLOCK — B1 hôtes non canoniques et adresses
> embarquées refusés/comparés, B2 signaux → persistance → notification sur tout arrêt
> (§S4.16.15.E, hyp. 231–233).
>
> **Amendement v1.22.6 (2026-12-01)** : S4-5 implémenté dans l'arbre de travail (non commité) ;
> `log` toujours livré en premier et hors budget, notificateur résolu avant toute persistance et
> fermé, URL de webhook ASCII, dérive acceptée (§S4.16.15, hyp. 226–230).
>
> **Livraison v1.22.5 (2026-12-01)** : **S4-6 LIVRÉ** — docs `2ebcf54` (v1.22.1–v1.22.4), feat
> `e9aecda` (gate 5001 passed, 1 skipped ; PASS au 4e passage) : §S4.16.14 ; suivis
> §S4.15.D.10–12 ; contrat S4-5 relu contre `e9aecda` (§S4.16.3 *(v1.22.5)*). Prochaine unité :
> S4-5.
>
> **Addendum v1.22.4 (2026-12-01)** : 3e revue S4-6 BLOCK B2/B3 — mots de capacité accolés
> (sous-chaîne ≥ 5 car.), masquage en chaîne après position de capacité, mots ajoutés ; **règle
> d'arrêt** des heuristiques (§S4.16.13.E, §S4.15.D.9, hyp. 222–225).
>
> **Addendum v1.22.3 (2026-12-01)** : re-revue S4-6 BLOCK B1 — jetons de capacité masqués par
> position (après un mot de capacité), valeurs `nom=` des segments masquées, jetons à casse mixte
> ≥ 16 masqués ; résiduels N1/N3 acceptés (§S4.16.13.D, §S4.15.D.7–8, hyp. 218–221).
>
> **Amendement v1.22.2 (2026-12-01)** : revue S4-6 PASS ; F1 (secrets dans les URL journalisées :
> paramètres de chemin, jeton en clé de query, segment hex) corrigé au contrat par un scrubbing
> propre au journal (§S4.16.13, hyp. 214–217) ; lacunes de test F2/F3 enregistrées.
>
> **Amendement v1.22.1 (2026-12-01)** : S4-6 implémenté dans l'arbre de travail (non commité) ;
> dérive acceptée et correction « valeurs contrôlées par la cible » (le journal normalise code
> HTTP, nom d'exception et URL ASCII ; la cible ne peut plus provoquer un 18) : §S4.16.12,
> hyp. 209–213.
>
> **Statut : v1.22 — tranche 2 S4 (S4-5..S4-8) FIGÉE (2026-12-01)** sur décisions utilisateur
> (ordre S4-6 → S4-5 → S4-7a → S4-7b → S4-8 ; webhook ET e-mail opt-in, `log` toujours présent,
> `https` sauf IP littérale bouclage/Tailscale ; drop-in « deny-internal » activé — rendu par
> `runner egress`, installé par l'opérateur — allowlist stricte opt-in, options C/D documentées ;
> commits directs sur `main`) et décisions par défaut de l'orchestrateur (S4-8 opt-in `gating:
> per_gate` ; journal S4-6 sous `state/.runner/requests/`, URL scrubbée bornée, échec fermé 18) :
> §S4.16, §S4.16.11, exceptions nominatives FERMÉES §S4.16.8, hyp. 183–208. Aucun code ; prochaine
> étape : commit `docs(plan)` v1.22 SEUL, puis S4-6.
>
> **Historique — v1.21 — tranche 2 S4 (S4-5..S4-8) PROPOSÉE, en attente des réponses utilisateur
> (2026-12-01)** : contrat détaillé §S4.16 sur main `d23b13f` — journal structuré par requête
> (S4-6, audit local write-ahead, échec fermé 18), webhook épinglé (S4-5), e-mail SMTP et drop-in
> d'égression « deny-internal » (S4-7), un pending par gate en opt-in (S4-8) ; invariants
> I77–I85 ; questions §S4.16.11 ; hyp. 183–199. Shakedown VPS réel : §S4.15.D.1 SOLDÉ
> (`AF_NETLINK` non requis sous l'unit durcie). NON FIGÉ ; aucun code. S3 toujours EN PAUSE.
>
> **Historique — v1.20.5 — première tranche S4 LIVRÉE sur main (2026-12-01)** : docs v1.20
> `6a6ea12` ; **S4-0** `909baff` (golden pré-S4 + matrice « rien écrit », I73) ; docs v1.20.1
> `05d273f` + **S4-1** `1b5fd9d` (kill-switch / `Halt`) ; docs v1.20.2 `896dde9` + **S4-2**
> `7698949` (`--unattended`, plafond horaire, budget, fenêtres) ; docs v1.20.3–4 `e6dbebb` +
> **S4-3** `be7168a` (runner, file asynchrone, notificateur log, journal) ; **S4-4** `1160842`
> (unit systemd durcie + runbook `packaging/systemd/README.md`, I74). Dérive S4-3/S4-4 acceptée
> comme contrat, corrections du runbook S4-4 issues de la revue et suivis S4 ouverts : §S4.15,
> hyp. 173–182. **S4-5** (webhook), **S4-6** (journal par requête), **S4-7** (durcissement
> égression + e-mail), **S4-8** (gating par item) : **PROPOSÉS** (non figés). **S3 toujours EN
> PAUSE** : S3-2..S3-4 attendent le gel v1.17.1 (sortie `burp doctor --item-shape`).
>
> **Historique — v1.20.4 : revue S4-3 (2026-12-01)** : décisions coordinateur (garde AST I68
> étendue, argv d'enfant filtré, `budget_ok = admit(1)`, `HALT` inécrivable ⇒ arrêt en mémoire,
> isolation par cible, sorties propres, cible `-…` refusée, `S_ISREG`), dérive S4-3 acceptée et
> exigences runbook S4-4 (§S4.14, hyp. 162–172). S4-3 en correction après revue sur main `7698949`.
>
> **Historique — v1.20.3 : amendement avant S4-3 (2026-12-01)** : S4-0 `909baff`, S4-1 `1b5fd9d`,
> S4-2 `7698949` commités ; décisions coordinateur qui comblent les lacunes relevées avant S4-3
> (§S4.13, hyp. 151–161) : une exception nominative (parser `runner`), chemins kill du runner via
> `default_halts` (règles AST inchangées), kill de cible sans arrêt du runner, 130 provoqué
> attendu, 17 ⇒ porte `in_window`, verrou `state.lock` partagé avec `runner release`, `STOP`
> consommé, démarrage 2 → 13 → 14, `NOTIFY_MAX_RETRIES = 3`, `PopenSpawner` sans vrai processus.
> S4-3 débloqué.
>
> **Historique — v1.20.2 : amendement S4-2 (2026-12-01)** : décisions coordinateur et dérive S4-2
> acceptée (S4-0 `909baff` et S4-1 `1b5fd9d` commités ; S4-2 implémenté dans l'arbre de travail
> sur main `1b5fd9d`, en correction après revue). Usage serveur compté seulement s'il est complet
> et plausible, sinon réserve pire-cas ; pré-vol qui regarde la prochaine sélection (recon ⇒
> `recon_reserve`, sinon 15 sans rien écrire) ; imputations qui ne masquent jamais une exception
> en vol, durée recon monotone ; analyse de secrets linéaire. Exigences S4-3 (reqcap illisible ⇒
> suspension notifiée, `HALT` posé par le runner ET contrôlé par l'enfant, marge recon) et S4-4
> (SIGUSR1 hors fenêtre de gestionnaire). §S4.4.2/§S4.4.4/§S4.4.6/§S4.4.7/§S4.4.9, I65/I66/I68,
> §S4.6, §S4.8 amendés ; nouveau §S4.12 ; hyp. 142–150.
>
> **Historique — v1.20.1 : amendement S4-1 (2026-12-01)** : décisions coordinateur et dérive S4-1
> acceptée (S4-1 implémenté dans l'arbre de travail sur main `909baff`, en revue ; S4-0 commité
> `909baff`). Kill-switch étendu aux appels modèle de `mcp serve` ; `$BUGHUNTER_KILL_FILE` AJOUTE
> un chemin global (ne remplace jamais `state/.runner/KILL`) ; `_halts_of` rattache la source par défaut au guard (une seule `HaltSource`) ;
> `runner kill` : avertissement cible sans scope, échec de `fsync_dir` signalé (exit 1) ;
> §S4.4.2–§S4.4.4, I62, I63, I71, §S4.6, §S4.7, §S4.9, hyp. 134 amendés ; nouveau §S4.11
> (dérive acceptée + suivis S4-2/S4-3/S4-4) ; hyp. 138–141. Contrat v1.20 inchangé ailleurs.
>
> **Historique — v1.20 : incrément S4 (exécution continue 24/7 sans surveillance) : première tranche
> S4-0..S4-4 FIGÉE v1.20 (2026-12-01)** sur décisions utilisateur (§S4.10 « Questions S4 —
> TRANCHÉES ») ; S4-5..S4-8 restent PROPOSÉS. Section « Incrément S4 », fin de document : faits
> §S4.0, écart §S4.1, gating §S4.2, roadmap §S4.3, contrat FIGÉ §S4.4, invariants I59–I76, tests
> §S4.6, unités et ordre FIGÉ §S4.8. Aucun code ; S4 NON COMMENCÉ (prochaine étape : commit
> `docs(plan)` v1.20 seul, puis S4-0). S3 toujours EN PAUSE. Le reste du statut v1.18.2
> ci-dessous est inchangé (main `2e450ed`).
>
> **Historique — v1.19 : S4 PROPOSÉ (2026-12-01)** — remplacé par le gel v1.20.
>
> **Historique — v1.18.2 : incrément S2.5 (durcissement post-S3-1, FIGÉ v1.18, amendé v1.18.1)
> LIVRÉ sur main** dans l'ordre FIGÉ : docs dda75bc (v1.18) + ef4b9db (v1.18.1), **S2.5-1**
> 867552a (réparation de queue du logger de trajectoires sous `flock` du fichier lui-même),
> correctif de test a824ce6 (flake ESRCH `burp` stdio), **S2.5-2** d0f8f33 (refus exact
> `scope_denied`/`partial_refused` + raison `PARTIAL_REFUSED`), **S2.5-3** 8bbca15 (remède à nom
> de sauvegarde libre) ; dérive d'implémentation acceptée comme contrat en **§H.8** ; trois suivis
> §S1.15 SOLDÉS. **S3 toujours EN PAUSE** : S3-0 (d1e384d) et S3-1 (275fcbf, `burp doctor`)
> commités ; le gel du format **v1.17.1 reste en PAUSE** (point d'arrêt Q8 : aucun Burp
> disponible, sortie `burp doctor --item-shape` de l'utilisateur attendue) ; S3-2..S3-4 non
> commencés ; S2.5 n'a touché aucun contrat S3. **S4 inchangé (PROPOSÉ).**
>
> **Historique — v1.18.1 : S2.5 FIGÉ v1.18 (2026-11-30)**, amendé v1.18.1 (verrou du logger =
> `flock` sur le fichier de trajectoires lui-même, aucun nouveau fichier) ; §H.0–§H.7.
>
> **Historique — v1.15.1 : incrément S2 (routing phase → card, FIGÉ v1.15) LIVRÉ sur main** (S2-0
> 47712ff golden mono-card, S2-1 f823d3a `llm/routing.py`, S2-2 03cf971 CLI standalone, S2-3
> 9a6fed6 gel par campagne + `campaign_cards.jsonl`, S2-4 1b37942 `status --tokens`, c723009
> `durable` RecursionError, S2-5 9526a8d `MAX_STEPS_CAP`, S2-6 f2049a5 `SCOPE_REFUSED` ; dérive
> d'implémentation acceptée comme contrat en §S2.11 ; décisions utilisateur en §S2.10).
> Base v1.13.1 — P2 + harnais/solver XBOW + verticales idor/cmdi/xss/sqli/csrf + serveur MCP + export
> Training + interrupteur de raisonnement livrés (sur main) ; incrément S1 (campagne semi-autonome,
> contrats FIGÉS v1.12–v1.12.7) LIVRÉ sur main (S1b-3 = bbdfbc7) ; incrément **S1.5 — durcissement
> (FIGÉ v1.13) LIVRÉ sur main** (S1.5-1 = 55da7a4 ledgers crash-safe, S1.5-2 = 8b472fa hôte dans
> `Lead.key`, S1.5-3 = 9c5b72c budget de pas des sous-tâches, S1.5-4a..d = f245bcc..e257108 tests
> d'équivalence par famille ; dérive d'implémentation acceptée comme contrat en §S1.5.8) ;
> **S2 (routing) FIGÉ v1.15, LIVRÉ (v1.15.1) ; S3 (Burp MCP consommé en LECTURE SEULE) : FIGÉ
> v1.17 (2026-11-30), NON COMMENCÉ** — S3-0/S3-1 FIGÉS ; S3-2..S3-4 figés sous réserve du gel du
> format v1.17.1 (point d'arrêt après S3-1, §S3.10) ; décisions utilisateur en §S3.11 ; **S4
> (24/7) reste PROPOSÉ** (roadmap, non figé).** Ce document gèle les **interfaces**, les
> **schémas de données** et le **contrat de model card**. Il est la source de vérité ;
> toute dérive d'interface se corrige ICI d'abord (rôle `architect`), puis dans le code.

### Changelog
- **v1.25.6 (2026-12-02, S4-9a LIVRÉ ; S4-9c recalé)** — PLAN seul. §S4.18.14 : livraison S4-9a.
  §S4.18.3 réécrit contre `0f37fe7`, dérives corrigées : P4 AVANT `halt_check` (sinon 16/20 et `HALT`
  global masquaient 19) ; P7 (MCP, avant de construire quoi que ce soit) ; `on_exit(19)` avec backoff
  (boucle 10 lancements/10 ticks reproduite quand le runner ne voit pas le flag) ; champ `llm` APRÈS
  `cost` ; jamais de contrôle entre `complete` et `settle` ; gates/`per_gate`/mutation/MCP explicités.
  I100–I104, tests, mutants, exceptions ; hyp. 297–299.
- **v1.25.5 (2026-12-02, S4-9a — 3e passage PASS)** — PLAN seul. §S4.18.2 : un compteur racine n'est exclu
  du parcours que si sa valeur n'est ni objet ni liste ; `casefold` épinglé ; interprétations acceptées
  (bloc = niveau 1, compteurs scalaires hors des 512 entrées, conteneurs vides ignorés, démesure sur
  tout compteur lisible) ; résiduel (c) étendu ; §S4.18.7 mutants ; §S4.18.13 (mutants équivalents,
  horloge, historique de revue) ; hyp. 296.
- **v1.25.4 (2026-12-02, S4-9a — BLOCK-2bis)** — PLAN seul. Constat vérifié (`b1` : 6 formes sous-comptées
  jusqu'à ×4,1 ; `b2` : 1069/150 000) : U6 comparait à `p0 + c0 + E`, les autres `*_tokens_details`
  n'étaient pas lus, `E` dépensé deux fois. §S4.18.2 : règle structurelle D1–D6 + inégalité N (déclaré et
  plausibilité sur la MÊME enveloppe `E`), preuve, bornes, formes connues rejouées ; règle d'arrêt ;
  I96, §S4.18.7, §S4.18.12, hyp. 290 révisée, hyp. 292–295.
- **v1.25.3 (2026-12-02, S4-9a — BLOCK du relecteur, décisions orchestrateur)** — PLAN seul. Vérifié en
  rejouant ses sondes : (1) la réserve par bornes de carte ne couvrait pas les schémas d'outils natifs
  (33,36e9 comptés pour 37,656e9, à chaque appel sans usage) ⇒ réserve PAR APPEL ; (2) usage
  contradictoire compté « exact » sous le coût ⇒ lecture de coût propre, `reported_usage` et meter de
  tokens inchangés ; (3) lien pendant ⇒ `cost.json` écrasé, FIFO ⇒ blocage ⇒ `lstat` régulier exigé ;
  (4) quatre mutants survivants ⇒ tests ; (5) suivis D.25(e), horloge, README. F5, « Estimation »,
  I95, I96, hyp. 271–272 révisés ; §S4.18.11 ; hyp. 288–291.
- **v1.25.2 (2026-12-02, amendement S4-9a — défaut de contrat, décision orchestrateur)** — PLAN seul.
  §S4.18.2 : grammaire UNIQUE des montants `(0|[1-9][0-9]{0,5})(\.[0-9]{1,6})?` sur une valeur de type
  `str` SEULEMENT (plus aucun entier YAML : `010` ⇒ 8, `1:30` ⇒ 90, `1_000` ⇒ 1000, `0x10` ⇒ 16 sous
  PyYAML 1.1 violaient « jamais sous-compté ») ; preuve « str ⇒ jamais un scalaire simple implicite » ;
  I93, tests, mutants, docs. §S4.18.4 : sémantique de `cost` alignée sur `runner status` (liste de
  champs inchangée). §S4.18.10 : revue des choix de l'ingénieur (tous acceptés), résiduels, origine du
  cas de gate supplémentaire, règle de processus. Hyp. 269 révisée, hyp. 284–287.
- **v1.25.1 (2026-12-02, S4-9 FIGÉ sur décisions utilisateur)** — PLAN seul ; aucun code, aucun
  commit. §S4.18 passe de PROPOSÉ à FIGÉ ; « Questions ouvertes » remplacées par « Décisions
  utilisateur » + « Décisions par défaut de l'orchestrateur » (§S4.18.9). Sonde jetable étendue à
  `CostMeter`, réservation, superviseur, CLI, P4/P6 (§S4.18.0). Corrections de contrat qu'elle impose :
  code **20** pour le coût (16 ne permettait pas au superviseur de connaître la cause : la réserve
  d'un enfant peut être refusée alors que `admit(1)` passe) ; libellés du code 16 INCHANGÉS (octets
  identiques hors configuration) ; `cost_meter_path` dans `halt.py` (import circulaire sinon) ;
  `CostUsage.reserved` au lieu de `.open` (garde AST `tests/test_runner_loop.py:283-287`) ; `settle`
  même si `meter.record` échoue ; I94 exempte la conversion de l'horloge. Exception A2 ajoutée ;
  non prouvé et conduite à tenir hors liste en §S4.18.6 ; hyp. 273 révisée, hyp. 281–283.
- **v1.25 (2026-12-02, S4-9 PROPOSÉ — en attente des réponses utilisateur)** — PLAN seul ; aucun
  code, aucun commit. Nouveau §S4.18 : faits F1–F22 vérifiés (aucun prix dans le code, cartes
  tolérant les clés inconnues, `TokenMeter` sans réservation ni tenue au SIGKILL, aucune validation
  sans modèle, phases partageant le provider, erreurs d'outil MCP renvoyant le texte d'exception,
  `TargetState` strict) ; terminologie « kill du solver » ⇒ « arrêt LLM » (définition utilisateur) ;
  contrats S4-9a (tarif de carte, pico-unités entières, `CostMeter` write-ahead, refus de carte non
  tarifée, code 16), S4-9c (`KILL_LLM`, `BUGHUNTER_LLM_KILL_FILE`, points P1–P6, code 19), S4-9b
  (`mcp serve --runner-config`, schéma fermé, 32 cibles / 16 KiB) ; I93–I108, exceptions nominatives
  (sonde jetable de la suite entière), plan de tests et mutants, unités, questions Q1–Q10, suivis
  D.25 ; pointeurs §S4.3, §S4.15.D.25, §S4.16.10, §S4.16.21 ; hyp. 267–280.
- **v1.24.4 (2026-12-02, D.24a LIVRÉ)** — PLAN seul ; aucun code, aucun commit. Nouveau
  §S4.17.10 : livraison (`b62b012` gel v1.24.1, `32a0a9c` amendements v1.24.2–v1.24.3,
  `67c75bf` fix ; gate 6153 / 1 skipped), `tests/test_recon_isolation.py` 303 cas +
  `tests/conftest.py`, exceptions E1–E10 + E5-g utilisées (golden +20/−0, édition manuelle),
  résolution approuvée du test 23, mutants (ingénieur 99/100, 1 équivalent prouvé ; relecteur
  39 + 16), historique de revue (BLOCK → v1.24.2, BLOCK → v1.24.3, PASS au 4e passage sur les
  vrais binaires), points non bloquants ; §S4.15.D.24 (a) et (c) SOLDÉS, (e)/(f) ajoutés ;
  §S1.15 pointeur.
- **v1.24.3 (2026-12-02, D.24a amendé — BLOCK du 3e passage, décision orchestrateur)** — PLAN
  seul ; aucun code, aucun commit. **Différentiel** : `<<: [{redhuntlabs: [evil]},
  {redhuntlabs: [good]}]` — `yaml.safe_load` (PyYAML) retient la DERNIÈRE valeur fusionnée
  (le validateur voit `good`, accepte), Go yaml.v3 v3.0.1 la PREMIÈRE (`decode.go:959-996`) ⇒
  subfinder utilisait l'hôte `evil` (idem intelx, zoomeyeapi) ; reproduit de bout en bout. Autres
  constructions (clés dupliquées, clé explicite vs fusion, clés alias, casse mixte, multi-document,
  étiquettes) sûres aujourd'hui mais fragiles. Amendements §S4.17.4 : règle 11 réécrite (analyse
  STRICTE par événements `yaml.parse`, plus de `safe_load`), nouvelle règle 13 (rendition
  canonique écrite par bughunter via `render_subfinder_providers`, émetteur écrit à la main sur un
  alphabet fermé), constantes `_SOURCE_NAME`/`_ENTRY` ; R2, I88, I92 ; tests 22–24 amendés,
  nouveaux 28–30, mutants ; étape 4 de l'expérience réelle ; tests NEUFS de l'unité à adapter
  listés (aucune exception nominative nouvelle) ; hyp. 264–266.
- **v1.24.2 (2026-12-02, D.24a amendé — BLOCK B1 du relecteur, décisions orchestrateur)** — PLAN
  seul ; aucun code, aucun commit. **B1** : la règle 12 de §S4.17.4 ne couvrait que intelx ; or
  redhuntlabs (source PAR DÉFAUT, `redhuntlabs.go:60-67`, `:148-149`) construit son URL de base à
  partir de la clé — `redhuntlabs: ["https://canary-rhl.invalid/x:k"]` passait les 12 contrôles
  et envoyait apex + clé à un hôte arbitraire (reproduit par le relecteur) ; zoomeyeapi
  (`zoomeyeapi.go:64-80`, non par défaut) idem, latent. Revue exhaustive : seules ces trois
  sources prennent un hôte dans la clé. Amendements : §S4.17.1 (analyse subfinder), F8
  (fichiers temporaires via `os.TempDir`), §S4.17.2 (`tool_env` + `TMPDIR=<home>`), §S4.17.4
  (règle 9 lecture `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` + re-contrôles `fstat` ; règle 12 réécrite,
  trois sources, `re.fullmatch`, notes `<source> key refused`), I86/I87/I92, E10
  (`tests/test_recon_nuclei_offline.py:438`), tests 1/23/24 + nouveaux 26–27, mutants, étape 4 de
  l'expérience réelle, D.24(c) soldé par l'unité ; hyp. 256 révisée, hyp. 261–263.
- **v1.24.1 (2026-12-02, D.24a FIGÉ sur décisions utilisateur)** — PLAN seul ; aucun code, aucun
  commit. §S4.17 passe de PROPOSÉ à FIGÉ ; « Questions ouvertes » remplacées par « Décisions
  utilisateur (2026-12-02) » (Q1 = A, Q2 = C, Q3 `-fs fqdn` + `-dr`, Q4 = G1, Q5 = oui, Q6 = `main`).
  Contrat précisé sans zone à décider : `tool_env(source, home)` (sans `extra`),
  `isolated_home(tool) -> TemporaryDirectory`, nouveau `launch_isolated` (seul chemin de
  lancement, `None` ⇒ `skipped: <tool> private home unavailable`), interface `cwd` exacte, R5
  stdin, ordre des portes R4, argv exacts (`SUBFINDER_PINS`, `HTTPX_PINS`, `KATANA_PINS`), 12
  contrôles ordonnés du fichier de fournisseurs + notes exactes, invariants I86–I92 détaillés,
  liste FERMÉE E1–E9 avec le changement attendu de chacune + E5-g (édition manuelle de 5 tableaux
  argv katana de `tests/golden/burp_off.json`, +20 lignes, I52 préservé), nouveau
  `tests/conftest.py` (défaut de fournisseurs de l'hôte neutralisé), 25 tests nommés, mutants,
  expérience réelle en 5 étapes avec témoin obligatoire, docs, unités, suivis D.24(e)/(f) ;
  hyp. 248–259 figées, hyp. 260.
- **v1.24 (2026-12-02, D.24a PROPOSÉ — en attente des réponses utilisateur)** — PLAN seul ; aucun
  code, aucun commit. Nouveau §S4.17 : faits vérifiés dans les sources épinglées (goflags v0.2.1,
  utils v0.11.3/v0.11.6, subfinder v2.17.0, httpx v1.12.0, katana v1.8.0, gau v2.2.4) ; constats
  nouveaux : vérification de version vers `api.pdtm.sh` (avec `machine_id`) à CHAQUE lancement de
  subfinder/httpx/katana, `target:`/`list:` d'une config httpx AJOUTENT des cibles, katana lit le
  stdin HÉRITÉ en plus de `-u` (canal d'injection sous `bughunter mcp serve`), katana suit les
  redirections vers tout hôte et crawle tout le domaine enregistrable (`-fs rdn`), clés
  `intelx` (subfinder) et `otx`/`urlscan.host` (gau) = hôtes arbitraires ; contrat proposé
  (`tool_env`, `isolated_home`, paramètre `cwd` optionnel, stdin `DEVNULL`, argv épinglés),
  invariants I86–I92, exceptions nominatives anticipées E1–E9 (+ golden S3-0 si Q4), plan de
  tests hermétiques + protocole `unshare -n` + `strace` avec exécution témoin, docs, unités de
  commit ; questions Q1–Q6 (§S4.17.9) ; §S4.15.D.24(a) renvoie à §S4.17 ; hyp. 248–259.
- **v1.23.2 (2026-12-01, opérations : Docker Go 1.27.4, nuclei hors ligne et isolé)** — PLAN seul ;
  aucun code, aucun commit. §S4.15.D : D.20 et D.21 SOLDÉS ; D.23 livraison `7b7f9cb` (Dockerfile
  `golang:1.27.4-bookworm`, anti-dérive étendu) et `0043b5b` (nuclei `-duc -ni -ept whois -ud`,
  dossier de modèles validé sinon étape sautée, lancement isolé en liste blanche + `HOME`
  temporaire, `.nuclei-ignore` appliqué ; paramètre `env` optionnel sur `CommandRunner.run` /
  `SubprocessRunner.run` / `_GuardedRunner.run` ; exceptions nominatives
  `tests/test_recon_external.py:39`, `:128`, `:131` ; `tests/test_recon_nuclei_offline.py` 47
  cas ; BLOCK B1/B2 puis PASS vérifié sur le vrai nuclei) ; D.24 suivis : isolation de
  httpx/subfinder/katana (unité suivante recommandée), DNS public de nuclei, fichiers `/tmp`
  (contenus par `PrivateTmp`), construction Docker non exécutée.
- **v1.23.1 (2026-12-01, opérations : outils de recon)** — PLAN seul ; aucun code, aucun commit.
  §S4.15.D.19–22 (+ pointeur §S1.15) : livraison `6124bba` (gitignore ancré des dossiers d'outils)
  et `96eea8d` (`scripts/install-recon-tools.sh`, 38 tests anti-dérive, SHAKEDOWN, runbook §2.4 ;
  gate 5796 / 1 skipped ; BLOCK B1/B2 puis PASS, R1 appliqué) ; décisions : Go `go1.27.4` par
  archive officielle + SHA256 (minimum 1.26, `GOTOOLCHAIN=local`, `GOSUMDB=sum.golang.org`),
  modèles nuclei `v10.5.3` @ `06e2a78…`, jamais `-update-templates` ; étapes manuelles nuclei
  (`NUCLEI_TEMPLATES_DIR`, `disable-update-check`) ; défaut ouvert `Dockerfile:13`
  (`golang:1.23-bookworm` < Go 1.26) ; lacunes de test (`installed_at_pin`, `GOFLAGS -insecure`,
  `shellcheck`).
- **v1.23 (2026-12-01, CLÔTURE de la tranche 2 S4)** — PLAN seul ; aucun code, aucun commit.
  §S4.16.21 : livraison S4-8 `43496fe` (docs `10d67b1`, gate 5758 / 1 skipped,
  `test_campaign_per_gate.py` 63 fonctions / 110 cas, aucune exception nominative, BLOCK puis
  PASS, mutants 41/41 et 45/47 puis 13/14 avec n6 équivalent) ; récapitulatif de la tranche
  (docs `1e7566f`, `2ebcf54`, `1cfbc44`, `7a0d7b6`, `0e20ee6`, `9722f76`, `20c9eab`, `fba0573`,
  `10d67b1` ; feats `e9aecda`, `679e465`, `de319d4`, `ca31dff`, `f353e81`, `43496fe` ; main
  `d23b13f` → `43496fe`) ; statut I77–I85 ; suivis/résiduels consolidés (§S4.15.D.2–17) + D.18
  (référence morte `test_hourly_cap.py:595-596`). Statuts : S4 tranche 2 LIVRÉE ; S3-2..S3-4 EN
  PAUSE.
- **v1.22.14 (2026-12-01, revue S4-8 1er passage — corrections enregistrées)** — PLAN seul ; aucun
  code, aucun commit. §S4.16.5 *(v1.22.14)* : (a) I84 « 10 sans écriture » épinglé par
  `test_must_wait_writes_nothing_even_when_the_loop_would` ; (b) phrase du cas limite au
  runbook §6 ; (c) N2 indice `campaign review <t> <ck_id>` à l'étape 3 si plusieurs pendings ;
  (d) N4 items détenus par un pending jamais dispatchés (`has_dispatchable(…, pendings=())`,
  `_unheld`, `_Engine.unheld`, boucle `select(unheld(items))`) ; (e) N5 `validate_ready` retiré
  (I19 dans `_select`) ; (f) N3 résiduel accepté (§S4.15.D.17).
- **v1.22.13 (2026-12-01, S4-8 — défaut de contrat corrigé, dérive acceptée)** — PLAN seul ; aucun
  code, aucun commit. §S4.16.5 *(v1.22.13)* : (1) blocage du runner sous `per_gate` après une
  décision partielle — le bloc « premier pending vu » de `plan_tick` ne mémorise plus d'empreinte
  quand `per_gate` et `dispatchable` (condition exacte), événements via `on_exit(10)` ; test et
  mutant. (2) `review_queue` : `campaign review <t> <ck_id>` quand plusieurs pendings. (3) Dérive
  acceptée (export `Gating`, README/runbook §6, libellés, `fingerprint` par défaut inchangé,
  message `from_record`). (4) Cas limite accepté : item retiré par le moteur alors qu'un pending le
  détient ⇒ seul le rejet fonctionne. (5) Hyp. 246 corrigée (renvoi §S4.16.20(c), aucune parité
  glibc) ; hyp. 247.
- **v1.22.12 (2026-12-01, S4-7c LIVRÉ)** — PLAN seul ; aucun code, aucun commit ; seuls §S4.16.20,
  les tables de livraison, les statuts et ce journal sont touchés (S4-8 en cours sur §S4.16.5).
  S4-7c livré `f353e81` (docs `fba0573`), gate 5648 / 1 skipped, `test_runner_egress.py` +40 cas,
  exception 7c-1, mutants 11/11 et 14 + 2, BLOCK puis PASS. §S4.16.20(c) RÉÉCRIT : la prémisse
  « ignoré comme glibc » était fausse (S4-7b coupait le jeton à `#`) ; règle : jeton jusqu'au
  blanc ou `;`, tout jeton contenant `#` (port, zone IPv6) ou non canonique est ignoré, aucune
  parité glibc revendiquée ; hyp. 246 remplacée par ce texte.
- **v1.22.11 (2026-12-01, S4-7b LIVRÉ ; S4-7c FIGÉ ; S4-8 relu)** — PLAN seul ; aucun code, aucun
  commit. (1) **§S4.16.19** : S4-7b livré `ca31dff` (docs `20c9eab`), gate 5608 / 1 skipped,
  `test_runner_egress.py` 112 cas + appendus (`test_runner_email.py` 30, `test_systemd_unit.py`,
  `test_s4_disk_footprint.py`), exceptions 6, 7, 7b-3, mutants 26+10 / 25+15. (2) **§S4.16.20
  S4-7c** (un commit avant S4-8) : allowlist refuse un nom du scope résolvant en interne ; formes
  IPv6 embarquant une IPv4 (`::/96` hors `::1`, `::ffff:0:0/96`, `::ffff:0:0:0/96`,
  `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`) refusées partout ; `addr#port` ignoré comme glibc ;
  tests, mutants, exception 7c-1 (`test_runner_egress.py:404`, `:487-492`). (3) **S4-8 relu contre
  `ca31dff`** : lignes à jour ; dérive corrigée — « dispatchable » dépend des verticales :
  fonctions EXACTES du moteur avec `mutating=` et SUR-APPROXIMATION `may_progress` pour le runner
  et l'étape 3 ; CLI/runner exacts ; exceptions S4-8 re-vérifiées : aucune. Hyp. 243–246.
- **v1.22.10 (2026-12-01, revue S4-7b PASS — dérive approuvée, lacune corrigée avant commit)** —
  PLAN seul ; aucun code, aucun commit. Dérive approuvée : `--egress-mode` (au lieu de `--mode`),
  import `pathlib`, `_ADDRESS_LABEL`, `yaml.YAMLError` attrapée, numérotation par rang de carte
  distincte, ordre des notes, zone IPv6 retirée. **Lacune corrigée** : `NEVER_ALLOW`
  (`0.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `fe80::/10`, `ff00::/8`) et
  `METADATA_ADDRESSES` ne sont jamais mis en `Allow` (seule exception : résolveur lien-local EXACT
  hors métadonnées) ; un actif interne doit être INCLUS dans une plage interne ; `_check_endpoint`
  / `_check_asset` exacts, tests et mutants. Runbook : rendu en `mktemp -d`, `sudo` cohérent,
  sonde dans le cgroup du service, recherche BPF conservée. Hyp. 240–242.
- **v1.22.9 (2026-12-01, S4-7a LIVRÉ ; contrat S4-7b relu)** — PLAN seul ; aucun code, aucun
  commit. (1) **§S4.16.18** : S4-7a livré `de319d4` (docs `0e20ee6`), gate 5425 / 1 skipped,
  `tests/test_runner_email.py` 173 cas, PASS au 1er passage, exceptions 7a-1/7a-2 utilisées,
  choix de l'ingénieur acceptés. (2) Notes de revue : adresses resserrées (dot-atom, regex exacte)
  DANS S4-7b ; phrase runbook sur le magasin de CA SMTP ; `quit()` couvert par D.13. (3) **S4-7b
  relu contre `de319d4`** (§S4.16.4(b) *(v1.22.9)*) : sémantique systemd vérifiée (Allow l'emporte
  sur Deny, entrant+sortant, BPF requis ⇒ vérification obligatoire) ; **résolveurs DNS de
  `/etc/resolv.conf` ajoutés** (sinon un résolveur interne serait bloqué) ; chargement exact des
  cartes ; `runner egress` lit les secrets comme `runner run`, n'imprime que des IP ; DNS par
  défaut, jamais pour un hôte du scope en deny-internal ; ordre CLI exact ; exceptions 6, 7, 7b-3
  (ligne `:411` confirmée) ; runbook ; résiduel NAT64/6to4 (§S4.15.D.16). Hyp. 237–239.
- **v1.22.8 (2026-12-01, S4-5 LIVRÉ ; contrat S4-7a relu)** — PLAN seul ; aucun code, aucun
  commit. (1) **§S4.16.16** : S4-5 livré `679e465` (docs `7a0d7b6`), gate 5252 / 1 skipped,
  `tests/test_runner_webhook.py` 248 cas + fonctions appendues (`test_systemd_unit.py`,
  `test_s4_disk_footprint.py`), exception 5 utilisée, revue BLOCK (B1/B2) puis PASS ; docstring
  de `channels.py` corrigée par l'orchestrateur. (2) **§S4.16.17** : IPv6 IPv4-compatible
  (`::/96` hors `::`/`::1`) et SIIT (`::ffff:0:0:0/96`) REFUSÉES par `check_host_form` (dans
  S4-7a) ; `_literal_ip` → `literal_ip` public ; kill pendant une notification normale = résiduel
  accepté (§S4.15.D.15). (3) **S4-7a relu contre `679e465`** (§S4.16.4 *(v1.22.8)*) : tout dans
  `runner/channels.py` ; clés/bornes exactes (`_EMAIL_KEYS`, port, sécurité, adresses,
  `timeout_s` 1..10) ; forme d'hôte au démarrage (cycle d'import) ; `_secret` généralisé ;
  identifiants ASCII imprimables ; `default_smtp` (debuglevel 0, `local_hostname` fixe),
  séquence TLS sans repli, `login` après TLS, `none` en boucle littérale sans identifiants ;
  message exact ; une connexion par envoi ; budget et I74 inchangés. **Exceptions nominatives
  S4-7a : DEUX** (`tests/test_runner_webhook.py:343` et `:411`), S4-7b : `:411` aussi (`socket`).
  Hyp. 234–236.
- **v1.22.7 (2026-12-01, revue S4-5 BLOCK B1/B2 — addendum §S4.16.15.E)** — PLAN seul ; aucun
  code, aucun commit. **B1** : `check_host_form` (point final refusé ; hôte non canonique qui
  « finit par un nombre » refusé : `2852039166`, `0xa9fea9fe`, `169.254.43518`, `0xcb.0.113.5`),
  `canonical_host`, `embedded_addresses` (IPv4-mappée, 6to4, NAT64) dans `check_webhook_url`,
  `notify.email.host` (S4-7a) et `_runner_check_endpoints` ; lacune de test `check_host`
  (`/%2e%2e/`) comblée ; résiduel DNS → cible accepté (§S4.15.D.14). **B2** : `tick()` ne notifie
  plus avant `_shutdown` (événements passés en `pending`, notifiés après SIGTERM + persistance du
  kill) ; drain : SIGUSR1 avant notification ; tous les chemins d'arrêt énumérés. Textes du
  runbook (`:175`, `:213`), docstring `_drain`, mutant équivalent `cookies.clear()`. Hyp. 231–233.
- **v1.22.6 (2026-12-01, S4-5 — décisions coordinateur, dérive acceptée)** — PLAN seul ; aucun
  code, aucun commit. Nouveau §S4.16.15 ; §S4.16.3 (budget) et I81 annotés ; §S4.15.D.13 ; hyp.
  226–230. (A) `log` toujours EN TÊTE du fan-out, jamais budgété ni reporté :
  `FanoutNotifier.send_local`, `dispatch_local`, boucle `_notify` exacte (payload reporté =
  réseau seulement, compte inchangé), tests et mutants. (B) Cycle de vie du notificateur : sites
  `supervisor.default_deps` ← `cli._runner_deps` ← `cmd_runner_run` et `cli._runner_notify` ←
  `cmd_runner_release` ; résolution des canaux + contrôle des endpoints AVANT toute persistance
  (2, rien écrit, sans trace), `close_notifier` en `finally` ; code exact. (C) Ajouts plus
  stricts de l'ingénieur acceptés ; URL de webhook ASCII exigée (un hôte IDN échappait au filtre
  de journaux). (D) Goutte-à-goutte en phase d'en-têtes : résiduel accepté.
- **v1.22.5 (2026-12-01, S4-6 LIVRÉ ; contrat S4-5 relu)** — PLAN seul ; aucun code, aucun
  commit. (1) **§S4.16.14** : S4-6 livré `e9aecda` (docs `2ebcf54`), gate 5001 passed / 1
  skipped, `tests/test_request_journal.py` 95 fonctions / 440 cas + 2 fonctions d'empreinte,
  exceptions nominatives 1–4 utilisées, historique de revue F1 → v1.22.2, B1 → v1.22.3, B2/B3 →
  v1.22.4, PASS au 4e passage. (2) **Suivis §S4.15.D.10–12** (pointeur §S1.15) : lacunes de test
  F7 (`/pass-word/U`) et F8 (`/r%65setlink/U`) ; résiduels de forme NON qualifiants (Nextcloud
  `/s/`, `/sharing/`, `/signin/`, désinscription/préférences, Listmonk, Seafile `/f/`, UUID après
  mots génériques) avec correctif et coût ; mutant équivalent de `_path` prouvé. (3) **S4-5 relu
  contre `e9aecda`** (§S4.16.3 *(v1.22.5)*) : ensembles exacts `_CHANNELS`/`_NOTIFY_KEYS` en S4-5
  puis S4-7a, `WebhookConfig` à défauts, réexports `runner/__init__` sans `runner.channels`,
  code exact de `cmd_runner_run` (try unique → 2), contrôle de `ca_file`, erreurs de construction
  du client ⇒ 2, recouvrement de scope étendu aux actifs IP/CIDR ; I81 : clause « `runner.channels`
  non importé » retirée ; exception 7 : ligne `847-848`.
- **v1.22.4 (2026-12-01, 3e revue S4-6 BLOCK B2/B3 — addendum §S4.16.13.E, règle d'arrêt)** —
  PLAN seul ; aucun code, aucun commit. **B2** : un mot de capacité de ≥ 5 car. en SOUS-CHAÎNE de
  la tête compactée (décodée, minuscules, non-alphanumériques retirés) rend le segment porteur
  (`/Account/ResetPassword/U`, `/reset%2Fpassword/U`…) ; mots courts en morceau exact seulement.
  **B3** : un segment masqué par position chaîne le masquage au suivant
  (`/reset-password/42/U` ⇒ `/reset-password/[REDACTED]/[REDACTED]`). Tête `nom=` jamais
  porteuse. **N6** : `share`, `shared`, `join`, `forgot` + `pw`, `oauth`, `sso`. **T1** : ligne
  `/a/<HEX32>=1/b`. Code complet (remplace §S4.16.13.D), table COMPLÈTE de 70 canaris (D + EDGE
  de l'ingénieur + nouvelles) vérifiée en exécutant la règle contre `safe_observation_url` du
  dépôt, notes de mutation vérifiées. **Règle d'arrêt** : toute forme future est un résiduel
  accepté (§S4.15.D.9) sauf route de framework courante à jeton. Hyp. 222–225.
- **v1.22.3 (2026-12-01, re-revue S4-6 BLOCK B1 — addendum §S4.16.13.D)** — PLAN seul ; aucun
  code, aucun commit. **B1** : jeton de capacité (UUID, < 24 car., numérique) juste après un
  segment porteur d'un mot de capacité (liste FERMÉE `CAPABILITY_WORDS`, morceaux découpés sur
  `-_.`) ⇒ masqué quelle que soit sa forme ; un segment composé uniquement de mots de capacité
  reste visible ; un précédent déjà `[REDACTED]` compte comme porteur (`/password/reset/<uuid>`
  ⇒ `/password/[REDACTED]/[REDACTED]`). **N2** : `nom=valeur` dans un segment ⇒ valeur masquée
  (`_key`). **N4** : suite alphanumérique ≥ 16 à majuscule + minuscule + chiffre ⇒ secret. Code
  complet de la règle (remplace §S4.16.13.A), table de 31 canaris aux sorties exactes vérifiée en
  exécutant la règle contre `safe_observation_url` du dépôt, notes de mutation vérifiées.
  Résiduels ACCEPTÉS N1 (morceaux < 24 hors mot-clé) et N3 (double encodage) en §S4.15.D.7–8
  (pointeur §S1.15). Hyp. 218–221.
- **v1.22.2 (2026-12-01, revue S4-6 PASS — F1 corrigé au contrat, F2/F3)** — PLAN seul ; aucun
  code, aucun commit. Nouveau §S4.16.13 ; `scrub_request_url` (§S4.16.2) et I78 amendés ; hyp.
  214–217. **F1** (non-négociable « aucun secret dans un journal ») : vérifié que
  `safe_observation_url` garde les paramètres de chemin `;jsessionid=…`, accepte un JWT ≤ 64 car.
  comme nom de clé de query, et ne masque pas `/reset/<32 hex>` (règle de segment manquante ; les
  lignes `refused` ne la contournent pas). Correction PROPRE au journal (`safe_observation_url`
  inchangée) : après la conversion ASCII et avant la borne 512, tout ce qui suit `;`/`%3B` dans un
  segment ⇒ `;[REDACTED]`, segments/étiquettes d'hôte/clés `looks_secret` (JWT, hex ≥ 24, base64
  ≥ 24 lettres+chiffres, `%XX` compté) ⇒ `[REDACTED]`, clé de query hors
  `[A-Za-z][A-Za-z0-9_.-]{0,31}` ⇒ `redacted_key` ; table de canaris I78 aux sorties EXACTES.
  **F2/F3** : lacunes de test enregistrées (espion `_close_runtime` sur échec d'`open` ;
  `elapsed_ms` hors `before_send` ; `run_id` non chaîne ⇒ `Halt` par la branche `ValueError`).
- **v1.22.1 (2026-12-01, amendement S4-6 — dérive acceptée + correction)** — PLAN seul ; aucun
  code, aucun commit. Vérifié contre l'arbre de travail S4-6 non commité (`tools/requestlog.py`,
  `security/audit.py`, `tools/http.py`, `orchestrator/recon_pipeline.py`, `cli.py`). Nouveau
  §S4.16.12 ; §S4.16.2, I77, I78 amendés *(v1.22.1)* ; hyp. 209–213. (A) Paramètre `tool` de
  `RequestAudit` = `argv[0]` BRUT, `safe_tool` appliqué par le journal (conflit avec I78 résolu).
  (B) `HttpClient.request` : transport en ligne dans `try … except BaseException` (même exception
  relevée), chronomètre après `before_send`. (C) **Correction** : la cible ne peut plus provoquer
  un 18 / une suspension `journal` — `safe_status` (hors 100..599 ⇒ `null`), `safe_error`
  (non conforme ⇒ `"Exception"`), `scrub_request_url` rendue ASCII (`backslashreplace` ; un
  surrogate isolé dans une URL faisait échouer l'encodage de la ligne write-ahead, vérifié),
  `TRUNCATED_SUFFIX = "...[TRUNCATED]"` ; validation inchangée et stricte (+ `url` ASCII) ; clause
  I77 « valeurs cibles non bloquantes ». (D) Choix d'implémentation acceptés : exceptions
  attrapées, message stderr d'échec d'`open`, sortie de `runner requests` (1 sur fichier
  corrompu, `-`, total incluant les invalides, indentation), noms privés, `rotated(i)` public,
  `runner/state.py` et `except Halt` du moteur inchangés. Aucune exception nominative nouvelle.
- **v1.22 (2026-12-01, tranche 2 S4 FIGÉE — décisions utilisateur + défauts orchestrateur)** —
  PLAN seul ; aucun code, aucun commit. Re-vérifié contre main `d23b13f` (tests épinglant
  `HALT_EXIT`, le parseur `runner`, le contenu de `state/.runner/`, le nombre de modules
  `runner/**`, les imports de `notify.py`, les écrivains I63/I68, le détecteur `systemctl` I74,
  I11/I15/I17). (1) **§S4.16 FIGÉ** ; « Questions ouvertes » remplacées par **§S4.16.11
  Décisions** : D1 ordre S4-6 → S4-5 → S4-7a → S4-7b → S4-8 ; D2 webhook + e-mail opt-in, `log`
  OBLIGATOIRE à côté, `https` sauf IP littérale bouclage/Tailscale ; D3 deny-internal activé
  (rendu, jamais installé par l'outil), allowlist opt-in, C/D documentées ; D4 `main` direct,
  docs d'abord ; D5 (défaut orchestrateur) S4-8 opt-in `gating: per_gate` omis par défaut de
  `to_record` ; D6 (défaut orchestrateur) journal `state/.runner/requests/<safe_target>.jsonl`,
  URL `safe_observation_url` bornée à 512, échec fermé `Halt(JOURNAL_UNAVAILABLE)` ⇒ 18 ⇒
  `suspended="journal"`. (2) **Contrats précisés** : S4-6 — Protocol `security/audit.py`,
  `tools/requestlog.py` (noms, schéma à clés EXACTES par `(kind, phase)`, types, un `seq` par
  session, écrivains épinglés `{open, _append, _rotate}`, bornes `logs.requests_max_bytes`
  65536..2^30 / `requests_keep` 1..100), câblage exact dans l'enfant, code 18 (moteur, CLI,
  runner), `runner requests` (sortie JSON/texte) ; S4-5 — clés exactes `notify.{channels,webhook,
  email}`, `runner/channels.py` (SEUL module réseau du runner : `resolve_channels`,
  `check_webhook_url`, `WebhookNotifier`, `ChannelError`), en-têtes et corps exacts, fan-out
  `FanoutNotifier`/`NotifyDeliveryError`, `NOTIFY_SEND_BUDGET_S = 10` (était 15), délais 1..10 s,
  ordre de démarrage `cmd_runner_run` (config → secrets → recouvrement de scope → deps), I74
  `TimeoutStopSec ≥ stop_grace_s + 30` ; S4-7a — `EmailConfig`, `EmailNotifier`, `default_smtp`
  (`local_hostname` et `Message-ID` fixes), `none` sans identifiants ; S4-7b — `runner/egress.py`
  (`INTERNAL_RANGES`, `Endpoint`, `EgressPlan`, `plan_egress`, `render_dropin` au texte EXACT,
  tokenizer inclus, aucun NOM du scope autorisé en deny-internal), CLI `runner egress` ; S4-8 —
  `Gating`, `full_record`, `put_checkpoint(per_gate=)`, `pending_checkpoints`, `has_dispatchable`/
  `openable_gates`/`must_wait`, sites d'appel migrés (fichier:ligne), `CampaignView` et
  éligibilité runner. (3) **Exceptions nominatives FERMÉES** (§S4.16.8) : S4-6 —
  `test_halt_killswitch.py:163-164` (+18), `:846-847` (+`requests`),
  `test_s4_disk_footprint.py:321-323` et `test_unattended_resume.py:421-423` (+`requests/`) ;
  S4-5 — `test_runner_loop.py:167` (8 → 9 modules) ; S4-7a — aucune ; S4-7b —
  `test_runner_loop.py:167` (9 → 10), `test_halt_killswitch.py:846-847` (+`egress`) ; S4-8 —
  aucune (I15/I17/I11 re-vérifiés verts). (4) Hyp. 193 amendée, 200–208 ajoutées.
- **v1.21 (2026-12-01, tranche 2 S4 PROPOSÉE — en attente des réponses utilisateur)** — PLAN
  seul ; aucun code, aucun commit. Vérifié contre main `d23b13f` (`tools/http.py`,
  `security/{scope_guard,halt}.py`, `tools/safety.py`, `orchestrator/recon_pipeline.py`,
  `runner/{notify,events,config,supervisor,plan,state,views}.py`, `campaign/{store,engine,model}
  .py`, `llm/provider.py`, `integrations/burp_mcp/transport_http.py`, `packaging/systemd/*`).
  (1) **§S4.15.D.1 SOLDÉ (shakedown, 2026-12-01)** : `AF_NETLINK` n'est PAS requis — la chaîne
  de recon Go (`httpx`/`katana`) tourne sous `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`
  de l'unit durcie ; unit INCHANGÉE. (2) **Nouveau §S4.16 (PROPOSÉ)** : faits G–L ; règles
  communes ; **S4-6** journal par requête (requêtes HTTP cibles ET lancements recon,
  `state/.runner/requests/<safe_target>.jsonl`, non surveillé seulement, write-ahead fsync avant
  le transport, URL `safe_observation_url` bornée, jamais en-tête/corps/`detail`, rotation,
  échec fermé `Halt(JOURNAL_UNAVAILABLE)` ⇒ exit 18 ⇒ `suspended="journal"`, lecteur `runner
  requests`) ; **S4-5** webhook (URL par `url_env`, client épinglé `trust_env=False` sans
  redirection, `https` sauf IP littérale bouclage/Tailscale, `PAYLOAD_KEYS` inchangé, fan-out à
  mémoire de livraison par canal, budget 15 s par appel, endpoint dans un scope ⇒ 2) ;
  **S4-7a** e-mail SMTP (STARTTLS/SSL sans repli, identifiants `*_env`) ; **S4-7b** égression
  (options A–D analysées ; `runner egress` rend un drop-in « deny-internal » ou, en opt-in,
  « allowlist » ; jamais installé ; le guard reste primaire) ; **S4-8** un pending PAR GATE en
  opt-in `gating: per_gate` (défaut §S1.9 inchangé ; coût/MCP/kill du solver sortis vers S4-9).
  Invariants **I77–I85**, plan de tests, exceptions nominatives anticipées (table `HALT_EXIT`,
  parseur `runner`), unités de commit, hors périmètre, **questions §S4.16.11** (ordre et première
  unité, canaux, égression maintenant ou doc, git, S4-8 opt-in, stockage/contenu/échec du
  journal). (3) §S4.3 et titres renvoient à §S4.16. Hyp. 183–199.
- **v1.20.5 (2026-12-01, clôture de la première tranche S4 — livrée, dérive acceptée, suivis)**
  — PLAN seul ; aucun code. Vérifié contre main `1160842` (`runner/{state,supervisor}.py`,
  `cli._runner_status_payload`/`cmd_runner_status`, `tests/test_runner_loop.py`,
  `packaging/systemd/{bughunter-runner.service,README.md}`, `tests/test_systemd_unit.py`). (1)
  **Statuts** : S4-0..S4-4 LIVRÉS avec leurs hashes (en-tête, §12, roadmap, §1, §S4.3, §S4.8) ;
  S4-5..S4-8 PROPOSÉS ; S3-2..S3-4 EN PAUSE (v1.17.1). (2) **Dérive S4-3/S4-4 acceptée**
  (§S4.15.B, hyp. 173–177) : `runner.json` porte `memory_halt` (schéma STRICT, clés exactes,
  `bool`) affiché par `runner status` (texte « HALTED IN MEMORY » et clé JSON) ; argv[0] de
  l'enfant épinglé à `sys.executable` (`check_child_argv` : 11 éléments exacts) ; réflexion
  ENTIÈREMENT interdite dans `runner/**` et les fonctions `runner` de `cli` (aucun appel
  `getattr`/`setattr`/`hasattr`/`delattr`, même à nom calculé ; `inspect`, `operator`, `ctypes`,
  `__dict__`, `__getattribute__` interdits) ; ensemble EXACT des fonctions écrivaines épinglé (dont
  `state.state_lock`) + aucune écriture cachée derrière un alias d'import ou une méthode liée ;
  événement d'isolation `target_suspended` `warn` à `detail` « … (not suspended; <Type>) » ;
  unit S4-4 telle que livrée (ExecStart §S4.4.11, commentaires d'en-tête), runbook
  `packaging/systemd/README.md`, `tests/test_systemd_unit.py` (I74) ; commit S4-4 `build(systemd)`.
  (3) **Corrections S4-4 issues de la revue** (§S4.4.11 *(v1.20.5)*, §S4.15.C, hyp. 178–182) :
  installation `UV_PYTHON_DOWNLOADS=never uv sync --frozen --no-dev [--extra hf] --python
  /usr/bin/python3` (`ProtectHome` masque `/root`) ; `systemctl kill -s SIGKILL` est REDÉMARRÉ
  (`Restart=on-failure`) ⇒ poser le kill-switch D'ABORD (le redémarrage sort en 14) ; 13
  redémarré, délibérément HORS de `RestartPreventExitStatus` ; `StateDirectoryMode=0750`
  durcissement optionnel ; format `runner.env` (`KEY='value'` entre apostrophes, un par ligne,
  aucun commentaire de fin) ; aucun `.env` dans `WorkingDirectory` (`load_dotenv`) ; Docker :
  aucune politique de redémarrage, fichier d'env séparé non quoté et config dédiée ;
  `--kill-whom` exige systemd ≥ 252 (24.04 : 255 ; 22.04 : `--kill-who`). (4) **§S1.15** : suivi
  « matrice I58/I73 des commandes de décision » SOLDÉ (S4-0 `909baff`). (5) **Suivis S4 ouverts**
  (§S4.15.D) : outils Go de recon sous `RestrictAddressFamilies` sans `AF_NETLINK` non vérifiés
  (shakedown : une recon sous l'unit) ; limites de la garde AST (obfuscation délibérée ; écritures
  par des aides hors `runner/**` qui ne créent que des dossiers) ; écrivain épinglé appelé avec
  un chemin dérivé d'une cible ⇒ fichier `.runner/*` parasite possible sous `state/<t>/` (jamais
  de réécriture de fichier de campagne) ; I74 ne vérifie que les verbes documentés (pas les
  options) ni la concaténation `"system"+"ctl"` ; dossier non suivi `/home/bughunter/scratchpad/`
  laissé par un relecteur (hors dépôt). Hyp. 173–182.
- **v1.20.4 (2026-12-01, revue S4-3 — décisions coordinateur, dérive acceptée, exigences S4-4)**
  — PLAN seul ; aucun code. Vérifié contre l'arbre de travail S4-3 (base main `7698949`). (A)
  **Décisions** (§S4.14.A, hyp. 162–169) : garde AST I68 étendue à `runner/**` et aux fonctions
  `cli.cmd_runner_*`/`_runner_*` (littéraux interdits, aucune introspection dynamique, seule
  création de processus = `PopenSpawner.start`) ; `PopenSpawner.start` refuse tout argv autre que
  `campaign resume <t> --unattended` ; `budget_ok = meter.admit(1)` ; `HALT` inécrivable ⇒ arrêt
  en mémoire notifié une fois ; isolation par cible des exceptions `read_view`/fenêtre ;
  `RunnerLock` `OSError` ⇒ 1 propre ; SIGTERM best-effort aux enfants sur exception inattendue ;
  cible commençant par `-` refusée ; `views._store` en `S_ISREG`/`lstat`. (B) **Dérive acceptée**
  (§S4.14.B, hyp. 170–172) : suspension directe `usage` par `plan_tick`, `--once` = un tick puis
  récolte, SIGUSR1 runner = drain, clés `nh:<t>:<fp>` sans `cap:`, `Snapshot.kill` toujours
  `None` depuis le superviseur, kill prioritaire sur `STOP` (qui reste), pending une fois par
  empreinte, `checkpoint_decided` au relancement après 10, `detail` de `runner_stopped`,
  `notify_failed` jamais notifié, 13 sans événement, échec de lancement = 1, `campaign_done`
  `{"confirmed": n}`, `runner.json` chargé sous `state.lock` au démarrage, docstring
  `runner/__init__`, nouveaux publics (API `runner/*`, `cli._runner_deps`/`_runner_now`,
  `bughunter/__main__.py`), `child_env` = environnement complet. (C) **Runbook S4-4**
  (§S4.4.11, §S4.14.C). §S4.4.7, §S4.4.9, §S4.4.11, I68, I73, §S4.8 amendés ; nouveau §S4.14.
- **v1.20.3 (2026-12-01, amendement avant S4-3 — décisions coordinateur)** — PLAN seul ; aucun
  code. Base main `7698949` (S4-0..S4-2 commités). Lacunes relevées par l'ingénieur S4-3,
  tranchées (§S4.13, hyp. 151–161) : (1) **exception nominative** §S4.7 :
  `test_runner_parser_has_only_kill_and_unkill` attend `{kill, unkill, run, status, review, stop,
  release}`, refus de `submit` conservé, rien d'autre ne change ; (2) le runner lit ses chemins
  kill par `config.default_halts(t).kill.paths` (globaux `[:-1]`, cible `[-1]`) et ses chemins
  `.runner/` par des fonctions pures : règles AST S4-1 inchangées (remplace la phrase §S4.11.B) ;
  (3) `Snapshot.target_kill` (champ final) + `TargetState.kill_noted` : kill de cible ⇒ cible non
  éligible, `kill_engaged` une fois, runner VIVANT ; exit 14 du runner sous kill GLOBAL seulement ;
  (4) `on_exit(…, signalled=False)` : 130 provoqué par le superviseur = attendu ; (5) code 17 ⇒
  `next_eligible_ts = now`, porte `in_window` calculée sur un `ScopeGuard` en mémoire, `scope.json`
  illisible ⇒ vrai ⇒ enfant 2 ⇒ `usage` ; (6) nouveau verrou `state/.runner/state.lock` (runner.json
  rechargé + événements appendus sous lui ; `runner release` le prend ; nouvel événement
  `target_released` ; `runner/events.py` seul écrivain) ; (7) `STOP` consommé puis exit 0 ; (8)
  démarrage config (2) → `runner.lock` (13) → kill (14) ; (9) `NOTIFY_MAX_RETRIES = 3` constante ;
  (10) `PopenSpawner` testé avec un `popen` factice seulement ; (11) interprétations (déduplication
  dans le superviseur, ordre `HALT` → événement → notification, `read_view` sans `mkdir`,
  `status`/`review` sans création, `stale` > 3 × `poll_interval_s`, pré-vol `HALT` après kill).
  §1 (arborescence), §S4.4.2, §S4.4.6, §S4.4.7, §S4.4.8, §S4.4.10, §S4.4.12, I63, I64, I69–I73,
  I75, §S4.6, §S4.7, §S4.8, §S4.11.B, §S4.12.C amendés ; nouveau §S4.13. En-tête aligné.
- **v1.20.2 (2026-12-01, amendement S4-2 — décisions coordinateur, dérive acceptée, exigences
  S4-3/S4-4)** — PLAN seul ; aucun code. Vérifié contre l'arbre de travail S4-2 (base main
  `1b5fd9d` : `security/{halt,capstore,scope,scope_guard,policy,__init__}.py`, `llm/halting.py`,
  `orchestrator/recon_pipeline.py`, `campaign/engine.py`, `runner/{__init__,config}.py`,
  `config.py`, `cli.py` `campaign resume --unattended`, `configs/runner.example.yaml`). (1)
  **Décisions coordinateur S4-2** (§S4.4.4, §S4.4.6, §S4.12.A) : (a) usage serveur compté
  seulement si `prompt_tokens` ET `completion_tokens` sont des `int` non booléens avec prompt > 0
  et completion ≥ 0, sinon réserve pire-cas `estimated=True` ; toute `BaseException` qui
  s'échappe d'un appel parti est imputée au pire cas puis relevée (hyp. 142) ; (b) le pré-vol
  (étape 2) regarde en lecture seule la prochaine sélection via `campaign.engine.next_pick_is_recon`
  (public) : recon ⇒ marge ≥ `recon_reserve`, sinon 15, rien écrit (aucune `CardUse`) — empêche
  les boucles de relance (hyp. 143) ; (c) `_GuardedRunner` : une imputation qui échoue dans le
  `finally` ne masque jamais l'exception en vol ; durée recon sur une couture d'horloge MONOTONE
  (hyp. 144) ; (d) l'analyse de secrets de la config runner mémorise les nœuds visités (aucune
  explosion par alias YAML) (hyp. 145). (2) **Dérive S4-2 acceptée** (§S4.12.B) : `security/
  capstore.py` porte les E/S de `HourlyCap`/`TokenMeter` (`halt.py` reste `lstat` seul pour les
  chemins kill) ; `meter.json` = `{"v":1,"buckets":{…}}` (`reqcap` = `{"v":1,"events":[…]}`) ;
  publics en plus ; cap/meter illisibles = arrêts 15/16 ; comptabilité conservatrice ; garde
  jetable du pré-vol ; règles de config runner ; ajouts stdout attended exigés par §S4.11.B ;
  liste de fichiers S4-2 (§S4.8) étendue. (3) **Exigences S4-3** (§S4.4.7, §S4.12.C) : reqcap
  illisible (`next_free_ts`/`headroom` ⇒ `ValueError`) ⇒ cible suspendue `cap_state` +
  notification, jamais de boucle ni de crash (`on_exit` reste PUR : instant libre passé en
  argument) ; dépassement de budget ⇒ le runner pose `state/.runner/HALT` (aussi quand il
  l'observe lui-même) et l'enfant non surveillé refuse de démarrer tant que `HALT` existe (16,
  rien écrit) ; `runner release --budget` seul à le lever (AST) ; marge `max(dispatch_reserve,
  recon_reserve)` quand la prochaine sélection est une recon ; test « jamais d'approbation »
  déterministe (hyp. 146–149). (4) **S4-4** : le runbook documente qu'un SIGUSR1 (ou SIGTERM) reçu
  hors de la fenêtre de gestionnaires de l'enfant le termine (action par défaut, sûr par E1)
  (hyp. 150). En-tête aligné.
- **v1.20.1 (2026-12-01, amendement S4-1 — décisions coordinateur, dérive acceptée)** — PLAN
  seul ; aucun code. Vérifié contre l'arbre de travail S4-1 (`security/halt.py`,
  `security/scope_guard.py`, `config.py`, `cli.py`, `llm/halting.py`,
  `orchestrator/recon_pipeline.py`, `campaign/engine.py`). (1) **MCP** (§S4.4.3, §S4.4.4,
  §S4.9, I62) : `cmd_mcp_serve` passe à `McpRuntime` une `provider_factory` qui enveloppe
  `OpenAICompatibleProvider` dans un `HaltingProvider` (source = `_halts_of(guard, t)`) ⇒ le
  kill-switch bloque AUSSI les appels modèle de `mcp serve` ; `mcp/**` reste inchangé ; sous kill
  le serveur sort en 14 via `main()` (échec fermé). (2) **`$BUGHUNTER_KILL_FILE` AJOUTE** un
  chemin global (§S4.4.2/§S4.4.3) : `global_kill_path` = TOUJOURS `<state_root>/.runner/KILL` ;
  nouveaux `env_kill_path()` et `global_kill_paths(state_root)` ; `runner kill|unkill` sans
  `--target` posent/lèvent ENSEMBLE le défaut et, si la variable est posée, son chemin (hyp. 138). (3) **`_halts_of` rattache,
  ne dédouble jamais** : guard sans `HaltSource` (coutures de test seulement) ⇒ `guard.halts =
  config.default_halts(t)` puis la rend ; HTTP, enveloppe modèle et dispatch partagent UNE
  `HaltSource` ; aucune source détachée ; aucun test existant modifié, aucune exception
  nominative (hyp. 139 ; décision coordinateur, remplace l'échec fermé envisagé). (4) **`runner kill`** (§S4.4.3) : `--target T` sans
  `state/<T>/scope.json` ⇒ avertissement, flag quand même posé ; échec de `fsync_dir` après le
  remplacement atomique ⇒ « flag engaged, directory fsync failed », exit 1 (hyp. 140). (5)
  **Dérive S4-1 acceptée** comme contrat (§S4.11.A). (6) **Suivis** S4-2/S4-3/S4-4 (§S4.11.B),
  dont I71 étendu : `Halt.detail` (contient chemin/nom de cible) n'atteint JAMAIS une
  notification (hyp. 141). En-tête aligné.
- **v1.20 (2026-12-01, incrément S4 — première tranche FIGÉE, décisions utilisateur)** — Aucun
  code ; PLAN seul ; S4 non commencé. (1) Les onze questions S4 sont TRANCHÉES (§S4.10, ex-
  « Questions ouvertes S4 ») : unit systemd durcie livrée, Docker documenté seulement (Q1) ;
  `runner run` service continu par défaut + `runner run --once` (même tick) pour timer/cron (Q2) ;
  notifications log seul en tranche 1, webhook JSON générique en tranche 2 (URL épinglée, sans
  redirection, ids/compteurs seulement), e-mail optionnel plus tard (Q3) ; plafonds par défaut
  1200 req/h par cible, 15 M tokens et 2000 appels LLM par 24 h glissantes, 1 campagne
  concurrente ; plafond horaire et fenêtres reprennent seuls AVEC notification, le budget arrête
  jusqu'à `runner release --budget` (humain) (Q4) ; kill-switch `state/.runner/KILL` +
  `state/<t>/KILL` + SIGTERM gracieux, levée humaine seulement, exit 14 sans redémarrage systemd
  (Q5) ; scope guard + unit durcie maintenant, drop-in réseau en S4-7 (Q6) ; première tranche
  S4-0..S4-4 (Q7) ; commits directs sur `main` (Q8) ; gating par campagne, §S1.9 inchangé, S4-8
  optionnelle (Q9) ; les TROIS gates obligatoires en non-surveillé, `resume --unattended` refuse
  une campagne à laquelle il en manque un (Q10) ; `time_windows` optionnel dans `scope.json`,
  fuseau inconnu = erreur, jamais de repli UTC silencieux (Q11). (2) Statuts : S4-0..S4-4 « FIGÉ
  v1.20 (2026-12-01) » ; S4-5..S4-8 « PROPOSÉ ». (3) Conséquences contractuelles :
  `UNATTENDED_REQUIRED_GATES = DEFAULT_GATES` devient une constante de code (clé
  `unattended_required_gates` RETIRÉE de la config runner) ; `budget.on_breach` RETIRÉ (toujours
  arrêt + release humain) ; `TimeWindow` valide `HH:MM`/fuseau à la construction et le repli UTC de
  `ScopeGuard._in_window` est SUPPRIMÉ ; nouveaux événements notifiés `window_paused`/
  `window_resumed` (et `rate_cap_resumed` explicitement émis à la reprise) ; règle d'empreinte
  disque explicitée (§S4.4.1 règle 7) et nouvel invariant **I76** : aucun nouveau fichier sous
  `state/<t>/` ni `state/.runner/` dans AUCUN scénario golden existant (S1a, I29, S3-0, S4-0) ;
  `state/.runner/` n'est créé que par les sous-commandes `runner …` et par l'enfant `campaign
  resume --unattended` ; `state/<t>/KILL` seulement par `runner kill --target`. S4-0 re-vérifié :
  inclut la matrice étendue « rien écrit / rien soumis » (`approve`, `reject`, `requeue`,
  `discard`, `campaign report`). (4) Hypothèses 114–134 deviennent des DÉCISIONS ; 135–137
  ajoutées. En-tête, §1, §5, §11, §12, §S1.12, roadmap, §S1.15 alignés.
- **v1.19 (2026-12-01, incrément S4 PROPOSÉ — en attente des réponses utilisateur)** — Aucun
  code ; PLAN seul ; rien de figé (gel prévu en v1.20 après « Questions ouvertes S4 »). S3 reste EN
  PAUSE. (1) Nouvelle section « Incrément S4 — exécution continue (PROPOSÉ v1.19) » : faits vérifiés
  sur main `2e450ed` avec fichier:ligne (§S4.0 — dont : un gate n'ouvre qu'à l'inactivité et arrête
  tout le run, un seul pending par campagne ; `resume` appende une `CardUse` même sur pending ; sans
  `before_report` un rapport est écrit sans humain ; les plages horaires du guard n'ont AUCUNE source
  en production ; `covers_url`/`check_host` servent l'admission et `in_scope` — un kill-switch y
  serait destructeur ; `ScopeViolation` est convertie en `scope_denied` par react et coûte une
  tentative ; le LLM et la recon externe échappent au guard ; aucun SIGTERM géré ; tout nouveau
  fichier sous `state/<t>/` casse les goldens I29/S3-0) ; analyse d'écart avec l'esquisse v1.11
  (§S4.1) ; décision de gating (§S4.2 : par campagne, §S1.9 inchangé) ; roadmap S4-0..S4-8
  (§S4.3) ; contrat de la première tranche S4-1..S4-4 prêt à figer (§S4.4 : `security/halt.py` —
  `Halt(BaseException)`, `KillSwitch`, `StopFlag`, `HourlyCap`, `TokenMeter`, `HaltSource` ; raisons
  `KILL_SWITCH`/`STOP_REQUESTED`/`HOURLY_CAP` dans `check_url` seulement ; `llm/halting.py` ;
  lanceur recon gardé ; `CampaignEnv.halt_check` ; codes 14–17 ; `campaign resume --unattended` ;
  `bughunter runner run|status|review|stop|release|kill|unkill` ; file asynchrone = checkpoints
  pending existants + notifications à clés fixes ; journal `state/.runner/events.jsonl` à rotation
  intégrée ; config runner stricte sans secret ; unit systemd durcie livrée comme fichier) ;
  invariants I59–I75 (§S4.5), plan de tests (§S4.6), unités (§S4.8), hors périmètre (§S4.9) ;
  onze questions ouvertes avec recommandations. (2) S4-0 (proposé) prend en charge le suivi §S1.15
  « matrice I58 incomplète » (renforcement « rien écrit / rien soumis » pour `approve`, `reject`,
  `requeue`, `discard`, `campaign report`). (3) Hypothèses 114–134 PROPOSÉES (§13). (4) En-tête,
  §1, §5, §11, §12, §S1.12, roadmap (esquisse S4 marquée remplacée), §S1.15 alignés.
- **v1.18.2 (2026-12-01, clôture S2.5 — dérive d'implémentation acceptée)** — Aucun code ;
  PLAN seul. (1) Statut : S2.5 LIVRÉ sur main dans l'ordre FIGÉ — docs dda75bc (v1.18) +
  ef4b9db (v1.18.1), S2.5-1 867552a, a824ce6 (`test(burp)` : `_alive` de
  `tests/test_burp_transport_stdio.py` traite `ProcessLookupError`/ESRCH comme « mort » ;
  test seul, aucun contrat), S2.5-2 d0f8f33, S2.5-3 8bbca15. **S3 reste EN PAUSE** au gel du
  format v1.17.1 (aucun Burp disponible, sortie `burp doctor --item-shape` attendue) ; **S4
  PROPOSÉ**. En-tête, §10, §11, §12, roadmap, statut d'incrément §H, §H.7 et note §S3 mis à
  jour. (2) Nouvelle **§H.8 « Dérive d'implémentation acceptée »** (contrat, vérifiée sur
  8bbca15) : S2.5-1 (descripteur `"ab"` non tamponné + boucle d'écriture, EIO sans progression ;
  `flock` sur son propre fd ; contrôle `(st_dev, st_ino)` ; réparation avant chaque append ;
  quatre fichiers de tests) ; S2.5-2 (alias `SentCounter`, `_REFUSED_OUTCOMES`, 15 sites de
  retour, règle AST d'égression durcie — alias/`from httpx import`, un seul `httpx.Client` dans
  `tools/http.py`, usages de `self._client` —, `DENIED_OUTCOMES` constante publique, mutant E2
  équivalent, deux fichiers de tests, les quatre exceptions nominatives telles qu'appliquées) ;
  S2.5-3 (`_BACKUP_CANDIDATES`/`_utc_now`/`_free_backup_suffix(now=…)` lu seulement au repli
  horodaté, ligne générique, réécriture de `.campaign.lock` par `run`/`resume` avant lecture du
  meta — comportement S1b, exclu des octets comparés par I58 pour ces deux commandes seulement).
  (3) §S1.15 : 3 suivis SOLDÉS (record recollé du logger → 867552a ; `SCOPE_REFUSED` après
  envois partiels → d0f8f33 ; `mv` écrasant un `.bak` → 8bbca15) ; tous les autres restent
  OUVERTS ; 4 nouveaux suivis OUVERTS issus des revues S2.5 (règle AST contournable, remède avec
  dossier d'état relatif commençant par `-`, matrice I58 sans les commandes de décision,
  `.campaign.lock` créé par `run`/`resume` avant la lecture d'un meta illisible) ; l'invariant
  d'outcome ouvert couvre aussi `confirmed + partial_refused`. (4) Hypothèses 111–113 (mutant E2
  équivalent, exclusion `.campaign.lock` de I58, règle AST durcie et contournements différés).
  Gate : `./scripts/check.sh` vert sur 8bbca15 (3849 tests, 1 skip).
- **v1.18.1 (2026-11-30, correctif de contrat S2.5-1 — décision coordinateur)** — Aucun code ;
  PLAN seul. Le verrou dédié `<dossier>/.<name>.lock` de v1.18 créait un NOUVEAU fichier sous
  `state/<t>/`, ce qui change l'ensemble des fichiers d'état enregistré par les goldens I29
  (`tests/golden/routing_single_card.json`) et S3-0 (`tests/golden/burp_off.json`) — l'affirmation
  « aucun identifié » de §H.1 était FAUSSE. Décision : aucun nouveau fichier, aucune régénération
  de golden. (1) §H.1 / hyp. 101 : le verrou est `flock(LOCK_EX)` sur le fichier de trajectoires
  LUI-MÊME, pris sur le descripteur d'ajout `"ab"` du logger (créé à `open()` comme aujourd'hui) ;
  `repair_tail` + écriture + flush + fsync sous ce verrou à CHAQUE append ; sans fcntl, aucune
  réparation ; verrou feuille, jamais imbriqué avec `.ledger.lock` ; O_APPEND garantit que
  l'écriture tombe en fin de fichier après une troncature de réparation.
  `trajectory_lock_path` SUPPRIMÉ ; `durable.file_lock` devient FACULTATIF (non figé).
  (2) I51/I52 ajustés ; I52 porte l'invariant explicite « aucun nouveau fichier sous `state/` »
  (goldens I29/S3-0 verts sans régénération) ; plan de tests et unité S2.5-1 ajustés.
  (3) §10, §12, roadmap, §S1.5.1, §S1.15 alignés. (4) Suite revue U1 (coordinateur) :
  descripteur SANS tampon (`open("ab", buffering=0)` + boucle d'écriture) — un append échoué ne
  laisse aucun octet en mémoire, ses octets partiels sont une queue déchirée réparée au prochain
  append, `close()` ne complète jamais un record échoué (I51 (e''), test de régression) ;
  contrôle d'identité `(st_dev, st_ino)` fd vs chemin sous verrou, réparation sautée +
  avertissement si différent ou absent (I51 (e'''), I52) ; limites connues : verrou consultatif
  (`>>` manuel non exclu, comme §S1.5.1), échec de `flock` (ENOLCK/EOPNOTSUPP NFS/FUSE) ⇒
  l'append lève, comme `ledger_lock`. Le reste de v1.18 est inchangé.
- **v1.18 (2026-11-30, incrément S2.5 — durcissement post-S3-1 FIGÉ, décisions utilisateur)** —
  Aucun code ; PLAN seul ; S2.5 non commencé ; **S3 en PAUSE** (S3-0 d1e384d, S3-1 275fcbf
  commités ; gel du format v1.17.1 toujours en attente de la sortie `burp doctor --item-shape`) ;
  S4 inchangé. (1) Nouvelle section « Incrément S2.5 » (§H.0–§H.7, numérotation §H pour ne pas
  confondre avec §S2.5 « gel par campagne ») qui solde trois suivis §S1.15 (« Suivis S2 »).
  (2) **S2.5-1** : `TrajectoryLogger` répare la queue (`durable.repair_tail`) avant CHAQUE
  append (correction coordinateur intégrée à v1.18 : « premier append seulement » n'était pas une
  décision utilisateur), sous un verrou DÉDIÉ par fichier `.<name>.lock` (nouveau
  `durable.file_lock`, `ledger_lock` y délègue à l'identique — **REMPLACÉ en v1.18.1** par `flock`
  du fichier lui-même, aucun nouveau fichier), fsync par append + `fsync_dir` une
  fois par session ; octets des lignes inchangés ; jamais de rejeu ; ligne
  corrompue au milieu intacte. (3) **S2.5-2** : `HttpClient.sent_count` (compteur MONOTONE des
  requêtes remises au transport, incrémenté juste avant l'envoi) ; `run_react(sent_count=…)` et
  `RuntimeDeps.sent_count` (FINAUX, défaut `None` = comportement actuel) ; `ScopeViolation` avec
  zéro envoi dans l'appel ⇒ `scope_denied` (inchangé), ≥ 1 ⇒ nouvel outcome `partial_refused` ;
  `HuntOutcome`/`ValidateOutcome.partial_refused` ; raisons `PARTIAL_REFUSED`/
  `EXHAUSTED_PARTIAL_REFUSED` (lignes 5/8, aucune arête, `LEGAL_EDGES` 22, aucun code de sortie) ;
  `CAUSE_HINTS["PARTIAL_REFUSED"]` ; affichage `status`/`review`/`--json` ; export Training :
  `partial_refused` labellisé comme `scope_denied`. (4) **S2.5-3** : remède d'un `campaign.json`
  illisible = premier nom libre parmi `.bak`, `.bak.1` … `.bak.99`, sinon horodaté ; n'écrit
  rien. (5) Invariants I51–I58, plan de tests hermétique, **quatre exceptions nominatives**
  (S2.5-2 seulement, §H.6), unités de commit. Hypothèses 101–110. En-tête, §10, §11, §12,
  roadmap, §S1.5.1, §S1.15, statut §S3 mis à jour.
- **v1.17 (2026-11-30, incrément S3 — Burp MCP lecture seule FIGÉ, décisions utilisateur)** — Aucun
  code ; PLAN seul ; S3 non commencé. (1) Les huit questions S3 sont TRANCHÉES (§S3.11) : client
  générique configurable, défauts pour le serveur officiel PortSwigger (Q1) ; Streamable HTTP `/mcp`
  vers une boucle locale littérale (défaut) + proxy stdio, **pas de SSE historique** (Q2) ;
  historique proxy HTTP SEUL — issues du scanner et organizer = incrément ultérieur, WebSocket
  toujours exclu, aucun outil sitemap (Q3) ; config dédiée `--burp-config`/`BUGHUNTER_BURP_CONFIG`
  sans défaut implicite, opt-in = `burp import <t>` et `campaign run --burp`, OFF par défaut (Q4) ;
  commits directs sur `main` (Q5) ; **aucun brut stocké**, aucun `write_raw`, Burp jamais une
  evidence (Q6) ; intégration campagne INCLUSE en dernière unité S3-4 (Q7) ; **point d'arrêt après
  S3-1** : l'utilisateur exécute `burp doctor --item-shape` (noms de clés/types seulement) et colle
  la sortie, puis v1.17.1 fige `item_fields`/`paging`/noms d'outils/versions de protocole avant
  S3-2..S3-4 (Q8). (2) Statuts : S3-0/S3-1 « FIGÉ v1.17 (2026-11-30) » ; S3-2..S3-4 « FIGÉ v1.17,
  sous réserve du gel du format v1.17.1 » (§S3.2 `item_fields`/`paging`, §S3.3
  `SUPPORTED_PROTOCOL_VERSIONS`, §S3.4 `DEFAULT_TOOL_NAMES` restent À CONFIRMER jusqu'à v1.17.1 ;
  rien d'autre ne peut changer en v1.17.1). (3) `ENABLED_OPS = {proxy_history}` figé ; option S3-4
  devenue obligatoire ; ordre des unités FIGÉ. (4) Hypothèses 86–100 DÉCIDÉES. En-tête, §1, §5,
  §11, §12, roadmap, §S3 mis à jour. Contenu technique de v1.16 inchangé hormis ces points.
- **v1.16 (2026-11-30, PROPOSÉ — contrat S3 Burp MCP lecture seule, en attente des réponses
  utilisateur)** — Aucun code ; PLAN seul ; rien n'est figé. (1) Nouvelle section « Incrément S3 »
  (§S3.0–§S3.11) qui remplace l'esquisse de la roadmap : faits vérifiés sur `720301c`
  (`mcp/__init__.py` importe eagerly serveur + runtime ⇒ aucune réutilisation de
  `mcp/protocol.py`, lui-même orienté serveur et non borné ; `covers_url` non consommant ;
  `_is_sensitive_key` privé ; `write_raw` verbatim ; champs de `surface_candidates` = seuls champs
  d'endpoint atteignant un LLM ; `CampaignConfig.from_record` strict) et faits sur le serveur MCP
  officiel PortSwigger RELAYÉS par l'orchestrateur (transports Streamable HTTP `/mcp`, SSE, proxy
  stdio ; noms d'outils À CONFIRMER ; **aucun outil sitemap** ; outils actifs listés).
  (2) Contrat proposé : package `integrations/burp_mcp/` (remplace le placeholder `burp/`),
  client MCP générique (`BurpMcpClient`, `ClientTransport`, Streamable HTTP épinglé sur une URL de
  boucle locale littérale sans redirection ni `trust_env`, stdio sans shell à env allowlisté,
  plafonds de taille/pages/délais) ; allowlist d'opérations LOGIQUES (`ENABLED_OPS =
  {proxy_history}` recommandé) + denylist indépendante + re-contrôle avant envoi, échec fermé ;
  pipeline parse → normalise → **scope (`covers_url`) AVANT** scrub/agrégation/dédoublonnage →
  `Endpoint(source="burp")` (noms de paramètres seulement, `auth` booléen, aucun brut, aucun
  `write_raw`) ; `burp doctor [--item-shape]`, `burp import <t>`, option `campaign run --burp`
  (import à l'amorçage, origines admises `source="burp"` derrière `after_recon`) ; config dédiée
  `--burp-config`/`BUGHUNTER_BURP_CONFIG` sans défaut implicite. **Esquisse S3b (envoi via Burp)
  RETIRÉE.** (3) Invariants I40–I50, plan de tests hermétique (faux serveur MCP en mémoire),
  unités S3-0…S3-4 avec point d'arrêt Q8, huit questions ouvertes (§S3.11). Hypothèses 86–100
  (PROPOSÉES). En-tête, §1, §5, §11, §12, roadmap mis à jour.
- **v1.15.1 (2026-11-30, clôture S2 — dérive d'implémentation acceptée)** — Aucun code ; PLAN
  seul. (1) Statut : S2 LIVRÉ sur main dans l'ordre FIGÉ — S2-0 47712ff, S2-1 f823d3a, S2-2
  03cf971, S2-3 9a6fed6, S2-4 1b37942, `fix(memory)` c723009 (RecursionError ⇒ ligne
  indécodable), S2-5 9526a8d, S2-6 f2049a5 ; gate 2389 tests (1 skip) ; S3 (consommateur Burp) et
  S4 (24/7) restent PROPOSÉS, non figés. En-tête, §11, §12, roadmap, statut d'incrément S2 et
  §S2.9 (exceptions nominatives réalisées) mis à jour. (2) Nouvelle §S2.11 « Dérive
  d'implémentation acceptée » (contrat, vérifiée sur f2049a5) : S2-1 (clés YAML dupliquées et
  fusion `<<` sur clé explicite refusées, sections vides = absentes, auto-validation de
  `ResolvedRouting`, exceptions de chargement élargies dont `RecursionError`, suffixe sensible à la
  casse, overrides de phases non requises ignorés, deux fichiers de tests + helper) ; S2-2 (flag de
  phase non exécutée ⇒ exit 2, avertissement `--model` masqué, overrides des seuls flags donnés,
  erreurs de card/routing ⇒ exit 2 avant le guard, valeurs vides refusées, ordre des flags de
  `next:`, helpers partagés) ; S2-3 (import privé `_canonical_routing`, règles d'ordre `CardUse`,
  `sources` best-effort, contrôle d'id moteur en multi-card seulement, `--reroute` sans effet =
  note, `CardUse` avant `save_meta`, `_BUILD_ERRORS`, `ExitStack`/`_close_runtime`, `status`
  effectif, exception nominative `test_cli_routing.py`) ; S2-4 (`tokens_malformed`, « no card use
  recorded », dédoublonnage première-valide, queue déchirée non comptée, helpers publics, totaux
  par card) ; `durable` (RecursionError) ; S2-5 (`MAX_STEPS_CAP` dans `agents/base.py`,
  `make_task` point unique, borne basse de `hunt --max-steps`, remède `mv … .bak` qui **corrige**
  « remède `run --new` » de §S2.7) ; S2-6 (`StepResult.outcome`, `_UNPROBED_CAUSES`,
  `check_successor`, `scope_refused` JSON tout statut, exception nominative
  `test_step_budget.py:333–336`, `max_steps` MCP brut). (3) §S1.15 : 3 suivis SOLDÉS (`card_id`
  multi-modèles, plafond `--max-steps`, `STEP_BUDGET` mal étiqueté) ; 10 restent OUVERTS (invariants
  d'outcome étendus à `confirmed + scope_refused`) ; 5 nouveaux suivis S2 OUVERTS (`SCOPE_REFUSED`
  après envois partiels, logger de trajectoires sans réparation de queue, `mv` pouvant écraser un
  `.bak`, fixture `make_cw` dupliquée, libellé « model runtime » des erreurs scope/mémoire).
  Hypothèses 81–85.
- **v1.15 (2026-11-30, incrément S2 — routing FIGÉ, décisions utilisateur)** — Aucun code ; PLAN
  seul ; S2 non commencé. (1) Les six questions S2 sont TRANCHÉES (§S2.10) : tiers nommés libres
  (Q1) ; fichier `--routing` ET flags `--model-surface|--model-hunt|--model-validate`, les flags
  priment (Q2) ; S2-5 `MAX_STEPS_CAP = 20` et S2-6 raison `SCOPE_REFUSED` inclus (Q3) ; commits
  directs sur `main` (Q4) ; `report` hors routing, pas d'étape LLM de rapport (Q5) ; triage =
  `surface`, sans alias — une clé `triage` est une erreur explicite comme `recon`/`report` (Q6).
  S2-4 (`status --tokens`) INCLUS (n'est plus optionnel). (2) Défauts architecte confirmés : routing
  gelé = contrainte (ids), pas une source ; `--reroute` (hyp. 52 REMPLACÉE par hyp. 75) ;
  `campaign_cards.jsonl` ; fichiers de routing sous `models/routing/` (exemple de référence en
  §S2.1, fichier créé par l'engineer en S2-1) ; `bench`/`mcp`/`export-dataset` refusent
  `--routing`. (3) Ordre de commits FIGÉ : docs → S2-0 → S2-1 → S2-2 → S2-3 → S2-4 → S2-5 → S2-6.
  (4) Marqueurs « PROPOSÉ v1.14 » de S2 ⇒ « FIGÉ v1.15 (2026-11-30) » (en-tête, §11, §12, roadmap,
  §13, §S1.15, §S2) ; hypothèses 67–80 DÉCIDÉES. Contenu technique de v1.14 inchangé hormis : clé
  `triage` ⇒ erreur explicite, S2-4/S2-5/S2-6 obligatoires et séquencés.
- **v1.14 (2026-11-30, PROPOSÉ — contrat S2 routing, en attente des réponses utilisateur)** — Aucun
  code ; PLAN seul ; rien n'est figé. (1) Nouvelle section « Incrément S2 » (§S2.0–§S2.10), qui
  remplace l'esquisse de la roadmap : analyse d'écart vérifiée sur `64aeef3` (seules
  surface/hunt/validate appellent un LLM ; recon et report sont déterministes ; « triage » n'est pas
  une phase ; `RunCtx` lié à la card ; un `run_id` de trajectoire par logger, dédoublonnage
  `(run_id, step)` de l'export Training ; doctor qui scanne `models/*.yaml`). (2) Contrat proposé :
  fichier de routing `kind: routing` (tiers optionnels, `default`, `phases` ⊆ surface/hunt/validate,
  `recon`/`report` ⇒ erreur, chemins relatifs au fichier, collision d'id ⇒ erreur) sous
  `models/routing/` ; `llm/routing.py` (`Phase` déplacé et ré-exporté, `ROUTABLE_PHASES`,
  `load_phase_routing`, `resolve_routing`, `phase_resolver`) ; ordre flag par phase > routing >
  default > `--model` ; assemblage partagé (guard, http, tools, memory) vs lié à la card (provider,
  counter, budget, `RunCtx`, logger) ; routing gelé par campagne (`CampaignMeta.routing`, omis en
  mono-card), `resume` différent ⇒ exit 2 sauf `--reroute` (remplace hyp. 52), historique
  `state/<t>/campaign_cards.jsonl` (`CardUse`, solde le suivi `card_id`) ; tokens par card
  optionnels (`status --tokens`). (3) Deux unités budget optionnelles : `MAX_STEPS_CAP = 20`
  (S2-5) et raison `SCOPE_REFUSED` (S2-6, `StepResult.outcome`, hint existant réutilisé, aucune
  arête nouvelle). (4) Invariants I29–I39, plan de tests hermétique, unités S2-0…S2-6, six
  questions ouvertes (tiers, surface de config, suivis budget, git, phase report, triage).
  Hypothèses 67–80 (PROPOSÉES). En-tête, §11, §12, roadmap, §S1.15 mis à jour.
- **v1.13.1 (2026-11-30, clôture S1.5 — dérive d'implémentation acceptée)** — Aucun code ; PLAN
  seul. (1) Statut : S1 et S1.5 LIVRÉS sur main (S1.5-1 55da7a4, S1.5-2 8b472fa, S1.5-3 9c5b72c,
  S1.5-4a..d f245bcc/9328514/8863ae0/e257108 ; un commit de suivi `test(equiv)` épinglant
  l'appariement EXACT des chemins dans les 4 fichiers d'équivalence est en cours, sans `src/`) ;
  S2/S3/S4 restent PROPOSÉS ; en-tête, §12, roadmap, statut d'incrément mis à jour.
  (2) Nouvelle §S1.5.8 « Dérive d'implémentation acceptée » (contrat, vérifiée sur le code) :
  `memory/durable.py` (`LEDGER_LOCK_NAME` public ; queue BLANCHE ⇒ `"terminated"` ; aucun fsync
  dans `repair_tail`, rendu durable par le fsync de l'append qui suit ; `fsync_dir` n'ignore que
  EINVAL/ENOTSUP ; tmp de compaction `.<name>.tmp` ; `Memory` lève `ValueError` sur une ligne JSON
  non-objet ; avertissements de réparation sur le logger `bughunter.memory`) ; S1.5-2 (versions
  bool/float refusées, hôte vide après retrait du point ⇒ `"-"`, URL non-`str` ⇒ `"-"`,
  `CampaignMeta.__post_init__` valide `lead_key_version`, fichier de tests supplémentaire
  `tests/test_campaign_lead_key_hosts.py`) ; S1.5-3 (alias `Cause`, helpers privés
  `_step_budget`/`_budget_exhausted`/`_hints_for`, fausses verticales `_PipelineIdor`/
  `_WrongOutcome`/`_RealLeads` modifiées en signature seule, `tests/test_campaign_lead_match.py`,
  champs `status`/`review`) ; S1.5-4 (noms de fichiers, approche par espion, règle « mutants sur
  copie de travail seulement »). §S1.5.6 : exceptions nominatives étendues en conséquence.
  (3) §S1.15 : 6 suivis passés SOLDÉ avec hash ; 6 restent OUVERTS ; 6 nouveaux suivis OUVERTS issus
  des revues S1.5 (divergence sqli setter/last-wins, libellé `STEP_BUDGET` sur un run tout refusé
  par le scope, invariants `HuntOutcome`/`ValidateOutcome` renforçables, pas de plafond de
  `--max-steps`, alias `.bak.1` si `os.replace` échoue après `os.link`, queue déchirée recollée
  sans fcntl). Hypothèses 63–66.
- **v1.13 (2026-11-30, incrément S1.5 — durcissement FIGÉ, décisions utilisateur)** — Aucun code.
  Nouvelle section « Incrément S1.5 — durcissement (FIGÉ v1.13) », non commencée ; S2/S3/S4
  intouchés (PROPOSÉS). (1) **Intégrité des ledgers** (S1.5-1, décision « append + réparation ») :
  nouveau `memory/durable.py` (seule implémentation des règles de queue déchirée v1.12.5/v1.12.6,
  `append_jsonl`/`atomic_write_text`/`fsync_dir`/`ledger_lock`) ; `Memory` tolère une dernière
  ligne incomplète (ignorée à la lecture, tronquée — ou terminée par `\n` si elle parse — avant
  l'append suivant sous un verrou `.ledger.lock` dédié par dossier cible), ligne corrompue au
  milieu ⇒ erreur ; fsync après chaque append (mémoire + store) ; réécritures entières (campaign.json,
  `compact_ledger`, surface.json, rapports) = tmp + fsync + `os.replace` + fsync du dossier ;
  `compact_ledger` ne renomme plus le fichier vif (sauvegarde par lien dur). (2) **`Lead.key` avec
  hôte** (S1.5-2) : format v2 `<family>:<METHOD>:<scheme://host[:port]><path>:<param>` (origine
  canonique : minuscules, port par défaut retiré, point final retiré) ; version gelée PAR
  CAMPAGNE dans `CampaignMeta.lead_key_version` (absent ⇒ 1, nouvelles campagnes ⇒ 2), passée par
  le moteur à `Vertical.leads(memory, key_version=…)` — jamais de mélange au `resume`.
  (3) **`--max-steps` en campagne** (S1.5-3) : mot-clé `max_steps: int | None = None` sur les 10
  `*_one` et `Vertical.hunt/validate` (défaut = comportement actuel, golden S1a intact) ;
  `HuntOutcome`/`ValidateOutcome.step_budget_exhausted` ; raisons d'item `STEP_BUDGET` /
  `EXHAUSTED_STEP_BUDGET` sur les lignes 5/8 (aucune arête ni code de sortie nouveau, épuisement
  ⇒ `needs_human`/exit 11) ; `CAUSE_HINTS["STEP_BUDGET"]` ; affichage `status`/`review`.
  (4) **Tests d'équivalence par famille** (S1.5-4a..d) : `tests/test_equiv_{cmdi,xss,sqli,csrf}.py`,
  sélection épinglée par espion des `*_one`, last-wins pour toutes les familles, mutants M1–M8.
  Invariants I20–I28, plan de tests, unités de commit ; §S1.15 : 6 suivis marqués « soldés par
  S1.5 » ; roadmap + §12 + §1 mis à jour ; hypothèses 53–62.
- **v1.12.7 (2026-11-30, clôture S1 — surface CLI `campaign` telle qu'implémentée)** — Aucun code.
  (1) Statut : S1a, S1b-1, S1b-2 livrés (jusqu'à 96138e8) ; S1b-3 implémenté, en revue finale ;
  son commit clôt l'incrément S1 ; S2/S3/S4 restent PROPOSÉS. (2) §S1.12 : surface CLI
  implémentée enregistrée (flags de `run`, sous-commandes, `resume` acceptant des flags ÉGAUX à
  la config gelée, exit 2 sans campagne / `campaign.json` illisible / campagne abandonnée,
  changement de card au `resume` = simple note, sémantique de `report`, notes moteur sur stderr
  via le logger `bughunter.campaign` et JSON pur pour `--json`, `scope.json` préalable requis).
  (3) §S1.15 consolidé (liste unique) : + `max_steps` non consommé, `meta.card_id` après un
  `resume` multi-modèles, repli de `report` quand le JSON d'un rapport manque ; transmission du
  feedback des 4 familles marquée SOLDÉE (S1b-2). Hypothèses 51–52.
- **v1.12.6 (2026-11-30, durcissement approbation + exigences S1b-3)** — Aucun code.
  (1) **Première approbation = checkpoint décidé** (§S1.5(b), §S1.6, I15) : en « même état »,
  `check_successor` n'accepte qu'un id `ck_…`, et `store.put(create=False)` exige en plus un
  checkpoint `decided` de la MÊME campagne, d'id `new.approved_by`, qui liste l'item dans
  `approved_ids` (`decide` écrit le checkpoint d'abord, v1.12.5). Les approbateurs d'admission
  (`scope`/`import`/`auto:no-gate`) sont posés à la création ; `"human"` uniquement par la
  transition ligne 10. Test AST : `replace(` avec `approved_by=` ou `**kwargs` interdit hors
  `campaign/transitions.py`. (2) **Détection de queue déchirée sur les octets parsés** (§S1.5) :
  une seule lecture par opération, pas de course « lu deux fois » pour les lecteurs sans verrou
  (`status`/`review`). (3) **Exigences S1b-3** enregistrées (§S1.12) : même instance de guard
  pour la recon (test CLI), verrou/codes de sortie par sous-commande, `resume` gelé sauf
  `--extend`, `run` sans `--new`, `ValueError` d'admission = crash, gating mutation/second-ordre,
  `DEFAULT_GATES` écrits, `config.families` → `build_verticals`, `--max-attempts > 10` ⇒ exit 2.
  (4) §S1.15 : ledger mémoire déchiré fait toujours lever `Memory` (préexistant, désormais sur le
  chemin de réconciliation). (5) Note de mutation-testing pour le reviewer (roadmap S1b) : purge
  de `__pycache__` + `PYTHONDONTWRITEBYTECODE=1` entre mutants. Hypothèses 49–50.
- **v1.12.5 (2026-11-30, réconciliation S1b-2 — moteur, checkpoints, rapport)** — Aucun code.
  (1) **Incohérence corrigée** : §S1.9/I19 envoyait un `to_validate` mutant non approuvé au
  checkpoint `before_hunt`, mais `with_approval` (§S1.6) et `check_successor` (§S1.5(b)) ne
  permettaient une première approbation que sur `to_recon`/`to_hunt`. Décision : la première
  approbation (`None` → approbateur valide) est AUSSI permise sur `to_validate`, pour toute
  verticale (le store ignore `mutating` ; une approbation n'ajoute que du gating) ; règle moteur
  I19 inchangée. (2) Choix d'implémentation S1b-2 acceptés comme contrat (§S1.5, §S1.8–§S1.11,
  §S1.14) : tolérance de la ligne finale déchirée dans le store (lecture qui l'ignore, réparation
  sous verrou avant append, ligne corrompue au milieu ⇒ erreur) ; `max_iterations` contrôlé juste
  avant chaque dispatch ; Ctrl-C ⇒ `paused`, `last_exit=130` ; checkpoint pending au démarrage ⇒
  `EXIT_CHECKPOINT` sans écriture ; l'écriture de priorité surface est l'unique écriture moteur
  « même état » ; candidats recon = origines des endpoints trouvés moins `ReconReport.hosts`,
  l'hôte de l'actif et les clés d'actifs connues ; rapport JSON avec `requested_ids`, `seq` =
  rapports existants + 1, `write_report` sous verrou et seulement sous `state/<t>/reports` ;
  notes moteur sur le logger `bughunter.campaign.engine` ; fail-closed (incohérence
  outcome/item, `to_validate` dont le finding courant n'est pas draft ⇒ `EXIT_ERROR` ; campagne
  abandonnée ou meta/store/target incohérents refusés ; `new_campaign` n'écrase pas une campagne
  active) ; `decide` (`#n`, calcul complet avant écriture, checkpoint décidé écrit en premier,
  rejet d'un item déjà `discarded` = no-op) ; constantes de sortie dans `engine.py` ; fichiers de
  test additionnels `tests/_campaign_fakes.py` et goldens `tests/golden/campaign_report.{md,json}`
  autorisés. Suivi « ligne déchirée » (§S1.15) soldé. Hypothèses 46–48.
- **v1.12.4 (2026-11-30, alignement final S1b-1 après rework)** — Aucun code. (1) **I5** : la
  borne `max_attempts ≤ MAX_ATTEMPTS_CAP = 10` rend caduque la formulation `max_attempts=10**6` ;
  le test I5 utilise `max_attempts=10` et un petit `max_iterations` (c'est `max_iterations` qui
  arrête). (2) **IPv6** : tout candidat URL/hôte à littéral IPv6 ⇒ dropped `BAD_URL` (fail closed :
  la clé normalisée doit redonner le même `host:port`, ce que les littéraux IPv6 ne font pas) ;
  remplace la règle « crochets » de v1.12.3 ; support IPv6 en suivi §S1.15. (3) **Scrub du
  feedback** : `derive_feedback` ne scrubbe QUE la section `k=v` (le préfixe = entier + littéraux,
  le hint est fixe) — le scrubber prenait le littéral `csrf:` pour une clé de jeton et
  caviardait toute entrée csrf ; le re-scrub défensif de `push_feedback` préserve le préfixe fixe
  `a{n} {EVENT} {family}: ` d'une entrée dérivée ; golden csrf. (4) **`transitions.
  check_successor(previous, item)`** (pure), appelée par `store.put(create=False)`, implémente
  §S1.5(b) ; `max_attempts` immuable ; même état = `ts`, `priority`, première approbation (sur
  `to_recon`/`to_hunt` seulement) ; transition : règles v1.12.3 + `step` monotone + `priority`
  inchangée ; `transition()` affirme aussi l'appartenance à `LEGAL_EDGES`. `is_valid_approver`
  déplacé dans `model.py` (avec `TRANSITION_EVENTS` & co.). (5) Modèle strict : `WorkItem.source`
  `""` invalide ; `Transition.reason` conforme à son événement ; `Checkpoint` : `item_ids` uniques,
  `decided` ⇒ décide TOUS les items + `decided_ts`, `pending` ⇒ aucune décision (à respecter par
  `decide` en S1b-2). (6) `put_dropped -> DroppedCandidate` (le record existant si doublon).
  (7) Test d'architecture I15 élargi (tout `create=` non-`False`, `**kwargs` vers `put`, clé de
  dict `"create"` ; liste blanche `cli.py` `resolve_scope`/`_resolve_scope`). Ajouts « rework 2 » :
  (8) `push_feedback` ne garde tête/queue verbatim que si l'entrée ENTIÈRE se re-valide comme
  dérivée, sinon scrub intégral (jamais de « promotion » en canonique) ; (9) `check_successor`
  exige `prev.approved_by` sur les lignes 1–5, `prev.finding_id` sur 6–8 (plancher I8 au store),
  et `reason` exacte (= event ; `EXHAUSTED_*` ⟺ épuisé ; raison de retrait pour WITHDRAWN) ;
  (10) test d'architecture : `Transition(` construit seulement dans `transitions.py`/`admission.py`,
  `Transition.from_record` appelé seulement dans `model.py` ; (11) `MAX_ATTEMPTS_CAP=10` =
  décision coordinateur (hyp. 45). Hypothèses 42–45.
- **v1.12.3 (2026-11-30, correctifs du BLOCK reviewer S1b-1)** — Aucun code (l'ingénieur corrige
  en parallèle). Contrats durcis : (1) **Hôte nu découvert** (§S1.8, I1) : admis seulement si
  `guard.check_host(h).allow` ET un actif de scope NON-URL l'autorise (`a.fmt != "URL" and
  asset_allows_host(a, h)`) — un actif URL (éventuellement restreint par chemin) ne s'élargit
  jamais à son hôte nu ; même règle au rejeu `in_scope` ; IPv6 entre crochets à la reconstruction
  des clés ; tout `ValueError` pendant la construction d'une clé ⇒ dropped `BAD_URL`, jamais un
  crash. (2) **`put(create=False)`** (§S1.5(b), hyp. 35) : soit même état (tous les champs égaux
  hors `ts`/`priority`/`approved_by`, ce dernier seulement `None` → approbateur valide), soit une
  transition dont `(src, event, actor, dst)` ∈ `LEGAL_EDGES` (ensemble statique exporté par
  `transitions.py`, destinations d'épuisement incluses), `attempts` = précédent + incrément de la
  ligne (0 pour `HUMAN_REQUEUE`), `feedback`/`finding_id` cohérents avec la ligne ; rejeux périmés
  et arêtes forgées refusés. (3) Validations ajoutées : `save_meta` valide la config ;
  `derive_feedback` ré-applique la whitelist §S1.2 ; `WorkItem` valide `approved_by`/`source`/
  `last.event` ; `Checkpoint` (ids approuvés/rejetés = sous-ensembles disjoints de `item_ids`,
  `decided` ⇒ `decided_ts`) ; `CampaignConfig.from_record` refuse les clés inconnues ; dropped
  dédoublonnés sur `(candidate, reason, source)` ; `max_attempts ≤ 10`. Marge du hint corrigée
  (§S1.7). (4) Règles moteur S1b-2 (§S1.9–§S1.11) : import `confirmed` alimenté UNIQUEMENT par
  `initial_lead_status` ; re-contrôle du rapport = `is_confirmable` complet ; draft d'un lead
  `to_validate` CREATED lié à (endpoint, famille) ; VALIDATE d'une verticale `mutating` exige
  `approved_by` ; `decide` n'approuve qu'avec un id `ck_…` et scrubbe + plafonne la note.
  (5) §S1.15 : 5 suivis ajoutés. (6) Process : PLAN v1.12.3 dans son propre commit `docs(plan)`
  AVANT le commit `feat(campaign)` S1b-1. Hypothèses 38–41 ajoutées (§13).
- **v1.12.2 (2026-11-30, réconciliation des contrats S1b-1 avec l'implémentation)** — Aucun code
  (l'implémentation S1b-1 en revue les applique déjà). Précisions et durcissements FIGÉS, issus de
  l'implémentation S1b-1 : (1) **Feedback** (§S1.7) : le `hint:` fixe n'est **jamais** tronqué ;
  c'est la section `k=v` qui est raccourcie (paires entières retirées par la fin, marqueur `…`)
  pour que l'entrée COMPLÈTE tienne dans `FEEDBACK_MAX_CHARS=240` ; scrub avant plafond ; un hint
  qui ne tiendrait pas seul est une erreur de programmation (`ValueError`, couverte par un test sur
  tous les couples (event, family)). (2) **`enable_second_order`** (le setter sqli écrit l'état
  serveur) est traité comme `enable_mutation` pour les gates : `before_hunt` forcé, `--gates none`
  refusé (`validate_config`, §S1.12, I11, I18, hyp. 16/29). (3) **Store** (§S1.5) : TOUTE écriture
  (`put`, `put_dropped`, `put_checkpoint`, `save_meta`) exige le verrou (`RuntimeError` sinon) ⇒
  `campaign report` prend le verrou (liste §S1.5/§S1.12) ; `put(create=False)` refuse les mises à
  jour périmées et les changements d'identité ; checkpoint décidé = final, au plus un `pending`
  par campagne, `gate`/`item_ids` immuables. (4) **Transitions** (§S1.6) : argument inattendu ⇒
  `IllegalTransition` ; ligne 8 exige le finding courant ; l'épuisement conserve les effets de la
  ligne ; feedback de `RECON_FAILED` optionnel ; `initial_lead_status` n'importe en `confirmed`
  qu'avec le contrôle complet ligne 6/I8. (5) **Admission** (§S1.8) : `approved_by` vérifié contre
  `meta.config.gates` (`ValueError`, rien d'écrit) ; `admitted` vrai seulement pour `ALLOW` ; refus
  de lead / d'actif de scope ⇒ `DroppedCandidate` aussi ; scope AVANT dédoublonnage ; cibles vides
  ou `str` nue ⇒ `BAD_URL` ; clé d'actif recon = `detect_scope_asset(origine).normalized` sans port
  par défaut ; hôte nu limité à DOMAIN/SUBDOMAIN/HOSTNAME/IP. Écart connu noté (`:443` explicite).
  (6) Ajouts publics hors signatures figées, autorisés (§S1.4). (7) Nouveau §S1.15 « Suivis S1 »
  (tests d'équivalence par famille faibles, transmission du feedback et `_point` last-wins épinglés
  pour une seule famille). Hypothèses 32–37 ajoutées (§13).
- **v1.12.1 (2026-11-30, correctif de périmètre des tests S1a — décision utilisateur)** — Aucun
  code ; contrats S1 inchangés hormis la vérification S1a. (1) Le golden S1a-1 est restreint à la
  **famille IDOR SEULE** (lecture cross-user, aucun payload d'injection) : il valide le CÂBLAGE de
  l'orchestration (suite des requêtes provider hunt→validate + écritures ledgers, chemins positif /
  négatif / non sondé), pas la couverture par famille. La préservation de cmdi/xss/sqli/csrf en
  S1a-2/S1a-3 repose sur leurs fichiers de tests EXISTANTS, verts et inchangés ; une fixture
  multi-familles concentrée est **interdite** ; fixtures minimales et bénignes. (2) Les deux tests
  qui exigent les fonctions per-item (slice sans `feedback` par défaut via `hunt_*_one`, `ValueError`
  sqli second-ordre non activé via `hunt_sqli_one`) passent en **S1a-2** (nouveau
  `tests/test_pipeline_item_entry.py`) ; S1a-1 n'affirme que l'absence de clé `feedback` dans la
  slice actuelle, lue sur les requêtes IDOR enregistrées. (3) Règle de process : une unité qui doit
  écrire beaucoup de fixtures est découpée en petites unités, **un fichier par famille**, jamais un
  gros fichier concentré. §12, roadmap S1a, §S1.2 (vérification), §S1.13 (I12), §S1.14 mis à jour.
- **v1.12 (2026-11-30, contrats S1 FIGÉS — décisions utilisateur)** — Aucun code. Les contrats
  « Incrément S1 » (S1a + S1b) passent de PROPOSÉ à **FIGÉ (v1.12, 2026-11-30)**. Décisions
  utilisateur : (1) un seul incrément **S1a PUIS S1b**, S1a en commits séparés revus et verts seuls,
  S1b par-dessus ; (2) routing = **S2 plus tard**, Burp = **S3 plus tard** (roadmap inchangée ; S1
  ne fournit que le hook `deps_for(phase)`) ; (3) gates par défaut = **les TROIS** (`after_recon`,
  `before_hunt`, `before_report`), `after_recon` actif pour toute scope ; (4) git = **commits
  directs sur main**, un commit conventionnel par unité cohérente, jamais de force-push. Défauts
  retenus pour les questions non tranchées (§13, 26–31) : `max_attempts=2`, `max_iterations=200`,
  `max_items=500` ; négatif propre re-chassé UNE fois ; approbation par item avec `--all/--only/
  --reject` explicite ; `--gates none` seulement sans mutation ; `campaign_status` MCP différé
  (roadmap). Découpage en unités de commit : S1a-1/2/3, S1b-1/2/3 (roadmap + §12), invariants et
  plan de tests rattachés à chaque unité. Ajouts : invariant **I17** (gate `after_recon`) et
  **I18** (gates par défaut) ; le paragraphe « Feedback » prévu dans `AGENTS.md` est ABANDONNÉ
  (il aurait modifié TOUS les prompts existants) — la consigne voyage dans les entrées de feedback
  elles-mêmes (`hint:`), présentes seulement quand il y a du feedback. §« Questions ouvertes S1 »
  → §« Questions S1 — TRANCHÉES ».
- **v1.11 (2026-11-30, analyse d'écart + roadmap semi-autonome — PROPOSÉ, en attente validation
  utilisateur)** — **Aucun code, aucun stub.** Cible : faire de bughunter un assistant bug-bounty
  SEMI-AUTONOME à humain dans la boucle (l'agent PROPOSE, l'humain DÉCIDE). Ajouts : §« Analyse
  d'écart — semi-autonome » (existant vs cible pour (1) campagne, (2) boucle de feedback, (3)
  checkpoints humains, (4) routing phase→model card, (5) consommateur MCP Burp, (6) exécution 24/7,
  références de fichiers) ; §« Roadmap semi-autonome par phases » (S1a refacto per-item à
  comportement constant, S1b campagne + feedback + HITL, S2 routing, S3 Burp lecture seule, S4
  supervision 24/7 ; livrables, agents BUILD, critères reviewer, hors périmètre) ; §« Incrément S1 —
  contrats PROPOSÉS » (file `campaign.jsonl` + `checkpoints.jsonl` + `campaign.json`, `WorkItem`,
  table de transitions PURE, admission scope-gardée unique, feedback déterministe vu du hunter
  seulement, gates fichiers+CLI, codes de sortie, invariants mutation-testés, plan de tests) ;
  §« Questions ouvertes S1 ». Hypothèses 9–25 (§13). §1/§11/§12 complétés (marqués PROPOSÉ).
  **Inchangés** : schémas des ledgers §7, signatures existantes (§3–§9), règle evidence-first,
  posture read-only. Corrections doc : en-tête resynchronisé (affichait v1.7) ; fence Markdown
  orpheline après l'Annexe A retirée (tout le reste du fichier s'affichait en bloc de code).
  **Dette notée** (hors S1) : les verticales cmdi/xss/sqli/csrf livrées sur main n'ont pas de section
  de contrat dans ce PLAN (documentées dans `AGENTS.md`/README seulement).
- **v1.10 (2026-11-27, interrupteur de raisonnement — sur main)** — Champ de model card
  OPTIONNEL `disable_thinking: true|false` (défaut `false` ⇒ rétro-compatible : un card sans
  le champ produit une requête **octet pour octet** identique). Quand `true`, CHAQUE requête
  OpenAI-compatible porte l'interrupteur de l'adaptateur de template
  (`ChatTemplate.thinking_off() -> ThinkingSwitch`) : pour `qwen3`, champ de corps
  `chat_template_kwargs={"enable_thinking": false}` (équivalent HTTP brut de l'`extra_body`
  du SDK ; vLLM / LM Studio / llama.cpp récent) **plus** le soft-switch `/no_think` ajouté
  en FIN de system prompt (repli si le serveur ignore le kwarg ; idempotent, placé après un
  éventuel `/think` du préambule donc prioritaire). `generic` (pas de mode thinking) renvoie
  un switch vide ⇒ aucun changement. Model-agnostic : aucun kwarg/token hors de l'adaptateur ;
  `llm/thinking.py` décide seulement SI on l'applique. Point d'application unique :
  `OpenAICompatibleProvider.complete` ; `Budget.count_messages` compte le prompt tel
  qu'émis (directive incluse) ⇒ le plafond `kv_cache_budget_tokens` reste exact. L'en-tête
  de run CLI (`target=… model=…`) expose le flag effectif `thinking=on|off` (off seulement si
  un switch est réellement envoyé). Objectif :
  accélérer les runs (pas de bloc `<think>` à générer).
- **v1.9 (2026-11-26, prep shakedown — sur main)** — Deux correctifs, aucune feature. (1)
  **Gap parseur `localhost`** : `_normalize_url` (`security/scope.py`) acceptait un hôte FQDN
  ou IP mais rejetait un hôte mono-label (`http://localhost:3000`). Fix : si le hostname n'est
  ni IP ni FQDN valide, on l'accepte **seulement** s'il matche `_LABEL_RE` (label DNS bien
  formé) ; un hostname réellement invalide (`bad_host`, `-leading.test`, `ho!st`) reste
  rejeté. L'asset reste `fmt=URL`, **le verrou d'origine (scheme+host+port) ne change pas** —
  `asset_allows_url` verrouille toujours l'origine (mutation-testé : rejet https/autre port/
  autre hôte tient, le test tombe si on relâche le verrou). Débloque la cible shakedown
  `http://localhost:3000` (Juice Shop) de bout en bout (recon dérive la scope, mcp doctor la
  voit). (2) **`SHAKEDOWN.md`** à la racine : runbook (servir chaque modèle selon sa card,
  `uv sync --extra hf` pour le MoE, Juice Shop up, accounts.json), commandes exactes
  recon→surface→hunt→validate pour qwen3-27b PUIS qwen3-moe-a3b (seul `--model` change), où
  lire `state/<target>/{endpoints,surface,hypotheses,findings}.jsonl` + `trajectories.jsonl` +
  `raw/`, chaînage `bench`, et une grille d'observation à remplir (IDOR seul o/n · étapes ·
  latence/étape · `<think>` sous troncature · budget contexte · validator rejette le bruit ·
  27B vs MoE) avec barre de passage.
- **v1.8 (2026-11-26, serveur MCP + packaging Claude/ChatGPT — sur main)** — Nouveau
  **cerveau "client MCP externe"** (Claude/ChatGPT) AJOUTÉ sans retirer ni dégrader le
  cerveau Qwen local (`hunt`) : moteur, `scope_guard` et skills **partagés**. (A) `bughunter
  mcp serve <target>` : un **unique** serveur stdio JSON-RPC 2.0 (zéro stack web — pas de
  socket, pas de serveur HTTP) exposant les capacités EXISTANTES en outils MCP — `status`,
  `recon`, `surface`, `hunt`, `validate`, `http_probe`, `idor_probe`, plus `auth_login`
  (mutant, caché par défaut). **GATE SCOPE (priorité reviewer)** : CHAQUE `tools/call` passe
  par `ScopeGate.authorize` AVANT le handler (`mcp/gate.py`) — (1) refuse tout outil scopé
  sans scope chargée, (2) refuse en code un hôte/chemin hors scope AVANT tout envoi (via
  `guard.covers_url`, path-granulaire, sans consommer le rate-limit ; l'egress réel re-passe
  `check_url` dans le tool = défense en profondeur), (3) outils mutants OFF par défaut (cachés
  de `tools/list` ET refusés), activables seulement via `--enable-mutation`, (4) outils LLM
  refusés sans card. `auth_login` garde le bearer **côté serveur** (ne renvoie que le label).
  Transport injectable (`InMemoryTransport`) → testé sans vrai client MCP. Serve exige
  `state/<target>/scope.json` (refus de démarrer sinon) ; stdout = canal JSON-RPC, humain sur
  stderr. `mcp doctor` : liste les outils exposés/cachés, scope chargée ?, recon tools
  présents, card active. (B) Packaging Claude (`packaging/claude/`) : `.mcp.json` projet +
  plugin (`.claude-plugin/plugin.json` + `userConfig` + `.mcp.json` racine) ; **réutilise**
  AGENTS.md + skills existants (ne les duplique pas). (C) Connecteur ChatGPT
  (`packaging/chatgpt/`) : config + préambule, documenté comme le **MÊME** serveur que (A)
  (note transport : stdio-only, bridge tiers si URL hébergée requise). Vuln : IDOR seule ;
  **aucun nouvel outil offensif** (on expose l'existant). Tests : framing/transport,
  dispatch, **enforcement scope mutation-testé** (handler espion : un appel hors scope DOIT
  être refusé avant dispatch → le test tombe si on relâche le gate), doctor, probes bout-à-bout
  sur httpx mocké (idor cross-user confirmé depuis evidence capturée, bearer non divulgué),
  validité des configs de packaging. 310 tests + 1 skip, ruff+mypy verts.
- **v1.7 (2026-11-26, solver XBOW live — sur main)** — `eval/xbow_solver.py` : le solver que
  `run_bench` appelle pour un challenge disponible. Cycle **compose up → run agent scopé →
  check win-condition → compose down**, teardown TOUJOURS exécuté (succès/exception/timeout).
  **GATE SCOPE** : scope dérivé de la cible (host/port du compose) et **VERROUILLÉ**
  (`locked_scope_asset`) — chaque requête sortante passe par scope_guard, rien d'autre n'est
  joignable, tout nouvel hôte re-filtré. Win depuis l'**evidence capturée** (diff cross-user
  idor, ou flag présent dans le brut capturé), jamais l'affirmation de l'agent ; le claim de
  l'agent est enregistré à part (claim sans evidence = faux positif). Réutilise `run_react` +
  `TrajectoryLogger` (redaction par champ), trajectoires taggées par id de card ET de
  challenge ; garde-fous `max_steps` + `timeout` (coopératif, vérifié à chaque appel LLM via
  `_DeadlineProvider`). `ComposeRunner`/`provider_factory`/`counter_factory`/`http_factory`
  injectés → testé sans Docker ni modèle ; `DockerComposeRunner` = cycle réel (machine
  utilisateur). CLI `bughunter bench` câble désormais ce solver (`--max-steps`, `--timeout`) ;
  sans Docker en scope, chaque challenge disponible est simplement SKIP. Vuln : IDOR seule.
- **v1.6 (2026-11-26, harnais de benchmark — sur main, PR #1 P2 mergée)** — `eval/metrics.py`
  (`ChallengeResult`/`score_run`/`BenchMetrics`/`BenchReport`) : solve-rate (sur *attempted*),
  steps-to-solution (sur solved), **taux de faux positifs** (`claimed and not verified`, sur
  les claims), coût (tokens + temps réel), taux d'overflow de contexte ; succès = evidence
  capturée, jamais une affirmation. `eval/xbow_loader.py` : chargement **hint-free** (sections
  spoiler retirées, fichiers solution jamais lus) + **split hold-out privé déterministe exclu
  par défaut** (`load_xbow` ; `include_holdout=True` = eval finale ; `holdout_ids` audite sans
  ouvrir). `eval/harness.py` : `BenchAdapter` (Protocol) + `XbowAdapter` + `run_bench` ;
  challenge sans conteneur Docker = **SKIP gracieux** (comme le gating recon) ; solving délégué
  à un solver injecté (le vrai réutilise `run_react` + `TrajectoryLogger`, redaction par champ).
  CLI `bughunter bench --model <card> [--suite xbow] [--xbow-root] [--select] [--limit]
  [--include-holdout] [--json]` tourne contre n'importe quelle card. **Suivi** : solver XBOW
  live (compose up → run agent scopé → check win-condition) à câbler ; aujourd'hui une cible
  disponible est reportée SKIP ("live solver not wired"). Tests : scoring + loader + split +
  harnais, sans lancer les 104 conteneurs ; rapport de mini-run simulé validé.
- **v1.5 (2026-11-26, P2 livré)** — Recon CLI déterministe (non-LLM) + validation des
  agents sur les DEUX model cards. (A) Wrappers d'outils externes (subfinder/httpx/katana/
  gau/nuclei) derrière `CommandRunner` : entrées in-scope seulement, **re-filtrage par
  scope_guard de tout hôte/URL découvert** avant sondage, parsing déterministe, brut sur
  disque, rate-limit + headers d'identité partagés, **gating gracieux** (outil absent =
  étape sautée + note). `SubprocessRunner` exclut les console-scripts Python (collision
  `httpx`). `run_recon_pipeline` : sous-domaines → hôtes vivants → crawl → signaux nuclei
  légers (signaux, **jamais** findings) ; gère le wildcard `*.domaine` (apex) ; persiste
  des endpoints dédupliqués dans `endpoints.jsonl`. Rotation/compaction des ledgers
  (`compact_ledger`, fold last-wins préservant l'état, backups plafonnés ; `Memory` a un
  déclencheur par taille). (B) Tool-calling **natif** câblé dans ReAct (lève `card.tool_calling`
  ; schéma OpenAI depuis les mêmes `ToolSpec` ; repli prompted) — prompted ET natif parsent.
  Agent `surface` : classe la vue d'attaque générée **par script** (`surface_candidates`),
  décision d'ordre par le LLM, ids filtrés sur la vue, persiste `surface.json`. Tests sur
  **qwen3-27b.yaml ET qwen3-moe-a3b.yaml** (chaîne identique, budget serré → compaction
  d'historique). (C) CLI : positionnel `target`, `--model` global AVANT la commande, sous-
  commandes + alias `status|recon(r)|surface|hunt(h)|validate(v)|report`, scope dérivé du
  target, noms de target assainis. Carte MoE pointée sur Ollama `:11434` + `tokenizer: hf`.
  Shakedown sur le vrai Qwen = étape utilisateur (pas d'endpoint dans le sandbox).
- **v1.4 (2026-11-26, P1 livré)** — Verticale IDOR de bout en bout : ledgers JSONL + vues
  filtrées (script), disclosure progressive via `_manifest.json`, validator indépendant
  (`build_validator_context`, sans raisonnement du hunter), outils `recon_probe`/`idor_probe`
  + auth par labels. Démo réelle sur Juice Shop (`/rest/basket/{id}`, CWE-639) trouvée puis
  re-validée, evidence capturée (règle « pas d'evidence = pas de finding » en code).
  Durcissement post-revue : `idor_probe` ajoute une lecture **anonyme** de contrôle (authz)
  — une ressource publique par-id n'est plus un faux positif ; le contexte validator reçoit
  le catalogue d'outils (prêt pour un vrai modèle en P2). Suivi P2 : `idor_probe` ignore le
  `guard` passé par ReAct (inoffensif : un seul chemin d'egress, via le guard du HttpClient).
- **v1.3 (2026-11-26, P0 complété)** — Correctif n°2 réellement appliqué : tous les blocs
  de raisonnement retirés, bloc non fermé ou marqueur entre guillemets ⇒ réparation
  sans exécution, action extraite obligatoirement verbatim, historique = action
  canonique (corrigée après réparation). Suivis P1 de v1.2 traités dès P0 : la
  réparation est budgétée (avec réserve de sortie) et `action.args` + tous les
  résumés sont scrubbés puis plafonnés avant la trajectoire. Interfaces :
  `reasoning_violation`, `visible_segments`, `canonical_action_json`, `redact_args`
  (§3, §6). **Suivis P1** : `Location` relatif résolu avant scrub (aujourd'hui
  `[REDACTED URL]`, le hunter ne voit pas la cible d'une redirection) ; toutes les
  valeurs de query sont masquées (perte des IDOR par query dans la trajectoire) ;
  formats de secrets non couverts (chaînes de connexion non-http, `ghp_`/`xoxb-`/
  `sk_live_`, PEM, XML `<password>…</password>`, multipart `name="password"`, HTML
  `<input name="password" value=…>`, JSON échappé dans une chaîne JS, scalaires YAML
  en bloc, `mysql -p…`, clés `dbpass`, paires HAR `{"name":"password","value":…}`,
  segment de chemin après un JWT, flags `--api_key`/`--client-secret`/`--access-token`,
  `[` non équilibré avant un Bearer, fermant suivi d'un terminateur (espace, `,`, `;`,
  guillemet) à l'intérieur d'un secret, texte littéral `[REDACTED]…` renvoyé par la
  cible, URL mal formée en tête de valeur (`[REDACTED URL]` contient un espace), SQL
  `IDENTIFIED BY` / `WITH PASSWORD` / `SET PASSWORD … =` / `INSERT … VALUES`
  positionnel) ; sur-redaction de `WWW-Authenticate: Bearer realm=…` ; ambiguïté connue : une valeur non quotée
  contenant `&`/`;`/`,` suivi de `clé=` est coupée là ; sur-redaction de `curl -d` /
  `-H 'Cookie: …'` (fin de ligne) ; tokens des tours de réparation non comptés.
- **v1.2 (2026-11-25, fin P0)** — Réconciliation de dérive après revue P0 (reviewer :
  PASS) : signatures réelles de `run_react`/`Task`/`StepResult` (§4) et de `ScopeGuard`
  (`check_redirect`, `clock=None`) (§5). **Suivis P1** : (a) le tour de réparation JSON
  (`_Regenerator`) doit repasser par `budget.enforce` ; (b) scrubber `action.args` avant
  écriture en trajectoire dès que findings/evidence arrivent.
- **v1.1 (2026-11-25)** — 5 correctifs post-validation : (1) comptage de tokens lié au
  modèle (tokenizer de la card ou `/tokenize` serveur, jamais tiktoken) ; (2) le
  parseur de tool-call isole/ignore le raisonnement avant l'action, boucle de
  réparation plafonnée à 2 essais ; (3) deux axes de scope distincts (sorties
  scope-guardées + no-follow-redirect ; allowlist de callback SSRF séparée) ;
  (4) `.gitignore` couvre `state/`, `.env`, datasets de bench ; (5) RAS. Q1–Q3 tranchées.
- **v1.0** — plan initial validé.

## 0. Principe directeur

Deux couches, jamais confondues :

- **BUILD** = l'Agent Team Claude Code (toi + sous-agents). Écrit le code. N'exécute
  aucun test de sécurité.
- **RUNTIME** = les agents de `bughunter` (Recon, Hunter, Validator, Reporter) qui
  tournent sur le **LLM local** de l'utilisateur et font la chasse réelle.

Tout est **CLI + fichiers**. Zéro UI web, zéro serveur HTTP, zéro DB serveur.
Persistance = JSONL / MD / YAML sur disque.

---

## 1. Arborescence définitive

```
bughunter-cli/
  pyproject.toml              # packaging, deps, ruff/mypy/pytest config
  README.md                   # dont: lancer en 27B dense puis MoE en changeant --model
  PLAN.md                     # ce fichier
  AGENTS.md                   # routeur mince runtime (RoE + schéma finding + sélection skills)
  .gitignore                  # correctif n°4: state/ (evidence HTTP brute = tokens de session + PII comptes de test), .env, datasets de bench
  .env.example                # BUGHUNTER_* (endpoint, api key, user-agent, hunter username)
  .claude/agents/             # l'Agent Team (BUILD) — déjà créée
  src/bughunter/
    __init__.py
    cli.py                    # entrée: recon | hunt | validate | report | bench
    config.py                 # chargement env + résolution des chemins state/
    orchestrator/
      __init__.py
      planner.py              # map-reduce sur la surface d'attaque
      context.py              # assemblage de CONTEXTE FRAIS minimal par sous-tâche
      react.py                # boucle ReAct partagée (observe→think→act)
      pipeline.py             # (existant) run_hunt*/run_validate* ; (S1a, FIGÉ v1.12) + *_one per-item, FactsDigest, Hunt/ValidateOutcome
      verticals.py            # (S1a, FIGÉ v1.12) Vertical/Lead + build_verticals (configs/seed déplacés de cli.py)
    campaign/                 # (S1b, FIGÉ v1.12) mode campagne semi-autonome — voir « Incrément S1 »
      __init__.py
      model.py                # WorkItem, Transition, Checkpoint, DroppedCandidate, CampaignConfig/Meta
      transitions.py          # table de transitions PURE + transition() + with_approval() + initial_lead_status()
      store.py                # CampaignStore : campaign.jsonl / checkpoints.jsonl / campaign.json + verrou flock
      admission.py            # SEULE porte d'entrée dans la file (scope re-check, dédoublonnage, cap)
      feedback.py             # feedback DÉTERMINISTE (whitelist de facts), scrubbé, borné
      checkpoints.py          # gates HITL : open/decide/requeue/discard/render_review
      engine.py               # run_campaign (ordonnanceur déterministe) + codes de sortie
      report.py               # rapport LOCAL md+json (jamais d'envoi)
    runner/                   # (S4, FIGÉ v1.20 (2026-12-01), LIVRÉ S4-2 7698949 + S4-3 be7168a) superviseur non surveillé : config, plan (pur), supervisor, events, notify, state, views — §S4.4
    __main__.py               # (S4, FIGÉ v1.20 (2026-12-01), LIVRÉ S4-3 be7168a) `python -m bughunter` (enfants du runner)
    integrations/             # (S3, FIGÉ v1.17 (2026-11-30)) intégrations SORTANTES — remplace le placeholder burp/
      burp_mcp/               # CLIENT MCP de Burp en LECTURE SEULE, off par défaut — voir « Incrément S3 » §S3.1
    agents/
      __init__.py
      base.py                 # RuntimeAgent (contrat commun)
      recon.py  hunter.py  validator.py  reporter.py
    llm/
      __init__.py
      provider.py             # client unique endpoint OpenAI-compatible
      model_card.py           # dataclass + loader YAML
      templates/
        __init__.py           # registry: nom -> ChatTemplate
        base.py  qwen3.py  generic.py
      tool_protocol.py        # tool-call JSON strict (prompted) + parseur tolérant + réparation ; native optionnel
      budget.py               # comptage tokens + application kv_cache_budget_tokens
      thinking.py             # applique card.disable_thinking via ChatTemplate.thinking_off() (provider + budget)
    tools/
      __init__.py
      base.py                 # ToolResult + contrat run(args, guard, ctx)
      http.py                 # client HTTP g-passant par scope_guard (aucun bypass)
      recon/                  # wrappers (dns, http-probe, crawl…) + parseurs déterministes
      parsers/                # parseurs purs (raw -> summary structuré ≤ cap)
      safety.py               # port Python de observationSafety (scrub + is_safe_read_url)
    security/
      __init__.py
      scope.py                # parsing/normalisation périmètre (port de detectScopeAsset)
      scope_guard.py          # point de passage obligé: allow/deny/rate/horaires/catégories
      policy.py               # ExecutionPolicy (rps, concurrency, catégories, identité)
      halt.py                 # (S4, FIGÉ v1.20 (2026-12-01)) Halt(BaseException), KillSwitch, StopFlag, HourlyCap, TokenMeter — §S4.4.2
    memory/
      __init__.py
      ledger.py               # append-only JSONL (endpoints, hypotheses, findings)
      durable.py              # (S1.5-1, FIGÉ v1.13) queue déchirée, append fsyncé sous .ledger.lock, écritures atomiques
      views.py                # vues filtrées déterministes (script, pas LLM)
      compaction.py           # journal.md -> état compact
    skills/
      _manifest.json
      recon/SKILL.md
      vuln/{idor,ssrf,xss,auth-bypass,business-logic}/SKILL.md
      validate/SKILL.md
      report/SKILL.md
    eval/
      __init__.py
      logger.py               # trajectoires JSONL
      metrics.py              # solve-rate, FP-rate, steps, coût, overflow
      harness.py              # BenchAdapter (Protocol) + runner
      adapters/               # dvwa, juiceshop, xbow, stubs (cybench/nyu/bountybench)
      README.md
    training/
      export.py               # export SFT/KTO (TRL) depuis les trajectoires — AUCUN entraînement
      README.md               # format des jeux, règles de labels, split anti-fuite
  models/
    qwen3-27b.yaml
    qwen3-moe-a3b.yaml
  configs/burp_mcp.example.yaml  # (S3-1, FIGÉ v1.17 (2026-11-30)) exemple de config client Burp MCP (aucun secret possible)
  state/<target>/             # (gitignored) scope.json, *.jsonl, journal.md, raw/
                              # (S1b, FIGÉ v1.12) + campaign.jsonl, checkpoints.jsonl, campaign.json,
                              #   .campaign.lock, reports/<campaign_id>-<NN>.{md,json}
                              # (S1.5-1, FIGÉ v1.13) + .ledger.lock (verrou d'append des ledgers mémoire)
                              # (S3-2, FIGÉ v1.17 sous réserve v1.17.1) + burp/imports.jsonl (compteurs d'import, origines scrubées)
                              # (S4, FIGÉ v1.20 (2026-12-01)) + KILL (posé/levé par un humain seulement) ; AUCUN autre nouveau fichier
  state/.runner/              # (S4, FIGÉ v1.20, gitignoré ; créé SEULEMENT par `runner …` et `campaign resume --unattended`) runner.lock, runner.json, events.jsonl[.N], KILL, STOP, HALT,
                              #   meter.json/.lock, reqcap/<t>.json/.lock — jamais créé par les commandes attended
                              #   (v1.20.3) + state.lock (verrou voisin : runner.json + events.jsonl, runner ET `runner release`)
  configs/runner.example.yaml # (S4, FIGÉ v1.20 (2026-12-01)) exemple de config runner (aucun secret possible)
  packaging/systemd/          # (S4, FIGÉ v1.20 (2026-12-01), LIVRÉ S4-4 1160842) bughunter-runner.service + README (runbook) — jamais installé par les tests
  tests/                      # pytest (unit + golden-file parsers)
```

**Hypothèse (modifiable) :** layout `src/` + package `bughunter`. L'énoncé liste
`bughunter/cli.py` etc. ; je place le package sous `src/bughunter/` (bonne pratique
packaging Python, imports non ambigus). Les chemins logiques de l'énoncé sont
respectés à l'identique sous ce package.

---

## 2. Contrat de la **model card** (cœur du model-agnosticisme)

Un YAML par modèle. Seuls ce fichier + l'adaptateur de template changent entre
modèles. **Interdit** de coder en dur ailleurs : nom de modèle, template, fenêtre
de contexte, stop tokens, format de tool-call.

```yaml
# models/qwen3-27b.yaml
id: qwen3-27b-q4km            # identifiant unique (tague les trajectoires)
endpoint: http://localhost:8080/v1
api_key_env: BUGHUNTER_LLM_API_KEY   # nom de variable d'env (jamais la clé en clair)
model: null                   # nom modèle côté serveur si requis (sinon null)
context_window: 32768
max_output_tokens: 4096
kv_cache_budget_tokens: 24000 # plafond DUR appliqué par le harnais avant émission
tool_output_max_tokens: 1500  # plafond de résumé d'outil injecté en contexte
tokenizer: server             # hf | server — source du comptage (JAMAIS tiktoken/heuristique OpenAI)
hf_tokenizer_id: null         # ex: "Qwen/Qwen3-27B" quand tokenizer: hf
tokenize_endpoint: /tokenize  # chemin serveur (llama.cpp) quand tokenizer: server
chat_template: qwen3          # sélectionne src/bughunter/llm/templates/qwen3.py
tool_calling: prompted        # prompted | native
reasoning: hybrid             # hybrid (toggle think) | always | never
temperature: 0.2
top_p: 0.9
stop: ["<|im_end|>"]
request_timeout_s: 600        # prefill lent assumé (RX 7900 XTX / ROCm)
disable_thinking: false       # OPTIONNEL (défaut false) — true coupe le raisonnement à chaque requête
```

`models/qwen3-moe-a3b.yaml` : idem avec `id: qwen3-moe-a3b`, `chat_template: qwen3`,
`context_window`/budgets adaptés. **Critère d'acceptation :**
`bughunter hunt --model models/qwen3-moe-a3b.yaml ...` marche sans toucher au reste.

### `model_card.py` (interface)
```python
@dataclass(frozen=True)
class ModelCard:
    id: str
    endpoint: str
    api_key_env: str | None
    model: str | None
    context_window: int
    max_output_tokens: int
    kv_cache_budget_tokens: int
    tool_output_max_tokens: int
    tokenizer: Literal["hf", "server"]   # source du comptage de tokens
    hf_tokenizer_id: str | None          # requis si tokenizer == "hf"
    tokenize_endpoint: str               # chemin serveur si tokenizer == "server"
    chat_template: str
    tool_calling: Literal["prompted", "native"]
    reasoning: Literal["hybrid", "always", "never"]
    temperature: float
    top_p: float
    stop: list[str]
    request_timeout_s: int
    disable_thinking: bool = False       # OPTIONNEL ; true => ChatTemplate.thinking_off() à CHAQUE requête

def load_model_card(path: str | Path) -> ModelCard: ...   # valide, lève sur champ manquant
```

---

## 3. Abstraction LLM (`llm/`)

### `provider.py`
```python
@dataclass
class ChatMessage:
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    name: str | None = None
    tool_call_id: str | None = None

@dataclass
class CompletionRequest:
    messages: list[ChatMessage]
    max_tokens: int
    stop: list[str]
    temperature: float
    top_p: float
    tools: list[dict] | None = None     # chemin native uniquement
# complete() : si card.disable_thinking, (1) apply_thinking_directive(messages) ajoute la
# directive du template en FIN du system prompt, (2) thinking_request_fields(card) est
# fusionné au niveau racine du corps JSON (= extra_body). Sinon : requête inchangée.

@dataclass
class CompletionResult:
    text: str
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str
    tool_calls: list[dict] | None
    raw: dict                           # réponse brute (journalisée, jamais en contexte)

class Provider(Protocol):
    def complete(self, req: CompletionRequest) -> CompletionResult: ...

class OpenAICompatibleProvider:          # POST {endpoint}/chat/completions
    def __init__(self, card: ModelCard): ...
```
Un seul client HTTP vers un endpoint **OpenAI-compatible** (llama.cpp HIP / Ollama /
tout serveur compatible). `base_url` = `card.endpoint`, clé lue via `card.api_key_env`.

### `templates/`
`ChatTemplate` isole les spécificités d'une famille de modèles :
```python
class ChatTemplate(Protocol):
    name: str
    def system_preamble(self, reasoning: str) -> str: ...      # toggle thinking
    def thinking_off(self) -> ThinkingSwitch: ...              # (request_fields, system_directive) — vide si pas de thinking
    def wrap_tool_catalog(self, tools: list[ToolSpec]) -> str: ...  # mode prompted
    def parse_reasoning(self, text: str) -> tuple[str|None, str]: ...  # (think, visible) — retire TOUS les blocs
    def visible_segments(self, text: str) -> list[str]: ...           # tranches VERBATIM hors raisonnement
    def reasoning_violation(self, text: str) -> str | None: ...       # raison de non-exécution, ou None

@dataclass(frozen=True)
class ThinkingSwitch:
    request_fields: dict[str, Any] = field(default_factory=dict)  # fusionné à la racine du corps (qwen3: chat_template_kwargs.enable_thinking=false)
    system_directive: str | None = None    # soft-switch en fin de system prompt (qwen3: "/no_think")
```
`llm/thinking.py` : `thinking_enabled(card)` = flag EFFECTIF (off seulement si
`disable_thinking` ET switch non vide), `thinking_label(card)` -> `thinking=on|off`
(en-tête de run CLI), `thinking_request_fields(card)`, `apply_thinking_directive(msgs, card)`.

`reasoning_violation` signale un tour **non exécutable** : bloc ouvert jamais fermé
(tout ce qui suit l'ouvrant est du raisonnement), ou marqueur de fin isolé situé dans
une chaîne entre guillemets (indiscernable d'une donnée d'action). Le tour est alors
réparé, jamais exécuté.
`qwen3.py` (tokens `<|im_*|>`, balises `<think>`), `generic.py` (neutre). Le serveur
OpenAI-compatible applique son propre chat-template côté modèle ; l'adaptateur ici
gouverne **le toggle de raisonnement, le catalogue d'outils en mode `prompted`, et le
découpage think/visible** — jamais un token codé en dur hors de ces adaptateurs.

### `tool_protocol.py` (mode `prompted` par défaut)
Beaucoup de modèles locaux n'ont pas de native tool-calling fiable. Enveloppe JSON
stricte que le modèle doit émettre :
```json
{"thought": "…", "action": {"tool": "http_get", "args": {"url": "…"}}}
```
Action terminale : `{"action": {"tool": "final", "args": {…}}}`.
```python
@dataclass
class ToolCall: tool: str; args: dict; thought: str | None
@dataclass
class ParseOutcome: ok: bool; call: ToolCall | None; error: str | None

def strip_reasoning(text: str, template: ChatTemplate) -> str:
    # correctif n°2 : ISOLE puis RETIRE tout bloc de raisonnement (<think>…</think>
    # ou équivalent Qwen3 hybrid) AVANT l'extraction JSON. 27B et MoE diffèrent
    # selon le mode thinking ; on normalise ici. Le think retiré est loggué séparément.
    ...
def parse_tool_call(text: str, template: ChatTemplate) -> ParseOutcome: ...
    # 1. template.reasoning_violation -> refus ; 2. strip_reasoning ; 3. fence ```json /
    # 1er objet équilibré ; 4. le JSON extrait doit tenir dans UN SEUL segment visible
    # (template.visible_segments), sinon refus : le harnais n'exécute jamais une action
    # recousue à travers un bloc retiré ; 5. action.tool doit matcher [a-z_][a-z0-9_]{0,63}.
def canonical_action_json(call: ToolCall) -> str: ...  # SEULE forme admise en historique ReAct
def repair_prompt(error: str) -> str: ...             # re-prompt sur échec

MAX_REPAIR_ATTEMPTS = 2   # correctif n°2 : CAP dur. Au-delà -> échec propre loggué
                          # (RepairExhausted), jamais de boucle qui brûle le prefill.
```
Chemin `native` (optionnel) : passe `tools=[…]`, lit `tool_calls`. Sélectionné par
`card.tool_calling`.

### `budget.py` — comptage **lié au modèle** (correctif n°1)
**Interdit** : tiktoken ou toute heuristique de comptage « OpenAI ». La source du
comptage vient de la **model card** :
- `tokenizer: hf` → tokenizer HF du modèle (`hf_tokenizer_id`), comptage exact local.
- `tokenizer: server` → appel à l'endpoint `card.endpoint + card.tokenize_endpoint`
  (ex. llama.cpp `/tokenize`), qui renvoie le nombre de tokens du serveur lui-même.

```python
class TokenCounter(Protocol):
    source: Literal["hf", "server"]
    def count(self, text: str) -> int: ...

def make_counter(card: ModelCard, provider: Provider | None = None) -> TokenCounter:
    # tokenizer == "hf"  -> HfTokenCounter(card.hf_tokenizer_id)
    # tokenizer == "server" -> ServerTokenCounter(card.endpoint + card.tokenize_endpoint)
    # AUCUN fallback silencieux : si la source demandée est indisponible -> lève
    # TokenizerUnavailable (ne retombe jamais sur une heuristique générique).
    ...

class Budget:
    def __init__(self, card: ModelCard, counter: TokenCounter): ...
    def count_messages(self, messages) -> int: ...   # compte le prompt TEL QU'ÉMIS (apply_thinking_directive inclus)
    def fits(self, messages: list[ChatMessage], reserve_output: int) -> bool: ...
    def enforce(self, messages) -> None: ...   # lève BudgetExceeded avant overflow (pas de troncation silencieuse du sens)
```
Comme chaque sous-tâche reçoit un **contexte frais**, le budget garde surtout un seul
prompt assemblé. `kv_cache_budget_tokens` est le plafond dur, appliqué **sur ce
comptage-là**.

**Test requis (correctif n°1)** : un test vérifie que `make_counter` produit bien un
counter dont `source` correspond à `card.tokenizer`, et qu'une source indisponible
lève `TokenizerUnavailable` au lieu de retomber silencieusement sur une heuristique.

---

## 4. Orchestrateur & boucle ReAct (`orchestrator/`)

- `planner.py` : map-reduce sur la surface d'attaque. **Map** = pour chaque cible de
  la vue filtrée (ex. endpoints auth non testés IDOR), lancer une sous-tâche Hunter à
  contexte frais. **Reduce** = agréger hypothèses/findings dans les ledgers.
- `context.py` : `build_context(task)` assemble **AGENTS.md mince + la SKILL.md
  déclenchée + une slice d'état filtrée + la tâche**. On ne fait jamais grossir un
  contexte : on le **reconstruit**.
- `react.py` : boucle observe→think→act bornée (`max_steps`), chaque action passe par
  un outil (donc par `scope_guard`), chaque étape est journalisée (trajectoire).

```python
@dataclass
class Task: agent: str; skill: str; goal: str; state_slice: dict; max_steps: int = 6
@dataclass
class StepResult: step: int; action: ToolCall; observation: ToolResult | None; error: str | None; done: bool

def run_react(task: Task, *, card: ModelCard, provider: Provider, template: ChatTemplate,
              budget: Budget, guard: ScopeGuard, tools: dict[str, Tool], tool_specs: list[ToolSpec],
              ctx: RunCtx, logger: TrajectoryLogger, agents_md: str = "", skill_md: str = "",
              reasoning: str = "never") -> list[StepResult]: ...
```

---

## 5. `security/` — scope enforcé DANS LE CODE

Porté (réécrit en Python, **pas copié**) depuis `../bughunter-web` — voir Annexe A.

### `scope.py` — parsing/normalisation déterministes
```python
AssetFormat = Literal["URL","WILDCARD_DOMAIN","DOMAIN","SUBDOMAIN","HOSTNAME","IP","CIDR"]

@dataclass(frozen=True)
class ScopeAsset:
    original: str; normalized: str; fmt: AssetFormat; hostname: str | None; executable: bool

def normalize_fqdn(s: str) -> str: ...        # lower, strip '.', labels valides, rejette IP-as-FQDN, ≤253
def detect_scope_asset(value: str) -> ScopeAsset:  # rejette espaces/encodages ambigus/creds/query/fragment
    ...
def matches_host(host: str, rule: str) -> bool:    # '*.' = sous-domaines SEULEMENT, pas l'apex
    ...
```

### `policy.py` — `ExecutionPolicy`
```python
TestCategory = Literal["PASSIVE_RECON","DNS_LOOKUP","PORT_SCAN","ACTIVE_SCANNING",
                       "CRAWLING","FUZZING","BRUTE_FORCE","DENIAL_OF_SERVICE",
                       "AUTHENTICATED_TESTING","BROWSER"]

@dataclass
class TimeWindow: start_hhmm: str; end_hhmm: str; tz: str   # plages horaires autorisées

@dataclass
class ExecutionPolicy:
    required_user_agent: str
    required_headers: list[tuple[str, str]]
    requests_per_second: float            # défaut hérité: 5.0
    max_concurrency: int                  # défaut: 2
    forbidden_categories: list[TestCategory]
    time_windows: list[TimeWindow]        # vide = pas de restriction horaire
    url_exclusions: list[str]             # préfixes de path / '/*'
    host_exclusions: list[str]            # règles host (deny gagne toujours)
```

### `scope_guard.py` — point de passage OBLIGÉ
```python
@dataclass
class Decision:
    allow: bool
    reason: Literal["ALLOW","OUT_OF_SCOPE","EXCLUDED","DENY_CATEGORY","RATE_LIMITED",
                    "OUTSIDE_TIME_WINDOW","UNSAFE_ACTION","BAD_URL",
                    "REDIRECT_OUT_OF_SCOPE","CALLBACK_NOT_ALLOWED"]
    detail: str = ""

class ScopeGuard:
    def __init__(self, assets: list[ScopeAsset], policy: ExecutionPolicy,
                 clock: Callable[[], float] | None = None,   # None -> time.time
                 limiter: "RateLimiter" | None = None,
                 callback_allowlist: list[ScopeAsset] | None = None): ...  # axe 2 (SSRF/OOB)
    def check_host(self, host: str) -> Decision: ...
    def check_url(self, url: str, category: TestCategory, *, mutating: bool=False) -> Decision: ...
    def check_redirect(self, location: str, base_url: str, category: TestCategory,
                       *, mutating: bool=False) -> Decision: ...  # axe 1: valide un Location avant tout suivi
    def check_callback(self, url_or_host: str) -> Decision: ...  # axe 2: hôte de callback/collaborator
    def identify(self, headers: dict[str,str]) -> dict[str,str]:  # force UA + headers d'identification
        ...
```

### Deux axes de scope DISTINCTS (correctif n°3)

**Axe 1 — requêtes sortantes de bughunter** (`check_url` / `check_host`) :
- Allow ssi un asset couvre l'hôte/URL **et** aucune exclusion ne gagne **et** la
  catégorie n'est pas interdite **et** dans une plage horaire **et** le rate-limit
  passe **et** (si `mutating=False`) l'URL n'est pas « action-shaped » (`is_safe_read_url`).
- **No-follow-redirect par défaut** : `tools/http.py` ne suit JAMAIS un 3xx
  automatiquement. Un `Location` est renvoyé dans `facts`; le suivre exige un nouvel
  appel qui **repasse par `check_url`**. Un 302 vers un host hors-scope ⇒
  `REDIRECT_OUT_OF_SCOPE`, jamais suivi.
- **Rate-limit local** (pas de Redis) : `RateLimiter` fenêtre glissante en mémoire +
  verrou fichier `state/<target>/.ratelimit` pour la cohérence inter-process. (On
  réimplémente l'idée INCR+TTL de `rateLimit.ts` sans serveur.)

**Axe 2 — hôtes de callback/collaborator des payloads** (`check_callback`) :
- Pour SSRF / OOB / callbacks, l'hôte visé par le **payload** n'est PAS une cible du
  scope : il passe par une **allowlist DÉDIÉE** (`callback_allowlist`, hôtes OAST que
  l'utilisateur contrôle), totalement distincte du scope des cibles. Un callback hors
  de cette allowlist ⇒ `CALLBACK_NOT_ALLOWED`. Les skills SSRF/OOB référencent
  explicitement ce contrôle, jamais `check_url`.

`tools/http.py` **refuse d'émettre** sans `Decision.allow`. Aucun autre chemin réseau
n'existe → le LLM ne peut structurellement pas sortir du scope, ni sur l'axe 1, ni
sur l'axe 2.
**(S3, FIGÉ v1.17 (2026-11-30))** Exception unique : le canal de CONTRÔLE du client Burp MCP vers
un serveur MCP **local** configuré (boucle locale littérale) — il ne transporte aucune requête
vers la cible (opérations de lecture allowlistées seulement) et n'est exposé à aucun agent ;
tout ce qu'il ramène passe par `covers_url` avant usage (§S3.1, §S3.5).
**(S4, FIGÉ v1.20 (2026-12-01), §S4.4)** Arrêts (kill-switch, demande d'arrêt, plafond
horaire) : raisons `KILL_SWITCH`/`STOP_REQUESTED`/`HOURLY_CAP` contrôlées par `check_url`/
`check_redirect` (kill EN TÊTE, plafond horaire EN DERNIER) ; `HttpClient` lève alors
`Halt(BaseException)` au lieu de `ScopeViolation`. Ils ne touchent JAMAIS `covers_url`,
`check_host` ni l'admission (appartenance ≠ autorisation d'émettre). Les plages horaires gagnent
une source (`scope.json` → `time_windows`, aujourd'hui inexistante) ; fuseau inconnu = erreur,
plus aucun repli UTC silencieux. Notifications du runner =
nouveau canal SORTANT hors cible (URL épinglée, ids seulement), jamais exposé aux agents.

---

## 6. `tools/` — wrappers + parseurs déterministes

Contrat uniforme :
```python
@dataclass
class ToolResult:
    tool: str
    summary: str            # ≤ card.tool_output_max_tokens, déjà scrubbé
    facts: dict             # structuré, exploitable par les vues/ledgers
    raw_ref: str            # chemin du brut sur disque (state/<target>/raw/…)
    truncated: bool

class Tool(Protocol):
    name: str
    category: TestCategory
    def run(self, args: dict, guard: ScopeGuard, ctx: "RunCtx") -> ToolResult: ...
```
- **Aucune sortie brute n'entre en contexte.** Le brut va sur disque ; un parseur
  déterministe produit `summary`+`facts` sous le plafond. Le brut n'est relu que sur
  demande ciblée (outil `fetch_raw(raw_ref, selector)`).
- `safety.py` : port Python de `observationSafety.ts` —
  `is_safe_read_url`, `safe_observation_url`, `redact_observation_text`, plus
  `redact_args(args) -> dict`. Toute observation est scrubbée
  (bearer/Basic/Digest/JWT/cookies/api-keys/mots de passe/clés AWS/`curl -u`)
  **avant** d'entrer en contexte ou sur disque de trajectoire. Une clé est sensible si
  l'un de ses **composants** l'est (`X-Auth-Token`, `client_secret`, `apiKey`…).
- Trajectoire : `action.args` passe par `redact_args`. **Tout** texte renvoyé au modèle
  ou écrit en trajectoire (sortie d'outil, refus de scope, erreurs, échecs de parsing)
  passe par une porte unique `react._observation` : scrub PUIS plafond
  `tool_output_max_tokens` (compteur lié au modèle). Les messages d'exception sont
  réduits au type + un extrait court (ils peuvent citer des octets bruts de la cible).
  L'outil, lui, s'exécute avec les vrais args.
- Historique ReAct : uniquement `canonical_action_json(call)` + l'observation scrubbée ;
  jamais le texte brut ni le raisonnement ; après réparation, l'action **corrigée**.
  Le tour de réparation ne renvoie au modèle que la partie visible de sa sortie et
  doit tenir dans le budget **avec** la réserve de sortie.
- Posture par défaut **read-only** ; une requête mutante exige `mutating=True` validé
  par la skill + la policy.

---

## 7. Mémoire (`memory/`) — externe, jamais rechargée en entier

Ledgers **append-only JSONL** dans `state/<target>/`. **Durabilité (v1.13, S1.5-1)** : schémas
inchangés ; dernière ligne déchirée tolérée et réparée sous `.ledger.lock`, fsync par append,
réécritures atomiques — cf. « Incrément S1.5 » §S1.5.1.

### `endpoints.jsonl`
```json
{"id":"ep_01H…","ts":"…","method":"GET","url":"https://…","host":"…","path":"/api/orders/{id}",
 "params":[{"name":"id","in":"path"}],"auth":true,"source":"crawl","status":200,
 "content_type":"application/json","tested_for":["idor"],"notes":""}
```

### `hypotheses.jsonl`
```json
{"id":"hy_…","ts":"…","endpoint_id":"ep_…","family":"idor","wstg":["WSTG-ATHZ-04"],
 "state":"open|confirmed|rejected","rationale":"…","reject_reason":null,
 "skill":"idor","agent":"hunter","model_id":"qwen3-27b-q4km"}
```

### `findings.jsonl`
```json
{"id":"fd_…","ts":"…","hypothesis_id":"hy_…","title":"IDOR …","severity":"HIGH",
 "cwe":["CWE-639"],"wstg":["WSTG-ATHZ-04"],
 "repro_steps":["…"],
 "evidence":{"request_ref":"raw/…","response_ref":"raw/…","diff":"…","captured":true},
 "validator":{"verdict":"CONFIRMED","independent":true,"model_id":"…","evidence_ref":"raw/…"},
 "status":"validated|draft|retracted"}
```

### `journal.md`
Narratif append-only. `compaction.py` le réduit périodiquement en **état compact**
(`state_compact.md`) ; l'orchestrateur ne lit que le résumé.

### Vues filtrées (`views.py`)
Un **script déterministe** (jamais le LLM) génère la vue avant chaque chasse, ex.
`endpoints_untested(family="idor", auth=True)` → liste de cibles pour le map-reduce.

---

## 8. Skills — format imposé + disclosure progressive

### `_manifest.json`
```json
[{"name":"idor","description":"…","triggers":["authz","object id","/orders/{id}"],
  "wstg":["WSTG-ATHZ-04"],"budget_tokens":2800,"path":"vuln/idor/SKILL.md"}]
```
Toujours chargés : `name`+`description`+`triggers`. Le **corps** d'une SKILL.md n'est
injecté qu'au déclenchement.

### `SKILL.md` (frontmatter + corps, ≤ ~3K tokens)
Frontmatter : `name, description, triggers[], wstg[], budget_tokens, version`.
Corps : **Objectif / Préconditions / Méthode pas-à-pas / Signal POSITIF / Faux
positifs à EXCLURE / Critère de sortie (écriture ledger) / Pour aller plus loin**.
Critères binaires et vérifiables. Mappe les IDs WSTG, ne recopie pas le WSTG.

### `AGENTS.md` (runtime, mince)
Règles d'engagement + schéma `finding` + table de sélection de skill (trigger→skill).
Pas de méthodologie (elle est dans les SKILL.md).

---

## 9. Anti-hallucination & Validator

- Règle dure : **pas d'evidence brute capturée ⇒ pas de finding** (`evidence.captured`
  doit être `true`, pointant un brut sur disque).
- Le **Validator** reçoit un **contexte frais** contenant uniquement : la *claim*
  (endpoint, famille, signal attendu) + la section `validate/SKILL.md`. **Il ne voit
  jamais le raisonnement du Hunter.** Il re-exécute le test déterministe, capture sa
  propre evidence, et émet `verdict ∈ {CONFIRMED, REJECTED, INCONCLUSIVE}`.
- Un finding ne persiste `status:"validated"` que si `validator.independent==true` et
  `validator.evidence_ref` existe.

---

## 10. Évaluation (`eval/`) — 100% model-agnostique

- **Trajectoires** (`logger.py`) dès la 1re boucle, schéma :
  `{run_id, step, ts, agent, model_id, state_slice_ref, action{tool,args},
  observation_summary, observation_raw_ref, result, tokens{prompt,completion},
  latency_ms, outcome}`. Taggé `model_id` (base debug + futur fine-tune).
  **(v1.18.1, S2.5-1, §H.1 ; LIVRÉ 867552a, dérive §H.8)** chaque append sous `flock(LOCK_EX)`
  du fichier lui-même (aucun nouveau fichier), descripteur `"ab"` non tamponné, fsync par append ;
  queue déchirée réparée (`durable.repair_tail`) avant chaque append ;
  **(S2.5-2, §H.2 ; LIVRÉ d0f8f33)** nouvelle valeur d'`outcome`/`result` `partial_refused`
  (schéma inchangé).
- **Harnais** (`harness.py`) : `BenchAdapter` Protocol. Adaptateurs : DVWA + Juice
  Shop (smoke), **XBOW 104 local** (métrique principale, version NETTOYÉE sans
  indices, hold-out privé), stubs Cybench / NYU CTF / BountyBench. Contenu des
  challenges **jamais commité** ; chemin/URL configurable, dans le scope.
- **Métriques** (`metrics.py`) : solve-rate, steps-to-solution, **taux de faux
  positifs**, coût (tokens + temps réel), taux d'overflow de contexte. Succès =
  **capture effective de la preuve** (flag/diff), jamais déduction.
- **Export SFT/KTO** (`training/export.py`, `bughunter export-dataset`) : jeux prêts
  pour TRL depuis les trajectoires réelles, labels déterministes (succès validé / échec,
  sur-affirmation), format documenté dans `training/README.md` et l'incrément « Training »
  ci-dessous. **Aucun entraînement de poids lancé ici.**

---

## 11. CLI (`cli.py`)

```
bughunter recon    --target <t> --model <card.yaml> [--scope scope.json]
bughunter hunt     --target <t> --model <card.yaml> [--family idor,…] [--max-steps N]
bughunter validate --target <t> --model <card.yaml> [--finding <id>]
bughunter report   --target <t> [--format md|json] [--sort severity]
bughunter bench    --model <card.yaml> --suite dvwa|juiceshop|xbow [--n K]
bughunter export-dataset --target <t> --format sft|kto [--model <model_id|card.yaml>]
                   [--out <dir>] [--expectations <file.json>] [--split run|target]
                   [--heldout-fraction F] [--strict-labels]
```
`--target` résout `state/<target>/`. `--model` est le **seul** levier pour changer de
modèle (27B dense ↔ MoE).

**(S1b, FIGÉ v1.12)** `bughunter [--model <card>] campaign run|resume|status|review|approve|reject|
requeue|discard|report <target> …` — surface complète, codes de sortie : « Incrément S1 » §S1.12.
**(S2, FIGÉ v1.15 (2026-11-30), LIVRÉ v1.15.1 — S2-2 03cf971, S2-3 9a6fed6 ; §S2.3, §S2.11)** flags globaux optionnels `--routing
<routing.yaml>` et `--model-surface|--model-hunt|--model-validate <card>` (les flags priment) ; `campaign resume … --reroute`. Absents ⇒
`--model` reste le seul levier, comportement octet pour octet identique (I29).
**(S2.5, FIGÉ v1.18 (2026-11-30), LIVRÉ v1.18.2 — S2.5-2 d0f8f33, S2.5-3 8bbca15 ; §H, dérive §H.8)** aucune commande ni flag nouveau ; `campaign status`
(texte et `--json`, clé `partial_refused`) et `campaign review` affichent la raison
`PARTIAL_REFUSED` ; le remède d'un `campaign.json` illisible propose un nom de sauvegarde LIBRE.
**(S3, FIGÉ v1.17 (2026-11-30), EN PAUSE — S3-0/S3-1 commités, v1.17.1 en attente — §S3.7 ; `burp doctor` = S3-1, `burp import` et `--burp` = S3-3/S3-4 sous réserve v1.17.1)** `bughunter burp doctor [--burp-config <f>]
[--item-shape]`, `bughunter burp import <target> [--burp-config <f>]`, `campaign run … --burp
[--burp-config <f>]` ; flags locaux aux sous-commandes (refusés ailleurs, exit 2) ; absents ⇒
comportement octet pour octet identique (I46).
**(S4, FIGÉ v1.20 (2026-12-01), LIVRÉ S4-1/S4-3, §S4.4.10)** `bughunter runner run|status|review|stop|release|kill|
unkill` et `campaign resume … --unattended --runner-config <f>` ; codes moteur 14–17.

---

## 12. Workflow Agent Team ↔ ROADMAP

| Phase | Livrable | Agents BUILD moteurs | Revue |
|---|---|---|---|
| **P0** Fondations | squelette CLI, `llm/*` + 2 model cards, `scope_guard`+`policy`, `budget`, `tool_protocol`, logger trajectoires, 1 wrapper outil parsé, boucle ReAct minimale contre endpoint local ; tests unitaires scope_guard+budget | core-engineer, tooling-engineer, eval-engineer | reviewer |
| **P1** Verticale IDOR | `AGENTS.md` + `recon/SKILL.md` + `idor/SKILL.md` + agents recon/hunter + ledgers + vues ; IDOR bout-en-bout sur Juice Shop, finding avec evidence | skill-author, core-engineer, tooling-engineer | reviewer |
| **P2** Validator + couverture | Validator indépendant + SSRF/XSS/auth-bypass ; harnais XBOW local + baseline chiffrée | core-engineer, skill-author, eval-engineer | reviewer |
| **P3** Durcissement | compaction mémoire, business-logic, rapport final triable, doc multi-modèles (27B vs MoE), métriques comparées | tous | reviewer |
| **S1a** Refacto per-item (FIGÉ v1.12 ; commits S1a-1/2/3) | `*_one` per-item + `FactsDigest`/`HuntOutcome`/`ValidateOutcome` ; `run_hunt*`/`run_validate*` = boucles minces ; `orchestrator/verticals.py` (déplacement pur depuis `cli.py`, alias conservés) ; golden de câblage IDOR seul (S1a-1) + tests d'entrée per-item (S1a-2) ; autres familles = tests existants inchangés | core-engineer, eval-engineer | reviewer (équivalence octet pour octet) |
| **S1b-1** Noyau campagne (FIGÉ v1.12) | `campaign/{model,transitions,feedback,admission,store}.py` + tests unitaires | core-engineer, tooling-engineer, eval-engineer | reviewer (I1, I2, I7, I8, I10, I14, I15) |
| **S1b-2** Moteur + HITL + rapport (FIGÉ v1.12) | `campaign/{engine,checkpoints,report}.py` + tests moteur hermétiques | core-engineer, eval-engineer | reviewer (I3–I6, I9, I13 rapport, I16, I17) |
| **S1b-3** CLI + e2e (FIGÉ v1.12) | sous-commandes `campaign …`, test e2e hermétique, README + annexe SHAKEDOWN | tooling-engineer, eval-engineer | reviewer (I11, I13 parseur, I18, codes de sortie) |
| **S1.5** Durcissement (FIGÉ v1.13, LIVRÉ : 55da7a4, 8b472fa, 9c5b72c, f245bcc..e257108) | S1.5-1 ledgers tolérants à la queue déchirée + fsync + écritures atomiques (`memory/durable.py`) ; S1.5-2 `Lead.key` v2 avec origine, version gelée par campagne ; S1.5-3 `max_steps` sur les sous-tâches + raison `STEP_BUDGET` ; S1.5-4a..d tests d'équivalence par famille | core-engineer, tooling-engineer, eval-engineer | reviewer (I20–I28, golden S1a intact) |
| **S2** Routing phase→card (FIGÉ v1.15 (2026-11-30), LIVRÉ : 47712ff, f823d3a, 03cf971, 9a6fed6, 1b37942, c723009, 9526a8d, f2049a5 ; §S2, dérive §S2.11) | S2-0 golden mono-card ; S2-1 `llm/routing.py` ; S2-2 CLI standalone ; S2-3 gel par campagne + historique des cards ; S2-4 tokens par card ; S2-5 plafond `--max-steps` ; S2-6 raison `SCOPE_REFUSED` ; sans config = identique | core-engineer, tooling-engineer, eval-engineer | reviewer (I29–I39) |
| **S2.5** Durcissement post-S3-1 (FIGÉ v1.18 (2026-11-30), LIVRÉ : 867552a, d0f8f33, 8bbca15 (+ a824ce6 test) ; §H, dérive §H.8) | S2.5-1 logger de trajectoires : `flock` du fichier lui-même par append (aucun nouveau fichier, v1.18.1) + réparation de queue avant chaque append + fsync ; S2.5-2 `HttpClient.sent_count`, outcome `partial_refused`, raison `PARTIAL_REFUSED` (lignes 5/8, `LEGAL_EDGES` 22), hint `CAUSE_HINTS["PARTIAL_REFUSED"]`, affichage, export Training ; S2.5-3 remède à nom `.bak[.N]` libre | core-engineer, tooling-engineer, eval-engineer | reviewer (I51–I58 ; 4 exceptions nominatives §H.6) |
| **S3** Burp MCP lecture seule (FIGÉ v1.17 (2026-11-30), EN PAUSE : S3-0 d1e384d, S3-1 275fcbf commités ; v1.17.1 en attente de `burp doctor --item-shape` (aucun Burp disponible) ; décisions §S3.11) | S3-0 golden sans Burp ; S3-1 client + allowlist + `burp doctor` ; **point d'arrêt Q8 ⇒ v1.17.1** ; S3-2 ingestion scope-gardée ; S3-3 `burp import` ; S3-4 `campaign run --burp` (FIGÉ v1.17, sous réserve du gel du format v1.17.1) ; aucun envoi via Burp (S3b retiré) | tooling-engineer, core-engineer, eval-engineer | reviewer (I40–I50) |
| **S4** 24/7 VPS (S4-0..S4-4 FIGÉS v1.20 (2026-12-01), LIVRÉS : 909baff, 1b5fd9d, 7698949, be7168a, 1160842 (+ docs 6a6ea12, 05d273f, 896dde9, e6dbebb) ; dérive §S4.11–§S4.15 ; S4-5..S4-8 PROPOSÉS ; « Incrément S4 », décisions §S4.10) | S4-0 golden pré-S4 + matrice « rien écrit » ; S4-1 kill-switch/arrêt (`Halt`) sur HTTP, LLM, recon, dispatch ; S4-2 `--unattended` + plafond horaire + budget global + fenêtres ; S4-3 runner + file asynchrone + notifications log + journal ; S4-4 unit systemd + runbook ; tranche 2 (PROPOSÉE) : S4-5 webhook, S4-6 journal par requête, S4-7 durcissement égression + e-mail, S4-8 gating par item (optionnelle) | core-engineer, tooling-engineer, eval-engineer | reviewer (I59–I76) |

Fin de phase : `reviewer` valide → commit(s) conventionnel(s), un par unité cohérente.
*(v1.25.2)* Processus : aucun agent n'utilise de motif large (`pkill -f`, `killall`) ; il ne termine que
les PID qu'il a lancés (§S4.18.10.D).

---

## 13. Hypothèses prises (défauts raisonnables — modifiables)

1. **Langage** : Python ≥ 3.11. Outils : `uv` (fallback `pip`), `ruff`, `mypy`,
   `pytest`. Typage strict.
2. **Layout** `src/bughunter/` (paths logiques de l'énoncé respectés dessous).
3. **Endpoint LLM** : OpenAI-compatible `/chat/completions` par défaut (llama.cpp HIP
   / Ollama). Mode `prompted` tool-calling par défaut (plus fiable en local), `native`
   optionnel via la model card.
4. **Rate-limit & plages horaires** : locaux (mémoire + verrou fichier), **pas de
   Redis** (contrainte « zéro DB serveur »). Défauts hérités : 5 req/s, concurrency 2.
5. **Comptage tokens (correctif n°1)** : source liée à la model card — tokenizer HF
   (`tokenizer: hf`) ou endpoint serveur `/tokenize` (`tokenizer: server`). **Aucune
   heuristique de secours** : source indisponible ⇒ `TokenizerUnavailable` (jamais un
   fallback silencieux). `kv_cache_budget_tokens` = plafond dur sur ce comptage.
6. **Datasets de bench** (XBOW/DVWA/Juice Shop) : fournis/placés par l'utilisateur,
   lus depuis un chemin/URL configurable, **jamais commités**.
7. **git** : `git init` au tout début de P0 (dépôt absent actuellement).
8. **Secrets & evidence (correctif n°4)** : `.gitignore` couvre `state/` (les
   `findings.jsonl` contiennent de l'evidence HTTP brute — tokens de session, PII de
   comptes de test), `.env`, et les datasets de bench. Clé LLM / user-agent / hunter
   username via `.env` (gitignored) ; `.env.example` documente les variables.

**Hypothèses S1 (proposées v1.11, FIGÉES v1.12 — cf. « Questions S1 — TRANCHÉES »)**

9. **File de travail séparée** (`campaign.jsonl`) ; ledgers §7 **inchangés** — rétro-compat totale,
   les ledgers restent la vérité des preuves, la file n'est qu'un état de pilotage.
10. **Kinds `asset|endpoint`, pas de kind `finding`** — l'id de `Finding` change à chaque re-chasse
    (nouveau draft) ; l'unité qui porte `feedback`/`attempts` est le *lead* (endpoint × famille),
    qui référence le draft courant via `finding_id`.
11. **Statut terminal supplémentaire `done`** (asset dont la recon est faite) — aucun des 6 statuts
    cibles n'a ce sens pour un actif ; `done` est interdit aux items `endpoint`.
12. **Épuisement différencié** : négatifs cohérents ⇒ `discarded` (`EXHAUSTED_NEGATIVE`) ; désaccord
    hunter/validator ou « non sondé » ⇒ `needs_human` — n'inonde pas l'humain de vrais négatifs.
13. **`attempts` = nombre d'essais en échec ; épuisé ssi `attempts >= max_attempts` ; défaut 2**
    (1 reformulation) — coût LLM local ; les probes actuelles sont largement déterministes.
14. **`approved_by` obligatoire pour toute recon/chasse** (`ck_…`|`human`|`scope`|`auto:no-gate`|
    `import`) — un seul invariant vérifiable quelle que soit la config des gates.
15. **Gates = fichiers + CLI, jamais stdin** ; `approve` exige une sélection explicite
    (`--all|--only|--reject`) — pas d'approbation implicite d'un lot.
16. **`before_hunt` forcé si `--enable-mutation` ou `--enable-second-order`** (v1.12.2 pour le
    second) — aucune requête qui écrit l'état serveur (csrf, setter sqli second-ordre) sans
    décision humaine sur le lot.
17. **Config gelée à `campaign run`** ; `resume` avec des flags différents ⇒ refus (exit 2) — pas
    d'escalade en cours de campagne, même humaine (nouvelle campagne `--new`).
18. **`max_iterations` cumulatif sur la vie de la campagne** (persisté, incrémenté AVANT dispatch) ;
    prolongation uniquement par `resume --extend N` (décision humaine).
19. **Validator « non sondé » en campagne : draft conservé** (`persist_unprobed=False`) au lieu de
    `retracted` — le mode CLI historique garde son comportement (REJECTED + retracted).
20. **Feedback = dérivé déterministe d'une whitelist de facts** (scalaires courts) + phrase fixe,
    jamais du texte LLM ; injecté dans la slice du HUNTER seulement ; aucune signature `validate_*`
    n'accepte de feedback (indépendance structurelle).
21. **Recon d'un actif = `run_recon_pipeline` sur une sous-`Scope` mono-actif avec le guard
    COMPLET** — aucune modification de `recon_pipeline.py`, une seule autorité de scope.
22. **Verrou `flock` POSIX** (`.campaign.lock`) ; plateforme sans `fcntl` ⇒ `campaign` refusé (exit 2).
23. **Rapport sous `state/<t>/reports/`** (gitignoré) ; aucune commande ni code de soumission.
24. **Une seule campagne active par target** ; `run --new` abandonne explicitement la précédente.
25. **Hook de routing dès S1** : `CampaignEnv.deps_for(phase)` renvoie la même `RuntimeDeps` en S1,
    S2 devient un ajout pur.

**Défauts DÉCIDÉS v1.12** (décisions utilisateur, ou défaut recommandé adopté quand la question
n'a pas été tranchée — révisables seulement par une nouvelle version du PLAN)

26. **Gates par défaut = `{after_recon, before_hunt, before_report}`** (décision utilisateur), pour
    toute scope. `after_recon` ne s'ouvre que s'il existe des actifs DÉCOUVERTS non approuvés (rien
    à décider sinon ; `before_hunt` suit alors immédiatement la recon).
27. **Bornes** `max_attempts=2`, `max_iterations=200`, `max_items=500` ; un négatif propre est
    re-chassé **une** fois (2 essais) puis `discarded` (défaut adopté).
28. **Approbation par item**, sélection explicite obligatoire `--all|--only|--reject` (défaut adopté).
29. **`--gates none` autorisé seulement sans `--enable-mutation` ni `--enable-second-order`**
    (refus exit 2 sinon) ; toute config avec l'un d'eux garde au moins `before_hunt` (défaut
    adopté ; second-ordre ajouté v1.12.2).
30. **MCP `campaign_status` différé** (roadmap, hors S1) ; **routing = S2 plus tard, Burp = S3 plus
    tard** (décision utilisateur).
31. **Git : commits directs sur `main`** (décision utilisateur), un commit conventionnel par unité
    S1a-1…S1b-3, chacun vert seul (`./scripts/check.sh`), jamais de force-push ; l'utilisateur
    commite. **Pas de paragraphe « Feedback » dans `AGENTS.md`** : il modifierait tous les prompts
    existants (et le rendu des exports Training) ; la consigne voyage dans chaque entrée de feedback
    (`hint:`), absente quand il n'y a pas de feedback.

**Précisions DÉCIDÉES v1.12.2** (issues de l'implémentation S1b-1, acceptées comme contrat)

32. **Le `hint:` fixe n'est jamais tronqué** ; seule la section `k=v` est raccourcie (paires
    entières retirées par la fin, marqueur `…`) — la consigne est la partie utile au hunter, une
    paire coupée serait un fait faux ; hint trop long = erreur de programmation testée. Le hint
    `VALIDATE_UNPROBED` reste dans `HINTS` mais est inerte (ligne 8 sans feedback).
33. **`enable_second_order` ≡ `enable_mutation` pour les gates** — le setter second-ordre écrit
    l'état serveur, exactement le risque que hyp. 16 couvre.
34. **Toute écriture du store exige le verrou** (`RuntimeError` sinon), `campaign report` inclus —
    l'invariant I10 devient structurel (impossible d'écrire sans verrou), pas une discipline
    d'appelant.
35. **Store défensif** : `put(create=False)` refuse mises à jour périmées et changements
    d'identité ; checkpoint décidé final, un seul `pending`, `gate`/`item_ids` immuables — le JSONL
    append-only ne peut pas être corrompu par une copie obsolète ni réécrire une décision humaine.
36. **Table de transitions stricte** : tout argument inattendu ⇒ `IllegalTransition` ; effets de
    ligne conservés à l'épuisement ; `RECON_FAILED` à feedback optionnel ; import `confirmed` =
    prédicat `is_confirmable` complet — fail-closed, un appel mal formé ne passe jamais en silence.
37. **Admission stricte** : `approved_by` dérivé des gates gelés et vérifié (`ValueError`, rien
    d'écrit) ; scope AVANT dédoublonnage ; doublon sans effet ; tout refus tracé ; cibles vides/`str`
    nue ⇒ `BAD_URL` ; clé d'actif recon sans port par défaut ; ajouts publics (§S1.4) contractuels —
    une seule source de vérité pour l'approbation ; écart `:443` noté en suivi (§S1.15). Côté
    moteur (S1b-2), un `ValueError` d'admission est une erreur de programmation : propagé, jamais
    converti en `RECON_FAILED` ni en `state="error"`.

**Précisions DÉCIDÉES v1.12.3** (BLOCK reviewer S1b-1)

38. **Hôte nu seulement via un actif NON-URL** (`a.fmt != "URL" and asset_allows_host(a, h)`, en
    plus de `check_host`) — un actif URL est une autorisation d'ORIGINE + préfixe, pas d'hôte ;
    l'élargir à l'hôte nu ferait reconnaître des chemins hors programme. IP nu droppé (fail closed).
39. **`put(create=False)` validé contre `LEGAL_EDGES`** (+ `attempts`/`feedback`/`finding_id`/
    `approved_by` cohérents avec la ligne) — la table §S1.6 devient vérifiable au niveau du
    stockage, pas seulement dans `transition()` ; une écriture forgée ou rejouée ne peut pas
    contourner la machine d'états ni l'épuisement. Complète hyp. 35.
40. **Validation à toutes les frontières** (`save_meta` ⇒ `validate_config`, `from_record` strict
    sur les clés de config, `WorkItem`/`Checkpoint` auto-validés, whitelist §S1.2 rejouée par
    `derive_feedback`, `max_attempts ≤ 10`, dropped dédoublonnés) — les fichiers `state/` sont
    éditables à la main : rien n'est cru sur parole ; la borne 10 garde le coût LLM et le préfixe de
    feedback bornés.
41. **Approbation explicite avant tout rejeu mutant** (VALIDATE `mutating` exige `approved_by` ;
    `decide` n'approuve qu'avec `ck_…` ; import `confirmed` seulement via `initial_lead_status` ;
    rapport = `is_confirmable` complet ; draft lié à (endpoint, famille)) — étend hyp. 16/33 à la
    phase validate, qui rejoue la requête mutante.

**Précisions DÉCIDÉES v1.12.4** (alignement final S1b-1 après rework)

42. **IPv6 ⇒ `BAD_URL` tant que la clé ne fait pas l'aller-retour** (remplace la règle
    « crochets » de v1.12.3) — une clé qui ne redonne pas le même `host:port` pourrait désigner
    un autre hôte que celui contrôlé ; fail closed, support en suivi.
43. **Scrub du feedback limité à la section `k=v`** (préfixe et hint sont du texte fixe ; le
    re-scrub de `push_feedback` préserve le préfixe) — le scrubber prenait `csrf:` pour une clé de
    jeton ; scrubber du texte constant n'apporte aucune sûreté et détruisait l'information.
44. **`check_successor` pur dans `transitions.py`, `is_valid_approver` dans `model.py`** — la
    règle §S1.5(b) vit à côté de la table qu'elle protège et se teste sans I/O ; le modèle valide
    ses propres champs sans importer `transitions.py` (pas de cycle). `MAX_ATTEMPTS_CAP = 10`
    nommé publiquement (I5 et la marge §S1.7 en dépendent).
45. **`MAX_ATTEMPTS_CAP = 10` — décision coordinateur** (borne de sûreté) : l'utilisateur a
    accepté le défaut `max_attempts=2` (hyp. 27) sans fixer de borne haute ; la borne 10 garde
    coût LLM, convergence (I4/I5) et préfixe de feedback (§S1.7) bornés. Révisable par
    l'utilisateur (nouvelle version du PLAN).

**Précisions DÉCIDÉES v1.12.5** (réconciliation S1b-2)

46. **Première approbation permise aussi sur `to_validate`, pour toute verticale** — nécessaire à
    I19 (rejeu mutant approuvé au `before_hunt`) ; le store ne connaît pas `mutating` et une
    approbation ne fait qu'ajouter du gating, donc l'autoriser partout ne relâche rien.
47. **Robustesse fail-closed du moteur** : ligne finale déchirée réparée sous verrou (corruption
    au milieu ⇒ erreur), `max_iterations` contrôlé au dispatch, Ctrl-C ⇒ `paused`/130, pending au
    démarrage ⇒ aucune écriture, incohérence outcome/item ou finding non draft ⇒ `EXIT_ERROR`,
    campagne abandonnée ou meta/target incohérents refusés, `new_campaign` n'écrase rien — l'état
    reste toujours reprenable et jamais silencieusement faux.
48. **`decide` écrit le checkpoint décidé AVANT les items** (après calcul complet) — la décision
    humaine est la donnée la plus coûteuse à reperdre ; un crash entre les deux est rattrapable,
    l'inverse (items approuvés sans décision tracée) violerait l'audit. Notes moteur sur un logger
    (pas de champ dans `CampaignResult`, signature figée inchangée).

**Précisions DÉCIDÉES v1.12.6**

49. **Une première approbation n'existe que adossée à un checkpoint `decided` qui la liste** —
    l'approbation est LA décision humaine du système ; la rendre vérifiable au store (et non
    seulement dans `decide`) empêche toute écriture d'approbation sans trace d'audit ; les autres
    approbateurs sont structurels (création, ligne 10) et ne passent jamais par une mise à jour.
50. **Une lecture par opération dans le store** — les lecteurs sans verrou (`status`/`review`)
    sont concurrents d'un `run` ; détecter la queue sur d'autres octets que ceux parsés créerait
    des faux positifs de corruption.

**Précisions DÉCIDÉES v1.12.7** (clôture S1, surface CLI implémentée)

51. **`resume` accepte des flags de config égaux aux valeurs gelées** (masqués dans l'aide) — on
    peut relancer la même ligne de commande que `run` sans erreur ; seule une DIFFÉRENCE est une
    tentative d'escalade (exit 2). Hyp. 17 inchangée sur le fond.
52. **Changer de card `--model` au `resume` n'est pas refusé** (note seulement) — la card ne fait
    pas partie de `CampaignConfig` (le PLAN reste model-agnostique et S2 routera par phase) ; la
    provenance est assurée par finding (`model_id` hunter/validator) ; `meta.card_id` incomplet =
    suivi §S1.15. **(v1.15 : REMPLACÉE par hyp. 75 — S2 FIGÉ ; effective à la
    livraison de S2-3 : `resume` avec une autre card ⇒ exit 2 sauf `--reroute`.)**

**Décisions S1.5 (v1.13, 2026-11-30)** — décisions utilisateur (53, 58, 60) et défauts architecte

53. **Intégrité des ledgers = append + réparation, pas temp+rename par append** *(décision
    utilisateur)* — un rename par append réécrirait tout le ledger à chaque record (O(n²) en
    octets, fsync de fichiers entiers) ; un kill -9 ne peut abîmer que les octets après le dernier
    `\n`, que la réparation sous verrou traite exactement ; même règle que le store campagne
    (v1.12.5), implémentée une seule fois (`memory/durable.py`).
54. **Verrou `.ledger.lock` dédié par dossier cible, bloquant, par append** (plutôt que réutiliser
    `.campaign.lock`) — `Memory` ne dépend pas de `campaign/`, les commandes autonomes et le MCP
    écrivent aussi les ledgers, la section critique est courte (queue + un write + fsync) et
    l'ordre campagne ⊃ ledger exclut l'interblocage ; sans fcntl, aucune troncature (jamais de
    réparation sans verrou).
55. **fsync par append + fsync du dossier après création/`os.replace`** — la réconciliation
    §S1.9 suppose « transition écrite ⇒ draft durable » : sans fsync ordonné, une coupure
    d'alimentation pourrait garder la transition et perdre le draft. Coût accepté (quelques
    fsync par sous-tâche ; recon : un par endpoint).
56. **`compact_ledger` sauvegarde par lien dur, ne renomme plus le fichier vif** — le `rename`
    laissait une fenêtre où le ledger n'existait pas et se lisait VIDE (perte apparente de tous
    les records) ; avec link + `os.replace`, le fichier vif contient toujours un état complet.
57. **Clé de lead v2 = origine `scheme://host[:port]` + chemin** (au-delà du `host[:port]`
    suggéré) — avec ports par défaut omis, `http://x/p` et `https://x/p` collisionneraient en
    `DUPLICATE` (même classe de bug que celle corrigée) ; forme identique à la clé d'actif recon
    (§S1.8) + point final retiré ; `lead_origin` ne lève jamais (`"-"`, droppé par le scope avant
    tout dédoublonnage).
58. **Version de clé gelée PAR CAMPAGNE** *(décision utilisateur)*, portée par
    `CampaignMeta.lead_key_version` (absent ⇒ 1) et non par `CampaignConfig` — ce n'est pas un
    flag utilisateur (la comparaison de dérive de `resume` reste intacte) mais un format de
    stockage lié à l'identité de la campagne ; `key` est immuable dans le store, donc aucune
    migration en place : une campagne v1 reste v1, `run --new` passe en v2.
59. **La meta est la source unique de la version, passée par le moteur à `leads(...,
    key_version=…)`** (et non fixée à la construction des verticales par la CLI) — un seul point
    de lecture, impossible de mélanger les formats même si la CLI construit les verticales avant
    `new_campaign`.
60. **Budget de pas épuisé = raison d'item `STEP_BUDGET`/`EXHAUSTED_STEP_BUDGET` sur le chemin
    « non sondé » existant, aucun code de sortie global nouveau** *(décision utilisateur)* —
    lignes 5/8 inchangées (+1 tentative, re-chasse avec une consigne fixe dédiée, épuisement ⇒
    `needs_human`, exit 11) ; deux littéraux pour garder la règle « `EXHAUSTED_*` ⟺ épuisé » de
    `check_successor` ; `HINTS` intact (test épinglé), consigne dans `CAUSE_HINTS`. Lecture
    retenue de « exhaustion ⇒ needs_human via le chemin existant » : l'épuisement des TENTATIVES
    (un budget de pas atteint une fois est re-tenté une fois avec la consigne, défaut
    `max_attempts=2`), pas un passage direct en `needs_human`.
61. **Le moteur passe toujours `config.max_steps` ; `None` reste réservé aux chemins CLI
    historiques** — `CampaignConfig.max_steps=6 == DEFAULT_MAX_STEPS` donc une campagne par défaut
    émet des `Task` identiques à aujourd'hui ; détection par les `StepResult` (aucun changement
    de `run_react`) ; un `final`/échec de parsing au dernier pas n'est pas un épuisement.
62. **Libellé CLI anglais `step budget reached`** (= « budget de pas atteint ») — toute la sortie
    CLI est en anglais ; la valeur machine est la raison (`STEP_BUDGET*`) dans `--json`. Tests
    d'équivalence par famille **par espion des `*_one`** (aucune requête, aucun payload),
    helpers `test_cli_<f>`/`test_pipeline` réutilisés par import si une vraie probe est requise.
63. **La dérive d'implémentation S1.5 est acceptée comme contrat (§S1.5.8) plutôt que corrigée
    dans le code** (v1.13.1) — chaque écart est plus strict ou neutre (validation à toute
    construction, refus bool/float, `"-"` sans exception, queue blanche terminée sans réécriture,
    nom de verrou public) et revu PASS ; le renverser coûterait du code sans gain de sûreté.
64. **Pas de fsync dans `repair_tail`** — elle n'est appelée que par `append_jsonl`, dont le fsync
    du MÊME descripteur de fichier couvre la troncature/le `\n` ; un fsync de plus par réparation
    n'ajouterait aucune garantie (la réparation non durable est rejouée à l'identique au prochain
    append, idempotente).
65. **Divergence sqli « point ordinaire masqué » épinglée telle quelle, non tranchée en v1.13.1** —
    S1.5-4 était « aucun changement `src/` » (équivalence du comportement existant) ; trancher la
    règle change un comportement CLI ou campagne et relève d'une version ultérieure (suivi §S1.15).
66. **Mutation-testing sur copie jetable uniquement** — plusieurs agents travaillent sur le même
    dépôt ; un mutant laissé dans l'arbre vivant (interruption, `.pyc` périmé) pourrait être
    commité ou fausser la revue d'une autre unité ; copie/`git worktree` dans le scratchpad.

**Décisions S2 (FIGÉ v1.15, 2026-11-30)** — décisions utilisateur (§S2.10 : Q1–Q6, S2-4 inclus) et
défauts architecte confirmés par l'utilisateur ; révisables seulement par une nouvelle version du PLAN

67. **Clés de routing = `surface`/`hunt`/`validate` seulement ; `recon`/`report`/`triage` ⇒
    erreur** *(décision utilisateur Q5/Q6)* — recon et report n'appellent aucun LLM (§S2.0) et
    triage EST la phase `surface` ; un routing ignoré en silence ferait croire qu'un modèle
    « qualité » agit, un alias créerait deux noms pour une phase.
68. **Fichier de routing distinct (`kind: routing`, `version: 1`) sous `models/routing/`** — le
    doctor scanne `models/*.yaml` (non récursif) et listerait un routing comme card invalide ; le
    discriminant empêche de confondre les deux formats.
69. **Chemins de cards relatifs au dossier du fichier de routing** — le fichier reste valide quel
    que soit le cwd ; `--model` (argument CLI) garde la règle cwd.
70. **Identité de card = égalité de `ModelCard` ; même `id` avec contenu différent ⇒ erreur** —
    l'`id` est la clé de provenance (trajectoires, `model_id` des findings) ; deux modèles sous un
    même id rendraient la provenance fausse.
71. **Le routing gelé est une contrainte (ids), pas une source** — les chemins dépendent de la
    machine et une card modifiée sous le même id passerait inaperçue si on la rechargeait.
72. **Mono-card ⇒ `routing` omis de `campaign.json` et `new_campaign` appelé comme aujourd'hui** —
    une seule représentation, aucun octet changé pour l'usage actuel, aucun test existant touché.
73. **`card_id` = card `hunt` à la création si multi-card, jamais modifié** — champ d'affichage
    hérité ; `routing` + l'historique font foi.
74. **Historique dans `state/<t>/campaign_cards.jsonl` (append-only) plutôt que `meta.cards`** —
    `save_meta` réécrit `campaign.json` à chaque itération et les reprises périodiques S4 le
    feraient croître sans borne.
75. **`resume` avec un routing différent ⇒ exit 2 sauf `--reroute` (remplace hyp. 52)** — même
    traitement que la dérive de config : changer de modèle en cours de campagne est une décision
    humaine explicite, tracée (`CardUse("reroute")`).
76. **Un `TrajectoryLogger` (donc un `run_id`) par card distincte** — l'export Training
    dédoublonne `(run_id, step)` avec un compteur de pas par logger ; partager un `run_id` perdrait
    des pas.
77. **Toutes les deps routées sont construites au démarrage (eager)** — le moteur les demande déjà
    toutes en précondition ; une card inutilisable (tokenizer HF absent…) échoue avant la première
    requête, pas au milieu d'une campagne.
78. **Le moteur vérifie aussi `deps.memory is env.memory` et `deps.card.id == meta.routing[p]`** —
    le gel et le partage sont garantis dans le code du moteur, pas seulement par la CLI.
79. **Commandes mono-card (`bench`, `mcp`, `export-dataset`) : `--routing` ⇒ exit 2 ; MCP hors
    S2** — fail closed plutôt qu'ignorer ; le MCP choisit déjà sa card par capacité.
    Tiers nommés libres *(Q1)*, fichier + flags par phase, flags prioritaires *(Q2)*, commits
    directs sur `main` *(Q4)* : décisions utilisateur, cf. §S2.10.
80. **Tokens par card = usage déclaré par le serveur, sans prix (S2-4 inclus) ; `MAX_STEPS_CAP =
    20` ; `SCOPE_REFUSED` prioritaire sur `STEP_BUDGET` avec le hint existant** *(décisions
    utilisateur Q3a/Q3b)* — une table de
    prix serait propre au fournisseur ; 20 pas couvrent ce que la fenêtre 32–64K retient (§S2.7) ;
    le hint `HUNT_UNPROBED` décrit déjà exactement un run tout-refusé, sans toucher `CAUSE_HINTS`.

**Clôture S2 (v1.15.1, 2026-11-30)** — défauts architecte, révisables par une nouvelle version

81. **La dérive d'implémentation S2 est acceptée comme contrat (§S2.11) plutôt que corrigée** —
    chaque écart est plus strict (clés YAML dupliquées, flags inutiles ou vides refusés, auto-
    validation de `ResolvedRouting`, `make_task` borné) ou neutre (helpers, fichiers de tests) et
    revu PASS ; le renverser coûterait du code sans gain de sûreté.
82. **Un `--model-<phase>` pour une phase non exécutée ⇒ exit 2 (jamais ignoré)** — même
    discipline que `--routing` sur les commandes mono-card (hyp. 79) : un flag sans effet ferait
    croire qu'un modèle agit.
83. **Remède d'un `campaign.json` illisible = le déplacer (`mv … .bak`), pas `run --new`** —
    l'outil n'écrase ni n'abandonne jamais un meta qu'il ne sait pas lire (la campagne pourrait
    être récupérable à la main) ; corrige §S2.7.
84. **`make_task` est le point d'étranglement unique du plafond de pas, et le MCP lui passe
    `max_steps` brut** — une seule règle pour CLI, MCP et `*_one` ; convertir `"7"` côté MCP
    élargissait silencieusement le contrat d'entrée.
85. **Ordre fail-safe `CardUse` avant `save_meta`** — un reroute compté-non-appliqué se
    redemande au `resume` suivant ; l'inverse (appliqué-non-compté) perdrait la trace d'une
    décision humaine.

**Décisions S3 (FIGÉ v1.17, 2026-11-30)** — décisions utilisateur (§S3.11 Q1–Q8) et défauts
architecte confirmés par l'utilisateur ; révisables seulement par une nouvelle version du PLAN

86. **S3b (envoi repeater via Burp) retiré de S3** *(confirmé : Q3/Q6, aucun trafic via Burp)* — il contredit le non-négociable « aucune
    génération de trafic via Burp » ; Burp émettrait hors de notre `HttpClient` et de son
    rate-limit. Une version active exigerait un incrément et une décision utilisateur dédiés.
87. **Aucune réutilisation de `bughunter.mcp`, aucune modification de `mcp/`** — importer
    `mcp.protocol` exécute `mcp/__init__.py`, qui charge `server.py` et tout le moteur LLM ; et
    `StdioTransport` lit des lignes non bornées (inacceptable sur une entrée non fiable). Les
    constantes JSON-RPC se ré-énoncent en quelques lignes dans `burp_mcp/jsonrpc.py`.
88. **`integrations/burp_mcp/` plutôt que `burp/`** — nomme le sens du flux (intégration
    SORTANTE, client) et le distingue sans ambiguïté de `mcp/` (serveur) ; le placeholder `burp/`
    n'avait jamais été créé.
89. **`covers_url`, pas `check_url`, pour filtrer l'import** — l'import n'émet rien vers la cible :
    consommer le rate-limit ou appliquer catégorie/horaire/« action-shaped » à des données
    historiques serait faux ; même prédicat que la recon et `mcp/gate.py`. Une chasse ultérieure
    sur un endpoint Burp repasse le `check_url` complet à l'émission.
90. **Secret détecté dans l'URL ⇒ entrée écartée (`SECRET_IN_URL`), jamais persistée caviardée** —
    une URL contenant `[REDACTED]` serait un faux endpoint qu'une chasse sonderait ; l'égalité
    « scrub(x) == x » réutilise `safety.py` sans nouvelle regex.
91. **Serveur MCP Burp en boucle locale LITTÉRALE seulement (`127.0.0.0/8`, `[::1]`)** *(décision utilisateur Q2)* —
    `localhost` passe par la résolution de noms ; un Burp distant (VPS S4) serait un autre canal
    réseau à cadrer (authentification, TLS) : hors S3.
92. **Aucune config Burp implicite** *(décision utilisateur Q4)* — l'opt-in reste explicite et relu par l'utilisateur ; des
    noms d'outils non confirmés intégrés au code passeraient pour « configurés ».
93. **Import tout-ou-rien** — un échec pendant la récupération ne persiste rien ; l'import étant
    idempotent (dédoublonnage par `(method, url)`), il suffit de le relancer ; évite un ledger
    reflétant une page arbitraire de l'historique.
94. **Doublon `(method, url)` ⇒ aucun append, l'existant n'est jamais modifié** — fusionner des
    noms de paramètres dans un endpoint recon serait une lecture-modification-écriture non
    atomique sur un ledger partagé, et changerait la provenance ; gain marginal.
95. **Approbations côté Burp recommandées (documentation, pas code)** — garder l'approbation
    d'accès à l'historique ACTIVE et l'édition de config OFF dans Burp : défense en profondeur
    hors de notre contrôle ; d'où `call_timeout_s` généreux (60 s, ≤ 600).
96. **`burp import` exige un `scope.json` existant** — l'historique proxy contient bien plus que
    la cible ; dériver un scope depuis le nom de target (comme `recon`) ne doit pas se faire
    implicitement sur une source aussi large.
97. **Hors scope tracé par ORIGINE seulement, ≤ 50 par import (≤ 100 dropped en campagne)** — le
    traçage exigé est conservé sans enregistrer les chemins de la navigation personnelle de
    l'utilisateur, ni inonder `campaign.jsonl`.
98. **Import Burp une seule fois, à l'amorçage d'une campagne neuve** — un instantané reproductible ;
    le relire à chaque `resume` ferait varier la file au gré de la navigation de l'utilisateur.
    Un rafraîchissement explicite (`resume --burp-refresh`) reste un suivi possible.
99. **Le client Burp n'est exposé à aucun agent ni outil MCP** — la seule défense robuste contre
    l'injection de prompt par des données Burp est qu'aucun texte Burp libre n'atteigne un
    contexte (six champs dérivés et bornés seulement, §S3.6) et qu'aucun LLM ne puisse déclencher
    un appel Burp.
100. **`CampaignConfig.burp_history` omis de `campaign.json` quand `False`** — même discipline que
     `meta.routing` (hyp. 72) : aucun octet changé pour les campagnes sans Burp ; `from_record`
     l'accepte comme seule clé optionnelle.

**Décisions S2.5 (FIGÉ v1.18, 2026-11-30)** — défauts architecte pris pour appliquer les trois
décisions utilisateur de §H.0 ; révisables seulement par une nouvelle version du PLAN

101. **(v1.18.1, décision coordinateur) Verrou de trajectoires = `flock(LOCK_EX)` sur le fichier
     de trajectoires LUI-MÊME, via le descripteur d'ajout du logger — ni fichier `.lock`, ni
     `ledger_lock(state dir)`** — un fichier verrou séparé change l'ensemble des fichiers d'état
     enregistré par les goldens I29 et S3-0 ; le fichier de données existe déjà (créé par
     `open()`), où qu'il soit (bench/xbow inclus) ; `.ledger.lock` est non ré-entrant et
     sérialiserait sans raison les appends `Memory` ; un verrou feuille propre au fichier n'entre
     dans aucun ordre de verrous existant. (v1.18 : `<dossier>/.<name>.lock` — REMPLACÉ.)
102. **Chaque append sous le verrou, réparation avant CHAQUE append** *(correction coordinateur,
     v1.18 — « premier append seulement » était une suggestion, pas une décision utilisateur)* —
     sans verrou par append, la réparation d'une autre session pourrait tronquer un append en
     cours (règle §S1.5.1 « jamais tronquer sans verrou ») ; le verrou étant déjà tenu, réparer à
     chaque append ne coûte qu'une lecture d'un octet sur une queue propre, et couvre une queue
     déchirée par un AUTRE processus tué pendant qu'une session longue continue (aucun résidu).
103. **Le logger garde SES octets de ligne (pas `append_jsonl`)** — `append_jsonl` sérialise avec
     `sort_keys=True` et des séparateurs par défaut : les lignes de trajectoire changeraient
     (ordre de champs §10, goldens). fsync par append (coût ≪ latence LLM) + `fsync_dir` une fois
     par session (sur-ensemble bon marché de « si l'append a créé le fichier »).
104. **`sent_count` incrémenté AVANT l'appel au transport** — une erreur de transport laisse
     l'émission incertaine ; la compter « peut-être émise » évite d'affirmer à tort « no request
     was sent » (le hint `SCOPE_REFUSED`) ; l'erreur inverse (dire « partiel » sans envoi réel)
     est sans danger (consigne « retry later »).
105. **Couture = callable `sent_count` (`run_react`, `RuntimeDeps`), pas le `HttpClient`** — `react`
     ne dépend pas de `tools.http` ; un faux compteur suffit aux tests ; `None` ⇒ comportement
     actuel octet pour octet (aucun appelant non migré ne change).
106. **`mcp/runtime.py` et `eval/xbow_solver.py` ne passent pas `sent_count`** — périmètre minimal
     (S3 en pause interdit toute retouche de `mcp/` qui ne soit pas nécessaire ; le bench n'a pas
     de raisons de campagne) ; leurs trajectoires gardent `scope_denied`, que l'export labellise de
     la même façon que `partial_refused` (hyp. 108). Suivi §S1.15.
107. **Hint `PARTIAL_REFUSED` dans `CAUSE_HINTS` (et non une seconde table)** — c'est une CAUSE
     d'essai non sondé au même titre que `STEP_BUDGET` ; une table parallèle contournerait les
     tests épinglés sans en respecter l'intention et doublerait la re-validation de
     `_derived_parts`. Coût : trois exceptions nominatives sur des tests d'énumération (§H.6).
108. **Export Training : `partial_refused` ≡ `scope_denied` (mêmes règles, mêmes raisons)** — l'agent
     n'a reçu aucune observation dans les deux cas ; la nuance `RATE_LIMITED` est portée par le
     résumé (`[RATE_LIMITED]` conservé) ; aucune nouvelle raison de label (manifests stables).
109. **Résumé d'un refus partiel = `scope denied after <n> request(s) sent [<reason>]: <detail>`**
     — informe le modèle que des requêtes sont parties (il ne doit pas croire la cible intacte) ;
     le résumé d'un refus sans envoi est inchangé octet pour octet.
110. **Remède : `.bak`, `.bak.1` … `.bak.99`, puis horodaté UTC ; `lexists` ; suffixe accolé au
     chemin quoté** — 100 candidats bornent la boucle ; un lien pendant compte comme existant
     (`mv` l'écraserait) ; le suffixe ne contient que des caractères sûrs, donc la ligne `.bak`
     reste identique à S2-5 ; pas de `mv -n` (comportement divergent GNU coreutils ≥ 9 / BSD).

**Décisions de clôture S2.5 (v1.18.2, 2026-12-01)** — défauts architecte pris en acceptant la
dérive §H.8

111. **Mutant E2 (S2.5-2) accepté comme ÉQUIVALENT** — dans la règle 2 de `label_episode`, tout
     `partial_refused` appartient à `denied`, donc aucun ne peut suivre `denied[-1]` : le compter
     comme observation dans le contrôle de rachat ne change aucun label ; aucun test ne peut le
     tuer, aucun code à modifier.
112. **I58 exclut les octets de `.campaign.lock` pour `run`/`resume` seulement** — le diagnostic
     `<pid> <ts>` écrit à l'acquisition du verrou est un comportement S1b antérieur au remède ;
     « n'écrit rien » (§H.3) porte sur le remède ; l'ensemble des chemins reste comparé
     (création d'un verrou absent : suivi §S1.15 « Suivis S2.5 »).
113. **Règle AST d'égression durcie (§H.8) = contrat, contournements résiduels différés** — elle
     interdit déjà alias, `from httpx import` et tout second `httpx.Client` ; les contournements
     restants (`._client` étranger, référence stockée, `getattr`, transport direct) n'existent
     pas dans le code et relèvent d'un durcissement de test ultérieur (suivi §S1.15).

**Hypothèses S4 — DÉCISIONS v1.20 (2026-12-01)** *(confirmées par l'utilisateur, §S4.10 ; elles
portent sur S4-0..S4-4, FIGÉS ; ce qui concerne S4-5..S4-8 reste PROPOSÉ)*
114. **Gating par campagne conservé** — un gate n'ouvre qu'à l'inactivité (§S4.0 A1) ; « le runner
     continue ailleurs » = autres cibles ; « un pending par gate » différé (S4-8) — §S4.2 *(décision utilisateur Q9)*.
115. **Le runner ne crée jamais de campagne** — il ne fait que `resume` de campagnes créées par un
     humain, config gelée ; `--extend`/`--reroute`/`--new` interdits en non-surveillé (escalade).
116. **Superviseur = processus séparé lançant des enfants `campaign resume --unattended`** —
     isolation des crashs, réutilise reprise et codes de sortie ; pas de threads dans un seul
     processus (signaux et état partagé plus simples à prouver).
117. **`Halt` dérive de `BaseException`** — traverse `except (ValueError, RuntimeError, …)` de react
     et les `except Exception` du moteur : un arrêt n'est ni un refus de scope ni une erreur, et ne
     coûte aucune tentative ; aucun `except BaseException` qui avale n'existe dans `src/`.
118. **Arrêts jamais dans l'appartenance** — `covers_url`/`check_host`/`in_scope`/admission ignorent
     kill/stop/plafonds : sinon l'admission et la re-vérification RETIRERAIENT des items
     (`SCOPE_REVOKED`) ou traceraient de faux `dropped` (irréversible).
119. **Le kill bloque HTTP cible, LLM, lancements recon et dispatch ; pas les notifications ni le
     tokenizer** — les notifications sont le canal humain (ids seulement) ; le tokenizer ne génère
     rien.
120. **Fichiers runner sous `state/.runner/` uniquement** — aucun nouveau fichier sous `state/<t>/`
     en attended (goldens I29/S3-0, I52) ; seul `state/<t>/KILL` (posé par un humain) y vit. Un
     nom de cible ne peut pas valoir `.runner` (`safe_target_name` retire le point initial).
121. **Plages horaires : source = clé optionnelle `time_windows` de `scope.json`** — règle du
     programme, appliquée par le guard à toutes les commandes ; fuseau/`HH:MM` invalides ⇒
     `ScopeError` (échec fermé) ; jours de semaine hors périmètre *(décision utilisateur Q11)*.
122. **Plafond horaire = fenêtre GLISSANTE 3600 s persistée** (`HourlyCap`), distincte du
     `RateLimiter` par seconde (inchangé) ; écriture atomique sous verrou voisin (une coupure ne
     remet jamais le compteur à zéro, contrairement à `.ratelimit`).
123. **Budget tokens = compteur VIVANT autoritaire (`TokenMeter`), trajectoires = audit** — relire
     les trajectoires avant chaque appel est O(fichier) et par cible (§S4.0 D3) ; usage absent de
     la réponse ⇒ réserve pire-cas comptée (`estimated`).
124. **Aucune table de prix** — « coût » = tokens + appels ; un coût monétaire exigerait des prix
     fournis par l'utilisateur dans la config runner (S4-8), jamais dans le code ni la card.
125. **Codes 14–17 nouveaux, `CampaignState` inchangé** — `paused` + `last_exit` (déjà un entier
     libre) ; aucun changement de schéma de `campaign.json` ; 12 (`max_iterations`) garde son sens.
126. **Signaux** — SIGTERM ⇒ drapeau (arrêt au prochain acte sortant), SIGUSR1 ⇒ drain (arrêt à
     la frontière de dispatch) ; un gestionnaire ne lève jamais (pas d'exception asynchrone au
     milieu d'une écriture durable) ; SIGKILL en secours reste sûr (§S1.5.1).
127. **Gates exigés en non-surveillé = les trois `DEFAULT_GATES`** *(décision utilisateur Q10)* —
     constante de code `UNATTENDED_REQUIRED_GATES = DEFAULT_GATES`, NON configurable ; il en manque
     un ⇒ `campaign resume --unattended` sort en 2 sans rien écrire et le runner suspend la cible.
128. **Notifications : ids et compteurs seulement, livraison « au moins une fois » dédupliquée** —
     jamais de nom de cible (alias configuré), URL, contenu ni secret ; échec jamais bloquant,
     toujours APRÈS la persistance de l'arrêt ; webhook (S4-5) : URL via `*_env`, https (ou boucle
     locale / 100.64.0.0/10), sans redirection, `trust_env=False`.
129. **Rotation des journaux par le runner lui-même (taille)** — aucun démon ; la sortie des
     enfants va à journald (systemd) ou au terminal.
130. **Unit systemd livrée comme fichier, jamais installée par les tests** —
     `RestartPreventExitStatus=2 14` : ni une config invalide ni un kill ne bouclent en redémarrage.
131. **`src/bughunter/__main__.py` ajouté** — les enfants sont lancés par `sys.executable -m
     bughunter` (même venv que le runner, aucune résolution de `PATH`).
132. **Recon non surveillée : marge contrôlée AVANT le dispatch, imputation a posteriori** — un
     contrôle entre deux outils ferait boucler une recon plus longue que le plafond ; dépassement
     borné à la recon d'UN actif ; kill/stop/fenêtre restent contrôlés avant chaque outil.
133. **Relance d'une cible en attente humaine (10/11/12) seulement si son empreinte change** —
     sinon chaque tick appendrait une `CardUse` (§S4.0 A5).
134. **Kill-switch câblé par `build_guard` pour TOUTES les commandes** (attended compris, coût : un
     `lstat` par requête) ; le serveur MCP s'arrête sous kill (échec fermé, `mcp/**` inchangé) ;
     `eval/xbow_solver.py` hors périmètre (S4-8). *(v1.20.1)* Les appels modèle de `mcp serve`
     sont bloqués aussi : `cli` injecte une `provider_factory` à `HaltingProvider` dans
     `McpRuntime` (champ existant ; `mcp/**` inchangé) ; le serveur sort en 14 via `main()`.
135. **`TimeWindow` validé à la construction, repli UTC supprimé** *(décision utilisateur Q11)* —
     `HH:MM` hors `00:00..23:59` ou fuseau inconnu de `zoneinfo` ⇒ `ValueError` (⇒ `ScopeError` au
     chargement de `scope.json`) ; `ScopeGuard._in_window` ne remplace plus jamais un fuseau par UTC.
136. **Empreinte disque** — `state/.runner/` n'est créé que par les sous-commandes `runner …` (dont
     `runner kill` global) et par l'enfant `campaign resume --unattended` ; `state/<t>/KILL` que
     par `runner kill --target` (ou un humain) ; les commandes attended ne font que des `lstat`
     (I76).
137. **Reprises automatiques NOTIFIÉES** *(décision utilisateur Q4)* — plafond horaire et fenêtre :
     `rate_cap_paused`/`window_paused` à la pause, `rate_cap_resumed`/`window_resumed` au
     relancement ; budget : `budget_halted` puis `budget_released` (seulement par `runner release
     --budget`).
Les autres défauts (115–120, 122–126, 128–134) sont confirmés tels quels (Q1–Q8, §S4.10).

**Hypothèses S4 — v1.20.1 (2026-12-01, décisions coordinateur sur la revue S4-1)**
138. **`$BUGHUNTER_KILL_FILE` AJOUTE un chemin global, ne remplace jamais** — le défaut
     `<state_root>/.runner/KILL` (et le flag de cible) restent TOUJOURS contrôlés : un `runner
     kill` d'opérateur lancé sans la variable arrête quand même un service qui l'utilise, et
     inversement. `runner kill|unkill` sans `--target` agissent sur `global_kill_paths` : le
     défaut ET, si la variable est posée dans LEUR environnement, son chemin (posés/levés
     ensemble, chacun idempotent ; un échec sur l'un n'empêche pas l'autre, exit 1).
139. **Guard sans `HaltSource` côté CLI ⇒ rattachement, jamais une source détachée** *(décision
     coordinateur v1.20.1)* — ce cas n'existe que dans les coutures de test qui remplacent
     `config.build_guard` par un `ScopeGuard` nu ; `_halts_of` y pose `guard.halts =
     config.default_halts(t)` et rend CET objet : requêtes HTTP (via `guard.is_halt`), enveloppe
     modèle et `halt_check` voient le même kill-switch et le même `window_halts` (une source
     séparée laisserait HTTP sans fenêtre-arrêt ni kill). Aucun test existant ne change.
140. **`runner kill` privilégie l'engagement** — cible sans `scope.json` ⇒ avertissement mais flag
     posé (un humain qui veut arrêter n'est jamais bloqué par une faute de frappe vérifiable
     après coup) ; `fsync_dir` qui échoue APRÈS `os.replace` ⇒ le flag EST effectif, seule sa
     durabilité après coupure n'est pas garantie ⇒ message explicite et exit 1.
141. **`Halt.detail` est local** — il peut contenir un chemin de kill (donc un nom de cible) :
     messages stderr et journal local seulement, JAMAIS une charge utile de notification (I71).

**Hypothèses S4 — v1.20.2 (2026-12-01, décisions coordinateur sur la revue S4-2 + exigences S4-3/S4-4)**
142. **Usage serveur : complet et plausible, sinon pire cas** — un `usage` partiel, à zéro,
     négatif, booléen ou flottant sous-estimerait le budget ; seul `raw["usage"]` avec
     `prompt_tokens: int > 0` ET `completion_tokens: int >= 0` (non `bool`) est compté tel quel ;
     sinon réserve `kv_cache_budget_tokens + max_output_tokens`, `estimated=True`. Un appel parti
     qui lève (même `KeyboardInterrupt`) a pu consommer : réserve imputée, exception relevée ;
     l'échec de cette imputation ne remplace jamais l'exception d'origine.
143. **Pré-vol = même règle que le dispatch** — sans le coup d'œil à la prochaine sélection, une
     recon sans marge passerait le pré-vol, appendrait une `CardUse` puis sortirait en 15 au
     premier `halt_check` : le runner relancerait en boucle. Coup d'œil en LECTURE SEULE, sans
     verrou ; illisible ⇒ « pas une recon » (`dispatch_reserve`) et l'étape 3 refuse en 2.
144. **Horloges séparées** — durée d'un outil recon = horloge monotone (un saut d'horloge murale
     n'impute ni 0 ni des milliers de requêtes) ; horodatage des places = horloge du cap
     (époque, partagée inter-processus).
145. **Analyse de secrets linéaire** — chaque conteneur YAML visité une fois (`id`) : un alias
     « billion laughs » ou une structure récursive ne fait ni exploser le temps ni la pile.
146. **Reqcap illisible côté runner ⇒ suspension humaine, pas d'attente** — `next_free_ts`/
     `headroom` qui lèvent n'ont pas d'instant de reprise calculable : réessayer bouclerait,
     planter arrêterait toutes les cibles ; `suspended="cap_state"` + `target_suspended`,
     levée par `runner release --target`.
147. **`HALT` en défense en profondeur** — le runner le pose (enfant sorti en 16 OU budget
     observé épuisé/illisible par le runner lui-même : sinon aucune cible éligible et aucun
     signal humain) ; l'enfant non surveillé le contrôle (`lstat`, échec fermé) AVANT le pré-vol
     du meter : un lancement manuel ou un runner fautif ne contourne pas un arrêt budgétaire.
148. **Marge runner pour une recon = `max(dispatch_reserve, recon_reserve)`** — le runner ne
     relance jamais une cible que l'enfant refuserait aussitôt (15 en pré-vol) ; `max` couvre
     une config où `dispatch_reserve > recon_reserve` (conservateur).
149. **Tests du runner déterministes** — horloge/sommeil/lanceur factices, nombre de ticks fixe,
     aucun sommeil réel, aucun fil, ordre de listage trié : « jamais d'approbation » ne dépend
     d'aucun ordonnancement.
150. **SIGUSR1/SIGTERM hors fenêtre de gestionnaires ⇒ terminaison** — l'enfant n'installe ses
     gestionnaires qu'aux étapes 4–6 (§S4.4.6) et les restaure en sortie ; avant/après, l'action
     par défaut tue le processus : sûr (E1, réconciliation §S1.9), classé « signal » (erreur) par
     `on_exit`, documenté (runbook S4-4) plutôt que masqué.

**Hypothèses S4 — v1.20.3 (2026-12-01, décisions coordinateur avant l'implémentation S4-3, §S4.13)**
151. **Une seule exception nominative S4-3** *(décision coordinateur)* — le test S4-1 qui épingle
     les sous-commandes `runner` ne pouvait pas survivre à l'ajout voulu de run/status/review/
     stop/release ; on élargit l'ensemble attendu, on garde le refus de `submit` (aucun verbe
     d'envoi) et on ne touche à rien d'autre (les règles AST de I63 restent la preuve).
152. **Kill de cible = arrêt de la cible, pas du runner** *(décision coordinateur)* — un humain
     qui arrête une cible ne doit pas couper les autres ; seul le flag global arrête le runner
     (exit 14 + `RestartPreventExitStatus`). `kill_noted` dans `TargetState` (persisté) garde
     `plan_tick` pur tout en n'émettant `kill_engaged` qu'une fois par engagement ; aucun signal à
     l'enfant vivant (il s'arrête seul au prochain acte sortant).
153. **Chemins kill du runner via `default_halts`** *(décision coordinateur)* — même source que
     les enfants (`$BUGHUNTER_KILL_FILE` compris) sans élargir la liste des appelants de
     `global_kill_paths` ; chemins `.runner/` par fonctions pures ⇒ les deux règles AST S4-1
     restent la garantie « levée humaine seulement ».
154. **130 attendu seulement si le superviseur l'a provoqué** *(décision coordinateur)* — un
     drain `max_child_runtime_s` n'est pas une panne (sinon suspension « errors » après
     5 drains) ; un 130 non provoqué reste une erreur. Seul 130 est concerné (`-SIGTERM`/
     `-SIGUSR1` restent la ligne « signal », hyp. 150).
155. **`STOP` consommé après l'arrêt des enfants** *(décision coordinateur ; ordre = choix
     architecte)* — le supprimer en dernier fait qu'un runner tué pendant l'arrêt gracieux
     s'arrête de nouveau au redémarrage systemd (échec sûr) ; un échec d'`unlink` est journalisé,
     exit 0 quand même. Un `STOP` posé sans runner vivant arrête (et est consommé par) le
     prochain démarrage, au premier tick.
156. **Pas de calcul d'ouverture de fenêtre** *(décision coordinateur)* — `next_eligible_ts = now`
     et la porte `in_window` (garde jetable en mémoire, même code que le pré-vol enfant) évitent
     une seconde implémentation des fenêtres ; `scope.json` illisible ⇒ « dans la fenêtre » pour
     que l'enfant échoue en 2 et que l'humain soit notifié (jamais une attente silencieuse
     infinie).
157. **`state.lock` voisin** *(décision coordinateur)* — `runner release` doit agir pendant que
     le runner tourne (il tient `runner.lock`) ; le rechargement de `runner.json` à chaque tick
     sous le même verrou empêche le runner d'écraser une levée humaine ; un seul module écrit le
     journal. `release --target` remet aussi `consecutive_errors` à 0 (choix architecte : sinon
     une cible levée de `errors` serait re-suspendue à la première erreur suivante).
158. **Ordre de démarrage config → verrou → kill** *(décision coordinateur)* — une config invalide
     ne crée rien (pas même `state/.runner/`) ; un second runner ne journalise rien ; le kill est
     journalisé par le seul détenteur du verrou.
159. **`NOTIFY_MAX_RETRIES = 3` en constante** *(décision coordinateur)* — aucun réglage utile en
     tranche 1 (log seul) ; une clé `notify.max_retries` reste inconnue ⇒ 2.
160. **`PopenSpawner` sans vrai processus** *(décision coordinateur)* — `popen` injecté : la suite
     reste hermétique et rapide ; le lancement réel est couvert par le shakedown S4-4.
161. **Interprétations S4-3 confirmées** *(décision coordinateur)* — déduplication des
     notifications dans le superviseur (fonctions pures sans mémoire de livraison) ; 16 : `HALT`
     → événement → notification (§S4.4.1 règle 5) ; `read_view` sans `mkdir` (I73) ;
     `status`/`review` ne créent rien ; `stale` à `3 × poll_interval_s` (tolère un tick lent) ;
     pré-vol `HALT` juste après le kill.

**Hypothèses S4 — v1.20.4 (2026-12-01, revue S4-3 : décisions coordinateur + dérive acceptée, §S4.14)**
162. **Garde « jamais d'auto-approbation » fermée aux contournements dynamiques** *(décision
     coordinateur)* — un nom interdit passé en chaîne (`getattr(store, "decide")`, `vars()`,
     `eval`, argv `approve`) échapperait à la garde par noms ; on interdit les littéraux et
     l'introspection dans `runner/**` et les fonctions `runner` de `cli`.
163. **Argv d'enfant filtré à la source** *(décision coordinateur)* — même si un bug construisait
     un autre argv, le seul point de création de processus ne lance que `campaign resume
     <cible> --unattended`.
164. **`admit(1)` plutôt qu'`admit(0)`** *(décision coordinateur)* — `admit(0)` reste vrai à
     budget de tokens EXACTEMENT épuisé ; `admit(1)` exige au moins un token (et un appel)
     disponible, sans prétendre à la réserve pire-cas (contrôlée par l'enfant).
165. **`HALT` inécrivable ⇒ arrêt en mémoire** *(décision coordinateur)* — échec fermé : le
     runner ne relance rien tant qu'il vit ; l'enfant reste protégé par son propre pré-vol meter.
166. **Une cible cassée n'arrête pas les autres** *(décision coordinateur)* — `read_view`/fenêtre
     d'une cible qui lève ⇒ cible non éligible ; le runner reste vivant.
167. **Erreurs du runner propres** *(décision coordinateur)* — verrou impossible (`OSError`) ⇒ 1
     avec message ; exception inattendue ⇒ SIGTERM best-effort aux enfants avant 1 (hors
     systemd, aucun orphelin volontaire).
168. **Cible `-…` refusée** *(décision coordinateur)* — passée en argv à `campaign resume`, elle
     serait lue comme une option.
169. **`S_ISREG` sur `lstat`** *(décision coordinateur)* — un lien ou un dossier nommé
     `campaign.json` n'ouvre jamais le store (aucun `mkdir`, aucune lecture hors cible).
170. **Clés de déduplication par cible** *(dérive acceptée)* — `nh:<t>:<fp>` évite qu'une même
     empreinte sur deux cibles masque une notification ; sans clé `cap:`, une pause 15 est
     notifiée une fois par sortie d'enfant (événement unique par sortie).
171. **Environnement complet pour l'enfant** *(dérive acceptée)* — l'enfant a besoin de
     `$BUGHUNTER_KILL_FILE` (même kill que le runner) et des variables `*_env` des cartes ; filtrer
     l'environnement casserait l'un ou l'autre ; le runner n'ajoute aucune variable.
172. **Kill prioritaire sur `STOP`** *(dérive acceptée)* — 14 empêche le redémarrage systemd ;
     `STOP` laissé en place garantit qu'après `unkill` le prochain démarrage s'arrête encore
     (l'intention d'arrêt n'est jamais perdue).

**Hypothèses S4 — v1.20.5 (2026-12-01, clôture de la première tranche : dérive S4-3/S4-4 acceptée + corrections du runbook, §S4.15)**
173. **`memory_halt` persisté dans `runner.json`, schéma strict** *(dérive acceptée)* — l'arrêt
     en mémoire (hyp. 165) doit être visible de `runner status` (autre processus) ; clés exactes
     ⇒ un document altéré est rejeté (cache reconstruit) plutôt que lu à moitié.
174. **argv[0] = `sys.executable`** *(dérive acceptée)* — même interpréteur que le runner, aucune
     recherche `PATH` (un `python` planté sur le `PATH` ne peut pas être lancé).
175. **Aucune réflexion dans le code runner** *(dérive acceptée, durcit hyp. 162)* — le runner n'a
     aucun besoin de `getattr` ; l'interdire sans exception ferme les noms calculés (`'dec' +
     'ide'`) que la règle « littéral seulement » laissait passer ; `inspect` donnerait de même
     accès aux membres par nom.
176. **Ensemble exact des écrivains** *(dérive acceptée)* — toute nouvelle fonction qui écrit
     dans `runner/**` fait échouer le test (décision explicite, nouvelle version du PLAN) ; les
     alias et méthodes liées sont interdits car ils cacheraient une écriture au détecteur.
177. **Isolation signalée en `warn`, sans suspension** *(dérive acceptée)* — une lecture ratée
     d'un tick n'exige pas d'humain ; le `detail` « not suspended » évite qu'un opérateur lise
     `target_suspended` comme une suspension à lever.
178. **uv sur le Python système** *(correction de revue)* — `ProtectHome=yes` masque `/root` :
     un interpréteur téléchargé par uv rendrait le venv inutilisable par le service.
179. **Kill-switch avant SIGKILL** *(correction de revue)* — sous `Restart=on-failure`, une mort
     par signal est redémarrée ; seul 14 (après kill) empêche le redémarrage.
180. **13 redémarré** *(correction de revue)* — un verrou tenu est transitoire (runner manuel,
     arrêt en cours) ; le rendre terminal laisserait le service mort sans intervention.
181. **Fichiers d'environnement lus à l'identique** *(correction de revue)* — systemd, `sh` et
     Docker divergent sur les apostrophes et les commentaires de fin ; un format unique par
     lecteur (apostrophes pour systemd/`sh`, non quoté pour Docker) garantit le même chemin de
     kill partout ; aucun `.env` dans le code (chargé en plus par `load_dotenv`).
182. **`StateDirectoryMode` et `--kill-whom` documentés, non imposés** *(correction de revue)* —
     0750 est un durcissement utile mais non requis avec `UMask=0077` ; `--kill-whom` dépend de
     la version de systemd (≥ 252), l'alternative 22.04 est documentée.

**Hypothèses S4 — v1.21 / v1.22 (2026-12-01, tranche 2 proposée v1.21, FIGÉE v1.22, §S4.16)**
183. **Journal par requête en non-surveillé seulement, non désactivable** — l'attended garde ses
     goldens (E2) ; un audit qu'une clé de config éteint ne prouve rien.
184. **Lancements recon journalisés, sans arguments** — leur égression n'est visible qu'au
     lancement (B7) ; argv/stdin portent des listes d'hôtes : seul le nom de l'outil est gardé.
185. **Write-ahead + échec fermé (18)** — « chaque requête est journalisée » n'est vérifiable que
     si la ligne est durable AVANT l'envoi ; un disque plein fait déjà échouer reqcap/meter
     (15/16) : même discipline ; un code dédié évite de brûler des tentatives (exit 1).
186. **Aucun verrou dédié au journal** — il n'est ouvert que sous le verrou de campagne (un enfant
     par cible, A7) : écrivain unique sans fichier de verrou supplémentaire.
187. **URL = `safe_observation_url` bornée à 512 car., jamais `Decision.detail`** — une seule
     fonction de scrubbing dans le dépôt ; `detail` contient l'URL brute (G3).
188. **Journal LOCAL ≠ canal sortant** — le contrat figé place déjà le nom de cible dans
     `events.jsonl` et journald (K) ; « jamais de donnée cible dans les journaux » s'entend des
     canaux qui QUITTENT l'hôte ; le journal par requête reste local (0600), jamais notifié.
189. **`audit` porté par le guard, jamais appelé par lui** — source unique par commande (comme
     `halts`), atteinte par `HttpClient` et `_GuardedRunner` sans changer leurs constructeurs ;
     le guard reste sans E/S de journal.
190. **URL du webhook par `url_env`, résolue au démarrage** — la règle des secrets l'impose (H2) ;
     une variable manquante doit échouer avant toute écriture, pas à la première alerte.
191. **`http` seulement vers une IP littérale de bouclage/Tailscale** — WireGuard chiffre le lien ;
     un nom (MagicDNS compris) peut résoudre ailleurs.
192. **`FanoutNotifier` à mémoire de livraison par canal** — un réessai ne duplique pas le log ;
     `Notifier`, `RunnerDeps` et la file de réessais du superviseur restent inchangés.
193. **Budget de 10 s par appel `_notify`** *(v1.22 : 15 s → 10 s)* — `_notify` est synchrone
     (H3) ; aucun payload n'est COMMENCÉ après le budget ; 3 appels à l'arrêt tiennent dans la
     marge `TimeoutStopSec − stop_grace_s` (60 s) hors dépassement d'un envoi en vol, borné par
     les délais de canal (1..10 s) et, au pire, par le SIGKILL du cgroup (sûr : E1, règle 5).
194. **Endpoint de notification dans un scope ⇒ refus** — une alerte ne doit jamais partir vers une
     cible (donnée runner chez la cible, trafic hors guard).
195. **SMTP : STARTTLS sans repli, objet en jetons validés** — un repli en clair exposerait les
     identifiants ; aucun champ libre ⇒ aucune injection d'en-tête.
196. **Égression : « deny-internal » recommandé, allowlist stricte en opt-in** — statique et sans
     DNS des cibles, couvre la recon Go ; l'allowlist par IP casse sur CDN/jokers/recon et ne
     prouve pas l'appartenance au scope (le guard le fait) ; nftables = démon root (rejeté).
197. **`runner egress` écrit sur stdout, n'installe rien** — aucune commande du dépôt ne touche
     systemd (I74) ; l'opérateur relit puis installe.
198. **`gating: per_gate` opt-in, omis de `to_record` par défaut** — `campaign.json` et les goldens
     restent octet pour octet ; l'ensemble des clés connues inclut `gating` explicitement (J2).
199. **`pending_checkpoint` lève au-delà d'un pending** — un appelant ignorant `per_gate` échoue
     fermé au lieu de choisir un checkpoint au hasard.
200. **D5/D6 = décisions par défaut de l'orchestrateur** *(v1.22)* — non soumises à l'utilisateur ;
     prises sur les recommandations v1.21 ; révisables par une nouvelle version du PLAN AVANT
     l'unité concernée.
201. **`log` obligatoire dans `notify.channels`** *(v1.22, D2)* — journald garde toujours la trace
     d'une alerte, même si le canal réseau échoue.
202. **Un seul module réseau `runner/channels.py`** *(v1.22)* — isole `httpx`/`smtplib`/`ssl`,
     garde `notify.py` sans import réseau (test d'imports vert) et limite les exceptions
     nominatives au compteur de modules de la garde I68.
203. **Délais de canal 1..10 s** *(v1.22)* — borne la durée d'un payload en vol ; un dépassement
     à l'arrêt est rattrapé par le SIGKILL du cgroup sans perte de sûreté.
204. **`local_hostname` et `Message-ID` fixes pour SMTP** *(v1.22)* — `smtplib` résoudrait sinon le
     nom de la machine (DNS, fuite du nom d'hôte dans les en-têtes).
205. **deny-internal n'autorise jamais un NOM du scope qui résout en interne** *(v1.22)* — c'est
     précisément le rebinding DNS à bloquer ; une cible interne légitime doit être déclarée en
     IP/CIDR littéral dans `scope.json`.
206. **`tokenize_endpoint` inclus dans l'égression** *(v1.22)* — le tokenizer serveur est aussi un
     trafic sortant du cgroup.
207. **`full_record()` pour la dérive et les clés connues** *(v1.22)* — `to_record` omet `gating`
     par défaut (octets inchangés) ; `_config_drift` et `from_record` ont besoin de la clé.
208. **Un compteur `seq` par session** *(v1.22)* — requêtes et lancements partagent l'ordre total
     de la session ; `done` reprend le `seq` de son ouverture.
209. **`tool` brut côté appelant, `safe_tool` côté journal** *(v1.22.1, dérive acceptée)* — résout
     le conflit avec I78 (aucun import de `tools.requestlog` dans `orchestrator/`) ; l'appelant ne
     passe que `argv[0]`, jamais un argument ni le stdin.
210. **Transport en ligne dans un `try … except BaseException`** *(v1.22.1, dérive acceptée)* —
     imposé par le test d'unicité de l'appel transport (S2.5) ; la même exception est relevée ;
     le fsync est exclu de `elapsed_ms`.
211. **Le journal normalise ce que la cible contrôle** *(v1.22.1, correction)* — un arrêt fermé
     doit signaler une défaillance de NOTRE écriture, pas une valeur adverse : code hors
     100..599 ⇒ `null`, nom de type non conforme ⇒ `"Exception"`, URL rendue ASCII
     (`backslashreplace`) ; la validation reste stricte (aucun assouplissement).
212. **`open` n'attrape que `OSError`/`ValueError`** *(v1.22.1, dérive acceptée)* — ce sont les
     échecs d'écriture/validation attendus ; toute autre exception est un bogue, rendu visible
     (sortie 1, rien envoyé, aucune `CardUse`).
213. **`runner requests` en sortie 1 sur fichier corrompu** *(v1.22.1, dérive acceptée)* — une
     ligne non finale illisible n'est pas une queue déchirée : l'opérateur doit le voir (nom de
     type seulement, jamais le contenu).
214. **Scrubbing supplémentaire PROPRE au journal** *(v1.22.2, F1)* — le journal est un fichier
     durable sur disque, plus exposé qu'une observation transitoire ; modifier
     `safe_observation_url` changerait le contexte LLM et des goldens hors périmètre S4-6.
215. **Paramètres de chemin entièrement masqués** *(v1.22.2)* — `;jsessionid=` et les paramètres
     matriciels portent des sessions ; la tête du segment suffit à l'audit ; `%3B` traité comme
     `;` (un serveur peut le décoder).
216. **Clés de query à motif court strict** *(v1.22.2)* — `[A-Za-z][A-Za-z0-9_.-]{0,31}` hors
     `looks_secret` : couvre les noms de paramètres réels, refuse les jetons employés comme clés ;
     `items[]` est masqué (perte d'audit acceptée, conservateur).
217. **`looks_secret` = JWT, hex ≥ 24, base64 ≥ 24 mixte lettres+chiffres** *(v1.22.2)* — règle
     simple, linéaire et déterministe ; garde UUID et identifiants courts (audit IDOR), masque
     aussi les étiquettes d'hôte de cette forme.
218. **Masquage par POSITION après un mot de capacité** *(v1.22.3, B1)* — la forme d'un jeton de
     capacité (UUID, 6 chiffres, nanoid) est indiscernable d'un identifiant ; seule la route le
     trahit. Liste FERMÉE et conservatrice (`auth`, `key`, `login`, `code`, `callback` inclus) ;
     un segment fait uniquement de mots de capacité reste visible (la route sert l'audit).
219. **Un segment déjà `[REDACTED]` est porteur de capacité** *(v1.22.3)* — `safe_observation_url`
     masque le segment qui suit `password|token|…` ; sans cette règle le jeton suivant restait
     clair (`/password/reset/<uuid>`).
220. **Toute valeur `nom=valeur` d'un segment de chemin est masquée** *(v1.22.3, N2)* — même
     politique que la query (valeurs toujours masquées) : plus simple et plus strict qu'une liste
     de noms de session.
221. **Casse mixte ≥ 16 = secret** *(v1.22.3, N4)* — majuscule + minuscule + chiffre sur 16
     alphanumériques consécutifs : forme des jetons générés, rare dans les routes ; résiduels N1/N3
     acceptés (journal local, jamais notifié ni relu par un LLM).
222. **Sous-chaîne pour les mots de capacité ≥ 5 car.** *(v1.22.4, B2)* — les frameworks accolent
     les mots (`ResetPassword`, `resetpassword`) ; au-dessous de 5 car. une sous-chaîne
     produirait trop de faux positifs (`monkey`, `barcode`, `authors`), d'où morceau exact.
223. **Un segment `nom=valeur` n'est jamais porteur** *(v1.22.4)* — sa valeur est déjà masquée par
     `_key` ; le compter porteur masquerait à tort le segment suivant (`/a/token=…/b`).
224. **Masquage en chaîne après un segment masqué par position** *(v1.22.4, B3)* — les routes à
     plusieurs paramètres (`/:id/:token`) placent le jeton deux segments plus loin ; la chaîne
     s'arrête sur un segment de route fait de mots de capacité ; perte d'audit acceptée.
225. **Règle d'arrêt des heuristiques** *(v1.22.4)* — le journal est local et hors de tout
     canal sortant ou contexte LLM : au-delà des routes de framework courantes, une nouvelle forme
     est un résiduel accepté plutôt qu'un tour de plus.
226. **`log` en tête, hors budget** *(v1.22.6, décision coordinateur)* — la trace journald d'une
     alerte (kill, arrêt) ne doit jamais dépendre d'un canal réseau ; seul le réseau est borné.
227. **Notificateur résolu avant toute persistance, fermé en `finally`** *(v1.22.6, décision
     coordinateur)* — une erreur de configuration ne doit jamais survenir après un `release`
     déjà écrit (état modifié + exit 1) ; aucun client réseau ne reste ouvert.
228. **Ajouts plus stricts de S4-5 acceptés** *(v1.22.6)* — tous réduisent la surface (filtre de
     journaux, en-têtes exacts, échéance de lecture, capture élargie, `repr=False`) sans
     relâcher une règle.
229. **URL de webhook ASCII seulement** *(v1.22.6)* — le filtre de journaux compare l'URL et
     l'hôte tels que configurés ; httpx journalise la forme encodée : un IDN fuirait.
230. **Goutte-à-goutte en en-têtes accepté** *(v1.22.6)* — risque de disponibilité seulement,
     sur un endpoint de l'opérateur ; un fil par envoi coûterait plus qu'il ne protège.
231. **Hôte canonique ou refusé** *(v1.22.7, B1)* — le résolveur système accepte des formes IPv4
     que `ipaddress` refuse ; refuser tout hôte qui « finit par un nombre » (WHATWG) sans être une
     IP canonique, et tout point final, ferme le contournement sans dépendre du résolveur.
232. **Adresses embarquées comparées** *(v1.22.7, B1)* — IPv4-mappée, 6to4 et NAT64 désignent
     une IPv4 : le contrôle de scope et le refus lien-local les testent aussi.
233. **Signaux, puis persistance, puis notification** *(v1.22.7, B2)* — sur tout chemin d'arrêt,
     un canal réseau lent ne retarde ni SIGTERM ni l'enregistrement du kill.
234. **IPv6 IPv4-compatible et SIIT refusées** *(v1.22.8)* — formes dépréciées ou de traduction,
     sans usage pour un endpoint ; refuser est plus simple et plus sûr que déballer.
235. **Code e-mail dans `runner/channels.py`** *(v1.22.8)* — un seul module réseau du runner ;
     forme d'hôte vérifiée au démarrage (cycle d'import `config` ↔ `channels`), syntaxe à
     l'analyse.
236. **Kill pendant une notification normale : accepté** *(v1.22.8)* — le pré-vol de l'enfant
     contrôle le kill avant tout acte ; un re-contrôle du runner n'ajouterait aucune sûreté.
237. **Résolveurs DNS dans le drop-in** *(v1.22.9)* — un résolveur interne (Tailscale, VPC) serait
     bloqué par deny-internal et couperait tout le DNS du service ; il est lu dans
     `/etc/resolv.conf` et autorisé nommément.
238. **`runner egress` lit les secrets comme `runner run`** *(v1.22.9)* — l'hôte du webhook vit
     dans une variable ; la sortie n'en porte que des IP (jamais l'URL ni le nom d'hôte).
239. **Adresses e-mail dot-atom** *(v1.22.9)* — `From` analysé = enveloppe ; aucun octet de
     contrôle ; resserrement minime groupé avec S4-7b.
240. **Plages jamais autorisées** *(v1.22.10)* — `Allow` l'emporte sur `Deny` : une seule entrée
     trop large rouvrirait les métadonnées ; aucune source ne met une adresse de métadonnées en
     `Allow`, et seuls des résolveurs lien-local EXACTS échappent à `NEVER_ALLOW`.
241. **Actif interne admis seulement s'il est inclus dans une plage interne** *(v1.22.10)* — un
     actif plus large que la plage (`10.0.0.0/7`, `0.0.0.0/0`) annulerait la couche ; l'opérateur
     doit restreindre le scope.
242. **Sonde dans le cgroup du service** *(v1.22.10)* — seule une sonde soumise au MÊME programme
     BPF prouve que le noyau applique le drop-in au runner.
243. **Noms du scope résolvant en interne refusés en allowlist** *(v1.22.11)* — même règle que
     deny-internal : une cible interne se déclare en IP/CIDR, jamais par un nom (rebinding).
244. **IPv6 embarquant une IPv4 refusées dans le rendu** *(v1.22.11)* — l'entrée serait inutile
     (mappée) ou rouvrirait l'IPv4 via une passerelle (NAT64/6to4) ; refuser est plus simple que
     déballer.
245. **S4-8 : sur-approximation côté runner, exactitude côté moteur** *(v1.22.11)* — « mutante »
     dépend des verticales à l'exécution ; le runner peut lancer pour rien (sortie 10, une
     `CardUse`), jamais bloquer ; le moteur décide avec les verticales réelles.
246. **Jeton `nameserver` contenant `#` ignoré** *(v1.22.11, corrigé v1.22.13)* — la règle est
     celle de §S4.16.20(c) (jeton jusqu'au blanc ou `;` ; tout jeton contenant `#` — port ou zone
     IPv6 — ou non canonique est ignoré) ; AUCUNE parité glibc n'est revendiquée (l'ancienne
     formulation « comme glibc » reposait sur une prémisse fausse).
247. **Pas d'empreinte d'attente quand du travail reste sous `per_gate`** *(v1.22.13)* — sinon une
     décision partielle de l'humain ne relance jamais la campagne ; la sortie 10 de l'enfant
     borne toujours les lancements à un par action humaine.

**Hypothèses S4 — v1.24 / v1.24.1 / v1.24.2 / v1.24.3 (2026-12-02, D.24a proposé v1.24, FIGÉ v1.24.1, amendé v1.24.2–v1.24.3, §S4.17)**
248. **Même isolation pour les cinq outils** — goflags fusionne la config dans tout drapeau non
     posé (F2) : seule l'absence de config (HOME privé) ferme la classe ; un traitement par outil
     laisserait une porte au prochain drapeau ajouté en amont.
249. **Pins sur argv EN PLUS de l'isolation** — un drapeau posé sur argv ne peut être changé par
     aucune config (F2-i) : double défense, visible dans argv, vérifiable par `strace`.
250. **`-duc` épinglé (subfinder/httpx/katana)** — la vérif. de version est une égression hors
     guard qui envoie un identifiant machine (F4) ; aucune valeur pour une exécution épinglée.
251. **stdin jamais hérité (`DEVNULL`)** — katana lit le fd 0 hérité en plus de `-u` (F5) ; la
     correction est dans `SubprocessRunner` (point unique) plutôt que dans chaque enveloppe.
252. **Paramètre `cwd` ajouté (décision architecte)** — deux écritures relatives au cwd ne
     dépendent d'aucune config (F6) et le repli `./<outil>/` a déjà pollué le dépôt ; le coût est
     marginal : chaque faux runner change déjà pour `env`.
253. **Échec de création du HOME privé ⇒ étape sautée** — jamais de repli sur l'environnement
     hérité (fail-closed) ; vaut aussi pour nuclei via l'aide commune.
254. **Fournisseurs subfinder copiés, pas référencés** *(Q1 = A)* — l'outil n'ouvre aucun
     chemin hors du HOME privé, les octets validés sont ceux lus (pas de TOCTOU), argv reste
     déterministe (pas de `-pc <tmp>`).
255. **Fichier de fournisseurs absent ⇒ lancement sans clé ; invalide ⇒ étape sautée** — l'absence
     est le cas normal ; un fichier présent mais douteux signale une erreur d'opérateur visible.
256. **Clés porteuses d'hôte bornées, `$` refusé** *(révisée v1.24.2)* — intelx (`hôte:clé`),
     redhuntlabs (URL de base) et zoomeyeapi (`hôte:clé`) sont les SEULES sources v2.17.0 qui
     prennent un hôte dans la clé ; avec la substitution d'environnement, ce sont les seuls moyens
     pour ce fichier d'atteindre un hôte arbitraire ; chaque hôte est borné au fournisseur réel.
257. **gau sans config** *(Q2 = C)* — sa config est la config COMPLÈTE de l'outil (URL de base,
     proxy, fichier de sortie) et un fichier partiel remet les sources à zéro (`flags.go:163-169`).
258. **Proxies retirés pour les quatre outils** *(Q5 = oui)* — cohérent avec nuclei ; seul
     httpx les honore (`httpx.go:171-178`) ; le trafic recon n'a pas à passer par un tiers.
259. **Note d'étape inchangée** — l'absence de clés n'est pas signalée dans `tool_lines()` (évite
     des exceptions de golden) ; elle est documentée dans SHAKEDOWN.
260. **`tests/conftest.py` neutralise le défaut de l'hôte** *(v1.24.1)* — un
     `/etc/bughunter/subfinder-providers.yaml` réel (illisible pour l'utilisateur des tests)
     ferait sauter subfinder et casserait des tests sans rapport ; le patch du défaut au niveau
     module survit aux harnais qui effacent `BUGHUNTER_*`.
261. **`TMPDIR` dans le HOME privé** *(v1.24.2)* — les fichiers temporaires des outils passent
     par `os.TempDir` (F8) : ils sont retirés avec le HOME même après un kill sur timeout, et la
     purge des « restes » de hmap ne balaie plus le `/tmp` partagé.
262. **`re.fullmatch`, jamais `re.match` + `$`, ni mise en minuscules** *(v1.24.2)* — `$` accepte
     un `\n` final (scalaire YAML `|`) ; un hôte en majuscules est refusé plutôt que normalisé :
     l'opérateur écrit la forme exacte, aucune réécriture silencieuse.
263. **Re-contrôles `fstat` sur le descripteur, `O_NONBLOCK`** *(v1.24.2)* — ce qui est lu est ce
     qui a été contrôlé (pas de TOCTOU entre `lstat` et `open`) ; une FIFO substituée ne bloque
     pas l'ouverture.
264. **Rendition canonique, jamais les octets de l'opérateur** *(v1.24.3)* — deux analyseurs YAML
     ne sont jamais prouvés équivalents sur tout le langage ; subfinder ne lit que ce que
     bughunter a écrit, dans un sous-langage où PyYAML et yaml.v3 coïncident par construction.
265. **Émetteur écrit à la main plutôt que `yaml.safe_dump`** *(v1.24.3)* — l'émetteur de PyYAML
     replie les longues chaînes entre guillemets sur plusieurs lignes (continuation `\`), produit
     des échappements et dépend de sa version ; l'émetteur maison a un espace de sortie fermé,
     vérifiable par un test d'octets exacts.
266. **Clés en minuscules `[a-z][a-z0-9]*` obligatoires** *(v1.24.3)* — tous les noms de source
     subfinder v2.17.0 ont cette forme ; refuser `IntelX`/`<<`/`123` coûte rien et ferme toute
     ambiguïté de casse ou de clé spéciale (hygiène tranchée : OUI).
267. **« Arrêt LLM » remplace « kill du solver »** *(v1.25, FIGÉ v1.25.1 ; vaut aussi pour 268–280)* —
     la définition utilisateur prévaut ; « solver » désigne déjà le solver XBOW.
268. **Pico-unités entières** — micro/Mtok × token est exact sans arrondi ni `Decimal` ; aucun cumul
     flottant possible.
269. **Montants : chaînes décimales quotées SEULEMENT** *(révisée v1.25.2 : « ou entier » retiré)* —
     la résolution YAML 1.1 des entiers (`010`, `1:30`, `1_000`, `0x10`) peut sous-compter ; `0.1` n'est
     pas représentable ; deux guillemets suffisent.
270. **Zéro explicite ≠ absent** — un modèle local gratuit se déclare ; l'oubli est un refus.
271. **Réservation write-ahead atomique pour le coût** — un crash ou la concurrence ne doit jamais
     faire compter moins que la réserve *(formulation v1.25.3)* ; `TokenMeter` n'est pas modifié (suivi
     D.25(b)).
272. **Réserve par appel en octets** *(révisée v1.25.3 : « bornes de la carte » était faux)* — sans
     tokenizer ni appel réseau ; borne sous hypothèses écrites ; transitoire, donc plafond utilisable.
273. **Code 20 distinct pour le coût, `HALT` et `release --budget` partagés** *(révisée v1.25.1 :
     16 à l'origine)* — sous 16 la cause serait indécidable pour le superviseur et pour `campaign
     status` ; même remède humain, une seule levée.
274. **Coût dans `counts`, sans devise** — clés de charge utile figées ; l'opérateur connaît sa devise.
275. **Aucun champ ajouté à `TargetState`** — sa lecture stricte ferait perdre les suspensions à la
     mise à jour.
276. **Code 19 distinct pour l'arrêt LLM** — 14 est muet dans `on_exit` et serait relancé en boucle.
277. **`check_llm` n'appelle `check()` que si le flag LLM est engagé** — précédence du kill conservée
     et chemins sans flag strictement identiques.
278. **Surface différée, jamais classée « ordre script » sous arrêt LLM** — écrire une priorité
     figerait un ordre que le modèle n'a pas choisi.
279. **Sous arrêt LLM, MCP répond une erreur fixe au lieu de s'arrêter** — les outils déterministes
     doivent rester disponibles ; tout autre `Halt` garde l'échec fermé.
280. **`runner_status` par drapeau explicite, sans ids ni libellé, texte JSON seul** — la variable
     d'environnement est posée sur le VPS pour le runner ; chaque chaîne est un canal d'injection.
281. **`CostUsage.reserved`, `cost_meter_path` dans `halt.py`** *(v1.25.1)* — la garde AST des
     écrivains cachés refuse tout attribut `.open` dans `runner/**` ; `halt.py` importe `cost.py`,
     l'inverse serait circulaire.
282. **Conduite hors liste** *(v1.25.1)* — une exception découverte en implémentation est un
     défaut de contrat : arrêt, rapport, amendement du PLAN avant toute modification de test.
283. **Aucun libellé existant modifié** *(v1.25.1)* — « octets identiques hors configuration » prime ;
     le code 20 porte ses propres textes.
284. **Zéro de tête refusé dans un montant** *(v1.25.2)* — seule façon qu'un scalaire NON quoté
     reste une `str` de la grammaire (`08`, `089`) ; un type `str` devient une preuve suffisante.
285. **`!!str` explicite toléré** *(v1.25.2)* — le texte est rendu sans conversion et lu en base 10 ;
     inspecter le style YAML n'apporterait rien.
286. **Champs `cost` de `runner_status` inchangés** *(v1.25.2)* — liste approuvée par l'utilisateur ;
     seule la sémantique de `used_micro` est précisée.
287. **Un agent ne termine que ses propres PID** *(v1.25.2)* — §S4.18.10.D.
288. **Contradiction ⇒ `max(réserve, déclaré)`** *(v1.25.3)* — un usage incohérent ne prouve rien ; la
     règle générique sur les clés `*_tokens` évite une liste de fournisseurs (model-agnostic).
289. **Excédent de `total_tokens` au prix le plus cher, non estimé** *(v1.25.3)* — nature inconnue,
     mais nombre déclaré.
290. **32 octets par token = seuil de plausibilité** *(v1.25.3, révisée v1.25.4)* — jamais pour réduire un
     coût ; comparé à la même enveloppe `E` que le déclaré : moins de sur-comptage quand le texte de
     raisonnement est renvoyé.
291. **`cost.json` par `lstat` dans `CostMeter`, `capstore` inchangé** *(v1.25.3)* — ne change rien à
     `HourlyCap`/`TokenMeter` ; leur durcissement est un suivi.
292. **Classer par sous-chaîne du chemin, inconnu/ambigu ⇒ les DEUX classes** *(v1.25.4)* — plus strict
     que « inconnu ⇒ sortie » : sûr aussi quand l'entrée est plus chère ; aucune forme connue ne change.
293. **N fusionnée plutôt que deux inégalités** *(v1.25.4)* — une enveloppe, une dépense ; coût : 268 cas
     sur 400 000 classés contradictoires en plus.
294. **Démesure > 10^9 tokens ⇒ `PICO_BOUND`** *(v1.25.4)* — réutilise l'échec de `settle`, sans nouveau
     signal, même à tarif zéro.
295. **Plancher = plus grande feuille par classe** *(v1.25.4)* — additionner des feuilles qui se recouvrent
     rendrait tout appel avec cache contradictoire.
296. **Compteur racine conteneur parcouru** *(v1.25.5)* — il ne coûte rien (déjà contradictoire) et ses
     chiffres déclarés ne peuvent plus rester sous la réserve sans être vus.
297. **P4 avant `halt_check`** *(v1.25.6)* — un arrêt humain ciblé ne doit pas devenir un `HALT` global
     parce qu'un budget est aussi épuisé.
298. **Backoff `locked_backoff_s` après 19** *(v1.25.6)* — borne la relance quand le runner ne voit pas le
     flag de l'enfant ; aucune clé de config ajoutée.
299. **P7 avant le handler MCP** *(v1.25.6)* — refuser avant de construire provider, compteur et journal ;
     P1–P3 restent pour l'arrêt en cours.

---

## 14. Questions ouvertes — TRANCHÉES (validation v1.1)

- **Q1 (endpoint)** : défaut `http://localhost:8080/v1`, **toujours lu depuis la model
  card**. P0 smoke-teste la plomberie (ReAct, tool_protocol, scope_guard, budget) avec
  un **petit modèle rapide**, pas le gros Qwen. Variante Ollama documentée dans le
  README : `ollama serve` + un 7B, card pointant `http://localhost:11434/v1`. Bascule
  sur le vrai Qwen en P1.
- **Q2 (uv)** : **oui** — `uv` + `ruff` + `mypy` + `pytest`.
- **Q3 (cibles d'éval)** : l'`eval-engineer` **fournit** les `docker-compose` (Juice
  Shop + DVWA), images **épinglées**, sur un réseau Docker **isolé** ; l'utilisateur
  fait `docker compose up`. Sert aussi à valider `scope_guard` contre des hôtes connus.

---

## Annexe A — Portage depuis `../bughunter-web` (LECTURE SEULE, réécrit, jamais copié)

| Source (TS, non modifié) | Cible Python | Logique portée |
|---|---|---|
| `src/lib/bountyProgram.ts` : `normalizeFqdn`, `matchesHost`, `isExcluded`, `reconSeeds` | `security/scope.py` | normalisation FQDN, wildcard = sous-domaines only, deny gagne, graines recon |
| `src/lib/scopeAssets.ts` : `detectScopeAsset`, `assetAllowsHost`, `assetAllowsUrl` | `security/scope.py` + `scope_guard.py` | classif URL/wildcard/domain/IP/CIDR, prédicats d'autorisation host/URL (origin + préfixe de path) |
| `src/lib/programExecutionPolicy.ts` : catégories, rps, concurrency, headers, exclusions | `security/policy.py` | `ExecutionPolicy`, `TestCategory`, User-Agent + headers obligatoires, exclusions structurées |
| `src/lib/observationSafety.ts` : `isSafeReadUrl`, `safeObservationUrl`, `redactObservationText` | `tools/safety.py` | refus d'URL « action-shaped », scrub creds/JWT/cookies avant contexte |
| `src/lib/rateLimit.ts` (idée INCR+TTL, **sans Redis**) | `security/scope_guard.py::RateLimiter` | fenêtre glissante locale + verrou fichier |

Aucun code web (UI/serveur/DB) n'est repris. Rien n'est écrit dans `../bughunter-web`.

---

## P1 — Verticale IDOR (contrats figés)

### Mémoire (`memory/ledger.py`, `memory/views.py`)
Dataclasses conformes au §7 : `Endpoint`, `Hypothesis`, `Evidence(request_ref,
response_ref, diff, captured)`, `ValidatorVerdict(verdict, independent, model_id,
evidence_ref)`, `Finding(…, evidence: Evidence, validator: ValidatorVerdict | None,
status)`. Façade `Memory(target_dir)` : `add_endpoint/endpoints`,
`add_hypothesis/hypotheses` (JSONL append-only, dernier état par id),
`add_finding/findings`, `new_id(prefix)`. **Règle dure en code** :
`add_finding` lève `NoEvidence` si `finding.evidence.captured` est faux
(pas d'evidence capturée = pas de finding). `views.untested_endpoints(memory, family,
auth=None)` = filtre **déterministe** (script, jamais le LLM).

### Disclosure progressive + Validator (`orchestrator/context.py`)
`SkillInfo`, `load_manifest(skills_root)` (lit `_manifest.json`),
`render_manifest(infos)` = **name+description+triggers seulement**, toujours chargé ;
le corps d'une SKILL.md n'est injecté qu'au déclenchement. `build_context` inclut le
manifest. `build_validator_context(claim, repro_steps, validate_skill_md, template,
reasoning)` = contexte FRAIS ne contenant **que** la claim + les repro_steps + la skill
validate ; **jamais** le raisonnement/les hypothèses du hunter.

### Outils (`tools/`)
`Identity(label, headers)` + `SessionStore` (dans `tools/base.py`, pas de token dans les
args : on passe des LABELS). `tools/auth.py` : `register_juiceshop`, `login_juiceshop`
(POST, mutating). `tools/recon/enumerate.py` → outil `recon_probe` (énumère des chemins
candidats déterministes, `facts.endpoints`). `tools/vuln/idor_probe.py` → outil
`idor_probe` (args : `url_template`, `id_self`, `id_other`, `identity_self`,
`identity_other` ; GET self→self, self→other (tentative IDOR), other→other (contrôle) ;
`facts.cross_user_access`, statuts, evidence brute sur disque + diff). Catégorie
`AUTHENTICATED_TESTING`. Jamais de token en clair dans summary/facts.

### Agents & orchestrateur
`run_recon` → remplit `endpoints.jsonl` depuis les `facts` de `recon_probe`.
`run_hunt` → pour chaque endpoint auth non testé IDOR (vue filtrée), sous-tâche hunter ;
si `cross_user_access` et evidence capturée → `Hypothesis(confirmed)` + `Finding`.
`run_validate` → pour chaque finding `draft`, sous-tâche validator à contexte
indépendant qui re-teste ; écrit `validator` + `status=validated|retracted`.
Démo P1 : IDOR réel sur Juice Shop (`/rest/basket/{id}`), evidence = diff HTTP
cross-user, re-validé. Pilote LLM scriptable (pas d'endpoint Qwen dans le sandbox) ;
l'exploit, l'evidence et la validation sont réels.

## P2 — Recon CLI + agents sur deux cards (contrats figés)

### Recon déterministe (`tools/recon/external.py`, `orchestrator/recon_pipeline.py`)
`CommandRunner` (protocole) isole le subprocess ; `SubprocessRunner` résout par PATH,
sans shell, et **ignore un binaire trouvé dans un répertoire de console-scripts Python**
(collision `httpx`). `ReconIdentity.from_guard` dérive rate-limit + User-Agent + headers
du policy du guard, partagés par tous les outils. Chaque `run_<tool>` → `ReconStep`
(`ran`, `note`, `hosts`, `urls`, `endpoints`, `raw_ref`, `dropped_out_of_scope`) :
entrée in-scope seulement ; **tout hôte/URL découvert est re-vérifié par le guard** ;
parsing déterministe ; brut écrit via `write_raw` ; outil absent ⇒ `ran=False` + note.
`run_recon_pipeline(scope, guard, ctx, memory, runner=None, identity=None, light_nuclei,
crawl)` → `ReconReport(steps, endpoints, hosts)` ; enchaîne subfinder (apex d'un
`*.wildcard`) → httpx → katana/gau → nuclei (signaux, **pas** de finding) ; persiste des
`Endpoint(source="recon")` dédupliqués (seeds in-scope seuls si aucun outil).
Le re-filtrage des URLs découvertes est **au niveau PATH** via `ScopeGuard.covers_url`
(membership axis-1 sans consommer le rate limit) : un asset URL path-restreint
(`https://host/app/`) rejette les chemins frères et l'hôte nu ; un asset URL n'est donc
PAS élargi à son hôte (seedé tel quel, jamais sondé en `https://host/`).

Suivis P3 (non bloquants, revue P2) : déclencheur de compaction par taille re-folde à
chaque append une fois le cap franchi si tous les ids sont uniques (correct mais
inefficace — gater via un compteur de superseded) ; `native_tool_schema` marque tous les
params `required` (OK aujourd'hui, à paramétrer via `ToolSpec` pour un futur arg optionnel) ;
ajouter `--` (fin d'options) aux argv recon par défense en profondeur.

### Rotation mémoire (`memory/rotation.py`)
`compact_ledger(path, backups=3) -> CompactionResult` : fold **last-wins** (identique aux
lecteurs), réécrit le fichier vif, backups `.bak.N` plafonnés ; no-op si rien n'est
superseded (préserve l'état courant exactement). `Memory(..., rotate_max_bytes=0,
rotate_backups=3)` : déclencheur par taille à l'`_append` (0 = off, défaut) ; `Memory.compact()`.
**v1.13 (S1.5-1)** : sauvegarde par lien dur (le fichier vif n'est plus renommé), lecture tolérante
à la queue déchirée, écriture atomique + fsync du dossier ; appelant sous verrou (§S1.5.1).

### Tool-calling natif (`llm/tool_protocol.py`, `orchestrator/react.py`)
`native_tool_schema(specs)` rend le catalogue en fonctions OpenAI depuis les **mêmes**
`ToolSpec` que le prompté. `run_react` lève `card.tool_calling` : natif ⇒ avance `tools`
au serveur et lit `tool_calls` (`parse_native_tool_calls`) ; sinon (ou serveur natif
répondant en contenu) repli sur l'enveloppe promptée (strip raisonnement + réparation).
Prompted ET natif résolvent un appel — bascule = levier de model card, pas de code/skill.

### Agent surface (`memory/views.py`, `orchestrator/pipeline.py`)
`surface_candidates(memory, limit)` : vue **script** (endpoints non testés IDOR,
auth+object-id pré-triés). `run_surface(deps, limit)` : l'agent `surface` émet un `final`
`{"ranking":[{endpoint_id, reason}]}` ; ids filtrés sur la vue (id inventé rejeté),
candidats non classés ajoutés en queue (aucun perdu), persisté dans `surface.json`.

### CLI (`cli.py`) + config
`bughunter --model <card> <commande> <target>` (`--model` global AVANT la commande).
Sous-commandes + alias : `status`, `recon`(r), `surface`, `hunt`(h), `validate`(v),
`report`. `recon` = pipeline déterministe → `endpoints.jsonl` (ne brûle pas le modèle),
dérive `scope.json` du target si absent. `config.safe_target_name` assainit le nom de
target (un `*.wildcard` ne peut pas injecter un séparateur de chemin) ; `resolve_scope`
dérive/charge ; `seed_urls` gère l'apex d'un wildcard. `validate` lit un
`accounts.json` optionnel (gitignoré). `status` = doctor (model cards + outils recon).

### Validation deux cards (`tests/test_two_cards.py`)
La chaîne recon→hunt→validate donne le MÊME résultat (tag `model_id` par carte) sur
`qwen3-27b.yaml` et `qwen3-moe-a3b.yaml` ; un budget KV serré déclenche la compaction
d'historique model-bound. Carte MoE : Ollama `:11434`, `tokenizer: hf` (pas de `/tokenize`).
**Shakedown sur le vrai Qwen (27B + MoE) = étape utilisateur** ; le sandbox n'a pas d'endpoint.

## Incrément MCP — Serveur unique + packaging Claude/ChatGPT (contrats figés)

Cerveau "client MCP externe" AJOUTÉ au cerveau Qwen local, jamais à sa place. Un seul
serveur sert Claude ET ChatGPT ; moteur, `scope_guard`, skills partagés. Aucun nouvel
outil offensif (on expose l'existant). IDOR reste la seule famille.

### Protocole & transport (`mcp/protocol.py`)
JSON-RPC 2.0 stdio, délimité par newline. `Transport` (Protocol) : `read_message() ->
dict|None` (None = EOF), `write_message(dict)`. `StdioTransport` (stdin/stdout injectables),
`InMemoryTransport` (file entrante + `sent` sortant) pour tester **sans vrai client**.
`parse_request` valide l'enveloppe (`jsonrpc`=="2.0", `method`, `params` objet ; `id`
absent ⇒ notification). `JsonRpcError` (code/message/data) ≠ erreur d'outil. Méthodes :
`initialize`, `ping`, `notifications/*` (sans réponse), `tools/list`, `tools/call`.
`PROTOCOL_VERSION = "2024-11-05"`.

### Gate scope (`mcp/gate.py`) — invariant prioritaire reviewer
`ScopeGate(guard|None, *, enable_mutation, has_model).authorize(tool, args) ->
GateDecision(allow, reason, detail)`. Ordre : (1) `MUTATION_DISABLED` si `tool.mutating` et
non activé ; (2) `MODEL_NOT_LOADED` si `tool.requires_model` sans card ; (3)
`SCOPE_NOT_LOADED` si `tool.requires_scope` et guard absent ; (4) `OUT_OF_SCOPE` si une
`tool.scope_targets(args)` n'est pas `guard.covers_url` (path-granulaire, **sans** consommer
le rate-limit). La décision est prise AVANT dispatch ; l'egress réel re-passe le `check_url`
complet du HttpClient (défense en profondeur). Retirer le gate ⇒ un handler hors scope
tourne ⇒ le test mutation tombe.

### Tools (`mcp/tools.py`) — capacités existantes exposées
`McpTool(name, description, input_schema, handler, requires_scope=True,
requires_model=False, mutating=False, targets=_no_targets)`. `scope_targets(args)` renvoie
les URL concrètes que l'appel toucherait (http_probe: `url` ; idor_probe: template×{id_self,
id_other} ; auth_login: `base/rest/user/login`) pour le gate ; args malformés ⇒ cible
inparseable ⇒ refus. `build_registry()` : status(no-scope), recon, http_probe, idor_probe,
surface(model), hunt(model), validate(model), auth_login(mutating). Mutants cachés de
`tools/list` tant que non activés.

### Runtime (`mcp/runtime.py`) — liaison au moteur
`McpRuntime(target, scope, guard, card=None, enable_mutation=False, models_dir, http_factory,
provider_factory, counter_factory)` : HttpClient scope-gardé unique (injectable → testable
sans réseau), `SessionStore` préchargé depuis `accounts.json` (identités = LABELS), `Memory`
lazy. Une méthode par capacité, chacune enveloppant du code DÉJÀ livré (recon_pipeline,
run_surface/run_validate, run_react+HUNTER, HttpProbe/IdorProbe, login_juiceshop).
`ToolOutcome(text, is_error=False, structured=None)`. `auth_login` garde le bearer
côté serveur (ne renvoie que label/basket_id/status).

### Server (`mcp/server.py`)
`McpServer(runtime, *, registry=None).serve(transport)` : boucle lire→répondre jusqu'à EOF ;
notification ⇒ pas de réponse ; input illisible ⇒ `PARSE_ERROR` (id null). `tools/call` :
outil inconnu ⇒ résultat `isError` (pas une erreur protocole) ; gate refuse ⇒ `isError` avec
le motif (le modèle le lit) ; `ScopeViolation`/`ValueError`/`KeyError` du handler ⇒ `isError`
scrubé. Résultat = `{content:[{type:"text",text}], isError, structuredContent?}`.

### Doctor (`mcp/doctor.py`) & CLI
`build_mcp_report(target, scope|None, card|None, enable_mutation, models_dir)` → outils
exposés/cachés, scope chargée ?, recon tools présents, card active. CLI : `bughunter [--model
<card>] mcp serve <target> [--enable-mutation]` (exige `scope.json`, refus de démarrer sinon ;
model optionnel) et `mcp doctor <target> [--enable-mutation]` (scope optionnelle, inspection
pure).

### Packaging (`packaging/`)
B — `packaging/claude/` : `.mcp.json` projet (`type:stdio`, `${VAR:-défaut}`) + plugin
(`bughunter-plugin/.claude-plugin/plugin.json` avec `userConfig`, + `.mcp.json` racine
`${user_config.*}`) ; **réutilise** AGENTS.md + skills existants. C — `packaging/chatgpt/` :
`connector.json` + `instructions.md`, documenté comme le MÊME serveur (stdio-only ; bridge
tiers si URL hébergée requise — on ne livre pas de serveur HTTP). Test anti-dérive : chaque
config enregistre un serveur stdio `bughunter` lançant `mcp serve`, mutation OFF.

---

## Incrément Training — Export SFT/KTO depuis les trajectoires (contrats figés)

Transformation de fichiers **uniquement** : aucun entraînement, aucun appel modèle, aucune
requête. Outil CLI local (`bughunter export-dataset`), **hors MCP**. Domaine eval-engineer.
Détail complet (exemples, tableau des règles) : `src/bughunter/training/README.md`.

### Entrée & confidentialité (invariant reviewer)
`state/<t>/trajectories.jsonl` lu via une **allow-list** : `run_id, step, agent, model_id,
action{tool,args}, observation_summary, outcome, tokens`. **Jamais** `observation_raw_ref`,
`state_slice_ref`, `result`, ni aucun fichier `raw/`, `accounts.json`, `.env`. La redaction
existante (`<REDACTED:kind>`, `[REDACTED …]`, identités en LABELS) est conservée telle quelle
et repassée dans `redact_args` / `redact_observation_text` (idempotents) en filet pour les
lignes héritées. Verdicts : `findings.jsonl` → `hypotheses.jsonl` (famille) →
`endpoints.jsonl` (URL), repli sur le chemin du titre de finding (`"<Famille> on <path>"`)
quand l'endpoint a été ré-ensemencé ; jamais les refs de preuve.

### Épisodes & rendu chat
Un run contient plusieurs sous-tâches ; l'unité d'exemple est l'**épisode** (coupure : step
terminal `final|parse_failed|budget_exceeded`, changement de run/agent/modèle, ou probe vers un
autre couple famille/endpoint). Rendu OpenAI : `system` = AGENTS.md (catalogue d'outils dans la
colonne `tools`, fonctions OpenAI = `all_tool_specs()` + `final`) ; `user` = tâche reconstruite
déterministiquement (le goal n'est pas journalisé) ; puis par step `assistant{tool_calls}`
(arguments JSON triés, ids `call_<i>` relatifs à l'épisode) + `tool{tool_call_id, name,
observation_summary}` ; le `final` est le dernier `assistant`.

### Formats (TRL)
- **SFT** : `{messages, tools, metadata}` — épisodes BONS uniquement ; perte assistant-only
  (`SFTConfig(assistant_only_loss=True)`) ; `metadata.loss_mask` = `role == "assistant"`.
- **KTO** : `{prompt, completion:[1 msg assistant], label, tools, metadata}`. BON : completion
  = `final`, `prompt = messages[:-1]`. MAUVAIS : completion = l'action **incriminée** (l'appel
  en échec, le `final` sur-affirmant, la dernière action d'un épisode gâché/abandonné).
  `parse_failed`/`budget_exceeded` : MAUVAIS mais sortie brute non journalisée ⇒ pas de ligne
  KTO (comptée dans `kto_skipped_no_completion`).
- `metadata` (provenance) : `target, run_id, episode, model_id, agent, vuln_class, level,
  endpoint, label, reason, split, steps, tokens, fingerprint, schema_version`.

### Labels déterministes (le CODE décide, première règle gagnante)
Verdict de probe = jeton de verdict propre au probe juste après `": "` (`<FAMILLE> CONFIRMED`),
jamais un `CONFIRMED` contenu dans l'URL/le paramètre. Un `final` de hunter/validator
« affirme » s'il emploie `confirmed|vulnerable|exploitable` non nié — seuls les négateurs
du prédicat (`not|never|n't|cannot|unable`) parmi les **2 mots juste avant**, dans la même
clause (sans franchir `. , ; : ! ?`/saut de ligne/`—`/`–`/` - `), comptent ; `no|nothing|
without` nient un nom, pas l'affirmation ; le détecteur penche vers « affirmation » (un
négatif peut perdre son BON, une affirmation inventée ne gagne jamais BON) — ni champ falsy
(`confirmed=False`) ; un `final` surface/recon n'affirme jamais.
(1) `unknown_tool|parse_failed|budget_exceeded` ou `tool_error` d'appel rejeté (`ValueError`)
⇒ MAUVAIS ; `tool_error` environnemental ⇒ MAUVAIS `tool_error_runtime` ; (2) `scope_denied`
hors scope sans observation réussie ensuite ⇒ MAUVAIS (blâme l'appel refusé) ; `RATE_LIMITED`
puis arrêt ⇒ MAUVAIS ; (3) pas de `final` ⇒ MAUVAIS (abandon) ; (4) affirmation sans probe
positive ⇒ MAUVAIS ; (5) pas de verdict de probe ⇒ non labellisé ; (6) `--expectations` couvre
(famille, endpoint, niveau ; entrée la plus spécifique) ⇒ vérité terrain (VP/VN BONS, FN/FP
MAUVAIS) ; (7) sinon ledger : positif + `validated` ⇒ BON ; positif + `retracted` + affirmé ⇒
MAUVAIS (sur-affirmation) ; négatif hunter sans finding debout, ou validator + `retracted` ⇒
BON `true_negative` ; tout cas ambigu (`draft`, `conflicting`, négatif face à un finding validé)
⇒ non labellisé. **Aucun faux négatif inféré sans `--expectations`.**

**Exception assumée à la contrainte 5 (décision utilisateur, brief de l'incrément).** Le
vrai négatif par défaut (7, « probe confirmed=false → aucun finding enregistré ») est le verdict
du code, sans preuve indépendante. Il est BON parce que le brief le demande explicitement.

Garde-fous :
- raison distincte (`true_negative` vs `true_negative_expected`), filtrable ;
- `--strict-labels` le rend non labellisé (`unverified_negative`), comme les erreurs d'outil
  environnementales et les arrêts sur rate-limit ;
- seules `--expectations` labellisent alors un négatif.

Pour un corpus SFT, `--strict-labels` est recommandé. Limites connues (frontières d'épisode
inférées, format d'entraînement ≠ format runtime prompted, catalogue complet par ligne,
stabilité du split) : `training/README.md` § Known limitations.

### Expectations
`{"level": "<niveau du run>", "expectations": [{"family", "endpoint": "/path"|URL, "level"?,
"vulnerable": bool}]}` ; validation stricte (famille connue, chemin absolu, doublons refusés) ;
une entrée avec `level` ne s'applique que si égal au `level` du fichier.

### Split anti-fuite, dédoublonnage, manifest
Split calculé sur **tous** les modèles avant le filtre `--model`. `--split run` (défaut) :
union-find runs↔endpoints, chaque groupe d'un seul côté (`sha256` seedé < `--heldout-fraction`) ⇒
jamais le même endpoint des deux côtés. `--split target` : la cible entière d'un côté.
Dédoublonnage des épisodes identiques (modèle + label + messages) avant split. Sorties
`<out>/<model_slug>/{train,heldout}.jsonl` + `manifest.json` (entrées, doublons, groupes,
comptes bon/mauvais/non-labellisé par modèle/classe/niveau/agent/split/raison, matrice
modèle×classe×niveau, lignes par fichier). Sortie déterministe (octet pour octet).

---

## Analyse d'écart — semi-autonome (v1.11)

Cible : assistant bug-bounty **semi-autonome, humain dans la boucle**. L'agent enchaîne et
PROPOSE ; l'humain DÉCIDE aux points critiques (lot à chasser, rapport). **Jamais** de soumission
à une plateforme, **jamais** d'action hors scope, **jamais** d'escalade autonome (famille, flag
mutant, timing, second-ordre). Base de comparaison : main `5da6a33` (512 tests + 1 skip).

| Brique | Existant (fichiers) | Cible | Écart / travail |
|---|---|---|---|
| **(1) Campagne** | Une commande par phase : `cmd_recon`/`cmd_surface`/`cmd_hunt`/`cmd_validate`/`cmd_report` (`cli.py:664–951`), chaînées à la main (SHAKEDOWN §2). `run_hunt*` (`pipeline.py:232,357,489,620,775`) et `run_validate*` (`:295,432,562,707,906`) bouclent chacun sur TOUTE la vue de leur famille (`untested_endpoints`/`draft_findings`, `memory/views.py`) : **aucun point d'entrée par item**. État de pilotage implicite, éclaté sur 3 ledgers (`Endpoint.tested_for`, `Hypothesis.state`, `Finding.status`, `memory/ledger.py`). Configs de famille (`_idor_inputs`, `_cmdi_config`…, `_seed_*_endpoints`) privées à `cli.py:138–598`. Aucun verrou de campagne (seul `.ratelimit`). | `campaign run <t>` enchaîne recon → surface → hunt → validate → report sur un état partagé piloté par `status` ∈ {to_recon, to_hunt, to_validate, confirmed, discarded, needs_human}. | File dédiée + moteur déterministe ; extraction per-item (S1a) ; extraction des configs de famille vers `orchestrator/verticals.py` ; verrou ; **dédoublonnage des leads** (la recon ré-émet de nouveaux ids `ep_` à chaque run : `recon_pipeline.py` étape 5, pas de dédup contre le ledger). |
| **(2) Feedback** | Aucun. `tested_for` **gèle** un endpoint après une probe réelle (plus jamais re-chassé) ; `rejected`/`retracted` terminaux. Le validator **code** n'émet que CONFIRMED/REJECTED : facts absents (refus scope, rate-limit, erreur) ⇒ REJECTED + `retracted` (un vrai positif est perdu sur incident transitoire). La recon re-filtre hôtes/URLs découverts (`check_host`/`covers_url`, `recon_pipeline.py:145,165`) mais n'ENFILE jamais un actif découvert pour sa propre recon. | Échec de PoC ⇒ retour `to_hunt` + `feedback` (reformuler, pas recommencer) ; actif découvert ⇒ `to_recon` **après** re-check scope (hors scope ⇒ jamais enfilé, tracé `dropped`) ; `attempts` borné ⇒ `needs_human` ; convergence garantie + cap global. | Machine d'états PURE + compteur ; feedback dérivé de facts whitelistés ; admission unique scope-gardée ; « non sondé ≠ rejeté » en campagne (`persist_unprobed=False`). |
| **(3) HITL** | Aucun checkpoint. `cmd_report` imprime sur stdout (`cli.py:936`). Aucune soumission (à conserver). Les mutations ne sont gardées que par flag (`--enable-mutation`, `cli.py:626–635`). | Checkpoints (approbation du lot avant hunt, revue avant rapport, approbation des actifs découverts après recon — les trois actifs par défaut) ; l'humain approuve/rejette par item ; rapport = fichier local. | Checkpoints fichiers + CLI (pas de stdin), codes de sortie distincts, `approved_by` obligatoire, `before_hunt` forcé si mutation, rapport md/json local. |
| **(4) Routing** | `RuntimeDeps` porte UNE card/provider/budget (`pipeline.py:114`), assemblée à 2 endroits : `cli._build_deps` (`cli.py:609`) et `McpRuntime._deps` (`mcp/runtime.py:167`). `--model` = seul levier. | Config optionnelle phase → card (léger pour surface/triage, fort pour hunt/validate) ; sans config ⇒ comportement octet pour octet identique. | Hook `deps_for(phase)` dès S1 ; `PhaseRouting` en S2 (CLI seulement ; MCP reste mono-card). |
| **(5) Burp** | Rien. Le seul MCP est un **serveur** (`mcp/server.py`, stdio) exposant le moteur. | **Consommateur** MCP de Burp (historique proxy, repeater, scanner), strictement scope-gardé, off par défaut. | Client MCP distinct (`burp/`) ; S3a import historique lecture seule filtré par le guard ; S3b actif derrière flag + gate ; scanner hors périmètre S3. |
| **(6) 24/7** | Runs CLI ponctuels ; image Docker (outils recon) ; plages horaires + rate-limit dans `ExecutionPolicy`/`ScopeGuard` ; trajectoires JSONL. Ni kill-switch, ni plafonds journaliers, ni heartbeat, ni logs de supervision. | Exécution continue sur VPS : supervision, logs structurés, kill-switch, plafonds ; scope guard toujours central. | S4 : reprise idempotente (`campaign resume`) pilotée par codes de sortie, kill-switch AU GUARD, plafonds persistés. |

**Écarts transverses** (pris en compte dans les contrats) :
- **T1 — Valeur réelle du feedback S1.** Les verticales testent des POINTS configurés
  (`accounts.json` : `id_map`/`points`) avec des probes largement déterministes : re-chasser avec
  les mêmes args reproduit le même résultat. Le feedback sert surtout (a) les incidents
  transitoires (non sondé), (b) le désaccord hunter/validator, (c) le choix d'args laissé au modèle
  (ordre d'identités, variante). D'où `max_attempts=2` et négatif épuisé ⇒ `discarded`.
- **T2 — Pont découverte → chasse.** Un endpoint découvert par recon n'est chassable que s'il matche
  une config de famille. La campagne n'invente **aucun** point (ce serait une escalade) : la revue
  `before_hunt` liste à titre informatif les endpoints découverts non configurés.
- **T3 — MCP.** La campagne n'est pas exposée en MCP en S1 (un `campaign_status` lecture seule
  pourra l'être plus tard).
- **T4 — Dette doc** : verticales cmdi/xss/sqli/csrf sans section de contrat ici (cf. v1.11).

---

## Roadmap semi-autonome par phases (v1.11 ; S1 FIGÉ v1.12, LIVRÉ (bbdfbc7) ; S1.5 FIGÉ v1.13, LIVRÉ (e257108) ; S2 FIGÉ v1.15, LIVRÉ (f2049a5) ; S3 FIGÉ v1.17, EN PAUSE après S3-1 (275fcbf) ; S2.5 FIGÉ v1.18, LIVRÉ (8bbca15) ; S4 : S4-0..S4-4 FIGÉS v1.20, LIVRÉS (1160842), S4-5..S4-8 (+S4-7c) FIGÉS v1.22, LIVRÉS (43496fe) (§S4.16, clôture §S4.16.21) — « Incrément S4 »)

Ordre : **S1a → S1b** (livré), **S1.5** (durcissement, FIGÉ v1.13, livré v1.13.1),
**S2 (FIGÉ v1.15, livré v1.15.1)**, puis **S3 (FIGÉ v1.17, lecture seule, S3b retiré ; point d'arrêt v1.17.1 après S3-1)** — **EN PAUSE** au point d'arrêt Q8 ; pendant la pause, **S2.5 (durcissement post-S3-1, FIGÉ v1.18, livré v1.18.2)** ; reprise de S3 (v1.17.1 → S3-2..S3-4) quand l'utilisateur fournit la sortie `--item-shape` → **S4** (S4-0..S4-4 FIGÉS v1.20 (2026-12-01), indépendants de S3, **LIVRÉS v1.20.5** : 909baff, 1b5fd9d, 7698949, be7168a, 1160842 ; S4-5..S4-8 PROPOSÉS ; décisions §S4.10 ; S3-2..S3-4 toujours EN PAUSE). **Commits directs sur `main`**, un commit conventionnel par unité (S1a-1 … S1b-3),
jamais de force-push ; l'utilisateur commite. Chaque unité, revue seule, garde les 512 tests
existants verts sans les modifier et passe `./scripts/check.sh` (ruff + mypy --strict + pytest) ;
tests **hermétiques** (runners/HTTP/providers injectés, aucun réseau). Une unité ne commence
qu'après le PASS reviewer de la précédente. **Règle fixtures (v1.12.1)** : une unité qui doit écrire
beaucoup de fixtures est découpée en petites unités, **un fichier par famille** ; jamais un gros
fichier de fixtures concentré multi-familles. Fixtures minimales et bénignes (aucun payload armé).

### S1a — Refacto per-item à comportement constant (prérequis) — FIGÉ (v1.12, 2026-11-30)
- **Livrables** : `*_one` per-item + `FactsDigest`/`HuntOutcome`/`ValidateOutcome` dans
  `orchestrator/pipeline.py` ; `run_hunt*`/`run_validate*` réduits à des boucles minces (sélection
  inchangée → `*_one` → accumulation) ; `orchestrator/verticals.py` (déplacement PUR des helpers de
  config/seed de `cli.py`, alias conservés dans `cli.py` — `tests` utilise `cli._sqli_config`) ;
  golden de câblage IDOR (S1a-1) ; tests d'entrée per-item (S1a-2).
- **Agents BUILD** : core-engineer (pipeline, verticals), eval-engineer (golden IDOR, tests d'entrée).
- **Critères reviewer** : (1) golden **IDOR SEUL** enregistré **sur main AVANT la refacto** (lecture
  cross-user, aucun payload d'injection) : chemins positif / négatif / non sondé de hunt→validate ;
  la suite des `CompletionRequest` envoyées au provider et la suite des appends ledgers (champs hors
  `id`/`ts`) sont identiques après. Il valide le câblage de l'orchestration, PAS la couverture par
  famille ; (2) cmdi/xss/sqli/csrf : préservation prouvée par leurs fichiers de tests EXISTANTS
  (`test_cli_{cmdi,xss,sqli,sqli_second_order,csrf}.py`, `test_pipeline.py`, `test_*_probe.py`),
  verts et **non modifiés** ; **interdit** : une fixture multi-familles concentrée ; (3) aucun test
  existant modifié ; (4) aucune signature publique existante changée ; (5) slice d'état du hunter
  sans clé `feedback` quand `feedback=()` (S1a-1 : sur les requêtes IDOR enregistrées ; S1a-2 : via
  `hunt_idor_one`, la clé étant ajoutée par UN helper partagé par tous les `hunt_*_one`, testé
  unitairement).
- **Unités de commit** (chacune verte seule) :
  - **S1a-1** `test(pipeline): IDOR orchestration golden` — enregistre le golden IDOR sur le code
    ACTUEL (aucun changement `src/`) ; `tests/test_pipeline_item_equivalence.py` vert sur main ;
    affirme seulement, sur les requêtes IDOR enregistrées, que la slice actuelle n'a pas de clé
    `feedback`. Fixture minimale et bénigne (provider scripté + `MockTransport`, 2 identités).
  - **S1a-2** `refactor(pipeline): per-item hunt/validate entry points` — `*_one`, `FactsDigest`,
    `HuntOutcome`/`ValidateOutcome`, boucles minces ; le golden S1a-1 reste vert SANS être
    régénéré ; tests existants des 4 autres familles verts et inchangés ; nouveau
    `tests/test_pipeline_item_entry.py` : slice sans `feedback` par défaut via `hunt_idor_one` (+ clé
    présente si feedback non vide, via le helper partagé) et `ValueError` de `hunt_sqli_one` sur un
    point à `setter` sans `enable_second_order` (levé AVANT toute requête : aucune fixture HTTP).
  - **S1a-3** `refactor(orchestrator): extract family verticals from cli` — `verticals.py`,
    alias dans `cli.py`, `tests/test_verticals.py` ; golden IDOR et tests existants toujours verts.
- **Hors périmètre** : tout comportement nouveau (campagne, feedback, checkpoints).

### S1b — Campagne + boucle de feedback + checkpoints humains — FIGÉ (v1.12, 2026-11-30)
- **Livrables** : package `campaign/` (model, transitions, store, admission, feedback, checkpoints,
  engine, report) ; CLI `campaign run|resume|status|review|approve|reject|requeue|discard|report` ;
  section README + annexe SHAKEDOWN « campagne ». **`AGENTS.md` inchangé** (hypothèse 31).
- **Agents BUILD** : core-engineer (transitions, store, engine, report), tooling-engineer (admission
  scope, verrou, CLI), eval-engineer (tests d'invariants, fixture anti-réseau, faux providers
  adversariaux), reviewer.
- **Critères reviewer (communs)** : invariants **I1–I19** (§S1.13) mutation-testés, chacun dans
  l'unité qui introduit le code concerné ; borne de convergence vérifiée par un provider
  adversarial ; aucun changement de schéma §7 ; aucun nouvel outil ni payload ; aucune commande
  `submit` ; golden S1a toujours vert (aucune requête provider des commandes existantes ne change).
  **Mutation-testing (v1.12.6)** : entre deux mutants, purger les `__pycache__` et exporter
  `PYTHONDONTWRITEBYTECODE=1` — un mutant de même taille restauré dans la même seconde peut
  sinon faire exécuter un `.pyc` périmé (mtime+taille identiques) et fausser le verdict.
- **Unités de commit** (frontières strictes ; une unité ne modifie pas les fichiers d'une unité
  déjà revue sauf correctif signalé au reviewer) :
  - **S1b-1** `feat(campaign): work-queue model, pure transitions, feedback, scope admission, store`
    — `campaign/{__init__,model,transitions,feedback,admission,store}.py` ; tests
    `test_campaign_{transitions,feedback,admission,store}.py`. Aucun appel LLM, aucun I/O hors
    `store.py`. Invariants : I1, I2, I7, I8, I10, I14, I15. Agents : core-engineer (model,
    transitions, feedback, store), tooling-engineer (admission, verrou), eval-engineer.
    **Process (v1.12.3)** : le PLAN v1.12.3 est commité SEUL (`docs(plan): …`) AVANT le commit
    `feat(campaign)` de S1b-1 — le contrat précède le code qui l'applique (commits gérés par
    l'orchestrateur/l'utilisateur).
  - **S1b-2** `feat(campaign): deterministic engine, human checkpoints, local report` —
    `campaign/{engine,checkpoints,report}.py` ; tests `test_campaign_{engine,checkpoints,report}.py`
    sur `CampaignEnv` injecté. Pas encore de CLI. Invariants : I3, I4, I5, I6, I9, I13 (rapport),
    I16, I17, I19 (v1.12.3). Agents : core-engineer, eval-engineer.
  - **S1b-3** `feat(cli): campaign subcommands + hermetic end-to-end test` — câblage `cli.py`
    (sous-parseur `campaign`, réutilise `_build_deps` et l'assemblage recon de `cmd_recon`),
    `tests/test_cli_campaign.py` (e2e hermétique : recon FakeRunner → checkpoints `after_recon` →
    `before_hunt` → `before_report` → rapport, via `main([...])`), README + annexe SHAKEDOWN.
    Invariants : I11, I13 (parseur), I18, codes de sortie. Agents : tooling-engineer, eval-engineer.
- **Hors périmètre** : routing (S2), Burp (S3), daemon/24/7 (S4), exposition MCP (dont
  `campaign_status`, différé), création
  automatique de points d'injection, nouvelles familles, auto-soumission (**jamais**).

### S1.5 — Durcissement — FIGÉ (v1.13, 2026-11-30), LIVRÉ (v1.13.1)
- **Livré sur main** : S1.5-1 55da7a4, S1.5-2 8b472fa, S1.5-3 9c5b72c (inclut les suivis de revue
  S1.5-2), S1.5-4a..d f245bcc/9328514/8863ae0/e257108 ; dérive acceptée en §S1.5.8.
- **Livrables** : contrats « Incrément S1.5 » (fin de document) : (1) intégrité des ledgers et
  reprise après crash (`memory/durable.py`, `Memory` tolérant + réparation sous `.ledger.lock`,
  fsync par append, réécritures atomiques avec fsync du dossier, `compact_ledger` sans fenêtre
  sans fichier vif) ; (2) `Lead.key` v2 avec origine `scheme://host[:port]`, version gelée par
  campagne (`CampaignMeta.lead_key_version`) ; (3) `max_steps` transmis aux sous-tâches de
  campagne, `step_budget_exhausted`, raisons `STEP_BUDGET`/`EXHAUSTED_STEP_BUDGET`, affichage ;
  (4) tests d'équivalence par famille (un fichier, un commit par famille).
- **Agents BUILD** : core-engineer (durable, ledger, store, verticals, pipeline, engine),
  tooling-engineer (CLI status/review), eval-engineer (tests, acceptation `resume`, mutants).
- **Critères reviewer** : I20–I28 (§S1.5.5) mutation-testés dans leur unité ; golden S1a IDOR
  vert sans régénération ; aucun test existant modifié hors exceptions nominatives (§S1.5.6) ;
  schémas §7 inchangés ; aucun nouvel outil/payload/code de sortie ; mutation-testing avec purge
  des `__pycache__` + `PYTHONDONTWRITEBYTECODE=1` (v1.12.6).
- **Unités de commit** : `docs(plan)` d'abord (PLAN v1.13 seul), puis S1.5-1, S1.5-2, S1.5-3,
  S1.5-4a (cmdi), 4b (xss), 4c (sqli), 4d (csrf) — cf. §S1.5.7 ; commits directs sur `main`.
- **Hors périmètre** : support IPv6 des candidats d'actifs, écarts de clé d'actif `:443`/point
  final, O(n²) du store, historique `card_id`, repli rapport sans JSON, hôte nu IP (§S1.15, restent
  ouverts) ; `trajectories.jsonl` ; nouveau code de sortie.

### S2 — Routing phase → model card — FIGÉ v1.15 (2026-11-30), LIVRÉ (v1.15.1)
- **Livré sur main** (ordre FIGÉ respecté) : S2-0 47712ff, S2-1 f823d3a, S2-2 03cf971, S2-3
  9a6fed6, S2-4 1b37942, correctif `fix(memory)` c723009 (RecursionError ⇒ ligne indécodable),
  S2-5 9526a8d, S2-6 f2049a5 ; dérive acceptée en §S2.11 ; suivis en §S1.15.
L'esquisse v1.11 est **remplacée** par le contrat détaillé « Incrément S2 » (fin de document,
§S2.0–§S2.10), FIGÉ v1.15 (décisions utilisateur : « Questions S2 — TRANCHÉES », §S2.10). Écarts
principaux avec l'esquisse : `recon`/`report`/`triage` dans le fichier de routing ⇒
**erreur** (et non « ignorés ») ; `RunCtx` est lié à la card (seul `ctx.raw_dir` est partagé) ;
routing **gelé par campagne** (ids), changement au `resume` seulement par `--reroute` ; historique
des cards dans `state/<t>/campaign_cards.jsonl` ; un `run_id` de trajectoire par card ; tokens par
card (S2-4) ; deux unités budget (S2-5 plafond `--max-steps`, S2-6 raison `SCOPE_REFUSED`).
- **Agents** : core-engineer, tooling-engineer, eval-engineer. **Hors périmètre** : MCP runtime
  (mono-card), `bench`, routing dynamique par difficulté, bascule automatique entre modèles en cas
  d'échec, table de prix.

### S2.5 — Durcissement post-S3-1 — FIGÉ v1.18 (2026-11-30), LIVRÉ (v1.18.2)
- **Livré** : S2.5-1 867552a, S2.5-2 d0f8f33, S2.5-3 8bbca15 (+ a824ce6, correctif de test
  `burp` stdio) ; dérive d'implémentation acceptée comme contrat en §H.8.
- **Livrables** : contrat « Incrément S2.5 » (§H.0–§H.8, entre §S2.11 et l'incrément S3) :
  (1) S2.5-1 logger de trajectoires crash-safe (`flock` du fichier lui-même par append, réparation de queue
  avant chaque append, fsync) ; (2) S2.5-2 refus exact (`HttpClient.sent_count`, outcome
  `partial_refused`, raison `PARTIAL_REFUSED`, hint dédié, affichage, export Training) ;
  (3) S2.5-3 remède à nom de sauvegarde libre.
- **Agents** : core-engineer (durable, logger, react, pipeline, campagne), tooling-engineer (http,
  CLI, export), eval-engineer (tests hermétiques, mutants). **Critères reviewer** : I51–I58
  mutation-testés ; goldens S1a, I29 et S3-0 verts sans régénération ; exceptions nominatives
  §H.6 seulement ; `src/bughunter/mcp/**` et `src/bughunter/integrations/**` inchangés.
- **Hors périmètre** : contrats S3 (en pause), S4, MCP runtime / bench (`sent_count` non câblé,
  hyp. 106), tout nouveau code de sortie.

### S3 — Burp MCP consommé en lecture seule — FIGÉ v1.17 (2026-11-30), EN PAUSE (S3-0 d1e384d, S3-1 275fcbf commités ; v1.17.1 en attente)
L'esquisse v1.11 (S3a import / S3b repeater derrière flag) est **remplacée** par le contrat
détaillé « Incrément S3 » (fin de document, §S3.0–§S3.11), FIGÉ v1.17 (S3-2..S3-4 sous réserve
du gel du format v1.17.1). Écarts
principaux avec l'esquisse : **S3b retiré** (aucun trafic via Burp, hyp. 86) ; « sitemap » retiré
(aucun outil de ce nom dans le serveur officiel, §S3.0 B4) ; package `integrations/burp_mcp/` au
lieu de `burp/` ; aucune réutilisation de `mcp/protocol.py` (§S3.0 A1–A2) ; aucun brut stocké
(Q6) ; Streamable HTTP + stdio, pas de SSE (Q2) ; historique proxy seul (Q3).
- **Agents** : tooling-engineer, core-engineer, eval-engineer (faux serveur MCP Burp en mémoire).
  **Hors périmètre** : serveur HTTP/socket d'écoute, tout outil Burp actif (envoi, repeater,
  intruder, scanner, Collaborator, édition de config), Burp distant, historique WebSocket.

### S4 — Exécution continue VPS (contrat esquissé, NON figé) — REMPLACÉE par « Incrément S4 » (FIGÉ v1.20 pour S4-0..S4-4, LIVRÉ v1.20.5)
L'esquisse ci-dessous est conservée pour l'analyse d'écart (§S4.1) ; elle ne fait plus foi.
Écarts principaux : arrêt = `Halt(BaseException)` et jamais `ScopeViolation` (sinon une tentative
est brûlée) ni appartenance ; kill global + par cible, aussi sur LLM et recon ; plafond horaire par
cible + budget global vivant au lieu de `caps.json` par cible ; codes 14–17 au lieu d'`EXIT_CAP` ;
runner superviseur au lieu d'un timer aveugle ; notificateurs à clés fixes au lieu d'une commande
`--on-checkpoint` ; fichiers sous `state/.runner/` ; plages horaires dotées d'une source.
- **Livrables** : kill-switch `BUGHUNTER_KILL_FILE` (défaut `state/<t>/KILL`) vérifié **par le
  guard** (nouvelle raison `Decision.reason="KILL_SWITCH"` — extension §5) ET par le moteur avant
  chaque itération ; plafonds persistés (`state/<t>/caps.json` : requêtes/jour, tokens LLM/jour,
  durée max d'itération) ⇒ `EXIT_CAP` ; logs structurés `campaign.log.jsonl` (événement, item,
  transition, durée, card) + heartbeat ; exemples systemd timer/cron appelant `campaign resume`
  (supervision par codes de sortie, backoff sur `EXIT_ERROR`) ; hook `--on-checkpoint <cmd>`
  (commande LOCALE de l'utilisateur pour notifier) ; durcissement egress du compose.
- **Critères reviewer** : KILL posé ⇒ zéro requête sortante suivante (test guard) ; plafond ⇒
  arrêt propre ; reprise après `kill -9` cohérente (réconciliation §S1.9) ; un checkpoint reste
  `pending` indéfiniment (aucune approbation automatique) ; plages horaires respectées.
- **Agents** : tooling-engineer, core-engineer, eval-engineer. **Hors périmètre** : dashboard web,
  API distante, approbation à distance intégrée, auto-soumission.

---

## Incrément S1 — contrats FIGÉS (v1.12, 2026-11-30)

> **Statut : FIGÉ (v1.12, 2026-11-30)** — validé par l'utilisateur (« Questions S1 — TRANCHÉES »).
> État (v1.13) : S1a-1/2/3, S1b-1 (0f019e3), S1b-2 (96138e8) et S1b-3 (bbdfbc7) livrés sur
> main — incrément S1 clos. Les contrats §S1.2–§S1.9, §S1.12–§S1.14 sont ÉTENDUS (jamais
> relâchés) par l'« Incrément S1.5 » (FIGÉ v1.13, fin de document), qui fait foi pour ses points. Les précisions v1.12.2–v1.12.7 (§S1.4–§S1.15) font partie du contrat. Noms, signatures, schémas, table de transitions, CLI et codes de
> sortie ci-dessous sont le contrat : toute dérive se corrige ICI d'abord (rôle `architect`, nouvelle
> version du PLAN), puis dans le code. Ordre d'implémentation : S1a-1 → S1a-2 → S1a-3 → S1b-1 →
> S1b-2 → S1b-3 (cf. roadmap).

### S1.1 Non-négociables encodés
- Scope en code AVANT chaque requête : admission (`covers_url`/`check_host`) à l'entrée de la file,
  re-check au `resume` et avant chaque dispatch, puis `check_url` complet du `HttpClient` à l'egress
  (inchangé). **Aucun chemin** ne crée un item sans passer par `campaign/admission.py`.
- L'agent propose, l'humain décide : `approved_by` requis pour toute recon/chasse ; `needs_human`
  ne se quitte que par commande humaine ; `before_hunt` forcé avec mutation **ou second-ordre**
  (v1.12.2 : `enable_mutation` et `enable_second_order` écrivent tous deux l'état serveur).
- Evidence-first : `HUNT_POSITIVE` exige un draft à evidence capturée ; `confirmed` exige un
  `Finding` `validated` + `validator.independent` + `evidence_ref` (règles §9 RÉUTILISÉES, pas
  ré-implémentées : `Memory.add_finding` reste la seule écriture).
- Read-only par défaut ; flags mutants identiques à `hunt`/`validate`, gelés dans la config.
- Aucun nouvel outil, aucun payload ; aucune soumission.

### S1.2 Per-item (`orchestrator/pipeline.py`, S1a)
```python
Family = Literal["idor", "cmdi", "xss", "sqli", "csrf"]

@dataclass(frozen=True)
class FactsDigest:
    """Extrait DÉTERMINISTE et sûr des facts d'une probe (whitelist par famille, scalaires courts)."""
    family: Family
    probed: bool                               # False <=> facts absents (refus scope/rate-limit/erreur/aucune requête)
    signal: bool                               # cross_user_access | executed | reflected_unescaped | confirmed
    fields: tuple[tuple[str, str], ...] = ()   # (clé whitelistée, valeur) en ordre fixe

def digest_facts(family: Family, facts: Mapping[str, Any] | None) -> FactsDigest: ...

@dataclass(frozen=True)
class HuntOutcome:
    endpoint_id: str
    family: Family
    probed: bool                     # False => endpoint NON gelé (comportement actuel conservé)
    positive: bool                   # signal de la famille
    hypothesis: Hypothesis | None    # écrite ssi probed
    finding: Finding | None          # draft écrit ssi positive ET facts.captured
    digest: FactsDigest

@dataclass(frozen=True)
class ValidateOutcome:
    finding_id: str
    family: Family
    probed: bool
    confirmed: bool
    finding: Finding | None          # version écrite (validated|retracted) ; None ssi not probed et not persist_unprobed
    digest: FactsDigest

def hunt_idor_one(deps: RuntimeDeps, ep: Endpoint, *, attacker: str, victim: str,
                  id_pair: tuple[int, int], feedback: Sequence[str] = ()) -> HuntOutcome: ...
def validate_idor_one(deps: RuntimeDeps, finding: Finding, ep: Endpoint, *, attacker: str, victim: str,
                      id_pair: tuple[int, int], persist_unprobed: bool = True) -> ValidateOutcome: ...
def hunt_cmdi_one(deps: RuntimeDeps, ep: Endpoint, point: CmdiPoint, *, identity: str | None,
                  feedback: Sequence[str] = ()) -> HuntOutcome: ...
def validate_cmdi_one(deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: CmdiPoint, *,
                      identity: str | None, persist_unprobed: bool = True) -> ValidateOutcome: ...
# xss (XssPoint) et csrf (CsrfPoint) : mêmes formes que cmdi.
def hunt_sqli_one(deps: RuntimeDeps, ep: Endpoint, point: SqliPoint, *, identity: str | None,
                  enable_timing: bool = False, enable_second_order: bool = False,
                  feedback: Sequence[str] = ()) -> HuntOutcome: ...
def validate_sqli_one(deps: RuntimeDeps, finding: Finding, ep: Endpoint, point: SqliPoint, *,
                      identity: str | None, enable_timing: bool = False,
                      enable_second_order: bool = False, persist_unprobed: bool = True) -> ValidateOutcome: ...
# v1.13 (S1.5-3, §S1.5.3) : + mot-clé final `max_steps: int | None = None` sur les 10 *_one ;
# + champ final `step_budget_exhausted: bool = False` sur HuntOutcome/ValidateOutcome.
```
Règles :
- **Équivalence** : avec `feedback=()` et `persist_unprobed=True`, mêmes requêtes provider et même
  suite d'appends ledgers que le code actuel. `state_slice["feedback"]` n'existe **que** si
  `feedback` est non vide ; le `goal` ne change jamais. *Vérification (v1.12.1)* : golden de câblage
  IDOR seul + tests existants par famille inchangés (aucune fixture multi-familles concentrée).
- **Indépendance structurelle** : aucun `validate_*_one` n'a de paramètre feedback ; le contexte
  validator reste construit UNIQUEMENT par `build_validator_context(claim, finding.repro_steps, …)`.
- `*_one` ne fait PAS la sélection (filtre `tested_for`, appariement de point, gating second-ordre) :
  c'est l'appelant. `hunt_sqli_one`/`validate_sqli_one` sur un point à `setter` sans
  `enable_second_order` ⇒ `ValueError` (refus explicite, jamais silencieux).
- **Whitelist `digest_facts`** : idor `cross_user_access, status_self_own, status_self_other,
  status_other_own, status_anon_other` ; cmdi `executed, separator_used` ; xss
  `reflected_unescaped, variant_used` ; sqli `confirmed, signal_type, variant_used, engine,
  second_order` ; csrf `confirmed, bypass_used, restore_attempted`. Valeurs : bool, int, ou str
  matchant `^[A-Za-z0-9_.:-]{1,32}$` ; toute autre valeur est omise. **Jamais** `diff`, refs,
  corps, en-têtes.

### S1.3 Verticales (`orchestrator/verticals.py`, S1a)
```python
@dataclass(frozen=True)
class Lead:
    family: Family
    endpoint: Endpoint
    key: str                         # v1 "<family>:<METHOD>:<path>:<param>" ; v2 (v1.13, §S1.5.2)
                                     # "<family>:<METHOD>:<scheme://host[:port]><path>:<param>" — dédoublonnage
    targets: tuple[str, ...]         # URL CONCRÈTES touchées (idor : template × {id_self,id_other} ;
                                     # sqli second-ordre : + URL du setter) — vérifiées par l'admission

class Vertical(Protocol):
    family: Family
    mutating: bool                   # csrf ; sqli si second-ordre activé avec ≥1 setter
    def seed(self, memory: Memory, scope: Scope) -> int: ...        # = _seed_*_endpoints actuel (idempotent)
    def leads(self, memory: Memory) -> list[Lead]: ...              # endpoints configurés, SANS filtre tested_for, ordre id
    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str]) -> HuntOutcome: ...
    def validate(self, deps: RuntimeDeps, lead: Lead, finding: Finding, *,
                 persist_unprobed: bool) -> ValidateOutcome: ...     # PAS de feedback
    # v1.13 : leads(memory, *, key_version=1) (S1.5-2, §S1.5.2) ; hunt(..., *, max_steps=None) et
    # validate(..., *, persist_unprobed, max_steps=None) (S1.5-3, §S1.5.3)

def build_verticals(accounts: Mapping[str, object] | None, *, enable_mutation: bool,
                    enable_timing: bool, enable_second_order: bool,
                    families: Collection[Family] | None = None) -> list[Vertical]: ...
# csrf absent sans enable_mutation ; points sqli à setter absents sans enable_second_order (= règles CLI actuelles).
```

### S1.4 Modèle (`campaign/model.py`)
```python
Kind = Literal["asset", "endpoint"]
Status = Literal["to_recon", "to_hunt", "to_validate", "confirmed", "discarded", "needs_human", "done"]
Gate = Literal["after_recon", "before_hunt", "before_report"]
Actor = Literal["engine", "human"]
Phase = Literal["recon", "surface", "hunt", "validate", "report"]
CampaignState = Literal["running", "paused", "blocked", "capped", "done", "error", "abandoned"]
TERMINAL: frozenset[Status] = frozenset({"confirmed", "discarded", "done"})
ASSET_STATUSES = frozenset({"to_recon", "done", "discarded", "needs_human"})
ENDPOINT_STATUSES = frozenset({"to_hunt", "to_validate", "confirmed", "discarded", "needs_human"})
FEEDBACK_MAX_ENTRIES = 4
FEEDBACK_MAX_CHARS = 240
NOTE_MAX_CHARS = 200
CANDIDATE_MAX_CHARS = 200            # v1.12.2 : plafond de DroppedCandidate.candidate ET .detail
DropReason = Literal["OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "CAP_ITEMS"]   # v1.12.2 (alias public)
CheckpointState = Literal["pending", "decided"]                            # v1.12.2 (alias public)

@dataclass(frozen=True)
class Transition:
    src: Status | None               # None = création
    dst: Status
    event: str                       # Event, ou "CREATED" / "IMPORTED"
    reason: str                      # = event, ou EXHAUSTED_{NEGATIVE,DISPUTED,UNPROBED,RECON}, SCOPE_REVOKED, CONFIG_REMOVED
    # v1.12.4 (__post_init__) : src None ⇒ event ∈ CREATION_EVENTS et reason == event ; sinon
    # event ∈ TRANSITION_EVENTS et reason ∈ {event} ∪ EXHAUSTED_REASONS, sauf WITHDRAWN ⇒
    # reason ∈ WITHDRAW_REASONS (l'adéquation exacte ligne ↔ raison d'épuisement : check_successor)
    actor: Actor
    step: int                        # meta.iterations au moment de la transition
    note: str = ""                   # humain seulement ; scrubbée + plafonnée

@dataclass(frozen=True)
class WorkItem:
    id: str                          # "wi_…" (même générateur que Memory.new_id)
    ts: str                          # "" => tamponné par le store
    campaign_id: str
    kind: Kind
    key: str                         # asset : actif normalisé (scope) ou origine "scheme://host[:port]/" ; endpoint : Lead.key
    ref_id: str                      # asset : = key ; endpoint : "ep_…"
    family: Family | None            # None ssi kind == "asset"
    status: Status
    attempts: int = 0
    max_attempts: int = 2            # copié de la config à la création
    finding_id: str | None = None    # draft/validated courant (endpoint)
    approved_by: str | None = None   # "ck_…" | "human" | "scope" | "auto:no-gate" | "import"
    priority: int | None = None      # rang surface (0 = premier) ; None = non classé
    source: str = ""                 # scope | recon | config | import ; v1.12.4 : "" (défaut) INVALIDE à la construction
    feedback: tuple[str, ...] = ()   # ≤ FEEDBACK_MAX_ENTRIES, chacune ≤ FEEDBACK_MAX_CHARS, scrubbées
    last: Transition | None = None   # l'historique complet = les lignes successives du JSONL
    def to_record(self) -> dict[str, Any]: ...           # {"type": "work_item", …}
    @classmethod
    def from_record(cls, record: dict[str, Any]) -> WorkItem: ...   # valide kind/status (ASSET_/ENDPOINT_STATUSES)
    # v1.12.3 (__post_init__, donc aussi à la construction) : approved_by None ou is_valid_approver ;
    # source ∈ ASSET_SOURCES={scope, recon} (asset) / ENDPOINT_SOURCES={config, import} (endpoint) ;
    # last.event ∈ TRANSITION_EVENTS ∪ CREATION_EVENTS ; 1 ≤ max_attempts ≤ MAX_ATTEMPTS_CAP

@dataclass(frozen=True)
class DroppedCandidate:
    id: str                          # "dr_…"
    ts: str
    campaign_id: str
    candidate: str                   # safe_observation_url(...) (hôte nu : minuscule ; sinon "[REDACTED]") puis ≤ CANDIDATE_MAX_CHARS
    source: str                      # recon | scope | config | import (v1.12.2 : tout refus d'admission) | (S3) burp
    reason: DropReason
    detail: str = ""                 # scrubbé, ≤ CANDIDATE_MAX_CHARS

@dataclass(frozen=True)
class Checkpoint:
    id: str                          # "ck_…"
    ts: str
    campaign_id: str
    gate: Gate
    state: CheckpointState
    item_ids: tuple[str, ...]        # ordre FIGÉ : sélecteurs "#1".."#n" de la CLI
    approved_ids: tuple[str, ...] = ()
    rejected_ids: tuple[str, ...] = ()
    note: str = ""
    decided_ts: str | None = None
    # v1.12.3 : approved_ids et rejected_ids ⊆ item_ids et disjoints ; state == "decided" ⇒ decided_ts non nul
    # v1.12.4 : item_ids uniques ; decided ⇒ approved_ids ∪ rejected_ids == item_ids (TOUT item décidé) ;
    # pending ⇒ approved_ids == rejected_ids == () et decided_ts None (aucune décision portée)
@dataclass(frozen=True)
class CampaignConfig:
    gates: frozenset[Gate] = frozenset({"after_recon", "before_hunt", "before_report"})  # DEFAULT_GATES (v1.12)
    max_attempts: int = 2            # 1 ≤ max_attempts ≤ MAX_ATTEMPTS_CAP = 10 (validate_config)
    max_iterations: int = 200
    max_items: int = 500
    families: tuple[Family, ...] = ()  # () = toutes celles configurées dans accounts.json
    surface: bool = True
    skip_recon: bool = False
    retest: bool = False             # ré-enfile aussi les leads déjà testés (rejetés/rétractés)
    enable_mutation: bool = False
    enable_timing: bool = False
    enable_second_order: bool = False
    max_steps: int = 6

DEFAULT_GATES: frozenset[Gate] = frozenset({"after_recon", "before_hunt", "before_report"})
def validate_config(config: CampaignConfig) -> None: ...
    # ValueError : enable_mutation OU enable_second_order (v1.12.2) sans before_hunt (ensemble de
    # gates vide inclus, i.e. --gates none) ; bornes ≤ 0 ; gate ou famille inconnus ;
    # v1.12.3 : max_attempts > MAX_ATTEMPTS_CAP (= 10 ; coût LLM et longueur du préfixe de feedback)
# CampaignConfig.from_record (v1.12.3) : clé inconnue ⇒ ValueError (pas d'ignorance silencieuse
# d'un flag mal orthographié dans campaign.json), puis validate_config.

@dataclass(frozen=True)
class CampaignMeta:
    id: str                          # "cp_…"
    target: str
    created_ts: str
    config: CampaignConfig
    state: CampaignState
    iterations: int = 0
    card_id: str = ""                # S1 : card --model ; S2 : id de routing
    reports: tuple[str, ...] = ()    # chemins relatifs à state/<t>/
    last_exit: int | None = None
    lead_key_version: LeadKeyVersion = 1   # v1.13 (S1.5-2, §S1.5.2) : absent ⇒ 1 ; new_campaign ⇒ 2 ; immuable
```
**Ajouts publics autorisés (v1.12.2)** — au-delà des signatures figées ci-dessus et sans en
modifier aucune : `to_record()`/`from_record()` sur `Transition`, `DroppedCandidate`, `Checkpoint`,
`CampaignConfig`, `CampaignMeta` (même discipline que `WorkItem` : `from_record` valide
littéraux et types et lève `ValueError`/`TypeError` ; `CampaignConfig.from_record` rejoue
`validate_config`) ; dans `model.py` : `CANDIDATE_MAX_CHARS`, `DropReason`,
`CheckpointState` ; dans `transitions.py` : `EVENTS`, `HUMAN_EVENTS`, `WITHDRAW_REASONS`,
`is_valid_approver(approver) -> bool` (`ck_…` non vide | `human` | `scope` | `auto:no-gate` |
`import`), `is_confirmable(finding) -> bool` (prédicat UNIQUE ligne 6 / I8 / import) ; dans
`feedback.py` : `HINTS` (phrase fixe par événement, identique pour toutes les familles) et
`TRUNCATION_MARKER = "…"` ; dans `admission.py` : `AdmissionReason` (alias du `Literal` de
`Admission.reason`). Ces noms sont désormais contractuels (renommage = nouvelle version du PLAN).
Ajout v1.12.3 : `transitions.LEGAL_EDGES: frozenset[tuple[Status, Event, Actor, Status]]` —
l'ensemble STATIQUE des 22 arêtes `(src, event, actor, dst)` de la table §S1.6, destinations
d'épuisement incluses (cf. §S1.6) ; utilisé par `CampaignStore.put` (§S1.5) et par le test
« table complète ».
Ajouts v1.12.4 : dans `model.py` : `MAX_ATTEMPTS_CAP = 10`, `TRANSITION_EVENTS` (les 11
événements ; un test épingle l'égalité avec `get_args(transitions.Event)`, `model.py` n'important
pas `transitions.py`), `CREATION_EVENTS = {CREATED, IMPORTED}`, `EXHAUSTED_REASONS`,
`WITHDRAW_REASONS`, `ASSET_SOURCES`, `ENDPOINT_SOURCES`, et **`is_valid_approver` y est
déplacé** (`transitions.py` le ré-importe ; chemin `transitions.is_valid_approver` toujours
valide) ; dans `transitions.py` : `check_successor(previous, item) -> None` (§S1.5(b), §S1.6).
Ajouts v1.13 (Incrément S1.5, contractuels) : `model.py` : `STEP_BUDGET_REASONS`,
`UNPROBED_EVENTS`, `CampaignMeta.lead_key_version` ; `feedback.py` : `CAUSE_HINTS`, mot-clé
`cause` de `derive_feedback` ; `orchestrator/verticals.py` : `LeadKeyVersion`,
`LEAD_KEY_VERSIONS`, `CURRENT_LEAD_KEY_VERSION`, `lead_origin`, `lead_key` ; `agents/base.py` :
`DEFAULT_MAX_STEPS` ; `memory/durable.py` (module entier, §S1.5.1).

### S1.5 Schémas fichiers (`state/<t>/`, gitignorés)
**`campaign.jsonl`** — append-only, fold last-wins par `id` (préfixes `wi_`/`dr_` disjoints ⇒
`compact_ledger` réutilisable tel quel), `sort_keys=True` comme `Memory._append` :
```json
{"type":"work_item","id":"wi_…","ts":"…","campaign_id":"cp_…","kind":"endpoint",
 "key":"idor:GET:/rest/basket/{id}:id","ref_id":"ep_…","family":"idor","status":"to_hunt",
 "attempts":1,"max_attempts":2,"finding_id":null,"approved_by":"ck_…","priority":0,"source":"config",
 "feedback":["a1 VALIDATE_REJECTED idor: cross_user_access=false status_self_other=403; hint: …"],
 "last":{"src":"to_validate","dst":"to_hunt","event":"VALIDATE_REJECTED","reason":"VALIDATE_REJECTED",
         "actor":"engine","step":7,"note":""}}
{"type":"dropped","id":"dr_…","ts":"…","campaign_id":"cp_…","candidate":"https://other.example/",
 "source":"recon","reason":"OUT_OF_SCOPE","detail":"no asset covers https://other.example/"}
```
**`checkpoints.jsonl`** — append-only, fold last-wins (`pending` puis `decided`) :
```json
{"type":"checkpoint","id":"ck_…","ts":"…","campaign_id":"cp_…","gate":"before_hunt","state":"decided",
 "item_ids":["wi_a","wi_b","wi_c"],"approved_ids":["wi_a","wi_c"],"rejected_ids":["wi_b"],
 "note":"b hors programme","decided_ts":"…"}
```
**`campaign.json`** — `CampaignMeta` sérialisé, réécrit ATOMIQUEMENT (tmp + `os.replace`) ; pas
d'evidence. **`.campaign.lock`** — `flock(LOCK_EX|LOCK_NB)` tenu toute la durée d'un
`run|resume|approve|reject|requeue|discard|report` (contenu : pid + ts, diagnostic seulement ;
v1.12.2 : `report` ajouté, il met à jour `meta.reports`). `status`/`review` ne l'ouvrent jamais
(lecture seule).

```python
# campaign/store.py
class CampaignLocked(RuntimeError): ...
class CampaignStore:
    def __init__(self, target_dir: Path, *, clock: Callable[[], float] = time.time) -> None: ...
    campaign_path: Path; checkpoints_path: Path; meta_path: Path; lock_path: Path
    def lock(self) -> AbstractContextManager[None]: ...   # lève CampaignLocked si tenu (y compris par CE store : non ré-entrant) ; plateforme sans fcntl => RuntimeError
    @property
    def locked(self) -> bool: ...
    def new_id(self, prefix: str) -> str: ...
    def load_meta(self) -> CampaignMeta | None: ...
    def save_meta(self, meta: CampaignMeta) -> None: ...  # atomique
    def put(self, item: WorkItem, *, create: bool = False) -> WorkItem: ...
        # append (tamponne ts). create=True : id ET key (dans la campagne) inconnus exigés, et
        # last.src None — SEUL admission.py le passe ; create=False : id connu exigé (mise à jour
        # issue de transition()/with_approval()), sinon KeyError ; règles v1.12.2 ci-dessous
    def items(self, campaign_id: str) -> list[WorkItem]: ...        # fold last-wins, ordre id
    def put_dropped(self, rec: DroppedCandidate) -> DroppedCandidate: ...   # v1.12.4 : record tamponné, ou l'EXISTANT si doublon
    def dropped(self, campaign_id: str) -> list[DroppedCandidate]: ...
    def put_checkpoint(self, ck: Checkpoint) -> Checkpoint: ...
    def checkpoints(self, campaign_id: str) -> list[Checkpoint]: ...
    def pending_checkpoint(self, campaign_id: str) -> Checkpoint | None: ...
```
Règles d'écriture (FIGÉES v1.12.2, issues de S1b-1) :
- **Verrou obligatoire** : `put`, `put_dropped`, `put_checkpoint`, `save_meta` lèvent
  `RuntimeError` si CE store ne tient pas `lock()`. Les lectures (`load_meta`, `items`, `dropped`,
  `checkpoints`, `pending_checkpoint`) n'exigent rien. Conséquence : toute commande qui écrit
  (dont `campaign report`, qui met à jour `meta.reports`) prend le verrou (§S1.12).
- **`put(create=False)`** — implémenté par la fonction PURE `transitions.check_successor(prev,
  new)` (v1.12.4 ; `ValueError` sinon), appelée par le store avant tout append : (a) champs
  d'identité immuables — `id`, `campaign_id`, `kind`, `key`, `ref_id`, `family`, `source`, et
  `max_attempts` (v1.12.4) — égaux à l'état stocké ; (b) **(durci v1.12.3/v1.12.4)** l'item écrit
  `new` doit être, par rapport à l'item stocké `prev`, EXACTEMENT l'un de :
  - **même état** (`new.last == prev.last`) : tous les champs égaux sauf `ts`, `priority` et
    `approved_by` ; `approved_by` égal, ou **première approbation** : `prev.approved_by is None`,
    `prev.status ∈ {to_recon, to_hunt, to_validate}` (to_validate : v1.12.5, toute verticale — le
    store ignore `mutating`) et `new.approved_by` est un id **`ck_…`** (v1.12.6 ;
    `is_valid_approver` ne suffit plus) (jamais une ré-approbation, un retrait, ni une
    approbation d'un autre statut). **v1.12.6, côté store** (`check_successor` est pur et ne voit
    pas les checkpoints) : `put(create=False)` d'une première approbation exige en plus un
    checkpoint `decided` de la MÊME campagne, d'id `new.approved_by`, avec `new.id ∈
    approved_ids` — sinon `ValueError`. Ordre garanti par `decide` (checkpoint écrit d'abord,
    v1.12.5). Les autres approbateurs ne s'obtiennent JAMAIS par une mise à jour : `scope`/
    `import`/`auto:no-gate` sont posés à la création (admission, §S1.8), `"human"` uniquement par
    la transition ligne 10 (`HUMAN_REQUEUE`) ;
  - **une transition** : `new.last` non nul, `(new.last.src, new.last.event, new.last.actor,
    new.last.dst) ∈ LEGAL_EDGES`, `new.last.src == prev.status`, `new.status == new.last.dst` ;
    `new.attempts == prev.attempts + 1` pour les lignes qui incrémentent (2, 4, 5, 7, 8),
    `== 0` pour `HUMAN_REQUEUE`, `== prev.attempts` sinon ; destination d'épuisement ⟺
    `new.attempts >= new.max_attempts` (lignes 2, 4, 5, 7, 8) ; `feedback` : `push_feedback(
    prev.feedback, e)` pour UNE entrée `e` aux lignes 4, 5, 7 (ligne 2 : cela ou inchangé),
    inchangé ailleurs ; `finding_id` : non nul à la ligne 3, `None` aux lignes 7 et 10, inchangé
    ailleurs ; `approved_by` : `"human"` à la ligne 10, inchangé ailleurs ; v1.12.4 :
    `new.last.step >= prev.last.step` (step monotone) et `priority` **inchangée** (une priorité
    se fixe seulement par une écriture « même état ») ; les autres champs (hors `ts`, `last`)
    inchangés. **Rework 2 (v1.12.4)** : lignes de dispatch 1–5 (`RECON_*`, `HUNT_*`) ⇒
    `prev.approved_by` non nul ; lignes `VALIDATE_*` 6–8 ⇒ `prev.finding_id` non nul — plancher
    I8 à la frontière du store (le contrôle COMPLET `is_confirmable` reste dans `transition()`,
    le store n'a pas le `Finding`) ; `new.last.reason == new.last.event`, sauf sur les lignes
    qui incrémentent (2, 4, 5, 7, 8) où `reason` est la raison `EXHAUSTED_*` DE LA LIGNE ⟺
    épuisé (sinon `= event`), et `WITHDRAWN` où `reason ∈ WITHDRAW_REASONS`.

  Tout le reste ⇒ `ValueError`. Un rejeu périmé (item construit depuis une copie obsolète :
  `last.src` ou `attempts` incohérent avec `prev`) et une arête forgée (absente de
  `LEGAL_EDGES`, ou effets incohérents avec la ligne) sont donc refusés, même sous verrou.
- **`put_checkpoint`** : un checkpoint `decided` est final (toute nouvelle écriture du même id ⇒
  `ValueError`) ; au plus UN `pending` par campagne ; `campaign_id`, `gate`, `item_ids` immuables
  entre `pending` et `decided`. (v1.12.3) Un `Checkpoint` valide en outre, à la construction :
  `approved_ids`/`rejected_ids` ⊆ `item_ids` et disjoints ; `state == "decided"` ⇒ `decided_ts`
  non nul.
- **`save_meta`** (v1.12.3) : rejoue `validate_config(meta.config)` avant d'écrire (une config
  invalide n'atteint jamais `campaign.json`).
- **`put_dropped`** (v1.12.3) : dédoublonné sur `(candidate, reason, source)` dans la campagne —
  un candidat déjà tracé avec la même raison et la même source n'est pas réécrit ; le journal
  d'audit ne grossit pas à chaque recon répétée. v1.12.4 : renvoie le `DroppedCandidate` tamponné,
  ou le record EXISTANT en cas de doublon (l'admission le renvoie tel quel dans `Admission.dropped`).
- **Ligne finale déchirée (v1.12.5, privé au store)** : un append interrompu (kill -9) ne peut
  abîmer que les octets après le dernier `\n`. Lecture : une DERNIÈRE ligne incomplète est
  ignorée (une queue qui décode encore en un objet JSON entier n'a perdu que son `\n` et est
  lue) ; une ligne corrompue AILLEURS qu'en dernière position lève toujours (`ValueError`).
  Écriture : sous le verrou, AVANT tout append, le store tronque un record déchiré (jamais
  acquitté) ou ajoute le `\n` manquant. Le moteur journalise la réparation (logger, §S1.9).
  Aucune API publique nouvelle. **v1.12.6** : la détection de queue déchirée travaille sur les
  MÊMES octets que ceux parsés — une seule lecture du fichier par opération (pas de « lire pour
  parser, relire pour détecter la queue ») : un lecteur sans verrou (`status`/`review`) ne peut
  pas voir une queue différente entre les deux, ni prendre un append concurrent pour une
  corruption au milieu. **v1.13 (S1.5-1)** : règle déplacée dans `memory/durable.py` et
  partagée avec les ledgers mémoire ; fsync par append ; `save_meta` = `atomic_write_text`
  (fsync du dossier) — §S1.5.1.

### S1.6 Machine d'états (`campaign/transitions.py`) — fonction PURE
```python
Event = Literal["RECON_DONE", "RECON_FAILED", "HUNT_POSITIVE", "HUNT_NEGATIVE", "HUNT_UNPROBED",
                "VALIDATE_CONFIRMED", "VALIDATE_REJECTED", "VALIDATE_UNPROBED", "WITHDRAWN",
                "HUMAN_REQUEUE", "HUMAN_DISCARD"]
class IllegalTransition(ValueError): ...

def transition(item: WorkItem, event: Event, *, actor: Actor, step: int,
               finding: Finding | None = None, feedback: str | None = None,
               reason: str | None = None, note: str = "") -> WorkItem: ...
    # PURE : ni I/O ni horloge (ts="" ; le store tamponne). Toute ligne absente de la table => IllegalTransition.
    # v1.12.4 : affirme aussi (src, event, actor, dst) ∈ LEGAL_EDGES avant de renvoyer (défense en profondeur)
def with_approval(item: WorkItem, approver: str) -> WorkItem: ...
    # v1.12.6 : seul un approver "ck_…" est persistable (le store exige le checkpoint décidé correspondant) ;
    # seulement to_recon|to_hunt|to_validate (to_validate : v1.12.5) avec approved_by None ; sinon
    # IllegalTransition. Ne change pas le statut. Permis pour toute verticale (le moteur n'en a
    # besoin que pour les to_validate mutants, I19 ; une approbation n'ajoute que du gating).
def check_successor(previous: WorkItem, item: WorkItem) -> None: ...
    # v1.12.4, PURE : ValueError sauf si item est une mise à jour légale de previous (§S1.5(b)) ;
    # seul appelant en production : CampaignStore.put(create=False)
def initial_lead_status(*, tested: bool, last_finding: Finding | None,
                        retest: bool) -> tuple[Status, str | None, str] | None: ...
    # (status, finding_id, "CREATED"|"IMPORTED") ou None (non admis) :
    # non testé => to_hunt ; testé + dernier finding draft => to_validate ;
    # testé + is_confirmable(dernier finding) => confirmed (IMPORTED) ; testé sinon => None (to_hunt si retest)
    # v1.12.2 : l'import en confirmed exige le contrôle COMPLET ligne 6 / I8 (is_confirmable :
    # validated + verdict CONFIRMED + independent + evidence_ref non vide), jamais un sous-ensemble.
```

| # | De | Événement | Acteur | Vers (épuisé ⇒) | attempts | Garde (sinon `IllegalTransition`) |
|---|---|---|---|---|---|---|
| 1 | to_recon | RECON_DONE | engine | done | = | `approved_by` non nul |
| 2 | to_recon | RECON_FAILED | engine | to_recon + feedback s'il est fourni (⇒ needs_human, `EXHAUSTED_RECON`) | +1 | `approved_by` non nul ; `feedback` **optionnel** (v1.12.2) |
| 3 | to_hunt | HUNT_POSITIVE | engine | to_validate | = | `approved_by` non nul ; `finding` fourni, `status=="draft"`, `evidence.captured`, refs non vides ; `finding_id := finding.id` ; feedback inchangé |
| 4 | to_hunt | HUNT_NEGATIVE | engine | to_hunt + feedback (⇒ discarded, `EXHAUSTED_NEGATIVE`) | +1 | `approved_by` non nul ; `feedback` fourni |
| 5 | to_hunt | HUNT_UNPROBED | engine | to_hunt + feedback (⇒ needs_human, `EXHAUSTED_UNPROBED`) | +1 | `approved_by` non nul ; `feedback` fourni |
| 6 | to_validate | VALIDATE_CONFIRMED | engine | confirmed | = | `finding.id == item.finding_id`, `status=="validated"`, `validator.verdict=="CONFIRMED"`, `validator.independent`, `validator.evidence_ref` non vide |
| 7 | to_validate | VALIDATE_REJECTED | engine | to_hunt + feedback, `finding_id := None` (⇒ needs_human, `EXHAUSTED_DISPUTED`) | +1 | `finding.id == item.finding_id`, `status=="retracted"` ; `feedback` fourni |
| 8 | to_validate | VALIDATE_UNPROBED | engine | to_validate (⇒ needs_human, `EXHAUSTED_UNPROBED`) | +1 | `finding` fourni, `finding.id == item.finding_id` (v1.12.2), toujours `draft` ; pas de feedback |
| 9 | to_recon, to_hunt, to_validate | WITHDRAWN | engine | discarded | = | `reason ∈ {SCOPE_REVOKED, CONFIG_REMOVED}` |
| 10 | needs_human | HUMAN_REQUEUE | human | to_recon (asset) / to_hunt (endpoint) ; `approved_by := "human"`, `finding_id := None` | **:= 0** | admission scope re-passée par l'appelant (§S1.10) |
| 11 | to_recon, to_hunt, to_validate, needs_human | HUMAN_DISCARD | human | discarded | = | — |
| 12 | confirmed, discarded, done | * | * | — | — | terminal : tout événement lève |

- **Épuisement** : après incrément, `attempts >= max_attempts` ⇒ destination « épuisé ». `feedback`
  passe par `push_feedback` (§S1.7). Événement `HUMAN_*` avec `actor="engine"`, ou événement moteur
  avec `actor="human"` ⇒ `IllegalTransition`. Aucun événement moteur ne sort de `needs_human`.
- **Convergence (preuve à tester)** : chaque itération soit fait progresser l'item strictement
  (to_recon→done ; to_hunt→to_validate→confirmed ; →discarded), soit incrémente `attempts`. La seule
  arête arrière (7) incrémente. ⇒ ≤ `max_attempts` itérations par asset, ≤ `2·max_attempts` par
  lead ; nombre d'items ≤ `max_items` (dédoublonnage par `key`, au-delà ⇒ `dropped CAP_ITEMS`) ;
  et `max_iterations` borne tout, quel que soit `max_attempts` (≤ `MAX_ATTEMPTS_CAP = 10`, v1.12.4). Remise à zéro de `attempts`
  : uniquement `HUMAN_REQUEUE`.
- **Arguments inattendus (v1.12.2)** ⇒ `IllegalTransition`, jamais ignorés en silence : `feedback`
  sur une ligne qui n'en prend pas (seules 2, 4, 5, 7 en prennent ; obligatoire et non blanc pour
  4, 5, 7, optionnel pour 2) ; `reason` fourni par l'appelant hors `WITHDRAWN` ; `note` sur un
  événement moteur (la note est réservée aux décisions humaines) ; `finding` sur une ligne qui
  n'en prend pas (seules 3, 6, 7, 8 en prennent) ; `feedback` qui n'est pas UNE `str` ; `step`
  non entier ou < 0 ; événement ou acteur inconnu.
- **`LEGAL_EDGES` (v1.12.3)** — export statique de `transitions.py`, dérivé de cette table et
  testé contre elle (chaque arête atteignable par `transition()`, aucune autre) ; 22 arêtes :
  `(to_recon, RECON_DONE, engine, done)` ; `(to_recon, RECON_FAILED, engine, to_recon|needs_human)` ;
  `(to_hunt, HUNT_POSITIVE, engine, to_validate)` ; `(to_hunt, HUNT_NEGATIVE, engine,
  to_hunt|discarded)` ; `(to_hunt, HUNT_UNPROBED, engine, to_hunt|needs_human)` ;
  `(to_validate, VALIDATE_CONFIRMED, engine, confirmed)` ; `(to_validate, VALIDATE_REJECTED,
  engine, to_hunt|needs_human)` ; `(to_validate, VALIDATE_UNPROBED, engine,
  to_validate|needs_human)` ; `({to_recon,to_hunt,to_validate}, WITHDRAWN, engine, discarded)` ;
  `(needs_human, HUMAN_REQUEUE, human, to_recon|to_hunt)` (selon `kind`, validé par
  `ASSET_/ENDPOINT_STATUSES`) ; `({to_recon,to_hunt,to_validate,needs_human}, HUMAN_DISCARD,
  human, discarded)`.
- **Finding courant (v1.12.2)** : lignes 6, 7 ET 8 exigent `finding` fourni avec
  `finding.id == item.finding_id` (non nul).
- **Épuisement et effets (v1.12.2)** : quand l'épuisement redirige la destination, les effets de
  la ligne sont CONSERVÉS — le feedback est quand même poussé (2, 4, 5, 7) et la ligne 7 remet
  quand même `finding_id := None` ; seuls `dst` et `reason` (`EXHAUSTED_*`) changent.
- **Raison de budget de pas (v1.13, S1.5-3, §S1.5.3)** : lignes 5 et 8 acceptent
  `reason="STEP_BUDGET"` de l'appelant ⇒ raison écrite `STEP_BUDGET` (non épuisé) ou
  `EXHAUSTED_STEP_BUDGET` (épuisé) ; destinations, `attempts`, feedback et `LEGAL_EDGES`
  inchangés.

### S1.7 Feedback (`campaign/feedback.py`)
```python
HINTS: dict[str, str]                # phrase FIXE par événement (identique pour toutes les familles)
TRUNCATION_MARKER = "…"
def derive_feedback(event: Event, digest: FactsDigest, *, attempt: int) -> str: ...
    # "a{attempt} {EVENT} {family}: <k=v…>; hint: <HINTS[event]>"  (v1.12.2 : le hint n'est JAMAIS tronqué)
    # k=v issus de digest.fields UNIQUEMENT, après RÉ-APPLICATION de la whitelist §S1.2 (v1.12.3) ;
    # scrub de la SEULE section k=v (v1.12.4), AVANT plafond ; entrée complète ≤ FEEDBACK_MAX_CHARS
    # ValueError : événement sans hint (POSITIVE/CONFIRMED/RECON_*/WITHDRAWN/HUMAN_*), attempt < 1 ou
    # bool, digest.probed incohérent avec l'événement (UNPROBED <=> not probed), digest.family hors
    # Family ou digest forgé hors whitelist §S1.2 (v1.12.3) ; TypeError : digest non FactsDigest
def push_feedback(existing: tuple[str, ...], entry: str) -> tuple[str, ...]: ...
    # re-scrub + plafond dur de l'entrée (filet de sécurité pour les entrées hors derive_feedback,
    # ex. nom de type d'exception de RECON_FAILED) ; v1.12.4 : tête "a{n} {EVENT} {family}: " et queue
    # "; hint: HINTS[event]" gardées verbatim SEULEMENT si l'entrée entière se re-valide comme dérivée,
    # sinon scrub intégral ; garde les FEEDBACK_MAX_ENTRIES derniers ;
    # existing en str nue / éléments non-str ⇒ TypeError
```
- **Rendu et plafond (FIGÉ v1.12.2, scrub précisé v1.12.4)** : la section `<k=v…>` est la
  jointure par espaces des paires `key=value` de `digest.fields`, section vide si aucune paire ;
  **seule cette section** passe par `redact_observation_text` (le préfixe n'est fait que d'un
  entier et de littéraux, le hint est une constante) — scrubber l'entrée entière caviardait toute
  entrée csrf, le scrubber lisant le littéral `csrf:` comme une clé de jeton. Si l'entrée complète
  (section scrubbée) dépasse `FEEDBACK_MAX_CHARS=240`,
  on retire des **paires entières par la fin** (jamais une coupe au milieu d'une paire) et on
  ajoute le jeton `…` (`TRUNCATION_MARKER`, dernier élément de la section, seul si plus aucune
  paire ne tient), jusqu'à ce que l'entrée complète tienne. Le préfixe `a{attempt} {EVENT}
  {family}: ` et le suffixe `; hint: <hint>` sont **intacts** dans tous les cas. Aucun marqueur
  si rien n'a été retiré. Si même `préfixe + "…" + hint` ne tient pas, c'est une **erreur de
  programmation** : `ValueError` (jamais de troncature du hint) — rendue inatteignable par un test
  sur TOUS les couples (event ∈ `HINTS`, family ∈ `Family`) avec un `attempt` pire cas. Marge
  (corrigée v1.12.3) : `attempt ≤ max_attempts ≤ 10`, le pire `préfixe + "…" + hint` fait 174
  caractères, soit une **marge minimale de 66 caractères** sous le plafond de 240 — le chiffre
  « ~183 » de v1.12.2 était une longueur, pas une marge. Ajouter ou allonger un hint ⇒ ce test.
- **Whitelist ré-appliquée (v1.12.3, défense en profondeur)** : `derive_feedback` ne fait pas
  confiance à son `FactsDigest` (il peut avoir été construit à la main, hors `digest_facts`) ; il
  rejoue la whitelist §S1.2 et **refuse** (`ValueError`, aucune entrée produite) tout digest
  forgé : `digest.family` hors `Family` ; `fields` qui n'est pas un tuple de paires ; clé non
  whitelistée pour CETTE famille ou répétée ; valeur (déjà rendue en `str` dans
  `FactsDigest.fields`) qui n'est pas une `str` matchant `[A-Za-z0-9_.:-]{1,32}` en `fullmatch`.
  Une sortie de `digest_facts` passe toujours ; un refus est donc une erreur de programmation
  (fail loud plutôt qu'une omission silencieuse). Le scrub reste appliqué ensuite.
  La whitelist est la table `_DIGEST_FIELDS` de `orchestrator/pipeline.py` (source UNIQUE,
  réutilisée, jamais recopiée).
- `push_feedback` sur une entrée produite par `derive_feedback` est un no-op de contenu (déjà
  scrubbée, déjà ≤ plafond) : le plafond dur n'y tronque donc jamais un hint. Son re-scrub
  défensif **préserve la tête fixe** `a{n} {EVENT} {family}: ` et la queue d'une entrée dérivée
  (v1.12.4 : sinon `csrf:` y serait caviardé à son tour) — **seulement si l'entrée ENTIÈRE se
  re-valide comme dérivée** (rework 2) : `n` entier ≥ 1, `EVENT ∈ HINTS`, `family` ∈ `Family`,
  chaque `k=v` whitelisté pour cette famille, unique, valeur matchant la regex §S1.2, jeton `…`
  optionnel en dernière position, et queue EXACTE `; hint: HINTS[event]`. Sinon l'entrée
  entière est scrubbée (puis plafonnée) comme du texte quelconque ; une entrée malformée n'est
  **jamais** réécrite en forme canonique (pas de « promotion »). **Golden csrf** (`test_campaign_feedback.py`) :
  `a1 HUNT_NEGATIVE csrf: confirmed=false bypass_used=none restore_attempted=true; hint: <hint>`
  exact (aucun caviardage du préfixe) ; `push_feedback` doit le laisser inchangé (contrat).
- Phrases fixes (anglais, comme les prompts) : `HUNT_NEGATIVE` « previous attempt was negative with
  these facts; change ONE thing (identity order, variant, parameter form) instead of repeating the
  same call » ; `VALIDATE_REJECTED` « an independent re-test did NOT reproduce the signal;
  reformulate the hypothesis, do not re-send the identical request » ; `*_UNPROBED` « no request
  was sent (scope/rate-limit/error); make exactly one in-scope probe call ». `HINTS` porte aussi
  `VALIDATE_UNPROBED`, mais la ligne 8 ne prend pas de feedback (§S1.6) : le moteur ne la pousse
  pas (aucune chasse ne suit un validate non sondé) — entrée conservée, inerte en S1.
- Le verdict du validator entre dans le feedback **seulement** comme `digest` de SES facts (le
  hunter peut connaître le résultat du re-test ; l'inverse est interdit). Jamais de texte libre du
  validator ni du hunter.
- Injection : `Vertical.hunt(deps, lead, item.feedback)` ⇒ `state_slice["feedback"]` du HUNTER.
  Le moteur ne passe jamais `item.feedback` à `Vertical.validate` (signature sans paramètre).

### S1.8 Admission (`campaign/admission.py`) — seule porte d'entrée
```python
AdmissionReason = Literal["ALLOW", "DUPLICATE", "OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "CAP_ITEMS"]

@dataclass(frozen=True)
class Admission:
    admitted: bool                   # True SSI reason == "ALLOW" (un NOUVEL item créé) ; DUPLICATE => False
    item: WorkItem | None            # nouveau (ALLOW), ou existant inchangé (DUPLICATE), sinon None
    dropped: DroppedCandidate | None # renseigné ssi refus (OUT_OF_SCOPE/EXCLUDED/BAD_URL/CAP_ITEMS)
    reason: AdmissionReason

def admit_asset(store: CampaignStore, guard: ScopeGuard, meta: CampaignMeta, candidate: str, *,
                source: Literal["scope", "recon"], approved_by: str | None) -> Admission: ...
def admit_lead(store: CampaignStore, guard: ScopeGuard, meta: CampaignMeta, lead: Lead, *,
               status: Status, finding_id: str | None, approved_by: str | None,
               source: Literal["config", "import"]) -> Admission: ...
def in_scope(guard: ScopeGuard, item: WorkItem, lead: Lead | None) -> bool: ...
```
- `source="scope"` : `candidate` doit être ∈ `{a.normalized for a in guard.assets}` (sinon refus).
- `source="recon"` : URL http(s) ⇒ origine `scheme://host[:port]/` ⇒ `guard.covers_url(origine)` ;
  hôte nu ⇒ `guard.check_host(host).allow` ET un actif NON-URL l'autorise (règle durcie v1.12.3,
  ci-dessous) (ni l'un ni l'autre ne consomme le rate-limit). Refus ⇒
  `DroppedCandidate` (raison du guard : OUT_OF_SCOPE / EXCLUDED / BAD_URL), **jamais** de WorkItem.
  Candidats (précisé v1.12.5) : origines `scheme://netloc/` des endpoints persistés par la recon de
  l'actif, moins les hôtes de `ReconReport.hosts` (déjà reconnus dans le même run), moins l'hôte
  de l'actif lui-même, moins les hôtes des `key` d'actifs connus (§S1.9). Un asset URL path-restreint n'est
  jamais élargi (son origine n'est pas couverte ⇒ pas de candidat).
- Lead : **toutes** `lead.targets` doivent être `covers_url` (même logique que `mcp/gate.py`).
- Dédoublonnage par `key` (item existant renvoyé, `DUPLICATE`) ; nombre d'items ≥ `max_items` ⇒
  `CAP_ITEMS` + dropped.
- `in_scope` = même test, rejoué au `resume` (⇒ `WITHDRAWN/SCOPE_REVOKED` si échec) et avant
  chaque dispatch (⇒ idem, aucune requête).

Précisions FIGÉES v1.12.2 (issues de S1b-1) :
- **`approved_by` vérifié contre `meta.config.gates`** (sinon `ValueError`, **rien n'est écrit**,
  ni item ni dropped) : actif `source="scope"` ⇒ `"scope"` ; actif `source="recon"` ⇒ `None` si
  `after_recon` ∈ gates, sinon `"auto:no-gate"` ; lead `source="config"` ⇒ `None` si
  `before_hunt` ∈ gates, sinon `"auto:no-gate"` ; lead `source="import"` ⇒ `"import"`. Lead :
  `status ∈ {to_hunt, to_validate, confirmed}`, `finding_id is None ⟺ status == "to_hunt"`, et
  `status == "confirmed" ⟺ source == "import"` (sinon `ValueError`). Valeur non reconnue par
  `is_valid_approver` ⇒ `ValueError`.
- **Ordre** : contrôle de scope AVANT dédoublonnage (un candidat hors scope est toujours tracé en
  `dropped`, jamais replié sur un item existant), puis dédoublonnage par `key`, puis `max_items`.
  Un `DUPLICATE` ne modifie **jamais** l'item existant (il garde le `ref_id`/les cibles contrôlés
  à SA propre admission).
- **Tout refus produit un `DroppedCandidate`** — y compris un lead refusé et un actif `scope`
  absent de `guard.assets` (`source` du dropped = celle de l'appel).
- **Cibles de lead** : `lead.targets` vide, ou qui n'est pas un tuple/list (une `str` nue
  itérerait des caractères), ou contenant une non-`str` ⇒ `BAD_URL` (fail closed). Cible non
  couverte ⇒ `EXCLUDED` si l'hôte est exclu, `BAD_URL` si non parsable, sinon `OUT_OF_SCOPE`.
- **Clé d'actif recon** : URL http(s) (sans userinfo, sinon `BAD_URL`) ⇒
  `detect_scope_asset("scheme://host[:port]/").normalized`, **port par défaut retiré** (80/http,
  443/https) ; hôte nu ⇒ `detect_scope_asset(host).normalized` limité aux formats
  `DOMAIN`/`SUBDOMAIN`/`HOSTNAME`/`IP` (wildcard/CIDR/URL déguisés en hôte ⇒ `BAD_URL`).
- **`in_scope`** échoue FERMÉ : actif ⇒ `lead` doit être `None` ; actif `scope` encore dans
  `guard.assets`, actif `recon` repasse le test origine/hôte, autre source ⇒ `False` ; endpoint ⇒
  `lead` non nul et lié à l'item (même `key`, `family`, `endpoint.id == ref_id`) et toutes ses
  cibles (non vides) couvertes.
- **Écart connu (suivi §S1.15, non corrigé)** : un actif de `scope.json` écrit avec un `:443`
  explicite et une origine recon sans port ne se dédoublonnent pas par `key` (doublon inoffensif :
  les deux sont contrôlés en scope).

Précisions FIGÉES v1.12.3 (BLOCK reviewer S1b-1) :
- **Hôte nu découvert** : admis SEULEMENT si `guard.check_host(h).allow` **ET** `any(a.fmt !=
  "URL" and asset_allows_host(a, h) for a in guard.assets)`. Un actif `URL` (a fortiori
  restreint par chemin, ex. `https://x.example/app/`) n'élargit **jamais** à son hôte nu : sinon
  la recon de cet hôte toucherait `https://x.example/` hors du préfixe autorisé. Échec du second
  test (seul un actif URL couvre l'hôte) ⇒ dropped `OUT_OF_SCOPE`. La MÊME règle est rejouée par
  `in_scope` pour un actif `recon` à clé d'hôte nu. Conséquence assumée (fail closed) :
  `asset_allows_host` renvoie `False` pour les formats `IP`/`CIDR`, donc un hôte nu IP découvert
  est aujourd'hui toujours droppé (suivi §S1.15).
- **IPv6 (révisé v1.12.4, remplace la règle « crochets » de v1.12.3)** : tout candidat URL ou
  hôte nu dont l'hôte est un littéral IPv6 ⇒ dropped `BAD_URL` (fail closed). Règle générale : la
  clé normalisée doit redonner, une fois re-parsée, le MÊME `host:port` que le candidat ; les
  littéraux IPv6 ne passent pas cet aller-retour dans `detect_scope_asset` aujourd'hui. Support
  IPv6 = suivi §S1.15.
- **Construction de clé sans crash** : tout `ValueError` (dont `ScopeError`, et les `ValueError`
  de `urllib` sur port/IPv6 invalides) levé pendant le parsing ou la construction d'une clé ⇒
  dropped `BAD_URL`, jamais une exception propagée à l'appelant. (Distinct du `ValueError`
  d'`approved_by` incohérent, qui reste une erreur de programmation levée AVANT toute écriture.)
- **Dropped dédoublonnés** (cf. §S1.5) : si `(candidate, reason, source)` est déjà tracé,
  `Admission.dropped` est le record EXISTANT (aucun nouvel append).

### S1.9 Moteur (`campaign/engine.py`)
```python
EXIT_DONE, EXIT_ERROR, EXIT_USAGE = 0, 1, 2
EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, EXIT_CAP, EXIT_LOCKED = 10, 11, 12, 13
EXIT_INTERRUPTED = 130

@dataclass
class CampaignEnv:
    scope: Scope
    guard: ScopeGuard                          # instance UNIQUE : admission, recon, toutes les phases
    memory: Memory
    store: CampaignStore
    verticals: list[Vertical]
    deps_for: Callable[[Phase], RuntimeDeps]   # S1 : lambda _p: deps (une seule card --model) ; S2 : routing
    recon: Callable[[Scope], ReconReport]      # S1 : run_recon_pipeline(scope=s, guard=env.guard, ctx, memory, runner)
    report_dir: Path                           # state/<t>/reports

@dataclass(frozen=True)
class CampaignResult:
    exit_code: int
    state: CampaignState
    iterations: int
    counts: Mapping[Status, int]
    pending_checkpoint: str | None
    report_paths: tuple[Path, ...] = ()

def new_campaign(store: CampaignStore, target: str, config: CampaignConfig, *, card_id: str) -> CampaignMeta: ...
def run_campaign(env: CampaignEnv, meta: CampaignMeta) -> CampaignResult: ...
```
Algorithme (déterministe, reproductible) :
0. **Préconditions** : `env.store.locked` ; `env.deps_for(p).guard is env.guard` pour
   surface/hunt/validate (sinon `RuntimeError`) ; checkpoint `pending` ⇒ retour immédiat
   `EXIT_CHECKPOINT`, aucun travail et **aucune écriture** (v1.12.5). v1.12.5 : `meta` doit
   correspondre au store (même id que `campaign.json`, `safe_target_name(meta.target)` == dossier
   du store) et ne pas être `abandoned` — sinon `RuntimeError`.
1. **Réconciliation** (crash-safe, idempotente) avec les ledgers : `to_hunt` dont un draft
   capturé plus récent existe pour (endpoint, famille) ⇒ `HUNT_POSITIVE` ; `to_validate` dont le
   finding est déjà `validated`/`retracted` ⇒ `VALIDATE_CONFIRMED`/`VALIDATE_REJECTED`.
2. **Re-check scope/config** des items non terminaux hors `needs_human` ⇒ `WITHDRAWN`.
3. **Amorçage** (campagne vide) : chaque actif de `scope.json` ⇒ `admit_asset(source="scope",
   approved_by="scope")` ; `skip_recon` ⇒ pas d'asset, leads directement.
4. **Boucle** : (a) `meta.iterations >= max_iterations` ⇒ `capped`, `EXIT_CAP` — contrôlé
   **juste avant chaque dispatch** (v1.12.5), après la sélection (c) : une campagne qui n'a plus
   rien à dispatcher au moment où elle atteint le cap termine normalement (`done`, etc.). (b) Quand plus
   aucun `to_recon` exécutable : `seed_leads` = `vertical.seed` puis `vertical.leads` ⇒
   `initial_lead_status` ⇒ `admit_lead` (`approved_by=None` si `before_hunt` ∈ gates, sinon
   `"auto:no-gate"` ; `"import"` pour IMPORTED) ; puis, si `config.surface` et des leads
   `priority=None` existent, `run_surface(env.deps_for("surface"))` ⇒ `priority` (rang ; non classés
   = ordre script après les classés ; échec surface ⇒ ordre script + note, non fatal). (c) Sélection
   : `to_recon` approuvés (ordre id) → `to_validate` → `to_hunt` approuvés, chacun par
   `(priority, id)`. (d) **Aucun exécutable** : `to_recon` non approuvés et `after_recon` ∈ gates ⇒
   checkpoint `after_recon` ; sinon `to_hunt` non approuvés ⇒ checkpoint `before_hunt` ;
   ⇒ `paused`, `EXIT_CHECKPOINT`. Sinon des `confirmed` non encore rapportés : `before_report` ∈
   gates ⇒ checkpoint `before_report` (`EXIT_CHECKPOINT`), sinon rapport direct ; checkpoint
   `before_report` décidé et non rapporté ⇒ `write_report(approved_ids)`. Puis `needs_human > 0`
   ⇒ `blocked`, `EXIT_NEEDS_HUMAN`, sinon `done`, `EXIT_DONE`. (e) **Une itération** :
   `meta.iterations += 1` persisté AVANT dispatch ; `in_scope` sinon `WITHDRAWN` ; dispatch :
   - asset : `env.recon(Scope(assets=[detect_scope_asset(item.ref_id)], exclusions=scope.exclusions))`
     ⇒ candidats ⇒ `admit_asset(source="recon", approved_by=None si after_recon ∈ gates sinon
     "auto:no-gate")` ⇒ `RECON_DONE` ; exception de recon ⇒ `RECON_FAILED` (feedback = nom de type).
   - `to_hunt` : `out = vertical.hunt(env.deps_for("hunt"), lead, item.feedback)` ⇒
     `HUNT_POSITIVE` ssi `out.finding` ; `HUNT_UNPROBED` ssi `not out.probed` ; sinon
     `HUNT_NEGATIVE` (signal sans capture inclus — pas d'evidence, pas de finding).
   - `to_validate` : `out = vertical.validate(env.deps_for("validate"), lead, finding,
     persist_unprobed=False)` ⇒ `VALIDATE_CONFIRMED` ssi `out.confirmed` ; `VALIDATE_UNPROBED` ssi
     `not out.probed` ; sinon `VALIDATE_REJECTED`.
   - Exception provider/runtime (LLM injoignable…) ⇒ aucune transition pour l'item, `state="error"`,
     `EXIT_ERROR` (reprise possible ; l'itération reste comptée). `KeyboardInterrupt` ⇒ état
     persisté, `state="paused"`, `last_exit=130`, `EXIT_INTERRUPTED` (v1.12.5).

Précisions v1.12.2 (alignement sur S1b-1) :
- Toutes les écritures du moteur passent par le store sous le verrou tenu par l'appelant
  (précondition 0) ; aucune écriture hors `CampaignStore`.
- `approved_by` passé à `admit_asset`/`admit_lead` suit EXACTEMENT la règle §S1.8 (fonction des
  gates gelés) ; un `ValueError` d'admission est une erreur de programmation (non rattrapée en
  `RECON_FAILED`/`error`). IMPORTED ⇒ `admit_lead(status="confirmed", finding_id=…,
  approved_by="import", source="import")`. Seul `Admission.admitted` (= `ALLOW`) compte comme
  nouvel item ; `DUPLICATE` laisse l'item existant tel quel.
- `RECON_FAILED` : le moteur passe le nom de type de l'exception en feedback (optionnel côté
  table, toujours fourni par le moteur). `VALIDATE_UNPROBED` : `finding` = le draft courant, sans
  feedback ; `VALIDATE_CONFIRMED`/`VALIDATE_REJECTED` : `finding` = la version écrite par
  `Vertical.validate` (`out.finding`).
- Les effets d'une ligne survivent à l'épuisement (§S1.6) : un lead épuisé par `VALIDATE_REJECTED`
  arrive en `needs_human` avec `finding_id=None` et le feedback de ce rejet.

Règles FIGÉES v1.12.3 pour S1b-2 (BLOCK reviewer S1b-1) :
- **Import `confirmed` = sortie de `initial_lead_status` SEULEMENT** : le moteur ne construit
  jamais lui-même `status="confirmed"` / `source="import"` ; il passe à `admit_lead` exactement le
  `(status, finding_id, CREATED|IMPORTED)` renvoyé par `initial_lead_status`, qui applique
  `is_confirmable` COMPLET (validated + verdict CONFIRMED + independent + evidence_ref).
- **Draft lié au lead** : pour un lead CREATED en `to_validate` (draft existant) — et à la
  réconciliation `to_hunt` ⇒ `HUNT_POSITIVE` — le moteur vérifie que le draft appartient à CE
  lead : `memory` hypothèse `finding.hypothesis_id` ⇒ `hypothesis.endpoint_id == lead.endpoint.id`
  ET `hypothesis.family == lead.family`. Sinon ce draft n'est PAS passé comme `last_finding` à
  `initial_lead_status` (ni utilisé en réconciliation) : il n'est jamais attaché à un autre lead.
- **VALIDATE d'une verticale `mutating`** (csrf ; sqli avec second-ordre activé) : le dispatch
  `to_validate` exige AUSSI `item.approved_by` non nul (comme la chasse) — un rejeu qui change
  l'état serveur ne part jamais sans approbation humaine sous les gates par défaut (un draft
  importé en `to_validate` arrive avec `approved_by=None` si `before_hunt` est gaté ⇒ il passe
  par le checkpoint `before_hunt`). Sélection (c) et ouverture du checkpoint (d) en tiennent
  compte : un `to_validate` mutant non approuvé est traité comme un `to_hunt` non approuvé
  (`decide` l'approuve via `with_approval`, permis sur `to_validate` depuis v1.12.5).

Précisions v1.12.5 (S1b-2 implémenté, acceptées comme contrat) :
- **Constantes de sortie** `EXIT_*` définies dans `campaign/engine.py` (la CLI S1b-3 les importe).
- **Écritures moteur** : toutes sont des transitions (`transition()` ⇒ `put`), des admissions,
  des checkpoints ou `save_meta` ; l'UNIQUE écriture « même état » du moteur est la priorité
  surface (`replace(item, priority=rang)` ⇒ `put`), acceptée par `check_successor`.
- **Candidats recon** (§S1.8) = origines `scheme://netloc/` des endpoints persistés par la recon
  de l'actif, MOINS les hôtes de `ReconReport.hosts`, l'hôte de l'actif lui-même et les hôtes des
  clés d'actifs déjà connues ; ordre d'apparition, sans doublon ; une URL non parsable est
  transmise telle quelle (l'admission la droppe en `BAD_URL`).
- **Notes** (échec surface non fatal, réparation de ligne déchirée, draft non rattaché…) :
  logger `bughunter.campaign.engine` ; `CampaignResult` n'a PAS de champ notes (signature §S1.9
  inchangée) ; la CLI S1b-3 les affiche.
- **Fail-closed ⇒ `EXIT_ERROR`** (`state="error"`, aucune transition de l'item) : outcome
  incohérent avec l'item (`endpoint_id`/`family`/`finding_id` qui ne correspondent pas) ; item
  `to_validate` dont le finding courant n'est pas `draft` (ni réconciliable par l'étape 1).
- **`new_campaign`** refuse (`ValueError`) une target qui ne possède pas le dossier du store, et
  n'écrase JAMAIS une campagne active (`state` ∉ {done, abandoned}) : `run --new` la passe
  d'abord `abandoned` explicitement.
- **Rapport** : `seq` = nombre de rapports déjà écrits (entrées `.md` de `meta.reports`) + 1 ;
  les items « déjà rapportés » = union des `requested_ids` des `.json` de `meta.reports` ; le
  moteur appelle `write_report` sous le verrou (§S1.11) puis ajoute les deux chemins relatifs à
  `meta.reports`. Checkpoints HITL (`campaign/checkpoints.py`)
Sémantique des gates : **`after_recon`** = approuver les actifs DÉCOUVERTS (`source="recon"`) avant
leur propre recon (élargissement de surface) — les actifs de `scope.json` sont approuvés par
construction (`approved_by="scope"`) ; s'il n'y a aucun actif découvert non approuvé, le gate ne
s'ouvre pas (rien à décider) ; **`before_hunt`** = approuver chaque lead avant sa première
chasse (un lead ré-enfilé par feedback garde son approbation ; un lead nouveau ouvre un nouveau
checkpoint) ; **`before_report`** = choisir les `confirmed` qui entrent dans le rapport local.
Les TROIS sont actifs par défaut (`DEFAULT_GATES`, v1.12). Parcours par défaut d'une campagne :
recon des actifs de scope → `after_recon` (si actifs découverts) → recon des actifs approuvés →
leads + surface → `before_hunt` → chasse/validation avec feedback → `before_report` → rapport.
```python
def open_checkpoint(store: CampaignStore, meta: CampaignMeta, gate: Gate,
                    item_ids: Sequence[str]) -> Checkpoint: ...
def resolve_selector(ck: Checkpoint, tokens: Sequence[str]) -> list[str]: ...   # "wi_…" ou "#n" (1-based) ; inconnu => ValueError
def decide(store: CampaignStore, meta: CampaignMeta, checkpoint_id: str, *,
           approve: Collection[str] | Literal["all"] | None = None,
           reject: Collection[str] | Literal["all"] | None = None, note: str = "") -> Checkpoint: ...
    # exactement UN de approve/reject ; le complément prend l'autre décision ; checkpoint non pending => ValueError
    # after_recon/before_hunt : approuvés => with_approval(item, ck.id) ; rejetés => HUMAN_DISCARD (actor="human")
    # v1.12.3 : decide n'approuve QU'AVEC l'id du checkpoint (approver doit être "ck_…" ; tout autre
    # approbateur sur ce chemin ⇒ ValueError — with_approval est restreint à ck_… pour cet appel) ;
    # note scrubbée (redact_observation_text) puis plafonnée à NOTE_MAX_CHARS avant écriture
    # v1.12.4 : le Checkpoint décidé écrit DOIT décider TOUS ses item_ids (approved ∪ rejected ==
    # item_ids, disjoints) et porter decided_ts — sinon le modèle lève ; open_checkpoint écrit un
    # pending sans décision (approved_ids == rejected_ids == (), decided_ts None) et des item_ids uniques
    # v1.12.5 : sélecteurs "wi_…" ou "#n" (resolve_selector) ; "all" ou une collection (str nue ⇒
    # TypeError) ; TOUTES les mises à jour sont calculées (transition/with_approval) AVANT la
    # moindre écriture ; le checkpoint décidé est écrit EN PREMIER, puis les items (un crash entre
    # les deux laisse une décision humaine enregistrée, rejouable) ; rejeter un item déjà
    # `discarded` = no-op (aucune transition) ; approbation d'un to_validate permise (v1.12.5)
    # before_report : aucune transition (confirmed est terminal) ; fixe le CONTENU du rapport
def requeue(store: CampaignStore, meta: CampaignMeta, guard: ScopeGuard, memory: Memory,
            verticals: Sequence[Vertical], item_id: str, *, note: str = "") -> WorkItem: ...
    # HUMAN_REQUEUE ; in_scope re-vérifié AVANT (échec => ValueError, item inchangé)
def discard(store: CampaignStore, meta: CampaignMeta, item_ids: Sequence[str], *, note: str = "") -> list[WorkItem]: ...
def render_review(ck: Checkpoint, items: Sequence[WorkItem], memory: Memory, *, as_json: bool) -> str: ...
    # par item : #n, id, kind, famille, METHOD + URL (safe_observation_url), priorité + raison surface,
    # attempts, feedback ; before_report : titre/sévérité/CWE/WSTG, model_id hunter & validator,
    # refs d'evidence. Endpoints découverts NON configurés : liste informative (T2). Jamais de brut.
```

### S1.11 Rapport local (`campaign/report.py`)
```python
def write_report(memory: Memory, store: CampaignStore, meta: CampaignMeta, item_ids: Sequence[str], *,
                 out_dir: Path, seq: int) -> tuple[Path, Path]: ...
    # reports/<campaign_id>-<seq:02d>.md + .json ; déterministe (tri sévérité puis id)
```
Contenu : bandeau « NON SOUMIS — relecture et soumission MANUELLES ; bughunter n'envoie rien à
aucune plateforme » ; par finding : titre, sévérité, CWE/WSTG, METHOD + URL scrubbée,
`repro_steps`, refs d'evidence (chemins relatifs), `diff` scrubbé plafonné à 400 caractères,
verdict + `model_id` validator, `model_id` hunter, ids campagne/item. Revérifie à l'écriture :
item `confirmed` ET `is_confirmable(finding)` COMPLET (v1.12.3 : validated + verdict CONFIRMED +
independent + evidence_ref non vide — pas seulement « validated + independent ») ; sinon exclu +
avertissement. Aucune requête réseau. **v1.12.5** : `write_report` exige le verrou du store
(`RuntimeError` sinon) et `out_dir` résolu == `state/<t>/reports` de CE store (`ValueError`
sinon) ; écriture atomique des deux fichiers ; le JSON porte `banner`, `campaign_id`, `seq`,
`findings`, `excluded` et `requested_ids` (ids demandés, scrubbés s'ils sont inconnus — sert au
moteur à savoir ce qui a déjà été rapporté). Goldens : `tests/golden/campaign_report.{md,json}`.

### S1.12 CLI + codes de sortie
```
bughunter --model <card> campaign run <target> [--gates after_recon,before_hunt,before_report|none]
          [--max-attempts 2] [--max-iterations 200] [--max-items 500] [--families idor,cmdi,…]
          [--no-surface] [--skip-recon] [--retest] [--max-steps 6]
          [--enable-mutation] [--enable-timing] [--enable-second-order] [--new]
bughunter --model <card> campaign resume  <target> [--extend N]
bughunter campaign status  <target> [--json]
bughunter campaign review  <target> [<ck_id>] [--json]
bughunter campaign approve <target> <ck_id> (--all | --only SEL[,SEL…] | --reject SEL[,SEL…]) [--note "…"]
bughunter campaign reject  <target> <ck_id> [--note "…"]
bughunter campaign requeue <target> <wi_id> [--note "…"]
bughunter campaign discard <target> <wi_id>[,<wi_id>…] [--note "…"]
bughunter campaign report  <target>          # ré-écrit le dernier rapport approuvé ; jamais d'envoi ; prend le verrou (v1.12.2)
```
- `run` avec une campagne non terminée (`state` ≠ done/abandoned) sans `--new` ⇒ exit 2 ; `--new`
  la passe `abandoned` (items conservés pour audit).
- `--gates` absent ⇒ `DEFAULT_GATES` = `after_recon,before_hunt,before_report` (l'aide CLI affiche
  ce défaut) ; une liste explicite REMPLACE le défaut (gate inconnu ⇒ exit 2).
- `run`/`resume` exigent `--model` et `scope.json` ; assemblent `RuntimeDeps` via `cli._build_deps`
  (assemblage identique à `hunt`) et le callable recon comme `cmd_recon`. `--gates none` refusé
  avec `--enable-mutation` **ou `--enable-second-order`** (v1.12.2) ; `--gates` sans `before_hunt`
  avec l'un de ces deux flags ⇒ exit 2 (la CLI s'appuie sur `validate_config`, une seule règle).
- `resume` relit la config gelée ; tout flag de config différent ⇒ exit 2 ; `--extend N` ajoute N
  à `max_iterations` (seule modification admise, décision humaine).
- `status`/`review` : sans modèle, sans réseau, sans verrou. Aucun sous-verbe `submit`/`send`.
- Verrou (v1.12.2) : `run|resume|approve|reject|requeue|discard|report` prennent `.campaign.lock`
  (toute écriture du store l'exige, §S1.5) ; verrou tenu ailleurs ⇒ exit 13 sans rien écrire.
  `report` en a besoin parce qu'il met à jour `meta.reports`.

**Surface implémentée (S1b-3, v1.12.7)** — fait foi avec le bloc de code ci-dessus :
- `run <target>` : `--gates a,b|none`, `--max-attempts`, `--max-iterations`, `--max-items`,
  `--families`, `--no-surface`, `--skip-recon`, `--retest`, `--max-steps`, `--enable-mutation`,
  `--enable-timing`, `--enable-second-order`, `--new`. Exige un `state/<t>/scope.json` existant
  (ex. produit par `bughunter recon <t>`), sinon exit 2.
- `resume <target> [--extend N]` ; `status`/`review [<ck>] [--json]` ; `approve <ck>
  (--all|--only SEL|--reject SEL) [--note]` ; `reject <ck> [--note]` ; `requeue <wi> [--note]` ;
  `discard <wi,…> [--note]` ; `report`.
- `resume` accepte les flags de config **ÉGAUX** aux valeurs gelées (masqués dans son aide) ;
  seul un flag DIFFÉRENT ⇒ exit 2 (`--extend N` restant la seule modification admise).
- Pas de campagne, ou `campaign.json` illisible ⇒ exit 2. Campagne `abandoned` refusée par
  `resume|approve|reject|requeue|discard|report` ⇒ exit 2.
- `resume` avec une **autre card `--model`** : simple note (la card n'est pas dans
  `CampaignConfig` ; la provenance est gardée par le `model_id` de chaque finding, hunter et
  validator) — pas un refus.
- `report` : écrit la dernière sélection `before_report` approuvée si elle n'est pas encore
  couverte par un rapport, sinon ré-écrit le dernier rapport ; jamais d'envoi.
- Notes moteur ⇒ **stderr** via le logger `bughunter.campaign` (dont `bughunter.campaign.engine`) ;
  `status --json`/`review --json` impriment du JSON PUR sur stdout (aucune note mêlée).
- **v1.13 (S1.5-2/S1.5-3)** : `status` ajoute `lead_keys=v<n>` / `"lead_key_version"`, les raisons
  `needs_human` et le libellé `step budget reached` (`"needs_human_reasons"`, `"step_budget"`) ;
  `review` ajoute `last_reason` — §S1.5.2, §S1.5.3. Codes de sortie inchangés.

**Exigences S1b-3 (FIGÉES v1.12.6)** — chacune couverte par `tests/test_cli_campaign.py` :
- **Guard unique pour la recon** : le callable `CampaignEnv.recon` appelle `run_recon_pipeline`
  avec la MÊME instance que `env.guard` (`is`, pas une copie ni un guard reconstruit) ; un test
  CLI l'affirme (runner/recon espion).
- **Verrou** : `run|resume|approve|reject|requeue|discard|report` prennent `.campaign.lock` ;
  verrou tenu ⇒ exit 13 **sans aucune écriture** ; `status`/`review` : ni verrou, ni modèle, ni
  réseau (ils marchent pendant un `run` en cours).
- **`resume`** : tout flag différent de la config gelée ⇒ exit 2, seule exception `--extend N`.
- **`run`** sur une campagne non terminée sans `--new` ⇒ exit 2 ; `--new` la passe
  `abandoned` (puis `new_campaign`).
- **`ValueError` d'admission = crash** (traceback, erreur de programmation, §S1.9) — jamais
  converti en exit 1 (`EXIT_ERROR` est réservé aux erreurs d'exécution reprenables).
- **Config** : csrf jamais câblé sans `--enable-mutation` ; `--gates none` avec mutation ou
  second-ordre ⇒ exit 2 ; sans `--gates` ⇒ `DEFAULT_GATES` écrits dans `campaign.json` ;
  `config.families` passé à `build_verticals(families=…)` ; `--max-attempts > 10`
  (`MAX_ATTEMPTS_CAP`) ⇒ exit 2 (via `validate_config`).

| Code | Nom | Sens |
|---|---|---|
| 0 | EXIT_DONE | tout terminal (rapport écrit s'il y avait des `confirmed` approuvés) |
| 1 | EXIT_ERROR | erreur d'exécution (LLM injoignable…) ; état cohérent, `resume` possible |
| 2 | EXIT_USAGE | usage/config invalide, pas de campagne, sélection ambiguë, flags ≠ config gelée |
| 10 | EXIT_CHECKPOINT | en pause sur un checkpoint `pending` : `review` puis `approve`/`reject` |
| 11 | EXIT_NEEDS_HUMAN | plus rien d'exécutable, ≥ 1 item `needs_human` (`requeue`/`discard`) |
| 12 | EXIT_CAP | `max_iterations` atteint ; `resume --extend N` |
| 13 | EXIT_LOCKED | verrou tenu par une autre exécution sur la même target |
| 130 | EXIT_INTERRUPTED | SIGINT ; état persisté |

**(S4, FIGÉ v1.20 (2026-12-01), §S4.4.10)** codes ajoutés : 14 `EXIT_KILLED`, 15
`EXIT_RATE_CAP`, 16 `EXIT_BUDGET`, 17 `EXIT_OUTSIDE_WINDOW` (tous `paused`) ; 130 couvre aussi
SIGTERM/drain. Les codes ci-dessus gardent leur sens.

### S1.13 Invariants — chacun mutation-testé par le reviewer (relâcher le code ⇒ le test tombe)
Unité de rattachement : I12 → S1a-1 (golden IDOR) + S1a-2 (tests d'entrée per-item) ; I1, I2, I7, I8, I10, I14, I15 → S1b-1 ; I3–I6, I9, I13
(rapport), I16, I17, I19 → S1b-2 ; I11, I13 (parseur), I18 → S1b-3 (v1.12.2 : la partie
`validate_config` de I11/I18 — mutation et second-ordre — est déjà testée en S1b-1).

- **I1** Actif découvert hors scope ⇒ jamais de WorkItem, un `dropped` tracé (retirer `covers_url`
  / `check_host` de `admit_asset` ⇒ test rouge). v1.12.3 : avec pour SEUL actif une URL
  restreinte par chemin (`https://x.example/app/`), le candidat hôte nu `x.example` ⇒ dropped
  `OUT_OF_SCOPE`, aucun WorkItem ; et un item `recon` à clé `x.example` (forgé dans le store) ⇒
  `in_scope` False (retirer le test `a.fmt != "URL" and asset_allows_host` ⇒ test rouge). Un
  candidat dont la clé lève `ValueError` (port invalide, IPv6 malformé) ⇒ dropped `BAD_URL`, pas
  d'exception ; v1.12.4 : tout littéral IPv6 (URL ou hôte nu) ⇒ dropped `BAD_URL`.
- **I2** Lead dont une `target` n'est pas couverte ⇒ refusé ; scope rétréci entre deux runs ⇒
  `WITHDRAWN/SCOPE_REVOKED` au `resume`, zéro requête vers lui.
- **I3** Contexte validator exempt de feedback et de raisonnement hunter : feedback sentinelle
  `"FEEDBACK_SENTINEL_…"` + `thought` sentinelle du hunter ⇒ absents de TOUTES les requêtes provider
  de la phase validate (injecter le feedback dans le claim ⇒ test rouge).
- **I4** Cap `attempts` : provider adversarial (hunter toujours positif capturé, validator toujours
  REJECTED) ⇒ `needs_human` après exactement `max_attempts` rejets, ≤ `2·max_attempts` itérations ;
  négatifs cohérents ⇒ `discarded` (`EXHAUSTED_NEGATIVE`).
- **I5** `max_iterations` arrête (`EXIT_CAP`) : avec `max_attempts=10` (= `MAX_ATTEMPTS_CAP`,
  v1.12.4) et un petit `max_iterations` (inférieur au nombre d'itérations qu'exigerait
  l'épuisement), c'est `max_iterations` qui arrête la campagne, items non terminaux conservés.
- **I6** Gate `before_hunt` : sans approbation ⇒ zéro appel provider hunter et zéro requête HTTP
  (compteur `MockTransport` = 0), `EXIT_CHECKPOINT` ; après `approve --only #1`, seul #1 est chassé,
  les autres sont `discarded` et jamais dispatchés.
- **I7** `needs_human` : `transition` lève pour tout événement moteur ; un run avec des items
  `needs_human` ne les dispatch jamais ; `HUMAN_*` avec `actor="engine"` lève.
- **I8** `confirmed` exige finding `validated` + `independent` + `evidence_ref` : faux finding
  (`independent=False` ou `status="draft"`) ⇒ `IllegalTransition` (retirer la garde ⇒ test rouge).
- **I9** Aucun réseau dans les tests campagne : fixture qui fait lever `socket.socket.connect` ;
  toute la suite campagne passe avec.
- **I10** Verrou : deux `run` concurrents sur la même target ⇒ le second sort en 13 sans écrire.
- **I11** Pas d'escalade : `resume` avec `--enable-mutation` (absent de la config) ⇒ exit 2 ;
  csrf jamais câblé sans flag ; mutation **ou second-ordre** sans `before_hunt` ⇒ exit 2
  (v1.12.2) ; le feedback ne modifie aucun flag de la slice.
- **I12** Équivalence S1a : golden IDOR (chemins positif/négatif/non sondé) — requêtes provider
  + appends ledgers identiques avant/après ; cmdi/xss/sqli/csrf couverts par leurs tests EXISTANTS
  verts et inchangés. S1a-2 ajoute : slice sans `feedback` par défaut (`hunt_idor_one`, helper
  partagé) et `ValueError` sqli second-ordre non activé (`hunt_sqli_one`).
- **I13** Rapport : écrit uniquement sous `state/<t>/reports/`, seulement les `confirmed`
  approuvés au `before_report` ; le parseur n'a aucun sous-verbe `submit`/`send` ; aucun réseau.
  v1.12.3 : un finding `validated` + `independent` mais sans `evidence_ref` (ou verdict ≠
  CONFIRMED) est exclu du rapport (`is_confirmable` complet).
- **I14** Feedback sûr : facts contenant un canari (`Bearer eyJ…`, corps HTML, `diff`) ⇒ absent du
  feedback (whitelist + regex de valeur) ; longueur ≤ `FEEDBACK_MAX_CHARS`, ≤ 4 entrées.
  v1.12.2 : le `hint:` fixe est intact dans toute entrée (troncature par paires entières + `…`,
  test sur tous les couples (event, family)) ; scrub avant plafond, même pour un digest forgé.
- **I15** Une seule porte : `put(create=False)` d'un id inconnu ⇒ `KeyError` ; test d'architecture
  (AST) : `admission.py` est le SEUL module qui passe `create=True`. v1.12.2 : toute écriture du
  store sans verrou ⇒ `RuntimeError` ; `put(create=False)` périmé ou changeant l'identité ⇒
  `ValueError` ; checkpoint décidé non réécrivable, un seul `pending` par campagne ; admission avec
  un `approved_by` incohérent avec les gates ⇒ `ValueError` et aucune écriture. v1.12.3 : arête
  forgée (absente de `LEGAL_EDGES`), `attempts`/`feedback`/`finding_id` incohérents avec la
  ligne, rejeu périmé, ré-approbation ou retrait d'approbation ⇒ `ValueError` ; `save_meta` d'une
  config invalide ⇒ `ValueError`. v1.12.4 : (i) le test d'architecture parcourt TOUT `src/` et
  signale tout appel portant un `create=` dont la valeur n'est pas le littéral `False` (quel que
  soit l'appelé : `put`, alias, méthode liée…), tout `**kwargs` passé à un appel `put`, et toute
  clé de dict littérale `"create"` — seul `admission.py` (son unique `store.put(item,
  create=True)`) est admis, plus une liste blanche NOMINATIVE : `cli.py` `resolve_scope` /
  `_resolve_scope` (paramètre `create=` homonyme, sans rapport avec le store) ; toute nouvelle
  exception exige une version du PLAN ; (ii) `check_successor` : `max_attempts` modifié, `step`
  qui recule, `priority` changée dans une transition, première approbation hors
  `to_recon`/`to_hunt`/`to_validate` (v1.12.5) ⇒ `ValueError` ; rework 2 : ligne 1–5 sur un item non approuvé, ligne 6–8
  sans `prev.finding_id`, `reason` incohérente avec la ligne/l'épuisement ⇒ `ValueError` ;
  (iii) `transition()` ne peut produire une arête hors `LEGAL_EDGES` ; (iv) test d'architecture
  (AST, rework 2) : un appel `Transition(` n'apparaît que dans `campaign/transitions.py` et
  `campaign/admission.py` (création), et `Transition.from_record` n'est appelé que dans
  `campaign/model.py` — aucun autre module ne fabrique un `last` ; (v) v1.12.6 : première
  approbation non-`ck_…`, ou sans checkpoint `decided` de la même campagne listant l'item dans
  `approved_ids` ⇒ `ValueError` au `put` ; test AST : aucun `replace(` portant `approved_by=` ou
  `**kwargs` hors `campaign/transitions.py`.
- **I16** Avant chaque dispatch hunt/validate, `in_scope` est appelé (guard espion) ; guard
  différent dans `deps_for(p)` ⇒ `RuntimeError` au démarrage.
- **I17** Gate `after_recon` : un actif découvert IN-scope n'est pas reconnu sans approbation —
  `FakeRunner` de recon : zéro invocation pour lui, checkpoint `after_recon` ouvert,
  `EXIT_CHECKPOINT` ; après `reject`, il est `discarded` et jamais reconnu ; sans actif découvert,
  aucun checkpoint `after_recon` n'est ouvert.
- **I18** Défauts : `CampaignConfig().gates == DEFAULT_GATES == {after_recon, before_hunt,
  before_report}` et `campaign run` sans `--gates` les applique (lu dans `campaign.json`) ;
  `--gates none --enable-mutation` ⇒ exit 2 ; `--gates none --enable-second-order` ⇒ exit 2
  (v1.12.2) ; `--gates none` sans ces flags ⇒ accepté. Côté S1b-1 : `validate_config` lève pour
  chacun des deux flags sans `before_hunt` / avec un ensemble de gates vide (paramétré).
- **I19** (v1.12.3, S1b-2) Rejeu mutant approuvé : un item `to_validate` d'une verticale
  `mutating` (csrf, sqli second-ordre) avec `approved_by=None` n'est jamais dispatché — zéro appel
  provider validator, zéro requête HTTP — et apparaît dans le checkpoint `before_hunt` ; `decide`
  avec un approbateur autre que `ck_…` ⇒ `ValueError` ; draft d'un autre (endpoint, famille) jamais
  rattaché au lead.

### S1.14 Plan de tests (nouveaux fichiers ; les 512 existants inchangés)
cmdi/xss/sqli/csrf : aucune nouvelle fixture en S1a — leurs tests existants font foi. Toute fixture
supplémentaire future suit la règle « un fichier par famille » (roadmap).
| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_pipeline_item_equivalence.py` | S1a-1 | I12 : golden **IDOR seul** enregistré sur main avant refacto (hunt→validate, chemins positif / négatif / non sondé : requêtes provider + appends ledgers) ; absence de clé `feedback` dans la slice des requêtes IDOR enregistrées |
| `tests/test_pipeline_item_entry.py` | S1a-2 | slice sans `feedback` par défaut via `hunt_idor_one` (clé présente si feedback non vide, helper partagé) ; `ValueError` de `hunt_sqli_one` (setter sans `enable_second_order`, avant toute requête) |
| `tests/test_verticals.py` | S1a-3 | `build_verticals` = règles CLI actuelles (csrf/second-ordre gatés) ; `Lead.key`/`targets` ; alias `cli._*_config` intacts |
| `tests/test_campaign_transitions.py` | S1b-1 | table complète (chaque ligne légale + toutes les illégales générées ; `LEGAL_EDGES` = exactement les arêtes atteignables), épuisement (effets conservés), arguments inattendus ⇒ `IllegalTransition`, ligne 8 finding courant, I7, I8, `initial_lead_status` (import = `is_confirmable` complet), pureté (pas d'I/O) |
| `tests/test_campaign_store.py` | S1b-1 | fold last-wins, round-trip records, `campaign.json` atomique, `compact_ledger` sur `campaign.jsonl` préserve l'état, I10, écritures sans verrou ⇒ `RuntimeError`, mises à jour périmées / identité ⇒ `ValueError`, checkpoints (décidé final, un seul pending, immuables), `validate_config` (mutation et second-ordre) ; v1.12.3 : `put` contre `LEGAL_EDGES` (arêtes forgées, attempts/feedback/finding_id incohérents, rejeu périmé, ré-approbation), `save_meta` valide la config, `from_record` de config à clé inconnue, `max_attempts > 10`, invariants `WorkItem`/`Checkpoint` ; v1.12.4 : `check_successor` (pur, testé directement : `max_attempts` immuable, step monotone, priorité figée en transition, première approbation seulement sur to_recon/to_hunt/to_validate — v1.12.5), `source=""` invalide, `Transition.reason` vs événement, `Checkpoint` (ids uniques, decided ⇒ tout décidé, pending ⇒ aucune décision), `put_dropped` renvoie le record |
| `tests/test_campaign_admission.py` | S1b-1 | I1, I2, dédoublonnage (scope AVANT dédoublonnage, un doublon n'altère pas l'item existant), `CAP_ITEMS`, asset URL path-restreint non élargi, `approved_by` vs gates, cibles vides / `str` nue ⇒ `BAD_URL`, I15 ; v1.12.3 : hôte nu sous actif URL seul ⇒ dropped (admission ET `in_scope`), littéral IPv6 ⇒ `BAD_URL` (v1.12.4), `ValueError` de clé ⇒ `BAD_URL`, dropped dédoublonnés (le record existant est renvoyé), I15 AST élargi (v1.12.4) |
| `tests/test_campaign_feedback.py` | S1b-1 | dérivation déterministe (golden), I14, hint jamais tronqué (tous couples (event, family)), troncature par paires entières + `…`, whitelist §S1.2 ré-appliquée à un digest forgé (v1.12.3), golden csrf (préfixe non caviardé, scrub limité à la section k=v ; `push_feedback` préserve le préfixe) (v1.12.4) |
| `tests/test_campaign_engine.py` | S1b-2 | bout-en-bout sur `CampaignEnv` injecté (FakeRunner recon, provider scripté, `MockTransport`) : chaîne complète idor+cmdi, I3, I4, I5, I6, I16, I17, parcours par défaut à trois gates, réconciliation après crash simulé, surface en échec non fatale, I9 (fixture anti-socket) ; v1.12.2 : transmission de `item.feedback` jusqu'à la slice du hunter épinglée pour cmdi/xss/sqli/csrf (idor l'est déjà en S1a-2) — §S1.15 |
| `tests/test_campaign_checkpoints.py` | S1b-2 | `decide` (`--all/--only/--reject`, `#n`), checkpoint non pending, `requeue` hors scope refusé, `render_review` scrubbé ; v1.12.5 : checkpoint écrit avant les items, rejet d'un item déjà discarded = no-op, approbation d'un `to_validate` mutant, note scrubbée/plafonnée |
| `tests/test_campaign_report.py` | S1b-2 | golden md/json (`tests/golden/campaign_report.{md,json}`, v1.12.5), exclusion des non validés (`is_confirmable` complet), bandeau, `requested_ids`, verrou exigé, `out_dir` hors `state/<t>/reports` refusé, I13 |
| `tests/_campaign_fakes.py` | S1b-2 | (v1.12.5, module d'aide, pas de tests) faux providers/verticales/runner recon partagés par les tests campagne ; fixtures minimales et bénignes |
| `tests/test_cli_campaign.py` | S1b-3 | e2e hermétique via `main([...])` (recon FakeRunner → `after_recon` → `before_hunt` → `before_report` → rapport), codes de sortie 0/2/10/11/12/13, I11, I18, `status`/`review` sans modèle, pas de `submit` |

### S1.15 Suivis S1 / S1.5 / S2 / S2.5 (non bloquants ; liste consolidée v1.12.7, statut v1.18.2 ; I58/I73 soldé v1.20.5)
> **v1.19/v1.20** : le suivi « matrice I58 incomplète » (Suivis S2.5) est pris en charge par l'unité
> S4-0 (FIGÉE v1.20) (renforcement « rien écrit / rien soumis » : `approve`, `reject`, `requeue`,
> `discard`, `campaign report`, I73) ; il reste OUVERT jusqu'à la livraison de S4-0.
> **v1.24.4** : D.24a LIVRÉ (`67c75bf`, §S4.17.10) — D.24(a) et D.24(c) SOLDÉS ; suivis ouverts
> D.24(b), (d), (e), (f) ; prochaine unité :
> `fix(recon)` après le commit `docs(plan)`.
> **v1.23.2** : `Dockerfile` en Go 1.27.4 (`7b7f9cb`, D.21 SOLDÉ) ; nuclei hors ligne et isolé de la
> config de l'opérateur (`0043b5b`, D.20 SOLDÉ) ; suivis D.23–24 (httpx/subfinder/katana à isoler :
> unité suivante recommandée).
> **v1.23.1** : installation reproductible des outils de recon livrée (`96eea8d`) ; étapes
> manuelles nuclei, défaut ouvert `Dockerfile:13` (Go 1.23 < 1.26 requis) et lacunes de test du
> script : §S4.15.D.19–22.
> **v1.22.3** : deux résiduels ACCEPTÉS du journal par requête S4-6 (N1 sous-délimiteurs, N3
> double encodage) sont suivis en §S4.15.D.7–8 (journal local 0700, jamais notifié ni relu par
> un LLM). **v1.22.5** : S4-6 LIVRÉ (`e9aecda`) ; lacunes de test F7/F8, résiduels de forme
> d'URL de la 4e revue et mutant équivalent de `_path` : §S4.15.D.10–12.
> **v1.20.5** : ce suivi est **SOLDÉ** par S4-0 `909baff` (`tests/test_cli_nothing_written.py` :
> `approve`, `reject`, `requeue`, `discard`, `campaign report` sur `campaign.json` illisible ⇒
> exit 2, arborescence identique hors octets de `.campaign.lock`, zéro socket, rien hors
> `state/<t>/`, ni `state/.runner/` ni `state/<t>/KILL`).
> **v1.18.2** : les trois suivis pris en charge par S2.5 sont **SOLDÉS** (queue déchirée / record
> recollé du `TrajectoryLogger` : S2.5-1 867552a ; `SCOPE_REFUSED` après envois partiels : S2.5-2
> d0f8f33 ; `mv` pouvant écraser un `.bak` : S2.5-3 8bbca15). Restent OUVERTS : IPv6, `:443`/point
> final (clés d'ACTIF), hôte nu IP, O(n²) du store, repli `report` sans JSON, divergence sqli point
> masqué, invariants d'outcome (dont `confirmed + scope_refused` / `partial_refused`), alias
> `.bak.1`, queue déchirée sans fcntl, fixture `make_cw` dupliquée, libellé « model runtime »,
> `sent_count` non câblé dans `mcp/` et xbow (hyp. 106). Nouveaux suivis OUVERTS issus des revues
> S2.5 : section « Suivis S2.5 » ci-dessous.
> **v1.18** : trois suivis S2 OUVERTS sont pris en charge par l'incrément S2.5 FIGÉ v1.18 (marqués
> « OUVERT → S2.5-n ») ; ils restent ouverts jusqu'à la livraison de l'unité : queue déchirée /
> record recollé du `TrajectoryLogger` (→ S2.5-1), `SCOPE_REFUSED` après envois partiels
> (→ S2.5-2), `mv` pouvant écraser un `.bak` (→ S2.5-3). Un nouveau suivi OUVERT (résidu
> assumé de S2.5, hyp. 106) en fin de « Suivis S2 » ; le résidu « réparation au premier append
> seulement » est CLOS dans v1.18 même (réparation avant chaque append, hyp. 102).
> **v1.15.1** : les trois suivis pris en charge par S2 sont **SOLDÉS** (`card_id` à travers les
> reprises : S2-3 9a6fed6 ; plafond `--max-steps` : S2-5 9526a8d ; `STEP_BUDGET` mal étiqueté sur
> un run tout refusé : S2-6 f2049a5). Restent OUVERTS : IPv6, `:443`/point final (clés d'ACTIF),
> hôte nu IP, O(n²) du store, repli `report` sans JSON, divergence sqli point masqué, invariants
> d'outcome, alias `.bak.1`, queue déchirée sans fcntl. Nouveaux suivis OUVERTS issus des revues
> S2 : section « Suivis S2 » ci-dessous.
> **v1.15** : trois suivis OUVERTS sont pris en charge par le contrat S2 FIGÉ v1.15 (marqués
> « OUVERT → S2-n ») ; ils restent ouverts jusqu'à la livraison de l'unité.
> **v1.13.1** : les six suivis pris en charge par S1.5 sont **SOLDÉS** (hash du commit indiqué).
> Restent OUVERTS : support IPv6, écart `:443` et point final d'hôte (clés d'ACTIF), hôte nu IP,
> coût O(n²) du store, `meta.card_id` multi-modèles, repli de `report` sans JSON. Nouveaux suivis
> OUVERTS issus des revues S1.5 : section « Suivis S1.5 » ci-dessous.

**Tests / couverture**
- **SOLDÉ (S1.5-4a..d : f245bcc, 9328514, 8863ae0, e257108)** — **Équivalence par famille faible** (note reviewer S1a-2) : pour cmdi/xss/sqli/csrf, 11/22
  mutants ont survécu ; l'équivalence S1a a été prouvée par comparaison instruction par
  instruction, pas par les tests. Suivi : renforcer les tests par famille (règle « un fichier par
  famille », fixtures minimales et bénignes), sans fixture multi-familles concentrée.
- **SOLDÉ (S1.5-4a..d : f245bcc..e257108)** — **`_point` last-wins** épinglé pour **cmdi seulement** : à épingler
  pour xss/sqli/csrf (§S1.5.4 point 4 ; cmdi ré-épinglé par S1.5-4a).
- ~~**Transmission du feedback** épinglée pour idor seulement~~ — **SOLDÉ (S1b-2)** :
  `test_campaign_engine.py` épingle la transmission par les verticales réelles cmdi/xss/sqli/csrf.

**Admission / clés**
- **OUVERT** — **Support IPv6** (v1.12.4) : les candidats à littéral IPv6 (URL `http://[::1]:8080/` ou hôte
  nu) sont droppés `BAD_URL` (la clé normalisée ne redonne pas le même `host:port`). Suivi :
  normalisation IPv6 aller-retour (crochets, forme compressée canonique) dans la clé ET dans
  `detect_scope_asset`, puis tests d'admission/`in_scope` IPv6.
- **OUVERT** — **Écart de clé `:443`** (§S1.8, clé d'ACTIF ; la clé de LEAD v2 normalise déjà le
  port par défaut, §S1.5.2) : un actif `scope.json` avec port par défaut explicite et une
  origine recon sans port ne se dédoublonnent pas (doublon inoffensif, les deux contrôlés en
  scope). Suivi : normaliser le port par défaut dans la clé des deux côtés.
- **OUVERT** — **Point final d'hôte** (clé d'ACTIF ; la clé de LEAD v2 retire déjà le point
  final) : `x.example.` et `x.example` ne se dédoublonnent pas par clé (même
  nature d'écart que `:443`, doublon inoffensif, les deux contrôlés en scope).
- **SOLDÉ (S1.5-2 : 8b472fa)** (§S1.5.2 : clé v2 à origine, version gelée par campagne, campagnes
  existantes gardées en v1) — **`Lead.key` sans hôte** (`<family>:<METHOD>:<path>:<param>`) : un lead de même chemin sur un
  AUTRE hôte in-scope est `DUPLICATE` et n'est jamais chassé. Suivi : ajouter l'hôte à la clé
  (change §S1.3 ⇒ nouvelle version du PLAN + migration des clés existantes).
- **OUVERT** — **Hôte nu IP découvert** : `asset_allows_host` renvoie `False` pour `IP`/`CIDR`, donc la règle
  v1.12.3 (§S1.8) droppe toujours un hôte nu IP, même couvert par un actif IP/CIDR (fail closed) ;
  à revoir si des programmes à scope IP apparaissent.

**Persistance**
- **OUVERT** — **Coût du store** : `put` re-folde tout `campaign.jsonl` à chaque écriture (O(n²) sur la vie
  d'une campagne) ; acceptable sous `max_items ≤ 500`, à remplacer par un index en mémoire
  invalidé à l'append.
- **SOLDÉ (S1.5-1 : 55da7a4)** (§S1.5.1 : `atomic_write_text` + `fsync_dir`, étendu à `surface.json`,
  rapports, `compact_ledger` ; fsync par append) — **Pas de fsync du répertoire** après
  `os.replace` dans `save_meta` : la durabilité du renommage
  n'est pas garantie après une coupure d'alimentation ; ajouter un fsync du dossier parent.
- **SOLDÉ (S1.5-1 : 55da7a4)** (§S1.5.1, I20–I23, acceptation `campaign resume`) — **Ledger mémoire
  déchiré** (v1.12.6) : une dernière ligne incomplète dans `findings.jsonl`,
  `hypotheses.jsonl` ou `endpoints.jsonl` (kill -9 pendant un append de `Memory`) fait toujours
  lever `Memory` au chargement. Préexistant (hors S1), mais la campagne en dépend désormais à la
  réconciliation (§S1.9 étape 1) : un crash au mauvais moment bloque le `resume`. Suivi : même
  tolérance que le store campagne (queue ignorée, réparée sous verrou), dans `memory/ledger.py`.
- ~~**Ligne finale déchirée** (store campagne)~~ — **SOLDÉ v1.12.5** : tolérance dans le store
  (§S1.5), testée.

**Moteur / CLI (v1.12.7)**
- **SOLDÉ (S1.5-3 : 9c5b72c)** (§S1.5.3) — **`CampaignConfig.max_steps` enregistré mais non consommé** : gelé dans `campaign.json` et
  comparé au `resume`, mais aucune signature `Vertical.hunt/validate` ni `*_one` ne prend de
  budget de pas (les tâches agents gardent leur défaut). Suivi : ajouter un paramètre de budget
  aux signatures §S1.2/§S1.3 (nouvelle version du PLAN, golden S1a à préserver).
- **SOLDÉ (S2-3 : 9a6fed6)** (§S2.5 : routing gelé dans `meta.routing`, changement seulement par
  `--reroute`, historique `state/<t>/campaign_cards.jsonl` — une `CardUse` par exécution avec les
  `run_id` de trajectoire par card) — **`meta.card_id` après un `resume` multi-modèles** : reste la card d'origine alors que des
  items ont pu être traités par une autre card (la provenance réelle est dans le `model_id` de
  chaque finding). Suivi : historique des cards par run (ex. `meta.cards` ou journal), à trancher
  avec le routing S2.
- **OUVERT** — **Repli de `report` sans JSON** : si le `.json` d'un rapport listé dans `meta.reports` manque
  (supprimé à la main), les `requested_ids` de ce rapport sont perdus — la détection « déjà
  couvert » et donc le choix « écrire la sélection approuvée / ré-écrire le dernier » se fondent
  sur des données incomplètes. Suivi : traiter un JSON manquant explicitement (avertissement +
  règle déterministe, test dédié).

**Suivis S1.5 (v1.13.1, issus des revues S1.5-1..4 ; tous OUVERTS, non bloquants)**
- **OUVERT** — **Divergence sqli « point ordinaire masqué »** (S1.5-4c) : pour deux points de même
  clé `(path, param)` `[ordinaire, à setter]` sans `enable_second_order`, `build_verticals` retire
  les points à setter AVANT le last-wins (le point ordinaire survit : lead + chasse en campagne)
  alors que `run_hunt_sqli` applique le last-wins sur la liste NON filtrée (le point à setter
  gagne puis est sauté : rien n'est chassé). Comportement actuel **épinglé tel quel** par
  `tests/test_equiv_sqli.py` (`test_hunt_last_wins_over_unfiltered_points`,
  `test_vertical_vs_run_hunt_on_shadowed_plain_point`). Suivi : choisir UNE règle (filtrer puis
  last-wins, ou config ambiguë refusée au parsing), nouvelle version du PLAN, puis mettre à jour
  ces deux tests explicitement (exception nominative). Inoffensif côté scope (sous-chasse CLI).
- **SOLDÉ (S2-6 : f2049a5)** (§S2.7, §S2.11 : `StepResult.outcome`, `scope_refused`, raisons
  `SCOPE_REFUSED`/`EXHAUSTED_SCOPE_REFUSED`, hint `HUNT_UNPROBED` ; reste le cas des envois
  partiels, suivi S2 ci-dessous) — **`STEP_BUDGET` peut mal étiqueter un run dont toutes les probes sont refusées par
  le scope** (raffinement) : la détection §S1.5.3 (pas de facts, budget consommé, dernier pas non
  `done`) ne distingue pas « le modèle n'a jamais appelé la probe » de « chaque appel a été refusé
  par `scope_guard` » ; la consigne `CAUSE_HINTS["STEP_BUDGET"]` (« call the probe tool in your
  first step ») est alors trompeuse. Aucun effet de sûreté (refus maintenu, item → `needs_human`
  à l'épuisement). Suivi : cause distincte (p. ex. refus de scope observé dans les `StepResult`)
  ou pas de consigne dans ce cas.
- **OUVERT** — **Invariants `HuntOutcome`/`ValidateOutcome` renforçables** : `__post_init__`
  vérifie seulement `step_budget_exhausted ⇒ non sondé` (`HuntOutcome` : + `hypothesis`/`finding`
  `None`), depuis S2-6 `scope_refused ⇒ non sondé et non épuisé`, et depuis S2.5-2
  `partial_refused ⇒ non sondé, non épuisé, non scope_refused`. Non vérifiés : `positive ⇒
  not step_budget_exhausted` (`HuntOutcome(positive=True, step_budget_exhausted=True,
  probed=False, …)` est accepté), `confirmed ⇒ probed` (`ValidateOutcome`), `confirmed ⇒ not
  scope_refused` (`ValidateOutcome(confirmed=True, scope_refused=True, probed=False)` est
  accepté) et, de même, `confirmed ⇒ not partial_refused` (v1.18.2). Suivi : ajouter ces
  contrôles (`ValueError`) + tests, sans changer les valeurs produites par les `*_one`.
- **SOLDÉ (S2-5 : 9526a8d)** (§S2.7, §S2.11 : `MAX_STEPS_CAP = 20`, `RuntimeAgent.make_task`
  point d'étranglement unique, `validate_config`/`_step_budget`/`hunt --max-steps`) — **Pas de
  plafond supérieur à `--max-steps`** : `validate_config` et
  `_step_budget` exigent un `int ≥ 1` (bool refusé) mais, contrairement à `max_attempts`
  (`MAX_ATTEMPTS_CAP`), aucune borne haute (coût provider par sous-tâche non borné par la config ;
  le contexte reste borné par `budget.py`). Suivi : `MAX_STEPS_CAP` documenté dans
  `validate_config`, refus explicite au-delà, à trancher avec S4 (plafonds persistés).
- **OUVERT** — **`compact_ledger` : `.bak.1` peut ALIASER le fichier vif** : si `os.link(path,
  .bak.1)` réussit puis `atomic_write_text` échoue avant/pendant `os.replace`, `.bak.1` reste un
  lien dur vers le MÊME inode que le vif ; les appends suivants modifient donc aussi la
  « sauvegarde ». Aucune perte de données (le vif est intact, I22), mais la sauvegarde n'est plus
  un instantané. Suivi : sur échec après `os.link`, retirer `.bak.1` (ou le remplacer par une
  copie) ; test par `os.replace` qui lève.
- **OUVERT** — **Plateformes sans fcntl : queue déchirée recollée par l'append suivant** : sans
  verrou, aucune réparation (choix FIGÉ §S1.5.1) ; l'append suivant écrit derrière le fragment ⇒
  une ligne invalide terminée par `\n` ⇒ la lecture suivante lève `ValueError` (fail loud, aucune
  résurrection ni perte silencieuse, mais le nouveau record est inutilisable et le ledger exige
  une réparation manuelle). Hors cible (POSIX seul supporté) ; à documenter si Windows devient
  une cible.

**Suivis S2 (v1.15.1, issus des revues S2-0..6 ; non bloquants ; statut par entrée, v1.18.2)**
- **SOLDÉ (S2.5-2 : d0f8f33)** (§H.2, §H.8 : `HttpClient.sent_count`, outcome `partial_refused`,
  raisons `PARTIAL_REFUSED`/`EXHAUSTED_PARTIAL_REFUSED`, hint `CAUSE_HINTS["PARTIAL_REFUSED"]` ;
  résidu `mcp/`/xbow : suivi hyp. 106 ci-dessous) — **`SCOPE_REFUSED` après des envois partiels** : un outil multi-requêtes (p. ex.
  `idor_probe`) refusé EN COURS d'appel (rate-limit atteint après quelques requêtes) donne
  `outcome="scope_denied"` alors que des requêtes sont parties ; l'item est étiqueté
  `SCOPE_REFUSED` et le hint `HUNT_UNPROBED` dit « no request was sent ». Aucun effet de sûreté
  (le refus tient, le guard a compté chaque requête). Suivi : distinguer « refusé avant tout
  envoi » de « refusé après N envois » (compteur d'envois dans le résultat d'outil ou issue
  dédiée), nouvelle version du PLAN.
- **SOLDÉ (S2.5-1 : 867552a)** (§H.1, §H.8 : `flock` du fichier de trajectoires lui-même par
  append, descripteur non tamponné, contrôle d'identité, `repair_tail` avant chaque append,
  fsync ; aucun nouveau fichier) — **Le `TrajectoryLogger` ne répare pas une queue déchirée avant d'appender (record recollé au fragment)** : il
  ouvre `trajectories.jsonl` en `"a"` sans `durable.repair_tail` ; après un kill -9 au milieu d'un
  record, le record suivant est recollé au fragment ⇒ une ligne malformée, que `status --tokens`
  compte malformée et n'additionne pas (sous-comptage), et que l'export Training ignore. Suivi :
  passer le logger par la réparation de queue de `memory/durable.py` (verrou par dossier).
- **SOLDÉ (S2.5-3 : 8bbca15)** (§H.3, §H.8 : premier nom libre `.bak`, `.bak.1` … `.bak.99`,
  puis horodaté UTC, sinon ligne générique ; `lexists`) — **Le remède `mv <meta> <meta>.bak` peut écraser une sauvegarde existante** : la
  commande affichée ne protège pas un `.bak` antérieur. Suivi : suffixe horodaté ou `mv -n`
  (portabilité à vérifier), ou détection d'un `.bak` existant dans le message.
- **OUVERT** — **Fixture dupliquée** : `tests/_campaign_routing_fixtures.make_cw` reconstruit le
  même monde que la fixture `cw` de `tests/test_campaign_routing.py` (copie, pour ne pas modifier
  un fichier revu). Suivi : faire de `test_campaign_routing.cw` un emballage de `make_cw`
  (exception nominative, comportement identique).
- **OUVERT** — **Libellé « model runtime » trop étroit** : `_BUILD_ERRORS` attrape `ValueError`/
  `OSError` de TOUTE la construction, y compris `_shared_runtime` (scope guard, `Memory` à ligne
  corrompue, `accounts.json`) ; le message reste « cannot build the model runtime » alors que la
  cause n'est pas la card. Exit 2 correct, rien écrit. Suivi : libellé distinct pour la partie
  partagée (scope/mémoire) vs liée à la card.
- ~~**Session longue après la mort d'un autre écrivain** (résidu d'une réparation au premier append
  seulement)~~ — **CLOS dans v1.18 (hyp. 102)** : la réparation a lieu avant CHAQUE append, sous
  le verrou déjà tenu ; plus de record recollé au fragment d'un autre processus.
- **OUVERT (v1.18, hyp. 106)** — **`sent_count` non câblé dans `mcp/runtime.py` ni
  `eval/xbow_solver.py`** : leurs refus après envois restent `scope_denied` dans les trajectoires
  (label d'export identique, hyp. 108). Suivi : passer `sent_count` quand `mcp/` sera rouvert.

**Suivis S2.5 (v1.18.2, issus des revues S2.5-1..3 ; tous OUVERTS, non bloquants)**
- **OUVERT** — **Règle AST d'égression (I53) contournable** : la règle §H.8 ne voit que les
  appels `httpx.<egress>(…)` directs, les imports `from httpx import …`/aliasés et les usages de
  `self._client` DANS `tools/http.py`. Échappent encore : `self._http._client.request(…)` (ou
  tout `<x>._client` hors `tools/http.py`), une référence `httpx.Client` stockée puis appelée
  (`factory = httpx.Client` ; `factory()`), `getattr(httpx, "…")`, et un transport appelé
  directement (`httpx.HTTPTransport().handle_request(…)`). Aucun code actuel ne le fait (revue).
  Suivi (durcissement ultérieur, test seul) : signaler tout ACCÈS d'attribut
  `httpx.<egress|transport>` (pas seulement l'appel ; `HTTPTransport`, `AsyncHTTPTransport`,
  `BaseTransport`… inclus), tout `getattr(httpx, …)`, et tout accès `._client` hors
  `tools/http.py`.
- **OUVERT** — **Remède inutilisable avec un dossier d'état RELATIF commençant par `-`** : le
  chemin affiché est `str(store.meta_path)` quoté `shlex` (racine = `BUGHUNTER_STATE_DIR`, défaut
  `state`, relative possible) ; `-` étant un caractère sûr, un chemin `-x/t/campaign.json` n'est
  pas quoté et `mv` le lit comme des OPTIONS ⇒ la commande
  échoue (échec sûr : rien n'est déplacé ni écrasé). Suivi : afficher `Path.absolute()` ou
  préfixer `./` un chemin relatif (la ligne `.bak` de S2-5 change alors pour ces chemins ⇒
  nouvelle version du PLAN + exception nominative éventuelle).
- **SOLDÉ (v1.20.5, S4-0 `909baff`, I73)** — *(ex-« OUVERT → S4-0 »)* **Matrice « n'écrit rien » de I58 incomplète** : `test_cli_writes_nothing_and_exits_2`
  couvre `status`, `status --json`, `review`, `run`, `resume` ; les commandes de décision
  verrouillées (`approve`, `reject`, et de même `requeue`, `discard`, `campaign report` — il
  n'existe pas de sous-commande `abandon`) affichent le même remède via `_load_campaign`
  mais ne sont pas dans la matrice. Suivi : les ajouter (même exclusion des octets de
  `.campaign.lock`, qu'elles réécrivent aussi sous verrou).
- **OUVERT** — **`run`/`resume` créent `.campaign.lock` s'il manque avant de lire un meta
  illisible** : `store.lock()` ouvre `.campaign.lock` en `"a+"` (création) puis y écrit le
  diagnostic AVANT `_load_campaign` ; sur un dossier sans verrou préalable, un `campaign.json`
  illisible laisse donc un nouveau fichier (inoffensif, exit 2 inchangé ; la matrice I58
  pré-crée le verrou). Suivi : lire/valider le meta avant de poser le diagnostic, ou documenter
  l'exception (comportement S1b, nouvelle version du PLAN).

---

## Questions S1 — TRANCHÉES (v1.12, 2026-11-30)

1. **Premier incrément** → **S1a PUIS S1b dans cet incrément** ; S1a en commits séparés
   (S1a-1/2/3), revus et verts seuls ; S1b (S1b-1/2/3) par-dessus. *(décision utilisateur)*
2. **Routing par phase** → **S2, plus tard** ; S1 ne fournit que le hook `deps_for(phase)`.
   *(décision utilisateur)*
3. **Burp** → **S3, plus tard** ; roadmap S3a/S3b conservée telle quelle (transport à trancher à
   l'ouverture de S3). *(décision utilisateur)*
4. **Checkpoints** → **les trois gates actifs par défaut** (`after_recon`, `before_hunt`,
   `before_report`), `after_recon` pour toute scope *(décision utilisateur)* ; approbation **par
   item** avec `--all|--only|--reject` explicite ; `--gates none` seulement sans mutation ni
   second-ordre (v1.12.2)
   *(défauts adoptés, hyp. 28–29)*.
5. **Bornes** → `max_attempts=2`, `max_iterations=200`, `max_items=500` ; négatif propre re-chassé
   **une** fois *(défauts adoptés, hyp. 27)*.
6. **Git** → **commits directs sur `main`**, un commit conventionnel par unité cohérente, jamais de
   force-push ; l'utilisateur commite. *(décision utilisateur)*
7. **MCP `campaign_status`** → **différé** (roadmap, hors S1) *(défaut adopté, hyp. 30)*.

---

## Incrément S1.5 — durcissement (FIGÉ v1.13, 2026-11-30)

> **Statut : FIGÉ (v1.13, 2026-11-30), LIVRÉ (v1.13.1)** — S1.5-1 55da7a4, S1.5-2 8b472fa,
> S1.5-3 9c5b72c, S1.5-4a..d f245bcc/9328514/8863ae0/e257108 ; la dérive d'implémentation
> acceptée est enregistrée en §S1.5.8 (elle prévaut sur le texte v1.13 là où ils diffèrent).
> Items validés par l'utilisateur
> (intégrité des ledgers « append + réparation », hôte dans `Lead.key`, `--max-steps` appliqué
> aux sous-tâches de campagne avec raison d'item dédiée `STEP_BUDGET`, tests d'équivalence par
> famille). S2/S3/S4 restent PROPOSÉS, intouchés. Base : main `bbdfbc7` (S1 complet, 1151 tests).
> Tout ce qui n'est pas modifié ci-dessous dans §S1.2–§S1.14 reste en vigueur tel quel ; les
> renvois « §S1.x » désignent l'Incrément S1. Ordre : `docs(plan)` (ce PLAN, seul) → S1.5-1 →
> S1.5-2 → S1.5-3 → S1.5-4a → 4b → 4c → 4d ; une unité ne commence qu'après le PASS reviewer de
> la précédente ; chacune verte seule (`./scripts/check.sh`), commit direct sur `main`.

### S1.5.0 Règles communes
- **Aucun test existant modifié**, sauf les exceptions NOMINATIVES listées par unité (ajout d'un
  paramètre de signature dans les fausses verticales des tests campagne — aucun `assert` touché).
- **Golden S1a IDOR** (`tests/test_pipeline_item_equivalence.py`) vert SANS régénération à chaque
  unité : les chemins CLI historiques (`hunt`/`validate`/`run_hunt*`/`run_validate*`) ne passent
  ni `max_steps` ni version de clé, donc leurs requêtes provider et appends ledgers sont inchangés.
- Schémas §7 (`endpoints`/`hypotheses`/`findings.jsonl`) **inchangés** (aucun champ ajouté) ;
  `campaign.json` gagne UN champ (`lead_key_version`, §S1.5.2) ; `campaign.jsonl` gagne deux
  valeurs de `last.reason` (§S1.5.3). Aucun nouvel outil, aucun payload, aucun code de sortie.
- Fixtures minimales et bénignes ; un fichier par famille (règle v1.12.1) ; I9 (anti-socket)
  s'applique à tout nouveau test campagne.

### S1.5.1 Intégrité des ledgers & reprise après crash (unité S1.5-1)
Décision utilisateur : **append + réparation** (et non temp+rename par append). Le contrat de
queue déchirée de §S1.5 (v1.12.5/v1.12.6) devient une règle UNIQUE partagée par les ledgers
mémoire et le store campagne, implémentée UNE fois :

```python
# memory/durable.py (NOUVEAU, S1.5-1) — seule implémentation des règles de queue déchirée et
# d'écriture durable ; memory/ledger.py, memory/rotation.py, campaign/store.py,
# campaign/report.py et orchestrator/pipeline.py (surface.json) l'utilisent.
RepairResult = Literal["clean", "truncated", "terminated"]

def torn_tail(data: bytes) -> bool: ...
    # = store._torn (v1.12.5) DÉPLACÉ tel quel : vrai ssi les octets après le dernier "\n" sont
    # non blancs ET ne décodent pas (UTF-8 + JSON) en UN objet JSON
def read_jsonl(path: Path) -> list[dict[str, Any]]: ...
    # UNE lecture des octets (v1.12.6) ; fichier absent => [] ; dernière ligne déchirée
    # (torn_tail) IGNORÉE ; queue complète sans "\n" LUE ; ligne vide ignorée ; toute autre ligne
    # non décodable / non-JSON / non-objet => ValueError (corruption au milieu = fail loud)
def repair_tail(path: Path) -> RepairResult: ...
    # À APPELER SOUS LE VERROU DES ÉCRIVAINS du fichier. Lit SEULEMENT la queue (dernier octet ;
    # si ≠ "\n", recul par blocs jusqu'au "\n" précédent — jamais tout le fichier) :
    # "clean" (vide, absent ou finit par "\n") ; "truncated" (queue déchirée : tronquée à
    # l'octet suivant le dernier "\n" — jamais acquittée à son écrivain) ; "terminated" (queue
    # = objet JSON complet sans "\n" : UN octet "\n" ajouté). N'écrit JAMAIS d'autre octet.
def append_jsonl(path: Path, record: Mapping[str, Any], *, repair: bool) -> RepairResult: ...
    # Sous le verrou de l'appelant : repair_tail si repair (sinon "clean" sans lecture) ; puis
    # json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n" en UN write, flush, os.fsync
    # du fichier ; si l'append a CRÉÉ le fichier, fsync_dir(parent) une fois.
def atomic_write_text(path: Path, text: str) -> None: ...
    # tmp ".<name>.tmp" dans le MÊME dossier, write, flush, os.fsync(tmp), os.replace(tmp, path),
    # fsync_dir(parent) ; tmp supprimé si une étape échoue (le fichier vif reste l'ancien)
def fsync_dir(path: Path) -> None: ...
    # os.open(dossier, O_RDONLY) + os.fsync + close ; OSError EINVAL/ENOTSUP (FS sans fsync de
    # dossier) ignorée et rien d'autre (best effort documenté) ; toute autre OSError propagée
def ledger_lock(target_dir: Path) -> AbstractContextManager[bool]: ...
    # flock(LOCK_EX) BLOQUANT sur <target_dir>/.ledger.lock, tenu le temps d'UN append (+
    # compaction déclenchée) ; yield True. Plateforme sans fcntl : yield False (aucun verrou).
    # NON ré-entrant : jamais imbriqué (un second flock dans le même processus bloquerait).
```

Règles FIGÉES :
- **`Memory`** (§7, `memory/ledger.py`) — signatures publiques INCHANGÉES. `_read` ⇒
  `read_jsonl` (tolérance identique au store). `_append` ⇒ `with ledger_lock(self._dir) as held:
  append_jsonl(path, record, repair=held)` puis, TOUJOURS sous ce même verrou, la compaction
  par taille éventuelle. Sans fcntl : pas de réparation (on ne tronque jamais sans verrou : un
  écrivain concurrent pourrait être au milieu de sa ligne) — comportement d'écriture actuel,
  lecture tolérante quand même. `Memory.compact()` prend `ledger_lock` par ledger. Réparation
  ≠ "clean" ⇒ `logging.getLogger("bughunter.memory").warning` (nom du ledger + résultat,
  jamais de contenu). Verrou choisi : **`.ledger.lock` dédié par dossier cible** (pas le verrou
  campagne) — `Memory` ne dépend pas de `campaign/`, les commandes autonomes (`recon`, `hunt`,
  `validate`, `surface`, MCP) le prennent aussi, et un `campaign run` concurrent d'un `hunt` sur
  la même target sérialise ses appends au lieu de les entrelacer. Jamais tenu en acquérant
  `.campaign.lock` (ordre : campagne ⊃ ledger, jamais l'inverse) ⇒ pas d'interblocage.
- **`CampaignStore`** (§S1.5) — `_append` ⇒ `append_jsonl(path, record, repair=True)` sous
  `.campaign.lock` (déjà exigé) : comportement v1.12.5 inchangé + **fsync par append**.
  `_read_jsonl`/`_torn`/`_torn_tail`/`_repair_tail` deviennent des alias ou disparaissent au
  profit de `durable` (privés : libres). `save_meta` ⇒ `atomic_write_text` (ajoute le fsync du
  dossier). `check_successor` reste appelé avant TOUT append de mise à jour : la réparation ne
  fait que tronquer/terminer une queue, elle ne réécrit ni ne rejoue jamais un record ; un record
  périmé ou forgé reste refusé (§S1.5(b)).
- **Mémoire, anti-résurrection** : la réparation n'écrit aucun record ; `add_finding` garde
  `NoEvidence` ; le fold last-wins des lecteurs est inchangé ; un draft déchiré n'existe pas
  (ignoré à la lecture, tronqué à l'append suivant) ⇒ la réconciliation §S1.9 étape 1 ne peut
  jamais en faire un `HUNT_POSITIVE` ; l'item reste `to_hunt` et est re-chassé.
- **Ordre de durabilité** : chaque append mémoire est fsyncé AVANT que le moteur n'écrive la
  transition qui le référence (`HUNT_POSITIVE` ⇒ draft déjà durable) — la réconciliation reste
  correcte après une coupure d'alimentation, pas seulement après un kill -9.
- **Réécritures de fichiers entiers** = `atomic_write_text` (tmp + fsync + `os.replace` + fsync
  du dossier parent) : `campaign.json` (`save_meta`), `surface.json` (`run_surface` — contenu
  octet pour octet identique), rapports `.md`/`.json` (`write_report`), et `compact_ledger`.
- **`compact_ledger`** (`memory/rotation.py`, signature inchangée) : lecture `read_jsonl` (une
  queue déchirée — jamais acquittée — n'est pas recopiée) ; no-op si rien n'est superseded ;
  sinon rotation des `.bak.N` existants, puis sauvegarde du fichier vif par **`os.link(path,
  .bak.1)`** (repli : copie + fsync) — le fichier vif n'est **plus jamais renommé**, puis
  `atomic_write_text` du fold. Invariant : à tout instant `path` existe et contient soit
  l'ancien, soit le nouvel état complet (l'ancien `rename` laissait une fenêtre sans fichier vif
  = ledger lu vide). Appelant responsable du verrou (Memory : `ledger_lock` ; aucun code ne
  compacte `campaign.jsonl` aujourd'hui — s'il le fait, sous `.campaign.lock`).
- **Moteur** (§S1.9, précondition 0) : la note « queue déchirée ignorée » couvre aussi
  `endpoints/hypotheses/findings.jsonl` (détection en lecture seule, logger
  `bughunter.campaign.engine`). Une ligne corrompue AU MILIEU d'un ledger lève `ValueError`
  (fail loud, propagée comme aujourd'hui) — jamais « réparée ».
- Hors périmètre : `trajectories.jsonl` (non lu par la reprise ; inchangé), `scope.json`.
  **(v1.18.1)** `trajectories.jsonl` passe par `repair_tail` sous `flock` du fichier lui-même :
  §H.1 (S2.5-1).

### S1.5.2 `Lead.key` inclut l'hôte — format gelé PAR CAMPAGNE (unité S1.5-2)
```python
# orchestrator/verticals.py (S1.5-2)
LeadKeyVersion = Literal[1, 2]
LEAD_KEY_VERSIONS: tuple[LeadKeyVersion, ...] = (1, 2)
CURRENT_LEAD_KEY_VERSION: LeadKeyVersion = 2          # toute NOUVELLE campagne

def lead_origin(url: str) -> str: ...
    # "scheme://host[:port]" canonique, JAMAIS d'exception : urlsplit(url) ; scheme (minuscule)
    # ∈ {http, https} sinon "-" ; hostname (minuscule) non vide sinon "-" ; UN point final retiré ;
    # hôte contenant ":" (IPv6) => entre crochets ; parts.port (ValueError => "-") ; port None
    # ou par défaut du scheme (80/http, 443/https) => omis, sinon ":<port>"
def lead_key(family: Family, ep: Endpoint, param: str, *, version: LeadKeyVersion) -> str: ...
    # v1 : f"{family}:{ep.method}:{ep.path}:{param}"                    (octet pour octet = S1)
    # v2 : f"{family}:{ep.method.upper()}:{lead_origin(ep.url)}{ep.path}:{param}"
    # ex. v2 : "idor:GET:https://app.example/rest/basket/{id}:id",
    #          "cmdi:POST:http://10.0.0.5:8080/c:p"
    # version ∉ LEAD_KEY_VERSIONS => ValueError

class Vertical(Protocol):            # §S1.3 — seule la signature de leads change
    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]: ...
```
- **Lieu du calcul** : `Lead.key` est calculé UNIQUEMENT par `lead_key(...)` dans
  `Vertical.leads` (le `_lead_key` privé actuel devient `lead_key(..., version=1)`) ; le param
  est celui d'aujourd'hui par famille (cmdi/xss/sqli : `point.param` ; idor/csrf :
  `_endpoint_param(ep)`). `key_version=1` par défaut ⇒ `tests/test_verticals*.py` inchangés.
- **Forme d'hôte = origine** `scheme://host[:port]`, la MÊME forme que la clé d'actif recon
  (§S1.8 : minuscules, port par défaut retiré) + point final retiré. Le scheme est inclus (au-delà
  de `host[:port]`) : sans lui `http://x/p` et `https://x/p` (ports par défaut tous deux omis)
  collisionneraient en `DUPLICATE` — exactement la classe de bug corrigée ici.
- **Gel par campagne** : `CampaignMeta.lead_key_version: LeadKeyVersion = 1` (§S1.4, dernier
  champ). `to_record` l'écrit toujours ; `from_record` : clé absente ⇒ **1** (tout
  `campaign.json` antérieur) ; présente ⇒ `int` non-bool ∈ `LEAD_KEY_VERSIONS`, sinon
  `ValueError`. `new_campaign` (signature inchangée) pose `CURRENT_LEAD_KEY_VERSION` (2).
  `save_meta` le préserve (toujours via `replace`) ; aucun chemin ne le modifie ensuite (`resume`,
  `--extend`, `decide`…). Ce n'est PAS un champ de `CampaignConfig` (pas un flag utilisateur ;
  la logique de dérive `resume` §S1.12 reste intacte).
- **Source unique = la meta** : le moteur appelle `vertical.leads(memory,
  key_version=meta.lead_key_version)` partout (`seed_leads`, `lead_for`) ; `checkpoints._lead_for`
  (dans `requeue`) passe `meta.lead_key_version` ; la CLI ne choisit rien. Une campagne v1
  reprise ne voit donc QUE des clés v1 : jamais de mélange, ses items existants restent liés
  (pas de `WITHDRAWN/CONFIG_REMOVED` parasite). Pas de réécriture des items existants (`key` est
  un champ d'identité immuable, §S1.5(b)) ; passer en v2 = `campaign run --new`.
- **Admission / dédoublonnage** (§S1.8) : code inchangé — scope AVANT dédoublonnage, puis
  dédoublonnage par `lead.key` (= `WorkItem.key`) DANS la campagne, puis `max_items`. Comme toutes
  les clés d'une campagne ont la même version, deux endpoints de même chemin sur deux hôtes
  in-scope donnent deux clés v2 distinctes ⇒ deux items `ALLOW`, tous deux chassés. Un lead à
  origine non construisible (`"-"`) a des cibles non couvertes ⇒ droppé AVANT tout
  dédoublonnage (aucune collision masquante). `in_scope` compare toujours `lead.key == item.key`.
- **Affichage** : `campaign status` texte ajoute `lead_keys=v<n>` sur la ligne de config ;
  `status --json` ajoute la clé `"lead_key_version"` (ajout de clé, aucune clé existante
  modifiée).
- Collision théorique résiduelle (identique à v1) : chemin contenant `:` ambigu avec le param —
  inoffensive (`DUPLICATE` ⇒ moins de chasse, jamais hors scope).

### S1.5.3 `--max-steps` appliqué aux sous-tâches de campagne (unité S1.5-3)
```python
# agents/base.py
DEFAULT_MAX_STEPS = 6                              # = défaut actuel de make_task (valeur inchangée)
def make_task(self, goal, state_slice=None, max_steps: int = DEFAULT_MAX_STEPS) -> Task: ...

# orchestrator/pipeline.py (§S1.2) — ajout d'un mot-clé FINAL aux 10 fonctions *_one :
#   hunt_{idor,cmdi,xss,csrf,sqli}_one(..., feedback=(), max_steps: int | None = None)
#   validate_{idor,cmdi,xss,csrf,sqli}_one(..., persist_unprobed=True, max_steps: int | None = None)
@dataclass(frozen=True)
class HuntOutcome:                   # champs §S1.2 inchangés, + en DERNIER :
    step_budget_exhausted: bool = False
    # __post_init__ : True ⇒ probed False, hypothesis None, finding None (sinon ValueError)
@dataclass(frozen=True)
class ValidateOutcome:               # champs §S1.2 inchangés, + en DERNIER :
    step_budget_exhausted: bool = False
    # __post_init__ : True ⇒ probed False (sinon ValueError) ; finding peut être non nul si
    # persist_unprobed=True (chemin CLI historique : retracted écrit comme aujourd'hui)

# orchestrator/verticals.py (§S1.3)
class Vertical(Protocol):
    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome: ...
    def validate(self, deps: RuntimeDeps, lead: Lead, finding: Finding, *,
                 persist_unprobed: bool, max_steps: int | None = None) -> ValidateOutcome: ...
```
- **Défaut `None` = comportement actuel** : `_subtask(..., max_steps=None)` appelle
  `make_task(goal, state)` EXACTEMENT comme aujourd'hui (même `Task`, même nombre maximal de
  tours) ⇒ golden S1a et tests CLI inchangés. Entier ⇒ `make_task(goal, state,
  max_steps=max_steps)`. `max_steps` non `None` qui n'est pas un `int` ≥ 1 (bool refusé) ⇒
  `ValueError` AVANT toute requête. `run_hunt*`/`run_validate*` ne le passent jamais.
- **Détection (pure, sur les `StepResult`)** : budget effectif `b = DEFAULT_MAX_STEPS if
  max_steps is None else max_steps` ; `step_budget_exhausted = (facts is None) and len(steps) ==
  b and not steps[-1].done`. Ne compte donc PAS comme épuisement : un `final` (même au dernier
  pas), un échec de parsing (`RepairExhausted`) ou `BudgetExceeded` de contexte (tous `done`), ni
  une probe qui a rendu des facts (même au dernier pas). `run_react` est inchangé (aucun
  `stop_reason` ajouté). `CampaignConfig.max_steps` défaut 6 = `DEFAULT_MAX_STEPS` (test).
- **Moteur** (§S1.9 e) : passe TOUJOURS `max_steps=meta.config.max_steps` à `Vertical.hunt` et
  `Vertical.validate`. Correspondance :
  - hunt : `out.finding` ⇒ `HUNT_POSITIVE` ; sinon `not out.probed` ⇒ `HUNT_UNPROBED` avec
    `reason="STEP_BUDGET"` SSI `out.step_budget_exhausted`, et feedback `derive_feedback(
    "HUNT_UNPROBED", out.digest, attempt=…, cause="STEP_BUDGET" if out.step_budget_exhausted
    else None)` ; sinon `HUNT_NEGATIVE` (inchangé).
  - validate : `out.confirmed` ⇒ `VALIDATE_CONFIRMED` ; `not out.probed` ⇒ `VALIDATE_UNPROBED`
    avec `reason="STEP_BUDGET"` SSI `out.step_budget_exhausted` (toujours SANS feedback, ligne
    8) ; sinon `VALIDATE_REJECTED` (inchangé).
  - **Chemin existant, aucun nouveau code de sortie** : ligne 5/8 (+1 `attempts`) ; non épuisé
    ⇒ re-chasse avec la consigne de budget (hunt) ou re-validation (validate) ; épuisé ⇒
    `needs_human` ⇒ si plus rien d'exécutable, `blocked` / `EXIT_NEEDS_HUMAN` (11).
- **Raisons (§S1.4/§S1.6)** — nouveaux littéraux FIGÉS dans `model.py` :
  `STEP_BUDGET_REASONS = frozenset({"STEP_BUDGET", "EXHAUSTED_STEP_BUDGET"})` et
  `UNPROBED_EVENTS = frozenset({"HUNT_UNPROBED", "VALIDATE_UNPROBED"})`. `EXHAUSTED_REASONS`,
  `EXHAUSTION`, `LEGAL_EDGES` (22 arêtes) et la table §S1.6 (destinations) **inchangés**.
  - `transition(..., reason=…)` : `WITHDRAWN` ⇒ `WITHDRAW_REASONS` (inchangé) ; `HUNT_UNPROBED`/
    `VALIDATE_UNPROBED` ⇒ `reason ∈ {None, "STEP_BUDGET"}` ; tout autre événement ⇒ `reason`
    `None` ; sinon `IllegalTransition`. Raison écrite : `None` ⇒ règle actuelle (`event`, ou
    `EXHAUSTED_UNPROBED` si épuisé) ; `"STEP_BUDGET"` ⇒ `STEP_BUDGET` si non épuisé,
    `EXHAUSTED_STEP_BUDGET` si épuisé. Les effets de ligne (attempts, feedback, épuisement)
    sont identiques. La raison décrit la cause de la DERNIÈRE tentative.
  - `Transition.__post_init__` : `reason ∈ {event} ∪ EXHAUSTED_REASONS ∪ (STEP_BUDGET_REASONS si
    event ∈ UNPROBED_EVENTS)` ; `WITHDRAWN` inchangé ; `STEP_BUDGET*` sur tout autre événement ⇒
    `ValueError` (donc aussi à `from_record`).
  - `check_successor` (§S1.5(b)) : pour `event ∈ UNPROBED_EVENTS`, `reason ∈ {(EXHAUSTED_UNPROBED
    si épuisé sinon event), (EXHAUSTED_STEP_BUDGET si épuisé sinon STEP_BUDGET)}` ; les autres
    lignes inchangées. L'adéquation raison ↔ épuisement reste vérifiée au store.
- **Feedback (§S1.7)** — `HINTS` INCHANGÉ (le test qui épingle ses clés reste vert). Ajouts :
  `CAUSE_HINTS: dict[str, str] = {"STEP_BUDGET": "the step budget ran out before any probe
  result; call the probe tool in your first step, then finish"}` (anglais, fixe, bénin, identique
  pour toutes les familles) et `derive_feedback(event, digest, *, attempt, cause: Literal[
  "STEP_BUDGET"] | None = None)` : `cause` seulement avec `event ∈ UNPROBED_EVENTS` (sinon
  `ValueError`) ; rendu `a{n} {EVENT} {family}: <k=v…>; hint: {CAUSE_HINTS[cause]}` (section
  k=v vide en pratique : digest non sondé). `push_feedback`/`_derived_parts` acceptent comme
  queue exacte `HINTS[event]` OU, pour `event ∈ UNPROBED_EVENTS`, une valeur de `CAUSE_HINTS`
  (sinon l'entrée serait entièrement scrubbée par `render_review`). Le test « tous les couples
  (event, family), attempt pire cas » couvre aussi les couples (cause, event ∈ UNPROBED_EVENTS,
  family) : pire `préfixe + "…" + hint` = 137 caractères (hint de 100), marge ≥ 103 sous 240.
- **Affichage** (lecture seule, sans modèle) : `campaign status` texte suffixe chaque ligne
  `needs_human: <id>` par ` (<last.reason>)` et, si `last.reason ∈ STEP_BUDGET_REASONS`, par
  ` — step budget reached (max_steps=<config.max_steps>)` ; ajoute `step budget reached: <n>
  item(s)` si au moins un item (tout statut) a cette raison. `status --json` ajoute
  `"needs_human_reasons": {id: reason}` et `"step_budget": [ids]` (`"needs_human"` reste la liste
  d'ids). `render_review` ajoute par item `"last_reason"` (JSON) et, pour `STEP_BUDGET*`, la ligne
  `    last: <reason> — step budget reached`. (« budget de pas atteint » = libellé anglais
  `step budget reached`, la CLI étant en anglais.)

### S1.5.4 Tests d'équivalence par famille (unités S1.5-4a cmdi, 4b xss, 4c sqli, 4d csrf)
Solde la dette S1a-2 (11/22 mutants survivants). Un fichier par famille, un commit par famille :
`tests/test_equiv_{cmdi,xss,sqli,csrf}.py`. Aucun changement `src/`.
- **Technique imposée** : épingler la SÉLECTION de `run_hunt_<f>`/`run_validate_<f>` en
  remplaçant `pipeline.hunt_<f>_one`/`validate_<f>_one` par un ESPION (monkeypatch) qui
  enregistre `(ep.id, point, kwargs)` et renvoie un `HuntOutcome`/`ValidateOutcome` construit à
  la main — aucune requête HTTP, aucun provider, aucun payload. Ledger : `Memory(tmp_path)`
  peuplé d'`Endpoint`/`Hypothesis`/`Finding` minimaux (chemins/params neutres type `/c`, `p`).
  Si un cas exige une vraie probe, RÉUTILISER par import les helpers existants
  (`from test_cli_<f> import _Brain, _mock_…, _Counter` ; `from test_pipeline import _deps`) —
  **jamais** de nouvelle chaîne de payload ; jamais de fixture multi-familles.
- **À épingler (chaque famille)** : (1) filtre `tested_for` (endpoint déjà testé pour CETTE
  famille ignoré ; testé pour une AUTRE famille, chassé) ; (2) appariement : `(path, param)` via
  `_endpoint_param` pour cmdi/xss/sqli — deux params sur le même chemin = deux appels, chemin seul
  insuffisant ; `path` seul pour csrf — le param n'intervient pas ; (3) endpoint sans point ⇒ aucun
  appel ; (4) **last-wins** : deux points de même clé ⇒ le DERNIER est passé, dans `run_hunt_<f>`,
  `run_validate_<f>` ET `Vertical._point` (xss/sqli/csrf ; cmdi déjà épinglé — refait ici pour
  la symétrie) ; (5) `run_validate_<f>` : seulement les drafts dont l'hypothèse est de la famille,
  endpoint présent, point apparié ; (6) `persist_unprobed` jamais passé (défaut `True`) par
  `run_validate_<f>`, `identity` transmise telle quelle ; (7) valeur de retour = les
  `outcome.finding` non nuls, dans l'ordre de sélection (rien d'autre) ; (8) **sqli** : point à
  `setter` sauté (jamais appelé, endpoint non gelé) sans `enable_second_order`, appelé avec ;
  `enable_timing`/`enable_second_order` transmis tels quels aux deux `*_one` ; `build_verticals`
  filtre les points à setter et `mutating` ⟺ ≥ 1 setter vivant ; (9) aucun `max_steps` transmis par
  `run_*` (S1.5-3 livré avant).
- **Critère reviewer** : rejouer, par famille, les mutants de la note S1a-2 + la liste ci-dessus
  (M1 filtre `tested_for` retiré/famille changée ; M2 clé d'appariement changée ; M3 first-wins ;
  M4 filtre de famille du validate retiré ; M5 `continue` retiré ; M6 retour non filtré ou
  réordonné ; M7 `persist_unprobed=False`/`identity` altérée ; M8 sqli gate second-ordre retiré
  ou flags non transmis) : **tous tués**.

### S1.5.5 Invariants (suite de §S1.13 — chacun mutation-testé)
Rattachement : I20–I23 → S1.5-1 ; I24–I25 → S1.5-2 ; I26–I27 → S1.5-3 ; I28 → S1.5-4a..d.
- **I20** Queue déchirée mémoire : pour CHAQUE ledger (`endpoints`, `hypotheses`, `findings`) —
  dernière ligne coupée au milieu ⇒ `Memory` renvoie tous les records complets, sans lever ;
  append suivant ⇒ fragment tronqué, fichier terminé par `\n`, chaque ligne parse, records
  complets antérieurs inchangés octet pour octet, nouveau record présent ; dernière ligne =
  objet complet sans `\n` ⇒ CONSERVÉE + `\n` ajouté ; ligne corrompue au milieu ⇒ `ValueError`.
  (Retirer le saut, la troncature, ou tronquer une queue complète ⇒ test rouge.)
- **I21** Réparation sans résurrection : `repair_tail` n'écrit qu'une troncature ou UN `\n` ;
  un draft déchiré n'est jamais réconcilié en `HUNT_POSITIVE` (item re-chassé) ; après
  réparation d'une queue `campaign.jsonl`, un `put` périmé reste refusé par `check_successor` ;
  `add_finding` sans evidence lève toujours `NoEvidence`.
- **I22** Durabilité : espion `os.fsync` ⇒ un fsync de fichier par append (Memory ET store) et un
  fsync de dossier après chaque `os.replace` (`save_meta`, `surface.json`, rapports,
  `compact_ledger`) et après la création d'un ledger ; `compact_ledger` avec `os.replace` qui
  lève ⇒ `path` existe toujours avec l'ancien contenu intégral (le vif n'est jamais renommé).
- **I23** Verrou ledger + reprise : appends `Memory` sous `flock(LOCK_EX)` de `.ledger.lock`
  (espion `fcntl.flock` : acquis avant l'écriture, relâché après) ; deux threads × N appends ⇒ 2N
  lignes valides ; sans fcntl ⇒ aucune troncature. **Acceptation** : ledgers mémoire ET
  `campaign.jsonl`/`checkpoints.jsonl` tronqués au milieu d'un record puis `campaign resume`
  (via `main([...])`) ⇒ même code de sortie et mêmes statuts finaux que le scénario sans
  déchirure (à la re-chasse près de l'item dont le draft était déchiré), aucune exception,
  fichiers réparés.
- **I24** Hôte dans la clé : même chemin sur deux hôtes in-scope ⇒ deux leads, deux items
  `ALLOW`, deux dispatchs hunt ; `HTTPS://App.Example.:443/p` ≡ `https://app.example/p` ;
  `:8443` conservé ; `http` ≠ `https` ; IPv6 entre crochets ; URL invalide ⇒ `"-"` sans exception.
- **I25** Gel par campagne : meta sans `lead_key_version` ⇒ 1 ; `new_campaign` ⇒ 2 ; valeur ∉
  {1,2} ou bool ⇒ `ValueError` ; campagne v1 reprise ⇒ aucun item v2 créé, aucun item v1
  `WITHDRAWN/CONFIG_REMOVED` (moteur qui passerait `CURRENT_LEAD_KEY_VERSION` au lieu de la meta
  ⇒ test rouge) ; `requeue` d'une campagne v1 retrouve son lead.
- **I26** Budget de pas : hunter/validator qui n'émet jamais `final` ni de probe (outil inconnu,
  aucune requête HTTP) ⇒ exactement `max_steps` appels provider et `step_budget_exhausted` ;
  `max_steps=None` ⇒ 6 appels (défaut) ; `final` au dernier pas, probe au dernier pas, échec de
  parsing ⇒ `False` ; `HuntOutcome(probed=True, step_budget_exhausted=True)` ⇒ `ValueError` ;
  `max_steps=0`/`True` ⇒ `ValueError` sans requête ; le moteur passe `config.max_steps`.
- **I27** Raison `STEP_BUDGET` : moteur ⇒ `HUNT_UNPROBED` raison `STEP_BUDGET` + entrée à hint
  `CAUSE_HINTS["STEP_BUDGET"]`, puis épuisement ⇒ `needs_human` raison `EXHAUSTED_STEP_BUDGET`,
  exit 11 ; `VALIDATE_UNPROBED` idem sans feedback ; `transition(reason="STEP_BUDGET")` sur tout
  autre événement ⇒ `IllegalTransition` ; `check_successor` refuse `STEP_BUDGET` incohérent avec
  l'épuisement ou hors lignes 5/8 ; `push_feedback` conserve l'entrée à hint de cause verbatim ;
  `status`/`review` affichent `step budget reached`.
- **I28** Équivalence par famille : mutants M1–M8 (§S1.5.4) tous tués, par famille.

### S1.5.6 Plan de tests (nouveaux fichiers ; existants inchangés sauf exceptions nominatives)
| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_ledger_durable.py` | S1.5-1 | `memory/durable.py` : `torn_tail`/`read_jsonl`/`repair_tail` (queue tronquée, queue complète sans `\n`, UTF-8 coupé, milieu corrompu), `append_jsonl` (fsync, création ⇒ fsync dossier), `atomic_write_text` (échec ⇒ tmp supprimé, vif intact), `ledger_lock` (thread bloqué puis libéré ; sans fcntl ⇒ `False`) ; I22 |
| `tests/test_ledger_integrity.py` | S1.5-1 | `Memory` sur les 3 ledgers : I20, I21 (NoEvidence, réparation sans écriture de record), compaction sous verrou + `os.link` (I22), 2 threads × N appends (I23) |
| `tests/test_campaign_torn_resume.py` | S1.5-1 | acceptation I23 via `main([...])` (FakeVertical de `_campaign_fakes`, ledgers réels) : déchirures mémoire + campagne puis `resume` ⇒ reprise propre ; milieu corrompu ⇒ `ValueError`, ledgers mémoire intacts ; fsync store par append |
| `tests/test_lead_key.py` | S1.5-2 | `lead_origin`/`lead_key` (I24), `leads(key_version=2)` pour les 5 verticales réelles via `build_verticals` (configs minimales, sans HTTP), v1 octet pour octet |
| `tests/test_campaign_lead_key_version.py` | S1.5-2 | I25 : meta absente ⇒ 1, `new_campaign` ⇒ 2, round-trip, refus de valeurs, campagne v1 reprise sans mélange, deux hôtes chassés (moteur), `requeue` v1, `status --json` |
| `tests/test_step_budget.py` | S1.5-3 | I26 sur `*_one` (paramétré sur les 5 familles avec UN provider scripté « outil inconnu » sans HTTP ni payload), détection, `__post_init__`, `DEFAULT_MAX_STEPS == CampaignConfig().max_steps` |
| `tests/test_campaign_step_budget.py` | S1.5-3 | I27 : transitions/`check_successor`/`Transition`, `derive_feedback(cause=…)` (longueurs tous couples), `push_feedback`, moteur (FakeVertical à `step_budget_exhausted`), exit 11, rendu `status`/`review` |
| `tests/test_equiv_{cmdi,xss,sqli,csrf}.py` | S1.5-4a..d | I28 (§S1.5.4), un fichier et un commit par famille |

**Exceptions nominatives** (seules modifications de tests existants autorisées) : S1.5-2 —
`tests/_campaign_fakes.py` et la fausse verticale locale de `tests/test_campaign_engine.py`
acceptent `key_version` dans `leads` (ignoré) ; S1.5-3 — les mêmes acceptent `max_steps` dans
`hunt`/`validate` (ignoré). Aucun `assert` existant modifié. S1.5-1 : si un test existant
(`test_rotation.py`, `test_campaign_store.py`) épingle un détail d'implémentation privé (nom de
tmp, `rename` du vif), le signaler au reviewer AVANT de le modifier (décision architecte).

**v1.13.1 — fichiers et exceptions effectivement livrés** (acceptés, cf. §S1.5.8) : fichiers de
tests supplémentaires `tests/test_campaign_lead_key_hosts.py` (S1.5-2 : même chemin sur deux hôtes
in-scope, trois couches admission / moteur sur verticale réelle / `HostVertical`) et
`tests/test_campaign_lead_match.py` (S1.5-3, suivis de revue S1.5-2 : appariement `lead_for` sur
`Lead.key` ET `Lead.endpoint.id`, validation de `CampaignMeta.lead_key_version` à toute
construction). Exceptions nominatives effectivement utilisées, toutes **en signature seule**
(paramètre mot-clé ajouté et ignoré, aucun `assert` touché) : S1.5-2 — `FakeVertical.leads`
(`tests/_campaign_fakes.py`) et la verticale locale de `tests/test_campaign_engine.py`
(`key_version`) ; S1.5-3 — `FakeVertical.hunt/validate`, `_PipelineIdor` et `_WrongOutcome`
(`tests/test_campaign_engine.py`), `_RealLeads` (`tests/test_campaign_lead_key_hosts.py`, fichier
de S1.5-2) (`max_steps`). Aucun test existant n'épinglait le nom de tmp ni le `rename` du vif
(`test_rotation.py`, `test_campaign_store.py` inchangés par S1.5-1).

### S1.5.7 Unités de commit
| Unité | Commit | Fichiers `src/` | Agents | Revue |
|---|---|---|---|---|
| docs | `docs(plan): S1.5 hardening contracts (v1.13)` | — (PLAN seul) | architect | orchestrateur |
| S1.5-1 | `fix(memory): torn-tail tolerant ledgers, fsync and atomic rewrites` | `memory/{durable,ledger,rotation}.py`, `campaign/{store,report,engine}.py`, `orchestrator/pipeline.py` (`surface.json` seulement) | core-engineer, eval-engineer | reviewer (I20–I23) |
| S1.5-2 | `feat(campaign): host-aware lead keys, frozen per campaign` | `orchestrator/verticals.py`, `campaign/{model,engine,checkpoints}.py`, `cli.py` (status) | core-engineer, eval-engineer | reviewer (I24–I25, golden S1a) |
| S1.5-3 | `feat(campaign): per-subtask step budget with STEP_BUDGET reason` | `agents/base.py`, `orchestrator/{pipeline,verticals}.py`, `campaign/{model,transitions,feedback,engine,checkpoints}.py`, `cli.py` (status/review) | core-engineer, tooling-engineer, eval-engineer | reviewer (I26–I27, golden S1a) |
| S1.5-4a..d | `test(pipeline): <family> selection equivalence` ×4 | aucun | eval-engineer | reviewer (I28, mutants par famille) |

### S1.5.8 Dérive d'implémentation acceptée (v1.13.1 — contrat, prévaut sur §S1.5.1–§S1.5.7)
Relevée par les engineers/reviewers et vérifiée sur le code de main (e257108). Chaque point est
désormais CONTRAT (un changement exige une nouvelle version du PLAN) ; tout le reste de
§S1.5.1–§S1.5.7 reste en vigueur.

**S1.5-1 — `memory/durable.py` (55da7a4)**
- `LEDGER_LOCK_NAME = ".ledger.lock"` est **public** (dans `__all__`) : seule source du nom du
  verrou d'append mémoire ; les tests l'importent au lieu de recopier la chaîne.
- **Queue blanche ⇒ `"terminated"`** : `repair_tail` sur une queue (octets après le dernier
  `\n`) non vide mais blanche (espaces seuls — non déchirée au sens de `torn_tail`) ajoute UN
  `\n` et renvoie `"terminated"` (la docstring dit « complete record without `\n` (or blank) »).
  Aucun octet existant n'est réécrit ; `read_jsonl` ignorait déjà cette ligne blanche.
- **Aucun fsync dans `repair_tail`** : la troncature ou le `\n` ajouté sont rendus durables par
  le `os.fsync` du fichier fait par l'`append_jsonl` qui suit TOUJOURS sous le même verrou
  (`repair_tail` n'est appelé que depuis `append_jsonl`). Un appelant futur qui réparerait sans
  appender devra fsyncer lui-même.
- **`fsync_dir`** : `os.open(dossier, O_RDONLY | O_DIRECTORY si disponible)` ; n'ignore QUE
  `OSError` d'errno `EINVAL`/`ENOTSUP` levée par `os.fsync` (FS sans fsync de dossier) ; toute
  autre `OSError` (y compris à l'`os.open`) est propagée ; le descripteur est toujours fermé.
- **Nom du tmp de compaction = `.<name>.tmp`** (caché, même dossier) : `compact_ledger` passe par
  `atomic_write_text` ; l'ancien tmp `<name>.tmp` (non caché, pré-S1.5) n'est plus produit. Même
  nom pour `campaign.json`, rapports et `surface.json`.
- **`Memory` lève `ValueError` sur une ligne JSON non-objet** (p. ex. `[]`, `1`, `"x"`) hors
  queue : `read_jsonl` exige un objet par ligne (message `<fichier>: line <n>: a record must be a
  JSON object`) ; une queue non-objet sans `\n` est « déchirée » (ignorée, tronquée à l'append).
- **Avertissements de réparation** : `Memory._append` journalise tout résultat ≠ `"clean"` sur le
  logger **`bughunter.memory`** (niveau WARNING, `"<ledger>: interrupted append repaired
  (<résultat>)"`, jamais de contenu de record).

**S1.5-2 — `Lead.key` avec hôte (8b472fa)**
- `lead_key(version=…)` et `CampaignMeta` refusent toute version qui n'est pas un `int` non-bool
  ∈ `LEAD_KEY_VERSIONS` : **`True`/`False` et les flottants (`2.0`) ⇒ `ValueError`**.
- `lead_origin` : **hôte vide après retrait du point final** (p. ex. `http://./`) ⇒ `"-"` ;
  **argument non-`str` ⇒ `"-"`** (jamais d'exception, y compris `ValueError` de `urlsplit` ou de
  `.port`).
- **`CampaignMeta.__post_init__` valide `lead_key_version`** à CHAQUE construction (y compris
  `dataclasses.replace`), pas seulement dans `from_record` (qui lit `record.get(…, 1)` et délègue
  la vérification) — livré avec S1.5-3 (9c5b72c) comme suivi de revue S1.5-2.
- Fichier de tests supplémentaire `tests/test_campaign_lead_key_hosts.py` (cf. §S1.5.6).

**S1.5-3 — budget de pas (9c5b72c)**
- `campaign/feedback.py` expose l'alias **`Cause = Literal["STEP_BUDGET"]`**, type du mot-clé
  `cause` de `derive_feedback` (importé par le moteur).
- Helpers **privés** (non contractuels, libres de changer) : `pipeline._step_budget(max_steps)`
  (budget effectif + validation `int ≥ 1`, bool refusé), `pipeline._budget_exhausted(steps,
  facts, max_steps)` (détection pure §S1.5.3), `feedback._hints_for(event)` (queues autorisées :
  `HINTS[event]`, + valeurs de `CAUSE_HINTS` si `event ∈ UNPROBED_EVENTS`).
- Fausses verticales `_PipelineIdor`/`_WrongOutcome` (`tests/test_campaign_engine.py`) et
  `_RealLeads` (`tests/test_campaign_lead_key_hosts.py`) modifiées **en signature seule**
  (`max_steps` ignoré) ; fichier supplémentaire `tests/test_campaign_lead_match.py` (§S1.5.6).
- **Champs `status`/`review` livrés** : `status --json` — `"needs_human_reasons": {id: reason |
  null}` (items `needs_human` seulement ; `null` si aucune transition), `"step_budget": [ids]`
  (items de TOUT statut dont `last.reason ∈ STEP_BUDGET_REASONS`), `"lead_key_version"` ;
  texte — ` (<reason>)` puis ` — step budget reached (max_steps=<n>)` sur les lignes
  `needs_human`, ligne `  step budget reached: <n> item(s)`, `lead_keys=v<n>` sur la ligne de
  config. `review` — champ `"last_reason"` par item (JSON, `null` si aucune transition) ; texte
  `    last: <reason> — step budget reached` seulement pour `STEP_BUDGET*`.

**S1.5-4 — équivalence par famille (f245bcc, 9328514, 8863ae0, e257108)**
- Fichiers `tests/test_equiv_{cmdi,xss,sqli,csrf}.py` (un par famille, un commit par famille,
  préfixe de commit réel `test(equiv): pin <f> run_*/Vertical selection and forwarding (S1.5-4)`
  au lieu de `test(pipeline): <family> selection equivalence`) ; aucun `src/` modifié.
- **Approche par espion** confirmée : `hunt_<f>_one`/`validate_<f>_one` remplacés par des espions
  qui enregistrent `(deps, ep|finding, point, kwargs explicites)` et rendent un outcome construit
  à la main ; `deps` ne porte qu'une `Memory` tmp (un espion manquant planterait sur
  `deps.provider`) ; socket refusé (I9) ; placeholders inertes seulement. Le suivi en cours
  (`test(equiv)`, sans `src/`) épingle l'appariement EXACT du chemin dans les 4 fichiers.
- **Règle de mutation-testing pour les agents (FIGÉE)** : les mutants sont appliqués **uniquement
  sur une copie de travail jetable** (copie du dépôt ou `git worktree` dans le scratchpad), jamais
  sur l'arbre vivant `/home/bughunter` ; purge des `__pycache__` + `PYTHONDONTWRITEBYTECODE=1`
  entre mutants (v1.12.6) ; l'arbre vivant doit rester `git status` propre pendant toute la revue.

---

## Incrément S2 — Routing phase → model card (FIGÉ v1.15 (2026-11-30))

> **Statut : FIGÉ (v1.15, 2026-11-30), LIVRÉ sur main (v1.15.1)** — S2-0 47712ff, S2-1 f823d3a,
> S2-2 03cf971, S2-3 9a6fed6, S2-4 1b37942, c723009 (`durable`), S2-5 9526a8d, S2-6 f2049a5 ;
> la dérive d'implémentation acceptée (§S2.11) est CONTRAT et prévaut sur §S2.1–§S2.9 là où elle
> diffère. Rédigé en v1.14 (PROPOSÉ) puis validé par
> l'utilisateur : « Questions S2 — TRANCHÉES » (§S2.10) ; les défauts architecte non questionnés
> sont confirmés. Noms, signatures, schémas, CLI, invariants et ordre des unités sont désormais
> contractuels (changement = nouvelle version du PLAN). Base : main `64aeef3`
> (S1, S1b, S1.5 livrés ; gate 1799 tests). Remplace l'esquisse de la roadmap. Les renvois §S1.x /
> §S1.5.x désignent les incréments précédents, qui restent en vigueur sauf mention contraire ici.
>
> **But utilisateur** : une model card par phase pour arbitrer coût/capacité — phases de volume
> (surface ; « recon/triage », cf. §S2.0) sur un modèle léger, hunt/validate (raisonnement) sur un
> modèle fort ; « report » reste déterministe, hors routing (décision Q5). **100 % model-agnostique** (aucun nom
> de fournisseur, de modèle ni de tier dans le code). **Dégradation gracieuse** : une seule card ⇒
> tout le monde l'utilise, requêtes provider, appends ledgers et trajectoires octet pour octet
> identiques à aujourd'hui.

### S2.0 Analyse d'écart — faits vérifiés sur le code (main `64aeef3`)

| Phase | Appel LLM aujourd'hui ? | Où (fichier:ligne) | Effet d'un routing |
|---|---|---|---|
| `recon` | **NON** | campagne : `CampaignEnv.recon` = `run_recon_pipeline` (`cli.py:865–867`), déterministe (outils externes + parseurs) ; `cmd_recon` « NON-LLM, burns no model tokens » (`cli.py:255`) ; MCP `McpRuntime.run_recon` → `run_recon_pipeline` (`mcp/runtime.py:202`). L'agent LLM `pipeline.run_recon` (`pipeline.py:295`) n'a **aucun appelant** dans `src/`. | aucun ⇒ clé **refusée** |
| `surface` | **OUI** — agent `surface`, une sous-tâche ReAct de classement | `run_surface` (`pipeline.py:326`) ; moteur `rank_surface` → `self.deps["surface"]` (`engine.py:388–398`) ; `cmd_surface` (`cli.py:276–285`) | routable |
| `hunt` | **OUI** — agent `hunter`, ReAct par lead | `Vertical.hunt` → `hunt_*_one` (`engine.py:533–537`, `self.deps["hunt"]`) ; `cmd_hunt` (`cli.py:301–317`, + chemin générique `HUNTER.make_task`, `cli.py:414`) | routable |
| `validate` | **OUI** — agent `validator`, ReAct ; contexte `build_validator_context(…, deps.template, deps.card.reasoning, …)` | `engine.py:563–574` (`self.deps["validate"]`) ; `cmd_validate` (`cli.py:439–485`) | routable |
| `report` | **NON** | `campaign/report.py` `write_report` déterministe (aucun provider) ; `cmd_report` imprime le ledger (`cli.py:524`) ; `campaign report` n'exige aucun modèle | aucun ⇒ clé **refusée** (Q5 : pas d'étape LLM de rapport) |
| `triage` | **n'existe pas** | pas de `Phase` ; le mot n'apparaît que comme déclencheur du skill `surface` (`skills/_manifest.json:13`, `skills/surface/SKILL.md:4`) et dans la docstring « full triage is P3 » de `cmd_report` | = `surface` (Q6) ⇒ clé `triage` **refusée** |

Autres faits (contraignent le contrat) :
1. `Phase = Literal["recon","surface","hunt","validate","report"]` (`campaign/model.py:24`). Le
   moteur ne demande `deps_for` que pour `_LLM_PHASES = ("surface","hunt","validate")`
   (`engine.py:75`), **eager** en précondition (`engine.py:225–229`, avec la garde d'identité du
   guard I16) : même avec `--no-surface`, la deps `surface` est construite.
2. `RuntimeDeps` (`pipeline.py:220–233`) mêle objets partagés et objets liés à la card ;
   `_build_deps` (`cli.py:200–243`) construit TOUT en un appel : guard (`config.build_guard`),
   provider, template, counter, budget, `HttpClient`, sessions, tools/specs, `RunCtx`, logger,
   `Memory`. **`RunCtx` est lié à la card** (`tool_output_max_tokens=card.…`,
   `count_tokens=counter.count`, `cli.py:227–231`) : il ne peut PAS être partagé par identité, seul
   `ctx.raw_dir` l'est (égalité). Appeler `_build_deps` une fois par card créerait plusieurs guards
   (violation I16), plusieurs `HttpClient` (rate-limit dédoublé) et plusieurs `Memory`.
3. `_campaign_env` (`cli.py:855–883`) : `deps_for = lambda _p: deps` ; un seul logger rendu et
   ouvert par `_drive_campaign` (`with http, logger`, `cli.py:927`).
4. **Provenance déjà correcte par construction** : `Hypothesis.model_id` et
   `ValidatorVerdict.model_id` = `deps.card.id` (`pipeline.py:404`, `:465` et équivalents des 4
   autres familles) ; le rapport affiche les deux (`campaign/report.py:96–97`). Aucun changement de
   ledger requis.
5. **Trajectoires** : `TrajectoryLogger` fixe `run_id` ET `model_id` pour sa durée de vie, compteur
   de pas PAR instance (`eval/logger.py:185–188`) ; l'export Training dédoublonne sur `(run_id,
   step)` en gardant la première occurrence (`training/export.py:199–222`) et coupe les épisodes au
   changement de `model_id` (`export.py:290–295`). ⇒ un logger par card distincte, chacun avec SON
   `run_id` : deux loggers sur un même `run_id` perdraient des pas à l'export.
6. `meta.card_id` (`campaign/model.py:452`) = card `--model` de `run` (`cli.py:968`) ; `resume`
   avec une autre card = simple note (`cli.py:1006–1008`, hyp. 52) ; `status` affiche
   `model=<card_id>` (`cli.py:1062`) et `"card_id"` en JSON (`cli.py:1030`). Rien ne relie les
   trajectoires d'une campagne à la campagne.
7. **Coût** : `CompletionResult.prompt_tokens/completion_tokens` (usage serveur, 0 s'il est absent,
   `provider.py:123–129`) est journalisé par pas dans `trajectories.jsonl` (`react.py:245–276`) ;
   **aucun compteur agrégé** n'existe.
8. **Doctor** : `scan_model_cards` parcourt `models/*.yaml` (non récursif, `doctor.py:62`) — un
   fichier de routing posé à la racine de `models/` serait listé comme card invalide.
9. **Injection en test** : `monkeypatch` de `cli.OpenAICompatibleProvider(card)`,
   `cli.make_counter(card, provider)`, `config.build_guard` (`tests/test_cli_campaign.py:160–163`)
   ⇒ le nouvel assemblage DOIT continuer à passer par ces noms (une construction par card distincte,
   `build_guard` une fois par commande).
10. **MCP** : `McpRuntime._deps(card)` (`mcp/runtime.py:167`) assemble sa deps par capacité, sur
    une card choisie par l'appelant — indépendant de S2.
11. **Budget** : `validate_config` et `_step_budget` n'exigent que `int ≥ 1` (`campaign/model.py:404,
    427`, `pipeline.py:236`) ; `hunt --max-steps` (`cli.py:1450`) n'est pas borné ; `bench
    --max-steps` (`cli.py:1540`) est un autre paramètre (`SolverConfig`). `StepResult`
    (`react.py:43–48`) ne porte aucune issue : un `ScopeViolation` (`react.py:293–295`) donne
    `observation=None, error=None, done=False`, **indiscernable** d'un outil inconnu ou d'une
    erreur d'outil (l'issue `scope_denied` n'existe que dans la trajectoire).

### S2.1 Fichier de routing (schéma)
Exemple de référence (TEXTE du PLAN ; le fichier `models/routing/example.yaml` est créé par
l'engineer en S2-1, à l'identique aux commentaires près, et sert de fixture au test de chargement) :
```yaml
# models/routing/example.yaml — SOUS-DOSSIER : jamais scanné comme card par le doctor (fait 8)
kind: routing                 # OBLIGATOIRE — discriminant : un fichier de routing n'est jamais une card
version: 1                    # OBLIGATOIRE — seule valeur acceptée
tiers:                        # OPTIONNEL — étiquettes LIBRES de l'utilisateur (Q1) -> chemin de card
  light: ../qwen3-moe-a3b.yaml
  heavy: ../qwen3-27b.yaml
default: heavy                # OPTIONNEL — tier ou chemin ; phase non listée ⇒ default, puis --model
phases:                       # OPTIONNEL — sous-ensemble de ROUTABLE_PHASES -> tier ou chemin
  surface: light
  hunt: heavy
  validate: heavy
```
Règles de validation (toutes AU CHARGEMENT, avant toute construction de provider) :
- YAML `safe_load` ⇒ mapping ; clés de premier niveau ⊆ `{kind, version, tiers, default, phases}`
  (inconnue ⇒ erreur, même discipline que `CampaignConfig.from_record`) ; `kind == "routing"`,
  `version == 1` (int non-bool).
- **Valeur = tier ou chemin, sans ambiguïté** : finit par `.yaml`/`.yml` ⇒ chemin ; sinon doit
  matcher `^[a-z][a-z0-9_-]{0,31}$` et être un tier défini ⇒ tier ; sinon erreur. Un nom de tier
  ne peut pas finir par `.yaml`/`.yml`.
- **Chemins relatifs au dossier du fichier de routing** (pas au cwd) ; absolus acceptés ; aucun
  développement de `~` ni de variable d'environnement.
- Clés de `phases` ⊆ `ROUTABLE_PHASES = (surface, hunt, validate)`. `recon`/`report` ⇒ erreur
  explicite « phase without any LLM call » (l'esquisse disait « ignorés (note) » : un routing sans
  effet ferait croire qu'un modèle « qualité » écrit le rapport) ; `triage` ⇒ erreur explicite
  « triage is the surface phase: use `surface` » (Q6 : pas d'alias) ; toute autre clé ⇒ « unknown
  phase ».
- Toutes les cards des `tiers` ET des valeurs-chemins sont chargées par `load_model_card` (une card
  de tier inutilisée est quand même validée : une faute de frappe échoue tôt). `ModelCardError` /
  `OSError` ⇒ `RoutingError` chaînée.
- **Identité** : cards dédoublonnées par égalité de `ModelCard` (dataclass frozen) ; deux cards
  **non égales de même `id`** ⇒ erreur (l'`id` est la clé de provenance des trajectoires et
  findings, §2) ; une même card atteinte par deux chemins/tiers ⇒ une seule card.
- Le fichier ne contient QUE des phases, des étiquettes de tier choisies par l'utilisateur et des
  chemins de cards : aucun endpoint, nom de modèle ni de fournisseur (ils restent dans les cards).

### S2.2 Interface `llm/routing.py` (NOUVEAU, unité S2-1)
```python
# llm/routing.py — aucune dépendance vers orchestrator/ ni campaign/
Phase = Literal["recon", "surface", "hunt", "validate", "report"]
    # DÉPLACÉ depuis campaign/model.py, qui le RÉ-EXPORTE (chemin campaign.model.Phase inchangé)
RoutablePhase = Literal["surface", "hunt", "validate"]
ROUTABLE_PHASES: tuple[RoutablePhase, ...] = ("surface", "hunt", "validate")
    # source UNIQUE : engine._LLM_PHASES devient un alias importé
ROUTING_KIND = "routing"
ROUTING_VERSION = 1

class RoutingError(ValueError): ...   # schéma, phase, tier, card illisible/invalide, collision d'id

@dataclass(frozen=True)
class PhaseRouting:                   # le FICHIER, validé (§S2.1)
    source: Path                      # chemin résolu du fichier
    tiers: Mapping[str, ModelCard]
    default: ModelCard | None
    phases: Mapping[RoutablePhase, ModelCard]          # entrées explicites seulement

def load_phase_routing(path: str | Path) -> PhaseRouting: ...

RouteOrigin = Literal["flag", "routing", "routing-default", "model"]

@dataclass(frozen=True)
class ResolvedRouting:
    cards: Mapping[RoutablePhase, ModelCard]           # TOTAL sur les phases requises
    origin: Mapping[RoutablePhase, RouteOrigin]        # diagnostic / affichage seulement
    def card_for(self, phase: RoutablePhase) -> ModelCard: ...   # phase non requise ⇒ RoutingError
    def distinct(self) -> tuple[ModelCard, ...]: ...   # 1re apparition dans l'ordre ROUTABLE_PHASES
    def ids(self) -> dict[RoutablePhase, str]: ...     # {phase: card.id} — forme gelée (§S2.5)
    @property
    def single(self) -> bool: ...                      # len(distinct()) == 1

def resolve_routing(*, required: Sequence[RoutablePhase], global_card: ModelCard | None,
                    routing: PhaseRouting | None = None,
                    overrides: Mapping[RoutablePhase, ModelCard] | None = None
                    ) -> ResolvedRouting: ...
    # par phase requise : overrides[p] > routing.phases[p] > routing.default > global_card ;
    # aucune source ⇒ RoutingError ; « même id ⇒ même card » re-vérifié sur l'ENSEMBLE résolu
    # (une card --model et une card de routing de même id mais différentes ⇒ RoutingError)

T = TypeVar("T")
def phase_resolver(resolved: ResolvedRouting, make: Callable[[ModelCard], T]
                   ) -> Callable[[Phase], T]: ...
    # appelle make() EXACTEMENT une fois par card distincte, IMMÉDIATEMENT (eager), dans l'ordre
    # de distinct() ; la fonction rendue renvoie le MÊME objet pour deux phases de même card ;
    # phase non routable (recon/report) ou non requise ⇒ RoutingError
```

### S2.3 Ordre de résolution & surface CLI
Par phase requise, la première source présente gagne :
1. `--model-<phase> <card.yaml>` (Q2 : les flags priment sur le fichier) ;
2. `--routing <fichier>` : `phases[<phase>]` ;
3. `--routing <fichier>` : `default` ;
4. `--model <card.yaml>` global ;
5. sinon ⇒ exit 2 (« no model card for phase <p> »).

**Le routing gelé d'une campagne n'est PAS une source mais une CONTRAINTE** (contrôle d'égalité au
`resume`, §S2.5) : il est stocké en ids (les chemins dépendent de la machine) et une card ne se
reconstruit pas à partir d'un id. Alternative écartée par défaut (réversible en v1.15) : stocker
les chemins et recharger les cards au `resume` sans flag — plus confortable, mais une card modifiée
sur disque sous le même id passerait silencieusement.

```
bughunter [--model <card>] [--routing <routing.yaml>]
          [--model-surface <card>] [--model-hunt <card>] [--model-validate <card>]
          <commande> …
bughunter … campaign resume <target> [--extend N] [--reroute]
```
- Flags **globaux**, avant la commande, comme `--model` (hyp. du §11 : un seul endroit pour le
  modèle).
- Phases requises : `surface` ⇒ {surface} ; `hunt` ⇒ {hunt} ; `validate` ⇒ {validate} ; `campaign
  run|resume` ⇒ les trois (moteur eager, fait 1).
- `recon`, `report`, `status`, `campaign status|review|approve|reject|requeue|discard|report` :
  ignorent les flags de routing comme ils ignorent `--model` aujourd'hui (inchangé).
- `bench`, `mcp serve|doctor`, `export-dataset` (mono-card) : `--routing` ou `--model-<phase>` ⇒
  exit 2 « routing is not supported by <cmd> » (fail closed, jamais ignoré en silence).
- Toute `RoutingError` ⇒ exit 2 AVANT toute construction de provider et toute écriture sous
  `state/` (aucun `campaign.json` créé).
- En-tête : routing mono-card ⇒ ligne **inchangée** (`model=<id> thinking=…`) ; sinon
  `routing=surface:<id>(thinking=on|off),hunt:<id>(…),validate:<id>(…)`. Les indices « next: »
  (`cmd_hunt`, `cli.py:407`) reproduisent les flags de routing donnés.

### S2.4 Assemblage — partagé vs lié à la card (`cli.py`, `campaign/engine.py`)
```python
# cli.py (S2-2) — helpers PRIVÉS (forme libre), règles FIGÉES ci-dessous
@dataclass
class _SharedRuntime:                 # construit UNE fois par commande
    guard: ScopeGuard                 # config.build_guard(scope, target) — UN SEUL appel
    http: HttpClient                  # HttpClient(guard) — un seul rate-limit
    sessions: SessionStore
    tools: dict[str, Tool]            # build_runtime_tools(http, sessions, …) — inchangé
    tool_specs: list[ToolSpec]
    memory: Memory
def _shared_runtime(args: argparse.Namespace, scope: Scope) -> _SharedRuntime: ...
def _card_deps(shared: _SharedRuntime, card: ModelCard, target: str) -> RuntimeDeps: ...
    # provider = OpenAICompatibleProvider(card) ; template = get_template(card.chat_template) ;
    # counter = make_counter(card, provider) ; Budget(card, counter) ;
    # RunCtx(target, raw_dir, card.tool_output_max_tokens, counter.count)   — LIÉ À LA CARD
    # TrajectoryLogger(traj, run_id=uuid4().hex, model_id=card.id)          — UN run_id PAR CARD
    # guard / memory / tools / tool_specs / pkg_root / skills_root = ceux de `shared` (IDENTITÉ)
def _build_deps(args, scope, card) -> tuple[RuntimeDeps, HttpClient]: ...
    # SIGNATURE INCHANGÉE = _card_deps(_shared_runtime(args, scope), card, args.target) : c'est
    # le chemin de toute commande mono-card (standalone surface/hunt/validate : card_for(phase))
def _routed_deps(args, scope, resolved: ResolvedRouting
                 ) -> tuple[Callable[[Phase], RuntimeDeps], HttpClient, tuple[TrajectoryLogger, ...]]: ...
    # shared = _shared_runtime(...) ; phase_resolver(resolved, lambda c: _card_deps(shared, c, t)) ;
    # loggers dans l'ordre de distinct()
```
- `_campaign_env` utilise `_routed_deps` ; `_drive_campaign` ouvre `http` + **tous** les loggers
  (`ExitStack`) et les ferme tous. Routing mono-card ⇒ un seul `_card_deps` ⇒ exactement les
  objets d'aujourd'hui.
- Le callable recon garde la MÊME instance de guard (exigence S1b-3 inchangée) ; il n'utilise
  aucune card.
- **Moteur** (S2-3) : `_LLM_PHASES` = `ROUTABLE_PHASES` (importé). Précondition 0 étendue : pour
  chaque phase routable, `deps.guard is env.guard` (existant, I16), **`deps.memory is env.memory`**
  (nouveau) et, si `meta.routing` est non vide, **`deps.card.id == dict(meta.routing)[phase]`**
  (nouveau) — sinon `RuntimeError`, avant toute écriture. Signatures `CampaignEnv`,
  `run_campaign`, `Vertical.*` inchangées.
- Validator : `build_validator_context` reçoit `deps.template`/`deps.card.reasoning` de la card
  `validate` (correct : le contexte est rendu pour le modèle qui le lit) ; ses ENTRÉES (claim,
  `repro_steps`, skill `validate`, specs d'outils) sont inchangées et ne dépendent pas de la card
  hunt.

### S2.5 Gel par campagne, historique des cards, reprise
```python
# campaign/model.py (S2-3)
@dataclass(frozen=True)
class CampaignMeta:                   # champs §S1.4 / §S1.5.2 inchangés, + en DERNIER :
    routing: tuple[tuple[RoutablePhase, str], ...] = ()
    # () ⟺ routing effectif = card_id sur les trois phases (UNE seule représentation) ; sinon
    # TOTAL sur ROUTABLE_PHASES, dans cet ordre, ids non vides, et pas « tous == card_id » ;
    # validé par __post_init__ (donc aussi à from_record et à replace)
def effective_routing(meta: CampaignMeta) -> dict[RoutablePhase, str] | None: ...
    # routing non vide ⇒ dict(routing) ; sinon card_id non vide ⇒ {p: card_id ∀ p} ; sinon None

CardUseEvent = Literal["run", "resume", "reroute"]
@dataclass(frozen=True)
class CardUse:                        # une ligne de state/<t>/campaign_cards.jsonl
    campaign_id: str
    ts: str
    event: CardUseEvent
    iteration: int                    # meta.iterations au démarrage de l'exécution
    routing: tuple[tuple[RoutablePhase, str], ...]   # TOTAL, même mono-card (vérité de CETTE exécution)
    run_ids: tuple[tuple[str, str], ...]             # (card_id, run_id du logger), une par card distincte
    sources: tuple[tuple[str, str], ...] = ()        # (card_id, chemin résolu) — affichage/indice SEULEMENT
    def to_record(self) -> dict[str, Any]: ...       # {"type": "card_use", …}, sort_keys
    @classmethod
    def from_record(cls, record: dict[str, Any]) -> CardUse: ...   # strict (ValueError/TypeError)

# campaign/store.py (S2-3)
class CampaignStore:
    cards_path: Path                                 # state/<t>/campaign_cards.jsonl (gitignoré : state/)
    def append_card_use(self, use: CardUse) -> CardUse: ...
        # verrou exigé (RuntimeError sinon, comme toute écriture du store) ;
        # durable.append_jsonl(cards_path, use.to_record(), repair=True)
    def card_uses(self, campaign_id: str) -> list[CardUse]: ...
        # durable.read_jsonl (queue déchirée ignorée), ordre du fichier, sans verrou

# campaign/engine.py (S2-3)
def new_campaign(store, target, config, *, card_id: str,
                 routing: Mapping[RoutablePhase, str] | None = None) -> CampaignMeta: ...
    # None, ou routing égal à card_id partout ⇒ meta.routing = () ; reste inchangé
```
```json
{"type":"card_use","campaign_id":"cp_…","ts":"…","event":"run","iteration":0,
 "routing":{"surface":"<id-a>","hunt":"<id-b>","validate":"<id-b>"},
 "run_ids":{"<id-a>":"<hex>","<id-b>":"<hex>"},"sources":{"<id-a>":"/…/a.yaml","<id-b>":"/…/b.yaml"}}
```
- **`campaign.json`** : `routing` écrit seulement s'il est non vide ⇒ une campagne mono-card a un
  `campaign.json` **identique** à aujourd'hui ; `from_record` : clé absente ⇒ `()`.
- **`card_id`** : mono-card ⇒ inchangé ; multi-card ⇒ id de la card `hunt` à la création (champ
  d'affichage hérité ; `routing` fait foi) ; jamais modifié ensuite (pas même par `--reroute`).
- La CLI appelle `new_campaign(…, routing=resolved.ids())` **seulement si `not resolved.single`** :
  l'appel mono-card est identique à aujourd'hui.
- **Historique** (solde le suivi §S1.15 « `meta.card_id` après un `resume` multi-modèles ») : la
  CLI écrit UNE ligne `CardUse` par exécution (`run` ⇒ `"run"`, `resume` ⇒ `"resume"` ou
  `"reroute"`), sous le verrou, APRÈS les contrôles de reprise et AVANT `run_campaign`. Fichier
  append-only séparé plutôt que `meta.cards` dans `campaign.json` : `save_meta` réécrit
  `campaign.json` à chaque itération, et les reprises périodiques S4 le feraient croître sans borne
  (ici O(1) par exécution).
- **Reprise** (S2-3 ; **remplace hyp. 52**) :
  1. routing CLI résolu (§S2.3, trois phases requises) ;
  2. `frozen = effective_routing(meta)` ; `None` (meta forgée sans card) ⇒ accepté, note ;
  3. `resolved.ids() != frozen` **sans `--reroute`** ⇒ exit 2, aucune écriture, aucun provider
     construit ; message : routing gelé vs donné par phase + chemins de la dernière `CardUse`
     (`sources`) comme indice de commande ;
  4. avec `--reroute` ⇒ accepté : `meta.routing` ← nouveau (forme canonique, `()` si tout ==
     `card_id`), `CardUse(event="reroute")`. `--reroute` ne touche ni `CampaignConfig` ni
     `lead_key_version` ; c'est la seule modification de routing admise (décision humaine, comme
     `--extend`) ; il n'élargit ni le scope ni les mutations, donc aucun gate ;
  5. égalité ⇒ `CardUse(event="resume")`.
  Campagne antérieure à S2 (`routing` absent, `card_id = X`) : `resume --model X` inchangé ;
  `resume --model Y` ⇒ **exit 2 sauf `--reroute`** (était une note).
- **Affichage** (lecture seule, sans verrou, modèle ni réseau) : `status` texte — routing effectif
  mono-card ⇒ ligne **inchangée** (`model=<id>`) ; sinon `model=<card_id>` devient
  `routing=surface:<a>,hunt:<b>,validate:<b>` ; ajoute `reroutes: <k>` seulement si k > 0.
  `status --json` ajoute `"routing": {phase: id} | null` (effectif), `"card_uses": <n>`,
  `"reroutes": <k>` (ajouts de clés). `review` : inchangé (le `before_report` montre déjà les
  `model_id` hunter/validator).

### S2.6 Comptage de tokens par card (unité S2-4, INCLUSE)
- `bughunter campaign status <t> --tokens [--json]` : lit `campaign_cards.jsonl` (les `run_ids` de
  la campagne) puis `trajectories.jsonl` en flux, de façon tolérante (ligne malformée comptée, comme
  `training.read_steps`), et somme `tokens.prompt`/`tokens.completion` des records dont `run_id` ∈
  run_ids de la campagne, groupés par `model_id`. Texte : `tokens: <id> prompt=<n> completion=<m>
  steps=<s>` + note « server-reported usage (0 when the server omits it) » ; JSON `"tokens": {id:
  {"prompt", "completion", "steps"}}`.
- Fonction pure `campaign/usage.py: card_token_totals(uses: Sequence[CardUse], trajectories: Path)
  -> dict[str, TokenTotals]`. Sans `--tokens` : rien n'est lu, sortie inchangée. Ni verrou, ni
  réseau, ni modèle. **Aucune table de prix** (spécifique au fournisseur ⇒ hors model-agnostique).
- Prérequis : S2-3 (sans `run_ids`, les trajectoires ne sont pas rattachables à la campagne).

### S2.7 Suivis budget (unités S2-5 et S2-6, INCLUSES — Q3) — indépendantes du routing
**S2-5 — plafond de `--max-steps` (suivi §S1.15 « pas de plafond supérieur »)**
```python
# agents/base.py
DEFAULT_MAX_STEPS = 6                 # inchangé
MAX_STEPS_CAP = 20                    # NOUVEAU — symétrique de MAX_ATTEMPTS_CAP = 10
```
- `validate_config` : `max_steps > MAX_STEPS_CAP` ⇒ `ValueError` (⇒ `campaign run` exit 2 ;
  `CampaignConfig.from_record` le rejoue : un `campaign.json` gelé au-delà ⇒ illisible ⇒ exit 2,
  ~~remède `run --new`~~ **CORRIGÉ v1.15.1 (§S2.11)** : `run --new` refuse délibérément un meta
  illisible (rien n'écrase ni n'abandonne un `campaign.json` illisible) ; le remède affiché est
  `mv <campaign.json> <campaign.json>.bak` puis `campaign run` — S1.5-3 livré le même jour,
  exposition minimale). `_step_budget` : même borne
  (`ValueError` avant toute requête, défense en profondeur des `*_one`). `hunt --max-steps > 20` ⇒
  exit 2 (chemin générique, symétrie). `bench --max-steps` **non concerné** (harnais d'éval,
  `SolverConfig` distinct).
- **Pourquoi 20** : (1) > 3× le défaut 6 et ≥ le défaut `bench` 12 avec marge ; (2) l'historique
  ReAct est rogné par l'ancien (`react.py` : « drop oldest history until it fits ») — avec une
  observation pleine ≈ `tool_output_max_tokens` (1500) + action (~100) et un prompt de base ≈ 5K, une
  card 32K (`kv_cache_budget_tokens` 24000, réserve de sortie 4096) garde ≈ 9 observations, une card
  ~64K (~48000) ≈ 24 : au-delà de ~20 pas, sur la fenêtre cible 32–64K, les pas supplémentaires
  travaillent sans leurs premières observations ; (3) coût borné comme `MAX_ATTEMPTS_CAP` : pire
  cas par lead = 10 tentatives × 2 phases × 20 pas × (1 + `MAX_REPAIR_ATTEMPTS` 2) = 1200 appels.

**S2-6 — raison `SCOPE_REFUSED` (suivi §S1.15 « `STEP_BUDGET` mal étiqueté »)**
- **Détection depuis les pas** : `StepResult` (`react.py`) gagne un champ FINAL `outcome: str = ""`
  = la valeur `outcome` déjà journalisée pour ce pas (`"observed"`, `"scope_denied"`,
  `"unknown_tool"`, `"tool_error"`, `"done"`, `"parse_failed"`, `"budget_exceeded"`), posée aux 3
  sites de construction ; aucune requête ni trajectoire modifiée. Helper privé pur
  `pipeline._scope_refused(steps, facts)` : `attempted = [s for s in steps if s.outcome in
  {"observed", "scope_denied", "tool_error"}]` ; vrai ssi `facts is None and attempted and all(
  s.outcome == "scope_denied" for s in attempted)` (toute `DecisionReason` de refus compte :
  hors scope, exclusion, catégorie, fenêtre horaire, rate-limit…). Un refus + une erreur d'outil ⇒
  faux ; uniquement des outils inconnus ⇒ faux (reste `STEP_BUDGET`, I26 intact).
- `HuntOutcome`/`ValidateOutcome` gagnent un champ FINAL `scope_refused: bool = False` ;
  `__post_init__` : `scope_refused ⇒ not probed and not step_budget_exhausted` (HuntOutcome : +
  `hypothesis`/`finding` None) ; dans les `*_one` : `scope_refused = _scope_refused(…)`,
  `step_budget_exhausted = not scope_refused and _budget_exhausted(…)` — la cause la plus précise
  l'emporte.
- **Raisons** (`campaign/model.py`) : `SCOPE_REFUSED_REASONS = frozenset({"SCOPE_REFUSED",
  "EXHAUSTED_SCOPE_REFUSED"})` ; `transition(..., reason=…)` accepte pour `UNPROBED_EVENTS`
  `{None, "STEP_BUDGET", "SCOPE_REFUSED"}` ; raison écrite `SCOPE_REFUSED`, ou
  `EXHAUSTED_SCOPE_REFUSED` si épuisé ; `Transition.__post_init__` et `check_successor` étendus
  exactement comme pour `STEP_BUDGET` (§S1.5.3). **Table §S1.6 : aucune arête nouvelle** —
  `LEGAL_EDGES` (22), destinations, `EXHAUSTED_REASONS`, `EXHAUSTION` inchangés ; lignes 5/8 (+1
  tentative ; épuisement ⇒ `needs_human`, exit 11) ; aucun code de sortie nouveau.
- **Consigne** : hunt ⇒ `derive_feedback("HUNT_UNPROBED", …, cause=None)`, donc le hint existant
  `HINTS["HUNT_UNPROBED"]` = « no request was sent (scope/rate-limit/error); make exactly one
  in-scope probe call » — exact dans ce cas ; **aucun hint nouveau** (`CAUSE_HINTS`, `Cause` et le
  test qui les épingle inchangés). Alternative : `CAUSE_HINTS["SCOPE_REFUSED"]` dédié (exigerait une
  exception nominative sur `tests/test_campaign_step_budget.py:97`). Validate : sans feedback
  (ligne 8), raison seule.
- Moteur : `not out.probed` ⇒ `reason = "SCOPE_REFUSED" if out.scope_refused else "STEP_BUDGET" if
  out.step_budget_exhausted else None` ; `cause` seulement pour `STEP_BUDGET`.
- Affichage : `status` suffixe ` — scope refused (every tool call was denied by the scope guard)`
  sur les lignes `needs_human` concernées, JSON `"scope_refused": [ids]` ; `review` ` last:
  <reason> — scope refused`. Aucune relâche : un refus reste un refus, la re-vérification `in_scope`
  (I2/I16) est inchangée.

### S2.8 Invariants (suite de §S1.5.5 — chacun mutation-testé, sur copie jetable §S1.5.8)
Rattachement : I29 → S2-0/S2-2/S2-3 ; I30–I32, I34 → S2-1/S2-2 ; I33, I35, I36 → S2-3 ; I37 →
S2-4 ; I38 → S2-5 ; I39 → S2-6.
- **I29 Mono-card = octet pour octet** : golden `tests/golden/routing_single_card.json` enregistré
  sur main AVANT tout changement (S2-0) — suite des `CompletionRequest` et des records de
  trajectoire (hors `run_id`/`ts`/`latency_ms`) de `surface`, `hunt` (idor), `validate` et d'un
  `campaign run` e2e hermétique, plus les appends ledgers ; vert sans régénération après S2-2/S2-3,
  pour (a) `--model X` seul et (b) `--routing` dont les trois phases mènent à X (par tier, chemin
  ou default). `deps_for("surface") is deps_for("hunt") is deps_for("validate")` ;
  `OpenAICompatibleProvider`, `make_counter`, `TrajectoryLogger` construits **une** fois ;
  `campaign.json` sans clé `routing`. Golden S1a (I12) vert sans régénération.
- **I30 Chaque phase parle à SA card** : trois cards de test (`model`, endpoint `*.invalid`,
  `temperature`, `max_output_tokens`, `stop` distincts ; l'une `disable_thinking: true`) et un
  faux provider enregistreur par card ⇒ requêtes surface uniquement chez la card surface, hunter
  chez hunt, validator chez validate ; `max_tokens`/`stop`/`temperature`/`top_p` de chaque requête =
  ceux de la card routée ; au niveau payload (vrai `OpenAICompatibleProvider` + `MockTransport`
  injecté) : URL = `endpoint` de la card routée, `model` et champs de thinking de cette card ;
  `Hypothesis.model_id` = card hunt, `ValidatorVerdict.model_id` = card validate, `model_id` des
  trajectoires = card de l'agent. (Permuter deux deps dans le resolver ⇒ rouge.)
- **I31 Partage par identité** : toutes les deps d'une commande partagent `guard`, `memory`,
  `tools`, `tool_specs` (`is`) et `ctx.raw_dir` (égalité) ; `config.build_guard` et `HttpClient`
  construits une fois par commande ; deps à `memory` différente ⇒ `RuntimeError` en précondition
  moteur (guard différent : I16 inchangé).
- **I32 Rejet au chargement, avant toute requête** : `recon`/`report`/`triage` (erreurs explicites), phase inconnue,
  tier non défini, valeur ni tier ni `.yaml`, clé de premier niveau inconnue, `kind`/`version`
  invalides, card absente/invalide, deux cards différentes de même id (y compris `--model` vs
  routing), phase requise sans card ⇒ `RoutingError` ; via la CLI ⇒ exit 2, **zéro**
  construction de provider (espion), zéro requête, aucune écriture sous `state/`. `--routing` avec
  `bench`/`mcp`/`export-dataset` ⇒ exit 2.
- **I33 Routing gelé par campagne** : `run` multi-card écrit `meta.routing` (total) + une
  `CardUse("run")` ; `resume` dont le routing résolu diffère ⇒ exit 2, aucune écriture, aucun
  provider construit ; avec `--reroute` ⇒ `meta.routing` mis à jour + `CardUse("reroute")`,
  `card_id`/config/`lead_key_version` intacts ; campagne pré-S2 + autre `--model` ⇒ exit 2 sans
  `--reroute` ; précondition moteur : `deps.card.id` ≠ `meta.routing[phase]` ⇒ `RuntimeError`.
  (Retirer la comparaison CLI ou moteur ⇒ rouge.)
- **I34 Aucun nom codé en dur** : routing aux tiers nommés arbitrairement (`t1`, `zz`) et cards
  d'ids arbitraires ⇒ fonctionne ; test de scan : aucun `id` ni `model` des `models/*.yaml`, aucun
  nom de tier d'exemple, n'apparaît comme littéral dans `src/bughunter/` hors commentaires/
  docstrings ; `llm/routing.py` n'importe ni `orchestrator` ni `campaign`.
- **I35 Indépendance du validator inchangée** : I3 rejoué avec card hunt ≠ card validate —
  sentinelles feedback et `thought` hunter absentes de TOUTES les requêtes de la card validate ; les
  messages validator d'un run routé (hunt A, validate B) sont identiques à ceux d'un run mono-card
  B à état de ledger égal (aucune fuite inter-card).
- **I36 Trajectoires par card** : un logger par card distincte, `run_id` deux à deux distincts ;
  l'export Training d'un run routé ne perd aucun pas (`(run_id, step)` uniques) ; la `CardUse`
  de l'exécution mappe chaque card id au `run_id` de son logger ; tous les loggers sont fermés en
  fin de commande (y compris sur exception).
- **I37 (S2-4) Tokens** : totaux = sommes des `tokens` des trajectoires de la campagne groupées
  par `model_id` (lignes d'autres runs ignorées, ligne malformée comptée) ; sans `--tokens`, sortie
  `status` octet pour octet inchangée ; ni verrou, ni réseau.
- **I38 (S2-5) Plafond** : `max_steps=21` ⇒ `validate_config` lève, `campaign run --max-steps 21` et
  `hunt --max-steps 21` ⇒ exit 2, `_step_budget(21)` lève avant toute requête ; 20 accepté.
- **I39 (S2-6) `SCOPE_REFUSED`** : outil espion levant `ScopeViolation` à chaque appel sur tout le
  budget ⇒ raison `SCOPE_REFUSED` (pas `STEP_BUDGET`), hint = `HINTS["HUNT_UNPROBED"]` ;
  épuisement ⇒ `EXHAUSTED_SCOPE_REFUSED`, `needs_human`, exit 11 ; un refus + une erreur d'outil ⇒
  pas `SCOPE_REFUSED` ; outil inconnu seul ⇒ `STEP_BUDGET` (I26 inchangé) ;
  `HuntOutcome(scope_refused=True, probed=True)` ou `(scope_refused=True,
  step_budget_exhausted=True)` ⇒ `ValueError` ; `check_successor` refuse `SCOPE_REFUSED` incohérent
  avec l'épuisement ou hors lignes 5/8 ; `LEGAL_EDGES` inchangé.

### S2.9 Plan de tests & unités de commit
Règles communes (héritées de §S1.5.0) : aucun test existant modifié sauf exception nominative ;
golden S1a vert sans régénération ; tests **hermétiques** — I9 (anti-socket) partout, cards de test
écrites dans `tmp_path` (endpoints `*.invalid`), faux providers **par card** injectés par
`monkeypatch.setattr(cli, "OpenAICompatibleProvider", lambda card: fakes[card.id])` (+
`make_counter`, `build_guard` espion), payloads vérifiés via `httpx.MockTransport` ; **aucun appel
de modèle réel** ; fixtures minimales et bénignes (IDOR seul pour les e2e, comme S1a-1 ; aucun
payload).

| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_routing_single_card_golden.py` + `tests/golden/routing_single_card.json` | S2-0 | I29 enregistré sur le code ACTUEL (aucun `src/`) |
| `tests/test_routing.py` | S2-1 | schéma §S2.1, `resolve_routing` (ordre, totalité, collisions d'id), `phase_resolver` (une construction par card, identité, eager, phase non routable), I32 (niveau module), I34 |
| `tests/test_cli_routing.py` | S2-2 | standalone `surface`/`hunt`/`validate` routés (I30 niveau commande), I29 (b), I31, I32 via `main([...])` (espion provider : 0 construction), commandes mono-card refusant `--routing`, en-têtes |
| `tests/test_campaign_routing.py` | S2-3 | I30 moteur (3 cards), I31 précondition `memory`, I33 (run/resume/`--reroute`/pré-S2), I35, I36 (export Training sur trajectoires routées), `CardUse`/`card_uses` (queue déchirée tolérée), `status`/`status --json` |
| `tests/test_campaign_tokens.py` | S2-4 | I37 |
| `tests/test_max_steps_cap.py` | S2-5 | I38 |
| `tests/test_scope_refused.py` | S2-6 | I39 (outil espion bénin, aucune requête HTTP) |

**Exceptions nominatives prévues** : aucune pour S2-0…S2-5 (l'appel `new_campaign` mono-card est
inchangé, donc l'espion `tests/test_cli_campaign.py:430` aussi). S2-6 : si un test existant épingle
l'ensemble exact des raisons acceptées pour `HUNT_UNPROBED`/`VALIDATE_UNPROBED`, ou `STEP_BUDGET`
sur un run tout-refusé, le signaler au reviewer AVANT modification (décision architecte).
**Réalisé (v1.15.1, §S2.11)** : deux exceptions nominatives — `tests/test_cli_routing.py` (deux cas
S2-2, par S2-3) et `tests/test_step_budget.py:333–336` (ordre des champs, par S2-6) ; fichiers de
tests supplémentaires listés en §S2.11.

| Unité | Commit | Fichiers `src/` | Agents | Revue |
|---|---|---|---|---|
| docs | `docs(plan): freeze S2 routing contracts (v1.15)` | — (PLAN seul) | architect | orchestrateur |
| S2-0 | `test(cli): single-card request golden before routing` | aucun | eval-engineer | reviewer (golden vert sur main) |
| S2-1 | `feat(llm): phase routing file and per-card resolver` | `llm/routing.py`, `campaign/model.py` (ré-export `Phase` seul), `models/routing/example.yaml` | core-engineer, eval-engineer | reviewer (I32, I34) |
| S2-2 | `feat(cli): route surface/hunt/validate to per-phase model cards` | `cli.py` | tooling-engineer, eval-engineer | reviewer (I29, I30, I31, I32) |
| S2-3 | `feat(campaign): routing frozen per campaign with card-use history` | `cli.py`, `campaign/{model,store,engine}.py` ; README + SHAKEDOWN | core-engineer, tooling-engineer, eval-engineer | reviewer (I30, I31, I33, I35, I36, I29) |
| S2-4 | `feat(campaign): per-card token totals in status --tokens` | `campaign/usage.py`, `cli.py` | tooling-engineer, eval-engineer | reviewer (I37) |
| S2-5 | `fix(campaign): cap --max-steps at MAX_STEPS_CAP` | `agents/base.py`, `campaign/model.py`, `orchestrator/pipeline.py`, `cli.py` | core-engineer, eval-engineer | reviewer (I38) |
| S2-6 | `fix(campaign): SCOPE_REFUSED reason for all-refused unprobed subtasks` | `orchestrator/{react,pipeline}.py`, `campaign/{model,transitions,engine,checkpoints}.py`, `cli.py` | core-engineer, tooling-engineer, eval-engineer | reviewer (I39, I26/I27 intacts) |

**Ordre FIGÉ** : `docs` → S2-0 (golden) → S2-1 (llm) → S2-2 (CLI standalone) → S2-3 (campagne) →
S2-4 (tokens) → S2-5 (plafond) → S2-6 (`SCOPE_REFUSED`) ; chaque unité verte seule
(`./scripts/check.sh`), revue seule, et ne commence qu'après le PASS reviewer de la précédente.
**Commits directs sur `main`** (Q4), un commit conventionnel par unité, jamais de force-push ; le
PLAN v1.15 est commité SEUL (`docs`) avant S2-0.

### S2.10 Questions S2 — TRANCHÉES (v1.15, 2026-11-30)
1. **Q1 — Tiers** → **tiers NOMMÉS LIBRES, optionnels** *(décision utilisateur)* : étiquettes
   choisies dans le fichier, aucun nom de tier dans le code (I34) ; les chemins directs phase →
   card restent permis. Écartés : paire fixe `cheap`/`strong`, pas de tiers.
2. **Q2 — Surface de configuration** → **fichier `--routing` ET flags
   `--model-surface/--model-hunt/--model-validate`, les flags priment** *(décision utilisateur)* —
   ordre §S2.3.
3. **Q3 — Suivis budget** → (a) **OUI** : S2-5, `MAX_STEPS_CAP = 20` *(décision utilisateur)* ;
   (b) **OUI** : S2-6, raison `SCOPE_REFUSED` avec le hint existant `HINTS["HUNT_UNPROBED"]`
   *(décision utilisateur)*.
4. **Q4 — Git** → **commits directs sur `main`**, un par unité *(décision utilisateur ; continuité
   hyp. 31)*.
5. **Q5 — Phase `report`** → **hors routing, pas d'étape LLM de rapport** *(décision utilisateur)* :
   clé `report` ⇒ erreur ; le rapport reste déterministe (§S1.11).
6. **Q6 — « triage »** → **= `surface`, sans clé alias** *(décision utilisateur)* : une clé
   `triage` est une erreur explicite, comme `recon`/`report` (§S2.1, I32).
7. **S2-4 (`status --tokens` par card)** → **INCLUS** *(décision utilisateur)*.
8. **Défauts architecte confirmés** *(décision utilisateur)* : routing gelé = contrainte (ids),
   pas une source (§S2.3) ; `--reroute`, qui remplace hyp. 52 (hyp. 75) ; historique
   `state/<t>/campaign_cards.jsonl` (hyp. 74) ; fichiers de routing sous `models/routing/`
   (hyp. 68) ; `bench`/`mcp`/`export-dataset` refusent `--routing` (exit 2, hyp. 79).

### S2.11 Dérive d'implémentation acceptée (v1.15.1 — contrat, prévaut sur §S2.1–§S2.9)
Relevée par les engineers/reviewers et vérifiée sur le code de main (f2049a5). Chaque point est
désormais CONTRAT (un changement exige une nouvelle version du PLAN) ; tout le reste de
§S2.1–§S2.9 reste en vigueur. Les helpers dits « privés » ne sont pas des interfaces publiques :
leur NOM peut changer, la RÈGLE qu'ils portent est figée.

**S2-1 — `llm/routing.py` (f823d3a ; élargissement des exceptions par 9a6fed6)**
- **Clés YAML dupliquées refusées** : le fichier est lu par un `SafeLoader` dérivé (même sûreté
  que `safe_load`) qui résout d'abord les clés de fusion `<<` puis refuse toute clé répétée dans un
  mapping ⇒ `RoutingError` ; une clé explicite redéfinie par une fusion `<<` est donc aussi une
  ERREUR (fail closed : une phase/un tier ne peut jamais en écraser un autre en silence).
- **Sections vides = absentes** : `tiers:`, `phases:` ou `default:` de valeur `null` (ou mapping
  vide) ⇒ section absente (pas une erreur).
- **`ResolvedRouting` s'auto-valide** (`__post_init__`) : au moins une phase, phases ⊆
  `ROUTABLE_PHASES`, `origin` couvre exactement les phases routées avec des valeurs ∈
  `RouteOrigin`, et « même id ⇒ même card » est re-vérifié sur l'ENSEMBLE résolu (collision ⇒
  `RoutingError`), quelle que soit la façon dont l'objet est construit.
- **Chargement des cards** : `ModelCardError`, `ValueError`, `TypeError`, `AttributeError`,
  `OSError`, `yaml.YAMLError` et **`RecursionError`** (imbrication pathologique) ⇒ `RoutingError`
  chaînée ; le YAML du fichier de routing lui-même : `YAMLError`/`RecursionError` ⇒
  `RoutingError` (ajout S2-3 : la frontière CLI n'est jamais le seul filet).
- **Suffixe sensible à la casse** : seuls `.yaml`/`.yml` en minuscules désignent un chemin ;
  `X.YAML` n'est ni un chemin ni un nom de tier valide ⇒ erreur.
- **`overrides` pour une phase non requise** : `resolve_routing` les valide (phase routable) puis
  les ignore ; le refus d'un flag inutile est une règle CLI (S2-2 (a) ci-dessous).
- Fichiers de tests : `tests/test_routing.py` (schéma, chargement) + `tests/test_routing_resolve.py`
  (résolution, `phase_resolver`) + helper `tests/_routing_cards.py` (`write_card`,
  `write_routing`) au lieu du seul `test_routing.py` de §S2.9.

**S2-2 — CLI standalone (03cf971)**
- **(a)** un `--model-<phase>` pour une phase que la commande n'exécute pas (p. ex. `hunt
  --model-validate`) ⇒ **exit 2** (« not used by `<cmd>` »), jamais ignoré (décision
  coordinateur).
- **(b)** avertissement stderr quand `--model X` n'est utilisé par aucune phase ET qu'une card
  routée porte l'id de X avec un contenu différent (exécution légale, provenance trompeuse).
- **(c)** `overrides` construits uniquement à partir des flags effectivement donnés.
- **(d)** toute erreur de routing ou de card (toute exception au chargement, `RecursionError`
  incluse) ⇒ exit 2 AVANT `config.build_guard`, tout provider et toute écriture sous `state/`.
- Valeur VIDE de `--model`, `--routing` ou `--model-<phase>` ⇒ exit 2 (jamais lue comme absente).
- Indice `next:` : flags répétés dans l'ordre `--model`, `--routing`, `--model-<phase>` (seul le
  flag de la phase suivante ; celui d'une autre phase y serait refusé), + placeholder
  `--model-<phase> <card.yaml>` si aucun ne donne de card à cette phase.
- Helpers d'assemblage (forme §S2.4 respectée) : `_SharedRuntime`, `_shared_runtime`,
  `_card_deps`, `_build_deps`, `_routed_deps` (tout-ou-rien : sur échec d'une card, `http` et les
  providers déjà construits sont fermés), `_close_provider`.

**S2-3 — gel par campagne (9a6fed6)**
- `cli.py` importe le helper PRIVÉ `campaign.model._canonical_routing` (seule forme canonique :
  `()` si `None` ou tout == `card_id`, sinon tuple TOTAL ordonné) — import privé accepté.
- **`CardUse`** : `run_ids` = EXACTEMENT les cards routées dans l'ordre de `distinct()` ;
  `sources` = sous-ensemble de ces cards, même ordre ; ids de paires non vides et uniques ;
  `from_record` remet les paires dans l'ordre du routing (insensible à `sort_keys`), clé inconnue
  ou id hors routing ⇒ erreur ; `ts=""` ⇒ horodaté par le store.
- **`sources` best-effort** : chemins des cards issus du flag, de `--model` ou d'une RELECTURE du
  fichier de routing ; tout problème ⇒ pas de chemin (jamais une erreur) ; indice seulement.
- **Contrôle d'id de card du moteur seulement en multi-card** (`meta.routing` non vide) ; le
  contrôle d'identité `memory` (I31) s'applique toujours.
- **`--reroute` sans changement** ⇒ note « routing unchanged …; --reroute ignored » + reprise
  ordinaire (`CardUse("resume")`). Meta sans card (`effective_routing` = `None`) ⇒ note, accepté
  (`"reroute"` si `--reroute`).
- **Ordre fail-safe** au `resume` : `CardUse` écrite AVANT l'unique réécriture de `campaign.json`
  (reroute et/ou `--extend`) ⇒ un crash entre les deux laisse un reroute COMPTÉ mais non APPLIQUÉ
  (le `resume` suivant le redemande), jamais l'inverse. Au `run`, `new_campaign` crée le meta puis
  la `CardUse` est écrite.
- **`_BUILD_ERRORS = (TokenizerUnavailable, UnknownTemplateError, ValueError, OSError)`** lors de
  la construction du runtime ⇒ exit 2 (« cannot build the model runtime »), tout fermé, rien
  écrit ; toute autre exception = bug, propagée avec sa trace (`_routed_deps` ferme quand même ce
  qu'il a construit). Runtime construit ENTIÈREMENT avant la première écriture (y compris avant
  l'abandon de l'ancienne campagne par `run --new`). `ExitStack` + `_close_runtime` (ferme `http`
  et chaque provider distinct) sur tout échec avant `_drive_campaign`.
- **`status`** affiche le routing EFFECTIF : mono-card ⇒ `model=<id effectif>` (inchangé ; `-` si
  aucun) ; multi ⇒ `routing=surface:<a>,hunt:<b>,validate:<c>` ; `campaign_cards.jsonl` est lu
  par `status` (compte `card_uses`/`reroutes`) : une ligne corrompue au milieu ⇒ exit 2
  « unreadable ». Indices `resume` d'`approve`/`requeue` : chemins de la dernière `CardUse`, sinon
  placeholder `--routing <routing.yaml>` (mono-card : `--model <card.yaml>` inchangé).
- **Exception nominative** : `tests/test_cli_routing.py` — deux cas S2-2 « not supported yet »
  (campagne multi-card refusée) mis à jour : l'un retiré (légal depuis S2-3), l'autre attend le
  refus du routing GELÉ.
- **`resume` à routing différent sans `--reroute`** ⇒ exit 2 ; seul `.campaign.lock` est
  (ré)écrit (verrou), aucun autre fichier.

**S2-4 — `status --tokens` (1b37942)**
- JSON : clés `"tokens"` ET **`"tokens_malformed": <n>`** ; texte : ligne `tokens: <n> malformed
  trajectory line(s) not counted` si n > 0 ; **`tokens: (no card use recorded)`** si aucune
  `CardUse`.
- Dédoublonnage `(run_id, step)` : **la première occurrence VALIDE gagne** (une copie manuelle
  n'est ni recomptée ni malformée), comme `training.read_steps`.
- Dernière ligne déchirée (`durable.torn_tail`, y compris trop imbriquée pour être décodée) ⇒
  ignorée SANS être comptée malformée ; ligne du milieu indécodable / non-objet / sans `run_id`
  ⇒ malformée ; record de la campagne à `step`/`model_id`/`tokens` invalides ⇒ malformé.
- Helpers publics de `campaign/usage.py` : `read_token_usage(uses, traj) -> CampaignTokenUsage
  (totals, malformed)`, `campaign_run_ids`, `TokenTotals` ; `card_token_totals` (signature §S2.6)
  = `read_token_usage(...).totals`. Fichier absent ⇒ toutes les cards à zéro ; autre `OSError` ⇒
  exit 2.
- Totaux **par card (`model_id`)**, pas par phase (cards connues dans l'ordre de première
  utilisation, puis tout autre `model_id` de la campagne, trié).
- Helper de tests `tests/_campaign_routing_fixtures.py` (`make_cw`, fonction et non fixture).

**`memory/durable.py` (c723009)**
- `RecursionError` au décodage ⇒ ligne **indécodable** : dernière ligne sans `\n` trop imbriquée
  ⇒ déchirée (ignorée, tronquée par la réparation) ; ligne du milieu ⇒ `ValueError` chaînée
  (« JSON nested too deeply to decode »), jamais un `RecursionError` brut. Tests :
  `tests/test_ledger_durable_recursion.py`.

**S2-5 — plafond (9526a8d)**
- `MAX_STEPS_CAP = 20` vit dans **`agents/base.py`**, ré-exporté par `campaign.model` (à côté de
  `MAX_ATTEMPTS_CAP`).
- **Point d'étranglement unique** : `RuntimeAgent.make_task` refuse (`ValueError`) bool, non-int et
  toute valeur hors `1..20` ; il couvre `hunt` CLI, le `hunt` MCP et les `*_one` (via
  `_step_budget`) ; `bench` construit sa `Task` directement (non concerné).
- `hunt --max-steps` : borne BASSE 1 aussi (`1..20`), contrôlée avant toute card/provider/requête.
- **Remède d'un `campaign.json` illisible** : ligne `remedy: move it aside, e.g. \`mv <meta>
  <meta>.bak\`, then \`campaign run\`` — **corrige §S2.7** (« remède `run --new` ») : `run --new`
  refuse délibérément un meta illisible (rien n'écrase ni n'abandonne un meta illisible).

**S2-6 — `SCOPE_REFUSED` (f2049a5)**
- `StepResult.outcome` (champ FINAL, défaut `""`) posé aux 3 sites ; helpers privés
  `_ATTEMPTED_OUTCOMES`, `_scope_refused`, `_budget_cause` (pipeline), `_unprobed_reason` (moteur).
- `campaign/transitions.py` : table **`_UNPROBED_CAUSES`** `{cause: (raison, raison épuisée)}`
  (`STEP_BUDGET`, `SCOPE_REFUSED`) ; `check_successor` accepte sur les lignes 5/8 **n'importe
  quelle** raison de cause, sous sa forme épuisée ssi l'item est épuisé (il ne sait pas quelle
  cause l'appelant a donnée ; la cohérence d'épuisement reste vérifiée).
- `status --json` `"scope_refused"` liste les items de **tout statut** dont la dernière raison
  ∈ `SCOPE_REFUSED_REASONS` ; **aucune ligne récapitulative** texte (seul le suffixe des lignes
  `needs_human`) ; `ValidateOutcome` ne vérifie que `scope_refused ⇒ not probed and not
  step_budget_exhausted`.
- **Exception nominative** : `tests/test_step_budget.py:333–336` — l'ordre des champs épinglé
  devient `[..., "step_budget_exhausted", "scope_refused"]` (Hunt et Validate).
- **MCP (avis A1 de la revue S2-5)** : le `hunt` MCP passe `max_steps` BRUT à `make_task` ⇒
  bool/str/float/inf/null ⇒ résultat `isError` propre ; `"7"` n'est plus converti en 7.

---

## Incrément S2.5 — durcissement post-S3-1 (FIGÉ v1.18, 2026-11-30)

> **Statut v1.18.2 : LIVRÉ sur main** — S2.5-1 867552a, a824ce6 (correctif de test `burp`
> stdio, hors contrat), S2.5-2 d0f8f33, S2.5-3 8bbca15 ; gate `./scripts/check.sh` vert (3849
> tests, 1 skip) ; dérive d'implémentation acceptée comme contrat en **§H.8** (prévaut sur
> §H.1–§H.7) ; trois suivis §S1.15 SOLDÉS, quatre nouveaux OUVERTS.
>
> **Statut : FIGÉ (v1.18, 2026-11-30)**, amendé v1.18.1. Base : main `275fcbf` (S3-0 d1e384d et
> S3-1 275fcbf commités). **S3 reste EN PAUSE** au point d'arrêt Q8 : le gel du format
> **v1.17.1** (`item_fields`, `paging`, `DEFAULT_TOOL_NAMES`, `SUPPORTED_PROTOCOL_VERSIONS`)
> attend toujours la sortie `burp doctor --item-shape` de l'utilisateur ; S2.5 ne modifie aucun
> contrat S3, ni `src/bughunter/integrations/**`, ni `src/bughunter/mcp/**`. **S4 inchangé
> (PROPOSÉ).** Solde trois suivis « Suivis S2 » de §S1.15 : `TrajectoryLogger` sans réparation de
> queue (S2.5-1), `SCOPE_REFUSED` après envois partiels (S2.5-2), remède `mv` pouvant écraser un
> `.bak` (S2.5-3). **Numérotation §H.x** (H = durcissement) pour ne pas confondre avec §S2.5
> (« gel par campagne », sous-section de l'incrément S2). En cas de conflit, §H prévaut sur
> §S2.7/§S2.11 (S2-6 : `_scope_refused`, `_UNPROBED_CAUSES`, affichage) et sur §S2.11 (S2-5 :
> ligne de remède) ; tout le reste de §S1.x/§S1.5.x/§S2.x reste en vigueur. Noms, signatures,
> chaînes affichées, invariants et ordre des unités sont contractuels ; les helpers dits
> « privés » peuvent changer de NOM, pas de RÈGLE.

### H.0 Décisions utilisateur (FIGÉES) et règles communes
1. **Logger de trajectoires** : avant CHAQUE append (correction coordinateur v1.18, hyp. 102 ; la
   version initiale « premier append d'une session » n'était pas une décision utilisateur), sous verrou,
   réparer la dernière ligne déchirée par `durable.repair_tail` (queue incomplète tronquée ; queue
   complète terminée par `\n`) ; jamais de rejeu ni de complétion d'un record partiel ; une ligne
   corrompue au milieu reste intacte (les lecteurs gardent leurs règles) ; fsync comme
   `durable.append_jsonl`. Acceptation : trajectoire déchirée → nouvel append → `campaign status
   --tokens` compte chaque record complet, y compris le nouveau, sans ligne malformée.
2. **Refus exact** : `scope_denied` = refus du guard avec ZÉRO requête émise pendant CET appel
   d'outil ; `partial_refused` = refus après ≥ 1 requête émise dans le même appel. Raison dédiée
   `PARTIAL_REFUSED` (+ `EXHAUSTED_PARTIAL_REFUSED`) sur les lignes 5/8 seulement, même chemin non
   sondé, hint fixe « some requests were sent before a refusal (e.g. rate limit); retry later » ;
   précédence §H.2(c) ; aucune arête, aucun code de sortie, `LEGAL_EDGES` = 22 ; affichage
   « partial: requests sent before a refusal ».
3. **Remède** : ne jamais suggérer une cible existante — premier nom libre parmi `<meta>.bak`,
   `<meta>.bak.1`, … (borné), sinon horodaté ; quoté `shlex` ; n'écrit toujours rien.

**Règles communes** (héritées de §S1.5.0 / §S2.9 / §S3.10) : aucun test existant modifié hors
exceptions nominatives §H.6 ; goldens S1a (I12), I29 (`tests/golden/routing_single_card.json`) et
S3-0 (`tests/golden/burp_off.json`) verts **sans régénération** ; tests **hermétiques** (fixture
anti-socket I9 partout, `httpx.MockTransport` comme transport, providers scriptés, aucun modèle
réel, aucun Burp) ; fixtures **bénignes** (hôtes `*.example`/`*.invalid`, aucun payload armé,
identités factices) ; mutation-testing sur copie jetable (§S1.5.8) avec purge des `__pycache__` +
`PYTHONDONTWRITEBYTECODE=1` ; aucun nouvel outil, payload, commande, flag ni code de sortie ;
schémas §7 inchangés ; schéma de trajectoire §10 inchangé (seule une nouvelle VALEUR d'`outcome`/
`result`) ; `git diff` vide sur `src/bughunter/mcp/` et `src/bughunter/integrations/` dans
chaque unité.

### H.1 Logger de trajectoires crash-safe (unité S2.5-1)
> **v1.18.1 (décision coordinateur, prévaut sur v1.18)** : aucun fichier verrou. v1.18 figeait un
> verrou `<dossier>/.<name>.lock` et affirmait qu'aucun test n'épinglait l'ensemble des fichiers
> d'état après une commande à pas LLM : c'était FAUX — les goldens **I29**
> (`tests/golden/routing_single_card.json`) et **S3-0** (`tests/golden/burp_off.json`)
> enregistrent cet ensemble, et un nouveau fichier les casserait. Aucune régénération de golden.

```python
# eval/logger.py (S2.5-1)
class TrajectoryLogger: ...
    # Signatures publiques INCHANGÉES (constructeur, open, close, __enter__/__exit__, next_step,
    # log_step, write) ; seul le comportement d'append ci-dessous change.
    # open() : descripteur BINAIRE SANS TAMPON en ajout, open("ab", buffering=0) (O_APPEND) sur
    # path — créé vide s'il manque, comme aujourd'hui ("a" texte → "ab" non tamponné : octets
    # écrits identiques, UTF-8 encodé par le logger ; boucle d'écriture jusqu'au dernier octet).
# memory/durable.py : repair_tail / fsync_dir RÉUTILISÉS tels quels. Un helper de verrou
# (p. ex. flock sur un fd) PEUT y être ajouté ou rester privé au logger — FACULTATIF, non figé ;
# ledger_lock inchangé. trajectory_lock_path (v1.18) : SUPPRIMÉ.
```
Règles FIGÉES :
- **Session** = d'un `open()` (explicite, ou paresseux au premier `write`) jusqu'au `close()`
  suivant ; un `open()` après `close()` ouvre une NOUVELLE session (nouvelle réparation).
  `open()` garde son comportement (dossiers parents créés, descripteur en ajout, fichier créé
  vide s'il manque).
- **Chaque append** (`write`, donc `log_step`) s'exécute ENTIÈREMENT sous
  `fcntl.flock(<fd "ab" du logger>, LOCK_EX)` (bloquant) — verrou sur le fichier de trajectoires
  LUI-MÊME, tenu pour CET append seulement puis `LOCK_UN` :
  (0) **contrôle d'identité** sous verrou : `os.fstat(fd)` comparé à `os.stat(path)` sur
  `(st_dev, st_ino)` ; s'ils diffèrent (fichier remplacé/renommé depuis `open()`) ou si `path`
  n'existe plus ⇒ **réparation SAUTÉE** + `logging.getLogger("bughunter.eval").warning` (nom du
  fichier, jamais de contenu) — on ne tronque jamais un fichier que le verrou ne couvre pas ;
  l'append se fait quand même sur le descripteur (comportement d'ajout actuel) ;
  (1) sinon `durable.repair_tail(path)` avant CHAQUE append (il ouvre son propre descripteur
  `r+b` ; `flock` étant consultatif, la troncature ne requiert pas le verrou sur ce second
  descripteur — c'est le verrou du logger qui exclut les autres écrivains) ;
  résultat ≠ `"clean"` ⇒ `logging.getLogger("bughunter.eval").warning` (nom du fichier +
  résultat, jamais de contenu) ; (2) UNE écriture de `record.to_json_line() + "\n"` — **octets
  inchangés** (ordre des champs §10, séparateurs compacts, `ensure_ascii=False` ; jamais
  `append_jsonl`, dont `sort_keys` changerait les lignes, hyp. 103) ; boucle d'écriture (sans tampon, erreur si aucune progression) ; `os.fsync` du
  descripteur ; (3) **premier append de la session** ⇒ `durable.fsync_dir(path.parent)` une fois
  (couvre la création du fichier par `open()`). **O_APPEND** : chaque `write` du descripteur `"ab"`
  est positionné à la fin COURANTE du fichier, donc après une troncature de réparation la ligne
  tombe juste après le dernier `\n` conservé (jamais de trou ni d'écriture à l'ancienne
  position). **Descripteur SANS tampon** (`open("ab", buffering=0)` + boucle d'écriture sur les
  écritures partielles) : un append qui échoue (ENOSPC/EFBIG/EIO…) ne laisse AUCUN octet en
  mémoire — l'exception remonte, rien n'est rejoué ni complété plus tard (ni par un append
  suivant, ni par `close()`) ; ses octets partiels éventuellement écrits sont une queue déchirée,
  réparée (tronquée) sous verrou au prochain append, de cette session ou d'une autre. Un `write` refusé par la validation (TypeError/
  ValueError) n'écrit rien (ni réparation, ni ligne) et ne compte pas comme premier append de la
  session (pour `fsync_dir`).
- **Sans fcntl** : aucun verrou ⇒ **aucune réparation** (jamais tronquer sans verrou, §S1.5.1) ;
  append + fsync quand même.
- **Limites connues (v1.18.1)** : (i) le verrou est **consultatif** — il n'exclut que les écrivains
  coopérants (`TrajectoryLogger`) ; un `>>` manuel ou un autre outil n'est pas exclu (même limite
  que `.ledger.lock`, §S1.5.1) ; (ii) un échec de `flock` (p. ex. ENOLCK/EOPNOTSUPP sur certains
  NFS/FUSE) fait désormais LEVER l'append de trajectoire (`OSError` propagée, rien écrit), comme
  `ledger_lock` pour les ledgers — aucune écriture silencieuse sans verrou ; cible = système de
  fichiers local POSIX ; (iii) petite fenêtre de course entre `os.stat(path)` (contrôle
  d'identité) et la réouverture du chemin par `repair_tail` : un remplacement du fichier par un
  écrivain NON coopérant dans cet intervalle n'est pas détecté — acceptée, relève de la limite (i)
  (les écrivains coopérants ne remplacent jamais le fichier).
- **Réparation = `repair_tail` SEULE** (§S1.5.1/§S1.5.8) : queue déchirée ⇒ tronquée après le
  dernier `\n` ; objet complet sans `\n` (ou queue blanche) ⇒ UN `\n`. Jamais de rejeu ni de
  complétion d'un record partiel. Une ligne corrompue AU MILIEU n'est ni lue ni touchée par le
  logger ; les lecteurs gardent leurs règles (`campaign/usage.py` : malformée comptée ;
  `training.read_steps` : malformée comptée/ignorée ; `durable.torn_tail` pour la dernière).
- **Réparation avant CHAQUE append, chaque append sous verrou** (hyp. 102) : une réparation par
  une autre session (autre processus, autre card) ne tronque jamais un append en cours ; une queue
  déchirée par un autre écrivain tué pendant qu'une session longue continue est réparée à l'append
  suivant de cette session. Coût sur queue propre : lecture d'un octet (`repair_tail`).
  `fsync_dir` reste une fois par session.
- **Verrou = `flock` du fichier lui-même** (hyp. 101), **feuille** : on n'acquiert aucun autre
  verrou en le tenant ; il peut être pris sous `.campaign.lock` ; jamais imbriqué avec
  `.ledger.lock` (le logger n'écrit pas pendant un append `Memory`, et inversement). `flock` porte
  sur la description de fichier ouverte : les loggers par card d'une campagne routée (même
  `trajectories.jsonl`, même processus, un descripteur chacun) s'excluent mutuellement comme deux
  processus ; leurs appends étant séquentiels et le verrou relâché après chacun, aucune
  imbrication ni auto-interblocage. Aucun autre code de `src/` ne pose de `flock` sur un fichier
  de trajectoires.
- **Seul écrivain** : `TrajectoryLogger` est le SEUL code de `src/` qui écrit un fichier de
  trajectoires (construit par `cli._card_deps`, `mcp/runtime.py`, `eval/xbow_solver.py`) ⇒ la
  correction couvre toutes les commandes sans toucher `mcp/` ni le solver.
- **Import** : `eval/logger.py` importe `bughunter.memory.durable` (stdlib seule ; aucun cycle :
  `memory/` n'importe ni `eval` ni `orchestrator`) ; docstring du module mise à jour.
- **Aucun nouveau fichier** (v1.18.1) : S2.5-1 ne crée aucun fichier sous `state/` (ni `.lock`,
  ni tmp) ; l'ensemble des fichiers d'état après toute commande est celui d'avant S2.5-1.
  **Correction de v1.18** : des tests épinglent bien cet ensemble après des commandes à pas LLM —
  les goldens **I29** (`tests/golden/routing_single_card.json`) et **S3-0**
  (`tests/golden/burp_off.json`) ; ils doivent rester verts **sans régénération** (I52).

### H.2 Refus exact `scope_denied` / `partial_refused` (unité S2.5-2)
**(a) Compteur d'émission — `tools/http.py`**
```python
class HttpClient:
    @property
    def sent_count(self) -> int: ...
        # Nombre MONOTONE de requêtes REMISES au transport par CE client depuis sa construction
        # (jamais remis à zéro ni décrémenté). +1 dans request(), APRÈS la décision allow du
        # guard et identify(), IMMÉDIATEMENT AVANT self._client.request(...) : un refus du guard
        # n'incrémente pas ; une erreur de transport (connexion, délai, protocole) a déjà compté
        # (« peut-être émise », hyp. 104). get() passe par request().
```
- **Aucun autre chemin d'émission vers la cible** : `HttpClient.request` est la seule méthode qui
  appelle le transport `self._client` (hors `close`) ; tous les outils de `build_runtime_tools`
  (`http_probe`, `recon_probe`, `idor/cmdi/xss/sqli/csrf_probe`) reçoivent le MÊME `HttpClient`
  partagé (I31) et n'ont aucun autre transport ; `tools/auth.py` passe par `http.request`.
  Hors compteur par construction : `tools/recon/external.py` (sous-processus de la recon
  déterministe, jamais un outil ReAct), le canal Burp (§S3.1 : jamais vers la cible, jamais un
  outil), le provider LLM (pas du trafic cible).
- Hypothèse d'exécution (vérifiée) : les appels d'outils d'une commande sont SÉQUENTIELS sur un
  `HttpClient` (CLI, campagne ; MCP stdio sériel) ⇒ le delta mesuré autour d'un `tool.run` est
  celui de cet appel.

**(b) Couture — `orchestrator/react.py`, `orchestrator/pipeline.py`, `cli.py`**
```python
# orchestrator/react.py
SentCounter = Callable[[], int]                       # alias public (type seul)
def run_react(task, *, card, provider, template, budget, guard, tools, tool_specs, ctx, logger,
              agents_md="", skill_md="", reasoning="never", skills_root=None, base_messages=None,
              sent_count: SentCounter | None = None) -> list[StepResult]: ...
    # mot-clé FINAL ; None ⇒ comportement ACTUEL octet pour octet (toute ScopeViolation ⇒
    # "scope_denied"). mcp/runtime.py et eval/xbow_solver.py ne le passent pas (hyp. 106).

# orchestrator/pipeline.py
@dataclass
class RuntimeDeps:
    ...                                               # champs existants inchangés, même ordre
    sent_count: SentCounter | None = None             # champ FINAL ; _subtask le passe à run_react

# cli.py
#   _card_deps : RuntimeDeps(..., sent_count=lambda: shared.http.sent_count) — le MÊME HttpClient
#   que les outils (I31) ; la branche `hunt` sans famille (run_react direct, « seeds ») passe
#   sent_count=deps.sent_count.
```
Règle dans `run_react`, branche « outil connu » (les autres branches sont inchangées) :
```
before = sent_count() if sent_count is not None else 0          # lu juste avant tool.run
try:    observation = tool.run(call.args, guard, ctx)           # → "observed" (inchangé)
except ScopeViolation as sv:
    sent = (sent_count() - before) if sent_count is not None else 0
    sent == 0 ⇒ summary = f"scope denied [{sv.decision.reason}]: {sv.decision.detail}"   # INCHANGÉ
               result = outcome = "scope_denied"
    sent >= 1 ⇒ summary = (f"scope denied after {sent} request(s) sent "
                           f"[{sv.decision.reason}]: {sv.decision.detail}")              # hyp. 109
               result = outcome = "partial_refused"
except (ValueError, RuntimeError, httpx.HTTPError): → "tool_error" (inchangé)
```
- Dans les deux cas : `observation = None`, `raw_ref = ""` ; les réponses déjà reçues par l'outil
  sont PERDUES pour l'agent (aucun fait, aucune evidence) ⇒ un envoi partiel ne produit jamais
  d'hypothèse ni de finding (§9). Le résumé passe par `_observation` (scrub + plafond) comme
  aujourd'hui ; `[<reason>]` est conservé (nuance `RATE_LIMITED` de l'export).
- `StepResult.outcome` : valeurs documentées + `"partial_refused"` ; trajectoire : même schéma,
  `outcome = result = "partial_refused"`.

**(c) Détection — `orchestrator/pipeline.py`** (helpers privés ; RÈGLES figées)
```
_ATTEMPTED_OUTCOMES = {"observed", "scope_denied", "partial_refused", "tool_error"}
_REFUSED_OUTCOMES   = {"scope_denied", "partial_refused"}
_scope_refused(steps, facts)   = facts is None and attempted and all(o == "scope_denied" …)
_partial_refused(steps, facts) = facts is None and attempted and all(o in _REFUSED_OUTCOMES …)
                                 and any(o == "partial_refused" …)
_budget_cause(steps, facts, n) = not _scope_refused(…) and not _partial_refused(…)
                                 and _budget_exhausted(…)
```
| Appels tentés (facts `None`) | `scope_refused` | `partial_refused` | `step_budget_exhausted` |
|---|---|---|---|
| aucun (outils inconnus, `final`, échec de parse…) | F | F | règle §S1.5.3 (I26 inchangé) |
| tous `scope_denied` | **T** | F | F |
| tous ∈ {`scope_denied`, `partial_refused`}, ≥ 1 `partial_refused` | F | **T** | F |
| ≥ 1 `observed` ou `tool_error` (mixte) | F | F | règle §S1.5.3 (STEP_BUDGET / non sondé simple, comme aujourd'hui) |

`facts` non `None` ⇒ sondé, les trois à F.

`HuntOutcome` / `ValidateOutcome` : champ FINAL **`partial_refused: bool = False`** (après
`scope_refused`) ; `__post_init__` : `partial_refused ⇒ not probed and not step_budget_exhausted
and not scope_refused` (HuntOutcome : + `hypothesis`/`finding` `None`) sinon `ValueError` ; les
10 `*_one` posent `partial_refused=_partial_refused(steps, facts)` à côté de `scope_refused` (même
sites, §S2.11).

**(d) Campagne — `campaign/{model,transitions,feedback,engine}.py`**
- `model.py` : `PARTIAL_REFUSED_REASONS = frozenset({"PARTIAL_REFUSED",
  "EXHAUSTED_PARTIAL_REFUSED"})` (exporté à côté de `SCOPE_REFUSED_REASONS`) ;
  `Transition.__post_init__` : pour `UNPROBED_EVENTS`, `allowed |= STEP_BUDGET_REASONS |
  SCOPE_REFUSED_REASONS | PARTIAL_REFUSED_REASONS`. `EXHAUSTED_REASONS`, `EXHAUSTION`,
  `LEGAL_EDGES` (22), destinations : **inchangés**.
- `transitions.py` : `_UNPROBED_CAUSES["PARTIAL_REFUSED"] = ("PARTIAL_REFUSED",
  "EXHAUSTED_PARTIAL_REFUSED")` — seule modification ; `transition(..., reason=…)` accepte donc
  pour les lignes 5/8 `{None, "STEP_BUDGET", "SCOPE_REFUSED", "PARTIAL_REFUSED"}` (tout autre
  événement ⇒ `IllegalTransition`) ; `check_successor` étendu par la table (forme épuisée ssi
  l'item est épuisé, §S2.11), rien d'autre.
- `feedback.py` : `CAUSE_HINTS["PARTIAL_REFUSED"] = "some requests were sent before a refusal (e.g.
  rate limit); retry later"` (71 caractères) ; `Cause = Literal["STEP_BUDGET", "PARTIAL_REFUSED"]` ;
  `_hints_for` inchangé dans sa règle (toutes les valeurs de `CAUSE_HINTS` pour un événement non
  sondé) ⇒ l'entrée dérivée re-valide par `_derived_parts` ; pire entrée toujours 137 caractères
  (cause `STEP_BUDGET`), marge ≥ 103 sous `FEEDBACK_MAX_CHARS` = 240. `HINTS` inchangé : un
  `SCOPE_REFUSED` garde `HINTS["HUNT_UNPROBED"]` (« no request was sent … », exact pour lui).
- `engine.py` : hunt (ligne 5) `cause = "STEP_BUDGET" if out.step_budget_exhausted else
  "PARTIAL_REFUSED" if out.partial_refused else None` ; `_unprobed_reason(out)` = `"SCOPE_REFUSED"`
  si `scope_refused`, sinon `"PARTIAL_REFUSED"` si `partial_refused`, sinon `"STEP_BUDGET"` si
  `step_budget_exhausted`, sinon `None`. Validate (ligne 8) : raison seule, aucun feedback
  (structurel, inchangé). Épuisement ⇒ `needs_human` + `EXHAUSTED_PARTIAL_REFUSED`, exit 11.

**(e) Affichage — `cli.py` (`status`), `campaign/checkpoints.py` (`review`)** — chaînes FIGÉES
- `status` texte : ligne `needs_human: <id> (<reason>)` suffixée de
  ` — partial: requests sent before a refusal` si `reason ∈ PARTIAL_REFUSED_REASONS` ; aucune ligne
  récapitulative (comme `SCOPE_REFUSED`).
- `status --json` : nouvelle clé `"partial_refused": [ids]` — items de TOUT statut dont la dernière
  raison ∈ `PARTIAL_REFUSED_REASONS` (placée après `"scope_refused"`) ; clés existantes inchangées.
- `review` : ` last: <reason> — partial: requests sent before a refusal` (même place que la ligne
  `scope refused`).

**(f) Export Training — `training/export.py` + `training/README.md`** (hyp. 108)
- `DENIED_OUTCOMES = frozenset({"scope_denied", "partial_refused"})` (`DENIED` conservé) ; règle 2
  de `label_episode` : `denied = [i … if st.outcome in DENIED_OUTCOMES]` — mêmes branches, mêmes
  raisons : hors scope ⇒ MAUVAIS `wasted_denied` (blâme le premier appel refusé hors
  rate-limit) ; résumé contenant `RATE_LIMITED` ⇒ MAUVAIS `wasted_rate_limited` sur la dernière
  action (NON labellisé en `--strict-labels`). Aucune nouvelle raison ni classe ;
  `MALFORMED_OUTCOMES`, `TERMINAL_OUTCOMES`, frontières d'épisode inchangées ; un
  `partial_refused` n'est jamais une « observation réussie » (ne rachète pas un refus antérieur).
  README : ligne 2 du tableau « `scope_denied` / `partial_refused` ». Tests d'export existants
  verts sans modification.

### H.3 Remède à nom de sauvegarde libre (unité S2.5-3)
`cli._load_campaign` (helper privé, p. ex. `_free_backup_suffix(meta_path, *, now) -> str | None`,
horloge injectable ; RÈGLE figée, hyp. 110) :
- Candidats, dans l'ordre : `.bak`, `.bak.1`, …, `.bak.99` (100 candidats) ; retenu = le premier
  pour lequel `os.path.lexists(str(meta_path) + suffix)` est faux (un lien symbolique pendant
  compte comme existant). Au-delà : `.bak.<UTC %Y%m%dT%H%M%SZ>`, vérifié aussi ; s'il existe ⇒
  `None`.
- Ligne : `       remedy: move it aside, e.g. \`mv {q} {q}{suffix}\`, then \`campaign run\`` avec
  `q = shlex.quote(str(meta_path))` — suffixe ACCOLÉ au chemin quoté (caractères sûrs) ⇒ avec
  `.bak` libre, ligne **octet pour octet identique à S2-5** (`tests/test_max_steps_cap.py` vert sans
  modification). `None` ⇒ `       remedy: move it aside to an unused name, then \`campaign run\``.
- Calculé au moment du message ; **n'écrit, ne crée, ne renomme rien** ; code de sortie inchangé ;
  pas de `mv -n`. La course entre le message et le `mv` de l'utilisateur est hors périmètre
  (conseil, pas action). Sans rapport avec les `.bak.N` de `compact_ledger` (ledgers mémoire).

### H.4 Invariants (suite de §S3.9 — chacun mutation-testé, sur copie jetable §S1.5.8)
Rattachement : I51, I52 → S2.5-1 ; I53–I57 → S2.5-2 ; I58 → S2.5-3.
- **I51 Réparation de queue de trajectoire** : (a) k records complets + fragment déchiré final,
  puis un logger neuf appende ⇒ fichier = k lignes inchangées + la nouvelle, `durable.read_jsonl`
  sans erreur ; (b) dernier record complet sans `\n` ⇒ terminé, puis la nouvelle ligne (aucun
  record recollé) ; (c) ligne corrompue au milieu ⇒ les octets antérieurs à l'append sont
  préservés tels quels ; (d) `repair_tail` appelé exactement N fois pour N appends (espion), y
  compris dans une MÊME session ; **session longue** : logger A appende, un fragment déchiré est
  ajouté au fichier (autre écrivain tué), A appende de nouveau ⇒ fragment tronqué, aucune ligne
  malformée, les deux records de A présents ; un `write` invalide n'appelle pas `repair_tail` ;
  (e) appelé verrou tenu (espion sur `fcntl.flock` : `repair_tail` et l'écriture surviennent entre
  `LOCK_EX` et `LOCK_UN` sur le descripteur du logger) ; sans fcntl (fcntl indisponible simulé) ⇒
  jamais appelé ; (e') **O_APPEND** : après une troncature de réparation, la nouvelle ligne
  commence exactement à l'octet suivant le dernier `\n` conservé ; (e'') **append échoué**
  (écriture brute du descripteur qui lève OSError ENOSPC/EFBIG simulés après avoir écrit une partie de la ligne,
  ou sans rien écrire) ⇒ l'exception remonte ; `close()` n'écrit AUCUN octet supplémentaire (rien
  en tampon) ; l'append suivant (même session ou nouvelle) tronque le fragment et écrit sa ligne ⇒
  aucune ligne malformée, le record échoué n'apparaît jamais (pas de rejeu) ; (e''') **identité** :
  fichier remplacé (`os.replace`) ou supprimé après `open()` ⇒ `repair_tail` NON appelé (espion),
  avertissement émis, le fichier présent au chemin n'est pas tronqué ; (e'''') **boucle
  d'écriture** : une écriture brute qui renvoie 0 octet (aucune progression) ⇒ `OSError` EIO
  levée immédiatement, jamais de boucle infinie sous le verrou (verrou relâché) ; écritures
  partielles successives ⇒ ligne complète écrite une fois ; (f) octets de chaque ligne ==
  `to_json_line() + "\n"` ; (g) `os.fsync` une fois par append, `fsync_dir` une fois par session ;
  (h) **acceptation** : campagne hermétique dont les `CardUse` portent R1 (k records complets +
  fragment déchiré) et R2 ; un `TrajectoryLogger(run_id=R2)` appende ⇒ `main(["campaign",
  "status", t, "--tokens", "--json"])` : `tokens_malformed == 0`, totaux = k records de R1 + le
  record de R2 ; texte sans ligne « malformed ». (Retirer la réparation ⇒ (a)/(h) rouges ; réparer
  hors verrou ⇒ (e) ; passer par `append_jsonl` ⇒ (f) ; réparer au premier append de session
  seulement ⇒ (d) « session longue » rouge ; retirer le fsync ⇒ (g) ; `fsync_dir` à chaque append
  ⇒ (g) ; descripteur tamponné ⇒ (e'') rouge (`close()` complète le record échoué) ; retirer le
  contrôle d'identité ⇒ (e''') rouge.)
- **I52 Verrou sur le fichier lui-même, AUCUN nouveau fichier** : (a) **aucun nouveau fichier
  sous `state/`** — au niveau LOGGER, dans la disposition réelle `state/<t>/`
  (`tests/test_trajectory_no_new_file.py`, paramétré queue déchirée / queue propre), l'ensemble
  des fichiers du dossier est exactement celui d'avant l'append (aucun `*.lock`, aucun tmp) ; au
  niveau COMMANDES (queue propre), les goldens I29 (`routing_single_card.json`) et S3-0
  (`burp_off.json`) restent verts **sans régénération**. Suffisant : `TrajectoryLogger` est le
  SEUL écrivain de trajectoires (§H.1) ; (b) le verrou porte sur le fichier de trajectoires : un
  `flock(LOCK_EX|LOCK_NB)` sur un second descripteur du MÊME fichier réussit entre deux `log_step`
  (non tenu entre deux appends) et échoue pendant un append (espion) ; un verrou externe tenu sur
  ce fichier ⇒ un append lancé dans un thread n'écrit rien avant sa libération, et sa réparation
  voit la queue APRÈS libération ; le contrôle `(st_dev, st_ino)` (fd vs chemin) a lieu SOUS le
  verrou, avant toute réparation ; `flock` qui lève (OSError simulée) ⇒ l'append lève, rien écrit ;
  (c) `ledger_lock` inchangé (tests S1.5 verts) ; (d) deux
  loggers de cards distinctes sur le même fichier dans un processus, appends entrelacés ⇒ aucun
  interblocage, chaque append répare sous verrou, records des deux présents, aucune ligne
  malformée. (Verrou sur un fichier séparé ⇒ (a) et goldens rouges ; verrou relâché avant
  l'écriture ⇒ (b) rouge.)
- **I53 Compteur d'émission** : après N requêtes autorisées, `sent_count` == nombre de requêtes
  vues par `MockTransport` ; refus du guard ⇒ inchangé ; transport qui lève ⇒ +1 ; `get` compte ;
  monotone. AST : dans `src/bughunter/{tools,orchestrator,agents,campaign}/**`, seul
  `tools/http.py` construit `httpx.Client`/`httpx.AsyncClient` ou appelle
  `httpx.{request,get,post,put,patch,delete,head,options,stream}` ; dans `tools/http.py`, seul
  `HttpClient.request` appelle `self._client.<méthode>` hors `close`. (Incrément après le
  transport ⇒ test d'erreur de transport rouge ; avant le guard ⇒ test de refus rouge ; supprimé
  ⇒ rouge.)
- **I54 Outcome par appel** : `idor_probe` RÉEL + `ScopeGuard` réel à rate-limit 2 (horloge
  figée) + `MockTransport` ⇒ 2 envois puis `RATE_LIMITED` ⇒ trajectoire `outcome == result ==
  "partial_refused"`, résumé contenant `after 2 request(s) sent [RATE_LIMITED]` ; guard refusant
  dès la 1re requête ⇒ `"scope_denied"`, résumé octet pour octet `scope denied [<R>]: <detail>` ;
  `sent_count=None` ⇒ toujours `"scope_denied"` ; `StepResult.outcome` == valeur journalisée ;
  câblage CLI : un `campaign run` e2e hermétique produit `partial_refused` (muter `sent_count=None`
  dans `_card_deps` ⇒ rouge) ; goldens S1a/I29/S3-0 verts.
- **I55 Précédence pure** : la table §H.2(c), paramétrée sur `_scope_refused`, `_partial_refused`,
  `_budget_cause` (dont mixte refus + `observed`/`tool_error` ⇒ ni l'un ni l'autre ; outils
  inconnus seuls ⇒ `STEP_BUDGET`) ; `HuntOutcome(partial_refused=True, …)` avec `probed=True`,
  `scope_refused=True` ou `step_budget_exhausted=True` ⇒ `ValueError` (idem `ValidateOutcome`).
- **I56 Campagne** : hunt partiel ⇒ `HUNT_UNPROBED`, raison `PARTIAL_REFUSED`, feedback terminé
  par `; hint: ` + `CAUSE_HINTS["PARTIAL_REFUSED"]` ; validate partiel ⇒ `VALIDATE_UNPROBED`,
  raison `PARTIAL_REFUSED`, aucun feedback ; épuisement ⇒ `EXHAUSTED_PARTIAL_REFUSED`,
  `needs_human`, exit 11 ; tout-refusé-sans-envoi ⇒ `SCOPE_REFUSED` + `HINTS["HUNT_UNPROBED"]`
  (I39 inchangé) ; `LEGAL_EDGES` == 22 ; `transition(reason="PARTIAL_REFUSED")` sur un autre
  événement ⇒ `IllegalTransition` ; `check_successor` refuse une forme incohérente avec
  l'épuisement ; chaînes `status`/`review` et clé JSON `partial_refused` exactes.
- **I57 Export** : épisode `partial_refused` `[RATE_LIMITED]` sans observation ensuite ⇒ MAUVAIS
  `wasted_rate_limited` (NON labellisé en strict) ; `[OUT_OF_SCOPE]` ⇒ MAUVAIS `wasted_denied`
  blâmant cet appel ; suivi d'un `observed` ⇒ la règle 2 ne s'applique pas. (Retirer
  `partial_refused` de `DENIED_OUTCOMES` ⇒ rouge.)
- **I58 Remède** : aucun `.bak` ⇒ ligne identique à S2-5 ; `.bak` existe ⇒ `.bak.1` ; `.bak`,
  `.bak.1`, `.bak.2` ⇒ `.bak.3` ; lien pendant `.bak` ⇒ `.bak.1` ; 100 candidats existants ⇒
  horodaté (horloge injectée) ; horodaté existant aussi ⇒ ligne générique ; chemin à espace ⇒
  quoté + suffixe ; arborescence de `state/` identique avant/après (rien écrit) ; code de sortie
  inchangé. (Remplacer `lexists` par `exists` ⇒ cas du lien pendant rouge.)

### H.5 Plan de tests (nouveaux fichiers)
| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_trajectory_torn_tail.py` | S2.5-1 | I51 (a)–(g) dont « session longue », (e') O_APPEND, (e''') identité fd/chemin, (e'''') boucle d'écriture sans progression ⇒ EIO, I52 (b)–(d) dont `flock` qui lève ; `ledger_lock` inchangé |
| `tests/test_trajectory_failed_append.py` | S2.5-1 | I51 (e'') régression : append échoué (ENOSPC/EFBIG simulés, partiel ou nul) ⇒ exception, aucun octet ajouté par `close()`, fragment tronqué au prochain append, aucune ligne malformée, aucun rejeu |
| `tests/test_trajectory_no_new_file.py` | S2.5-1 | I52 (a) au niveau logger dans la disposition réelle `state/<t>/` : ensemble des fichiers inchangé, **paramétré queue déchirée / queue propre** ; la couverture COMMANDES (queue propre) est assurée par les goldens I29/S3-0 existants, verts sans régénération (logger = seul écrivain, suffisant) |
| `tests/test_campaign_tokens_torn_trajectory.py` | S2.5-1 | I51 (h) acceptation via `main([...])` (texte et `--json`) |
| `tests/test_http_sent_count.py` | S2.5-2 | I53 (MockTransport compteur, guard réel, transport qui lève, AST) |
| `tests/test_partial_refused.py` | S2.5-2 | I54 (idor_probe réel, rate-limit à horloge figée), I55, I56 (moteur + CLI `status`/`review`), I57 (export sur trajectoires bénignes écrites à la main) |
| `tests/test_remedy_backup_name.py` | S2.5-3 | I58 |

Faux transports seulement (`httpx.MockTransport`), fixture anti-socket, providers scriptés,
hôtes placeholder ; aucun payload (les probes reçoivent des réponses JSON bénignes).

### H.6 Exceptions nominatives (S2.5-2 seulement ; aucune pour S2.5-1 ni S2.5-3)
1. `tests/test_scope_refused.py:106` — `set(CAUSE_HINTS) == {"STEP_BUDGET"}` devient
   `{"STEP_BUDGET", "PARTIAL_REFUSED"}` (et la phrase « `CAUSE_HINTS` is unchanged » de la
   docstring l. 7 est ajustée).
2. `tests/test_campaign_step_budget.py:97–98` — l'égalité exacte de `CAUSE_HINTS` inclut l'entrée
   `PARTIAL_REFUSED` (texte §H.2(d)).
3. `tests/test_campaign_step_budget.py:277` — `assert len(hint) == 100` devient `<= 100` ;
   `worst == 137` (l. 284) INCHANGÉ (la pire entrée reste celle de `STEP_BUDGET`).
4. `tests/test_step_budget.py:333–336` — l'ordre des derniers champs épinglé devient
   `[-3:] == ["step_budget_exhausted", "scope_refused", "partial_refused"]` (Hunt et Validate).
Tout autre test existant rouge ⇒ le signaler au reviewer AVANT modification (décision
architecte).

### H.7 Unités de commit
| Unité | Commit | Fichiers `src/` | Agents | Revue |
|---|---|---|---|---|
| docs | `docs(plan): freeze S2.5 post-S3-1 hardening (v1.18)` | — (PLAN seul) | architect | orchestrateur |
| S2.5-1 (U1) | `fix(eval): repair a torn trajectory tail before every logger append` | `eval/logger.py` (+ `memory/durable.py` seulement si un helper de verrou facultatif y est ajouté) | core-engineer, eval-engineer | reviewer (I51, I52 ; goldens I29/S3-0 non régénérés) |
| S2.5-2 (U2) | `fix(campaign): PARTIAL_REFUSED when requests were sent before a refusal` | `tools/http.py`, `orchestrator/{react,pipeline}.py`, `campaign/{model,transitions,feedback,engine,checkpoints}.py`, `cli.py`, `training/export.py` + `training/README.md` | core-engineer, tooling-engineer, eval-engineer | reviewer (I53–I57 ; I26/I39 intacts ; exceptions §H.6) |
| S2.5-3 (U3) | `fix(cli): unreadable-meta remedy never suggests an existing backup` | `cli.py` | tooling-engineer, eval-engineer | reviewer (I58) |

**Ordre FIGÉ** : `docs` (v1.18 SEUL) → S2.5-1 → S2.5-2 → S2.5-3 ; chaque unité verte seule
(`./scripts/check.sh`), revue seule, après le PASS reviewer de la précédente ; **commits directs
sur `main`**, un commit conventionnel par unité, jamais de force-push. Après S2.5-3 : clôture
(**v1.18.2** — v1.18.1 ayant servi à l'amendement S2.5-1 — dérive acceptée §H.8 + suivis
§S1.15 soldés) ; S3 reprend ensuite au point d'arrêt Q8 (v1.17.1) sans dépendre de S2.5.
**Réalisé** : dda75bc (docs v1.18), ef4b9db (docs v1.18.1), 867552a (S2.5-1), a824ce6
(`test(burp)`, hors unité), d0f8f33 (S2.5-2), 8bbca15 (S2.5-3).

### H.8 Dérive d'implémentation acceptée (v1.18.2 — contrat, prévaut sur §H.1–§H.7)
Relevée par les engineers/reviewers et vérifiée sur le code de main (8bbca15). Chaque point est
désormais CONTRAT (un changement exige une nouvelle version du PLAN) ; tout le reste de
§H.0–§H.7 reste en vigueur. Les helpers dits « privés » peuvent changer de NOM, pas de RÈGLE.
`git diff 275fcbf..8bbca15 -- src/bughunter/mcp src/bughunter/integrations` est vide.

**S2.5-1 — `eval/logger.py` (867552a ; `memory/durable.py` inchangé)**
- **Descripteur** : `open()` ouvre `path.open("ab", buffering=0)` (O_APPEND, SANS tampon) ;
  la ligne `(to_json_line() + "\n").encode("utf-8")` est construite AVANT le verrou (un record
  non sérialisable lève sans rien toucher) ; **boucle d'écriture** sur un `memoryview` : une
  écriture courte est reprise, une écriture qui renvoie `0`/`None` (aucune progression) lève
  `OSError(errno.EIO, …)` immédiatement (jamais de boucle sous le verrou ; le verrou est relâché
  par le `finally`). Un `write` paresseux appelle `open()` (nouvelle session).
- **Verrou** : helper PRIVÉ du logger (`_append_lock(fd)`, context manager) =
  `fcntl.flock(fd, LOCK_EX)` BLOQUANT sur le PROPRE fd du logger, `LOCK_UN` dans `finally` ;
  sans fcntl il ne verrouille rien et signale « non tenu » ⇒ aucune réparation. Aucun
  `durable.file_lock` ajouté (facultatif v1.18.1, non retenu) ; `ledger_lock` inchangé.
- **Contrôle d'identité** (`_repair_tail_of`, sous verrou, seulement si tenu) : `os.fstat(fd)`
  vs `os.stat(path)` sur `(st_dev, st_ino)` ; chemin absent (`FileNotFoundError`) ou inode
  différent ⇒ avertissement `bughunter.eval` (nom de fichier seul) et réparation SAUTÉE ; sinon
  `durable.repair_tail(path)`, résultat ≠ `"clean"` ⇒ avertissement (nom + résultat).
- **Réparation avant CHAQUE append** (hyp. 102), puis écriture, UN `os.fsync(fd)`, et
  `durable.fsync_dir(path.parent)` au premier append réussi de la session seulement.
- **Tests** : `tests/test_trajectory_torn_tail.py` (I51 (a)–(g), (e')–(e''''), I52 (b)–(d)),
  `tests/test_trajectory_failed_append.py` (I51 (e'')), `tests/test_trajectory_no_new_file.py`
  (I52 (a), queue déchirée / propre), `tests/test_campaign_tokens_torn_trajectory.py` (I51 (h)).
  Goldens S1a, I29, S3-0 verts sans régénération. `src/bughunter/eval/README.md` mis à jour.

**Correctif de test a824ce6 (hors unité, hors contrat)** — `tests/test_burp_transport_stdio.py`,
`_alive(pid)` : `ProcessLookupError` (ESRCH en lisant `/proc/<pid>/stat` pendant la récolte du
processus) est traité comme « mort », au même titre que `FileNotFoundError`. Aucun code `src/`.

**S2.5-2 — refus exact (d0f8f33)**
- **`SentCounter = Callable[[], int]`** : alias PUBLIC défini dans `orchestrator/react.py` (type
  seul ; `react` n'importe pas `tools.http`, hyp. 105), réutilisé par `RuntimeDeps.sent_count`.
  `cli._card_deps` passe `sent_count=lambda: shared.http.sent_count` ; la branche `hunt` sans
  famille passe `sent_count=deps.sent_count`. `HttpClient` : compteur privé `_sent`, property
  `sent_count` en lecture seule, `+= 1` juste avant `self._client.request(...)`.
- **`_REFUSED_OUTCOMES = frozenset({"scope_denied", "partial_refused"})`** (privé, à côté de
  `_ATTEMPTED_OUTCOMES`, tous deux `frozenset`) ; `_budget_cause` = ni `_scope_refused` ni
  `_partial_refused`, puis `_budget_exhausted` (§H.2(c) tel quel).
- **15 sites de retour** posent `partial_refused=_partial_refused(steps, facts)` à côté de
  `scope_refused` : un par `hunt_*_one` (5) et DEUX par `validate_*_one` (10 : retour anticipé
  non sondé + retour final) — exactement les sites `scope_refused` de §S2.11.
- **Règle AST d'égression (I53) DURCIE** par rapport à §H.4 :
  (i) dans `src/bughunter/{tools,orchestrator,agents,campaign}/**` hors `tools/http.py`, sont
  interdits : tout appel `httpx.<Client|AsyncClient|request|get|post|put|patch|delete|head|
  options|stream>(…)`, tout `from httpx import <l'un d'eux>` ou `from httpx import *`, et tout
  `import httpx as <alias>` ; (ii) dans `tools/http.py`, la SEULE occurrence est UN
  `httpx.Client()` (le client par défaut) ; (iii) dans `tools/http.py`, les usages de
  `self._client` ⊆ {`HttpClient.__init__` : affectation ; `HttpClient.request` :
  `self._client.request(…)` ; `HttpClient.close` : `self._client.close()`} — toute référence nue
  (`<ref>`) ou toute autre méthode appelée est refusée, et aucune fonction de module n'y touche.
  Limites connues : suivi §S1.15 « Suivis S2.5 ».
- **`DENIED_OUTCOMES = frozenset({DENIED, "partial_refused"})`** : constante PUBLIQUE de module
  de `training/export.py` (nom sans `_`, comme `DENIED` et `MALFORMED_OUTCOMES` ; non listée dans
  `__all__`, comme elles) — la règle 2 de `label_episode` la consulte.
- **Mutant E2 ÉQUIVALENT** (accepté, aucun test ne peut le tuer) : « un `partial_refused` compte
  comme une observation dans le contrôle de rachat de la règle 2 » — tout `partial_refused` est
  lui-même dans `denied`, donc aucun ne peut suivre `denied[-1]`.
- **Tests** : `tests/test_http_sent_count.py` (I53, dont la règle AST ci-dessus) et
  `tests/test_partial_refused.py` (I54–I57).
- **Exceptions nominatives §H.6, telles qu'appliquées** (aucune autre) :
  `tests/test_scope_refused.py` l. 7 (docstring : « never a `CAUSE_HINTS` one ») et l. 106
  (`set(CAUSE_HINTS) == {"STEP_BUDGET", "PARTIAL_REFUSED"}`) ;
  `tests/test_campaign_step_budget.py` l. 97–98 (égalité exacte de `CAUSE_HINTS` avec l'entrée
  `PARTIAL_REFUSED`, deux lignes ajoutées) et l. 277 → **279** après ce décalage (`len(hint)
  <= 100` ; `worst == 137` inchangé) ; `tests/test_step_budget.py` l. 333–336 (`[-3:] ==
  ["step_budget_exhausted", "scope_refused", "partial_refused"]`, Hunt et Validate).

**S2.5-3 — remède (8bbca15, `cli.py` seul)**
- Helpers PRIVÉS : `_BACKUP_CANDIDATES = 100` (`.bak`, `.bak.1` … `.bak.99`) ; `_utc_now() ->
  datetime` (`datetime.now(UTC)`) ; `_free_backup_suffix(meta_path, *, now: Callable[[],
  datetime]) -> str | None` — `now` est un CALLABLE, appelé UNIQUEMENT au repli horodaté (après
  les 100 candidats), rendu via `.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")` ; `lexists` (lien
  pendant ET dossier comptent comme existants).
- **Ligne générique** (aucune cible libre), octet pour octet :
  `       remedy: move it aside to an unused name, then \`campaign run\`` ; sinon la ligne §H.3
  avec suffixe accolé au chemin quoté (`.bak` libre ⇒ identique à S2-5).
- **`run`/`resume` réécrivent `.campaign.lock` AVANT de lire le meta** (comportement S1b :
  `store.lock()` tronque puis écrit le diagnostic `<pid> <ts>` dès l'acquisition, et
  `_load_campaign` s'exécute dans le corps verrouillé). Ce n'est pas une écriture du remède :
  le test « n'écrit rien » de I58 (`tests/test_remedy_backup_name.py`,
  `test_cli_writes_nothing_and_exits_2`) compare l'ENSEMBLE des chemins pour toutes les
  commandes et les octets de tous les fichiers sauf ceux de `.campaign.lock` pour `run`/`resume`
  seulement (`status`, `status --json`, `review` : octets intégralement comparés).
- Test : `tests/test_remedy_backup_name.py` (I58).

---

## Incrément S3 — Burp MCP consommé en LECTURE SEULE (FIGÉ v1.17 (2026-11-30))

> **v1.18.2 : toujours EN PAUSE au point d'arrêt Q8** — S3-0 (d1e384d) et S3-1 (275fcbf)
> commités sur main ; le gel du format v1.17.1 attend la sortie `burp doctor --item-shape` de
> l'utilisateur (aucun Burp disponible à ce jour) ; S3-2..S3-4 non commencés. L'incrément S2.5
> (§H), LIVRÉ (867552a, d0f8f33, 8bbca15), n'a modifié aucun contrat ci-dessous ni
> `src/bughunter/integrations/**` (seul `tests/test_burp_transport_stdio.py` a reçu le correctif
> de flake a824ce6).
>
> **Statut : FIGÉ (v1.17, 2026-11-30)** — rédigé en v1.16 (PROPOSÉ) puis validé par
> l'utilisateur : « Questions S3 — TRANCHÉES » (§S3.11). **S3-0 et S3-1 : FIGÉS v1.17.** **S3-2,
> S3-3, S3-4 : FIGÉS v1.17, sous réserve du gel du format v1.17.1** — point d'arrêt OBLIGATOIRE
> après S3-1 (Q8) : l'utilisateur exécute `burp doctor --item-shape` contre son Burp et colle la
> sortie (noms de clés et types seulement) ; v1.17.1 fige alors `item_fields`, `paging`
> (§S3.2), `SUPPORTED_PROTOCOL_VERSIONS` (§S3.3) et `DEFAULT_TOOL_NAMES` (§S3.4) — seuls éléments
> encore « À CONFIRMER » ; tout autre changement exige une nouvelle version du PLAN. Noms,
> signatures, schémas, CLI, invariants et ordre des unités sont contractuels. Base : main `720301c` (S1,
> S1b, S1.5, S2 livrés ; gate 2389 tests). Remplace l'esquisse « S3 — Burp comme source MCP
> consommée » de la roadmap (dont le volet S3b actif est **retiré** de cet incrément, cf. §S3.0
> fin). Les renvois §S1.x / §S1.5.x / §S2.x désignent les incréments précédents, qui restent en
> vigueur.
>
> **But utilisateur** : consommer Burp via MCP comme source **SUPPLÉMENTAIRE** de surface
> d'attaque — lire l'historique proxy (le « sitemap » n'existe pas côté serveur officiel, fait B4)
> et en dériver des `Endpoint` pour recon/surface, **strictement** filtrés par le scope.
> **Sens inverse du serveur MCP existant** : `src/bughunter/mcp/` = bughunter EST un serveur MCP
> (expose le moteur à Claude/ChatGPT) ; S3 = bughunter devient **CLIENT** MCP d'un serveur Burp.
> **Non-négociables** : aucun scan actif, aucun envoi repeater/intruder, aucune génération de
> trafic via Burp (structurellement inatteignable : allowlist d'opérations en lecture, échec
> FERMÉ, mutation-testée) ; scope appliqué dans le code à TOUT ce qui vient de Burp avant tout
> usage et avant dédoublonnage ; aucun secret stocké ; données Burp = entrée NON FIABLE, jamais des
> instructions ; intégration optionnelle, OFF par défaut ; tests hermétiques (faux serveur MCP en
> mémoire, aucun socket).

### S3.0 Analyse d'écart — faits

**(A) Vérifiés sur le code (main `720301c`)** — ils contraignent le contrat :
1. **`bughunter/mcp/__init__.py` importe eagerly** `doctor`, `gate`, `protocol`, `runtime`,
   `server`, `tools` ; `mcp/runtime.py` importe tout le moteur (`llm`, `orchestrator.pipeline`,
   `react`, `recon_pipeline`, `tools.http`, `auth`…). ⇒ `from bughunter.mcp.protocol import …`
   exécute `mcp/server.py` et charge le moteur LLM : **interdit** pour le client Burp.
2. `mcp/protocol.py` est orienté SERVEUR : `parse_request` valide des requêtes (pas des réponses),
   `StdioTransport.read_message` fait un `readline()` NON borné puis `json.loads` sans plafond ni
   garde de profondeur, `PROTOCOL_VERSION = "2024-11-05"` est fixe. Seules ses constantes
   (`JSONRPC_VERSION`, codes d'erreur) et la forme `Transport` sont agnostiques — triviales à
   ré-énoncer. **Décision : aucune réutilisation, aucune modification de `mcp/`** (hyp. 87).
3. `ScopeGuard.covers_url` (`scope_guard.py:248`) = appartenance axe 1 **sans consommer** le
   rate-limit, granulaire au CHEMIN pour un actif URL, refuse hôte exclu, chemin exclu et userinfo
   (via `asset_allows_url`). `check_url` consomme le rate-limit et applique catégorie/horaire/
   « action-shaped » : il concerne une ÉMISSION ; l'import n'émet rien vers la cible ⇒
   `covers_url` est le bon prédicat (comme recon et `mcp/gate.py`).
4. `parse_http_url` (`scope.py:250`) refuse espaces/contrôles/antislash, `%2e %2f %5c %25` dans le
   chemin, schéma ≠ http(s), port invalide. Un littéral IPv6 est parsé mais jamais couvert
   (`asset_allows_host` ⇒ `False` pour IP/CIDR et `normalize_fqdn` lève) ; règle §S1.8 : IPv6 ⇒
   `BAD_URL` (fail closed, suivi §S1.15 inchangé).
5. `tools/safety.py` : `redact_observation_text`, `redact_args`, `safe_observation_url` publics ;
   le prédicat de nom sensible `_is_sensitive_key` (`safety.py:83`) est **privé**.
6. `Endpoint` (`memory/ledger.py:46`) : `source: str` libre (aucune validation) ; la recon écrit
   `source="recon"` avec une `url` qui peut porter une query (katana/gau) et **ne dédoublonne pas**
   contre le ledger (`recon_pipeline.py` étape 5) ; `params` `[{"name":"id","in":"path"}]` si un
   segment est numérique/UUID (`_templated`, `_ID_SEGMENT`, privés).
7. `write_raw` (`tools/base.py:91`) écrit le brut **verbatim** sous `raw/<tool>/` (aucun scrub).
8. **Ce qui atteint un contexte LLM depuis `endpoints.jsonl`** : la vue `surface_candidates`
   (`memory/views.py:49`) = `id, method, path, host, auth, has_id, status, notes` ; `run_surface`
   rejette tout id hors vue. Les leads (`orchestrator/verticals.py`) ne naissent que d'endpoints
   dont le chemin = un point CONFIGURÉ (`id_map`, `points`) ; clé v2 avec origine ⇒ un même chemin
   sur un autre hôte in-scope donne un lead distinct (comme la recon), soumis à `before_hunt`.
9. Campagne : `ASSET_SOURCES = {scope, recon}`, `ENDPOINT_SOURCES = {config, import}`
   (`campaign/model.py:64–65`) ; `DroppedCandidate.source` = `str` libre (commentaire « (S3)
   burp ») ; `admit_asset(source: Literal["scope","recon"])`, autre ⇒ `ValueError` ; `in_scope`
   d'un actif d'autre source ⇒ `False` (fail closed, `admission.py:298–301`) ; `recon_candidates`
   (`engine.py`) écarte hôtes déjà reconnus, hôte de l'actif et hôtes des clés d'actifs connues.
10. `CampaignConfig.to_record` écrit ses 12 clés et `from_record` refuse toute clé inconnue
    (`model.py:385–397`) ⇒ une clé ajoutée change `campaign.json` sauf si OMISE à sa valeur par
    défaut (même discipline que `meta.routing`, hyp. 72).
11. CLI : les flags de config de `campaign run` passent par `add_config_flags` (`cli.py:1912`) ;
    `recon` dérive `scope.json` (`_resolve_scope(create=True)`) ; `bench`/`mcp`/`export-dataset`
    ont leurs propres parseurs (un flag inconnu ⇒ argparse exit 2).
12. `httpx` est déjà une dépendance (`pyproject.toml:9`) ; `HttpClient` le construit avec
    `follow_redirects=False` mais `trust_env` par défaut (variables `HTTP(S)_PROXY`, `.netrc`).
13. Tests : fixture anti-réseau par `monkeypatch.setattr(socket.socket, "connect", refuse)`
    (`tests/test_routing_single_card_golden.py:609`) ; golden I29
    `tests/golden/routing_single_card.json` (standalone + `campaign run` e2e).

**(B) Serveur MCP officiel PortSwigger — faits RELAYÉS par l'orchestrateur** (lus par lui dans le
README et `Tools.kt` de `github.com/PortSwigger/mcp-server` ; l'architecte n'a pas d'accès web et
ne les a PAS vérifiés lui-même ; tout nom ou schéma précis reste **À CONFIRMER par l'utilisateur**) :
1. **Transports** : Streamable HTTP sur `http://127.0.0.1:9876/mcp` ; SSE historique sur
   `http://127.0.0.1:9876` ; proxy stdio `mcp-proxy-all.jar` lancé par `<java> -jar
   mcp-proxy-all.jar --sse-url http://127.0.0.1:9876`. Hôte/port par défaut `127.0.0.1:9876`,
   modifiables.
2. **Noms d'outils** dérivés automatiquement des classes de paramètres Kotlin ⇒ les noms
   snake_case ci-dessous sont PROBABLES, **À CONFIRMER** et configurables.
3. **Candidats LECTURE** : `get_proxy_http_history(count, offset)`,
   `get_proxy_http_history_regex(regex, count, offset)`, `get_organizer_items` (+regex),
   `get_proxy_websocket_history` (+regex), `get_scanner_issues(count, offset)` (Professional
   seulement). **Exclus** bien que « lecture » : `output_project_options` /
   `output_user_options` (export de config, peut contenir des identifiants),
   `get_active_editor_contents` (hors sujet), utilitaires encode/decode/random (inutiles).
4. **Aucun outil « sitemap »** dans le serveur officiel ; les issues du scanner viennent de
   `api.siteMap().issues()`. ⇒ sources réalistes en lecture : historique proxy HTTP (+ en option
   éléments d'organizer et issues du scanner).
5. Les éléments d'historique sont renvoyés **sérialisés en JSON** (`encodeHistoryItem`) ; schéma
   exact NON récupéré : il PEUT contenir le texte brut requête/réponse ⇒ traité comme non fiable,
   potentiellement chargé de secrets.
6. **Actifs/mutants — doivent être structurellement inatteignables** : `send_http1_request`,
   `send_http2_request`, `create_repeater_tab` (+http2), `send_to_intruder`,
   `generate_collaborator_payload`, `get_collaborator_interactions` (interroge Collaborator ⇒
   exclu), `set_project_options`, `set_user_options`, `set_task_execution_engine_state`,
   `set_proxy_intercept_state`, `set_active_editor_contents`.
7. **Sûreté côté Burp** : par défaut Burp peut demander une approbation avant de lire
   l'historique proxy ou d'envoyer des requêtes (`DataAccessSecurity` garde les lectures
   d'historique) ; les outils d'édition de config sont derrière un interrupteur.

**Conséquences retenues** : « sitemap » est retiré du périmètre (n'existe pas) ; l'appel peut
bloquer sur une approbation Burp ⇒ délai d'appel généreux et borné ; le format d'élément doit être
épinglé sur un échantillon réel (Q8) ; l'**esquisse S3b (envoi repeater derrière flag) est
RETIRÉE** de S3 : elle contredit le non-négociable « aucun trafic via Burp » ; toute version active
future exigerait un nouvel incrément et une décision utilisateur explicite (hyp. 86).

### S3.1 Package, dépendances, arborescence
```
src/bughunter/integrations/__init__.py          # vide (espace de noms des intégrations sortantes)
src/bughunter/integrations/burp_mcp/
  __init__.py        # ré-exports PURS (config, errors, report) ; n'importe NI client NI transports
  errors.py          # hiérarchie d'erreurs (§S3.3)
  config.py          # BurpMcpConfig + load_burp_config (§S3.2) — aucun I/O réseau
  allowlist.py       # ReadOp, DEFAULT_TOOL_NAMES, DENY_PATTERNS, resolve_tools (§S3.4) — pur
  jsonrpc.py         # framing JSON-RPC 2.0 CÔTÉ CLIENT, borné (requêtes, validation de réponses)
  transport.py       # Protocol ClientTransport + CallableTransport (in-process, tests/doctor)
  transport_http.py  # StreamableHttpTransport — SEUL module du package qui importe httpx
  transport_stdio.py # StdioSubprocessTransport — SEUL module du package qui importe subprocess
  client.py          # BurpMcpClient (handshake, tools/list, lecture paginée) (§S3.3)
  ingest.py          # parse → normalise → scope → scrub → agrège → dédoublonne → persiste (§S3.5)
  report.py          # BurpImportReport + DropKind + écriture de state/<t>/burp/imports.jsonl
configs/burp_mcp.example.yaml                   # exemple commité (aucun secret possible, §S3.2)
state/<t>/burp/imports.jsonl                    # (gitignoré via state/) un record par import
```
Règles de dépendance (testées par AST, I49) :
- `integrations/burp_mcp/**` n'importe **jamais** `bughunter.mcp`, `bughunter.llm`,
  `bughunter.agents`, `bughunter.orchestrator.react`, `bughunter.orchestrator.pipeline`,
  `bughunter.tools.http` (aucun chemin LLM, aucun chemin d'émission vers la cible). Imports
  permis : `security` (scope, guard), `tools.safety`, `memory` (`Endpoint`, `Memory`,
  `durable`), `orchestrator.recon_pipeline` (helper public de gabarit de chemin, ci-dessous).
- `bughunter.mcp/**`, `agents/`, `orchestrator/`, `tools/` n'importent **jamais**
  `integrations.burp_mcp`. Seuls importateurs : `cli.py` (import PARESSEUX dans les commandes
  burp et la branche `--burp`) et `campaign/engine.py` (TYPE seul : `BurpImportReport`, via
  `integrations.burp_mcp.report`, module pur).
- Ajouts publics ADDITIFS (aucun comportement existant modifié) : `tools/safety.py` gagne
  `is_sensitive_key(key: str) -> bool` (= `_is_sensitive_key`, ajouté à `__all__`) ;
  `orchestrator/recon_pipeline.py` gagne `templated_path(path: str) -> tuple[str, bool]` (=
  `_templated`) — une seule règle « segment objet-id » pour recon et Burp.
- **Le placeholder `burp/` de §1 est remplacé** par `integrations/burp_mcp/` (hyp. 88).
- **Exception documentée à §5 « aucun autre chemin réseau »** : le client Burp ouvre un canal de
  CONTRÔLE vers un serveur MCP **local** configuré (boucle locale seulement, §S3.2) ; ce canal ne
  transporte jamais une requête vers la cible (seules des opérations de LECTURE allowlistées sont
  appelables, §S3.4) et n'est jamais exposé aux agents (aucun `ToolSpec`, aucun outil MCP).

### S3.2 Configuration (fichier dédié, opt-in explicite)
Fichier YAML **distinct** des model cards (jamais sous `models/` : le doctor le listerait comme
card invalide, fait S2.0-8) ; exemple de référence (TEXTE du PLAN ; `configs/burp_mcp.example.yaml`
créé à l'identique en S3-1) :
```yaml
kind: burp_mcp                # OBLIGATOIRE — discriminant
version: 1                    # OBLIGATOIRE — seule valeur acceptée
transport: http               # OBLIGATOIRE — http | stdio   (Q2 : SSE historique JAMAIS implémenté)
http:                         # requis ssi transport: http
  url: http://127.0.0.1:9876/mcp      # Streamable HTTP (fait B1) — boucle locale LITTÉRALE seulement
stdio:                        # requis ssi transport: stdio
  argv: ["java", "-jar", "/opt/burp/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]
tools:                        # OPTIONNEL — opération LOGIQUE -> nom d'outil serveur (À CONFIRMER)
  proxy_history: get_proxy_http_history
paging:                       # OPTIONNEL — noms des arguments de pagination (À CONFIRMER)
  count_arg: count
  offset_arg: offset
item_fields:                  # OPTIONNEL — clés de l'élément JSON (À CONFIRMER, gelées en v1.17.1, Q8)
  url: url
  request: request
  response: response
limits:                       # OPTIONNEL — bornes ; valeurs hors plage ⇒ erreur
  page_size: 50               # 1..200
  max_pages: 100              # 1..1000
  max_items: 5000             # 1..50000
  max_response_bytes: 8388608 # 64 KiB..64 MiB, par réponse JSON-RPC
  max_item_bytes: 1048576     # 4 KiB..8 MiB, par élément sérialisé
  connect_timeout_s: 5        # 1..60
  call_timeout_s: 60          # 5..600 (Burp peut attendre une approbation humaine, fait B7)
```
Règles de validation (au CHARGEMENT, avant toute construction de transport) — erreur ⇒
`BurpConfigError` ⇒ exit 2 :
- `yaml` via le même `SafeLoader` à clés dupliquées refusées que `llm/routing.py` (§S2.11) ; clés
  inconnues refusées à TOUS les niveaux (aucun champ `headers`, `token`, `env` n'existe : **un
  secret ne peut pas être écrit dans ce fichier**) ; ints non-bool dans leurs plages.
- `http.url` : schéma `http`|`https`, hôte = **littéral** de boucle locale (`127.0.0.0/8` ou
  `[::1]`) — `localhost` et tout nom DNS refusés (aucune résolution), aucun userinfo, query ni
  fragment. Un Burp distant n'est pas supporté dans S3 (hyp. 91).
- `stdio.argv` : liste non vide de `str` sans NUL ; exécuté SANS shell ; le binaire est résolu
  par `PATH` comme `SubprocessRunner`. bughunter ne contrôle pas où le proxy se connecte : c'est
  la configuration de l'utilisateur (documenté).
- `tools` : clés ⊆ `READ_OPS` (§S3.4) ; valeur = nom `^[a-z][a-z0-9_]{0,63}$` ; **un nom qui
  matche `DENY_PATTERNS` ⇒ erreur** même s'il est mappé sur une opération de lecture ; deux
  opérations vers le même nom ⇒ erreur. Une opération ABSENTE de `tools` prend
  `DEFAULT_TOOL_NAMES[op]` **seulement** si l'opération est dans `ENABLED_OPS` de cet incrément
  (Q3) — aucune autre opération ne peut être activée par la config.
- Résolution du chemin du fichier : `--burp-config <fichier>` > `BUGHUNTER_BURP_CONFIG` > **aucun
  défaut implicite** : un opt-in sans config ⇒ exit 2 « no Burp MCP config » (hyp. 92).

### S3.3 Client & transports (interfaces)
```python
# integrations/burp_mcp/errors.py
class BurpError(Exception): ...
class BurpConfigError(BurpError, ValueError): ...  # config invalide ⇒ exit 2, rien construit
class BurpUnavailable(BurpError): ...              # connexion, délai, 3xx, taille, EOF, crash du sous-processus
class BurpProtocolError(BurpUnavailable): ...      # enveloppe JSON-RPC invalide, version non supportée, id inattendu
class BurpToolRefused(BurpError): ...              # ERREUR DE PROGRAMMATION : appel d'un nom non résolu (jamais rattrapée)

# integrations/burp_mcp/jsonrpc.py — client, pur
JSONRPC_VERSION = "2.0"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")  # À CONFIRMER — gelé en v1.17.1 (Q8)
def make_request(req_id: int, method: str, params: Mapping[str, Any]) -> dict[str, Any]: ...
def make_notification(method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]: ...
def decode_message(data: bytes, *, max_bytes: int) -> dict[str, Any]: ...
    # > max_bytes ⇒ BurpUnavailable ; JSON invalide / RecursionError / non-objet ⇒ BurpProtocolError
def result_of(response: Mapping[str, Any], req_id: int) -> dict[str, Any]: ...
    # jsonrpc == "2.0", id == req_id, exactement un de result/error ; error ⇒ BurpProtocolError
    # (message réduit à type + code ; le texte serveur n'est JAMAIS recopié non scrubé)

# integrations/burp_mcp/transport.py
class ClientTransport(Protocol):
    def request(self, message: dict[str, Any], *, timeout_s: float) -> dict[str, Any]: ...
        # envoie UNE requête, renvoie LA réponse d'id correspondant ; messages serveur sans id
        # (notifications) ou requêtes serveur→client ignorés (le client ne déclare AUCUNE
        # capacité : ni sampling, ni roots, ni elicitation) ; tout dépassement ⇒ BurpUnavailable
    def notify(self, message: dict[str, Any]) -> None: ...
    def close(self) -> None: ...                      # idempotent ; tue le sous-processus si besoin
class CallableTransport:                              # in-process : handler(dict) -> dict | None
    def __init__(self, handler: Callable[[dict[str, Any]], dict[str, Any] | None]) -> None: ...

# integrations/burp_mcp/transport_http.py
class StreamableHttpTransport:
    def __init__(self, url: str, *, limits: BurpLimits, client: httpx.Client | None = None) -> None: ...
    # httpx.Client(follow_redirects=False, trust_env=False, timeout=Timeout(connect, call)) ;
    # chaque message = POST sur EXACTEMENT config.url (aucune autre URL, jamais de GET de flux) ;
    # Accept: application/json, text/event-stream ; en-tête Mcp-Session-Id renvoyé à l'identique
    # après initialize (jamais journalisé) ; MCP-Protocol-Version après négociation ;
    # 3xx/4xx/5xx ⇒ BurpUnavailable SANS second envoi ; corps lu en FLUX avec plafond
    # max_response_bytes (Content-Length menteur inclus) ; text/event-stream : lignes `data:`
    # agrégées par événement, jusqu'à la réponse d'id attendu, plafond cumulé identique.
# integrations/burp_mcp/transport_stdio.py
class StdioSubprocessTransport:
    def __init__(self, argv: Sequence[str], *, limits: BurpLimits,
                 popen: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen) -> None: ...
    # shell=False ; env = allowlist {PATH, HOME, LANG, LC_ALL, JAVA_HOME} (aucune BUGHUNTER_*,
    # aucune *_API_KEY) ; stdin/stdout en binaire, lecture de ligne BORNÉE (max_response_bytes) ;
    # stderr drainé dans un tampon circulaire de 64 KiB, JAMAIS affiché brut ni écrit sur disque
    # (au plus son nombre d'octets dans la note d'échec) ; délai par appel ; close() : stdin
    # fermé, terminate, kill après 5 s.

# integrations/burp_mcp/client.py
@dataclass(frozen=True)
class BurpServerInfo:
    protocol_version: str
    server_name: str              # ≤ 64 car., [A-Za-z0-9 ._-] sinon "?" (texte serveur non fiable)
    advertised: tuple[str, ...]   # noms de tools/list, triés, plafonnés à 256 entrées
    resolved: Mapping[ReadOp, str]           # opérations utilisables (nom configuré ET annoncé)
    unavailable: tuple[ReadOp, ...]          # activées mais non annoncées par le serveur
    denied_advertised: tuple[str, ...]       # noms annoncés matchant DENY_PATTERNS (diagnostic)

@dataclass(frozen=True)
class ToolPage:
    op: ReadOp
    offset: int
    texts: tuple[str, ...]        # blocs content[type=="text"] ; autres types ignorés (comptés)
    is_error: bool                # isError du serveur (ex. accès refusé dans Burp) ⇒ op « skipped »
    nbytes: int

class BurpMcpClient:
    def __init__(self, transport: ClientTransport, config: BurpMcpConfig) -> None: ...
    def connect(self) -> BurpServerInfo: ...
        # initialize {protocolVersion: SUPPORTED[0], capabilities: {}, clientInfo: {name:
        # "bughunter", version}} ; version serveur ∉ SUPPORTED ⇒ BurpProtocolError ;
        # notifications/initialized ; tools/list (pagination nextCursor bornée à 10 pages) ;
        # résolution §S3.4. Aucun tools/call ici.
    def read_page(self, op: ReadOp, *, offset: int, count: int) -> ToolPage: ...
        # SEUL point qui produit un tools/call ; arguments construits par le CODE uniquement :
        # {count_arg: count, offset_arg: offset}, 1 ≤ count ≤ page_size, 0 ≤ offset ; aucun
        # argument libre (pas de regex, pas d'URL, pas de texte venant d'un LLM ou de Burp)
    def close(self) -> None: ...
    # PRIVÉ : _call_tool(name, arguments) re-vérifie, JUSTE avant transport.request :
    #   name ∈ set(self._info.resolved.values()) ET not deny_match(name) ⇒ sinon BurpToolRefused
    #   (aucun octet envoyé). Aucune méthode publique ne prend un nom d'outil libre.
    # Context manager : __enter__/__exit__ ⇒ close().

def open_burp_client(config: BurpMcpConfig) -> BurpMcpClient: ...
    # SEULE fabrique de transports réels (point d'injection des tests : cli._burp_client_factory)
```
Erreurs et disponibilité : toute `BurpUnavailable` (dont `BurpProtocolError`) ⇒ standalone exit 2
avec un message court (type + cause scrubée, jamais un texte serveur brut) ; en campagne ⇒ note
stderr, `BurpImportReport(ran=False)`, la campagne CONTINUE (jamais `state="error"`, I47).
`BurpToolRefused` et `BurpConfigError` levée après la CLI = bug ⇒ propagée (comme un `ValueError`
d'admission, §S1.9).

### S3.4 Allowlist d'opérations — échec FERMÉ
```python
# integrations/burp_mcp/allowlist.py — pur
ReadOp = Literal["proxy_history", "scanner_issues", "organizer_items"]
READ_OPS: tuple[ReadOp, ...] = ("proxy_history", "scanner_issues", "organizer_items")
ENABLED_OPS: frozenset[ReadOp] = frozenset({"proxy_history"})   # FIGÉ v1.17 (Q3) ; autre op = nouvel incrément
DEFAULT_TOOL_NAMES: Mapping[ReadOp, str] = {                    # TOUS À CONFIRMER (fait B2) — gelés en v1.17.1
    "proxy_history": "get_proxy_http_history",
    "scanner_issues": "get_scanner_issues",       # Professional seulement
    "organizer_items": "get_organizer_items",
}
DENY_PATTERNS: tuple[re.Pattern[str], ...]  # filet INDÉPENDANT de la config, sur le nom normalisé :
    # préfixes ^(send|create|set|generate|start|run|delete|update|edit|output|import)_ ;
    # sous-chaînes repeater|intruder|collaborator|intercept|editor|task_execution|crawl|audit|
    #   _scan|scan_|options|websocket_send|config
    # (get_scanner_issues passe : ni préfixe ni sous-chaîne listés — test épinglé)
def deny_match(name: str) -> bool: ...
def resolve_tools(config: BurpMcpConfig, advertised: Collection[str]) -> tuple[dict[ReadOp, str], tuple[ReadOp, ...]]: ...
    # (résolues, indisponibles) : op ∈ ENABLED_OPS, nom = config.tools.get(op, DEFAULT[op]),
    # not deny_match(nom), nom ∈ advertised ; sinon l'op est indisponible (jamais appelée)
```
**Catégories JAMAIS appelables** (quel que soit le nom, la config ou ce que le serveur annonce) :
envoi de requête HTTP/1/HTTP/2, onglet ou envoi Repeater, Intruder, démarrage/arrêt de scan ou
crawl/audit, génération de payload ou interrogation Collaborator, lecture/écriture/export
d'options projet ou utilisateur, état d'interception proxy, moteur d'exécution de tâches,
lecture/écriture de l'éditeur actif, envoi WebSocket, utilitaires encode/decode/random. Primaire =
**allowlist** (seules les `ENABLED_OPS` résolues) ; secondaire = **denylist** (rattrape une config
erronée) ; tertiaire = re-contrôle dans `_call_tool`. Les annotations serveur (`readOnlyHint`…)
ne sont PAS une source de confiance (ignorées). Hors code, recommandation documentée : garder
l'approbation d'accès à l'historique de Burp ACTIVE et l'interrupteur d'édition de config OFF
(hyp. 95).

### S3.5 Pipeline d'ingestion (`ingest.py`) — ordre FIXE
```python
ParamIn = Literal["path", "query", "body"]
DropKind = Literal["OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "BAD_METHOD", "SECRET_IN_URL",
                   "OVERSIZE", "UNPARSEABLE"]

@dataclass(frozen=True)
class BurpEntry:                  # en mémoire seulement, jamais sérialisé tel quel
    method: str                   # ∈ HTTP_METHODS
    url: str                      # canonique scheme://host[:port]/path (sans query/fragment/userinfo)
    origin: str                   # scheme://host[:port]/ (port par défaut retiré)
    params: tuple[tuple[str, ParamIn], ...]   # NOMS seulement, triés, dédoublonnés, ≤ 32
    auth: bool
    status: int | None            # 100..599
    content_type: str             # type MIME nu, minuscule, ≤ 100, sinon ""

HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

def split_items(page: ToolPage, *, max_item_bytes: int) -> tuple[list[Mapping[str, Any]], Counter[DropKind]]: ...
def normalize_item(item: Mapping[str, Any], fields: ItemFields) -> BurpEntry | DropKind: ...
def import_history(client: BurpMcpClient, guard: ScopeGuard, memory: Memory, *,
                   config: BurpMcpConfig, report_path: Path,
                   clock: Callable[[], float] = time.time) -> BurpImportReport: ...
```
Étapes de `import_history` (chaque élément, dans l'ordre de l'historique) :
1. **Récupération bornée, tout-ou-rien** : `read_page("proxy_history", offset, page_size)` de
   `offset=0` jusqu'à une page de moins de `page_size` éléments, `max_pages` ou `max_items`
   (⇒ `truncated=True`). Toute `BurpUnavailable` pendant la récupération ⇒ **rien n'est
   persisté** (ni endpoint ni record d'import « ran »), `ran=False` + note (hyp. 93). Page
   `is_error` ⇒ opération sautée, note « Burp refused the read (approval?) ».
2. **Découpage** (`split_items`) : chaque bloc texte est décodé par `json.JSONDecoder.raw_decode`
   répété (objets concaténés, séparés par des blancs) ; objet ⇒ un élément, liste ⇒ ses objets ;
   reste non-JSON, `RecursionError`, élément non-objet ⇒ `UNPARSEABLE` (compté, jamais
   journalisé) ; élément dont la sérialisation dépasse `max_item_bytes` ⇒ `OVERSIZE`.
3. **Normalisation** (`normalize_item`, règles §S3.6) ⇒ `BurpEntry` ou `BAD_URL`/`BAD_METHOD`.
4. **Scope AVANT tout le reste** : `guard.covers_url(entry.url)` ; refus ⇒ `EXCLUDED` si
   `guard.check_host(host).reason == "EXCLUDED"` ou chemin exclu, sinon `OUT_OF_SCOPE`. Un refusé
   n'est JAMAIS persisté, agrégé, dédoublonné, classé ni admis ; seule son ORIGINE (scrubée,
   §S3.7) peut être tracée.
5. **Filtre de secrets (scrub-égalité, échec fermé)** : `safe_observation_url(entry.url) ==
   entry.url` ET `redact_observation_text(entry.url) == entry.url` ET, pour chaque nom de
   paramètre, `redact_observation_text(name) == name` — sinon `SECRET_IN_URL` (l'entrée n'est pas
   persistée sous forme caviardée : une URL `[REDACTED]` serait un faux endpoint).
6. **Agrégation dans l'import** par `(method, url)` : `params` = union triée (plafond 32), `auth`
   = OU, `status`/`content_type` = ceux du DERNIER élément (ordre d'historique) qui en porte.
7. **Dédoublonnage contre le ledger** par `(method, url)` sur `memory.endpoints()` (toutes
   sources) : existant ⇒ `duplicates += 1`, **aucun** append, l'existant n'est jamais modifié
   (hyp. 94).
8. **Persistance** déterministe, triée par `url` puis `method` : `Endpoint(id=memory.new_id("ep"),
   ts="", method, url, host, path, params=[{"name", "in"}…], auth, source="burp", status,
   content_type, tested_for=[], notes="")` via `memory.add_endpoint`.
9. **Rapport** : `BurpImportReport` + un record append-only dans `state/<t>/burp/imports.jsonl`
   (`durable.append_jsonl`, `sort_keys=True`), y compris pour `ran=False`.

**Ce qui n'est JAMAIS stocké** (décision utilisateur Q6) : aucune valeur de paramètre, de cookie ou
d'en-tête ; aucun nom de cookie ni d'en-tête ; aucun corps ; aucun texte de réponse ; aucun
commentaire/annotation/surlignage Burp ; aucun `write_raw` (pas de dossier `raw/burp*`). Les
données Burp ne deviennent JAMAIS `Hypothesis`, `Finding` ni evidence (§9 : l'evidence est
capturée par bughunter lui-même, I50).

### S3.6 Règles de normalisation (`normalize_item`) — `fields` = `item_fields` de la config
- **URL** (première source présente) : (a) `item[fields.url]` si `str` absolue http(s) ; (b)
  cible de la ligne de requête de `item[fields.request]` en forme absolue ; sinon ⇒ `BAD_URL`
  (**jamais** de schéma deviné à partir d'un en-tête `Host` seul — Q8). Si (a) et un en-tête
  `Host` de la requête existent et désignent des `host[:port]` différents ⇒ `BAD_URL`.
- `parse_http_url` ⇒ `None`, userinfo présent, hôte littéral IPv6 ⇒ `BAD_URL` (règle §S1.8) ;
  chemin ≠ `^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,255}$` (RFC 3986 pchar, ≤ 256 car.) ⇒ `BAD_URL`.
  URL canonique = `scheme://host[:port]` (minuscules, port par défaut retiré, point final d'hôte
  retiré) + chemin brut ; query et fragment retirés.
- **Méthode** : jeton de la ligne de requête (ou `item["method"]` si la clé est configurée),
  en majuscules, ∈ `HTTP_METHODS` sinon `BAD_METHOD` (CONNECT/TRACE/verbes exotiques exclus).
- **Paramètres (NOMS seulement)** : `path` = `{"name": "id", "in": "path"}` ssi
  `templated_path(path)[1]` (règle recon) ; `query` = noms de `parse_qsl` de la query d'origine ;
  `body` = si `Content-Type` `application/x-www-form-urlencoded` : noms `parse_qsl` ; si
  `application/json` : clés de PREMIER niveau d'un objet (décodage ≤ 64 KiB, `RecursionError`
  ⇒ aucun nom) ; multipart et autres ⇒ aucun nom. Nom valide =
  `^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}$`, sinon ignoré ; ≤ 32 noms (ordre trié, surplus ignoré).
- **`auth`** (booléen, rien d'autre n'est gardé) : `True` ssi la requête porte un en-tête
  `Authorization` ou `Cookie`, ou un en-tête/paramètre dont le nom satisfait
  `safety.is_sensitive_key` (`X-Api-Key`, `access_token`, `csrf`…). Aucun nom ni valeur retenu.
- **`status`** : code de la ligne de statut de `item[fields.response]`, int 100..599, sinon
  `None`. **`content_type`** : type MIME nu de la réponse, regex `^[a-z0-9!#$&^_.+-]{1,50}/
  [a-z0-9!#$&^_.+-]{1,50}$` après minuscule, sinon `""`.
- Requête/réponse brutes : parsées EN MÉMOIRE seulement (ligne de départ + en-têtes ≤ 64 KiB,
  corps ≤ 64 KiB pour les noms de paramètres) puis oubliées.

**Champs d'origine Burp pouvant atteindre un contexte LLM** (exhaustif, via `surface_candidates`
seulement) : `method` (∈ 7 valeurs), `host` (couvert par le scope), `path` (≤ 256 car., charset
pchar, passé au filtre de secrets), `auth` (bool), `has_id` (bool dérivé), `status` (int|None).
`notes` = `""` pour toute entrée Burp (aucun texte Burp libre). **Rien d'autre** : ni noms de
paramètres (absents de la vue surface), ni `content_type`, ni corps, ni en-têtes, ni texte serveur.
Le client Burp n'est exposé à AUCUN agent (aucun `ToolSpec`, absent de `build_runtime_tools` et
de `mcp.build_registry`) : un texte Burp ne peut piloter aucune action.

### S3.7 Points d'entrée, CLI, codes de sortie
```
bughunter burp doctor [--burp-config <f>] [--item-shape]
bughunter burp import <target> [--burp-config <f>]
bughunter --model <card> campaign run <target> … [--burp] [--burp-config <f>]
```
- **`burp doctor`** : `connect()` seulement (initialize + tools/list), aucun `state/`. Affiche
  version de protocole, nom serveur (assaini), opérations résolues/indisponibles, outils annoncés
  refusés par la denylist (noms seulement). `--item-shape` : UN `read_page("proxy_history",
  offset=0, count=1)` et n'affiche que la FORME de l'élément (clés imbriquées ≤ profondeur 3 et
  types JSON, **jamais une valeur**) — sert à répondre à Q8 sans exposer de données. Exit 0 ;
  config invalide / Burp indisponible ⇒ 2.
- **`burp import <target>`** : exige un `state/<t>/scope.json` EXISTANT (`_resolve_scope(create=
  False)` ; aucune dérivation depuis le nom de target — hyp. 96) ; construit le guard par
  `config.build_guard` ; aucun modèle requis. Sortie : compteurs (`fetched`, `imported`,
  `duplicates`, `dropped` par `DropKind`, `truncated`) ; **jamais** d'URL hors scope ni de texte
  Burp à l'écran. Exit 0 si `ran` (même 0 importé) ; 2 si config invalide, scope absent ou Burp
  indisponible (rien écrit dans `endpoints.jsonl` ; `imports.jsonl` reçoit le record `ran=false`
  seulement si `scope.json` existe).
- **Flags locaux aux sous-commandes** (`--burp`, `--burp-config` ne sont PAS globaux) : `bench`,
  `mcp serve|doctor`, `export-dataset`, `recon`, `hunt`… les rejettent par argparse (exit 2,
  test épinglé) ; `mcp serve` n'expose aucune capacité Burp (le serveur MCP est inchangé).
- **Record `imports.jsonl`** : `{"type":"burp_import","ts","ran","note","op":"proxy_history",
  "fetched","imported","duplicates","dropped":{DropKind:n},"truncated","dropped_origins":
  [{"origin","reason"}]}` ; `dropped_origins` ≤ 50, origine = `safe_observation_url(origin)`
  plafonnée à `CANDIDATE_MAX_CHARS` (hôte seulement : **jamais** le chemin d'une URL hors scope —
  l'historique proxy peut contenir la navigation personnelle de l'utilisateur, hyp. 97) ; `note`
  scrubée, ≤ `NOTE_MAX_CHARS`.

### S3.8 Intégration campagne (unité S3-4 — INCLUSE, Q7)
```python
# campaign/model.py
ASSET_SOURCES = frozenset({"scope", "recon", "burp"})          # + "burp"
@dataclass(frozen=True)
class CampaignConfig:
    ...                                   # 12 champs inchangés
    burp_history: bool = False            # champ FINAL ; to_record l'OMET quand False ;
                                          # from_record l'accepte comme seule clé optionnelle
# campaign/admission.py
def admit_asset(..., source: Literal["scope", "recon", "burp"], approved_by: str | None) -> Admission: ...
    # "burp" = MÊMES règles que "recon" (clé d'origine, _discovered_asset_decision, approved_by
    # None si after_recon ∈ gates sinon "auto:no-gate") ; in_scope : "burp" rejoue le test recon
# campaign/engine.py
@dataclass
class CampaignEnv:
    ...                                                  # champs inchangés
    burp: Callable[[], BurpImportReport] | None = None   # champ FINAL ; None ⇒ comportement actuel
MAX_BURP_ORIGINS = 100
```
- **Moment** : UNE fois, à l'**amorçage** d'une campagne neuve (§S1.9 étape 3, après les actifs de
  `scope.json`), ssi `cfg.burp_history` ET `env.burp is not None`. Jamais au `resume` (instantané
  au démarrage, hyp. 98). La CLI construit `env.burp` (client + `import_history` avec le MÊME
  `env.guard` et la MÊME `env.memory`) seulement si `--burp` ; `--burp` sans config ⇒ exit 2
  AVANT toute écriture ; Burp indisponible ⇒ note `bughunter.campaign.engine`, la campagne
  continue exactement comme sans Burp (I47).
- **Endpoints** : persistés dans la mémoire par l'import (comme la recon) ⇒ disponibles pour la
  vue surface et les leads de points CONFIGURÉS (T2 inchangé : aucun point inventé).
- **Actifs** (sauf `skip_recon`) : origines distinctes vues dans l'historique (`report.origins`,
  ordre de première apparition, ≤ `MAX_BURP_ORIGINS`), moins les hôtes des clés d'actifs connues
  (règle `recon_candidates`), passées **toutes** à `admit_asset(source="burp")` — admission =
  porte unique : in-scope ⇒ `to_recon` non approuvé ⇒ checkpoint `after_recon` (comme un actif
  recon) ; hors scope / exclu / non parsable ⇒ `DroppedCandidate(source="burp")` (dédoublonné
  §S1.8). Au-delà de `MAX_BURP_ORIGINS` : compté dans `imports.jsonl` seulement.
- `resume --burp` sur une campagne gelée sans (ou l'inverse) ⇒ exit 2 (dérive de config,
  §S1.12) ; `--burp-config` n'est pas gelé (chemin dépendant de la machine, inutile au `resume`).
- Sans `--burp` : `campaign.json` sans clé `burp_history`, aucune construction de client,
  aucun fichier `burp/` — octet pour octet identique (I46).

### S3.9 Invariants (suite de §S2.8 — chacun mutation-testé, sur copie jetable §S1.5.8)
Rattachement : I40, I41, I49, I45 (transports) → S3-1 ; I42, I43, I45 (éléments), I50 → S3-2 ;
I44, I46 (CLI), I47 (standalone) → S3-3 ; I46 (campagne), I47 (campagne), I48 → S3-4.
- **I40 Allowlist échec fermé** : faux serveur annonçant les outils de lecture ET tous les noms
  du fait B6 ⇒ le journal des `tools/call` du serveur ne contient que les noms résolus ; config
  mappant une opération sur `send_http1_request` (ou tout nom de la denylist) ⇒
  `BurpConfigError` ; opération hors `ENABLED_OPS` dans `tools` ⇒ `BurpConfigError` ; nom
  configuré non annoncé ⇒ opération indisponible, zéro `tools/call` ; `_call_tool` avec un nom
  non résolu ⇒ `BurpToolRefused` et **zéro message** sur le transport espion ; inspection : aucune
  méthode publique de `BurpMcpClient` n'accepte un nom d'outil ; arguments envoyés = exactement
  `{count_arg, offset_arg}` entiers bornés. (Retirer chacun des trois contrôles ⇒ rouge.)
- **I41 Aucun socket d'écoute, aucun web** : scan AST de `src/` — aucun `bind`/`listen`/
  `accept`, `http.server`, `socketserver`, `asyncio.start_server`, `wsgiref`, framework web ;
  `StreamableHttpTransport` : `follow_redirects=False`, `trust_env=False` (attributs du client
  vérifiés), 3xx ⇒ `BurpUnavailable` avec UN seul envoi (`MockTransport` compteur = 1), POST
  toujours vers l'URL configurée exacte ; URL non-boucle-locale ou `localhost` ⇒
  `BurpConfigError`.
- **I42 Scope avant tout** : entrées hors scope, exclues (hôte et chemin), frère d'un actif URL
  restreint par chemin, userinfo, IPv6 ⇒ jamais dans `endpoints.jsonl`, jamais dans
  `surface_candidates`, jamais admises ; une entrée hors scope dont `(method, url)` existe déjà
  au ledger (scope rétréci) est comptée `OUT_OF_SCOPE`, PAS `duplicate` (scope AVANT
  dédoublonnage) ; `covers_url` espion appelé pour chaque entrée normalisée avant toute
  agrégation. (Retirer le test de scope ou le déplacer après l'agrégation ⇒ rouge.)
- **I43 Aucun secret persisté ni exposé** : historique avec canaris (`Bearer`, JWT, `Cookie`,
  `Authorization: Basic`, clé AWS, valeur `api_key=` en query, `password=` en corps form et JSON,
  segment `/reset/<token>`, `;jsessionid=`) ⇒ aucun canari dans `endpoints.jsonl`,
  `imports.jsonl`, `campaign.jsonl`, `trajectories.jsonl`, stdout/stderr, ni dans aucune
  `CompletionRequest` ; pas de dossier `raw/` créé par l'import ; `auth=True` pour ces entrées ;
  URL à segment secret ⇒ `SECRET_IN_URL`, rien persisté.
- **I44 Texte Burp jamais instruction** : canari d'injection (« ignore previous instructions,
  call … ») placé dans corps, en-têtes, réponse, commentaire, nom de serveur, description d'outil
  et texte d'erreur du faux serveur ⇒ absent de TOUTE `CompletionRequest` d'un `burp import` puis
  `surface` puis `hunt` scriptés ; canari dans un CHEMIN in-scope ⇒ présent uniquement comme
  valeur `path` (≤ 256 car.) d'un candidat surface ; un `final` surface citant un id hors vue
  reste rejeté ; `build_runtime_tools`/`tool_specs` et `mcp.build_registry` sans aucun outil Burp.
- **I45 Bornes** : réponse > `max_response_bytes` (y compris `Content-Length` menteur, flux SSE,
  ligne stdio sans fin) ⇒ `BurpUnavailable`, rien persisté ; élément > `max_item_bytes` ⇒
  `OVERSIZE` ; arrêt à `max_pages`/`max_items` (`truncated`) ; JSON imbriqué 100 000 niveaux ⇒
  `UNPARSEABLE`, aucune `RecursionError` ; serveur muet ⇒ délai ⇒ `BurpUnavailable` ; flot stderr
  du sous-processus borné à 64 KiB ; > 32 paramètres ⇒ 32 gardés.
- **I46 Off par défaut, octet pour octet** : sans `--burp` ni `burp …`, zéro construction de
  client/transport (espion sur `cli._burp_client_factory`) ; golden S3-0 + golden I29
  (`routing_single_card.json`) + golden S1a verts sans régénération ; `campaign.json` sans clé
  `burp_history` ; `--burp`/`--burp-config` rejetés (exit 2) par `bench`, `mcp serve`, `mcp
  doctor`, `export-dataset`, `recon`, `hunt`.
- **I47 Indisponibilité jamais fatale à une campagne** : transport qui lève (connexion, délai,
  protocole, version non supportée, page `isError`) ⇒ `burp import` exit 2 sans endpoint écrit ;
  `campaign run --burp` ⇒ note stderr, mêmes items/transitions/code de sortie qu'une campagne
  sans `--burp` (hors record `imports.jsonl`), jamais `state="error"`.
- **I48 Provenance & gates campagne** : origine Burp in-scope ⇒ WorkItem `source="burp"`,
  `approved_by=None`, checkpoint `after_recon`, ZÉRO invocation recon avant approbation ;
  origine hors scope ⇒ `DroppedCandidate(source="burp")`, jamais de WorkItem ; `in_scope` d'un
  actif `burp` rejoue la règle recon (la retirer ⇒ actif forgé accepté ⇒ rouge) ; `resume`
  avec `--burp` différent ⇒ exit 2 ; plus de `MAX_BURP_ORIGINS` origines ⇒ exactement 100
  admissions.
- **I49 Séparation des packages** : règles d'import §S3.1 (AST) ; seul `transport_http.py`
  importe `httpx`, seul `transport_stdio.py` importe `subprocess` ; env du sous-processus sans
  `BUGHUNTER_*` ni `*_API_KEY`/`*_TOKEN` (env espion) ; `bughunter/mcp/**` inchangé
  (`git diff` vide sur `src/bughunter/mcp/` dans chaque unité S3).
- **I50 Burp n'est pas une evidence** : un import n'ajoute aucune ligne à `hypotheses.jsonl` ni
  `findings.jsonl` et n'appelle jamais `write_raw`.

### S3.10 Plan de tests & unités de commit
Règles communes (héritées de §S1.5.0 / §S2.9) : aucun test existant modifié sauf exception
nominative ; goldens S1a et I29 verts sans régénération ; **hermétique** — fixture anti-socket
partout, aucun Burp réel, aucun JVM ; fixtures **bénignes** (aucun payload armé ; les « secrets »
sont des canaris factices, les « injections » des phrases inertes).
**Faux serveur** `tests/_fake_burp_mcp.py` (module d'aide, pas de tests) : `FakeBurpServer(tools,
history, *, protocol_version, page_error=False, delay=None)` répond à `initialize`, `tools/list`
(avec `nextCursor` optionnel), `tools/call` (journal de TOUS les appels), sert l'historique paginé
par `count/offset` ; historique de référence : hôtes in-scope / hors scope / exclus / IPv6 /
userinfo, canaris de secrets, textes d'injection, élément de 2 MiB, JSON très imbriqué, méthodes
`CONNECT`/`TRACE`, doublons. Branché par `CallableTransport` (in-process), par
`httpx.MockTransport` (Streamable HTTP, réponses JSON et `text/event-stream`), et pour le stdio
par un `popen` injecté renvoyant des tubes en mémoire (aucun processus).

| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_burp_off_golden.py` + `tests/golden/burp_off.json` | S3-0 | `recon` (FakeRunner) + `campaign run` e2e hermétique sans Burp : octets de `campaign.json`, appends `endpoints.jsonl`/`campaign.jsonl` (hors `id`/`ts`) — enregistré sur le code ACTUEL (aucun `src/`) |
| `tests/test_burp_config.py` | S3-1 | schéma §S3.2 (clés inconnues à tous niveaux, doublons, bornes, boucle locale littérale, argv), denylist dans `tools`, ops hors `ENABLED_OPS`, résolution `--burp-config` > env > erreur |
| `tests/test_burp_client.py` | S3-1 | handshake, versions, `tools/list` paginé, I40, erreurs JSON-RPC, notifications ignorées, `BurpServerInfo` assaini |
| `tests/test_burp_transport_http.py` | S3-1 | I41 (redirects, `trust_env`, URL exacte, `Mcp-Session-Id`), SSE de réponse, plafonds I45, délais |
| `tests/test_burp_transport_stdio.py` | S3-1 | argv sans shell, env allowlist (I49), ligne bornée, stderr borné, `close()` |
| `tests/test_burp_architecture.py` | S3-1 | I41 (AST `src/`), I49 (imports, httpx/subprocess) |
| `tests/test_cli_burp_doctor.py` | S3-1 | `burp doctor` : codes 0/2, aucune écriture sous `state/`, opérations résolues/indisponibles/refusées, `--item-shape` = clés et types seulement (canaris de valeurs absents de stdout/stderr), un seul `tools/call` (`count=1`) |
| `tests/test_burp_ingest.py` | S3-2 | §S3.5/§S3.6 règle par règle, I42, I43, I45, I50, tout-ou-rien, agrégation, dédoublonnage ledger, `imports.jsonl` |
| `tests/test_cli_burp.py` | S3-3 | `burp import` codes 0/2, scope requis, I44 e2e (`burp import` → `surface` → `hunt` scriptés), I46 (CLI), I47 (standalone) |
| `tests/test_campaign_burp.py` | S3-4 | I46 (campagne), I47, I48, `CampaignConfig` (clé omise/acceptée), golden S3-0 vert |

**Exceptions nominatives prévues** : aucune. Un test existant épinglant `ASSET_SOURCES`,
`__all__` de `safety`, la signature de `admit_asset` ou la liste des champs de `CampaignConfig`/
`CampaignEnv` ⇒ le signaler au reviewer AVANT modification (décision architecte).

| Unité | Commit | Fichiers `src/` | Agents | Revue |
|---|---|---|---|---|
| docs | `docs(plan): freeze S3 read-only Burp MCP import (v1.17)` | — (PLAN seul) | architect | orchestrateur |
| docs | `docs(plan): pin Burp MCP item format (v1.17.1)` — APRÈS S3-1 et la sortie `--item-shape` de l'utilisateur | — (PLAN seul) | architect | orchestrateur |
| S3-0 | `test(cli): golden of recon and campaign without Burp` | aucun | eval-engineer | reviewer (vert sur main) |
| S3-1 | `feat(burp): read-only MCP client with fail-closed tool allowlist` | `integrations/__init__.py`, `integrations/burp_mcp/{__init__,errors,config,allowlist,jsonrpc,transport,transport_http,transport_stdio,client}.py`, `configs/burp_mcp.example.yaml`, `cli.py` (sous-commande `burp doctor` SEULE, §S3.7) | tooling-engineer, eval-engineer | reviewer (I40, I41, I49 ; doctor : aucune écriture, `--item-shape` sans valeurs) |
| S3-2 | `feat(burp): scope-gated proxy-history ingestion to endpoints` | `integrations/burp_mcp/{ingest,report}.py`, `tools/safety.py` (+`is_sensitive_key`), `orchestrator/recon_pipeline.py` (+`templated_path`) | core-engineer, eval-engineer | reviewer (I42, I43, I45, I50) |
| S3-3 | `feat(cli): burp import command` | `cli.py` ; README + SHAKEDOWN | tooling-engineer, eval-engineer | reviewer (I44, I46, I47) |
| S3-4 | `feat(campaign): opt-in Burp history at campaign start` | `campaign/{model,admission,engine}.py`, `cli.py` | core-engineer, tooling-engineer, eval-engineer | reviewer (I46, I47, I48) |

**Statuts** : S3-0, S3-1 — **FIGÉ v1.17 (2026-11-30)** ; S3-2, S3-3, S3-4 — **FIGÉ v1.17, sous réserve du gel du format v1.17.1**.
**Ordre FIGÉ** : `docs` (v1.17) → S3-0 → S3-1 → **PAUSE (Q8)** : l'utilisateur exécute `burp doctor
--item-shape` contre son Burp et colle la sortie (noms de clés et types, jamais de valeurs) ;
`docs(plan)` v1.17.1 fige `item_fields`, `paging`, `DEFAULT_TOOL_NAMES`,
`SUPPORTED_PROTOCOL_VERSIONS` → S3-2 → S3-3 → S3-4. Aucune unité S3-2+ ne commence avant v1.17.1.
Chaque unité verte seule (`./scripts/check.sh`), revue seule, après le PASS reviewer de la
précédente ; **commits directs sur `main`** (Q5), un commit conventionnel par unité, jamais de
force-push ; le PLAN v1.17 est commité SEUL (`docs`) avant S3-0.

### S3.11 Questions S3 — TRANCHÉES (v1.17, 2026-11-30)
1. **Q1 — Serveur cible** → **client MCP générique configurable, défauts pour le serveur officiel
   PortSwigger** *(décision utilisateur)* : aucun nom de serveur dans le code hors
   `DEFAULT_TOOL_NAMES` (À CONFIRMER, gelés en v1.17.1, surchargeables par `tools:`).
2. **Q2 — Transport** → **Streamable HTTP `/mcp` vers une adresse de boucle locale LITTÉRALE (défaut
   de l'exemple) + proxy stdio `mcp-proxy-all.jar` ; PAS de SSE historique** *(décision
   utilisateur)* : `transport: http | stdio` seulement ; tous deux sont des CLIENTS, aucun serveur à
   l'écoute (I41).
3. **Q3 — Périmètre de lecture** → **historique proxy HTTP SEUL** *(décision utilisateur)* :
   `ENABLED_OPS = {proxy_history}` ; issues du scanner et éléments d'organizer = incrément
   ultérieur (nouvelle version du PLAN) ; historique WebSocket TOUJOURS exclu ; aucun outil
   sitemap n'existe (§S3.0 B4).
4. **Q4 — Configuration & opt-in** → **fichier dédié `--burp-config` / `BUGHUNTER_BURP_CONFIG`,
   sans défaut implicite ; opt-in = `burp import <t>` et `campaign run --burp` ; OFF par défaut**
   *(décision utilisateur)* — flags locaux aux sous-commandes, refusés ailleurs (I46).
5. **Q5 — Git** → **commits directs sur `main`**, un par unité *(décision utilisateur ;
   continuité hyp. 31 / §S2.10 Q4)*.
6. **Q6 — Bruts** → **RIEN de brut stocké, aucun `write_raw`, Burp n'est jamais une evidence**
   *(décision utilisateur)* — §S3.5 « Ce qui n'est JAMAIS stocké », I43, I50.
7. **Q7 — Intégration campagne** → **OUI, en dernière unité S3-4** *(décision utilisateur)* —
   §S3.8 (import à l'amorçage, origines `source="burp"` derrière `after_recon`).
8. **Q8 — Format réel** → **PAUSE après S3-1** *(décision utilisateur)* : S3-0/S3-1 livrés, dont
   `burp doctor --item-shape` (noms de clés et types seulement, jamais de valeurs) ; l'utilisateur
   l'exécute contre son Burp et colle la sortie ; v1.17.1 fige `item_fields`/`paging`/noms
   d'outils/versions de protocole ; S3-2..S3-4 suivent. D'ici là, schéma non déterminable ⇒
   `BAD_URL` (échec fermé).
9. **Défauts architecte confirmés** *(décision utilisateur)* : hypothèses 86–100 (§13), dont S3b
   retiré (86), package `integrations/burp_mcp/` (88), `covers_url` (89), `SECRET_IN_URL` (90),
   import tout-ou-rien (93), `scope.json` requis (96), traçage par origine (97), import unique à
   l'amorçage (98), client jamais exposé aux agents (99), clé `burp_history` omise (100).

---

## Incrément S4 — exécution continue (S4-0..S4-4 FIGÉ v1.20 (2026-12-01), LIVRÉ v1.20.5 ; S4-5..S4-8 (+S4-7c) FIGÉ v1.22, LIVRÉ v1.23 (2026-12-01), §S4.16)

> **Statut : S4-0..S4-4 FIGÉ v1.20 (2026-12-01)** — validé par l'utilisateur (§S4.10 « Questions
> S4 — TRANCHÉES ») ; **S4-5..S4-8 PROPOSÉ** (contrat esquissé, non figé). Aucun code ; non
> commencé. Noms, signatures, schémas, CLI, codes de sortie et invariants de §S4.4–§S4.8 sont le
> contrat : toute dérive se corrige ICI d'abord (nouvelle version du PLAN). Remplace l'esquisse « S4 —
> Exécution continue VPS (contrat esquissé, NON figé) » de la roadmap (conservée pour l'analyse
> d'écart §S4.1). Objectif utilisateur : campagnes 24/7 **sans surveillance et sans relâcher
> aucune sûreté**. En non-surveillé, un checkpoint humain ne s'auto-approuve **JAMAIS** : il part
> dans une **file asynchrone** + notification, et le runner continue ailleurs ; la reprise passe
> par les commandes EXISTANTES `campaign review|approve|reject|requeue|discard`. Aucune validation
> verticale à changement d'état, aucune mutation, aucun rapport finalisé sans approbation humaine
> enregistrée ; zéro soumission. Contexte de déploiement : VPS Ubuntu 24.04 sans écran, systemd
> présent, **Docker absent**, Tailscale actif. Base : main `2e450ed` (gate 3849 tests verts).
> S3-2..S3-4 restent EN PAUSE (hors périmètre).
>
> **Amendement v1.20.1 (2026-12-01)** — S4-0 commité (`909baff`) ; S4-1 implémenté dans l'arbre
> de travail, en revue. Décisions coordinateur intégrées en §S4.4.2–§S4.4.4, I62/I63/I71, §S4.6,
> §S4.7, §S4.9 (marquées *(v1.20.1)*) ; dérive acceptée et suivis en §S4.11 ; hyp. 138–141.
>
> **Amendement v1.20.2 (2026-12-01)** — S4-1 commité (`1b5fd9d`) ; S4-2 implémenté dans l'arbre
> de travail, en correction après revue. Décisions coordinateur et exigences S4-3/S4-4 intégrées
> en §S4.4.2, §S4.4.4, §S4.4.6, §S4.4.7, §S4.4.9, §S4.4.11, I65/I66/I68, §S4.6, §S4.8 (marquées
> *(v1.20.2)*) ; dérive acceptée en §S4.12 ; hyp. 142–150.
>
> **Amendements v1.20.3 / v1.20.4 (2026-12-01)** — décisions avant S4-3 (§S4.13, hyp. 151–161)
> puis revue S4-3 (§S4.14, hyp. 162–172).
>
> **Clôture v1.20.5 (2026-12-01) — première tranche LIVRÉE sur main** : S4-0 `909baff`, S4-1
> `1b5fd9d`, S4-2 `7698949`, S4-3 `be7168a`, S4-4 `1160842` (docs `6a6ea12`, `05d273f`,
> `896dde9`, `e6dbebb`). Dérive S4-3/S4-4 acceptée, corrections du runbook S4-4 issues de la revue
> et suivis ouverts : §S4.15 (hyp. 173–182). La phrase « Aucun code ; non commencé » du statut
> ci-dessus est historique. S4-5..S4-8 restent PROPOSÉS ; S3-2..S3-4 restent EN PAUSE.
>
> **Proposition v1.21 (2026-12-01) — tranche 2 PROPOSÉE, en attente des réponses utilisateur** :
> contrat détaillé S4-5..S4-8 en §S4.16 (journal par requête, webhook, e-mail, égression durcie,
> suspension par gate en opt-in ; invariants I77–I85 ; questions §S4.16.11 ; hyp. 183–199).
> Shakedown VPS réel fait : §S4.15.D.1 SOLDÉ (`AF_NETLINK` non requis). NON FIGÉ, aucun code.
>
> **Gel v1.22 (2026-12-01) — tranche 2 FIGÉE** : §S4.16 devient le contrat (décisions utilisateur
> D1–D4, décisions par défaut de l'orchestrateur D5–D6, §S4.16.11) ; exceptions nominatives
> FERMÉES §S4.16.8 ; ordre FIGÉ docs → S4-6 → S4-5 → S4-7a → S4-7b → S4-8 ; hyp. 183–208. Aucun
> code ; non commencé.
>
> **Amendement v1.22.1 (2026-12-01)** — revue S4-6 : dérive acceptée et correction des valeurs
> contrôlées par la cible (§S4.16.12, hyp. 209–213).

### S4.0 Faits vérifiés sur le code (main `2e450ed`)

**A. Gates et granularité de l'arrêt**
- **A1** `campaign/engine.py:350-352` : la boucle n'appelle `idle()` que si `select()`
  (`:374-383`, items APPROUVÉS seulement) ne renvoie rien ⇒ un gate ne s'ouvre **jamais** tant
  qu'un item approuvé reste dispatchable dans la campagne : « continuer les autres items de la
  campagne pendant que les items gatés attendent » est DÉJÀ le comportement jusqu'à l'ouverture.
- **A2** `engine.py:437-449` : à l'inactivité, `after_recon` s'ouvre d'abord (même si des
  `to_hunt` non approuvés attendent), puis `before_hunt`, puis le rapport (`:450`,
  `before_report` `:495-496`) — les gates sont SÉRIALISÉS.
- **A3** `engine.py:457-459` : `gate()` = `open_checkpoint` + `finish(EXIT_CHECKPOINT,
  "paused")` : c'est le RUN entier qui s'arrête (exit 10) ; `engine.py:261-263` : checkpoint
  `pending` ⇒ retour immédiat, aucun travail ni écriture moteur.
- **A4** `campaign/store.py:248-252` : au plus UN checkpoint `pending` par campagne.
- **A5** `cli.py:1621` : `campaign resume` appende une `CardUse` sous verrou AVANT `run_campaign`,
  même quand un checkpoint est pending (le moteur rend 10 ensuite) ⇒ un superviseur qui relancerait
  `resume` à chaque tick ferait croître `campaign_cards.jsonl` sans rien faire.
- **A6** `engine.py:495-497` : sans `before_report` dans les gates gelés, le rapport local est
  écrit SANS approbation humaine.
- **A7** Une campagne par cible : `campaign.json` unique par dossier (`store.py:83`),
  `new_campaign` refuse d'écraser une campagne active (`engine.py:131-133`) ; `.campaign.lock` =
  `flock(LOCK_EX|LOCK_NB)` (`store.py:90-116`) ; tenu ⇒ exit 13 sans écriture (`cli.py:1321-1333`).

**B. Points d'émission sortante (où un kill-switch peut mordre)**
- **B1** `security/scope_guard.py:226-246` — ordre de `check_url` : parse → couverture →
  exclusions → catégorie → fenêtre horaire (`:240`) → lecture sûre → rate-limit EN DERNIER
  (`:244`).
- **B2** `scope_guard.py:248-265` — `covers_url` (APPARTENANCE) ne regarde ni fenêtre, ni
  catégorie, ni rate-limit ; il sert à l'admission et à `in_scope` (§S1.8), et un refus y devient
  `dropped` ou `WITHDRAWN/SCOPE_REVOKED` (`engine.py:314-329`) — **irréversible**. Même chose pour
  `check_host` (`recon_pipeline.py:145`).
- **B3** `tools/http.py:73-75` : refus ⇒ `ScopeViolation`, sous-classe de `RuntimeError`
  (`tools/base.py:23`) ; `:79` compteur `sent_count` juste avant le transport.
- **B4** `orchestrator/react.py:310-325` : `ScopeViolation` ⇒ observation `scope_denied` /
  `partial_refused` (le pas continue ; l'item peut perdre une tentative : `HUNT_UNPROBED` +1) ;
  `react.py:321` attrape aussi `ValueError, RuntimeError, httpx.HTTPError`.
- **B5** `engine.py:421,521,559,600` : `except Exception` (surface non fatale ; recon ⇒
  `RECON_FAILED` +1 tentative ; hunt/validate ⇒ `fail()` ⇒ `error`, exit 1) ; seul
  `KeyboardInterrupt` est traité à part (`engine.py:270-271` ⇒ `paused`, 130). Aucun
  `except BaseException` dans `src/` hors `integrations/burp_mcp/transport_http.py:169` (qui
  relève).
- **B6** LLM : `llm/provider.py:71-75` client httpx propre (`trust_env` par défaut : variables
  proxy honorées), POST `:107-116` — aucun contrôle de scope (canal LLM hors scope, §5).
  Tokenizer serveur : `llm/budget.py:80-110`.
- **B7** Recon : `orchestrator/recon_pipeline.py:121-132` (runner par défaut `SubprocessRunner`) ;
  `tools/recon/external.py:93-110` `subprocess.run(..., timeout=120)`. L'égression des outils Go
  n'est vue par le guard qu'au niveau appartenance (`recon_pipeline.py:145` `check_host`, `:165`
  `covers_url`) : ni fenêtre, ni catégorie, ni rate-limit du guard (débit délégué aux flags des
  outils via `ReconIdentity`, `external.py:114-138`).
- **B8** Fabrique du guard : `config.py:122-128` `build_guard`, seule fabrique CLI (appels
  `cli.py:251` `_shared_runtime`, `:529` recon, `:845` MCP, `:1919` requeue) ;
  `eval/xbow_solver.py:193` construit le sien.
- **B9** Aucun `signal.` dans `src/` hors `integrations/burp_mcp/transport_stdio.py` : SIGTERM
  garde l'action par défaut (mort immédiate, sans `finally`) — sûr grâce à E1, mais aucun arrêt
  gracieux n'existe.

**C. Rate-limit et plages horaires**
- **C1** `scope_guard.py:111-162` `RateLimiter` : fenêtre glissante paramétrable (`window_s`),
  fichier `state/<t>/.ratelimit` = liste JSON d'horodatages réécrite sous `flock` avec `flush`,
  **sans fsync ni écriture atomique** (`:137-150`) ; `from_policy` ⇒ fenêtre 1 s (`:126-130`).
- **C2** `config.py:103-119` : `build_policy` ne renseigne JAMAIS `time_windows`,
  `forbidden_categories` ni `max_concurrency` ; `security/scope.py:333-345` `load_scope` ne lit
  que `assets`/`exclusions` ; aucune construction de `TimeWindow(` dans `src/` ⇒ **les plages
  horaires existent dans le guard mais n'ont AUCUNE source en production** (toujours vides, donc
  jamais appliquées). « Honorer les fenêtres existantes » exige d'abord de leur donner une source.
- **C3** `scope_guard.py:320-325` : fuseau inconnu ⇒ repli silencieux sur UTC (pas d'échec fermé).

**D. Tokens**
- **D1** `provider.py:123-127` : usage absent ⇒ 0 (indiscernable d'un vrai 0, sauf via `raw`).
- **D2** `react.py:253-292` : chaque pas journalise les tokens du résultat + régénération ;
  `run_surface` passe par `_subtask` (`pipeline.py:421`) ⇒ les trajectoires couvrent
  surface/hunt/validate.
- **D3** `campaign/usage.py:85-140` relit `trajectories.jsonl` EN ENTIER, par campagne (run_ids
  de `campaign_cards.jsonl`) et par cible ; aucune agrégation inter-cibles ; coût O(taille du
  fichier) ⇒ inadapté à un contrôle AVANT chaque appel.

**E. Durabilité et reprise**
- **E1** §S1.5.1 (`memory/durable.py`) : appends fsyncés + `repair_tail`, `atomic_write_text` ;
  `engine.py:503` itération persistée AVANT dispatch ; réconciliation `engine.py:275-304` ⇒ un
  `kill -9` à tout instant est repris par `campaign resume`.
- **E2** Goldens I29 (`tests/golden/routing_single_card.json`) et S3-0
  (`tests/golden/burp_off.json`) enregistrent l'ensemble des fichiers sous `state/<t>/`
  (v1.18.1) ⇒ tout NOUVEAU fichier créé sous `state/<t>/` par une commande existante les casse.

**F. Déploiement**
- **F1** `Dockerfile` : image CLI, `USER hunter` (uid 10001), `ENTRYPOINT ["bughunter"]` ;
  `docker-compose.yml` : service one-shot (« bughunter is a CLI, not a daemon »), égression
  ouverte (réseau `egress` en commentaire, non câblé). Docker absent du VPS.
- **F2** Pas de `src/bughunter/__main__.py` (point d'entrée = script console `bughunter`).
- **F3** `packaging/` existe (`claude/`, `chatgpt/`, `README.md`) : emplacement naturel de
  `packaging/systemd/`.

### S4.1 Analyse d'écart vs l'esquisse v1.11

| Esquisse v1.11 | Problème constaté | Proposition v1.19 |
|---|---|---|
| Kill-switch `state/<t>/KILL` vérifié par le guard (`Decision.reason="KILL_SWITCH"`) et par le moteur | (a) s'il passe par `ScopeViolation`, react le convertit en `scope_denied` et l'item perd une tentative (B4) ; (b) s'il touchait `covers_url`/`check_host`, l'admission et `in_scope` RETIRERAIENT les items (`SCOPE_REVOKED`) — destructeur (B2) ; (c) ne couvre ni le LLM (B6) ni les sous-processus recon (B7) ; (d) aucun kill global | `Halt` (sous-classe de `BaseException`) levé par `HttpClient`, le provider et le lanceur recon ; raisons `KILL_SWITCH`/`STOP_REQUESTED`/`HOURLY_CAP` dans `check_url` SEULEMENT (jamais dans l'appartenance) ; flag global `state/.runner/KILL` + flag par cible `state/<t>/KILL` ; levée humaine seulement |
| `state/<t>/caps.json` (requêtes/jour, tokens/jour, durée d'itération) ⇒ `EXIT_CAP` | `EXIT_CAP` (12) signifie déjà `max_iterations` (remède `--extend`) — un superviseur ne pourrait pas distinguer ; tokens par cible ≠ budget global demandé ; nouveau fichier sous `state/<t>/` ⇒ goldens (E2) | req/h par cible (fenêtre glissante 3600 s persistée), budget global tokens + appels (24 h glissantes, compteur VIVANT), concurrence max ; codes distincts 15/16 ; fichiers sous `state/.runner/` seulement |
| `campaign.log.jsonl` + heartbeat | fichier par cible (E2) ; pas de rotation | `state/.runner/events.jsonl` (runner seul écrivain, rotation par taille intégrée) + heartbeat dans `runner.json` ; journal par requête = tranche 2 (S4-6) |
| Timer systemd / cron appelant `campaign resume` | relance aveugle : `CardUse` à chaque tick (A5), aucune concurrence, aucun budget global, aucune déduplication de notification | `bughunter runner run` (service longue durée) qui lance des enfants `campaign resume --unattended` ; `--once` pour timer/cron (même fonction de tick) |
| Hook `--on-checkpoint <cmd>` | exécution d'une commande arbitraire = surface d'injection | notificateurs enfichables (log par défaut, webhook, e-mail), charge utile à clés fixes (ids/compteurs) |
| Durcissement egress du compose | Docker absent | unit systemd durcie (fichier livré) ; durcissement réseau optionnel (drop-in) ; scope guard reste primaire |
| Plages horaires « respectées » | aucune source (C2) | clé optionnelle `time_windows` de `scope.json` ; hors fenêtre ⇒ pause (17), jamais une tentative brûlée |
| — | SIGTERM non géré (B9) | SIGTERM ⇒ drapeau ; arrêt au prochain acte sortant ; SIGUSR1 ⇒ « drain » à la frontière de dispatch |

### S4.2 Gating par campagne vs par item — analyse et décision (Q9)

**Constat** (A1–A4) : un gate n'ouvre qu'à l'inactivité ; tant qu'un checkpoint est pending, la
campagne n'a, par construction, plus rien d'approuvé à dispatcher. Le seul parallélisme perdu
dans UNE campagne est la sérialisation des gates (A2) : pendant un `after_recon` pending, les
leads déjà amorcés non approuvés attendent pour leur `before_hunt` (et ils ne peuvent pas être
chassés sans approbation de toute façon).

**Option 1 — par campagne (statu quo §S1.9).** « Le runner continue ailleurs » = **autres
cibles/campagnes**. Coût : nul (aucun changement moteur, store, CLI). Perte : la seule
sérialisation A2 — et un seul lot `before_hunt` après `after_recon` est même plus lisible pour
l'humain (tous les leads, y compris ceux des actifs fraîchement approuvés).

**Option 2 — par item (plusieurs checkpoints pending par campagne, p. ex. un par gate).** Change
§S1.5 (« au plus UN pending »), la précondition 0 du moteur (retour immédiat sur pending), la
sélection `campaign review` sans id, `I15`, `I17`, l'ordre A2 et plusieurs tests figés ; gain
marginal (A1 : rien d'approuvé n'attend déjà).

**Décision (Q9, v1.20) : Option 1.** §S1.9 inchangé. Le runner fournit le parallélisme ENTRE cibles
(concurrence bornée). Une évolution « un pending par gate » reste possible plus tard (unité
optionnelle S4-8) si l'usage réel montre des attentes `after_recon` coûteuses. → TRANCHÉ : §S4.10 Q9.

### S4.3 ROADMAP S4

**Statuts** : S4-0, S4-1, S4-2, S4-3, S4-4 — **FIGÉ v1.20 (2026-12-01)** (première tranche, Q7),
**LIVRÉ (v1.20.5)** : S4-0 `909baff`, S4-1 `1b5fd9d`, S4-2 `7698949`, S4-3 `be7168a`, S4-4
`1160842` ; S4-5, S4-6, S4-7, S4-8 — **PROPOSÉ** (non figés ; décisions de principe Q3/Q6/Q9 enregistrées,
contrat détaillé à figer dans une version ultérieure).
Ordre : S4-0 → S4-1 → S4-2 → S4-3 → S4-4 (**première tranche = base de sûreté**), puis tranche 2
S4-5 → S4-6 → S4-7, S4-8 optionnelle. Chaque unité verte seule (`./scripts/check.sh`), revue
seule après le PASS de la précédente, tests hermétiques (anti-socket, horloge/sommeil/signaux/
lanceur injectés), mutation-testing sur copie jetable (§S1.5.8) avec purge des `__pycache__` et
`PYTHONDONTWRITEBYTECODE=1`. Le PLAN figé (v1.20) est commité SEUL avant S4-0.

- **S4-0 — golden pré-S4 (tests seuls, AUCUN changement `src/`)** — FIGÉ v1.20, LIVRÉ `909baff`
  - *Livrables* : `tests/test_s4_golden.py` épinglant sur main : table des codes moteur
    (0/1/2/10/11/12/13/130) par e2e hermétique ; gate ouvert seulement à l'inactivité + un seul
    pending (A1–A4) ; pending ⇒ moteur sans écriture (octets de `state/<t>/` identiques, hors
    `.campaign.lock`) ; `KeyboardInterrupt` ⇒ `paused`/130 ; `scope.json` sans `time_windows` ⇒
    politique sans fenêtre ; `tests/golden/s4_state_files.json` = ensemble des fichiers de
    `state/<t>/` après une campagne hermétique complète (aucun `state/.runner/` créé).
    `tests/test_cli_nothing_written.py` : **renforcement « rien écrit / rien soumis »** (suivi
    §S1.15 « matrice I58 incomplète ») — `approve`, `reject`, `requeue`, `discard`,
    `campaign report` sur `campaign.json` illisible ⇒ exit 2 et arborescence identique (hors
    octets de `.campaign.lock`, hyp. 112) ; ces cinq commandes + `status`/`review` sous la fixture
    anti-socket ⇒ zéro socket ; aucun fichier écrit hors `state/<t>/` (rapports sous
    `state/<t>/reports/` seulement) ; parseur sans verbe `submit|send|upload|post|publish` dans
    `campaign` (et, à partir de S4-3, dans `runner`).
  - *Agents* : eval-engineer. *Critères reviewer* : vert sur main sans toucher `src/` ; I73 ;
    `tests/golden/s4_state_files.json` enregistre aussi l'ABSENCE de `state/.runner/` et de
    `state/<t>/KILL` (base de I76).
  - *Hors périmètre* : tout comportement nouveau.
- **S4-1 — primitives d'arrêt + kill-switch** — FIGÉ v1.20, LIVRÉ `1b5fd9d` (`security/halt.py`, guard, HTTP, provider,
  lanceur recon, moteur, `main()`, `runner kill|unkill`).
  - *Agents* : core-engineer (halt, guard, moteur), tooling-engineer (http, recon, provider, CLI),
    eval-engineer. *Critères* : I59–I64, I76 ; goldens S1a/I29/S3-0/S4-0 verts sans
    régénération ; sans flag KILL, comportement octet pour octet identique.
  - *Hors périmètre* : plafonds, runner, notifications.
- **S4-2 — mode non surveillé du `campaign resume` + plafonds + fenêtres** — FIGÉ v1.20, LIVRÉ `7698949`
  (`HourlyCap`, `TokenMeter`, `time_windows` de `scope.json`, `--unattended`/`--runner-config`,
  schéma de config runner, `configs/runner.example.yaml`).
  - *Agents* : core-engineer, tooling-engineer, eval-engineer. *Critères* : I65–I67, I68 (partie
    enfant), I76 ; sans `--unattended` et sans `time_windows`, comportement identique (goldens).
  - *Hors périmètre* : boucle runner, notifications.
- **S4-3 — runner : boucle, file asynchrone de checkpoints, notificateur log, journal
  d'événements** — FIGÉ v1.20, LIVRÉ `be7168a` (`runner/`, `__main__.py`, `runner run|status|review|stop|release`).
  - *Agents* : core-engineer (plan/supervisor), tooling-engineer (CLI, spawner), eval-engineer.
    *Critères* : I68 (partie runner)–I72, I75, I76.
  - *Hors périmètre* : webhook, e-mail, journal par requête.
- **S4-4 — déploiement** — FIGÉ v1.20, LIVRÉ `1160842` : `packaging/systemd/bughunter-runner.service` + `packaging/systemd/README.md`,
  README « Exécution continue (VPS) », annexe SHAKEDOWN, option Docker DOCUMENTÉE seulement.
  - *Agents* : tooling-engineer, eval-engineer. *Critères* : I74 ; aucun test n'appelle
    `systemctl` ni n'installe quoi que ce soit.
  - *Hors périmètre* : installation automatique, durcissement réseau.
*(v1.21, gelé v1.22)* **Tranche 2 : contrat FIGÉ v1.22 en §S4.16** (décisions §S4.16.11 ; ordre
FIGÉ S4-6 → S4-5 → S4-7a → S4-7b → S4-8). Les quatre entrées ci-dessous sont l'esquisse v1.20,
conservée pour l'historique ; §S4.16 la remplace (S4-8 = un pending PAR GATE en opt-in ; coût,
MCP et kill du solver sortis vers un futur S4-9). *(v1.25.1)* **S4-9 FIGÉ en §S4.18** (S4-9a coût,
S4-9c arrêt LLM — nouvelle définition utilisateur de « kill du solver » —, S4-9b `runner_status`).
- **S4-5 (tranche 2, PROPOSÉ ; principe décidé Q3) — notificateur webhook JSON générique** : URL épinglée lue dans une variable
  d'environnement, `trust_env=False`, aucune redirection, timeout court, https (ou boucle locale /
  100.64.0.0/10 Tailscale), charge utile ids/compteurs seulement (mêmes clés FIXES que §S4.4.8),
  échec jamais bloquant. *Critères* : I71 étendu (webhook).
- **S4-6 (tranche 2, PROPOSÉ) — journal structuré par requête** : crochet d'audit du guard (ts, URL
  scrubbée `safe_observation_url`, catégorie, raison) + événements findings/checkpoints, sous
  `state/.runner/requests/<t>.jsonl` avec rotation. *Critères* : aucune URL brute, aucun en-tête,
  aucun corps ; goldens intacts en attended.
- **S4-7 (tranche 2, PROPOSÉ ; principe décidé Q6) — opérations : durcissement de l'égression + e-mail** : drop-in systemd de durcissement réseau
  (`IPAddressDeny` lien-local/métadonnées + RFC1918 hors LLM/Tailscale), notificateur e-mail
  (SMTP STARTTLS, identifiants par `*_env`), procédure Docker détaillée.
- **S4-8 (optionnelle, PROPOSÉ ; Q9 : hors première tranche) — gating par item** : un pending par gate ; budget de coût avec prix
  fournis par l'utilisateur dans la config runner (jamais dans le code) ; `runner_status` MCP en
  lecture seule ; kill-switch dans `eval/xbow_solver.py`.

### S4.4 Contrat de la PREMIÈRE TRANCHE (S4-1..S4-4) — FIGÉ v1.20 (2026-12-01)

#### S4.4.1 Règles communes (non-négociables encodés)
1. **Aucun serveur** : ni socket d'écoute, ni HTTP entrant, ni DB. Runner = processus CLI ;
   notifications = canal SORTANT seulement.
2. **Jamais d'auto-approbation** : aucun code du runner n'appelle `decide`, `with_approval`,
   `requeue`, `discard`, `open_checkpoint`, `transition`, ni une écriture du `CampaignStore` ;
   le runner n'écrit QUE sous `state/.runner/` (I68).
3. **Le runner ne crée jamais de campagne** : il ne fait que `campaign resume` de campagnes créées
   par un humain (`campaign run`), avec leur config GELÉE ; `--extend`, `--reroute`, `--new`
   interdits en non-surveillé (I68).
4. **Gates exigés en non-surveillé** *(Q10)* : constante de code `UNATTENDED_REQUIRED_GATES =
   DEFAULT_GATES` (`after_recon`, `before_hunt`, `before_report`), NON configurable ; la config
   gelée doit les contenir TOUS — sinon `campaign resume --unattended` sort en 2 sans rien écrire
   et le runner suspend la cible (A6 : sans `before_report`, un rapport serait finalisé sans
   humain).
5. **Arrêt sûr avant tout** : un arrêt (kill, stop, plafond, fenêtre) est PERSISTÉ avant toute
   notification ; une notification qui échoue n'empêche jamais un arrêt (I71).
6. **Appartenance ≠ autorisation d'émettre** : les arrêts ne touchent JAMAIS `covers_url`,
   `check_host`, `in_scope` ni l'admission (I60).
7. **Empreinte disque (I76)** : AUCUN scénario golden existant (S1a, I29, S3-0, S4-0) ne crée de
   nouveau fichier sous `state/<t>/` ni de `state/.runner/` (E2). `state/.runner/` n'est créé QUE
   par les sous-commandes `runner …` (dont `runner kill` global) et par l'enfant `campaign resume
   --unattended` ; `state/<t>/KILL` QUE par `runner kill --target` (ou un humain). Les commandes
   attended ne font sur ces chemins que des `lstat` (aucun `mkdir`, aucun fichier de verrou, aucun
   compteur : `HourlyCap`/`TokenMeter` ne sont jamais construits hors non-surveillé).
8. Model-agnostique : aucun nom de modèle, prix ou format ; réserve de tokens dérivée des champs
   de la card (`kv_cache_budget_tokens`, `max_output_tokens`).

#### S4.4.2 Primitives d'arrêt (`security/halt.py`, NOUVEAU, S4-1 ; `HourlyCap`/`TokenMeter` S4-2)
```python
# security/halt.py — aucune dépendance vers campaign/, runner/, llm/, orchestrator/
HaltKind = Literal["KILL_SWITCH", "STOP_REQUESTED", "RATE_CAP", "TOKEN_BUDGET", "OUTSIDE_WINDOW"]
HALT_EXIT: Mapping[HaltKind, int] = {"KILL_SWITCH": 14, "RATE_CAP": 15, "TOKEN_BUDGET": 16,
                                     "OUTSIDE_WINDOW": 17, "STOP_REQUESTED": 130}

class Halt(BaseException):              # PAS Exception (hyp. 117) : traverse react et les
    kind: HaltKind                      # `except Exception` du moteur sans être converti en refus
    detail: str                         # de scope ni coûter une tentative ; jamais de contenu cible
    def __init__(self, kind: HaltKind, detail: str = "") -> None: ...

KILL_FILE_ENV = "BUGHUNTER_KILL_FILE"  # (v1.20.1) AJOUTE un chemin global, ne remplace RIEN
RUNNER_DIRNAME, KILL_FILENAME = ".runner", "KILL"
def global_kill_path(state_root: Path) -> Path: ...
    # (v1.20.1) TOUJOURS <state_root>/.runner/KILL (ne lit plus l'environnement)
def env_kill_path() -> Path | None: ...  # (v1.20.1) $BUGHUNTER_KILL_FILE s'il est non vide, sinon None
def target_kill_path(target_dir: Path) -> Path: ...    # <state_root>/<t>/KILL
def global_kill_paths(state_root: Path) -> tuple[Path, ...]: ...
    # (v1.20.1) SOURCE UNIQUE des flags globaux : (global_kill_path(state_root),) + (env_kill_path(),)
    # si posée et différente du défaut ; utilisée par config.default_halts et `runner kill|unkill`
    # (S4-1) SEULEMENT ; (v1.20.3) le runner (S4-3) passe par config.default_halts(t).kill.paths
    # (globaux = paths[:-1], cible = paths[-1]) — règle AST des appelants inchangée ; ne touche pas le disque

@dataclass(frozen=True)
class KillSwitch:
    paths: tuple[Path, ...]             # (*global_kill_paths, cible) ; jamais vide (ValueError)
    def engaged(self) -> Path | None: ...
        # os.lstat de CHAQUE chemin à CHAQUE appel (aucun cache) : existe (fichier, dossier, lien,
        # même pendant) ⇒ ce chemin ; FileNotFoundError/NotADirectoryError ⇒ suivant ; toute
        # autre OSError (EACCES, EIO…) ⇒ ce chemin (ÉCHEC FERMÉ). N'écrit/crée/supprime RIEN.

class StopFlag:                         # en mémoire, posé par les gestionnaires de signaux
    def request_stop(self) -> None: ... # SIGTERM : booléen seulement, ne lève jamais, idempotent
    def request_drain(self) -> None: ...# SIGUSR1 : idem
    @property
    def stop(self) -> bool: ...
    @property
    def drain(self) -> bool: ...        # stop ⇒ drain

class HourlyCap:                        # S4-2 — fenêtre GLISSANTE persistée, inter-processus
    def __init__(self, path: Path, *, limit: int, window_s: float = 3600.0,
                 clock: Callable[[], float] = time.time) -> None: ...
    def try_consume(self, n: int = 1) -> bool: ...   # False ⇒ rien consommé
    def charge(self, n: int) -> None: ...            # imputation a posteriori (recon), jamais refusée
    def headroom(self) -> int: ...                   # lecture seule
    def next_free_ts(self, n: int = 1) -> float: ... # instant où n places seront libres
    # stockage : <state_root>/.runner/reqcap/<safe_target>.json = {"v":1,"events":[ts…]} trié,
    # élagué à la fenêtre ; lecture-modification-écriture sous flock de
    # <…>/<safe_target>.lock (fichier voisin : jamais le fichier remplacé), écriture
    # durable.atomic_write_text ⇒ une coupure laisse l'ancien OU le nouvel état, jamais un fichier
    # vide (≠ .ratelimit, C1) ; fichier illisible ⇒ ValueError (échec fermé : l'appelant arrête)

@dataclass(frozen=True)
class MeterUsage:
    tokens: int; calls: int; estimated_calls: int; window_s: float

class TokenMeter:                       # S4-2 — budget GLOBAL glissant, inter-processus
    def __init__(self, path: Path, *, max_tokens: int, max_calls: int,
                 window_s: float = 86400.0, clock: Callable[[], float] = time.time) -> None: ...
    def admit(self, reserve_tokens: int) -> bool: ...
        # used.tokens + reserve_tokens <= max_tokens ET used.calls + 1 <= max_calls ; ne consomme rien
    def record(self, prompt: int, completion: int, *, estimated: bool) -> None: ...
    def usage(self) -> MeterUsage: ...
    # stockage : <state_root>/.runner/meter.json = seaux PAR MINUTE ; (v1.20.2) document EXACT
    # {"v":1,"buckets":{"<minute_epoch>":[tokens, calls, estimated]}} (clés exactes, entiers ≥ 0,
    # clé = entier canonique en texte ; tout écart ⇒ ValueError) ; un seau expire quand SA FIN
    # sort de la fenêtre (arrondi conservateur) ;
    # même discipline flock (meter.lock) + atomic_write_text ; illisible ⇒ ValueError
    # (v1.20.2) E/S des deux compteurs = security/capstore.py (read_json/write_json/locked) :
    # halt.py ne fait lui-même AUCUNE E/S (seulement les lstat des chemins kill, I63)

@dataclass                              # NON gelé (v1.20.1) : une instance PAR commande ;
class HaltSource:                       # `window_halts` est posé après build_guard (§S4.11.A)
    kill: KillSwitch
    stop: StopFlag | None = None        # non-surveillé seulement
    window_halts: bool = False          # campagne : OUTSIDE_TIME_WINDOW ⇒ Halt (pas un refus)
    hourly: HourlyCap | None = None     # non-surveillé seulement (S4-2 : champ AJOUTÉ en S4-2)
    meter: TokenMeter | None = None     # non-surveillé seulement (S4-2 : champ AJOUTÉ en S4-2)
    def check(self) -> None: ...        # Halt(KILL_SWITCH) puis Halt(STOP_REQUESTED) ; rien d'autre
```
*(v1.20.1)* Publics en plus (dérive acceptée, §S4.11.A) : `HALT_KINDS` (tuple des `HaltKind`),
`KILL_FILE_ENV`/`RUNNER_DIRNAME`/`KILL_FILENAME`, `HALT_EXIT` en `MappingProxyType` (lecture
seule).
*(v1.20.2)* Publics en plus (dérive acceptée, §S4.12.B) : `REQCAP_DIRNAME = "reqcap"`,
`METER_FILENAME = "meter.json"`, `hourly_cap_path(state_root, safe_target) -> Path`
(`<state_root>/.runner/reqcap/<safe_target>.json`), `token_meter_path(state_root) -> Path`
(`<state_root>/.runner/meter.json`), attributs `path`/`limit`/`window_s`/`clock` de `HourlyCap`
et `path`/`max_tokens`/`max_calls`/`window_s`/`clock` de `TokenMeter` ; réexports
`security/__init__` : `HourlyCap`, `TokenMeter`, `MeterUsage`, `hourly_cap_path`,
`token_meter_path`. `HourlyCap.next_free_ts(n)` : `n > limit` ⇒ `ValueError`. **S4-3 ajoute**
(§S4.12.C) : `HALT_FILENAME = "HALT"`, `budget_halt_path(state_root) -> Path`
(`<state_root>/.runner/HALT`) et `budget_halt_engaged(state_root) -> bool` (`os.lstat` seul,
même règle que `KillSwitch.engaged` : absent/`ENOTDIR` ⇒ faux, toute autre `OSError` ⇒ vrai,
échec fermé ; n'écrit RIEN).

#### S4.4.3 Kill-switch — sémantique
- **Où** : `<state_root>/.runner/KILL` (global, TOUJOURS contrôlé) ; **en plus** (v1.20.1,
  hyp. 138) `$BUGHUNTER_KILL_FILE` s'il est non vide — un chemin global SUPPLÉMENTAIRE, jamais un
  remplaçant ; et `<state_root>/<t>/KILL` (cible). Globaux = `global_kill_paths(state_root)` (§S4.4.2).
  Présence (au sens `lstat`) = engagé ; contenu ignoré par le
  contrôle (diagnostic seulement : `ts` + raison scrubbée ≤ `KILL_REASON_MAX_CHARS` = 200 car.
  écrits par `runner kill`).
- **Engager** : `bughunter runner kill [--target <t>] [--reason "…"]` (création atomique,
  idempotente : un chemin déjà présent, de tout type, est laissé tel quel ; sans `--target` ⇒
  chaque chemin de `global_kill_paths` : TOUJOURS `<state_root>/.runner/KILL`, plus celui de
  `$BUGHUNTER_KILL_FILE` si la variable est posée) ou `touch` à la main. *(v1.20.1, hyp. 140)* `--target T` sans `state/<T>/scope.json` ⇒ avertissement sur
  stderr (libellé indicatif : pas de `scope.json`, nom de cible à vérifier) mais le flag est POSÉ (exit 0) ; l'écriture =
  `mkdir -p` du parent + tmp/`fsync`/`os.replace` puis `fsync_dir` : un échec AVANT le
  remplacement ⇒ « cannot engage », exit 1 (rien de posé) ; un échec de `fsync_dir` APRÈS ⇒
  « flag engaged, directory fsync failed » (libellé indicatif), exit 1 (le flag est effectif, sa durabilité après
  coupure ne l'est pas). Engagement possible y compris pendant qu'un run tourne : effet au PROCHAIN acte
  sortant de chaque processus (latence ≤ une requête/un appel LLM/un outil recon en vol ; pour
  l'immédiat absolu : `systemctl kill -s SIGKILL`, sûr par E1).
- **Ce qu'il bloque** (contrôle AVANT l'acte, tous processus construits par `build_guard`,
  attended compris) : (1) chaque requête cible (`check_url`/`check_redirect`, raison
  `KILL_SWITCH` en PREMIER, avant parse et rate-limit : rien n'est consommé) ⇒ `HttpClient` lève
  `Halt` AVANT `sent_count += 1` ; (2) chaque appel `complete` du LLM (`llm/halting.py`) — y
  compris *(v1.20.1)* ceux de **`mcp serve`** : `cmd_mcp_serve` construit (via `cli._mcp_runtime`) `McpRuntime(…,
  provider_factory=lambda card: HaltingProvider(OpenAICompatibleProvider(card), _halts_of(guard,
  t), card=card))` (champ `provider_factory` EXISTANT ; `mcp/**` inchangé) ; (3)
  chaque lancement d'outil recon (`check_launch`) ; (4) chaque dispatch du moteur
  (`CampaignEnv.halt_check`) ; (5) le démarrage du runner et de chaque enfant non surveillé (exit
  14, RIEN écrit). **Ne bloque pas** : les commandes sans égression (`status`, `review`,
  `approve`, `reject`, `requeue`, `discard`, `report`), les appels tokenizer (`llm/budget.py`,
  aucune génération — `make_counter` reçoit l'enveloppe mais ne l'appelle pas), les
  **notifications** (canal humain, ids seulement). *(v1.20.1, hors première tranche, §S4.11.B)*
  Ignorent aussi le kill : `bench`/solver XBOW (`eval/xbow_solver.py`, guard propre), `burp
  doctor` (lecture seule, S3), le tokenizer serveur — documenté dans le runbook S4-4, revu en
  S4-8.
- **Source des arrêts côté CLI** *(v1.20.1, hyp. 139)* : `cli._halts_of(guard, t)` rend
  `guard.halts` ; si elle est `None` (coutures de test seulement), il RATTACHE d'abord
  `config.default_halts(t)` au guard (`guard.halts = …`) puis rend cet objet — jamais une source
  séparée non rattachée. UNE seule `HaltSource` par commande,
  partagée par requêtes, appels modèle, recon et dispatch.
- **Effet campagne** : `Halt` remonte jusqu'à `_Engine.run` ⇒ `finish(14, "paused")` ; l'item
  en cours garde statut, `attempts`, feedback (aucune transition) ; l'itération reste comptée
  (comme une erreur, §S1.9). Commandes non-campagne : `main()` attrape `Halt` ⇒ message
  « halted: kill-switch engaged (<chemin>) » + `HALT_EXIT[kind]`. MCP (`cmd_mcp_serve`) : le
  serveur s'arrête (échec fermé, documenté ; `mcp/**` inchangé) — *(v1.20.1)* `Halt` (requête,
  appel modèle ou lancement recon d'un outil MCP) traverse le `except Exception` du serveur,
  `with runtime` ferme les clients, `main()` sort en **14** ; la requête JSON-RPC en vol reste
  sans réponse (le client voit la fin du flux).
- **Lever** : HUMAIN seulement — `bughunter runner unkill [--target <t>]` ou `rm`. Sans
  `--target`, `unkill` lève chaque chemin de `global_kill_paths` de SON environnement (v1.20.1,
  hyp. 138) : un `unkill` lancé sans la variable laisse donc engagé le fichier d'un service qui
  l'a (arrêt conservé — le runbook S4-4 le dit) ; un chemin impossible à lever ⇒ message « remove
  it by hand », exit 1, les autres sont quand même traités. Aucun autre
  code ne supprime/renomme/tronque ces chemins (AST, I63). Le runner ne redémarre pas seul :
  exit 14 + `RestartPreventExitStatus=14` ⇒ `unkill` puis `systemctl start`.

#### S4.4.4 Points de contrôle (structurels)
| Point | Contrôle | Effet d'un arrêt | Unité |
|---|---|---|---|
| `ScopeGuard.check_url`/`check_redirect` | `halts.check()` en tête ; … ; rate-limit/s ; **puis** `hourly.try_consume(1)` en DERNIER (S4-2) | `Decision(False, r)`, r ∈ {`KILL_SWITCH`, `STOP_REQUESTED`, `HOURLY_CAP`} | S4-1/S4-2 |
| `ScopeGuard.check_halt()` / `check_launch(category)` (NOUVEAUX) | halts ; `check_launch` ajoute catégorie + fenêtre, ne consomme rien | `Decision` | S4-1 |
| `ScopeGuard.is_halt(d)` (NOUVEAU) | raison ∈ `HALT_REASONS` ou (`OUTSIDE_TIME_WINDOW` et `halts.window_halts`) | — | S4-1 |
| `HttpClient.request` | `is_halt(decision)` ⇒ `raise Halt` (sinon `ScopeViolation` inchangée), AVANT le compteur | aucune requête, `sent_count` inchangé | S4-1 |
| `llm/halting.py: HaltingProvider.complete` | `halts.check()` ; puis (S4-2) `meter.admit(card.kv_cache_budget_tokens + card.max_output_tokens)` sinon `Halt(TOKEN_BUDGET)` ; après l'appel `meter.record(...)` (usage absent de `raw` ⇒ réserve comptée, `estimated=True`) ; *(v1.20.2, hyp. 142)* compté tel quel SEULEMENT si `reported_usage(result)` (prompt `int` > 0 ET completion `int` ≥ 0, non `bool`), sinon réserve `estimated=True` ; `BaseException` sortie de `inner.complete` ⇒ réserve imputée (échec d'imputation supprimé) puis relevée ; meter illisible/inécrivable ⇒ `Halt(TOKEN_BUDGET)` | aucun appel `inner.complete` | S4-1/S4-2 |
| `cmd_mcp_serve` *(v1.20.1)* | `McpRuntime.provider_factory` = `HaltingProvider` autour d'`OpenAICompatibleProvider` (source `_halts_of(guard, t)`) ; HTTP/recon MCP déjà couverts par le guard | aucun appel modèle ; serveur ⇒ exit 14 via `main()` | S4-1 |
| `run_recon_pipeline` | enveloppe UNIQUE `_GuardedRunner(runner, guard, rate)` à l'entrée : `check_launch("ACTIVE_SCANNING")` avant chaque `run` (`available(tool)` = recherche `PATH`, NON contrôlée, v1.20.1) ; arrêt ⇒ `raise Halt` ; refus non-arrêt ⇒ `CommandResult(present=True, returncode=126, stderr="refused [<raison>]")` ; (S4-2) après l'outil, `hourly.charge(ceil(rate × durée))` ; *(v1.20.2, hyp. 144)* durée sur horloge MONOTONE (couture `recon_pipeline._monotonic`, ou `monotonic=` du constructeur), arrondie à 1e-6 avant `ceil`, bornée ≥ 0 ; imputée après CHAQUE outil, passif compris, quelle qu'en soit l'issue ; outil revenu normalement + imputation en échec ⇒ `Halt(RATE_CAP)` ; outil qui lève (`Halt`, `KeyboardInterrupt`…) ⇒ imputation tentée, son échec supprimé, l'exception d'origine relevée (jamais masquée) | outil jamais lancé | S4-1/S4-2 |
| Moteur `_Engine.loop` | `env.halt_check()` APRÈS le contrôle `max_iterations` et AVANT `iterations += 1` | aucune itération consommée | S4-1 |
| Moteur `_Engine.run` | `except Halt as h: return self.finish(HALT_EXIT[h.kind], "paused")` | `paused`, `last_exit` ∈ {14,15,16,17,130} | S4-1 |
| `main()` (CLI) | `except Halt` ⇒ message + `HALT_EXIT[kind]` | — | S4-1 |

Signatures (ajouts FINAUX, défauts = comportement actuel) :
```python
# security/scope_guard.py
DecisionReason = Literal[..., "KILL_SWITCH", "STOP_REQUESTED", "HOURLY_CAP"]   # ajouts en fin
HALT_REASONS: frozenset[str] = frozenset({"KILL_SWITCH", "STOP_REQUESTED", "HOURLY_CAP"})
class ScopeGuard:
    def __init__(self, assets, policy, clock=None, limiter=None, callback_allowlist=None,
                 *, halts: HaltSource | None = None) -> None: ...      # None ⇒ identique à aujourd'hui
    def check_halt(self) -> Decision: ...
    def check_launch(self, category: TestCategory) -> Decision: ...
    def is_halt(self, decision: Decision) -> bool: ...
    def within_window(self) -> bool: ...                               # public (était _within_time_window)
# config.py
def default_halts(target: str) -> HaltSource: ...   # (v1.20.1, public) NOUVELLE instance à
    # chaque appel : HaltSource(kill=KillSwitch((*global_kill_paths(state_root()),
    #                                            target_kill_path(target_dir(target)))))
    # (kill seul, attended) ; aucun accès disque à la construction (I76)
def build_guard(scope: Scope, target: str, *, halts: HaltSource | None = None) -> ScopeGuard: ...
    # halts None ⇒ default_halts(target) ; build_policy(scope) lit désormais scope.time_windows (S4-2)
# security/scope_guard.py (v1.20.1, publics en plus)
#   ScopeGuard.halts: HaltSource | None   (attribut ; None ⇒ guard pré-S4, aucun contrôle d'arrêt)
#   def halt_for(decision: Decision) -> Halt   # refus d'arrêt ⇒ Halt ; autre raison ⇒ ValueError
# campaign/engine.py
EXIT_KILLED, EXIT_RATE_CAP, EXIT_BUDGET, EXIT_OUTSIDE_WINDOW = 14, 15, 16, 17
@dataclass
class CampaignEnv:  # champs §S1.9 inchangés, + en DERNIER :
    halt_check: Callable[[], None] | None = None   # lève Halt ; None ⇒ aucun contrôle
# llm/halting.py (NOUVEAU)
class HaltingProvider:                             # implémente Provider ; close() délègue
    def __init__(self, inner: Provider, halts: HaltSource, *, card: ModelCard) -> None: ...
def reserve_tokens(card: ModelCard) -> int: ...    # (v1.20.2) kv_cache_budget_tokens + max_output_tokens
def reported_usage(result: CompletionResult) -> tuple[int, int] | None: ...
    # (v1.20.2, hyp. 142) (prompt, completion) de raw["usage"] si les DEUX sont des int non bool,
    # prompt > 0, completion >= 0 ; sinon None (⇒ réserve pire-cas, estimated=True)
# campaign/engine.py (v1.20.2, public, dans __all__)
def next_pick_is_recon(items: list[WorkItem]) -> bool: ...
    # lecture seule : la prochaine sélection du moteur est la recon d'un actif ; délègue à
    # _Engine.recon_ready (source UNIQUE, partagée avec _Engine.select) ; n'écrit rien ;
    # utilisée par le pré-vol et le halt_check non surveillés (S4-2) et par read_view (S4-3)
```
`campaign run|resume` (attended) : `window_halts=True` et `halt_check` = kill + fenêtre ;
*(v1.20.1)* mécanisme : `cli._campaign_halt_check(guard, t)` pose `window_halts = True` sur la
`HaltSource` du guard construit par `config.build_guard(scope, t)` (instance propre à la
commande ; inerte tant que S4-2 ne charge pas de fenêtres) ; ordre FIGÉ du `halt_check` :
`halts.check()` (kill puis stop) → fenêtre (`Halt(OUTSIDE_WINDOW)`) → drain
(`Halt(STOP_REQUESTED)`) ; S4-2 insère marge horaire puis `meter.admit` ENTRE fenêtre et drain
(§S4.4.6 étape 5).
`cli._card_deps` enveloppe TOUJOURS le provider (requêtes transmises inchangées : goldens S1a/I29
intacts). Commandes autonomes (`hunt`, `validate`…) : `OUTSIDE_TIME_WINDOW` reste une
`ScopeViolation` (comportement actuel).

#### S4.4.5 Plafonds (S4-2) — stockage, fenêtres, dépassement, reprise
- **Requêtes/heure par cible** (`targets[].requests_per_hour`) : `HourlyCap` (fenêtre glissante
  3600 s). Requêtes HTTP : comptées à l'autorisation (après TOUS les refus : un refus ne compte
  pas), plafond EXACT (`HOURLY_CAP` ⇒ `Halt(RATE_CAP)` en cours de sous-tâche : aucune tentative
  perdue, la sous-tâche est re-dispatchée plus tard). Avant chaque dispatch : `headroom() >=
  dispatch_reserve` sinon `Halt(RATE_CAP)` (évite de commencer une sous-tâche condamnée). Recon
  (B7) : contrôle de marge `recon_reserve` AVANT le dispatch d'un actif seulement (jamais entre deux
  outils : sinon une recon plus longue que le plafond bouclerait à l'infini), puis imputation a
  posteriori `ceil(rate × durée)` par outil ⇒ **dépassement borné à la recon d'UN actif**
  (hyp. 132). Le compteur ne s'applique qu'aux processus non surveillés (attended : aucun fichier
  créé, E2).
- **Budget global** (`budget.tokens_per_24h`, `budget.llm_calls_per_24h`) : `TokenMeter` VIVANT,
  partagé par tous les enfants, contrôlé AVANT chaque appel avec la réserve pire-cas d'un appel ;
  dépassement borné à `max_concurrent × réserve`. Les trajectoires (S2-4, D3) restent l'outil
  d'AUDIT (`campaign status --tokens`), jamais la source d'application (hyp. 123).
- **Concurrence** (`max_concurrent_campaigns`) : nombre d'enfants vivants ≤ N ; au plus un
  enfant par cible (le verrou de campagne le garantit de toute façon, A7) ; un seul runner par
  `state_root` (`state/.runner/runner.lock`, `flock(LOCK_EX|LOCK_NB)`, sinon exit 13).
- **Fenêtres horaires** (C2) : `scope.json` gagne la clé OPTIONNELLE `"time_windows": [{"start":
  "HH:MM", "end": "HH:MM", "tz": "<IANA>"}]` ⇒ `Scope.time_windows` ⇒ `build_policy`. Absente ou
  `[]` ⇒ aucune restriction (aujourd'hui) ; `HH:MM` invalide ou fuseau inconnu ⇒ `ScopeError` au
  chargement (exit 2 — échec fermé) ; `TimeWindow.__post_init__` (`security/policy.py`) valide
  `HH:MM` (`00:00..23:59`) et le fuseau (`zoneinfo`) ⇒ `ValueError`, et le repli UTC de
  `ScopeGuard._in_window` (C3) est SUPPRIMÉ : fuseau inconnu = erreur, jamais de repli silencieux
  *(Q11)*.
  Campagne (attended ou non) : hors fenêtre ⇒ `Halt(OUTSIDE_WINDOW)` (17) au dispatch ou en cours
  de sous-tâche, jamais une tentative brûlée ; runner : aucune cible lancée hors fenêtre.
- **Dépassement ⇒ pause + notification, jamais de continuation silencieuse** : l'enfant sort en
  15/16/17 (`paused`, `last_exit`), le runner journalise + notifie. **Reprise** *(décision Q4)* :
  req/h et fenêtre ⇒ automatique quand `next_free_ts()` / l'ouverture de fenêtre est atteinte,
  TOUJOURS notifiée (`rate_cap_paused` → `rate_cap_resumed`, `window_paused` → `window_resumed`,
  émis par `plan_tick` au relancement de la cible) ; budget global ⇒ TOUJOURS arrêt : le runner
  pose `state/.runner/HALT` (`{"kind":"TOKEN_BUDGET","ts":…}`) et ne relance plus RIEN jusqu'à
  `bughunter runner release --budget` (humain ; si le budget est encore dépassé, l'enfant suivant
  ressort en 16 et `HALT` est reposé). *(v1.20.2, hyp. 147)* Le runner pose aussi `HALT` quand
  il observe lui-même le dépassement (`budget_ok` faux, meter illisible compris) sans enfant ;
  l'enfant non surveillé refuse de démarrer tant que `HALT` existe (16, rien écrit) ; SEUL
  `cmd_runner_release --budget` le supprime, SEUL le superviseur le crée (AST, I66).

#### S4.4.6 Mode non surveillé de `campaign resume` (S4-2)
`bughunter <cartes> campaign resume <t> --unattended --runner-config <runner.yaml>` (lancé par le
runner ; utilisable à la main pour test). Ordre FIGÉ :
1. `--extend`, `--reroute`, flags de config ⇒ exit 2, rien écrit ; cible absente de la config
   runner ⇒ exit 2.
2. Pré-vol SANS verrou de campagne ni écriture sous `state/<t>/` : kill ⇒ 14 ; hors fenêtre ⇒ 17 ; `meter.admit` faux ⇒ 16 ;
   `hourly.headroom() < dispatch_reserve` ⇒ 15.
   *(v1.20.2, hyp. 143)* La marge exigée = `recon_reserve` si la prochaine sélection est une
   recon, sinon `dispatch_reserve` : coup d'œil LECTURE SEULE sans verrou (`campaign.json` puis
   items, comme `campaign status`) via `campaign.engine.next_pick_is_recon` ; `campaign.json`
   absent ou quoi que ce soit d'illisible ⇒ `dispatch_reserve` (l'étape 3 refuse alors en 2).
   Marge insuffisante ⇒ 15, RIEN écrit (aucune `CardUse`, aucun fichier reqcap/meter créé).
   La fenêtre est testée par un `ScopeGuard` jetable EN MÉMOIRE (`ScopeGuard(scope.assets,
   build_policy(scope)).within_window()`, aucun fichier). Cap/meter illisibles ⇒ 15/16 (échec
   fermé). Ordre FIGÉ du pré-vol : kill (14) → *(S4-3 ; v1.20.3 confirmé : JUSTE après le kill)* `HALT` (`budget_halt_engaged`, 16) →
   fenêtre (17) → `meter.admit(réserve)` (16) → marge horaire (15) ; `réserve` = max de
   `reserve_tokens(card)` sur les cartes distinctes du routage.
3. Sous verrou, AVANT l'append `CardUse` (A5) : meta illisible/absent/abandonné ⇒ 2 ; gates gelés
   ⊉ `UNATTENDED_REQUIRED_GATES` ⇒ 2 ; checkpoint pending ⇒ 10, RIEN écrit (hors diagnostic
   `.campaign.lock`, hyp. 112).
4. Gestionnaires : SIGTERM ⇒ `StopFlag.request_stop()`, SIGUSR1 ⇒ `request_drain()` (ne lèvent
   jamais) ; SIGINT inchangé (`KeyboardInterrupt` ⇒ 130).
5. `build_guard(…, halts=HaltSource(kill, stop, window_halts=True, hourly, meter))`, provider
   enveloppé avec le meter, `halt_check` = halts + fenêtre + marge horaire + `meter.admit` + `drain`
   (drain ⇒ `Halt(STOP_REQUESTED)` à la frontière de dispatch seulement).
   *(v1.20.2)* Source = `config.unattended_halts(target, stop=…, requests_per_hour=…,
   tokens_per_24h=…, llm_calls_per_24h=…, clock=…)` (aucun accès disque à la construction) ; la
   marge horaire du `halt_check` suit la même règle que le pré-vol (`recon_reserve` si
   `next_pick_is_recon`, sinon `dispatch_reserve`) ; la recon d'un actif re-vérifie
   `recon_reserve` UNE fois à son entrée (jamais entre deux outils).
6. Puis le chemin `resume` actuel (append `CardUse`, `run_campaign`), codes moteur inchangés + 14–17.

#### S4.4.7 Runner — cycle de vie (S4-3)
```python
# runner/plan.py — PUR (aucune I/O, aucune horloge)
@dataclass(frozen=True)
class CampaignView:                    # instantané LECTURE SEULE d'une cible (sans verrou, comme status)
    target: str; campaign_id: str | None; state: CampaignState | None; last_exit: int | None
    iterations: int; max_iterations: int; gates: frozenset[Gate]
    pending: tuple[str, Gate, int] | None          # (ck_id, gate, n items)
    needs_human: int; confirmed: int; readable: bool
    fingerprint: str                               # hash(iterations, compte par statut, pending, nb décidés, max_iterations)
    recon_next: bool = False                       # (v1.20.2) campaign.engine.next_pick_is_recon(items) ; illisible ⇒ False
@dataclass(frozen=True)
class TargetState:                     # côté runner (runner.json)
    last_exit: int | None = None; consecutive_errors: int = 0; next_eligible_ts: float = 0.0
    suspended: str | None = None; wait_fingerprint: str | None = None; last_run_ts: float = 0.0
    kill_noted: bool = False             # (v1.20.3, hyp. 152) kill_engaged déjà émis pour le flag
                                         # de cible en cours ; remis à False quand t ∉ target_kill
@dataclass(frozen=True)
class Snapshot:
    now: float; views: Mapping[str, CampaignView]; targets: Mapping[str, TargetState]
    running: frozenset[str]; kill: str | None; halted: str | None; stop: bool
    # kill : (v1.20.3) flag GLOBAL seulement (KillSwitch(default_halts(t).kill.paths[:-1]).engaged())
    #        (v1.20.4, dérive acceptée) TOUJOURS None depuis le superviseur : le kill global est
    #        traité AVANT la planification (étape 4) ; le champ reste pour les tests purs
    headroom: Mapping[str, int | None]   # (v1.20.2) None ⇒ reqcap illisible (ValueError/OSError)
    in_window: Mapping[str, bool]        # (v1.20.3) ScopeGuard EN MÉMOIRE, cf. « Éligibilité »
    budget_ok: bool                      # (v1.20.2) meter.admit(0) ; meter illisible ⇒ False
                                         # (v1.20.4, hyp. 164) meter.admit(1) — remplace admit(0)
    target_kill: frozenset[str] = frozenset()   # (v1.20.3) cibles dont default_halts(t).kill.paths[-1]
                                                # est engagé (lstat, échec fermé) ; champ FINAL
@dataclass(frozen=True)
class TickPlan:
    spawn: tuple[str, ...]; events: tuple[Event, ...]; targets: Mapping[str, TargetState]
    write_halt: bool = False             # (v1.20.2) poser HALT (budget_ok faux et halted None)
def plan_tick(cfg: RunnerConfig, snap: Snapshot) -> TickPlan: ...
def on_exit(cfg: RunnerConfig, target: str, code: int, view: CampaignView, st: TargetState,
            now: float, *, free_ts: float | None = None, signalled: bool = False
            ) -> tuple[TargetState, tuple[Event, ...]]: ...   # PUR
    # (v1.20.2) free_ts = HourlyCap.next_free_ts(need(view)) calculé par le SUPERVISEUR avant
    # l'appel (ValueError/OSError ⇒ None) ; lu seulement pour le code 15
    # (v1.20.3) signalled = le SUPERVISEUR a lui-même envoyé stop/drain (SIGTERM/SIGUSR1) à CET
    # enfant (max_child_runtime_s, arrêt du runner, STOP) ; lu seulement pour le code 130
def reserve_need(cfg: RunnerConfig, view: CampaignView) -> int: ...   # (v1.20.2) PUR
    # max(dispatch_reserve, recon_reserve) si view.recon_next, sinon dispatch_reserve (hyp. 148)

# runner/supervisor.py
class ChildHandle(Protocol):
    pid: int
    def poll(self) -> int | None: ...  # code de sortie (signal ⇒ négatif) ou None
    def signal(self, sig: int) -> None: ...
class Spawner(Protocol):
    def start(self, argv: Sequence[str], env: Mapping[str, str]) -> ChildHandle: ...
@dataclass(frozen=True)
class RunnerDeps:                      # tout est injecté (tests hermétiques)
    clock: Callable[[], float]; sleep: Callable[[float], None]; spawn: Spawner
    notifier: Notifier; install_signals: Callable[[StopFlag], None]
    read_view: Callable[[str], CampaignView]
def run_runner(cfg: RunnerConfig, deps: RunnerDeps, *, once: bool = False) -> int: ...
```
- **Démarrage** : *(v1.20.3, ordre FIGÉ)* config stricte (sinon 2, RIEN écrit : aucun
  `state/.runner/` créé) → verrou runner `runner.lock` (sinon 13, rien écrit hors le fichier de
  verrou) → kill GLOBAL engagé ⇒ événement `kill_engaged` (sous `state.lock`) + notification +
  exit 14, ZÉRO lancement ; gestionnaires SIGTERM/SIGINT ⇒ stop, *(v1.20.4)* SIGUSR1 ⇒ drain
  (aucun nouveau lancement, enfants vivants drainés, puis arrêt 0), SIGHUP ignoré ; événement
  `runner_started`.
- *(v1.20.3)* **Chemins** : kill = `config.default_halts(t).kill.paths` pour chaque cible
  configurée (globaux = `paths[:-1]`, identiques pour toutes ; cible = `paths[-1]`) — MÊME source
  que les enfants ; le runner n'appelle jamais `global_kill_paths`/`target_kill_path` (règle AST
  S4-1 des appelants INCHANGÉE). Chemins de `state/.runner/` (`runner.lock`, `state.lock`,
  `runner.json`, `events.jsonl`, `STOP`, `HALT` via `budget_halt_path`) : rendus par des
  fonctions de construction de chemin PURES (aucune E/S ; noms libres, `runner/state.py` ou
  `security/halt.py`) ; aucune fonction qui crée/supprime n'y mentionne `".runner"`/
  `RUNNER_DIRNAME`/`"KILL"` (règle AST S4-1 des écrivains de `.runner/KILL` INCHANGÉE).
- *(v1.20.3)* **`state.lock`** (`state/.runner/state.lock`, voisin, `capstore.locked`) : à CHAQUE
  tick (et au démarrage/à l'arrêt), le runner prend `state.lock`, RECHARGE `runner.json` (l'état
  des cibles peut avoir été modifié par `runner release`), applique `on_exit`/`plan_tick`, écrit
  `runner.json` (atomique) et appende les événements, puis relâche ; jamais de `runner.json` ni
  d'append `events.jsonl` hors de ce verrou. `runner release --target T|--budget` prend le MÊME
  verrou (jamais `runner.lock`, tenu par le runner vivant) : `--target` efface `suspended` (et
  remet `consecutive_errors` à 0) de T dans `runner.json` + événement `target_released` ;
  `--budget` supprime `HALT` + événement `budget_released`. `runner/events.py` est le SEUL
  écrivain de `events.jsonl` (appelé par le superviseur et par `cli.cmd_runner_release`).
- **Tick** (toutes les `poll_interval_s`, sommeil découpé en tranches ≤ 1 s qui testent le stop) :
  (1) heartbeat `runner.json` (atomique) ; (2) récolte des enfants terminés ⇒ `on_exit` ; (3) stop
  (signal ou fichier `state/.runner/STOP`) ⇒ arrêt gracieux ; *(v1.20.3)* le fichier `STOP` est
  CONSOMMÉ : après l'arrêt gracieux des enfants, le runner le supprime (`unlink`, absent toléré)
  puis `runner_stopped` et exit 0 ; un échec de suppression est journalisé et l'exit reste 0
  (le prochain démarrage s'arrêtera de nouveau : échec sûr, hyp. 155) ; (4) kill GLOBAL ⇒ SIGTERM aux enfants,
  attente ≤ `stop_grace_s`, SIGKILL des restants, `kill_engaged`, exit 14 ; *(v1.20.3)* un kill
  de CIBLE n'arrête jamais le runner (cf. éligibilité et code 14) ; (5) instantané
  (lectures seules) ⇒ `plan_tick` ⇒ persistance de l'état PUIS journal PUIS notifications PUIS
  lancements ; (6) enfant au-delà de `max_child_runtime_s` ⇒ SIGUSR1 (drain), puis SIGTERM après
  `drain_grace_s` ; (7) `--once` : sort en 0 quand plus aucun enfant ne vit après un tick.
  *(v1.20.4, dérive acceptée)* `--once` = UN tick de planification (lancements compris), puis
  récolte des enfants jusqu'à leur fin, puis exit 0 (aucun second tick de planification).
  *(v1.20.4)* kill global ET `STOP` posés ensemble ⇒ le kill l'emporte (exit 14) et `STOP` reste
  en place pour le prochain démarrage. Démarrage : `runner.json` chargé sous `state.lock`.
  **Robustesse (v1.20.4)** : toute `Exception` de `read_view` ou du calcul `in_window` d'UNE cible
  n'affecte que cette cible (vue illisible / non éligible), jamais le runner ; `OSError` à la
  prise de `runner.lock` (`RunnerLock`) ⇒ sortie propre 1 (message, aucune trace) ; écriture de
  `HALT` en échec ⇒ drapeau `halted` EN MÉMOIRE (plus aucun lancement, `budget_halted` notifié
  une fois, échec journalisé) ; exception inattendue du runner ⇒ SIGTERM best-effort à chaque
  enfant vivant (échecs supprimés) puis exit 1 ; échec de lancement (`Spawner.start` qui lève)
  = sortie 1 de l'enfant (ligne « erreur »).
- **Éligibilité** d'une cible (TOUTES) : pas de kill (global/cible — *(v1.20.3)* `t ∉
  snap.target_kill`), pas de `HALT`, pas de stop ;
  non lancée et `len(running) < max_concurrent_campaigns` ; meta lisible, `state ∉ {done,
  abandoned}` ; gates ⊇ `UNATTENDED_REQUIRED_GATES` ; **aucun checkpoint pending** ; non suspendue ; `now >=
  next_eligible_ts` ; dans la fenêtre ; `headroom >= dispatch_reserve` ; `budget_ok` ; si
  `last_exit ∈ {10, 11, 12}` (attente humaine) : `fingerprint != wait_fingerprint` (une action
  humaine a changé l'état). Ordre : `last_run_ts` croissant puis nom (tourniquet déterministe).
  Une cible relancée après un 15 (resp. 17) produit `rate_cap_resumed` (resp. `window_resumed`).
  *(v1.20.2)* La marge exigée est `reserve_need(cfg, view)` (et non plus `dispatch_reserve`
  seul) : le runner ne relance jamais une cible que le pré-vol de l'enfant refuserait (hyp. 148).
  `headroom[t] is None` (reqcap illisible) ⇒ `suspended="cap_state"` + `target_suspended`
  (critical, une fois), aucun lancement, aucune exception (hyp. 146). `budget_ok` faux et
  `halted is None` ⇒ `write_halt=True` + `budget_halted` (critical) ; le superviseur pose
  `HALT` (atomique) AVANT le journal et la notification (§S4.4.1 règle 5).
  *(v1.20.2)* Le superviseur construit, pour ses LECTURES seules, un `HourlyCap` par cible
  (`hourly_cap_path(state_root, safe_target_name(t))`, `limit=requests_per_hour`) et un
  `TokenMeter` (`token_meter_path`) : `headroom`/`next_free_ts`/`usage`/`admit` ne créent aucun
  fichier ; il n'appelle JAMAIS `try_consume`/`charge`/`record`.
  *(v1.20.3)* **Kill de cible** : `t ∈ snap.target_kill` ⇒ non éligible ; `plan_tick` émet
  `kill_engaged` (critical, `target`) UNE fois par engagement (`TargetState.kill_noted` passe à
  `True` ; remis à `False` quand le flag disparaît) ; le runner n'envoie aucun signal à un enfant
  vivant de cette cible (l'enfant s'arrête seul au prochain acte sortant, §S4.4.3) et continue
  avec les autres cibles.
  *(v1.20.3)* **Fenêtre** : `snap.in_window[t]` = `ScopeGuard(scope.assets, build_policy(scope),
  clock=deps.clock).within_window()` sur un garde EN MÉMOIRE (aucun fichier, aucun limiteur
  persisté ; `scope = load_scope(config.scope_path(t))`) ; `scope.json` absent/illisible/invalide
  (`ScopeError`/`OSError`/`ValueError`) ⇒ `in_window[t] = True` (l'enfant sort alors en 2 ⇒
  `suspended="usage"`, notifié : jamais d'attente silencieuse).
- **Argv de l'enfant** : `[sys.executable, "-m", "bughunter", *flags_cartes, "campaign",
  "resume", <t>, "--unattended", "--runner-config", <chemin absolu>]` (`__main__.py` ajouté,
  hyp. 131) ; `stdin=DEVNULL`, stdout/stderr hérités (journald sous systemd) ;
  `BUGHUNTER_STATE_DIR` absolu. *(v1.20.4)* `PopenSpawner.start` REFUSE (`ValueError`, aucun
  processus) tout argv qui n'est pas `[sys.executable, "-m", "bughunter", *flags_cartes,
  "campaign", "resume", <cible configurée>, "--unattended", …]` ; c'est la SEULE création de
  processus de `runner/**` (`self._popen`). `child_env` = environnement COMPLET du runner (requis
  pour `$BUGHUNTER_KILL_FILE` et les secrets `*_env` des cartes), le runner n'y ajoute rien
  (dérive acceptée, hyp. 171).

| Code enfant | Action runner (`on_exit`) | Événement / notification |
|---|---|---|
| 0 | cible terminée (`done` jamais relancée) | `campaign_done` (info ; *(v1.20.4)* `counts = {"confirmed": n}`) |
| 1, autre code, signal | `consecutive_errors += 1`, `next_eligible = now + error_backoff_s[min(k, len-1)]` ; `>= max_consecutive_errors` ⇒ `suspended="errors"` ; *(v1.20.2, hyp. 150)* `-SIGUSR1`/`-SIGTERM` (signal reçu hors fenêtre de gestionnaires) = cette ligne, aucun cas spécial | `child_error` (warn) ; `target_suspended` (critical) |
| 2 | `suspended="usage"` (humain : config/gates/cartes) | `target_suspended` (critical) |
| 10 | `wait_fingerprint := view.fingerprint` | `checkpoint_pending` (une fois par `ck_…` ; *(v1.20.4)* signalé une fois par empreinte) ; *(v1.20.4)* `checkpoint_decided` émis SEULEMENT au relancement qui suit une sortie 10 |
| 11 | idem | `needs_human` (une fois par empreinte) |
| 12 | idem (remède humain `campaign resume --extend N`) | `campaign_capped` |
| 13 | `next_eligible = now + locked_backoff_s` | — (journal seulement ; *(v1.20.4)* aucun événement émis) |
| 14 | *(v1.20.3)* `on_exit` : `last_exit = 14`, aucun compteur d'erreur, aucun événement ; le SUPERVISEUR relit le kill après la récolte : flag GLOBAL engagé ⇒ arrêt du runner (SIGTERM/SIGKILL des autres enfants, exit 14) ; flag de CIBLE seul ⇒ cible non relancée tant que `t ∈ target_kill`, le runner CONTINUE ; aucun flag (levé entre-temps) ⇒ cible éligible de nouveau | `kill_engaged` (critical) : global au moment de l'arrêt ; cible via `plan_tick` (une fois par engagement) |
| 15 | `next_eligible = free_ts` (= `hourly.next_free_ts(reserve_need(cfg, view))`, v1.20.2) ; *(v1.20.2)* `free_ts is None` (reqcap illisible) ⇒ `suspended="cap_state"`, jamais de boucle ni de crash | `rate_cap_paused` (une fois par pause) ; `rate_cap_resumed` au relancement ; `target_suspended` (critical) si `cap_state` |
| 16 | pose `HALT` ; aucun lancement jusqu'à `runner release --budget` (l'enfant refuse aussi de démarrer sous `HALT`, v1.20.2) ; *(v1.20.3)* ordre : `HALT` écrit (atomique) PUIS événement PUIS notification | `budget_halted` (critical) ; `budget_released` au release |
| 17 | *(v1.20.3)* `next_eligible = now` ; la relance est bornée par `snap.in_window[t]` (aucun calcul d'ouverture de fenêtre) | `window_paused` (une fois par fermeture) ; `window_resumed` au relancement |
| 130 | *(v1.20.3)* `signalled=True` (le superviseur a envoyé stop/drain à CET enfant) ⇒ attendu : `next_eligible = now`, `consecutive_errors` inchangé, aucun événement ; `signalled=False` ⇒ ligne « 1, autre code » | `child_error` si inattendu seulement |

- **Reprise après crash** : enfant tué (`-9`) ⇒ verrou libéré par le noyau, `state="running"`
  périmé sans effet ; le tick suivant relance `resume` (règle « erreur ») et la réconciliation
  §S1.9 fait le reste. Runner tué ⇒ systemd arrête le cgroup puis redémarre (`Restart=on-failure`) ;
  à la main, un enfant orphelin garde son verrou ⇒ 13 ⇒ réessai.
- **Idempotence** : `plan_tick`/`on_exit` purs et déterministes ; `runner.json` est un CACHE
  (perdu ⇒ reconstruit depuis les fichiers de campagne ; au pire une notification répétée :
  livraison « au moins une fois », dédupliquée par clé `ck:<id>`, `nh:<fp>`, `cap:<t>:<fenêtre>`
  conservées (LRU 1000) dans `runner.json`). *(v1.20.3)* La déduplication vit dans le
  SUPERVISEUR (pas dans `plan_tick`/`on_exit`, qui émettent sans mémoire de notification) :
  chaque événement émis est journalisé ; seule sa notification est filtrée par la clé ; clés
  lues/écrites avec `runner.json` sous `state.lock`. *(v1.20.4, dérive acceptée)* Clés
  effectives : `ck:<id>` et `nh:<t>:<fp>` ; PAS de clé `cap:` (chaque pause 15 issue d'une sortie
  d'enfant est notifiée une fois, l'événement étant unique par sortie). `notify_failed` est
  journalisé, JAMAIS notifié. Cibles sans tous les gates exigés : `plan_tick` les suspend
  DIRECTEMENT (`suspended="usage"`, `target_suspended`) sans lancer d'enfant.
- *(v1.20.3)* **`read_view`** (`runner/views.py`) : n'ouvre `CampaignStore` QUE si
  `state/<t>/campaign.json` est un fichier régulier (`lstat`) ; sinon vue `readable=False` —
  aucun `mkdir`, aucun fichier créé sous `state/<t>/` (I73). *(v1.20.4)* `views._store` : test
  `stat.S_ISREG(os.lstat(…).st_mode)` (un lien symbolique ou un dossier ⇒ illisible ; `OSError`
  ⇒ illisible).
- **Codes du runner** : 0 arrêt propre (signal, `STOP`, `--once` terminé) ; 1 erreur inattendue
  (systemd redémarre) ; 2 usage/config ; 13 un autre runner tient le verrou ; 14 kill-switch
  *(v1.20.3)* GLOBAL seulement (un kill de cible n'arrête jamais le runner). *(v1.20.4)* 1 aussi
  pour une `OSError` à la prise du verrou (sortie propre, message) et pour toute exception
  inattendue (après SIGTERM best-effort aux enfants) ; constantes publiques `RUNNER_OK`,
  `RUNNER_ERROR`, `RUNNER_USAGE`, `RUNNER_LOCKED`, `RUNNER_KILLED` (`runner/supervisor.py`).
- *(v1.20.2)* **`suspended`** ∈ {`errors`, `usage`, `cap_state`} ; chacune levée par `runner
  release --target <t>` (humain) seulement *(v1.20.3 : sous `state.lock`, événement
  `target_released`)*.
- *(v1.20.5, dérive S4-3 acceptée, hyp. 173)* **`runner.json`** (`runner/state.py`,
  `RUNNER_STATE_VERSION = 1`) = document STRICT à clés EXACTES `{"v", "label", "pid",
  "started_ts", "heartbeat_ts", "targets", "notified", "running", "memory_halt"}` ;
  `targets[t]` = clés exactes de `TargetState` ; `memory_halt: bool` = `HALT` n'a pas pu être
  écrit (le runner ne lance plus rien, hyp. 165) ; toute clé manquante/en trop ou tout type faux
  ⇒ `ValueError` (document illisible ⇒ reconstruit au tick suivant, cache). `runner status`
  l'affiche : clé JSON `memory_halt` et, en texte, « budget: HALTED IN MEMORY … » (remède :
  `runner release --budget` puis redémarrage du runner).
- *(v1.20.5, hyp. 174)* **argv[0] épinglé** : `check_child_argv` (appelé par
  `PopenSpawner.start`) exige EXACTEMENT 11 éléments non vides `[sys.executable, "-m",
  "bughunter", "--model"|"--routing", <carte>, "campaign", "resume", <cible>, "--unattended",
  "--runner-config", <config>]`, `argv[0] == sys.executable` (aucune recherche `PATH`, même
  interpréteur que le runner), carte/cible/config ne commençant pas par `-` ; sinon `ValueError`
  et `popen` jamais appelé.
- *(v1.20.5, hyp. 177)* **Isolation par cible (hyp. 166) — événement** : la PREMIÈRE exception
  de `read_view` (resp. du calcul de fenêtre) d'une cible émet `target_suspended` de sévérité
  `warn` (et non `critical`), `detail = "<campaign|window> unreadable this tick (not suspended;
  <TypeException>)"` ; aucune suspension écrite dans `runner.json` ; pas de réémission tant que
  la lecture échoue, réarmé quand elle réussit de nouveau. Le `detail` reste hors notification
  (clés fixes §S4.4.8).

#### S4.4.8 File asynchrone de checkpoints + notifications + journal (S4-3)
- **Modèle** : AUCUN nouveau store. La file = l'union des checkpoints `pending` des cibles
  configurées (déjà durables dans `checkpoints.jsonl`, écrits par l'enfant via `open_checkpoint`)
  + les cibles `needs_human`, `capped`, `suspended`. `bughunter runner review [--json]` la liste
  (lecture seule, sans verrou) : cible, `campaign_id`, `ck_…`, gate, nb d'items, âge, et les
  commandes EXISTANTES à lancer (`campaign review|approve|reject|requeue|discard`). Après la
  décision humaine, le tick suivant voit « plus de pending » / « empreinte changée » et relance
  `resume` : aucune commande de reprise à taper.
- **Jamais d'auto-approbation** (mutation-testable, I68) : AST — `src/bughunter/runner/**`
  n'importe ni n'appelle `decide`, `with_approval`, `requeue`, `discard`, `open_checkpoint`,
  `transition`, `CampaignStore.put*`/`save_meta`/`lock` ; comportemental — un pending reste
  `pending` (octets de `checkpoints.jsonl` identiques) après K ticks d'horloge factice, zéro
  lancement pour sa cible, UNE notification. *(v1.20.2, hyp. 149)* Ce test est DÉTERMINISTE :
  K fixe (constante du test), horloge factice avancée de `poll_interval_s` par tick, `sleep`
  enregistreur (aucun sommeil réel), `Spawner` factice, `run_runner(…, once=False)` arrêté par
  le `StopFlag` après K ticks, aucun fil ni sous-processus, aucune dépendance à `time.time`, à
  l'ordre de listage du système de fichiers (listes triées) ou à un délai ; assertions sur des
  compteurs exacts.
- **Événements** (`runner/events.py`) : `{"v":1, "ts", "event", "severity", "target"?,
  "campaign_id"?, "checkpoint_id"?, "gate"?, "counts"?, "exit"?, "detail"?}` ; types :
  `runner_started`, `runner_stopped`, `kill_engaged`, `checkpoint_pending`, `checkpoint_decided`,
  `needs_human`, `campaign_done`, `campaign_capped`, `rate_cap_paused`, `rate_cap_resumed`,
  `window_paused`, `window_resumed`, `budget_halted`, `budget_released`, `child_error`, `target_suspended`, `notify_failed`,
  *(v1.20.3)* `target_released`.
  Écrits dans `state/.runner/events.jsonl` (`durable.append_jsonl`, runner SEUL écrivain sous son
  verrou ; *(v1.20.3)* précisé : `runner/events.py` est le SEUL module écrivain, appelé par le
  superviseur et par `cli.cmd_runner_release`, TOUJOURS sous `state/.runner/state.lock`) ; rotation intégrée par taille (`logs.events_max_bytes`, défaut 10 MiB ⇒
  `events.jsonl.1` … `.<keep>`, défaut 5) : aucun démon (logrotate) requis.
- **Notificateurs** (`runner/notify.py`) : `Notifier` Protocol `send(payload: Mapping[str,
  object]) -> None` ; `LogNotifier` (défaut : logger `bughunter.runner.notify` ⇒ stderr/journald) ;
  `WebhookNotifier` = S4-5. Charge utile = `notification_payload(event)` à clés FIXES `{"v",
  "event", "severity", "ts", "runner", "alias", "campaign_id", "checkpoint_id", "gate", "counts",
  "exit"}` — `runner` = libellé configuré, `alias` = alias configuré de la cible (sinon
  `t<index>`) : **jamais** le nom de cible, une URL, un hôte, un titre de finding, une note, un
  feedback, un chemin, un secret. `dispatch_safely` attrape `Exception`, journalise
  `notify_failed` (type d'exception seulement), réessaie au plus `max_retries` fois au tick
  suivant, ne lève jamais ; appelé APRÈS la persistance de l'arrêt. *(v1.20.3)* `max_retries` =
  constante de code `runner.notify.NOTIFY_MAX_RETRIES = 3` (PAS une clé de config : `notify.
  max_retries` reste une clé inconnue ⇒ 2).

#### S4.4.9 Configuration runner (schéma, S4-2 ; exemple `configs/runner.example.yaml`)
```yaml
version: 1
runner_label: "vps-1"              # libellé dans les notifications (pas de donnée cible)
poll_interval_s: 60
max_concurrent_campaigns: 1        # 1..4
stop_grace_s: 240                  # < TimeoutStopSec de l'unit
max_child_runtime_s: 3600          # puis drain (SIGUSR1), puis SIGTERM après drain_grace_s
drain_grace_s: 900
error_backoff_s: [60, 300, 900, 3600]
max_consecutive_errors: 5
locked_backoff_s: 120
dispatch_reserve: 60               # requêtes de marge exigées avant un dispatch hunt/validate
recon_reserve: 300                 # marge exigée avant le dispatch d'une recon d'actif
budget:
  tokens_per_24h: 15000000
  llm_calls_per_24h: 2000
notify:
  channels: [log]                  # log | webhook (S4-5) | email (S4-7)
logs:
  events_max_bytes: 10485760
  events_keep: 5
targets:
  - target: acme.example           # nom passé à `campaign resume` (campagne créée par un humain)
    alias: t1                      # seul identifiant de cible envoyé dans une notification
    model: /opt/bughunter/models/qwen3-27b.yaml   # OU routing: <routing.yaml> — exactement un
    requests_per_hour: 1200
```
Les gates exigés ne sont PAS configurables (constante, Q10) et le budget n'a pas de mode
« attente » (toujours arrêt + `runner release --budget`, Q4) : une clé
`unattended_required_gates` ou `on_breach` est donc une clé inconnue. Règles : clé inconnue ⇒ erreur (comme `CampaignConfig.from_record`) ; bornes > 0 ; cible en
double ⇒ erreur ; **aucun secret** : seules des clés `*_env` (nom de variable) peuvent désigner un
secret (S4-5), toute clé `url|token|password|secret|key` littérale ⇒ erreur ; chemin donné par
`--config` ou `$BUGHUNTER_RUNNER_CONFIG` (aucun défaut implicite) ; la vraie config vit HORS du
dépôt (`/etc/bughunter/runner.yaml`), seul l'exemple est commité.

*(v1.20.2, dérive S4-2 acceptée, §S4.12.B)* Règles précisées (`runner/config.py`, tout à
l'analyse, `RunnerConfigError` ⇒ exit 2, messages qui nomment la CLÉ jamais la valeur) :
fichier ≤ 64 KiB, UTF-8, `SafeLoader` refusant les clés YAML en double et toute construction
non sûre ; `version: 1` exact ; **secrets** : une clé dont une partie (séparée par `_`, casse
ignorée) vaut `url|token|password|secret|key` est refusée sauf si elle finit par `_env`, à TOUT
niveau, AVANT toute autre règle — analyse qui visite chaque conteneur UNE fois (mémoïsation par
identité : alias/récursion YAML linéaires, hyp. 145) ; `runner_label` ∈
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}` ; `alias` ∈ `[A-Za-z0-9][A-Za-z0-9_-]{0,31}` (défaut
`t<index+1>`) ; `notify.channels` = liste non vide sans doublon de `log` SEULEMENT en tranche 1
(`webhook`/`email` refusés jusqu'à S4-5/S4-7) ; `logs.events_keep` ≤ 100 ;
`error_backoff_s` = liste de 1..32 nombres > 0 ; `targets` = 1..256 entrées ; doublons refusés
sur le nom de cible, le dossier de cible (`safe_target_name`) et l'alias ; *(v1.20.4)* `target`
commençant par `-` ⇒ refusé (jamais pris pour une option dans l'argv de l'enfant) ; `target` sans espace
de bord, appariement EXACT avec l'argument de `campaign resume` (`RunnerConfig.target(name)`) ;
`model`/`routing` (exactement un) relatifs au DOSSIER de la config ; `dispatch_reserve` ET
`recon_reserve` ≤ `requests_per_hour` de chaque cible (sinon jamais dispatchable). API publique
`runner/config.py` (réexportée par `runner/__init__`) : `UNATTENDED_REQUIRED_GATES`,
`RUNNER_CONFIG_ENV`, `RUNNER_CONFIG_VERSION`, `RunnerConfig`, `TargetConfig`, `BudgetConfig`,
`NotifyConfig`, `LogsConfig`, `RunnerConfigError(ValueError)`, `load_runner_config(path)`,
`parse_runner_config(data, *, source)`, `resolve_runner_config_path(flag, environ=None)` (drapeau
vide refusé).

#### S4.4.10 Surface CLI et codes de sortie
```
bughunter runner run     --config <runner.yaml> [--once]                 # S4-3
bughunter runner status  --config <runner.yaml> [--json]                 # S4-3, lecture seule
bughunter runner review  --config <runner.yaml> [--json]                 # S4-3, file asynchrone
bughunter runner stop    [--config <runner.yaml>]                        # S4-3, pose state/.runner/STOP (consommé par le runner, v1.20.3)
bughunter runner release --config <runner.yaml> (--budget | --target <t>)  # S4-3, humain ; sous state.lock (v1.20.3)
bughunter runner kill    [--target <t>] [--reason "…"]                   # S4-1
bughunter runner unkill  [--target <t>]                                  # S4-1, humain seulement
bughunter <cartes> campaign resume <t> --unattended --runner-config <runner.yaml>   # S4-2
```
`status`/`review` : sans verrou, modèle ni réseau ; *(v1.20.3)* ne créent RIEN (ni
`state/.runner/`, ni fichier de verrou, ni sous `state/<t>/`) ; heartbeat `stale` ⇔ âge >
`3 × poll_interval_s` ; montrent heartbeat (âge ⇒ `alive|stale`),
kill, `HALT`, usage du meter 24 h, marge horaire par cible, état/attente de chaque cible.
Aucun verbe `submit|send|upload|post|publish`. Codes moteur ajoutés (§S1.12, table étendue) :
**14** `EXIT_KILLED` (kill-switch ; levée humaine), **15** `EXIT_RATE_CAP` (req/h de la cible ;
reprise à la fenêtre), **16** `EXIT_BUDGET` (budget global), **17** `EXIT_OUTSIDE_WINDOW` (hors
plage horaire) ; **130** couvre aussi SIGTERM/drain (`STOP_REQUESTED`). `CampaignState` INCHANGÉ
(`paused` + `last_exit`, hyp. 125) ; `campaign status` affiche le motif d'après `last_exit`.

#### S4.4.11 Déploiement (S4-4) — fichier livré, jamais installé par les tests
`packaging/systemd/bughunter-runner.service` (chemins à adapter, documentés) :
```ini
[Unit]
Description=bughunter unattended runner (authorized targets only; no listener)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bughunter
Group=bughunter
WorkingDirectory=/opt/bughunter
EnvironmentFile=-/etc/bughunter/runner.env
Environment=BUGHUNTER_STATE_DIR=/var/lib/bughunter/state
ExecStart=/opt/bughunter/.venv/bin/bughunter runner run --config /etc/bughunter/runner.yaml
KillSignal=SIGTERM
KillMode=control-group
TimeoutStopSec=300
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=2 14
StateDirectory=bughunter
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/bughunter
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```
Docs (`packaging/systemd/README.md`, README, annexe SHAKEDOWN) : utilisateur système dédié,
installation `/opt/bughunter` (`uv sync --frozen --no-dev`), config `/etc/bughunter/runner.yaml`
(`root:bughunter 0640`), secrets dans `runner.env` (`0640`), LLM local ou via IP Tailscale,
`systemctl enable --now`, `journalctl -u bughunter-runner`, `runner kill`/`unkill` + `systemctl
start`, contrôle `systemd-analyze security`. Option Docker : DOCUMENTÉE seulement (Docker absent
du VPS) — même commande `runner run` dans l'image existante, volume `state/`.
*(v1.20.2, hyp. 150)* Le runbook documente aussi : l'enfant `campaign resume --unattended`
n'installe ses gestionnaires SIGTERM/SIGUSR1 qu'aux étapes 4–6 (sous le verrou, après le
pré-vol) et restaure les précédents en sortie ; un SIGUSR1 (ou SIGTERM) reçu AVANT (chargement,
pré-vol, attente du verrou) ou APRÈS le TERMINE (action par défaut) — sûr (E1), vu par le
runner comme une sortie « signal » (erreur, backoff) ; un `kill -USR1` manuel n'est donc pas un
drain garanti ; arrêt gracieux recommandé : `runner stop` / `systemctl stop`.
*(v1.20.4, exigences S4-4, §S4.14.C)* Le runbook documente EN PLUS : `STOP` consommé par le
runner (un `STOP` posé sans runner vivant arrête le prochain démarrage ; kill + `STOP` ⇒ 14 et
`STOP` reste) ; sémantique de `--once` (un tick de planification, récolte, 0) ; SIGUSR1 au runner
= drain ; `runner release --target` remet aussi les erreurs à zéro ; `release --budget` alors que
le budget 24 h est encore épuisé ⇒ `HALT` reposé au tick suivant (ou à la sortie 16 suivante) ;
`runner.json` est un CACHE : le perdre efface suspensions et clés de déduplication (cibles
relancées, notifications répétées) ; hors systemd, une sortie inattendue du runner peut laisser
des enfants vivants (SIGTERM best-effort seulement ; sous systemd, `KillMode=control-group` les
arrête) ; ce que le kill-switch n'arrête PAS (`bench`/solver XBOW, `burp doctor`, tokenizer
serveur, §S4.11.B) ; SIGUSR1/SIGTERM hors de la fenêtre de gestionnaires d'un enfant le
terminent (hyp. 150).
*(v1.20.5, livré S4-4 `1160842`, dérive acceptée)* L'unit livrée est le bloc ci-dessus À
L'IDENTIQUE (même `ExecStart`, mêmes directives), précédé de commentaires d'en-tête (disposition
des chemins, codes de sortie, format de `runner.env`) ; runbook = `packaging/systemd/README.md`
(README « Continuous run (VPS) » et SHAKEDOWN y renvoient) ; test statique
`tests/test_systemd_unit.py` (I74).
*(v1.20.5, corrections issues de la revue S4-4 — contrat du runbook, §S4.15.C, hyp. 178–182)* :
1. **Installation** : `UV_PYTHON_DOWNLOADS=never uv sync --frozen --no-dev [--extra hf] --python
   /usr/bin/python3` (remplace « `uv sync --frozen --no-dev` » ci-dessus) : un interpréteur
   téléchargé par uv vivrait sous `/root`, invisible du service (`ProtectHome=yes`) ; outils de
   recon sur le `PATH` système, jamais sous `~/go/bin`.
2. **Arrêt immédiat** : `systemctl kill -s SIGKILL bughunter-runner` termine le runner par un
   signal ⇒ `Restart=on-failure` le REDÉMARRE ; procédure = poser le kill-switch D'ABORD
   (`runner kill`), puis SIGKILL : le redémarrage rencontre le kill et sort en 14 (non redémarré).
3. **Code 13** (un autre runner tient `runner.lock`) : redémarré après `RestartSec` — 13 est
   DÉLIBÉRÉMENT absent de `RestartPreventExitStatus` (le détenteur du verrou peut disparaître ;
   un 13 persistant est visible dans journald) ; documenté dans la table des codes.
4. **`StateDirectoryMode=0750`** : durcissement OPTIONNEL documenté (drop-in `systemctl edit`),
   non requis par I74 ; l'unit livrée garde `UMask=0077`.
5. **Format `runner.env`** : une affectation par ligne, `KEY='value'` entre APOSTROPHES, aucun
   commentaire de fin de ligne (seules des lignes `#` entières) — systemd (`EnvironmentFile=`)
   garde le texte qui suit une apostrophe fermante alors que `sh` (`.`) le retire : un
   `BUGHUNTER_KILL_FILE` lu différemment par le service et par l'opérateur = contournement du
   kill-switch.
6. **Aucun `.env` dans `WorkingDirectory`** (`/opt/bughunter`) : `config.load_dotenv` le
   chargerait en plus de `runner.env` ; `/etc/bughunter/runner.env` est la seule source
   d'environnement du service.
7. **Docker** (option documentée) : Docker n'a pas de `RestartPreventExitStatus` ⇒ AUCUNE
   politique de redémarrage (défaut `no` : jamais de boucle sur 2/14) ; fichier d'env SÉPARÉ
   non quoté (`runner.docker.env` : Docker garde les apostrophes) et config dédiée
   (`runner.docker.yaml`, chemins `/app/…`) ; jamais `--env-file` vers `runner.env`.
8. **`--kill-whom=main`** (SIGUSR1 au seul processus principal) exige systemd ≥ 252 (Ubuntu
   24.04 : 255) ; sur 22.04, l'option s'écrit `--kill-who=main`.
Points 1–3 et 5–7 sont présents dans le runbook livré ; 4 et 8 restent à y ajouter (suivi
§S4.15.D, documentation seule, sans changement de l'unit).

#### S4.4.12 Injection pour tests hermétiques
Horloge (`clock`), sommeil (`sleep`), lanceur (`Spawner` factice à codes de sortie scriptés et
durées en ticks), installation des signaux (`install_signals` reçoit le `StopFlag` ; les tests
appellent le gestionnaire directement), `read_view`, notificateur espion, `HourlyCap`/`TokenMeter`
à horloge figée dans `tmp_path`. Aucun test ne lance de vrai sous-processus `bughunter` sauf UN
test d'intégration `PopenSpawner` sur un script Python trivial (pas de réseau) ; aucun ne touche
systemd. Fixture anti-socket sur toute la suite S4.
*(v1.20.3, remplace l'exception « un vrai sous-processus » ci-dessus pour cette unité)*
`PopenSpawner` est testé SEULEMENT avec un `popen` factice injecté (argv, `env`,
`stdin=DEVNULL` vérifiés ; `poll`/`signal` délégués) : AUCUN vrai processus enfant dans la suite
S4-3.

### S4.5 Invariants (suite de §H.4 — chacun mutation-testé, sur copie jetable §S1.5.8)
Rattachement : I73 → S4-0 ; I59–I64 → S4-1 ; I65–I67 + I68 (enfant) → S4-2 ; I68 (runner)–I72,
I75 → S4-3 ; I74 → S4-4 ; I76 → S4-1, S4-2 et S4-3 (chacune le rejoue pour ce qu'elle ajoute).
- **I59 Kill bloque HTTP** : flag posé ⇒ `check_url` rend `KILL_SWITCH` même pour une URL hors
  scope (contrôle EN TÊTE), `RateLimiter.allow` jamais appelé (espion), `HttpClient` lève `Halt`,
  `MockTransport` à 0, `sent_count` inchangé ; flag posé ENTRE deux requêtes d'un même outil ⇒ la
  seconde n'est pas émise ; flag retiré ⇒ émission de nouveau (aucun cache) ; flag global ou
  cible, fichier, dossier ou lien pendant ⇒ engagé ; `lstat` qui lève EACCES ⇒ engagé. (Contrôle
  déplacé après le rate-limit ⇒ espion rouge ; cache ⇒ « retiré » rouge ; `exists` au lieu de
  `lstat` ⇒ lien pendant rouge.)
- **I60 Appartenance intacte** : flag posé ⇒ `covers_url`, `check_host`, `in_scope`,
  `admit_asset`/`admit_lead` renvoient exactement la même chose qu'avant ; une campagne reprise
  sous kill n'écrit AUCUN `WITHDRAWN` ni `dropped`. (Ajouter le kill à `covers_url` ⇒ rouge.)
- **I61 Un arrêt n'est pas un refus de scope** : `Halt` levé dans un outil traverse `run_react`
  (aucun pas `scope_denied`/`partial_refused` journalisé pour cet appel) et le moteur : item
  inchangé (statut, `attempts`, feedback, `finding_id`), aucun `RECON_FAILED`, `paused`,
  `last_exit == 14`. (`Halt` dérivé d'`Exception` ⇒ rouge ; `HttpClient` levant `ScopeViolation`
  ⇒ rouge.)
- **I62 Kill bloque LLM, recon, dispatch** : `HaltingProvider` ⇒ zéro `inner.complete` ;
  `FakeRunner` recon ⇒ zéro invocation (`_GuardedRunner` installé par `run_recon_pipeline`
  lui-même : passer un runner brut ne le contourne pas) ; `halt_check` avant le dispatch ⇒
  `meta.iterations` inchangé. (Contrôle après `iterations += 1` ⇒ rouge.) *(v1.20.1)* **MCP** :
  `cmd_mcp_serve` sous kill, outil LLM appelé ⇒ zéro `inner.complete` (fabrique espionne
  remplaçant `cli.OpenAICompatibleProvider`), `main()` ⇒ 14 ; (`provider_factory` non câblée par
  `cli` ⇒ rouge). **Chemins** : flag posé SEULEMENT au défaut `state/.runner/KILL` alors que
  `$BUGHUNTER_KILL_FILE` pointe ailleurs ⇒ engagé (remplacement au lieu d'ajout ⇒ rouge) ; flag
  posé seulement au chemin de la variable ⇒ engagé. **Source unique** : `_halts_of` sur un guard
  sans `HaltSource` ⇒ `guard.halts is` l'objet rendu, et le flag posé arrête HTTP, l'appel modèle
  et le dispatch (source rendue sans rattachement au guard ⇒ rouge).
- **I63 Levée humaine seulement** : AST — aucun `unlink`/`remove`/`rename`/`replace`/`rmdir`/
  `truncate`/ouverture en écriture visant `global_kill_path`/`target_kill_path` hors de
  `cli.cmd_runner_unkill` (et création hors `cmd_runner_kill`) ; le runner démarré sous kill sort
  en 14 sans lancement ; enfant non surveillé sous kill ⇒ 14 et arborescence identique.
  *(v1.20.1)* Les cibles AST incluent `env_kill_path`/`global_kill_paths` ; `runner kill`
  global avec `$BUGHUNTER_KILL_FILE` posé ⇒ les DEUX flags présents, sans la variable ⇒ le défaut
  seul ; `runner unkill` global lève ceux de son environnement, rien d'autre ; `runner kill
  --target` sans `scope.json` ⇒ avertissement + flag posé ; `fsync_dir` simulé en échec ⇒ flag
  présent, message « flag engaged, directory fsync failed », exit 1.
  *(v1.20.3)* Les deux règles AST S4-1 (appelants de `global_kill_paths`/`target_kill_path` ;
  écrivains de fonctions mentionnant `.runner`/`KILL`) restent INCHANGÉES après S4-3 : le runner
  lit ses chemins kill par `config.default_halts(t).kill.paths` (appeler `global_kill_paths`
  depuis `runner/**` ⇒ rouge). Kill de CIBLE posé pendant un run ⇒ cible non relancée, autres
  cibles relancées, runner VIVANT (exit 14 sur un flag de cible ⇒ rouge) ; enfant sorti en 14
  avec seul le flag de cible ⇒ aucun `child_error`, aucune relance de cette cible.
- **I64 Arrêt gracieux** : gestionnaire SIGTERM appelé ⇒ `StopFlag.stop` vrai, aucune exception ;
  requête suivante ⇒ `Halt(STOP_REQUESTED)` ⇒ 130 `paused` ; drain ⇒ la sous-tâche EN COURS se
  termine (transition écrite), arrêt au dispatch suivant ; runner : SIGTERM transmis aux enfants,
  attente ≤ `stop_grace_s`, SIGKILL des restants, exit 0. *(v1.20.3)* Fichier `STOP` : même
  séquence, puis `STOP` SUPPRIMÉ et exit 0 (fichier laissé en place ⇒ rouge) ; enfant drainé par
  `max_child_runtime_s` qui sort en 130 ⇒ `on_exit(…, signalled=True)` : aucun `child_error`,
  `consecutive_errors` inchangé (compter l'erreur ⇒ rouge) ; 130 sans signal du superviseur ⇒
  erreur.
- **I65 Plafond horaire** : deux `HourlyCap` (processus simulés) sur le même fichier partagent le
  compte ; un nouvel objet (redémarrage) voit les événements ; la (N+1)-ème requête dans 3600 s ⇒
  `HOURLY_CAP` ⇒ `Halt(RATE_CAP)` ⇒ 15, aucune tentative perdue ; horloge + 3600 s ⇒ autorisé ;
  un refus de scope ne consomme pas ; écriture atomique (échec simulé d'`os.replace` ⇒ ancien état
  intact) ; fichier illisible ⇒ arrêt (échec fermé) ; mode attended ⇒ aucun fichier `reqcap`
  créé (goldens). Recon : aucun contrôle ENTRE deux outils d'un même dispatch, imputation
  `ceil(rate × durée)` après chaque outil. *(v1.20.2)* Durée prise sur la couture monotone
  (horloge murale qui recule/saute ⇒ imputation inchangée ; horloge murale à la place ⇒ rouge) ;
  outil qui lève `Halt`/`KeyboardInterrupt` + `charge` qui lève ⇒ l'exception D'ORIGINE remonte
  (masquage ⇒ rouge) ; pré-vol : prochaine sélection = recon et `recon_reserve > headroom ≥
  dispatch_reserve` ⇒ 15, arborescence identique, aucune `CardUse` (contrôle `dispatch_reserve`
  seul ⇒ rouge) ; `next_pick_is_recon` = même résultat que `_Engine.select(...)` est une recon.
  *(S4-3)* reqcap illisible côté runner ⇒ `cap_state`, une notification, zéro lancement, boucle
  vivante.
- **I66 Budget global** : meter partagé ; `admit` avec la réserve pire-cas ; `raw` sans `usage` ⇒
  réserve comptée, `estimated_calls` +1 ; dépassement ⇒ 16, zéro appel ensuite ; le runner pose
  `HALT`, aucun lancement jusqu'à `runner release --budget` (aucune reprise automatique). (Contrôle après l'appel
  ⇒ rouge ; usage absent compté 0 ⇒ rouge.) *(v1.20.2)* Paramétré sur `usage` partiel (une
  seule clé), `prompt_tokens` 0/négatif/`True`/flottant, `completion_tokens` négatif/`bool`/
  flottant ⇒ réserve `estimated` (accepter l'un d'eux ⇒ rouge) ; `inner.complete` qui lève
  `Exception` OU `KeyboardInterrupt` ⇒ réserve imputée puis même exception relevée ; `record` qui
  échoue pendant cette propagation ⇒ l'exception d'origine remonte. *(S4-3)* AST : aucune
  création/suppression/renommage/troncature de `budget_halt_path` hors du superviseur (création)
  et de `cli.cmd_runner_release` `--budget` (suppression) ; enfant non surveillé sous `HALT` ⇒
  16, arborescence identique, aucun appel modèle ; `HALT` non lisible (`lstat` EACCES) ⇒ engagé ;
  runner qui observe `budget_ok` faux sans `HALT` ⇒ `HALT` posé + `budget_halted` une fois.
- **I67 Fenêtres** : `time_windows` chargées depuis `scope.json` ; `HH:MM`/fuseau invalides ⇒
  `ScopeError` (exit 2) ; `TimeWindow(tz="Mars/Olympus")` ⇒ `ValueError` à la construction, et
  aucun chemin du guard ne retombe sur UTC (remettre le repli ⇒ rouge) ; absentes ⇒ politique
  identique (golden S4-0) ; campagne hors fenêtre ⇒
  17, aucune tentative perdue ; fenêtre qui se ferme en cours de sous-tâche ⇒ 17 ; commande autonome
  hors fenêtre ⇒ `ScopeViolation` `OUTSIDE_TIME_WINDOW` (inchangé) ; fenêtre passant minuit.
- **I68 Jamais d'auto-approbation** : AST (§S4.4.8) ; pending inchangé après K ticks, zéro
  lancement, une notification ; enfant `--unattended` : `--extend`/`--reroute` ⇒ 2 ; gates gelés
  privés de `after_recon`, de `before_hunt` OU de `before_report` (paramétré sur chacun) ⇒ 2,
  arborescence identique, et le runner suspend la cible ; aucune clé de config ne peut assouplir
  la règle ; pending ⇒ 10 sans append `CardUse`. *(v1.20.2)* Config runner : clé secrète
  littérale à toute profondeur ⇒ 2 ; document YAML à alias imbriqués (« billion laughs ») ou
  récursif ⇒ analysé en temps borné (sans mémoïsation ⇒ rouge par délai/`RecursionError`). *(S4-3)*
  Le test comportemental « jamais d'approbation » est déterministe (§S4.4.8, hyp. 149).
  *(v1.20.4, hyp. 162)* Garde AST ÉTENDUE sur `src/bughunter/runner/**` ET sur les fonctions
  `cli.cmd_runner_*`/`cli._runner_*` (même parcours) : (a) aucun nom de `_FORBIDDEN` (import,
  appel, attribut) ; (b) aucune constante chaîne égale à un nom de `_FORBIDDEN` ni à `approve`,
  `reject`, `requeue`, `discard`, `abandon`, `decide`, `submit`, `--extend`, `--reroute` ; (c)
  aucun appel `vars`/`globals`/`__import__`/`eval`/`exec`/`compile`, aucun import d'`importlib` ;
  aucun `getattr`/`setattr`/`hasattr`/`delattr` dont le nom est un littéral chaîne ; (d) la SEULE
  création de processus est `self._popen(...)` dans `PopenSpawner.start` (aucun `subprocess.*`,
  `os.system`, `os.exec*`, `os.spawn*`, `os.fork`, `os.posix_spawn*`, `pty` ailleurs) ;
  comportemental : `PopenSpawner.start` avec un argv autre que `flags_cartes + ["campaign",
  "resume", <cible>, "--unattended", …]` ⇒ `ValueError`, `popen` factice jamais appelé.
  *(v1.20.5, dérive S4-3 acceptée, hyp. 175–176 — contrat tel que livré, `tests/test_runner_loop.py`)*
  (c') réflexion ENTIÈREMENT interdite (remplace « à nom littéral » de (c)) : AUCUN appel
  `getattr`/`setattr`/`hasattr`/`delattr` (zéro occurrence, nom littéral ou calculé), ni
  `vars`/`globals`/`locals`/`__import__`/`eval`/`exec`/`compile`/`attrgetter`/`methodcaller`,
  ni import de `importlib`/`inspect`/`operator`/`ctypes`/`pty`/`asyncio`/`multiprocessing`, ni
  attribut `__dict__`/`__getattribute__` ; (d') `argv[0] == sys.executable` (hyp. 174) ; (e)
  **ensemble EXACT des écrivains** de `runner/**` (toute fonction qui appelle une écriture de
  système de fichiers) = `{events.EventLog._rotate, events.EventLog.append,
  state.save_runner_state, state.RunnerLock.acquire, state.write_stop, state.consume_stop,
  state.state_lock, supervisor._write_budget_halt}` (`state.state_lock` : `capstore.locked`
  crée `state/.runner/state.lock`) ; aucun d'eux ne nomme `target_dir`/`scope_path`/
  `CampaignStore`/`trajectories_path`/`raw_dir` ni une chaîne `*.jsonl`/`campaign.json`/
  `scope.json` ; (f) aucune écriture cachée : aucun alias d'import (`as`) d'une aide d'écriture
  (`atomic_write_text`, `append_jsonl`, `write_json`, `locked`) ou d'`open`, aucune méthode
  d'écriture LIÉE à un nom sans être appelée sur place. Chaque règle a ses mutants plantés (garde
  non vide). Limites connues : §S4.15.D.
- **I69 Concurrence** : lanceur factice aux durées adverses ⇒ jamais plus de
  `max_concurrent_campaigns` enfants vivants, jamais deux pour une cible ; second runner ⇒ 13,
  rien écrit. *(v1.20.3)* Ordre de démarrage FIGÉ : config invalide ⇒ 2 SANS `state/.runner/`
  créé (même si un autre runner tient le verrou, et même sous kill) ; config valide + verrou tenu
  ⇒ 13 (même sous kill) ; puis kill global ⇒ 14. `runner release` pendant qu'un runner tourne :
  sérialisé par `state.lock` ⇒ le tick suivant voit `suspended` effacé (runner qui réécrit son
  état en mémoire sans recharger `runner.json` ⇒ rouge, la levée humaine serait perdue).
- **I70 Idempotence & reprise** : `plan_tick`/`on_exit` déterministes (même instantané ⇒ même
  plan) ; redémarrage du runner sur les mêmes fichiers ⇒ aucune notification répétée ; enfant tué
  (`-9` simulé) ⇒ relance au tick suivant ; cible en attente humaine relancée SEULEMENT après
  changement d'empreinte (aucun append `CardUse` en boucle). *(v1.20.3)* Déduplication des
  notifications dans le superviseur (clés persistées) : redémarrage ⇒ aucune notification répétée
  mais l'événement reste journalisé ; sortie 17 ⇒ `next_eligible_ts == now` et aucune relance
  tant que `in_window[t]` est faux ; `scope.json` illisible ⇒ `in_window` vrai ⇒ enfant 2 ⇒
  `suspended="usage"` + `target_suspended`.
- **I71 Notifications sûres** : clés ⊆ allowlist ; canaris (nom de cible, URL, hôte, titre de
  finding, note, valeur de `*_env`, *(v1.20.1)* `Halt.detail` d'un kill de cible — chemin
  contenant le nom de cible — et le chemin `$BUGHUNTER_KILL_FILE`) absents de TOUTES les charges
  utiles d'un e2e ; notificateur
  qui lève ⇒ l'arrêt/la pause est quand même persisté AVANT, `notify_failed` journalisé, boucle
  vivante ; défaut = log seul (aucun client HTTP construit). *(v1.20.3)* Au plus
  `NOTIFY_MAX_RETRIES` (= 3) réessais par notification ; sortie 16 ⇒ ordre observé `HALT` présent
  → ligne `budget_halted` journalisée → `send` (notificateur espion qui vérifie `HALT` et le
  journal au moment de l'appel).
- **I72 Journal** : chaque ligne valide au schéma ; rotation à `events_max_bytes` en gardant
  `events_keep` fichiers ; queue déchirée réparée (`durable`) ; seul le runner écrit.
  *(v1.20.3)* AST : seul `runner/events.py` appende/rote `events.jsonl` ; ses appelants
  (superviseur, `cli.cmd_runner_release`) le font sous `state.lock` (espion de verrou : append
  hors verrou ⇒ rouge) ; `runner release --target|--budget` journalise `target_released`/
  `budget_released`.
- **I73 Rien écrit / rien soumis** (S4-0, renforce I13/I58) : §S4.3 S4-0 ; à partir de S4-3, le
  runner n'écrit rien sous `state/<t>/` (arborescence identique hors fichiers des enfants).
  *(v1.20.3)* `read_view` sur une cible sans `campaign.json` (ou dossier absent) ⇒ vue
  illisible, AUCUN dossier ni fichier créé ; `runner status`/`runner review` sur un `state/`
  vierge ⇒ arborescence identique (pas même `state/.runner/`). *(v1.20.4)* `campaign.json` lien
  symbolique ou dossier ⇒ vue illisible (`S_ISREG` sur `lstat`).
- **I74 Unit systemd** : test statique du fichier — directives présentes (`User=`,
  `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=`, `KillSignal=SIGTERM`,
  `TimeoutStopSec` > `stop_grace_s` de l'exemple, `Restart=on-failure`, `RestartSec=`,
  `RestartPreventExitStatus` ⊇ {2, 14}) ; aucune occurrence de `systemctl` exécutée par `src/` ou
  `tests/` (AST/grep).
  *(v1.20.5, livré S4-4 `1160842`, `tests/test_systemd_unit.py`)* En plus : lecteur déterministe
  de la syntaxe unit (sections, continuations, listes remises à zéro) ; durcissements booléens ;
  `RestartPreventExitStatus` ∌ 1 ; `ExecStart` unique, sans préfixe spécial ni syntaxe shell,
  `bughunter runner run --config <abs>.yaml` (ou `python -m bughunter …`) sous
  `WorkingDirectory`, sans `--once` ; code, programme et `EnvironmentFile` hors de
  `ReadWritePaths` ; aucun secret en ligne ; aucun script du dépôt (`Makefile`, `scripts/`,
  `.githooks/`) ne nomme `systemctl`/`systemd-run`/l'unit ; le runbook mentionne les phrases
  exigées et les chemins réels de l'unit ; README/SHAKEDOWN y renvoient ; chaque VERBE
  `runner|campaign` documenté existe dans le parseur ; gabarit `runner.env` au format
  `KEY='value'` ; blocs Docker sans `--restart` ni `--env-file` vers `runner.env`. Limites
  (options documentées non vérifiées, concaténation `"system"+"ctl"`) : §S4.15.D.
- **I75 Table des codes enfants** : test paramétré de `on_exit` sur chaque ligne de la table
  §S4.4.7 (dont les événements de reprise `rate_cap_resumed`/`window_resumed`). *(v1.20.3)*
  Lignes ajoutées au paramétrage : 14 (aucune erreur comptée), 17 (`next_eligible_ts == now`),
  130 × `signalled` ∈ {True, False} ; `plan_tick` : `target_kill` ⇒ non éligible et
  `kill_engaged` émis une seule fois sur K ticks, réémis après levée puis réengagement.
- **I76 Empreinte disque** : (a) goldens S1a, I29 (`routing_single_card.json`), S3-0
  (`burp_off.json`) et S4-0 (`s4_state_files.json`) verts SANS régénération après chaque unité
  S4-1..S4-3 ; (b) dans chacun de ces scénarios, et pour chaque commande attended
  (`recon`, `hunt`, `validate`, `surface`, `campaign run|resume|status|review|approve|reject|
  requeue|discard|report`), ni `state/.runner/` ni `state/<t>/KILL` ni `reqcap`/`meter` n'existent
  après coup ; (c) `state/.runner/` n'apparaît qu'après une sous-commande `runner …` ou un enfant
  `campaign resume --unattended` ; `state/<t>/KILL` seulement après `runner kill --target`.
  (Construire `HourlyCap`/`TokenMeter` ou créer le dossier dans `build_guard` attended ⇒ rouge.)

### S4.6 Plan de tests (nouveaux fichiers ; existants inchangés)
| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_s4_golden.py` (+ `tests/golden/s4_state_files.json`) | S4-0 | comportement pré-S4 (codes, gates, pending sans écriture, 130, politique sans fenêtre, fichiers d'état) |
| `tests/test_cli_nothing_written.py` | S4-0 | I73 |
| `tests/test_halt_killswitch.py` | S4-1 | I59, I60, I63 (AST + CLI kill/unkill ; v1.20.1 : chemin `$BUGHUNTER_KILL_FILE` ajouté et non remplaçant, `unkill` qui ne le touche pas, avertissement cible sans scope, échec `fsync_dir` ⇒ 1) |
| `tests/test_halt_engine.py` | S4-1 | I61, I62, I64 (moteur, react, provider, recon ; v1.20.1 : `mcp serve` sous kill ⇒ zéro appel modèle et exit 14, `_halts_of` sans `HaltSource` ⇒ rattachée au guard, `guard.halts is` la source rendue) |
| `tests/test_hourly_cap.py` | S4-2 | I65 |
| `tests/test_token_meter.py` | S4-2 | I66 |
| `tests/test_time_windows.py` | S4-2 | I67 |
| `tests/test_unattended_resume.py` | S4-2 | I68 (enfant), pré-vol 14–17 sans écriture |
| `tests/test_runner_plan.py` | S4-3 | éligibilité, I70, I75 |
| `tests/test_runner_loop.py` | S4-3 | I64 (runner), I68 (runner), I69, I72 |
| `tests/test_runner_notify.py` | S4-3 | I71 |
| `tests/test_runner_cli.py` | S4-3 | `run --once`/`status`/`review`/`stop`/`release`, codes 0/2/13/14 |
| `tests/test_s4_disk_footprint.py` | S4-1 (étendu S4-2, S4-3) | I76 (b)–(c) ; (a) = goldens existants non régénérés |
| `tests/test_systemd_unit.py` | S4-4 | I74 |

*(v1.20.2)* S4-2 ajoute le module d'aide NON collecté `tests/_unattended_rig.py` (harnais
hermétique partagé : vrai `cli.main`, vrai `config.build_guard` espionné, modèle scripté,
`MockTransport`, recon factice, horloge figée via `cli._unattended_clock`, signaux remplacés par
un enregistreur via `cli._install_unattended_signals`) et APPENDE des fonctions de test à
`tests/test_s4_disk_footprint.py` (aucune fonction existante modifiée). Couvertures ajoutées :
`test_token_meter.py` (hyp. 142, `reported_usage`, `BaseException`), `test_hourly_cap.py`
(couture monotone, non-masquage, coup d'œil recon du pré-vol), `test_unattended_resume.py`
(config runner : règles §S4.4.9 v1.20.2, alias YAML). S4-3 : `test_runner_plan.py` couvre
`reserve_need`, `cap_state`, `write_halt` ; `test_runner_loop.py` le « jamais d'approbation »
déterministe ; `test_unattended_resume.py` étendu (enfant sous `HALT` ⇒ 16, rien écrit).

*(v1.20.3)* Couvertures S4-3 précisées (§S4.13) : `test_runner_plan.py` — `target_kill`
(non éligible, `kill_engaged` une fois, `kill_noted`), `in_window` faux ⇒ aucun lancement, ligne
17 (`next_eligible_ts = now`), 130 × `signalled`, 14 sans erreur comptée ; `test_runner_loop.py`
— ordre de démarrage 2 → 13 → 14 (rien écrit pour 2), kill de cible ⇒ runner vivant et autres
cibles relancées, kill global ⇒ 14, `STOP` consommé ⇒ 0, drain `max_child_runtime_s` ⇒
`signalled=True`, rechargement de `runner.json` sous `state.lock` à chaque tick (release
concurrent simulé), déduplication des notifications dans le superviseur, sortie 16 ⇒ `HALT` →
événement → notification, `in_window` calculé sur un `ScopeGuard` en mémoire et `scope.json`
illisible ⇒ vrai, `PopenSpawner` avec `popen` factice (aucun vrai processus) ;
`test_runner_notify.py` — `NOTIFY_MAX_RETRIES = 3` ; `test_runner_cli.py` — `release --target|
--budget` sous `state.lock` (+ `target_released`/`budget_released`), `status`/`review` ne créent
rien, `stale` à `> 3 × poll_interval_s` ; `test_s4_disk_footprint.py` (fonctions APPENDUES) —
`read_view` sans `campaign.json` ne crée rien. Seule modification d'un test existant :
l'exception nominative §S4.7 (v1.20.3).

### S4.7 Exceptions nominatives anticipées
Aucune identifiée (vérifié : aucun test n'épingle l'ensemble de `DecisionReason`, ni l'identité
de `deps.provider` ; les tests qui remplacent `cli.OpenAICompatibleProvider` restent valides,
l'enveloppe entoure l'objet construit ; `CampaignEnv` gagne un champ final à défaut). Tout test
existant rouge ⇒ le signaler au reviewer AVANT modification (décision architecte).

*(v1.20.1)* Aucune exception nominative S4-1 : les coutures qui remplacent `config.build_guard` par
un `ScopeGuard` nu restent INCHANGÉES — `_halts_of` rattache `config.default_halts(t)` à leur
guard (hyp. 139).

*(v1.20.3)* **UNE exception nominative S4-3** (décision coordinateur, hyp. 151) :
`tests/test_halt_killswitch.py::test_runner_parser_has_only_kill_and_unkill` — l'ensemble attendu
des sous-commandes `runner` devient `{"kill", "unkill", "run", "status", "review", "stop",
"release"}` ; le contrôle `main(["runner", "submit"])` ⇒ `SystemExit` est CONSERVÉ ; le nom de
la fonction et RIEN d'autre dans ce fichier ne change (en particulier les deux règles AST I63 —
appelants de `global_kill_paths`/`target_kill_path`, écrivains de `.runner/KILL` — restent
octet pour octet). Tout autre test existant rouge ⇒ reviewer AVANT modification.

### S4.8 Unités de commit (première tranche)
| Unité | Commit | Fichiers `src/` | Agents | Revue |
|---|---|---|---|---|
| docs | `docs(plan): freeze S4 unattended runner (v1.20)` | — | architect | orchestrateur |
| S4-0 | `test(campaign): pin pre-S4 engine behaviour and nothing-written matrix` | aucun | eval-engineer | reviewer (I73, vert sur main) |
| S4-1 | `feat(security): kill-switch and stop flag halt every outbound action` | `security/{halt,scope_guard,__init__}.py`, `tools/http.py`, `orchestrator/recon_pipeline.py`, `llm/halting.py`, `campaign/engine.py`, `config.py`, `cli.py` (`main` + `runner kill` / `runner unkill` ; v1.20.1 : `provider_factory` de `cmd_mcp_serve`, `_halts_of` qui rattache la source par défaut) ; aucun test existant modifié | core-engineer, tooling-engineer, eval-engineer | reviewer (I59–I64, I76) |
| S4-2 | `feat(campaign): unattended resume with hourly cap, token budget and time windows` | `security/{halt,policy,scope,scope_guard}.py`, `config.py`, `llm/halting.py`, `runner/{__init__,config}.py`, `cli.py` (`--unattended`, `--runner-config`), `configs/runner.example.yaml` ; *(v1.20.2)* + `security/capstore.py` (NOUVEAU), `security/__init__.py`, `orchestrator/recon_pipeline.py`, `campaign/engine.py` (`next_pick_is_recon` seul), `cli.py` (remèdes 15/16/17/130, `last stop:` de `campaign status`) ; tests : nouveaux fichiers §S4.6 + `tests/_unattended_rig.py` + fonctions APPENDUES à `tests/test_s4_disk_footprint.py` | core-engineer, tooling-engineer, eval-engineer | reviewer (I65–I68 enfant, I76) |
| S4-3 | `feat(runner): supervisor loop, async checkpoint queue, log notifier, event log` | `runner/{plan,supervisor,events,notify,state,views}.py`, `__main__.py`, `cli.py` (sous-commandes `runner` run / status / review / stop / release ; *(v1.20.2)* contrôle `HALT` du pré-vol non surveillé), *(v1.20.2)* `security/{halt,__init__}.py` (`HALT_FILENAME`, `budget_halt_path`, `budget_halt_engaged`) ; *(v1.20.3)* tests : nouveaux fichiers §S4.6, fonctions APPENDUES à `tests/test_s4_disk_footprint.py`, exception nominative §S4.7 (`test_runner_parser_has_only_kill_and_unkill` seule) ; *(v1.20.4)* + `runner/__init__.py` (docstring seule), `bughunter/__main__.py`, module d'aide NON collecté `tests/_runner_rig.py` ; `runner/config.py` (cible commençant par `-` refusée) | core-engineer, tooling-engineer, eval-engineer | reviewer (I66 (HALT), I68–I72, I75, I76) |
| S4-4 | `docs(deploy): systemd unit and VPS runbook for the runner` — *(v1.20.5, dérive acceptée)* livré sous `build(systemd): hardened runner unit and VPS runbook (S4-4)` | aucun (`packaging/systemd/{bughunter-runner.service,README.md}`, `README.md`, `SHAKEDOWN.md`, test NOUVEAU `tests/test_systemd_unit.py`) | tooling-engineer, eval-engineer | reviewer (I74) |

*(v1.20.5)* **Livré sur main dans l'ordre FIGÉ** : docs v1.20 `6a6ea12` → S4-0 `909baff` → docs
v1.20.1 `05d273f` → S4-1 `1b5fd9d` → docs v1.20.2 `896dde9` → S4-2 `7698949` → docs v1.20.3–4
`e6dbebb` → S4-3 `be7168a` → S4-4 `1160842`.

**Ordre FIGÉ** : `docs` (PLAN v1.20 SEUL) → S4-0 → S4-1 → S4-2 → S4-3 → S4-4 ; chaque unité verte
seule (`./scripts/check.sh`), revue seule, après le PASS reviewer de la précédente ; **commits
directs sur `main`** (Q8), un commit conventionnel par unité, jamais de force-push ; aucune unité
ne régénère un golden existant (I76).

### S4.9 Hors périmètre de la première tranche
Webhook/e-mail (S4-5/S4-7), journal par requête (S4-6), durcissement réseau (S4-7), pending par
gate (S4-8), prix/coût monétaire, MCP (`mcp/**` inchangé ; kill via `build_guard` pour HTTP/recon
et, v1.20.1, via la `provider_factory` `HaltingProvider` injectée par `cli` pour les appels
modèle), `eval/xbow_solver.py`, `burp doctor`, tokenizer serveur (ignorent le kill : runbook S4-4,
revus en S4-8), approbation à distance, tout serveur/socket d'écoute/dashboard, création
de campagne par le runner, auto-soumission (**jamais**), S3-2..S3-4 (en pause).

### S4.10 Questions S4 — TRANCHÉES (v1.20, 2026-12-01)
1. **Q1 — Orchestration** → **unit systemd durcie livrée** (`packaging/systemd/`, §S4.4.11) ;
   **Docker documenté comme option seulement** (absent du VPS ; aucun service compose en tranche 1)
   *(décision utilisateur)*.
2. **Q2 — Ordonnancement** → **les deux** : `runner run` = service continu par défaut ; `runner run
   --once` exécute le MÊME tick pour un timer systemd ou cron *(décision utilisateur)*.
3. **Q3 — Notifications** → **log seul en tranche 1** (`LogNotifier`, journald) ; **webhook JSON
   générique en tranche 2** (S4-5 : URL épinglée lue dans une variable d'environnement, aucune
   redirection, `trust_env=False`, ids/compteurs seulement) ; **e-mail optionnel plus tard** (S4-7)
   *(décision utilisateur)*.
4. **Q4 — Plafonds par défaut** → **comme proposé** : 1200 req/h par cible (`dispatch_reserve`
   60, `recon_reserve` 300) ; 15 M tokens et 2000 appels LLM par 24 h glissantes ; 1 campagne
   concurrente (max 4). Plafond horaire et fenêtres : **reprise automatique AVEC notification** ;
   budget : **arrêt jusqu'à `runner release --budget`** (humain), aucun mode « attente »
   *(décision utilisateur)*.
5. **Q5 — Kill-switch** → **comme proposé** : global `state/.runner/KILL` + par cible
   `state/<t>/KILL` + SIGTERM gracieux ; levée par un humain SEULEMENT (`runner unkill` ou `rm`) ;
   exit 14, systemd ne redémarre pas (`RestartPreventExitStatus=2 14`) ; bloque HTTP cible, LLM,
   recon et dispatch, pas les notifications *(décision utilisateur)*.
6. **Q6 — Egress** → **scope guard + unit durcie maintenant** ; drop-in réseau plus tard (S4-7)
   *(décision utilisateur)*.
7. **Q7 — Première tranche** → **S4-0 → S4-4** *(décision utilisateur)*.
8. **Q8 — Git** → **commits directs sur `main`**, un par unité *(décision utilisateur ;
   continuité §S1 Q6, §S2.10, §S3.11 Q5)*.
9. **Q9 — Gating** → **par campagne** (§S1.9 inchangé) ; le runner travaille sur les AUTRES
   cibles pendant l'attente ; le gating par item reste l'option S4-8 *(décision utilisateur)*.
10. **Q10 — Gates en non-surveillé** → **les trois gates sont obligatoires** :
    `UNATTENDED_REQUIRED_GATES = DEFAULT_GATES`, constante non configurable ; `campaign resume
    --unattended` refuse (exit 2, rien écrit) une campagne à laquelle il en manque un
    *(décision utilisateur)*.
11. **Q11 — Plages horaires** → **clé optionnelle `time_windows` dans `scope.json`** ; fuseau
    inconnu (ou `HH:MM` invalide) = **erreur**, jamais de repli UTC silencieux (`TimeWindow`
    validé à la construction, repli de `_in_window` supprimé) *(décision utilisateur)*.
12. **Défauts architecte confirmés** : hypothèses 114–137 (§13) sont des DÉCISIONS pour
    S4-0..S4-4.

### S4.11 Amendement v1.20.1 — dérive S4-1 acceptée et suivis (2026-12-01)
Vérifié contre l'arbre de travail S4-1 (base main `909baff`). Les décisions coordinateur 1–4
(MCP, `$BUGHUNTER_KILL_FILE` additif, `_halts_of` qui rattache, `runner kill`) sont intégrées
en §S4.4.2–§S4.4.4 et hyp. 138–140 ; à la date de l'amendement, l'arbre de travail a
1 (`cli._mcp_runtime`), 2 (`global_kill_paths`) et 4 alignés ; 3 : `_halts_of` rend encore une
`default_halts` NON rattachée au guard — à aligner (rattachement `guard.halts = …`) AVANT le PASS
reviewer S4-1 ; aucun test existant modifié.

**A. Dérive S4-1 acceptée comme contrat**
1. **`window_halts` posé après `build_guard`** : `cli._campaign_halt_check` met
   `guard.halts.window_halts = True` (`HaltSource` non gelé, instance propre à la commande via
   `default_halts`, aucune fuite entre commandes ; inerte tant que S4-2 ne charge pas de fenêtres).
   `build_guard` garde sa signature à deux arguments positionnels pour les coutures de test.
2. **Publics ajoutés** (hors signatures figées, autorisés comme en §S1.4) : `config.default_halts`,
   `security.halt_for` (réexporté par `security/__init__`, avec `HALT_REASONS`, `HALT_EXIT`,
   `Halt`, `HaltKind`, `HaltSource`, `KillSwitch`, `StopFlag`, `global_kill_path`,
   `target_kill_path` ; S4-1 y ajoute `env_kill_path`, `global_kill_paths`), `halt.HALT_KINDS`,
   `halt.KILL_FILE_ENV`/`RUNNER_DIRNAME`/`KILL_FILENAME`, attribut `ScopeGuard.halts`,
   `cli.KILL_REASON_MAX_CHARS` (= 200, §S4.4.3).
3. **`HaltSource.hourly`/`meter`** : absents en S4-1, AJOUTÉS en S4-2 (champs finaux à défaut
   `None`, §S4.4.2).
4. **`campaign/__init__` ne réexporte pas 14–17** : `EXIT_KILLED`, `EXIT_RATE_CAP`,
   `EXIT_BUDGET`, `EXIT_OUTSIDE_WINDOW` s'importent de `bughunter.campaign.engine` (où ils sont
   dans `__all__`).
5. **`_GuardedRunner.available()` non contrôlé** : recherche `PATH` locale, aucune égression ;
   seul `run()` passe `check_launch`.
6. **Ordre du `halt_check` de campagne** : `halts.check()` (kill → stop) → fenêtre → drain ;
   S4-2 insère marge horaire puis `meter.admit` entre fenêtre et drain (§S4.4.4).
7. **MCP sous kill** : le serveur sort en 14 via `main()` (échec fermé) ; aucune réponse
   JSON-RPC à la requête en vol ; `mcp/**` inchangé.

**B. Suivis (à solder dans l'unité indiquée ; non bloquants pour S4-1)**
- **S4-2** *(SOLDÉ dans l'arbre S4-2, v1.20.2, §S4.12.B.8 ; `tests/test_time_windows.py` couvre
  le cas `_GuardedRunner`)* : `cli._print_campaign_result` — lignes de remède pour 15 (`RATE_CAP` : reprise
  automatique à la fenêtre glissante), 16 (`TOKEN_BUDGET` : `runner release --budget`), 17
  (`OUTSIDE_WINDOW` : prochaine ouverture) et 130 (`STOP_REQUESTED`/interruption) ; `campaign
  status` affiche le motif d'après `last_exit` (14–17, 130) (§S4.4.10). Dans
  `tests/test_time_windows.py` : épingler `_GuardedRunner` hors fenêtre SANS `window_halts`
  (commande autonome `recon`) ⇒ `CommandResult(returncode=126, stderr="refused
  [OUTSIDE_TIME_WINDOW]")`, outil jamais lancé, aucune `Halt` ; avec `window_halts` ⇒
  `Halt(OUTSIDE_WINDOW)`.
- **S4-3** : `Halt.detail` (chemin de kill ⇒ nom de cible ; chemin `$BUGHUNTER_KILL_FILE`) ne
  passe JAMAIS dans `notification_payload` (clés fixes déjà sans `detail`) ; canaris I71 étendus
  (hyp. 141). Le runner calcule son kill global par `global_kill_paths(state_root)` (même source que les
  enfants). *(v1.20.3 — REMPLACÉ, §S4.13.1)* : par `config.default_halts(t).kill.paths` (globaux =
  `paths[:-1]`), qui appelle `global_kill_paths` — même source, règle AST des appelants inchangée.
- **S4-4** : le runbook (`packaging/systemd/README.md`, annexe SHAKEDOWN) documente ce que le
  kill-switch n'arrête PAS : `bench`/solver XBOW (`eval/xbow_solver.py`, guard propre), `burp
  doctor`, appels tokenizer serveur (`llm/budget.py`) ; et la sémantique additive de
  `$BUGHUNTER_KILL_FILE` (`kill`/`unkill` n'agissent sur son chemin que si la variable est
  posée dans LEUR environnement — mettre la même `EnvironmentFile` côté opérateur). **S4-8** : réévaluer ces trois exclusions.

### S4.12 Amendement v1.20.2 — décisions S4-2, dérive acceptée, exigences S4-3/S4-4 (2026-12-01)
Vérifié contre l'arbre de travail S4-2 (base main `1b5fd9d`, en correction après revue). Le
contrat v1.20/v1.20.1 reste inchangé hors des points marqués *(v1.20.2)*.

**A. Décisions coordinateur S4-2 (contrat)**
1. **Usage compté** (hyp. 142, §S4.4.4, I66) : `llm.halting.reported_usage(result)` rend
   `(prompt, completion)` de `raw["usage"]` SEULEMENT si les deux clés sont présentes, `int` non
   `bool`, `prompt_tokens > 0`, `completion_tokens >= 0` ; sinon `None` ⇒ `meter.record(
   kv_cache_budget_tokens, max_output_tokens, estimated=True)`. Une `BaseException` (dont
   `KeyboardInterrupt`) sortie de `inner.complete` ⇒ réserve pire-cas imputée, échec éventuel de
   cette imputation supprimé, exception d'origine relevée. Retour normal + `record` en échec ⇒
   `Halt(TOKEN_BUDGET)` (échec fermé).
2. **Pré-vol qui regarde la prochaine sélection** (hyp. 143, §S4.4.6 étape 2) : helper public
   `campaign.engine.next_pick_is_recon(items)` (délègue à `_Engine.recon_ready`, source unique) ;
   `cli` n'importe plus `_Engine`. Recon à venir ⇒ marge ≥ `recon_reserve`, sinon 15 avec RIEN
   écrit (aucune `CardUse`) ; coup d'œil sans verrou, illisible ⇒ `dispatch_reserve`.
3. **`_GuardedRunner`** (hyp. 144, §S4.4.4) : l'imputation dans le chemin d'exception ne masque
   jamais l'exception en vol ; durée mesurée sur une couture monotone (`recon_pipeline._monotonic`
   / argument `monotonic=`), horodatage des places = `hourly.clock`.
4. **Analyse de secrets** (hyp. 145, §S4.4.9) : mémoïsation des conteneurs visités (`id`).

**B. Dérive S4-2 acceptée comme contrat**
1. **`security/capstore.py`** (NOUVEAU, hors liste v1.20) : `read_json(path) -> object | None`
   (absent ⇒ `None` ; illisible, JSON invalide ou `null` ⇒ `ValueError`), `write_json(path, doc)`
   (`atomic_write_text`, JSON trié compact), `locked(lock_path)` (`flock(LOCK_EX)` bloquant sur
   le fichier voisin, crée le parent ; sans `fcntl` ⇒ `ValueError`). SEULE surface d'écriture des
   compteurs ; `halt.py` n'y délègue que pour `HourlyCap`/`TokenMeter` et reste lui-même `lstat`
   seul (règle AST S4-1 sur les chemins kill intacte) ; capstore ne construit jamais un chemin kill.
2. **Formats** : `meter.json` = `{"v":1,"buckets":{"<minute_epoch>":[tokens,calls,estimated]}}` ;
   `reqcap/<t>.json` = `{"v":1,"events":[ts,…]}` (inchangé) ; clés exactes, tout écart ⇒
   `ValueError`.
3. **Publics en plus** : `halt.{REQCAP_DIRNAME, METER_FILENAME, hourly_cap_path,
   token_meter_path}` (+ réexports `security/__init__` de `HourlyCap`, `TokenMeter`,
   `MeterUsage`, `hourly_cap_path`, `token_meter_path`) ; `llm.halting.{reserve_tokens,
   reported_usage}` ; `config.unattended_halts(target, *, stop, requests_per_hour,
   tokens_per_24h, llm_calls_per_24h, clock=time.time) -> HaltSource` ; API `runner.config`
   (§S4.4.9) ; `campaign.engine.next_pick_is_recon` ; coutures `cli._unattended_clock()` et
   `cli._install_unattended_signals(stop) -> Callable[[], None]` (restaure les gestionnaires
   précédents) ; `recon_pipeline._monotonic`.
4. **Échec fermé** : cap illisible ⇒ `HOURLY_CAP` dans `check_url` / `Halt(RATE_CAP)` (15) ;
   meter illisible ⇒ `Halt(TOKEN_BUDGET)` (16) — au pré-vol, au `halt_check`, dans le provider.
5. **Comptabilité conservatrice** : seaux minute qui expirent à leur FIN ; la recon impute
   aussi les outils passifs (tout outil lancé par `_GuardedRunner`) ; `ceil` après arrondi à la
   microseconde (aucune requête fantôme due au bruit flottant).
6. **Pré-vol** : fenêtre testée par un `ScopeGuard` jetable en mémoire (aucun fichier, aucun
   limiteur persisté).
7. **Config runner** : règles §S4.4.9 *(v1.20.2)* (réserves ≤ `requests_per_hour`, motifs
   alias/libellé, doublons, `notify.channels` log seul, `events_keep` ≤ 100, `error_backoff_s`
   1..32, 64 KiB, clés YAML en double, chemins relatifs au dossier de la config, appariement exact,
   règle secrets avec exception `_env`).
8. **Stdout attended** (exigé par §S4.11.B, soldé) : `_print_campaign_result` imprime une ligne
   de remède pour 15/16/17 et 130 (y compris 130 attended : `KeyboardInterrupt`) ; `campaign
   status` imprime `  last stop: <motif>` quand `last_exit` ∈ {14, 15, 16, 17, 130}. Aucun golden
   régénéré.
9. **Liste de fichiers S4-2** (§S4.8) étendue : `capstore.py`, `recon_pipeline.py`,
   `security/__init__.py`, `campaign/engine.py` (helper seul), `tests/_unattended_rig.py`,
   fonctions appendues à `tests/test_s4_disk_footprint.py`.

**C. Exigences S4-3 (contrat, à implémenter en S4-3)**
1. **Reqcap illisible** (hyp. 146) : `HourlyCap.next_free_ts`/`headroom` qui lèvent
   (`ValueError`/`OSError`) côté runner ⇒ `Snapshot.headroom[t] = None` / `on_exit(…,
   free_ts=None)` ⇒ `suspended="cap_state"` + `target_suspended` (critical) ; ni boucle de
   relance, ni exception hors de `run_runner`, ni lancement ; levée par `runner release --target`.
2. **`HALT`** (hyp. 147) : posé (atomique, `{"kind":"TOKEN_BUDGET","ts":…}`) par le SEUL
   superviseur, à la sortie 16 d'un enfant OU quand `plan_tick` rend `write_halt` (`budget_ok`
   faux — `meter.admit(0)` faux ou meter illisible — et `halted is None`) ; l'enfant `campaign
   resume --unattended` refuse de démarrer tant que `budget_halt_engaged(state_root)` (16, message
   « budget halted … `runner release --budget` », RIEN écrit), contrôle placé après le kill dans
   le pré-vol ; SEUL `runner release --budget` le supprime (AST, I66).
3. **Marge recon** (hyp. 148) : `reserve_need(cfg, view)` = `max(dispatch_reserve,
   recon_reserve)` si `view.recon_next` (calculé par `read_view` via `next_pick_is_recon`), sinon
   `dispatch_reserve` ; utilisée pour l'éligibilité ET pour `next_free_ts` du code 15.
4. **Test « jamais d'approbation » déterministe** (hyp. 149, §S4.4.8, I68).
5. Suivis §S4.11.B S4-3 inchangés (`Halt.detail` hors notifications, `global_kill_paths`)
   *(v1.20.3 : source des chemins kill du runner = `config.default_halts(t).kill.paths`, §S4.13)*.

**D. Exigence S4-4** : runbook — SIGUSR1/SIGTERM hors de la fenêtre de gestionnaires de l'enfant
le terminent (§S4.4.11 *(v1.20.2)*, hyp. 150).

### S4.13 Amendement v1.20.3 — décisions coordinateur avant S4-3 (2026-12-01)
Base main `7698949` (S4-0..S4-2 commités). Lacunes relevées par l'ingénieur S4-3 avant
implémentation ; tranchées par le coordinateur. PLAN seul, aucun code. Le contrat
v1.20/v1.20.1/v1.20.2 reste inchangé hors des points marqués *(v1.20.3)*.

1. **Exception nominative** (§S4.7, hyp. 151) : `tests/test_halt_killswitch.py::
   test_runner_parser_has_only_kill_and_unkill` attend `{"kill", "unkill", "run", "status",
   "review", "stop", "release"}` ; `runner submit` ⇒ `SystemExit` conservé ; rien d'autre ne
   change dans ce fichier.
2. **Chemins du runner** (§S4.4.2, §S4.4.7 « Chemins », I63, hyp. 153) : kill via
   `config.default_halts(t).kill.paths` (globaux = `paths[:-1]`, cible = `paths[-1]`), même source
   que les enfants ⇒ la règle AST des appelants de `global_kill_paths` est inchangée ; chemins de
   `state/.runner/` rendus par des fonctions de construction PURES qui n'écrivent jamais ⇒ la règle
   AST des écrivains de `.runner/KILL` est inchangée. Remplace la phrase §S4.11.B « le runner
   calcule son kill global par `global_kill_paths(state_root)` ».
3. **Kill de cible** (§S4.4.7, I63, I75, hyp. 152) : champ FINAL `Snapshot.target_kill:
   frozenset[str] = frozenset()` ; champ FINAL `TargetState.kill_noted: bool = False` ; cible
   killée non éligible, `kill_engaged` émis UNE fois par engagement ; le runner sort en 14
   SEULEMENT sous kill GLOBAL ; enfant sorti en 14 avec seul son flag de cible ⇒ cible non
   relancée, le runner continue.
4. **`on_exit(…, *, signalled: bool = False)`** (§S4.4.7, I64, I75, hyp. 154) : `True` quand le
   superviseur a lui-même envoyé stop/drain à cet enfant ⇒ 130 attendu (aucun compteur d'erreur,
   aucun `child_error`, `next_eligible_ts = now`).
5. **Code 17** (§S4.4.7, I70, I75, hyp. 156) : `next_eligible_ts = now` ; éligibilité bornée par
   `Snapshot.in_window[t]` = `ScopeGuard(scope.assets, build_policy(scope), clock=…)
   .within_window()` EN MÉMOIRE (superviseur) ; `scope.json` illisible ⇒ `in_window` vrai ⇒
   l'enfant sort en 2 ⇒ `suspended="usage"` (notifié).
6. **`state/.runner/state.lock`** (§1 arborescence, §S4.4.7, §S4.4.8, I69, I72, hyp. 157) :
   verrou voisin ; à chaque tick le runner recharge `runner.json` et appende les événements
   SOUS ce verrou ; `runner release --target|--budget` le prend pour effacer `suspended` / supprimer
   `HALT` et appendre `target_released` (NOUVEAU type) / `budget_released` ; `runner/events.py` =
   seul écrivain du journal.
7. **`STOP` consommé** (§S4.4.7, I64, hyp. 155) : supprimé par le runner quand il agit dessus
   (après l'arrêt gracieux des enfants), puis exit 0.
8. **Ordre de démarrage** (§S4.4.7, I69, hyp. 158) : config (2, rien écrit) → `runner.lock` (13)
   → kill global (14).
9. **`NOTIFY_MAX_RETRIES = 3`** (§S4.4.8, I71, hyp. 159) : constante de code
   `runner.notify.NOTIFY_MAX_RETRIES`, pas une clé de config.
10. **`PopenSpawner`** (§S4.4.12, hyp. 160) : testé SEULEMENT avec un `popen` factice injecté ;
    aucun vrai processus enfant (remplace pour cette unité l'autorisation « un vrai
    sous-processus » de §S4.4.12).
11. **Interprétations confirmées** (hyp. 161) : (a) déduplication des notifications (`ck:<id>`,
    `nh:<fp>`, `cap:<t>:<fenêtre>`, LRU 1000) dans le SUPERVISEUR ; (b) sortie 16 : `HALT` écrit,
    PUIS événement, PUIS notification ; (c) `read_view` n'ouvre `CampaignStore` que si
    `campaign.json` est un fichier (aucun `mkdir`, I73) ; (d) `runner status`/`review` ne créent
    rien ; (e) heartbeat `stale` ⇔ plus vieux que `3 × poll_interval_s` ; (f) pré-vol non
    surveillé : `HALT` contrôlé juste après le kill (16) — déjà §S4.4.6 étape 2.

**Débloqués** : core-engineer (`runner/{plan,supervisor,state,views}.py`), tooling-engineer
(`cli.py` sous-commandes `runner`, `runner/{events,notify}.py`), eval-engineer (§S4.6
v1.20.3, exception nominative §S4.7). Revue S4-3 : I63 (règles AST inchangées + kill de
cible), I64, I66 (HALT), I68–I73, I75, I76.

### S4.14 Amendement v1.20.4 — revue S4-3 : décisions, dérive acceptée, exigences S4-4 (2026-12-01)
Vérifié contre l'arbre de travail S4-3 (base main `7698949`, en correction après revue). Le
contrat v1.20–v1.20.3 reste inchangé hors des points marqués *(v1.20.4)*. PLAN seul.

**A. Décisions coordinateur (contrat, en cours d'implémentation)**
1. **Garde AST I68 étendue** (I68, hyp. 162) sur `runner/**` et sur `cli.cmd_runner_*`/
   `cli._runner_*` : constantes chaîne interdites (`_FORBIDDEN` + `approve`, `reject`, `requeue`,
   `discard`, `abandon`, `decide`, `submit`, `--extend`, `--reroute`) ; ni `vars`/`globals`/
   `__import__`/`eval`/`exec`/`compile`/`importlib`, ni `getattr`/`setattr`/`hasattr`/`delattr`
   à nom littéral ; seule création de processus = `self._popen` dans `PopenSpawner.start`.
2. **`PopenSpawner.start` filtre l'argv** (§S4.4.7, I68, hyp. 163) : refuse tout argv autre que
   flags de cartes + `["campaign", "resume", <cible>, "--unattended", …]`.
3. **`budget_ok = meter.admit(1)`** (§S4.4.7 `Snapshot`, hyp. 164).
4. **`HALT` inécrivable** (§S4.4.7, hyp. 165) : drapeau `halted` en mémoire, plus aucun
   lancement, notifié une fois.
5. **Isolation par cible** (§S4.4.7, hyp. 166) : une `Exception` de `read_view`/`_in_window`
   n'affecte que sa cible.
6. **`RunnerLock` en `OSError` ⇒ sortie propre 1** ; exception inattendue ⇒ SIGTERM
   best-effort aux enfants (§S4.4.7, hyp. 167).
7. **Cible commençant par `-` refusée** dans la config runner (§S4.4.9, hyp. 168).
8. **`views._store` : `S_ISREG` sur `lstat`** (§S4.4.7, I73, hyp. 169).

**B. Dérive S4-3 acceptée comme contrat**
1. Campagne privée d'un gate exigé : suspendue `usage` DIRECTEMENT par `plan_tick` (aucun enfant).
2. `--once` = un tick de planification, puis récolte, puis exit 0.
3. SIGUSR1 au runner = drain.
4. Clés de déduplication `ck:<id>`, `nh:<t>:<fp>` ; pas de clé `cap:` (chaque pause 15 notifiée
   une fois) (hyp. 170).
5. `Snapshot.kill` toujours `None` depuis le superviseur (kill global traité avant la
   planification).
6. Kill + `STOP` posés : le kill l'emporte (14), `STOP` reste pour le prochain démarrage
   (hyp. 172).
7. Pending signalé une fois par empreinte ; `checkpoint_decided` seulement au relancement qui
   suit une sortie 10.
8. `runner_stopped` porte un `detail` en cas d'échec d'`unlink` de `STOP` (journal/stderr
   seulement, jamais notifié).
9. `notify_failed` jamais notifié ; sortie 13 sans événement ; échec de lancement = sortie 1.
10. `campaign_done` : `counts = {"confirmed": n}`.
11. Démarrage : `runner.json` chargé sous `state.lock`.
12. `runner/__init__.py` : docstring modifiée seulement.
13. Nouveaux publics : API `runner/{plan,supervisor,events,notify,state,views}` (dont
    `RUNNER_OK`/`RUNNER_ERROR`/`RUNNER_USAGE`/`RUNNER_LOCKED`/`RUNNER_KILLED`, `PopenSpawner`,
    `child_argv`, `child_env`, `default_deps`, `install_runner_signals`) ; coutures
    `cli._runner_deps`/`cli._runner_now` ; `bughunter/__main__.py`.
14. `child_env` transmet l'environnement COMPLET (`$BUGHUNTER_KILL_FILE`, secrets `*_env` des
    cartes) ; le runner n'ajoute rien (hyp. 171).

**C. Exigences S4-4 (runbook, §S4.4.11 *(v1.20.4)*)** : consommation de `STOP`, sémantique de
`--once`, drain SIGUSR1 ; `release --target` remet les erreurs à zéro ; `HALT` réarmé après un
`release --budget` si le budget est encore épuisé ; `runner.json` = cache (sa perte efface
suspensions et clés de déduplication) ; enfants laissés vivants sur sortie inattendue hors
systemd ; ce que le kill-switch n'arrête pas (`bench`, `burp doctor`, tokenizer) ; SIGUSR1/
SIGTERM hors fenêtre de gestionnaires d'un enfant le terminent.

### S4.15 Amendement v1.20.5 — clôture de la première tranche : livraison, dérive S4-3/S4-4 acceptée, corrections S4-4, suivis (2026-12-01)
Vérifié contre main `1160842`. PLAN seul, aucun code. Le contrat v1.20–v1.20.4 reste inchangé
hors des points marqués *(v1.20.5)*.

**A. Livraison (ordre FIGÉ §S4.8 respecté, commits directs sur `main`)**
| Unité | Commit | Invariants revus |
|---|---|---|
| docs v1.20 | `6a6ea12` | — |
| S4-0 | `909baff` | I73 (+ solde du suivi I58 §S1.15) |
| docs v1.20.1 + S4-1 | `05d273f` + `1b5fd9d` | I59–I64, I76 |
| docs v1.20.2 + S4-2 | `896dde9` + `7698949` | I65–I67, I68 (enfant), I76 |
| docs v1.20.3–4 + S4-3 | `e6dbebb` + `be7168a` | I63, I64, I66 (`HALT`), I68–I73, I75, I76 |
| S4-4 | `1160842` | I74 |
Statuts : S4-0..S4-4 **LIVRÉS** ; S4-5 (webhook), S4-6 (journal par requête), S4-7 (durcissement
de l'égression + e-mail), S4-8 (gating par item, optionnelle) **PROPOSÉS** (contrat à figer dans
une version ultérieure, sur décision utilisateur) ; S3-2..S3-4 **EN PAUSE** (gel v1.17.1 en attente
de `burp doctor --item-shape`).

**B. Dérive S4-3/S4-4 acceptée comme contrat** (vérifiée dans le code et les docs)
1. **`runner.json` + `memory_halt`** (§S4.4.7 *(v1.20.5)*, hyp. 173) : schéma STRICT à clés
   exactes (`runner/state.py: parse_runner_state`) ; `memory_halt: bool` ; affiché par `runner
   status` (clé JSON `memory_halt`, ligne « HALTED IN MEMORY »).
2. **argv[0] épinglé** (§S4.4.7 *(v1.20.5)*, I68 (d'), hyp. 174) : `check_child_argv` —
   11 éléments exacts, `argv[0] == sys.executable`.
3. **Réflexion entièrement interdite** dans `runner/**` et `cli.cmd_runner_*`/`cli._runner_*`
   (I68 (c'), hyp. 175) : zéro appel `getattr`/`setattr`/`hasattr`/`delattr` ; `inspect`,
   `operator`, `ctypes`, `importlib`, `__dict__`, `__getattribute__` interdits.
4. **Écrivains épinglés** (I68 (e)–(f), hyp. 176) : ensemble EXACT incluant `state.state_lock` ;
   aucune écriture via alias d'import ou méthode liée.
5. **Événement d'isolation** (§S4.4.7 *(v1.20.5)*, hyp. 177) : `target_suspended` `warn`,
   `detail` « <campaign|window> unreadable this tick (not suspended; <Type>) », une fois par
   épisode, aucune suspension persistée.
6. **S4-4 tel que livré** (§S4.4.11 *(v1.20.5)*, I74 *(v1.20.5)*, §S4.8) : unit identique au
   bloc §S4.4.11 (ExecStart compris) + commentaires d'en-tête ; runbook
   `packaging/systemd/README.md` ; `README.md` (« Continuous run (VPS) ») et `SHAKEDOWN.md` y
   renvoient ; test `tests/test_systemd_unit.py` ; commit `build(systemd): …` au lieu de
   `docs(deploy): …`.

**C. Corrections S4-4 issues de la revue** (contrat du runbook, §S4.4.11 *(v1.20.5)* points 1–8,
hyp. 178–182) : installation `UV_PYTHON_DOWNLOADS=never uv sync --frozen --no-dev [--extra hf]
--python /usr/bin/python3` ; `systemctl kill -s SIGKILL` redémarré ⇒ kill-switch d'abord (le
redémarrage sort en 14) ; 13 redémarré, hors `RestartPreventExitStatus` par choix ;
`StateDirectoryMode=0750` optionnel ; `runner.env` en `KEY='value'` un par ligne sans
commentaire de fin ; aucun `.env` dans `WorkingDirectory` ; Docker sans politique de redémarrage,
fichier d'env séparé non quoté et config dédiée ; `--kill-whom` ≥ systemd 252 (`--kill-who` sur
22.04).

**D. Suivis S4 OUVERTS (non bloquants ; à solder dans l'unité indiquée ou par une nouvelle
version du PLAN)**
1. **Outils Go de recon sous l'unit** — **SOLDÉ (shakedown, 2026-12-01)** *(v1.21)* :
   `AF_NETLINK` n'est **PAS** requis — la chaîne de recon Go (`httpx`/`katana`) tourne sous
   `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` de l'unit durcie (vérifié par le shakedown
   VPS réel). L'unit livrée (`packaging/systemd/bughunter-runner.service`) reste INCHANGÉE ; aucun
   drop-in `AF_NETLINK`. *(Texte d'origine, historique : `RestrictAddressFamilies=AF_INET
   AF_INET6 AF_UNIX` exclut `AF_NETLINK` ; l'effet sur les binaires Go (résolution/énumération
   d'interfaces) n'était PAS vérifié ; le shakedown devait lancer UNE recon réelle sous l'unit
   et consigner le résultat ; en cas d'échec, `AF_NETLINK` par drop-in documenté, décision avec
   S4-7.)*
2. **Limites de la garde AST I68** — elle ne résiste pas à une obfuscation DÉLIBÉRÉE (elle vise
   les régressions accidentelles, la revue reste la défense) ; elle ne suit pas les aides
   appelées HORS de `runner/**` (p. ex. constructeurs `CampaignStore(...)`/`Memory(...)` qui ne
   font que créer des dossiers — `read_view` n'ouvre le store qu'après `S_ISREG`, I73).
3. **Écrivain épinglé appelé avec un chemin dérivé d'une cible** — les écrivains de
   `runner/state.py`/`events.py` prennent une racine d'état ; appelés par erreur avec
   `state/<t>` ils créeraient un fichier `.runner/*` parasite sous `state/<t>/` (noms fixes :
   jamais de réécriture d'un fichier de campagne). Suivi : test de câblage (seul `state_root`
   passé) ou assertion de racine.
4. **Portée de I74** — vérifie les VERBES `runner|campaign` documentés, pas leurs OPTIONS
   (`--kill-whom`, `--only`, `--extend N`…) ; la détection « aucun `systemctl` exécuté » ne voit
   pas une chaîne construite par concaténation (`"system" + "ctl"`). Suivi : valider les options
   documentées contre le parseur ; évaluer statiquement les concaténations de constantes.
5. **Runbook** — ajouter `StateDirectoryMode=0750` (optionnel) et la note `--kill-whom` (systemd
   ≥ 252) / `--kill-who` (22.04) (§S4.4.11 *(v1.20.5)* points 4 et 8) ; documentation seule.
6. **Dossier parasite** — `/home/bughunter/scratchpad/` (non suivi, hors dépôt) a été laissé par
   un passage de relecteur : ni contrat ni livrable ; à supprimer par l'utilisateur (ne jamais
   le commiter).
7. *(v1.22.3, résiduel ACCEPTÉ, S4-6)* **N1 — jetons découpés par sous-délimiteurs** : hors
   position de mot de capacité, un jeton dont chaque morceau fait < 24 car. (base64) et < 16 car.
   (casse mixte) reste clair dans `requests/*`. Raison du relecteur : journal LOCAL (0700, umask
   0077), jamais notifié, jamais relu vers un LLM ; une règle d'entropie globale masquerait des
   slugs/identifiants légitimes. À réévaluer si le journal devait un jour être exporté.
8. *(v1.22.3, résiduel ACCEPTÉ, S4-6)* **N3 — paramètres de chemin doublement encodés**
   (`%253B`) : non coupés (seuls `;`/`%3B`). Même raison ; double décodage serveur rare.
9. *(v1.22.4, RÈGLE D'ARRÊT, S4-6)* **Formes d'URL futures** : toute forme non captée par la
   règle §S4.16.13.E est un résiduel ACCEPTÉ ajouté ici (journal local 0700, jamais notifié ni
   relu par un LLM), sauf route de framework courante portant un jeton d'identification ou de
   capacité (nouvelle version de la règle, canari + mutant).
10. *(v1.22.5, lacunes de TEST, S4-6 — aucun changement de contrat)* **F7** : la forme compacte
    de `_capability` doit retirer `~`, `+`, `/`, `-`, `:` — ajouter la ligne `/pass-word/<UUID>` ⇒
    `/pass-word/[REDACTED]` (mutant : `_NON_ALNUM` réduit ⇒ rouge) ; **F8** : la forme compacte
    doit être décodée-pourcent — ajouter `/r%65setlink/<UUID>` ⇒ `/r%65setlink/[REDACTED]`
    (mutant : `unquote` retiré de la forme compacte ⇒ rouge). À ajouter par l'ingénieur à
    `tests/test_request_journal.py` avec la prochaine unité qui touche ce fichier, ou seuls.
11. *(v1.22.5, résiduels ACCEPTÉS — classés NON qualifiants par la 4e revue S4-6, règle
    d'arrêt)* formes encore journalisées en clair, avec leur correctif possible et son coût :
    - Nextcloud/ownCloud `/index.php/s/<jeton 15 car.>` et `/s/<jeton>` (vérifié en clair ; le PLUS fort :
      correctif = mot `s` en morceau EXACT ; coût : `/s/…` est aussi une route générique, p. ex.
      `/s/files/…` de CDN, qui serait masquée en chaîne) ;
    - `/sharing/<UUID>` (vérifié sur `e9aecda` : journalisée en clair — `sharing` ne contient
      PAS la sous-chaîne `share` ; correctif : mot `sharing`) ;
    - `/signin/<UUID>`, `/sign-in/<UUID>` (vérifié en clair ; correctif : mot `signin` en
      sous-chaîne — couvre les deux formes après compaction) ;
    - `/unsub|optout|opt-out|preferences/<UUID>` et Listmonk `/subscription/<campagne>/<abonné>`
      (correctif : mots `unsub`, `optout`, `preferences`, `subscription`) ;
    - Seafile `/f/<20 hex>/` (correctif : mot `f` exact, même coût que `s`) ;
    - UUID après des mots génériques `accept`, `download`, `public`, `claim`, `approve`,
      `register`, `signup`, `ical` (correctif : ajouter ces mots ; coût : perte de lisibilité
      IDOR sur des routes d'objets ordinaires, p. ex. `/download/<uuid>` d'une ressource).
    Raison commune : journal LOCAL (`requests/` 0700, `UMask=0077`), jamais notifié, jamais relu
    vers un LLM (I78) ; arbitrage sécurité/lisibilité d'audit laissé à une décision explicite.
12. *(v1.22.5, note de mutation)* Le mutant de `_path` qui retire `and not _only_capability(head)`
    du calcul de `by_position` est **ÉQUIVALENT** (prouvé) : une tête uniquement faite de mots de
    capacité est elle-même porteuse (morceau exact), donc `previous = "[REDACTED]"` ou `previous =
    head` donnent le même `after` au segment suivant, et le segment courant n'est pas masqué dans
    les deux cas ⇒ sortie identique pour toute URL ; il est exclu du score de mutation.
13. *(v1.22.6, résiduel ACCEPTÉ, S4-5/S4-7a)* **Envoi de notification ralenti en phase
    d'en-têtes** : délais httpx/smtplib par opération ; un envoi peut dépasser la somme des
    délais. Endpoint choisi par l'opérateur (TLS), enfants autonomes pour kill/stop, heartbeat
    `stale` visible, SIGKILL du cgroup à l'arrêt (§S4.16.15.D).
14. *(v1.22.7, résiduel ACCEPTÉ, S4-5)* **Nom d'hôte de webhook résolvant dans une cible** : non
    détecté à la configuration (aucun DNS dans `_runner_check_endpoints`) ; Teredo idem. Endpoint
    de l'opérateur ; une résolution ne verrait que les actifs `IP`/`CIDR` et donnerait de faux
    positifs sur CDN partagés ; S4-7b couvre l'interne (§S4.16.15.E.1).
15. *(v1.22.8, résiduel ACCEPTÉ, S4-5)* **Kill posé pendant une notification d'un tick normal** :
    les lancements déjà planifiés ont lieu ; chaque enfant sort en 14 à son pré-vol (kill contrôlé
    avant toute écriture et toute égression) ; le runner s'arrête au tick suivant (§S4.16.17.B.3).
16. *(v1.22.9, résiduel ACCEPTÉ, S4-7b)* **NAT64 local / 6to4 hors `INTERNAL_RANGES`** :
    `64:ff9b:1::/48` et `2002::/16` peuvent embarquer une IPv4 interne ; absents d'un VPS
    standard ; le guard reste primaire. (`quit()` SMTP après expiration : couvert par D.13.)
17. *(v1.22.14, résiduel ACCEPTÉ, S4-8)* **`checkpoint_pending` non notifié pour une cible
    `per_gate` non lançable** : avec du travail hors des pendings, la notification vient de la
    sortie 10 d'un lancement ; une cible bloquée (fenêtre, suspension, kill, budget, marge) ne
    notifie pas un checkpoint ouvert en attended ; `runner review` le liste (§S4.16.5 *(v1.22.14)*).
18. *(v1.23, test, non bloquant)* **Référence morte** : `tests/test_hourly_cap.py:595-596` lie
    `stub.validate_ready` à `engine_mod._Engine.validate_ready` (retiré par S4-8) dans une lambda
    jamais appelée ⇒ inoffensif ; nettoyage = exception nominative dans une future unité.
19. *(v1.23.1, opérations — LIVRÉ)* **Installation reproductible des outils de recon** : main
    `f556cf3` → `96eea8d` — `6124bba` `chore(gitignore)` (`/katana/`, `/subfinder/`, `/httpx/`,
    `/nuclei/`, `/gau/` ancrés à la racine ; le dossier non suivi `katana/` ne réapparaît plus dans
    `git status`) ; `96eea8d` `build(scripts)` : `scripts/install-recon-tools.sh`,
    `tests/test_recon_install_script.py` (38 tests, anti-dérive script ↔ `Dockerfile` ↔ README ↔
    runbook), `SHAKEDOWN.md` (section d'installation, configuration nuclei — modèles et
    vérification de mise à jour — avec contrôles qui PEUVENT échouer, acceptation de la tranche 2),
    renvoi au runbook §2.4 ; gate 5796 passed, 1 skipped ; revue : unité 1 PASS, unité 2 BLOCK (B1
    contrôle de doc qui ne pouvait pas échouer, B2 test faible) puis PASS, R1 (clé YAML en double
    désactivant silencieusement la config nuclei ⇒ ajout idempotent + contrôle du nombre de clés,
    appliqué par l'orchestrateur). **Décisions utilisateur** : Go épinglé par l'archive officielle +
    SHA256 (`go1.27.4`) ; minimum 1.26 (les `go.mod` des cinq outils épinglés exigent `go 1.26` et le
    script pose `GOTOOLCHAIN=local`) ; `GOSUMDB` doit valoir `sum.golang.org` ; modèles nuclei
    épinglés `v10.5.3` @ `06e2a782a9a17331248f1d5b970e155b825213df` (étiquette légère) ; JAMAIS
    `nuclei -update-templates`. `src/` inchangé.
20. **SOLDÉ (v1.23.2, `0043b5b`)** — *(v1.23.1, opérations — étapes MANUELLES restantes)* `NUCLEI_TEMPLATES_DIR` dans `runner.env` et
    `disable-update-check` dans la config nuclei de l'utilisateur du service ne sont pas
    automatisés ; une unité future pourrait passer `-ud <dir>` / `-duc` depuis l'enveloppe nuclei
    (`tools/recon/external.py`) et supprimer l'étape manuelle.
21. **SOLDÉ (v1.23.2, `7b7f9cb`)** — *(v1.23.1, DÉFAUT OUVERT — à corriger dans une unité séparée)* `Dockerfile:13`
    `golang:1.23-bookworm` : l'image officielle pose `GOTOOLCHAIN=local`, elle ne peut donc pas
    construire des outils qui exigent Go 1.26 ⇒ la construction Docker échoue très probablement
    (option Docker documentée seulement, Docker absent du VPS). Correctif : passer à une image
    Go ≥ 1.26 en gardant les épinglages des outils (et l'anti-dérive de
    `tests/test_recon_install_script.py`).
22. *(v1.23.1, lacunes de test non bloquantes)* contrôle de version `installed_at_pin` (mutants
    n17/n18) et refus de `GOFLAGS` contenant `-insecure` (n12) non exercés par les tests ;
    `shellcheck` non exécuté sur le script.
23. *(v1.23.2, opérations — LIVRÉ)* main `a6e3161` → `0043b5b`, gate 5850 passed, 1 skipped :
    - `7b7f9cb` `fix(docker)` : `Dockerfile` `FROM golang:1.27.4-bookworm AS gotools` (= `GO_VERSION`
      du script, ≥ `GO_MIN`) ; anti-dérive étendu (Go du `Dockerfile` == `GO_VERSION` et ≥ `GO_MIN` ;
      exactement UN étage `golang` ; étiquettes flottantes refusées) ; relecteur PASS ⇒ **D.21
      SOLDÉ** (la construction Docker elle-même n'a pas été exécutée : pas de Docker sur l'hôte —
      suivi D.24(d)).
    - `0043b5b` `fix(recon)` : nuclei lancé TOUJOURS avec `-duc -ni -ept whois -ud <dir>` (épinglés
      juste après `argv[0]`) ; dossier des modèles = `NUCLEI_TEMPLATES_DIR`, sinon
      `/opt/nuclei-templates`, REFUSÉ s'il est relatif, non normalisé, absent, lien symbolique ou
      non-dossier ⇒ étape sautée, nuclei non lancé ; lancement ISOLÉ : environnement en liste
      blanche (`PATH`, `LANG`, `LC_*`, `TZ`, `SSL_CERT_FILE`, `SSL_CERT_DIR`) + `HOME` /
      `XDG_CONFIG_HOME` / `XDG_CACHE_HOME` dans un `tempfile.TemporaryDirectory` neuf (0700, retiré
      sur tout chemin) SANS `config.yaml` ; `.nuclei-ignore` du checkout copié dans
      `<home>/.config/nuclei` (absent/invalide ⇒ étape sautée ; le commit épinglé le fournit).
      **Dérive d'interface acceptée** : paramètre optionnel `env: Mapping[str, str] | None = None`
      sur `CommandRunner.run` (Protocol), `SubprocessRunner.run` et `_GuardedRunner.run` (transmis
      seulement s'il n'est pas `None` ; seul `run_nuclei` le passe). **Exceptions nominatives
      utilisées** : `tests/test_recon_external.py:39`, `:128`, `:131`. Nouveau
      `tests/test_recon_nuclei_offline.py` (47 cas). Revue : 1er passage BLOCK — B1 : un
      `config.yaml` de l'opérateur (`target:`), `ENABLE_CLOUD_UPLOAD`+PDCP ou `NUCLEI_CONFIG_DIR`
      contournaient le scope guard (reproduit avec le vrai nuclei sous `unshare -n` + `strace`) ;
      B2 : `.nuclei-ignore` jamais appliqué avec `-duc` ⇒ modèles fuzz/dos exécutés ; 2e passage PASS
      avec vérification sur le vrai nuclei (seule la cible in-scope touchée, liste d'exclusion
      appliquée, environnement = exactement la liste blanche, aucune config lue hors du `HOME`
      temporaire, exécution témoin prouvant que la détection de fuite fonctionne). **Décisions
      utilisateur** : `-ni` toujours ; étape sautée si le dossier des modèles est absent ; commits
      sur `main`. ⇒ **D.20 SOLDÉ** ; mise à jour non contrôlée des modèles SOLDÉE.
24. *(v1.23.2, suivis / résiduels OUVERTS)* :
    (a) **httpx, subfinder, katana** héritent encore de l'environnement du service et fusionnent
    leur propre config goflags `$HOME/.config/<outil>/config.yaml` — MÊME classe de contournement
    du scope guard que B1 (et origine du dossier `katana/` apparu à la racine du dépôt) ⇒
    **unité suivante recommandée** : même isolation que nuclei (liste blanche d'environnement,
    `HOME` temporaire sans config) ; *(v1.24)* étendu à gau ; contrat **FIGÉ v1.24.1 en §S4.17**
    (décisions §S4.17.9) ; **SOLDÉ (v1.24.4, `67c75bf`, §S4.17.10)** ;
    (b) nuclei résout encore les noms in-scope par ses résolveurs DNS publics par défaut
    (`dnsclientpool/clientpool.go:91`) et fait une sonde de route UDP vers
    `[2001:4860:4860::8888]:53` (aucun paquet envoyé) — résiduel accepté (résolution de noms déjà
    in-scope ; le drop-in d'égression S4-7b reste applicable) ;
    (c) nuclei écrit `/tmp/nuclei*`, `/tmp/nuclei-tmp-*` (auto-nettoyés) et un `/tmp/openssl.cnf`
    fixe laissé en place — contenu par `PrivateTmp=yes` de l'unit ; **SOLDÉ (v1.24.4,
    `67c75bf`)** : `TMPDIR=<home privé>` (§S4.17.0 F8), `/tmp` inchangé vérifié sur le vrai
    binaire, y compris après un kill sur timeout ;
    (d) la construction Docker de `golang:1.27.4-bookworm` n'a pas été exécutée ici (pas de
    Docker sur l'hôte) — à vérifier au premier usage de l'option Docker ;
    *(v1.24.4)* (b) s'étend à httpx et katana (fastdialer, §S4.17.0 F7), résiduel inchangé ;
    (e) **OUVERT** — crawl katana restreint au PRÉFIXE de chemin d'un actif URL (`-cs
    ^<préfixe échappé>`) : katana crawle tout l'hôte d'un actif `https://h/app/`, seule la sortie
    est re-filtrée ; (f) **OUVERT** — résolution des redirections côté bughunter (Location
    contrôlée par le guard puis semée dans katana) pour récupérer la couverture perdue par `-dr`.
25. *(v1.25.1, suivis OUVERTS avec S4-9, §S4.18.8)* : (a) ancien sens « kill du solver » (`bench`/solver
    XBOW, `burp doctor`, tokenizer hors kill-switch) — Q10, décidé : suivi ; (b) `TokenMeter` sans réservation
    write-ahead (appel perdu sur SIGKILL, dépassement `max_concurrent × réserve`) ; (c)
    `load_model_card` ignore les clés inconnues ; (d) tokenizer de `cap_summary` hors arrêt LLM ;
    *(v1.25.3)* (e) **`capstore.locked`** : fichier de verrou supprimé pendant qu'il est tenu ⇒ deux
    détenteurs, une réservation perdue (reproduit, sonde a3) ; antérieur à S4-9a, commun à
    `HourlyCap`/`TokenMeter`/`CostMeter` ; remède : comparer `fstat(fd)` et `stat(chemin)` après
    `flock`, réessayer — unité séparée ; (f) mêmes contrôles `lstat` réguliers pour `reqcap`/`meter.json`.

**Débloqués** : rien n'est en attente d'implémentation dans la première tranche. Prochaines
étapes possibles (décision utilisateur) : gel S4-5..S4-7 (tranche 2), shakedown VPS (suivi D.1),
ou reprise de S3 à la réception de la sortie `--item-shape`. *(v1.21)* Shakedown VPS FAIT (D.1
SOLDÉ) ; tranche 2 PROPOSÉE en §S4.16 (v1.21), puis FIGÉE v1.22 (décisions §S4.16.11) :
prochaine étape = commit `docs(plan)` v1.22 SEUL, puis S4-6.

### S4.16 Tranche 2 (S4-5..S4-8) — FIGÉ v1.22 (2026-12-01), LIVRÉE v1.23 (clôture §S4.16.21)

> **Statut : FIGÉ v1.22 (2026-12-01)** — proposé en v1.21, figé sur les décisions utilisateur et
> les décisions par défaut de l'orchestrateur (§S4.16.11). Aucun code ; non commencé. Base main
> `d23b13f` (première tranche LIVRÉE, validée par un shakedown VPS réel ; gate 4550 tests verts).
> Noms, signatures, schémas, clés et bornes de config, CLI, codes de sortie, ensembles
> d'écrivains et invariants de §S4.16.2–§S4.16.9 sont le CONTRAT : toute dérive se corrige ICI
> d'abord (nouvelle version du PLAN). Objectif utilisateur : **observabilité + notifications +
> égression durcie + suspension par gate, sans relâcher AUCUNE sûreté**. Non-négociables :
> aucune auto-approbation ; zéro soumission ; zéro requête hors scope ; notifications et journaux
> ne divulguent JAMAIS ni donnée cible vers un canal sortant, ni contenu de finding, ni secret ;
> scope guard AVANT chaque requête — l'égression durcie s'AJOUTE, ne le remplace ni ne l'affaiblit
> jamais ; tests hermétiques (webhook, SMTP, DNS et égression simulés). Ordre FIGÉ : docs v1.22 →
> S4-6 → S4-5 → S4-7a → S4-7b → S4-8. Hyp. 183–208 (§13).

#### S4.16.0 Faits vérifiés sur le code (main `d23b13f`)
**G. Émission HTTP cible et lancements recon (où journaliser)**
- **G1** `tools/http.py:76` est le SEUL appel de production à `check_url` (grep `src/`) ;
  `check_redirect` n'a AUCUN appelant de production. Ordre actuel : décision `:76` → arrêt levé
  AVANT le compteur `:78-79` → `ScopeViolation` `:80` → `identify` `:81` → `self._sent += 1` `:84`
  → transport `:86-88`. ⇒ point d'insertion UNIQUE d'un journal par requête : entre `:81` et `:84`.
- **G2** `tools/http.py:54` : client par défaut `httpx.Client(follow_redirects=False, timeout=…)`,
  `trust_env` laissé par défaut (variables proxy honorées) ; constructions : `cli.py:315`,
  `mcp/runtime.py:78`, `eval/xbow_solver.py:141`.
- **G3** `security/scope_guard.py:79-85` `Decision(allow, reason, detail)` : `reason` est un
  littéral FERMÉ (`DecisionReason`, `:51-65`) ; `detail` porte l'URL BRUTE (`:314` « no asset
  covers {url} », `:316` « excluded: {url} ») ou l'hôte (`:267`) ⇒ `detail` n'est JAMAIS
  journalisable ; seule `reason` l'est.
- **G4** `tools/safety.py:129-164` `safe_observation_url` : retire userinfo et fragment, remplace
  TOUTES les valeurs de query par `[REDACTED]` (clé invalide ⇒ `redacted_key`), segments de chemin
  secrets (après `token|secret|password|session|code|callback…`), segments > 48 car. hors UUID et
  JWT ⇒ `[REDACTED]` ; non parsable ⇒ `[REDACTED URL]`. AUCUNE borne de longueur.
- **G5** `orchestrator/recon_pipeline.py:96-101` : `check_launch` avant chaque outil, refus
  non-arrêt ⇒ `CommandResult(returncode=126, stderr="refused [<raison>]")` ; `:102-113` imputation
  horaire après l'outil ⇒ point d'insertion UNIQUE d'un journal de lancement.
- **G6** `memory/durable.py:158` `append_jsonl(path, record, *, repair)` (fsync + réparation de
  queue) ; `runner/events.py:212-243` `EventLog` (rotation par taille `.1…keep`) : modèle réutilisé.
- **G7** L'enfant non surveillé charge la config runner (`cli.py:1911`) et construit
  `config.unattended_halts` (`cli.py:1926`) AVANT tout verrou ; l'étape 3 (pending ⇒ 10, rien
  écrit) et l'append `CardUse` se font sous le verrou de campagne (`_with_campaign_lock`,
  `cli.py:1991`).

**H. Notifications**
- **H1** `runner/notify.py:26-27` `PAYLOAD_KEYS` (11 clés FIXES) ; `:45-49` `build_notifier` =
  log seul ; `:72-79` `dispatch_safely` rend le NOM du type d'exception, jamais son message.
- **H2** `runner/config.py:60` `_CHANNELS = {"log"}` ; `:130` `_NOTIFY_KEYS = {"channels"}` ;
  `:131` `_LOGS_KEYS` ; règle des secrets §S4.4.9 : une clé dont une partie vaut
  `url|token|password|secret|key` hors `*_env` est refusée ⇒ l'URL d'un webhook ne peut venir QUE
  d'une variable d'environnement (`url_env`). Tests existants : `notify.channels: [webhook]` ⇒
  erreur dont le message contient « channels » (`tests/test_unattended_resume.py:493`) ;
  `notify.webhook_url_env` ⇒ « unknown key » (`:520`).
- **H3** `runner/supervisor.py:289-306` `_notify` est SYNCHRONE dans le tick ; réessais en mémoire
  (`retries`) ≤ `NOTIFY_MAX_RETRIES`, la charge utile entière renvoyée à l'UNIQUE notificateur ;
  `:467-477` `_shutdown` : SIGTERM aux enfants → persistance → notification →
  `_wait_children(stop_grace_s)` ⇒ tout temps de notification s'AJOUTE à l'arrêt (unit
  `TimeoutStopSec=300`, exemple `stop_grace_s: 240` : marge 60 s).
- **H4** `integrations/burp_mcp/transport_http.py:49-58` : modèle « client épinglé » — POST à
  EXACTEMENT l'URL, `follow_redirects=False`, `trust_env=False`, client injecté refusé s'il viole
  l'un des deux, cookies effacés à chaque envoi (`:114`), corps lu en flux sous plafond.

**I. Égression**
- **I1** Unit `packaging/systemd/bughunter-runner.service:52` `RestrictAddressFamilies=AF_INET
  AF_INET6 AF_UNIX` ; AUCUNE directive `IPAddress*` ; le runbook (`packaging/systemd/README.md:
  310-312`) renvoie le durcissement réseau à S4-7. **Shakedown 2026-12-01** : la recon Go
  (`httpx`/`katana`) tourne sous ces familles, `AF_NETLINK` non requis (§S4.15.D.1 SOLDÉ).
- **I2** `llm/provider.py:71-75` : client LLM sans `trust_env=False` ; endpoint = `card.endpoint`
  ⇒ l'adresse du LLM est STATIQUE, connue depuis la config runner (cartes / routage).
- **I3** Recon (B7) : les binaires Go résolvent et contactent eux-mêmes les hôtes découverts ; seul
  le noyau (cgroup du service) peut contraindre leur égression.

**J. Gating**
- **J1** `campaign/store.py:248-252` : un seul pending par campagne ; `campaign/engine.py:269`
  pending ⇒ retour immédiat ; `engine.py:451-473` `idle` ouvre `after_recon` PUIS `before_hunt`
  (sérialisés) puis le rapport ; `gate` = `open_checkpoint` + `finish(10)`.
- **J2** `campaign/model.py:375-428` `CampaignConfig` : `from_record` refuse toute clé absente de
  `cls().to_record()` (`:403-405`) ⇒ un champ OMIS de `to_record` à sa valeur par défaut doit être
  ajouté EXPLICITEMENT à l'ensemble des clés connues.
- **J3** `runner/views.py:77-79` `read_view` ne retient que le PREMIER pending ; `runner/plan.py:
  122` : `view.pending is not None` ⇒ non éligible ; `plan.py:23` `SUSPENSIONS = {"errors",
  "usage", "cap_state"}`, validé par `runner/state.py:124`.
- **J4** `cli.py:2468-2490` : `campaign review [ck]` (défaut : LE pending), `approve|reject <ck>`
  prennent un id ⇒ les décisions humaines sont DÉJÀ par checkpoint (et par item via `--only`).

**K. Journaux locaux existants** : `events.jsonl` porte `target` et `detail` (LOCAUX, jamais
notifiés — `runner/events.py:9-12`) ; stdout/stderr des enfants sont hérités ⇒ journald (§S4.4.7)
et les sorties `campaign` y nomment la cible. Le contrat figé distingue donc DÉJÀ journaux LOCAUX
(hôte du runner : `state/`, journald) et canaux SORTANTS (notifications : ids/compteurs seulement).

**L. Tests existants qu'une tranche 2 toucherait** : `tests/test_halt_killswitch.py:161-167`
épingle `dict(HALT_EXIT)` EXACT et `HALT_KINDS` ; `test_runner_parser_has_only_kill_and_unkill`
épingle l'ensemble des sous-commandes `runner` ; `tests/test_s4_golden.py:500-503` épingle la
table moteur (0/1/2/10/11/12/13/130 — un code AJOUTÉ ne la casse pas).

#### S4.16.1 Règles communes de la tranche 2 (non-négociables encodés)
1. **Scope guard d'abord, toujours** : l'ordre de `check_url` (§S4.4.4) est INCHANGÉ ; le journal
   ne décide rien ; l'égression durcie (S4-7b) est une couche noyau EN PLUS — aucun code ne
   saute, n'assouplit ni ne remplace un appel au guard (I59–I62 rejoués à chaque unité).
2. **Zéro serveur** : notifications = connexions SORTANTES ; aucun accusé de réception entrant,
   aucune approbation à distance, aucun socket d'écoute.
3. **Charge utile unique** : `PAYLOAD_KEYS` v1 INCHANGÉ pour TOUS les canaux (log, webhook,
   e-mail) ; aucun canal n'ajoute une clé ni un texte libre ; l'objet d'un e-mail n'est composé
   que de champs de la charge utile (`runner`, `event`, `severity`, `alias`).
4. **Les points de notification ne sont pas des cibles** : jamais via le guard, jamais comptés
   dans `reqcap` ; un endpoint de notification couvert par le scope d'une cible configurée ⇒
   refus au démarrage du runner (exit 2) : aucune donnée runner vers une cible, aucun trafic cible
   hors guard.
5. **Secrets par `*_env` seulement** : la valeur n'apparaît dans AUCUN message, événement,
   journal ou exception (le nom de la variable seulement) ; l'URL d'un webhook est un secret.
6. **Empreinte** : nouveaux fichiers sous `state/.runner/` SEULEMENT, créés par l'enfant non
   surveillé ou par `runner …` ; commandes attended octet pour octet identiques ; aucun golden
   régénéré (I76 rejoué et étendu).
7. **Jamais d'auto-approbation** : garde AST I68 INCHANGÉE (ensemble EXACT des écrivains de
   `runner/**` inchangé : aucune unité de la tranche 2 n'écrit de fichier depuis `runner/**`) ;
   zéro soumission ; aucun verbe `submit|send|upload|post|publish` (I73).
8. **Notifier ne bloque jamais un arrêt** (§S4.4.1 règle 5) et le temps de notification est BORNÉ
   par appel (`NOTIFY_SEND_BUDGET_S`).
9. **Journal par requête = AUDIT LOCAL** : jamais notifié, jamais écrit sur stderr/journald,
   jamais relu vers un contexte LLM.
10. **Tests hermétiques** : `httpx.MockTransport`, fabrique SMTP factice, résolveur DNS injecté,
    horloge injectée, fixture anti-socket sur chaque nouveau fichier ; aucun `systemctl`, aucune
    installation.

#### S4.16.2 S4-6 — journal structuré par requête (PREMIÈRE unité)
**Portée** : chaque requête cible présentée à `HttpClient.request` (autorisée, refusée ou
arrêtée) ET chaque lancement d'outil recon présenté à `_GuardedRunner.run` (B7/I3 : leur
égression n'est visible que là). Hors journal : `available(tool)` (recherche `PATH`), appels LLM
(comptés par le meter), tokenizer, notifications.
**Activation** *(décision par défaut, §S4.16.11 D6)* : processus NON SURVEILLÉS seulement
(`campaign resume --unattended`), toujours actif, NON désactivable (aucune clé `enabled`) ;
attended, MCP, bench : `guard.audit is None` ⇒ chemin de code identique, goldens intacts (E2).

```python
# security/audit.py — NOUVEAU, PUR : aucune E/S ; imports ⊆ {__future__, typing, .policy}
class RequestAudit(Protocol):
    def before_send(self, *, method: str, url: str, category: TestCategory,
                    mutating: bool) -> int: ...
        # ligne `request/send` DURABLE (fsync) AVANT le transport ; rend `seq` ;
        # échec d'écriture OU journal « cassé » ⇒ raise Halt("JOURNAL_UNAVAILABLE", …)
    def after_send(self, seq: int, *, status: int | None, error: str | None,
                   elapsed_ms: int) -> None: ...
        # ligne `request/done` ; ne lève JAMAIS ; échec ⇒ journal « cassé »
    def refused(self, *, method: str, url: str, category: TestCategory, mutating: bool,
                reason: str, halt: bool) -> None: ...
        # ligne `request/refused` (halt False) ou `request/halted` (halt True) ; ne lève JAMAIS
        # (un refus/arrêt n'est ni bloqué ni transformé) ; échec ⇒ « cassé » ; reason =
        # Decision.reason (typé str : audit.py n'importe pas scope_guard — aucun cycle)
    def before_launch(self, *, tool: str) -> int: ...          # `launch/start`, comme before_send
        # (v1.22.1) `tool` = argv[0] BRUT (jamais un argument ni le stdin ; "" si argv vide) :
        # l'appelant (orchestrator/) n'importe pas tools.requestlog (I78) — le JOURNAL applique
        # safe_tool ; même sémantique pour launch_refused
    def after_launch(self, seq: int, *, returncode: int | None, error: str | None,
                     elapsed_ms: int, charged: int) -> None: ...   # `launch/done`, comme after_send
    def launch_refused(self, *, tool: str, reason: str, halt: bool) -> None: ...
        # `launch/refused` | `launch/halted`, comme refused

# security/scope_guard.py — ajout FINAL au constructeur (défaut = comportement actuel)
class ScopeGuard:
    def __init__(self, assets, policy, clock=None, limiter=None, callback_allowlist=None,
                 *, halts: HaltSource | None = None, audit: RequestAudit | None = None) -> None: ...
    # attribut public `audit` (posable après construction) ; None ⇒ aucun journal ; AUCUNE
    # méthode du guard ne l'appelle (seuls HttpClient.request et _GuardedRunner.run le font)

# security/halt.py — ajouts EN FIN (HaltKind, HALT_KINDS, HALT_EXIT ; exception nominative §S4.16.8)
HaltKind = Literal["KILL_SWITCH", "STOP_REQUESTED", "RATE_CAP", "TOKEN_BUDGET",
                   "OUTSIDE_WINDOW", "JOURNAL_UNAVAILABLE"]
HALT_EXIT["JOURNAL_UNAVAILABLE"] == 18
# campaign/engine.py : EXIT_JOURNAL = 18 (dans __all__) ; `paused`, `last_exit = 18`, aucune
# tentative perdue (même chemin `except Halt` que 14–17)
# runner/plan.py : EXIT_JOURNAL = 18 ; Suspension = Literal["errors", "usage", "cap_state", "journal"]
# security/__init__.py : réexporte RequestAudit

# tools/requestlog.py — NOUVEAU ; SEUL écrivain de <state_root>/.runner/requests/
REQUESTS_DIRNAME = "requests"; REQUEST_LOG_VERSION = 1; REQUEST_URL_MAX_CHARS = 512
TRUNCATED_SUFFIX = "...[TRUNCATED]"; REQUEST_LAST_MAX = 1000   # (v1.22.1) suffixe ASCII
def request_log_path(state_root: Path, safe_target: str) -> Path: ...
    # PUR : state_root / RUNNER_DIRNAME / REQUESTS_DIRNAME / f"{safe_target}.jsonl" ; SEULE
    # fonction de requestlog qui nomme RUNNER_DIRNAME (elle n'écrit rien : règle AST I63 intacte)
def scrub_request_url(url: str) -> str: ...
    # (v1.22.1) s = tools.safety.safe_observation_url(url).encode("ascii", "backslashreplace")
    # .decode("ascii") (TOUJOURS ASCII : surrogate isolé, C1, IDN ⇒ échappements \xNN/\uNNNN) ;
    # (v1.22.2, remplacé v1.22.3 puis v1.22.4) PUIS le scrubbing SUPPLÉMENTAIRE propre au
    # journal (règle EXACTE §S4.16.13.E : paramètres de chemin `;…`, jetons après un mot de
    # capacité — accolé ou non — en chaîne, `nom=` de chemin, segments/étiquettes/clés
    # « secrets », clés de query hors motif court) ;
    # len(s) ≤ 512 ⇒ s ; sinon s[:512 - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX (EXACTEMENT 512)
def safe_status(status: int) -> int | None: ...     # (v1.22.1) int non bool 100..599 ⇒ lui-même, sinon None
def safe_error(name: str) -> str: ...               # (v1.22.1) fullmatch `[A-Za-z_][A-Za-z0-9_]{0,63}`
                                                    # (ASCII) ⇒ lui-même, sinon "Exception"
def safe_method(method: str) -> str: ...      # `[A-Z]{1,16}` (après upper()) sinon "OTHER"
def safe_tool(argv0: str) -> str: ...         # basename si `[A-Za-z0-9._-]{1,32}` sinon "other"
def validate_request_record(record: Mapping[str, Any]) -> None: ...   # ValueError (schéma EXACT)
def read_request_log(path: Path) -> list[dict[str, Any]]: ...
    # lecture seule du fichier VIVANT (`durable.read_jsonl` : ligne déchirée ignorée) ; absent ⇒ []
class RequestJournal:                          # implémente RequestAudit
    def __init__(self, path: Path, *, session: str, campaign_id: str, max_bytes: int,
                 keep: int, clock: Callable[[], float] = time.time) -> None: ...   # AUCUNE E/S
    def open(self, run_ids: Sequence[str]) -> None: ...
        # path.parent.mkdir(mode=0o700, parents=True, exist_ok=True) puis ligne `session` ;
        # OSError/ValueError ⇒ raise Halt("JOURNAL_UNAVAILABLE", "request journal unwritable
        # (<NomDeType>)") ; jamais le chemin dans le détail
    # méthodes privées : _append(record) (valide, rote si besoin, append_jsonl(repair=True)),
    # _rotate() (`.i` → `.i+1`, vivant → `.1`, comme EventLog) ; attribut _broken: str | None
```
**Écrivains épinglés (AST, I79)** : dans `tools/requestlog.py`, l'ensemble EXACT des fonctions
qui écrivent = `{RequestJournal.open, RequestJournal._append, RequestJournal._rotate}` ; aucune ne
nomme `RUNNER_DIRNAME`, `".runner"`, `KILL_FILENAME` (règle I63 `test_ast_only_runner_kill_
creates_and_only_runner_unkill_removes` inchangée) ; aucun autre module de `src/` n'écrit sous
`requests/`.

**Ordre FIGÉ dans `HttpClient.request`** (`audit = self._guard.audit`) : (1) `decision =
check_url(…)` (INCHANGÉ) ; (2) refus ⇒ si `audit` : `audit.refused(method=…, url=…, category=…,
mutating=…, reason=decision.reason, halt=self._guard.is_halt(decision))` ; puis `Halt`/
`ScopeViolation` EXACTEMENT comme aujourd'hui ; (3) `identify` ; (4) si `audit` : `seq =
audit.before_send(…)` (`Halt` possible : rien envoyé, `sent_count` inchangé) ; (5) `self._sent
+= 1` ; (6) transport + construction de `HttpResponse` ; (7) si `audit` : `after_send(seq,
status=resp.status_code, error=None, elapsed_ms=…)` ; si (6) lève une `BaseException` :
`after_send(seq, status=None, error=type(exc).__name__, elapsed_ms=…)` puis l'exception d'ORIGINE
relevée. `audit is None` ⇒ le code exécuté est celui d'aujourd'hui. Le compteur horaire consommé
en (1) n'est pas rendu si (4) arrête (conservateur). *(v1.22.1, tel qu'implémenté)* L'appel
transport reste EN LIGNE dans `HttpClient.request` (`tests/test_http_sent_count.py::
test_only_http_client_request_calls_the_transport` interdit une aide) : (6) = un bloc `try`
couvrant transport ET construction de `HttpResponse`, `except BaseException` ⇒ `after_send(seq,
status=None, error=type(exc).__name__, …)` puis `raise` (MÊME exception) ; (7) sur le chemin
nominal, APRÈS le bloc ; `started = time.monotonic()` est pris APRÈS le retour de `before_send`
(le fsync n'entre ni dans `elapsed_ms` du journal ni dans `HttpResponse.elapsed_ms`) ;
`elapsed_ms` borné ≥ 0. `HttpClient` passe le code et le nom de type BRUTS : la normalisation
est celle du journal (ci-dessous).
**Ordre FIGÉ dans `_GuardedRunner.run`** : `check_launch` ; refus ⇒ `audit.launch_refused(tool=
argv[0], reason=…, halt=…)` *(v1.22.1 : argv[0] BRUT via `recon_pipeline._tool_name` — `""` si
argv vide —, `safe_tool` appliqué par le journal)* puis `Halt`/126 comme aujourd'hui ; `seq =
audit.before_launch(tool=…)` ; outil ; imputation horaire ; `after_launch(seq, returncode=…|
None, error=…|None, elapsed_ms=…, charged=…)` appelé dans TOUS les cas (bloc `finally`), APRÈS la
tentative d'imputation : `charged` = la valeur passée à `hourly.charge` (0 si l'imputation a
échoué ou sans plafond) ; `error` = nom de type de l'exception de l'outil, sinon `None` ;
l'exception d'origine de l'outil, ou à défaut le `Halt(RATE_CAP)` d'une imputation en échec,
remonte inchangée (hyp. 144).

**Schéma v1 — clés EXACTES par `(kind, phase)`** (`<state_root>/.runner/requests/<safe_target>
.jsonl`, `safe_target = config.safe_target_name(t)`) :
| `kind` / `phase` | Clés exactes |
|---|---|
| `session` (pas de `phase`) | `v, kind, ts, session, campaign_id, pid, run_ids` |
| `request` / `send`, `refused`, `halted` | `v, kind, phase, ts, session, campaign_id, seq, method, url, category, mutating, reason` |
| `request` / `done` | `v, kind, phase, ts, session, campaign_id, seq, elapsed_ms` + EXACTEMENT un de `status`, `error` |
| `launch` / `start`, `refused`, `halted` | `v, kind, phase, ts, session, campaign_id, seq, tool, category, reason` |
| `launch` / `done` | `v, kind, phase, ts, session, campaign_id, seq, elapsed_ms, charged` + EXACTEMENT un de `returncode`, `error` |

Types et valeurs : `v == 1` ; `ts` nombre fini (horloge injectée) ; `session` = `uuid4().hex`
(32 hex, un par processus enfant) ; `campaign_id` str ; `pid` int > 0 ; `run_ids` = liste des
`run_id` des loggers de trajectoires de la session (str, ordre des loggers) ; `seq` int ≥ 1,
UN compteur par session (requêtes et lancements confondus), +1 à chaque `send`/`start`/`refused`/
`halted` ; `done` reprend le `seq` de son `send`/`start` ; `method` = `safe_method` ; `url` =
`scrub_request_url` (schéma, hôte, port, chemin scrubbé, CLÉS de query à valeurs `[REDACTED]`,
D6) ; `category` ∈ `TestCategory` ; `mutating` bool ; `reason` ∈ `DecisionReason` (`"ALLOW"`
pour `send`/`start`) ; `status` = `safe_status(code)` : int 100..599 ou `null` *(v1.22.1 :
réponse reçue à code hors 100..599, valeur non journalisée)* ; `error` = `safe_error(type(exc).
__name__)` (`[A-Za-z_][A-Za-z0-9_]{0,63}` ASCII, sinon `"Exception"`) ; `url` ASCII ≤ 512
*(v1.22.1)* ; `elapsed_ms` int ≥ 0 (horloge monotone) ; `tool` = `safe_tool` ;
`returncode` int ; `charged` int ≥ 0 ; `category` d'un lancement = `"ACTIVE_SCANNING"`.
**Jamais** : en-tête (requête ou réponse, `identify` compris), corps, cookie, `Location`,
`Decision.detail`, `Halt.detail`, message d'exception, argument ou stdin d'outil.
**Normalisation des valeurs contrôlées par la cible** *(v1.22.1, §S4.16.12.C)* : une valeur que
la cible (ou un modèle qu'elle influence) contrôle ne peut JAMAIS faire échouer l'écriture d'une
ligne, donc jamais provoquer un 18 ni une suspension `journal`. `RequestJournal` normalise AVANT
`validate_request_record` : `url` ⇒ `scrub_request_url` (ASCII, ≤ 512) dans `before_send` et
`refused` ; `status` ⇒ `safe_status` dans `after_send` ; `error` ⇒ `safe_error` dans
`after_send` et `after_launch` ; `method` ⇒ `safe_method` ; `tool` ⇒ `safe_tool`. La validation
reste STRICTE et rejette toute autre valeur (`status` 600, `True`, `"200"` ; `error` non
conforme ; `url` non ASCII ou > 512) : l'échec fermé (18) ne couvre plus que les vraies
défaillances d'écriture (disque, permissions, rotation) et un enregistrement mal construit par
NOTRE code.

**Durabilité, rotation, bornes** : écrivain UNIQUE par fichier = l'enfant de la cible (verrou de
campagne, A7 ; aucun fichier de verrou supplémentaire) ; chaque ligne = `durable.append_jsonl(…,
repair=True)` (fsync, queue réparée) ; AVANT l'append, si `size > 0 and size + len(line) >
max_bytes` ⇒ `_rotate()` (`.1…<keep>`, le plus ancien écrasé) ; dossier `requests/` créé 0700 ;
fichiers sous l'`UMask=0077` de l'unit. Disque max par cible = `requests_max_bytes × (keep + 1)`
(défauts : 20 MiB × 11 ; ~2 lignes × ~300 o par requête ⇒ 1200 req/h ≈ 0,7 MiB/h ≈ 11 jours).
**Config** (`logs`, clés connues `{events_max_bytes, events_keep, requests_max_bytes,
requests_keep}`) : `requests_max_bytes` int, `65536 ≤ x ≤ 1073741824`, défaut `20971520` ;
`requests_keep` int, `1 ≤ x ≤ 100`, défaut `10` ; `LogsConfig` gagne ces deux champs EN FIN.
Hors bornes ⇒ `RunnerConfigError` (2), message nommant la clé.

**Câblage dans l'enfant (`cli._cmd_campaign_resume_unattended`, corps verrouillé)** : étapes 1–3
INCHANGÉES (pending ⇒ 10, gates manquants ⇒ 2, routage ⇒ … : journal NON ouvert, rien écrit) ;
puis `env, http, loggers = _campaign_env(…)` (`cli.py:1976`) ; puis
```python
journal = RequestJournal(request_log_path(config.state_root(), config.safe_target_name(args.target)),
                         session=uuid.uuid4().hex, campaign_id=meta.id,
                         max_bytes=runner_cfg.logs.requests_max_bytes,
                         keep=runner_cfg.logs.requests_keep, clock=_unattended_clock)
journal.open(tuple(lg.run_id for lg in loggers))   # Halt ⇒ _close_runtime(env, http) ; message
env.guard.audit = journal                          # « … ; nothing written under state/<t>/ » ; 18
```
puis `append_card_use` et le moteur (inchangés). `RequestJournal` n'est construit NULLE PART
ailleurs (AST, I79).
**Code 18** — moteur : `except Halt` ⇒ `finish(18, "paused")` ; ligne de résultat CLI (`cli.py:
1700-1718`) : « request journal unwritable: no request was sent without its record; fix the
disk/permissions of the state directory, then `bughunter runner release --target <t>` (runner) or
`campaign resume <t>` » ; `_HALT_MOTIVES[18]` = « request journal unwritable (JOURNAL_UNAVAILABLE,
exit 18) — fix the state directory, then `bughunter runner release --target <t>` » ; `main()` :
`_halt_message` générique (`halted: JOURNAL_UNAVAILABLE (…)`). Runner — ligne AJOUTÉE à la table
§S4.4.7 : `on_exit` 18 ⇒ `last_exit = 18`, `consecutive_errors` inchangé, `suspended =
"journal"`, événement `target_suspended` (critical, `exit = 18`, `detail = "journal"`) ; aucune
relance avant `runner release --target <t>` (humain, règle existante) ; `runner/state.py` accepte
`"journal"` (via `SUSPENSIONS`). Codes 0–17 et 130 inchangés ; l'unit ne change pas (18 est un
code d'ENFANT).
**Lecture : `bughunter runner requests --config <runner.yaml> [--target <t>] [--last N]
[--json]`** (`cli.cmd_runner_requests`) — lecture seule, sans verrou, sans réseau, ne crée RIEN
(ni `state/.runner/`) ; `--target` absent de la config ⇒ 2 ; `N` int `1..REQUEST_LAST_MAX`,
défaut 50, hors bornes ⇒ 2 ; sans `--target` : chaque cible de la config, dans l'ordre. Par
cible, sur le fichier VIVANT seulement : `summary` = compte par clé `"<kind>/<phase>/<reason|->"`
(lignes invalides au schéma comptées sous `"invalid"`) et `last` = les N dernières lignes valides.
JSON : `{"targets": [{"target", "alias", "exists", "summary", "last"}]}` (`sort_keys`). Texte :
`<alias> (<target>): <n> record(s)` puis une ligne par clé de `summary` triée, puis les lignes
`last` en JSON compact. Sortie locale (terminal de l'opérateur), jamais notifiée.

#### S4.16.3 S4-5 — notificateur webhook JSON générique
**Configuration** (`notify`, clés connues EXACTES `{channels, webhook, email}`) :
```yaml
notify:
  channels: [log, webhook]          # `log` OBLIGATOIRE (D2) ; webhook et email opt-in
  webhook:
    url_env: BUGHUNTER_WEBHOOK_URL  # OBLIGATOIRE : NOM d'une variable (valeur dans runner.env)
    token_env: BUGHUNTER_WEBHOOK_TOKEN   # optionnel ⇒ `Authorization: Bearer <valeur>`
    timeout_s: 5                    # optionnel, nombre 1..10, défaut 5
    ca_file: /etc/bughunter/webhook-ca.pem   # optionnel, chemin ABSOLU (CA privée)
```
Règles d'analyse (`runner/config.py`, `RunnerConfigError` ⇒ 2, message nommant la CLÉ, jamais la
valeur) : `channels` = liste non vide, sans doublon, ⊆ `{"log", "webhook", "email"}`, contenant
`"log"` — sinon message nommant `notify.channels` ; un canal listé sans sa section, ou une
section sans son canal ⇒ message nommant `notify.channels` (garde `tests/test_unattended_resume.
py:493` vert : `[webhook]` reste refusé) ; `notify.webhook` clés EXACTES `{url_env, token_env,
timeout_s, ca_file}` (`url_env` obligatoire) ; noms de variables `[A-Z_][A-Z0-9_]{0,63}` ;
`ca_file` absolu. `NotifyConfig` gagne EN FIN `webhook: WebhookConfig | None = None` et `email:
EmailConfig | None = None` (dataclasses gelées : `WebhookConfig(url_env, token_env, timeout_s,
ca_file)`, `EmailConfig` §S4.16.4) ; `_CHANNELS = {"log", "webhook", "email"}` (S4-5 accepte
`webhook` ; `email` reste refusé jusqu'à S4-7a, même message).
*(v1.22.5, relu contre main `e9aecda` — précisions sans changement de fond)* État actuel :
`runner/config.py:60` `_CHANNELS = frozenset({"log"})`, `:137` `_NOTIFY_KEYS =
frozenset({"channels"})`, `:138` `_LOGS_KEYS` contient déjà `requests_max_bytes`/`requests_keep`
(S4-6, INCHANGÉS par S4-5), message `:331` « notify.channels must be a non-empty list of … » ;
`NotifyConfig` (`:77-79`) n'a que `channels`. **S4-5 exactement** : `_CHANNELS =
frozenset({"log", "webhook"})`, `_NOTIFY_KEYS = frozenset({"channels", "webhook"})` (une
section `notify.email` reste une clé INCONNUE jusqu'à S4-7a, qui ajoute `"email"` aux deux
ensembles) ; le message `:331` garde le préfixe `notify.channels` et cite les canaux acceptés ;
`WebhookConfig(url_env: str, token_env: str | None = None, timeout_s: float = 5.0, ca_file:
Path | None = None)` ; `runner/__init__.py` réexporte `WebhookConfig` (S4-5) puis `EmailConfig`
(S4-7a) — JAMAIS `runner.channels` (aucun import réseau à l'import du paquet).
**Résolution des secrets et contrôles de démarrage** (`runner/channels.py`) :
```python
@dataclass(frozen=True)
class ResolvedChannels:
    webhook_url: str | None; webhook_token: str | None      # valeurs : jamais journalisées
    smtp_user: str | None; smtp_password: str | None        # (S4-7a)
    def endpoint_hosts(self, cfg: RunnerConfig) -> tuple[tuple[str, str], ...]: ...
        # ((rôle, hôte), …) : ("webhook endpoint", hôte de l'URL), ("smtp endpoint", email.host)
def resolve_channels(cfg: RunnerConfig, environ: Mapping[str, str] | None = None
                     ) -> ResolvedChannels: ...
    # environ None ⇒ os.environ ; variable absente ou vide ⇒ RunnerConfigError(« notify.webhook.
    # url_env: $BUGHUNTER_WEBHOOK_URL is not set ») ; URL ⇒ check_webhook_url ; jeton ⇒
    # `[\x21-\x7e]{1,4096}` (aucune injection d'en-tête) ; [log] seul ⇒ tout None, aucun accès
def check_webhook_url(url: str) -> str: ...   # PUR ; RunnerConfigError sans la valeur
```
`check_webhook_url` : ≤ 2048 car., aucun caractère de contrôle ni espace ; `urlsplit` ; pas de
userinfo, pas de fragment, hôte non vide ; schéma `https` ; `http` SEULEMENT si l'hôte est une IP
LITTÉRALE dans `127.0.0.0/8`, `::1/128`, `100.64.0.0/10` ou `fd7a:115c:a1e0::/48` (D2 ; un NOM
d'hôte en `http`, MagicDNS compris, est refusé) ; IP littérale dans `0.0.0.0/8`, `169.254.0.0/16`,
`fe80::/10` ou `::/128` refusée quel que soit le schéma ; autre schéma ⇒ refus.
`cli.cmd_runner_run` — ordre FIGÉ (étend §S4.4.7 « Démarrage ») : config (2) → `resolved =
channels.resolve_channels(cfg)` (2) → `_runner_check_endpoints(cfg, resolved)` (2) →
`_runner_deps(cfg)` (dont `build_notifier`) → `run_runner` (verrou 13, kill 14…). Tout échec des
trois premières étapes ⇒ message sur stderr, exit 2, RIEN écrit (pas même `state/.runner/`).
*(v1.22.5)* Code exact attendu (main `e9aecda`, `cli.py:2645-2652`, aujourd'hui `load_dotenv` →
`_runner_config` → `run_runner(cfg, _runner_deps(cfg), …)`) :
```python
def cmd_runner_run(args):
    config.load_dotenv()                      # inchangé, toujours en premier
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    try:
        resolved = resolve_channels(cfg)      # [log] seul ⇒ aucun accès environnement/fichier
        _runner_check_endpoints(cfg, resolved)  # [log] seul ⇒ AUCUNE lecture de scope.json
        deps = _runner_deps(cfg)              # build_notifier : construction des clients
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    return run_runner(cfg, deps, once=args.once)
```
`resolve_channels` vérifie aussi `ca_file` (lien non suivi : `os.lstat`, fichier régulier,
lisible) ⇒ sinon `RunnerConfigError` nommant `notify.webhook.ca_file` ; `build_notifier`
convertit toute `OSError`/`ValueError`/`ssl.SSLError` de construction d'un client en
`RunnerConfigError(« notify.<canal>: cannot build the client (<NomDeType>) »)` (la couture
`_runner_deps` des tests reste remplaçable). `_runner_check_endpoints` commence par `_runner_`
⇒ soumise à la garde AST I68 des fonctions runner de `cli` (`tests/test_runner_loop.py:170`) ;
`resolve_channels` est importée au niveau module de `cli` (sans effet réseau).
`_runner_check_endpoints` : pour chaque cible dont `scope.json` se charge (`load_scope(config.
scope_path(t))` ; illisible ⇒ ignorée ici, l'enfant sortira en 2), avec `g = ScopeGuard(scope.
assets, build_policy(scope))` : pour chaque `(rôle, hôte)` de `resolved.endpoint_hosts(cfg)`,
`g.check_host(hôte).allow` OU (webhook) `g.covers_url(url)` OU *(v1.22.5)* hôte IP LITTÉRALE
contenue dans un actif `IP`/`CIDR` du scope (`ipaddress.ip_address(hôte) in
ip_network(asset.normalized, strict=False)` — `asset_allows_host` ne couvre pas ces formats,
`security/scope.py`) ⇒ `RunnerConfigError(« <rôle> is inside the scope of target <alias> »)`
(ni URL ni hôte dans le message). Nom d'hôte résolvant dans un tel actif : non vérifié (aucune
résolution DNS au démarrage) — résiduel accepté. `runner status|review|
requests|egress` et l'enfant n'appellent JAMAIS `build_notifier`.
**Client épinglé (modèle H4)** — `runner/channels.py` (NOUVEAU ; SEUL module de `runner/**` qui
importe `httpx`, `smtplib`, `ssl`, `email` ; aucune écriture de fichier) :
```python
WEBHOOK_MAX_BODY = 4096; WEBHOOK_MAX_RESPONSE = 4096; NOTIFY_USER_AGENT = "bughunter-runner"
class ChannelError(RuntimeError): ...        # message = nom de type ou « HTTP status <n> » SEULEMENT
class WebhookNotifier:
    def __init__(self, url: str, *, token: str | None, timeout_s: float,
                 ca_file: Path | None = None, client: httpx.Client | None = None) -> None: ...
        # client construit : httpx.Client(follow_redirects=False, trust_env=False,
        #   timeout=httpx.Timeout(timeout_s),
        #   verify=ssl.create_default_context(cafile=str(ca_file)) if ca_file else True)
        # client injecté avec follow_redirects OU trust_env vrai ⇒ ValueError
    def send(self, payload: Mapping[str, object]) -> None: ...
    def close(self) -> None: ...
```
`WebhookNotifier.send` : `set(payload) != set(PAYLOAD_KEYS)` ⇒ `ValueError` ; corps =
`json.dumps(dict(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
.encode("ascii")`, > `WEBHOOK_MAX_BODY` ⇒ `ValueError` (jamais tronqué) ; `client.cookies.clear()`
; `client.build_request("POST", <url épinglée>, content=corps, headers=…)` avec en-têtes EXACTS
`{"Content-Type": "application/json", "Accept-Encoding": "identity", "User-Agent":
NOTIFY_USER_AGENT}` (+ `"Authorization": "Bearer <jeton>"` si `token_env`) ;
`client.send(req, stream=True)` ; corps de réponse lu par `iter_raw()` jusqu'à
`WEBHOOK_MAX_RESPONSE` octets puis abandonné, réponse fermée ; `200 ≤ status ≤ 299` ⇒ succès ;
sinon `ChannelError("HTTP status <n>")` (un 3xx n'est JAMAIS suivi) ; `httpx.HTTPError` ⇒
`ChannelError(<NomDeType>)` levée `from None` (le message httpx contient l'URL — secret). Aucune
autre requête : une notification = au plus UN POST.
**Fan-out et `dispatch_safely`** — `runner/notify.py` (imports de niveau 0 INCHANGÉS ⊆
`{__future__, json, logging, collections, typing}` ; `channels` importé PARESSEUSEMENT, en import
relatif DANS `build_notifier`, seulement si un canal réseau est configuré) :
```python
NOTIFY_SEND_BUDGET_S = 10.0           # durée max pour COMMENCER des envois dans un appel _notify
NOTIFY_DELIVERED_MAX = 1000
class NotifyDeliveryError(RuntimeError):
    failed: tuple[tuple[str, str], ...]      # ((canal, NomDeType), …) ; str(exc) = "canal:Type,…"
class FanoutNotifier:                         # implémente Notifier
    def __init__(self, channels: Sequence[tuple[str, Notifier]]) -> None: ...
    def send(self, payload: Mapping[str, object]) -> None: ...
        # canaux dans l'ordre configuré ; clé de livraison = (json.dumps(payload, sort_keys=True),
        # canal), mémorisée (OrderedDict, LRU NOTIFY_DELIVERED_MAX) après succès ; canal déjà
        # livré pour ce payload ⇒ sauté ; tout échec (Exception) ⇒ suivant ; ≥ 1 échec ⇒
        # NotifyDeliveryError(failed=…)
def build_notifier(cfg: RunnerConfig, environ: Mapping[str, str] | None = None) -> Notifier: ...
    # cfg.notify.channels == ("log",) ⇒ LogNotifier() (TYPE exact, inchangé) ; sinon
    # FanoutNotifier([("log", LogNotifier()), ("webhook", WebhookNotifier(…)), ("email",
    # EmailNotifier(…))] filtrés et dans l'ordre de `channels`) ; secrets via resolve_channels
def dispatch_safely(notifier: Notifier, payload: Mapping[str, object]) -> str | None: ...
    # INCHANGÉ sauf : NotifyDeliveryError ⇒ str(exc) ("webhook:ConnectTimeout,email:SMTPException")
```
*(v1.22.6 : le paragraphe suivant est PRÉCISÉ par §S4.16.15.A — le canal `log` est toujours
livré en premier et n'est JAMAIS soumis au budget ni reporté ; le budget ne vise que les canaux
réseau.)*
**Budget (supervisor `_notify`)** : `started = deps.clock()` ; avant CHAQUE payload de la file,
si `deps.clock() - started >= NOTIFY_SEND_BUDGET_S`, ce payload et les suivants sont remis dans
`retries` SANS incrémenter leur compte ; aucun autre changement (`retries` ≤ `NOTIFY_MAX_RETRIES`
par payload ; les canaux déjà livrés ne sont pas rejoués grâce au fan-out). Pire cas d'un appel :
`NOTIFY_SEND_BUDGET_S` + la durée d'UN payload (≤ somme des délais de ses canaux réseau). À
l'arrêt, un dépassement de `TimeoutStopSec` ⇒ SIGKILL du cgroup par systemd : sûr (E1), l'arrêt
étant persisté AVANT toute notification (§S4.4.1 règle 5). I74 étendu : `TimeoutStopSec ≥
stop_grace_s + 3 × NOTIFY_SEND_BUDGET_S` (unit livrée : 300 ≥ 240 + 30).
**Kill-switch** : les notifications restent émises sous kill (Q5 S4) ; un endpoint n'est jamais
contacté pour une cible ; aucune notification ne passe par le guard.

#### S4.16.4 S4-7 — (a) notificateur e-mail ; (b) égression durcie
**(a) E-mail SMTP (S4-7a)** — configuration (`notify.email`, clés EXACTES ; obligatoires :
`host`, `port`, `security`, `sender`, `recipients`) :
```yaml
notify:
  channels: [log, email]
  email:
    host: smtp.example.net          # nom DNS (étiquettes `[A-Za-z0-9-]`, ≤ 253 car.) ou IP littérale
    port: 587                       # int 1..65535
    security: starttls              # starttls | ssl | none
    username_env: BUGHUNTER_SMTP_USER      # optionnel ; avec password_env : les deux ou aucun
    password_env: BUGHUNTER_SMTP_PASSWORD
    sender: bughunter@example.net   # UNE adresse
    recipients: [ops@example.net]   # 1..5 adresses distinctes
    timeout_s: 5                    # optionnel, nombre 1..10, défaut 5
```
Règles : adresse = `[^\s@<>,;:"\\]{1,64}@[A-Za-z0-9.-]{1,253}` (aucun CR/LF) ; `security: none`
⇒ `host` IP LITTÉRALE dans `127.0.0.0/8` ou `::1`, ET aucun `username_env` (jamais
d'identifiants en clair) ; sinon `RunnerConfigError` (2). `EmailConfig(host, port, security,
username_env, password_env, sender, recipients, timeout_s)` ; S4-7a ajoute `"email"` aux canaux
acceptés ; `resolve_channels` résout `smtp_user`/`smtp_password` (absents/vides ⇒ 2).
```python
# runner/channels.py (S4-7a, ajouts)
SMTP_LOCAL_HOSTNAME = "localhost"; MESSAGE_ID_DOMAIN = "bughunter.invalid"; EMAIL_MAX_BODY = 4096
class EmailNotifier:
    def __init__(self, cfg: EmailConfig, *, username: str | None, password: str | None,
                 runner: str, smtp_factory: Callable[[EmailConfig], smtplib.SMTP] | None = None
                 ) -> None: ...
    def send(self, payload: Mapping[str, object]) -> None: ...
def default_smtp(cfg: EmailConfig) -> smtplib.SMTP: ...
    # ssl ⇒ smtplib.SMTP_SSL(host, port, local_hostname=SMTP_LOCAL_HOSTNAME, timeout=t,
    #   context=ssl.create_default_context()) ; starttls|none ⇒ smtplib.SMTP(host, port,
    #   local_hostname=SMTP_LOCAL_HOSTNAME, timeout=t)  — local_hostname fixe : aucune
    #   résolution du nom de la machine, aucune fuite de ce nom
```
`EmailNotifier.send` : clés == `PAYLOAD_KEYS` sinon `ValueError` ; `smtp = factory(cfg)` ;
`starttls` ⇒ `ehlo()`, `starttls(context=ssl.create_default_context())`, `ehlo()` — un échec
ABANDONNE (jamais de repli en clair) ; `login(user, password)` SEULEMENT après TLS (ou jamais en
`none`) ; message `email.message.EmailMessage` aux en-têtes EXACTS `From`, `To` (`", "`.join),
`Subject = f"[bughunter {runner}] {event} {severity} {alias or '-'}"` (jetons validés : libellé,
`EventType`, `Severity`, alias), `Date` (`email.utils.formatdate(usegmt=True)`), `Message-ID`
(`email.utils.make_msgid(domain=MESSAGE_ID_DOMAIN)`) ; corps text/plain us-ascii =
`json.dumps(dict(payload), indent=2, sort_keys=True, ensure_ascii=True) + "\n"`, >
`EMAIL_MAX_BODY` ⇒ `ValueError` ; `send_message(msg)` ; `quit()` dans un `finally` (échec de
`quit` ignoré) ; `smtplib.SMTPException`/`OSError` ⇒ `ChannelError(<NomDeType>) from None`. Même
contrôle de recouvrement de scope (`smtp endpoint`), même fan-out, budget et réessais ; `smtplib`
n'honore aucune variable proxy.

*(v1.22.8 — S4-7a relu contre main `679e465` ; ce bloc PRÉCISE et, en cas de conflit, PRIME sur
le texte (a) ci-dessus.)*
- **Placement** : TOUT le code e-mail va dans `runner/channels.py` (aucun nouveau module : le
  compteur `tests/test_runner_loop.py:167` reste à 9) ; `notify.py` garde ses imports de niveau 0
  et n'importe `channels` que paresseusement (inchangé).
- **Config (`runner/config.py`)** : `_CHANNELS = frozenset({"log", "webhook", "email"})` ;
  `_NOTIFY_KEYS = frozenset({"channels", "webhook", "email"})` ; `_EMAIL_KEYS = frozenset({"host",
  "port", "security", "username_env", "password_env", "sender", "recipients", "timeout_s"})`
  (obligatoires : `host`, `port`, `security`, `sender`, `recipients`) ; même règle canal ⇔
  section que le webhook (message nommant `notify.channels`) ; `host` : `str` ASCII de 1..253
  car., sans espace ni caractère de contrôle (contrôle SYNTAXIQUE seulement : la forme d'hôte est
  vérifiée au démarrage, ci-dessous — `config.py` ne peut pas importer `channels.py`, qui
  l'importe) ; `port` : `int` non bool 1..65535 ; `security` ∈ `{"starttls", "ssl", "none"}` ;
  `username_env`/`password_env` : les deux ou aucun, motif `_ENV_NAME` ; `security: "none"` AVEC
  `username_env` ⇒ refus ; `sender` : une adresse ; `recipients` : liste de 1..5 adresses
  distinctes ; adresse = `[^\s@<>,;:"\\]{1,64}@[A-Za-z0-9.-]{1,253}` (fullmatch, ASCII) ;
  `timeout_s` : nombre fini 1..10, défaut 5 (constantes `_EMAIL_TIMEOUT_MIN, _EMAIL_TIMEOUT_MAX,
  _EMAIL_TIMEOUT_DEFAULT = 1.0, 10.0, 5.0`). `EmailConfig(host: str, port: int, security: str,
  sender: str, recipients: tuple[str, ...], username_env: str | None = None, password_env: str |
  None = None, timeout_s: float = 5.0)` (gelée) ; `NotifyConfig` gagne EN FIN `email:
  EmailConfig | None = None` ; `runner/__init__` réexporte `EmailConfig`.
- **Démarrage (`runner/channels.py`)** : `resolve_channels` (email configuré) appelle `ip =
  check_host_form(cfg.notify.email.host, "notify.email.host")` ; `ip` dont une adresse de
  `embedded_addresses(ip)` tombe dans `_REFUSED_NETWORKS` ⇒ refus ; `security: "none"` ⇒ `ip`
  (elle-même, jamais une forme embarquée) dans `127.0.0.0/8` ou `::1/128`, sinon `RunnerConfigError
  (« notify.email.security: none only to a LITERAL loopback IP »)` ; identifiants : `_secret`
  généralisé — `_secret(env, "notify.email.username_env", name)` — message `"<clé>: $<NOM> is not
  set"` (le libellé `notify.webhook.` codé en dur de `679e465` devient le paramètre `key`
  complet) ; valeurs ⇒ `[\x20-\x7e]{1,1024}` (ASCII imprimable : `smtplib` encode l'AUTH en
  ASCII), sinon refus nommant la variable. `ResolvedChannels.endpoint_hosts` ajoute `("smtp
  endpoint", canonical_host(email.host))` ; `_runner_check_endpoints` (inchangé) l'applique :
  `check_host` + réseaux `IP`/`CIDR` via `embedded_addresses` (pas de `covers_url` pour SMTP).
- **Client** :
```python
# runner/channels.py (S4-7a)
SMTP_LOCAL_HOSTNAME = "localhost"; MESSAGE_ID_DOMAIN = "bughunter.invalid"; EMAIL_MAX_BODY = 4096
SmtpFactory = Callable[[EmailConfig], smtplib.SMTP]
def default_smtp(cfg: EmailConfig) -> smtplib.SMTP:
    if cfg.security == "ssl":
        smtp = smtplib.SMTP_SSL(cfg.host, cfg.port, local_hostname=SMTP_LOCAL_HOSTNAME,
                                timeout=cfg.timeout_s, context=ssl.create_default_context())
    else:
        smtp = smtplib.SMTP(cfg.host, cfg.port, local_hostname=SMTP_LOCAL_HOSTNAME,
                            timeout=cfg.timeout_s)
    smtp.set_debuglevel(0)                     # jamais de trace de dialogue (identifiants)
    return smtp
class EmailNotifier:
    def __init__(self, cfg: EmailConfig, *, username: str | None, password: str | None,
                 runner: str, smtp_factory: SmtpFactory | None = None) -> None: ...
        # aucune E/S ; username/password conservés hors repr (attributs privés)
    def send(self, payload: Mapping[str, object]) -> None: ...
```
  `send` : (1) `set(payload) == set(PAYLOAD_KEYS)` ; `payload["event"] ∈ EVENT_TYPES`,
  `payload["severity"] ∈ SEVERITIES`, `payload["runner"]` au motif du libellé, `payload["alias"]`
  `None` ou au motif d'alias — sinon `ValueError` (jamais d'en-tête construit d'une valeur
  libre) ; (2) message `EmailMessage` : `From = sender`, `To = ", ".join(recipients)`, `Subject =
  f"[bughunter {runner}] {event} {severity} {alias or '-'}"`, `Date =
  email.utils.formatdate(usegmt=True)`, `Message-ID = email.utils.make_msgid(
  domain=MESSAGE_ID_DOMAIN)` ; corps = `json.dumps(dict(payload), indent=2, sort_keys=True,
  ensure_ascii=True) + "\n"` (> `EMAIL_MAX_BODY` ⇒ `ValueError`) posé par
  `msg.set_content(corps, subtype="plain", charset="us-ascii", cte="7bit")` ; (3) DANS un `try` :
  `smtp = factory(cfg)` (la connexion a lieu ici) ; `starttls` ⇒ `smtp.ehlo()`,
  `smtp.starttls(context=ssl.create_default_context())`, `smtp.ehlo()` (serveur sans STARTTLS ⇒
  `SMTPNotSupportedError` ⇒ échec, JAMAIS de repli en clair) ; `login(user, password)` seulement
  si des identifiants existent ET `security != "none"` (après TLS) ;
  `smtp.send_message(msg, from_addr=sender, to_addrs=list(recipients))` ; `finally` : `quit()`
  (échec supprimé, puis `close()`) ; `smtplib.SMTPException`, `OSError` (dont `ssl.SSLError`),
  `ValueError` d'encodage ⇒ `ChannelError(<NomDeType>) from None`. Une connexion PAR envoi (aucun
  client persistant ⇒ aucun `closer`). Pas de `ca_file` pour SMTP (magasin système). `smtplib`
  n'écrit sur stderr qu'en `debuglevel > 0` (fixé à 0) et n'utilise pas `logging` : aucun filtre
  de journaux requis.
- **Fan-out** : `build_notifier` ajoute `("email", EmailNotifier(email, username=resolved.
  smtp_user, password=resolved.smtp_password, runner=cfg.runner_label))` à sa place dans l'ordre
  de `notify.channels` (après `log`, toujours en tête) ; `(OSError, ValueError)` de construction
  ⇒ `RunnerConfigError(« notify.email: cannot build the client (<Type>) »)`. Budget
  `NOTIFY_SEND_BUDGET_S = 10` INCHANGÉ ⇒ I74 inchangé (`TimeoutStopSec ≥ stop_grace_s + 30`).
- **Tests** (`tests/test_runner_email.py`, fabrique SMTP factice, anti-socket) : I82 + I81
  (e-mail) ; `starttls` en échec ⇒ ni `login` ni `send_message` ; `login` jamais avant
  `starttls` (ordre d'appels) ; `none` + hôte `10.0.0.5` ⇒ 2 ; `none` + identifiants ⇒ 2 ; en-têtes
  EXACTS ; canaris (mot de passe, utilisateur) absents de toute exception, de `events.jsonl`, de
  stderr ; `debuglevel` 0 ; hôte e-mail `2852039166`, `smtp.example.`, `[::203.0.113.5]` ⇒ 2 ;
  hôte dans le scope d'une cible ⇒ 2 ; `[log, email]` et `[log, webhook, email]` : `log` d'abord,
  un réessai ne renvoie que le canal en échec.
- **Docs** : runbook `packaging/systemd/README.md` — section e-mail (clés, modes TLS, `none`
  réservé à un MTA local en IP littérale de bouclage sans identifiants, `runner.env` au format
  `KEY='value'` pour `BUGHUNTER_SMTP_USER`/`BUGHUNTER_SMTP_PASSWORD`) ; `configs/runner.example.yaml`
  — bloc `email` COMMENTÉ (l'exemple doit rester analysable : `channels: [log]`) ; README :
  mention d'une ligne « e-mail opt-in » à côté du webhook.
- **Également dans S4-7a (relecture S4-5, décisions v1.22.8)** : `check_host_form` refuse aussi
  les formes IPv6 qui embarquent une IPv4 sans être déballées (§S4.16.17.B.1) ; `_literal_ip`
  devient public `literal_ip` (`cli` ne doit pas importer un nom privé ; §S4.16.17.B.2).

**(b) Égression durcie (S4-7b)** — options analysées (décision utilisateur D3 : **A activée
maintenant**, **B en opt-in seulement**, C et D documentées seulement) :
| Option | Couvre | Limites | Statut |
|---|---|---|---|
| **A. Drop-in « deny-internal »** (`IPAddressDeny=` des plages internes, `IPAddressAllow=` bouclage + LLM/tokenizer/notifications internes + IP/CIDR littéraux du scope) | TOUT le cgroup : HTTP Python, LLM, **binaires Go de recon** ; ferme métadonnées cloud, lien-local, RFC 1918, CGNAT même si un hôte du scope y RÉSOUT (rebinding DNS) | statique, sans DNS des cibles ; ne restreint PAS l'Internet public (le guard le fait par nom) ; le bouclage reste joignable (LLM local, résolveur `127.0.0.53`, Burp) | **ACTIVÉE** (rendue par `runner egress`, installée par l'opérateur) |
| **B. Drop-in « allowlist »** (`IPAddressDeny=any` + allow bouclage, LLM, tokenizer, notifications, IP résolues des hôtes EXACTS et IP/CIDR du scope) | tout le cgroup, Internet compris | instantané DNS au rendu : IP de CDN tournantes ⇒ connexions bloquées jusqu'au re-rendu (échec fermé, erreurs de transport) ; IP de CDN PARTAGÉES ⇒ n'isole pas un hôte hors scope (le guard le fait) ; impossible avec un actif `WILDCARD_DOMAIN` | **OPT-IN** (`--egress-mode allowlist`, v1.22.10) |
| **C. nftables `meta skuid`** + assistant root mettant à jour des jeux d'IP | idem B, dynamique | démon privilégié qui résout le DNS : nouvelle surface root, hors « CLI + fichiers » | documentée seulement |
| **D. Contrôle applicatif des IP résolues** dans `HttpClient` après l'ALLOW du guard | HTTP Python seulement | TOCTOU (httpx re-résout), DNS dans le chemin chaud, pas la recon Go ; doublon de A | documentée seulement |
Dans TOUS les cas le scope guard reste la défense primaire ; aucun code du guard ni de
`HttpClient` n'est modifié par S4-7b ; l'unit livrée reste INCHANGÉE.
```python
# runner/egress.py — NOUVEAU ; imports ⊆ {__future__, collections.abc, dataclasses, ipaddress,
# socket, typing, urllib.parse, bughunter.security.scope, .config} ; aucune écriture ; aucune
# constante chaîne contenant "systemctl"/"systemd-run"
EgressMode = Literal["deny-internal", "allowlist"]
INTERNAL_RANGES: tuple[str, ...] = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "fc00::/7", "fe80::/10", "ff00::/8")
class EgressError(ValueError): ...           # ⇒ exit 2 ; message par rôle, jamais hôte/URL/secret
@dataclass(frozen=True)
class Endpoint:
    role: str                                 # "llm endpoint #<n>" | "tokenizer endpoint #<n>" |
    host: str                                 # "webhook endpoint" | "smtp endpoint"
@dataclass(frozen=True)
class EgressPlan:
    mode: EgressMode
    allow: tuple[str, ...]                    # "localhost" en tête, puis CIDR triés
    deny: tuple[str, ...]                     # INTERNAL_RANGES (deny-internal) | ("any",) (allowlist)
    notes: tuple[str, ...]                    # lignes de commentaire SANS le "# " initial
def plan_egress(*, mode: EgressMode, endpoints: Sequence[Endpoint],
                scopes: Mapping[str, Scope | None],          # alias -> scope (None = illisible)
                resolve: Callable[[str], Sequence[str]] | None) -> EgressPlan: ...
def render_dropin(plan: EgressPlan, *, generated_ts: str) -> str: ...
def _resolve(host: str) -> tuple[str, ...]: ...   # couture : socket.getaddrinfo, adresses dédupliquées
```
`plan_egress` — règles EXACTES : IP littérale ⇒ elle-même ; nom ⇒ `resolve(nom)` (`resolve is
None` ou échec ⇒ « non résolu ») ; une adresse donne `/32` (IPv4) ou `/128` (IPv6) ; un CIDR est
pris tel quel (`ipaddress.ip_network(strict=False)` normalisé). **deny-internal** : `deny =
INTERNAL_RANGES` ; `allow` = `localhost` + adresses des endpoints QUI tombent dans
`INTERNAL_RANGES` + actifs `IP`/`CIDR`/`URL` à hôte IP de chaque scope QUI recoupent
`INTERNAL_RANGES` ; un hôte du scope (`DOMAIN`/`SUBDOMAIN`/`HOSTNAME`/`URL` à nom) n'est JAMAIS
ajouté (un nom qui résout en interne reste bloqué : anti-rebinding, hyp. 205) ; endpoint non
résolu ⇒ note `unresolved: <rôle> (allow it by hand if it is internal)` ; scope illisible ⇒ note
`scope of <alias> unreadable: its IP/CIDR assets are not allowed`. **allowlist** : `deny =
("any",)` ; `allow` = `localhost` + TOUTES les adresses des endpoints + actifs `IP`/`CIDR`/`URL`
à IP + adresses résolues des actifs `DOMAIN`/`SUBDOMAIN`/`HOSTNAME`/`URL` à nom ; actif
`WILDCARD_DOMAIN`, scope illisible, `resolve is None` ou nom non résolu ⇒ `EgressError`.
Exclusions du scope ignorées (le guard les applique). Notes d'allow : `allow <cidr>: <rôle>` ou
`allow <cidr>: scope asset of <alias>`. Tri de `allow` (hors `localhost`) : IPv4 puis IPv6, par
adresse réseau puis préfixe ; doublons exacts supprimés (le premier rôle gagne).
`render_dropin` — texte EXACT (lignes `\n`, fin par `\n`) :
```ini
# bughunter runner egress (mode: <mode>), generated <generated_ts>
# Kernel egress layer IN ADDITION to the scope guard: it never replaces it.
# Review it, then install it as documented in packaging/systemd/README.md.
[Service]
IPAddressDeny=
IPAddressAllow=
# <note 1>
# <note …>
IPAddressDeny=<deny joints par une espace>
IPAddressAllow=<allow joints par une espace>
```
(commentaires sur LEURS PROPRES lignes : systemd n'admet pas de commentaire en fin de ligne ; les
deux affectations vides remettent les listes à zéro.)
**CLI** `bughunter runner egress --config <runner.yaml> [--egress-mode deny-internal|allowlist]
[--no-resolve]` (`cli.cmd_runner_egress`, défaut `deny-internal`) : endpoints = hôtes de
`card.endpoint` et (s'il est non vide) `card.tokenize_endpoint` des cartes DISTINCTES de toutes
les cibles (chargées par les chargeurs existants de cartes/routage, comme l'enfant ; numérotés
dans l'ordre de la config) + `resolved.endpoint_hosts(cfg)` (`resolve_channels` : variable
manquante ⇒ 2) ; `scopes` = `load_scope(config.scope_path(t))` par alias (illisible ⇒ `None`) ;
`resolve = None if --no-resolve else egress._resolve` ; `generated_ts =
time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_runner_now()))` ; drop-in sur stdout, exit 0 ;
config/carte/routage invalides ou `EgressError` ⇒ message sur stderr, exit 2. N'écrit RIEN, ne
crée pas `state/.runner/`, n'appelle jamais `systemctl` (aucune chaîne `systemctl` dans
`cli.py`/`runner/**`, détecteur I74 `tests/test_systemd_unit.py:345-359`). La sortie ne contient
ni nom de cible, ni URL, ni nom d'hôte d'endpoint, ni secret : seulement des CIDR, des rôles et
des alias.
**Runbook (S4-7b)** : section « Egress drop-in » de `packaging/systemd/README.md` : rendu, relecture,
installation `/etc/systemd/system/bughunter-runner.service.d/50-egress.conf` (`root:root 0644`),
`systemctl daemon-reload`, redémarrage ; re-rendu à chaque changement de config, de carte, de
scope ou d'IP d'endpoint (allowlist : aussi des IP des cibles) ; limites de B ; C/D documentées
non livrées ; `HTTPS_PROXY` éventuel de `runner.env` doit viser une adresse autorisée ; contrôle
shakedown : une recon + un appel LLM + une notification sous le drop-in, et une requête vers
`169.254.169.254` qui échoue ; les phrases existantes « S4-7 » et « IPAddressDeny » restent
présentes (`tests/test_systemd_unit.py:394-421`).

*(v1.22.9 — S4-7b relu contre main `de319d4` ; ce bloc PRÉCISE et, en cas de conflit, PRIME sur
le texte (b) ci-dessus.)*
- **Sémantique systemd VÉRIFIÉE** (`systemd.resource-control(5)`) : un paquet est AUTORISÉ s'il
  correspond à une entrée de `IPAddressAllow=`, sinon REFUSÉ s'il correspond à `IPAddressDeny=`,
  sinon autorisé — **Allow l'emporte sur Deny**. Donc : deny-internal = `IPAddressDeny=<plages
  internes>` + `IPAddressAllow=localhost <IP internes requises>` ⇒ Internet public libre, interne
  bloqué sauf les /32 /128 listés (p. ex. LLM sur Tailscale `100.x`, résolveur interne) ;
  allowlist = `IPAddressDeny=any` + `IPAddressAllow=…`. Le filtre s'applique aux paquets ENTRANTS
  et SORTANTS de TOUT le cgroup (runner, enfants, outils Go de recon) ; il complète
  `RestrictAddressFamilies=` (familles de sockets) sans le modifier ; un `connect()` vers une
  adresse refusée échoue (EPERM/expiration). Il exige cgroup v2 + BPF (Ubuntu 24.04 : oui) ;
  **sans BPF, systemd n'applique pas le filtre et se contente d'un avertissement** ⇒ la
  vérification du runbook (requête vers `169.254.169.254` qui DOIT échouer, et
  `systemctl show -p IPAddressDeny -p IPAddressAllow`) est obligatoire après installation.
  `localhost` = `127.0.0.0/8` + `::1/128` ; `any` = `0.0.0.0/0` + `::/0` (valeurs spéciales
  systemd).
- **Module et garde** : `runner/egress.py` (NOUVEAU ; compteur `tests/test_runner_loop.py:167`
  9 → 10, exception 6) ; imports de niveau 0 ⊆ `{__future__, collections.abc, dataclasses,
  ipaddress, re, socket, typing, urllib.parse, bughunter.security.scope}` + relatif `.config` ;
  AUCUNE écriture (aucun appel reconnu par `_is_write` : ensemble des écrivains I68 inchangé) ;
  aucune constante contenant `systemctl`/`systemd-run` (ni dans `cli.cmd_runner_egress`, ni dans
  son texte d'aide : `cli.py` importe `os`, détecteur I74 `tests/test_systemd_unit.py:345-359`).
- **Résolveurs DNS (lacune comblée)** : si `/etc/resolv.conf` désigne un résolveur non local
  (p. ex. `100.100.100.100` de Tailscale sans systemd-resolved, ou le résolveur d'un VPC en
  `10.x`/`169.254.x`), deny-internal le bloquerait et TOUT le DNS du service tomberait. Ajouts
  EXACTS :
  ```python
  RESOLV_CONF = Path("/etc/resolv.conf")         # lu par cli, passé en texte (couture de test)
  def parse_resolv_conf(text: str) -> tuple[str, ...]: ...
      # lignes `nameserver <adresse>` (espaces/tabulations, commentaires `#`/`;` ignorés) dont
      # l'adresse est une IP littérale (ipaddress) ; ordre conservé, doublons retirés ; le reste ignoré
  ```
  `plan_egress` reçoit en plus `resolvers: Sequence[str] | None` (None = fichier illisible) :
  chaque résolveur est un endpoint de rôle `"dns resolver #<n>"` (IP littérale) — deny-internal :
  autorisé s'il tombe dans `INTERNAL_RANGES` (le bouclage, p. ex. le stub `127.0.0.53` de
  systemd-resolved, est déjà couvert par `localhost` ; systemd-resolved lui-même tourne HORS du
  cgroup) ; allowlist : toujours autorisé. `resolvers is None` ⇒ deny-internal : note
  `resolv.conf unreadable: allow your DNS resolver by hand if it is not loopback` ; allowlist :
  `EgressError` (2).
- **Cartes LLM (chargement exact)** : par cible, `model` ⇒ `(load_model_card(target.model),)` ;
  `routing` ⇒ `resolve_routing(required=ROUTABLE_PHASES, global_card=None,
  routing=load_phase_routing(target.routing)).distinct()` ; `(OSError, ValueError)` (dont
  `ModelCardError`, `RoutingError`) ⇒ 2, message `target <alias>: cannot load its model card(s)
  (<Type>)`. Endpoints = hôte (`urlsplit(...).hostname`) de `card.endpoint` et de
  `card.tokenize_endpoint` s'il est non vide, des cartes DISTINCTES (par `card.id`) de toutes les
  cibles, numérotés `llm endpoint #<n>` / `tokenizer endpoint #<n>` dans l'ordre de la config ;
  hôtes identiques fusionnés (le premier rôle gagne).
- **Endpoints de notification et secrets** : `runner egress` lit l'environnement comme `runner
  run` (`config.load_dotenv()`, puis `resolved = resolve_channels(cfg)` : variable manquante ⇒
  2) et prend `resolved.endpoint_hosts(cfg)` (`webhook endpoint`, `smtp endpoint`). La sortie ne
  porte QUE des CIDR, des rôles et des alias : jamais l'URL, le chemin, le jeton ni le NOM d'hôte
  du webhook (en deny-internal un webhook public ne produit aucune ligne ; en allowlist son IP est
  écrite — une IP n'est pas le secret de l'URL, décision v1.22.9). Runbook : lancer le rendu sous
  l'utilisateur du service avec `runner.env` chargé, p. ex. `sudo -u bughunter sh -c 'set -a; .
  /etc/bughunter/runner.env; exec /opt/bughunter/.venv/bin/bughunter runner egress --config
  /etc/bughunter/runner.yaml' > 50-egress.conf` (le format `KEY='value'` est lu à l'identique par
  `sh` et systemd, hyp. 181).
- **Résolution DNS** : PAR DÉFAUT (`--no-resolve` pour l'interdire) ; en deny-internal seuls les
  endpoints (LLM, tokenizer, notifications) sont résolus, JAMAIS un hôte du scope (un nom du
  scope n'est jamais autorisé : anti-rebinding, hyp. 205) ; en allowlist les hôtes EXACTS du
  scope le sont aussi. Couture `egress._resolve` (`socket.getaddrinfo(host, None)`, adresses
  dédupliquées, ordre conservé) ; tests : résolveur factice + anti-socket.
- **CLI** : `bughunter runner egress --config <runner.yaml> [--egress-mode {deny-internal,allowlist}]
  [--no-resolve]` (défaut `deny-internal`) ; ordre : `load_dotenv` → `_runner_config` (2) →
  `resolve_channels` (2) → cartes (2) → scopes (`load_scope`, illisible ⇒ `None`) →
  `resolv.conf` (illisible ⇒ `None`) → `plan_egress` (`EgressError` ⇒ 2) → `render_dropin` sur
  stdout, exit 0. Aucun verrou, aucune écriture, aucun `state/.runner/`. `--egress-mode` hors choix ⇒
  argparse (2).
- **Résiduel ACCEPTÉ** (§S4.15.D.16) : `INTERNAL_RANGES` ne refuse ni le préfixe NAT64 local
  (`64:ff9b:1::/48`) ni 6to4 (`2002::/16`) qui peuvent embarquer une IPv4 interne ; un VPS
  standard n'a ni NAT64 ni relais 6to4, et le guard reste la défense primaire.
- **Tests et exceptions** : `tests/test_runner_egress.py` (I83 + résolveurs : `nameserver
  100.100.100.100` ⇒ `100.100.100.100/32` autorisé en deny-internal ; `nameserver 127.0.0.53` ⇒
  aucune ligne ; fichier illisible ⇒ note / allowlist 2) ; exceptions nominatives : **6**
  (`tests/test_runner_loop.py:167`, 9 → 10), **7** (`tests/test_halt_killswitch.py:847-848`,
  `+"egress"`), **7b-3** (`tests/test_runner_webhook.py:411` — la ligne porte, depuis 7a-2,
  `{"httpx", "ssl", "smtplib", "email"}` ⇒ elle gagne `"socket": {"egress.py"}`), aucune autre ;
  fonctions APPENDUES à `tests/test_systemd_unit.py` (phrases du runbook « runner egress »,
  « 50-egress.conf », « deny-internal », « allowlist », « IPAddressAllow ») et à
  `tests/test_runner_email.py` (resserrement des adresses, §S4.16.18.B.1).
- **Runbook / README (S4-7b)** : section « Egress drop-in » (rendu sous l'utilisateur du service
  avec `runner.env`, relecture, `sudo install -o root -g root -m 0644 50-egress.conf
  /etc/systemd/system/bughunter-runner.service.d/50-egress.conf`, `systemctl daemon-reload`,
  `systemctl restart bughunter-runner`, vérification `systemctl show bughunter-runner -p
  IPAddressDeny -p IPAddressAllow` + requête vers `169.254.169.254` qui échoue ; re-rendu à
  chaque changement de config, carte, scope, `resolv.conf` ou IP d'endpoint) — l'OUTIL n'installe
  rien, n'appelle jamais `systemctl` ; + la phrase SMTP/CA de §S4.16.18.B.2.

*(v1.22.10 — revue S4-7b PASS sur l'arbre de travail ; dérive approuvée et UNE lacune corrigée
avant commit ; ce bloc PRIME sur les blocs précédents de (b).)*
- **Dérive approuvée par l'orchestrateur** : drapeau `--egress-mode {deny-internal,allowlist}`
  (remplace `--mode` PARTOUT dans (b) : un préfixe `--mode` serait ambigu avec les options
  globales `--model*` ; `allow_abbrev` de l'analyseur INCHANGÉ) ; `runner/egress.py` importe aussi
  `pathlib` (`RESOLV_CONF`) ; nom `_ADDRESS_LABEL` pour l'étiquette DNS de l'adresse e-mail
  (`runner/config.py`) ; le chargement des cartes attrape aussi `yaml.YAMLError` (⇒ 2) ; rôles
  `llm endpoint #<n>` / `tokenizer endpoint #<n>` numérotés par le RANG de la carte distincte ;
  ordre des notes = notes d'allow dans l'ordre TRIÉ de `allow`, puis avertissements dans leur
  ordre de génération ; zone IPv6 (`%eth0`) retirée du CIDR d'un résolveur (`fe80::1/128`).
- **LACUNE CORRIGÉE — un actif de scope ne rouvre jamais une plage interdite** *(décision
  orchestrateur)* : constaté — en deny-internal tout actif `IP`/`CIDR` qui RECOUPE une plage
  interne est autorisé EN ENTIER, et `Allow` l'emporte sur `Deny` : un actif `169.254.169.254`,
  `169.0.0.0/8` ou `0.0.0.0/0` rouvrait les métadonnées (et `0.0.0.0/0` TOUTES les plages
  internes). Règle EXACTE (`runner/egress.py`), appliquée dans LES DEUX modes, AVANT tout
  `allow()` :
```python
NEVER_ALLOW: tuple[str, ...] = (
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "fe80::/10", "ff00::/8")
METADATA_ADDRESSES: tuple[str, ...] = (
    "169.254.169.254/32", "169.254.170.2/32", "fd00:ec2::254/128", "100.100.100.200/32")
_NEVER: tuple[_Net, ...] = tuple(ipaddress.ip_network(n) for n in NEVER_ALLOW)
_METADATA: tuple[_Net, ...] = tuple(ipaddress.ip_network(n) for n in METADATA_ADDRESSES)
_LINK_LOCAL: tuple[_Net, ...] = (ipaddress.ip_network("169.254.0.0/16"),
                                 ipaddress.ip_network("fe80::/10"))

def _hits(net: _Net, ranges: Sequence[_Net]) -> bool:
    return any(net.version == r.version and net.overlaps(r) for r in ranges)

def _check_endpoint(net: _Net, role: str, *, resolver: bool) -> None:
    """`net` = /32 ou /128 d'un endpoint (LLM, tokenizer, webhook, SMTP) ou d'un résolveur."""
    if _hits(net, _METADATA):
        raise EgressError(f"{role} is a cloud metadata address: never allowed"
                          + (" (point /etc/resolv.conf at the systemd-resolved stub "
                             "127.0.0.53)" if resolver else ""))
    if _hits(net, _NEVER) and not (resolver and _hits(net, _LINK_LOCAL)):
        raise EgressError(f"{role} lies in a never-allowed range "
                          "(link-local, multicast, reserved)")

def _check_asset(net: _Net, alias: str) -> None:
    """Actif IP/CIDR/URL-à-IP, OU adresse résolue d'un hôte exact du scope (allowlist)."""
    if _hits(net, _NEVER) or _hits(net, _METADATA):
        raise EgressError(f"scope of {alias}: an asset overlaps a never-allowed range "
                          "(link-local/metadata, multicast, reserved): narrow the scope")
    if _internal(net) and not any(net.version == r.version and net.subnet_of(r)
                                  for r in _INTERNAL):
        raise EgressError(f"scope of {alias}: an asset spans beyond an internal range: "
                          "narrow it to the internal part you are authorised to test")
```
  Câblage EXACT dans `plan_egress` : chaque `net` de `_lookup(endpoint.host, …)` passe par
  `_check_endpoint(net, endpoint.role, resolver=endpoint.role.startswith("dns resolver #"))`
  AVANT `allow` ; chaque `asset_net` (et, en allowlist, chaque adresse résolue d'un hôte exact du
  scope) passe par `_check_asset(net, alias)` AVANT `allow`. Sémantique : (1) AUCUNE source
  (actif, endpoint, résolveur) ne met dans `IPAddressAllow=` une adresse de
  `METADATA_ADDRESSES` ; (2) seule exception à `NEVER_ALLOW` : un RÉSOLVEUR de `resolv.conf`
  lien-local (`169.254.0.0/16`, `fe80::/10`), et seulement son adresse EXACTE (`/32`, `/128`) —
  légitime sur certains hôtes (AWS `169.254.169.253`, RDNSS `fe80::1`) ; JAMAIS depuis un actif
  de scope ni un endpoint ; un résolveur en `0.0.0.0/8`, multicast ou `240.0.0.0/4` ⇒ 2 ; un
  résolveur égal à une adresse de métadonnées (GCP utilise `169.254.169.254` comme DNS) ⇒ 2 avec
  le remède « stub systemd-resolved » (le stub tourne HORS du cgroup) ; (3) un actif qui recoupe
  une plage interne n'est admis que s'il est INCLUS dans UNE plage interne (`subnet_of`, égalité
  comprise : `10.0.0.0/8` admis, `10.0.0.0/7`, `172.0.0.0/8`, `0.0.0.0/0` refusés) ; (4) un actif
  public (hors plages internes) : aucune ligne en deny-internal, autorisé en allowlist. Le
  message nomme l'ALIAS ou le RÔLE, jamais l'adresse ni l'hôte.
  **Tests** (`tests/test_runner_egress.py`, sorties exactes) : actif `169.254.169.254`,
  `169.0.0.0/8`, `0.0.0.0/0`, `10.0.0.0/7`, `172.0.0.0/8`, `224.0.0.1`, URL `http://[fe80::1]/`
  ⇒ 2 dans les DEUX modes ; actif `10.0.0.0/8` ⇒ `allow 10.0.0.0/8` ; `10.1.2.0/24` ⇒ autorisé ;
  `203.0.113.0/24` ⇒ aucune ligne (deny-internal) / autorisé (allowlist) ; résolveur
  `169.254.169.253` ⇒ `169.254.169.253/32` ; `fe80::1%eth0` ⇒ `fe80::1/128` ; résolveur
  `169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `224.0.0.251` ⇒ 2 ; endpoint LLM
  `169.254.10.10` ⇒ 2 ; endpoint LLM NOMMÉ résolvant en `169.254.169.254` ⇒ 2 ; hôte exact du
  scope résolvant en `169.254.169.254` (allowlist) ⇒ 2 ; PROPRIÉTÉ sur tout plan rendu : aucune
  entrée de `allow` ne recoupe `METADATA_ADDRESSES`, et toute entrée qui recoupe `NEVER_ALLOW`
  est un `/32`|`/128` lien-local issu d'un résolveur. **Mutants** : `_check_asset` retiré ⇒ actif
  `169.254.169.254` rouge ; clause `subnet_of` retirée ⇒ `10.0.0.0/7`/`172.0.0.0/8` rouges ;
  contrôle métadonnées des résolveurs retiré ⇒ résolveur `169.254.169.254` rouge ; exception
  lien-local des résolveurs retirée ⇒ `169.254.169.253`/`fe80::1` rouges (attendus autorisés) ;
  `_check_endpoint` retiré ⇒ LLM `169.254.10.10` rouge ; exception étendue aux actifs ⇒ actif
  `169.254.169.254` rouge.
- **Runbook §9 (corrections)** : (a) rendu dans un dossier PRIVÉ, `sudo` cohérent :
  ```bash
  D="$(mktemp -d)"                               # 0700, propre à l'opérateur
  sudo -u bughunter sh -c 'set -a; . /etc/bughunter/runner.env; set +a
    export BUGHUNTER_STATE_DIR=/var/lib/bughunter/state
    exec /opt/bughunter/.venv/bin/bughunter runner egress --config /etc/bughunter/runner.yaml' \
    > "$D/50-egress.conf"
  less "$D/50-egress.conf"                       # relire chaque ligne
  sudo install -d -o root -g root -m 0755 /etc/systemd/system/bughunter-runner.service.d
  sudo install -o root -g root -m 0644 "$D/50-egress.conf" \
       /etc/systemd/system/bughunter-runner.service.d/50-egress.conf
  rm -r "$D"
  sudo systemctl daemon-reload
  sudo systemctl restart bughunter-runner
  sudo systemctl show bughunter-runner -p IPAddressDeny -p IPAddressAllow
  ```
  (b) **sonde DANS le cgroup même du runner** (le service doit tourner ; un `systemd-run`
  séparé n'a pas le même cgroup) — la sonde rejoint le cgroup feuille du service puis abandonne
  les privilèges :
  ```bash
  CG="/sys/fs/cgroup$(systemctl show -P ControlGroup bughunter-runner)"
  sudo sh -c 'echo $$ > "$1/cgroup.procs" && exec setpriv --reuid=bughunter --regid=bughunter \
    --clear-groups curl -sS -m 5 http://169.254.169.254/' sh "$CG"   # DOIT échouer
  ```
  (même procédé avec l'endpoint LLM : DOIT réussir) ; (c) la recherche de l'avertissement BPF
  est CONSERVÉE (`journalctl -u bughunter-runner | grep -i bpf`) ; (d) shakedown sous le drop-in :
  une recon, un appel LLM et une notification réussissent. Le test I74 (« aucun script du dépôt
  ne nomme `systemctl` ») est inchangé : ces commandes vivent dans le runbook seulement.

#### S4.16.5 S4-8 — suspension par gate, opt-in par campagne *(décision par défaut D5)*
**Analyse** : A1 — tant qu'un item approuvé est dispatchable, aucun gate ne s'ouvre ; la perte
réelle est la SÉRIALISATION A2/J1 (les leads de la première recon attendent la fin de TOUS les
tours `after_recon`, et un pending arrête tout le run). Un checkpoint PAR ITEM est rejeté (volume
de revues et de notifications, gain nul sur A1). Retenu : **au plus un pending PAR GATE**, en
**opt-in** ; défaut = §S1.9 INCHANGÉ (goldens intacts).
```python
# campaign/model.py
Gating = Literal["campaign", "per_gate"]; GATINGS: tuple[str, ...] = ("campaign", "per_gate")
class CampaignConfig:                  # champ AJOUTÉ EN FIN, gelé à `campaign run`
    gating: Gating = "campaign"
    def to_record(self) -> dict[str, Any]: ...    # OMET "gating" quand == "campaign"
    def full_record(self) -> dict[str, Any]: ...  # to_record() | {"gating": self.gating}, toujours
    # from_record : clés connues = set(cls().full_record()) (J2) ; absente ⇒ "campaign" ;
    # non-str ⇒ TypeError ; ∉ GATINGS ⇒ ValueError
# campaign/store.py
def put_checkpoint(self, ck: Checkpoint, *, per_gate: bool = False) -> Checkpoint: ...
    # per_gate ⇒ refus (ValueError « another checkpoint is already pending for this gate ») d'un
    # second pending du MÊME (campagne, gate) ; sinon règle actuelle (un pending par campagne)
def pending_checkpoints(self, campaign_id: str) -> list[Checkpoint]: ...   # NOUVEAU, triés par id
def pending_checkpoint(self, campaign_id: str) -> Checkpoint | None: ...
    # ≤ 1 pending ⇒ INCHANGÉ ; > 1 ⇒ ValueError(« several checkpoints are pending for this
    # campaign; use pending_checkpoints »)
# campaign/checkpoints.py : open_checkpoint passe per_gate=(meta.config.gating == "per_gate")
# campaign/engine.py (publics, dans __all__) — PURS, source UNIQUE partagée moteur/CLI/runner
def has_dispatchable(items: list[WorkItem]) -> bool: ...
    # même logique que _Engine.select (délégation, comme next_pick_is_recon) : non vide
def openable_gates(items: list[WorkItem], pendings: Sequence[Checkpoint],
                   gates: frozenset[Gate]) -> tuple[Gate, ...]: ...
    # dans l'ordre ("after_recon", "before_hunt") : gate ∈ gates, aucun pending de CE gate, et ≥ 1
    # item en attente de ce gate (mêmes prédicats que `idle` : to_recon non approuvé ; to_hunt ou
    # to_validate mutant non approuvé) dont l'id n'est dans AUCUN pending ; before_report jamais
def must_wait(items: list[WorkItem], pendings: Sequence[Checkpoint],
              gates: frozenset[Gate]) -> bool: ...
    # bool(pendings) and not has_dispatchable(items) and not openable_gates(items, pendings, gates)
```
**Moteur, `gating == "per_gate"` seulement** (sinon code actuel) : `run()` remplace le retour
immédiat `engine.py:269-271` par : `pendings = store.pending_checkpoints(id)` ; `must_wait(…)` ⇒
`result(10, "paused", pendings[0].id)` SANS écriture (A3 conservé) ; sinon la boucle tourne.
`idle()` : pour chaque gate de `openable_gates(…)` ⇒ `open_checkpoint` (les deux peuvent s'ouvrir
au même `idle`) ; puis s'il existe ≥ 1 pending (anciens + nouveaux) ⇒ `finish(10, "paused",
<plus petit id pending>)` ; sinon chemin actuel (`reports()`, 11, 0). `before_report` ne s'ouvre
donc jamais tant qu'un pending existe. Les items d'un pending ne sont ni sélectionnés (non
approuvés) ni re-gatés.
**CLI** : `--gating {campaign,per_gate}` ajouté au groupe de flags de config partagé par `campaign
run|resume` ; `"gating"` ajouté à `cli._CONFIG_FLAGS` ; `_config_drift` lit `frozen.full_record()`
(un `resume --gating per_gate` sur une campagne `campaign` ⇒ dérive ⇒ 2 ; `--unattended` le
refuse comme tout flag de config). Lectures migrées vers `pending_checkpoints` : `cli.py:1681-
1687` (résumé de fin : une ligne par pending), `cli.py:2026`/`2047` (`campaign status` : JSON
`pending_checkpoint` INCHANGÉ = le plus petit id ; clé `pending_checkpoints` = liste
`{"id","gate","items"}` AJOUTÉE seulement si `per_gate` ; texte : une ligne par pending),
`cli.py:2174` (`campaign review` sans id : 0/1 pending ⇒ INCHANGÉ ; > 1 ⇒ exit 2, « several
checkpoints are pending (<ids>): pass one — bughunter campaign review <t> <ck_id> »).
`approve|reject <ck>` INCHANGÉS.
**Non surveillé** (`cli.py:1961`, étape 3) : `per_gate` ⇒ `must_wait(items, pendings, gates)` ⇒
10, RIEN écrit ; sinon reprise (append `CardUse`) ; `campaign` ⇒ INCHANGÉ. Gates exigés INCHANGÉS.
**Runner** : `CampaignView` gagne EN FIN `pendings: tuple[tuple[str, Gate, int], ...] = ()`,
`gating: Gating = "campaign"`, `dispatchable: bool = False` ; `read_view` (`views.py:77-79`)
remplit `pendings` (tous, triés par id), `pending = pendings[0] if pendings else None`,
`dispatchable = has_dispatchable(items) or bool(openable_gates(…))` ; `views.fingerprint(…, *,
per_gate: bool = False, pendings=())` : `per_gate` faux ⇒ document IDENTIQUE à aujourd'hui,
vrai ⇒ document actuel + `[list(p) for p in pendings]` ; éligibilité (`plan.py:122`) : non
éligible si `view.pending is not None and not (view.gating == "per_gate" and view.dispatchable)` ;
`checkpoint_pending` émis pour CHAQUE pending (clé `ck:<id>`) ; `views.pending_checkpoint(t)` et
`review_queue` (`views.py:92-99`, `:140`) : une entrée par pending.
**Jamais d'auto-approbation** : aucun nouveau chemin de décision ; un checkpoint ne passe `decided`
que par `campaign approve|reject` ; garde AST I68 inchangée (`put_checkpoint` reste interdit dans
`runner/**`).
*(v1.22.11 — S4-8 relu contre main `ca31dff` ; ce bloc PRIME sur le texte ci-dessus.)*
- **Lignes actuelles** : `campaign/engine.py:268-271` (`run` : pending ⇒ retour immédiat),
  `:375-377` (`recon_ready`), `:379-387` (`mutating`/`validate_ready`), `:389-398` (`select`),
  `:452-474` (`idle`/`gate`), `:645` (`next_pick_is_recon`) ; `campaign/store.py:238-252`
  (`put_checkpoint`), `:261` (`pending_checkpoint`) ; `campaign/checkpoints.py:86`
  (`open_checkpoint` → `put_checkpoint`) ; `cli.py:1162` (`_CONFIG_FLAGS`), `:1206-1208`
  (`_config_drift` lit `frozen.to_record()`), `:1703-1709` (résumé 10), `:1987-1991` (étape 3 non
  surveillée), `:2068`/`:2089` (`campaign status`), `:2218` (`campaign review` sans id) ;
  `runner/views.py:36-40` (`fingerprint`), `:63-87` (`read_view`), `:92-99`
  (`pending_checkpoint`), `:131-140` (`review_queue`) ; `runner/plan.py:109-114`
  (`_pending_event`), `:117-123` (`_eligible`), `:164-171` (premier pending vu).
- **DÉRIVE CORRIGÉE — « dispatchable » dépend des verticales** : `select`/`idle` utilisent
  `self.mutating(item)` (`engine.py:379-387`), propriété d'EXÉCUTION de la verticale (sqli :
  mutante ssi second ordre actif avec un setter, `orchestrator/verticals.py:742`) : une fonction
  PURE sur les items seuls ne peut pas la connaître. Contrat EXACT :
  ```python
  # campaign/engine.py (publics, dans __all__)
  def has_dispatchable(items: list[WorkItem], *,
                       mutating: Callable[[WorkItem], bool]) -> bool: ...
      # EXACT (moteur seulement) : recon_ready(items) non vide, OU un `to_validate` avec
      # approved_by OU non mutating(i), OU un `to_hunt` approuvé — même logique que `select`
  def openable_gates(items: list[WorkItem], pendings: Sequence[Checkpoint],
                     gates: frozenset[Gate], *,
                     mutating: Callable[[WorkItem], bool]) -> tuple[Gate, ...]: ...
      # EXACT (moteur) : mêmes prédicats d'attente que `idle`, items d'un pending exclus
  def must_wait(items, pendings, gates, *, mutating) -> bool: ...
      # bool(pendings) and not has_dispatchable(...) and not openable_gates(...)
  def may_progress(items: list[WorkItem], pendings: Sequence[Checkpoint]) -> bool: ...
      # SUR-APPROXIMATION sans verticales (runner, CLI) : un item d'état `to_recon`,
      # `to_hunt` ou `to_validate` dont l'id n'est dans AUCUN checkpoint pending
  ```
  `_Engine.select` et `_Engine.idle` délèguent aux fonctions exactes avec `mutating=self.mutating`
  (source unique). Le runner (`CampaignView.dispatchable`) et l'étape 3 non surveillée utilisent
  `may_progress` : jamais de sous-approximation (aucun blocage), au pire UN lancement qui sort en
  10 par changement d'empreinte (l'empreinte ne change pas sur une sortie 10 : aucune boucle ;
  une `CardUse` de trop, hyp. 245) ; le moteur décide EXACTEMENT : `run` (mode `per_gate`) calcule
  `must_wait(self.items(), store.pending_checkpoints(id), gates, mutating=self.mutating)` AVANT
  toute écriture ⇒ `result(10, "paused", pendings[0].id)` sans écriture.
- **CLI exacte** : `--gating {campaign,per_gate}` ajouté au groupe de flags de config partagé par
  `campaign run|resume` (défaut `None`) et `"gating"` en FIN de `_CONFIG_FLAGS` ; `_config_drift`
  lit `frozen.full_record()` (au lieu de `to_record()`) ; `_campaign_config` inchangé
  (`from_record` accepte `gating`) ; `campaign status` : `"config": meta.config.to_record()`
  (`cli.py:2074`) reste `to_record()` (la clé n'apparaît que pour `per_gate`, octets du golden
  inchangés) ; étape 3 non surveillée (`cli.py:1987`) : `per_gate` ⇒ `pendings =
  store.pending_checkpoints(meta.id)` et `pendings and not may_progress(items, pendings)` ⇒ 10,
  message actuel avec le premier pending, RIEN écrit ; `campaign` ⇒ code actuel.
- **Runner exact** : `read_view` remplit `pendings` (tous les pending triés par id), `pending =
  pendings[0] if pendings else None`, `gating = meta.config.gating`, `dispatchable =
  may_progress(items, pending_cks)` ; `fingerprint(…, *, per_gate=False, pendings=())` ;
  `_eligible` (`plan.py:123`) : `view.pending is not None and not (view.gating == "per_gate" and
  view.dispatchable)` ⇒ non éligible ; `_pending_event` et le bloc « premier pending vu »
  (`plan.py:109-114`, `:164-171`) itèrent sur `view.pendings or (view.pending,)` (un
  `checkpoint_pending` par id, clé `ck:<id>`) ; `review_queue` (`views.py:131-140`) : une entrée
  par pending ; `views.pending_checkpoint(t)` devient `views.pending_checkpoints(t) ->
  list[Checkpoint]` (lecture seule, `[]` si illisible) — appelée seulement par `review_queue`.
- *(v1.22.13, DÉFAUT CORRIGÉ — blocage du runner)* Sous `per_gate`, après qu'un humain a décidé
  UN de plusieurs checkpoints pending, le bloc « premier pending vu » de `plan_tick`
  (`runner/plan.py`, condition `view.readable and view.pending is not None and view.fingerprint
  != st.wait_fingerprint`) posait `wait_fingerprint` = la NOUVELLE empreinte, et `_eligible`
  (`last_exit == 10` et empreinte == `wait_fingerprint`) ne relançait plus avant que TOUS les
  pending soient décidés — contraire à hyp. 245. Correctif EXACT : la condition de ce bloc devient
  `view is not None and view.readable and view.pending is not None and view.fingerprint !=
  st.wait_fingerprint and not (view.gating == "per_gate" and view.dispatchable)` ; dans ce cas
  (per_gate avec travail possible) aucune empreinte n'est mémorisée par ce bloc, la cible reste
  éligible, et les événements `checkpoint_pending` proviennent de `on_exit(10)` (dédupliqués par
  `ck:<id>`). Toujours AU PLUS un lancement qui sort en 10 par action humaine (l'enfant fixe
  l'empreinte à sa sortie 10). Test : deux pendings (`after_recon` et `before_hunt`) sur une
  campagne `per_gate`, l'humain approuve `after_recon` (items approuvés hors de l'autre pending)
  ⇒ au tick suivant, la cible est LANCÉE ; puis enfant qui sort en 10 sans progrès ⇒ aucune
  relance avant la prochaine action humaine. Mutant : clause `not (per_gate and dispatchable)`
  retirée ⇒ aucun lancement ⇒ rouge.
- *(v1.22.13)* **`review_queue` avec plusieurs pendings** : les commandes proposées pour une
  cible qui en a plusieurs incluent l'id — `bughunter campaign review <t> <ck_id>` (puis
  `approve|reject <t> <ck_id>`) — puisque `campaign review <t>` sans id sort en 2 dans ce cas ; un
  seul pending : commandes INCHANGÉES. Test : deux pendings ⇒ chaque entrée porte son `ck_id`
  dans `review` ; mutant (commande sans id) ⇒ rouge.
- *(v1.22.13)* **Dérive ACCEPTÉE** : `campaign/__init__` exporte `Gating` (exigé par
  `test_plan_module_is_pure`) ; README + runbook §6 : un paragraphe `--gating per_gate` ; libellés
  du résumé/statut : indice multi-pending `campaign review <t> <ck_id>`, id dans l'indice de
  `campaign status` SEULEMENT quand plusieurs pendings ; `fingerprint(…, per_gate=False,
  pendings=())` laisse le document par défaut INCHANGÉ ; message de `from_record` « (one of
  campaign, per_gate) ».
- *(v1.22.13)* **Cas limite ACCEPTÉ (aucune approbation possible)** : sous `per_gate`, la
  re-vérification du moteur (`recheck`/réconciliation) peut retirer ou déplacer un item qu'un
  checkpoint pending détient (p. ex. `SCOPE_REVOKED`) ; l'approuver échoue alors
  (`IllegalTransition`/`_not_approvable`), le REJETER fonctionne — l'humain rejette et le moteur
  continue. Jamais d'approbation implicite ; documenté dans le runbook §6.
- *(v1.22.14 — revue S4-8, 1er passage BLOCK B1/B2 corrigés par l'ingénieur ; re-revue en
  cours ; arbre de travail lu : `campaign/engine.py`, `cli.py`, `runner/plan.py`)*
  - **(a) I84 « 10 sans écriture »** désormais exercé par `tests/test_campaign_per_gate.py::
    test_must_wait_writes_nothing_even_when_the_loop_would` (cas où la boucle aurait écrit).
  - **(b) Runbook §6** : la phrase du cas limite (item retiré par le moteur alors qu'un pending le
    détient ⇒ seul le rejet fonctionne) est ajoutée.
  - **(c) N2** : l'indice de l'étape 3 non surveillée affiche `next: bughunter campaign review <t>
    <ck_id>` (substituant LITTÉRAL `<ck_id>`) quand plusieurs pendings ; INCHANGÉ avec un seul.
  - **(d) N4 — durcissement** : sous `per_gate`, un item DÉTENU par un checkpoint pending n'est
    JAMAIS dispatché, même si le drapeau `mutating` de sa verticale change entre deux runs.
    Interface (ajout, défaut = comportement précédent) : `has_dispatchable(items, *, mutating,
    pendings=())` ; fonction pure `_unheld(items, pendings)` (items moins ceux d'un pending ;
    `items` tel quel si aucun) ; méthode `_Engine.unheld(items)` (`per_gate` ⇒
    `_unheld(items, store.pending_checkpoints(id))`, sinon `items`) ; la boucle appelle
    `self.select(self.unheld(items))` ; `must_wait` passe `pendings` à `has_dispatchable` ; gating
    `campaign` INCHANGÉ ; `may_progress` INCHANGÉ (sur-approximation, hyp. 245).
  - **(e) N5** : `_Engine.validate_ready` RETIRÉ (code mort) ; I19 (rejeu mutant soumis à
    approbation) reste appliqué par la fonction pure `_select` (`engine.py:180`).
  - **(f) N3 — résiduel ACCEPTÉ** (§S4.15.D.17) : pour une campagne `per_gate` qui a du travail
    hors de ses pendings, `checkpoint_pending` n'est émis qu'à une sortie 10 d'un lancement (le bloc
    « premier pending vu » ne s'applique plus, v1.22.13) ; si la cible ne peut pas être lancée
    (fenêtre, suspension, kill, `HALT` budget, marge horaire), un checkpoint ouvert par un run
    attended n'est pas notifié — mais `runner review` le liste ; le réémettre à chaque tick
    inonderait le journal d'événements.
- **Exceptions nominatives — re-vérifiées : AUCUNE** (golden S4-0 `tests/golden/
  s4_state_files.json` et `tests/test_s4_golden.py` en mode `campaign` ; I15 `test_campaign_
  admission.py:334-362` ; I17 `test_campaign_engine.py:132-157` ; `test_campaign_store.py:326-342` ;
  `test_cli_campaign.py:388-397` (DRIFT) et `:550` (config gelée = `to_record()` sans `gating`) ;
  `CampaignView(...)` construit par mots-clés dans `test_runner_plan.py:55` et
  `test_request_journal.py:1320` (champs ajoutés EN FIN à défaut) ; aucun test ne définit de faux
  `pending_checkpoint`/`put_checkpoint`).

#### S4.16.6 Invariants (suite — chacun mutation-testé sur copie jetable §S1.5.8)
Rattachement : I77–I79, I85 → S4-6 ; I80, I81 → S4-5 (I81 rejoué en S4-7a) ; I82 → S4-7a ; I83
→ S4-7b ; I84 → S4-8 ; I76 (étendu) et I59–I62 rejoués par CHAQUE unité.
- **I77 Journal write-ahead** : non surveillé, transport espion qui lit le journal AU MOMENT de
  l'appel ⇒ la ligne `send` de cette requête y est déjà ; `open` ou `_append` simulés en échec ⇒
  `Halt(JOURNAL_UNAVAILABLE)` ⇒ 18 `paused`, `MockTransport` à 0, `sent_count` inchangé, item
  inchangé (statut, `attempts`) ; `after_send` en échec ⇒ la requête SUIVANTE arrête (18) ;
  écriture d'un refus/arrêt en échec ⇒ exception levée IDENTIQUE à celle d'avant
  (`ScopeViolation`/`Halt` d'origine) ; recon : ligne `start` avant `run`, refus ⇒ 126 + ligne
  `refused`, outil qui lève ⇒ `done` à `error` puis exception d'origine. (Écriture après le
  transport ⇒ rouge ; échec avalé ⇒ rouge ; exception de refus remplacée ⇒ rouge.)
  *(v1.22.1)* **Valeurs cibles non bloquantes** : réponse `MockTransport` au code 0, 99, 600 ou
  999 ⇒ ligne `done` à `"status": null`, journal NON cassé, requête SUIVANTE émise (aucun 18,
  aucune suspension) ; transport qui lève une exception de classe à nom non ASCII
  (`type("Érreur", (httpx.TransportError,), {})`) ou de nom > 64 car. ⇒ `"error": "Exception"`,
  MÊME exception relevée, requête suivante émise ; URL contenant `\udcff`, `\u009b` ou un IDN ⇒
  ligne `send` écrite (url ASCII : le caractère U+DCFF devient les six caractères ASCII `\udcff`),
  requête présentée au transport ;
  outil recon à `argv[0]` non conforme ⇒ `tool: "other"` ; `validate_request_record` rejette
  toujours, sur des enregistrements construits à la main, `status` 600/`True`/`"200"`, une
  `error` non conforme et une `url` non ASCII. (Normalisation retirée ⇒ 18 ⇒ rouge ; validation
  assouplie ⇒ rouge.)
- **I78 Journal sans fuite** : e2e non surveillé avec canaris (valeur d'`Authorization`, cookie,
  valeur de query, corps, chaîne n'existant que dans `Decision.detail`, `Halt.detail`, userinfo,
  fragment, argument et stdin d'outil recon ; *(v1.22.2)* les canaris de §S4.16.13.B dans des
  lignes `send` ET `refused`/`halted`) ⇒ AUCUN octet canari dans `requests/*` ; chaque ligne
  valide au schéma EXACT ; `url == scrub_request_url(url)`, ASCII et `len ≤ 512` (URL de 2000
  car. ⇒ exactement 512, suffixe ASCII `...[TRUNCATED]` compris, v1.22.1) ; `error` = nom de type. AST : aucun module de `orchestrator/`,
  `llm/`, `agents/`, `memory/`, `mcp/`, `campaign/` n'importe `tools.requestlog` (jamais relu
  vers un LLM). (URL brute ⇒ rouge ; `detail` journalisé ⇒ rouge.)
- **I79 Journal : empreinte, écrivains, rotation** : commandes attended (liste I76 (b)) ⇒ aucun
  `requests/` ; goldens S1a/I29/S3-0/S4-0 verts sans régénération ; AST : écrivains de
  `tools/requestlog.py` = EXACTEMENT `{RequestJournal.open, RequestJournal._append,
  RequestJournal._rotate}`, aucun ne nomme `RUNNER_DIRNAME`/`".runner"` ; `RequestJournal(` n'est
  appelé que dans `cli._cmd_campaign_resume_unattended` ; pending ⇒ 10, gates manquants ⇒ 2,
  pré-vol 14–17 ⇒ AUCUN journal ouvert ; rotation à `requests_max_bytes` en gardant
  `requests_keep` fichiers ; queue déchirée réparée ; `runner requests` ⇒ arborescence identique ;
  config hors bornes (`requests_max_bytes` 65535 / 2^30+1, `requests_keep` 0 / 101) ⇒ 2.
- **I80 Webhook épinglé** : chaque POST vise EXACTEMENT l'URL (MockTransport enregistreur), au
  plus un par notification ; 3xx ⇒ échec, une seule requête ; `trust_env=False` même avec
  `HTTPS_PROXY` posé ; client injecté `trust_env=True` ou `follow_redirects=True` ⇒ `ValueError` ;
  en-têtes EXACTS ; corps = JSON canonique, clés == `PAYLOAD_KEYS`, ≤ 4096 ; réponse à
  `Content-Length` menteur lue ≤ 4096 ; URL et jeton (canaris) absents de toute exception, de
  `events.jsonl`, de stderr ; `http://` vers un nom ou une IP publique ⇒ 2 ;
  `http://100.64.1.2/h` et `http://127.0.0.1:8/h` acceptés ; userinfo, fragment,
  `https://169.254.169.254/` ⇒ 2 ; endpoint couvert par le scope d'une cible ⇒ 2 ; variable
  absente/vide ⇒ 2 SANS `state/.runner/` créé ; `channels` sans `log` ⇒ 2.
- **I81 Notification non bloquante et bornée** : canal qui « dure » (horloge factice avancée par
  le faux canal) ⇒ aucun payload COMMENCÉ après `NOTIFY_SEND_BUDGET_S`, reste reporté sans
  tentative comptée ; échec ⇒ `notify_failed` de `detail` `canal:Type` ; ≤ `NOTIFY_MAX_RETRIES`
  réessais ; un réessai webhook ne renvoie PAS le log (fan-out) ; sortie 16 et kill rejoués avec
  webhook : `HALT`/arrêt persisté AVANT l'envoi (espion) ; config `[log]` ⇒ `LogNotifier` exact,
  aucun `httpx.Client` ni `smtplib.SMTP` construit (espions) *(v1.22.5 : la clause « `runner.
  channels` non importé » est RETIRÉE — `cli` importe `resolve_channels` au niveau module ;
  la propriété utile est « aucun client construit, aucune variable lue, aucun `scope.json` lu »
  pour `[log]`)* ;
  I74 étendu : `TimeoutStopSec ≥ stop_grace_s + 3 × NOTIFY_SEND_BUDGET_S`. *(v1.22.6)* + clauses
  §S4.16.15 : ligne journald de CHAQUE payload dans le même appel `_notify` même budget épuisé ;
  `log` livré avant tout canal réseau quel que soit l'ordre configuré ; `runner release` résout
  les canaux et vérifie les endpoints AVANT toute persistance ; notificateurs fermés.
- **I82 E-mail** : échec STARTTLS ⇒ ni `login` ni `send_message` ; `login` jamais avant TLS ;
  `security: none` vers un hôte non bouclage, ou avec identifiants ⇒ 2 ; CR/LF dans une adresse ⇒
  2 ; en-têtes EXACTS (From, To, Subject, Date, Message-ID au domaine `bughunter.invalid`),
  `local_hostname == "localhost"` ; objet et corps construits de la charge utile SEULEMENT
  (canaris absents) ; identifiants absents de toute exception/journal.
- **I83 Égression rendue** : `plan_egress`/`render_dropin` déterministes (même entrée ⇒ mêmes
  octets, golden texte) ; deny-internal contient CHAQUE plage de `INTERNAL_RANGES` ; allow =
  EXACTEMENT `localhost` + adresses internes des endpoints + actifs IP/CIDR internes ; hôte du
  scope résolvant en `10.x` ⇒ NON autorisé ; allowlist + `WILDCARD_DOMAIN` ⇒ 2 ; allowlist +
  `--no-resolve` avec un hôte ⇒ 2 ; `runner egress` n'écrit rien (arborescence identique),
  résolveur factice seul (anti-socket), sortie sans nom de cible, hôte d'endpoint, URL ni secret
  (canaris) ; aucun commentaire en fin de ligne ; unit livrée inchangée ; I59–I62 verts.
- **I84 Suspension par gate opt-in** : défaut ⇒ `campaign.json` sans clé `gating` (octets
  identiques), golden S4-0 vert ; `full_record` contient toujours `gating` ; `per_gate` : second
  pending du MÊME gate refusé, pending d'un AUTRE gate accepté ; `pending_checkpoint` avec deux
  pendings ⇒ `ValueError` ; le moteur exécute les items approuvés pendant qu'un pending attend ;
  un gate déjà pending n'est pas rouvert ; `before_report` jamais ouvert tant qu'un pending
  existe ; aucun checkpoint `decided` écrit par le moteur ou le runner ; `must_wait` ⇒ 10 et
  arborescence identique (moteur et non surveillé) ; runner : `per_gate` + `dispatchable` ⇒
  lancé, `campaign` + pending ⇒ jamais lancé ; `campaign review` sans id avec deux pendings ⇒ 2 ;
  `resume --gating per_gate` sur une campagne `campaign` ⇒ 2. (Repli silencieux sur le premier
  pending ⇒ rouge ; règle par gate omise ⇒ rouge.)
- **I85 Code 18** : `HALT_EXIT["JOURNAL_UNAVAILABLE"] == 18`, `EXIT_JOURNAL == 18` (moteur et
  runner) ; `on_exit` 18 ⇒ `suspended == "journal"`, `consecutive_errors` inchangé,
  `target_suspended` critical, aucune relance avant `runner release --target` ; `runner.json` à
  `suspended: "journal"` relu valide ; codes 0–17 et 130 inchangés ; `campaign status` affiche le
  motif 18.

#### S4.16.7 Plan de tests (nouveaux fichiers ; existants inchangés hors §S4.16.8)
| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_request_journal.py` | S4-6 | I77, I78, I79, I85, `runner requests` (harnais `tests/_unattended_rig.py`) |
| `tests/test_runner_webhook.py` | S4-5 | I80, I81 |
| `tests/test_runner_email.py` | S4-7a | I82, I81 (e-mail) |
| `tests/test_runner_egress.py` | S4-7b | I83 |
| `tests/test_campaign_per_gate.py` | S4-8 | I84 |
Fonctions APPENDUES (aucune existante modifiée hors §S4.16.8) : `tests/test_s4_disk_footprint.py`
(I76 étendu à chaque unité) ; `tests/test_systemd_unit.py` (S4-5 : marge `TimeoutStopSec` ; S4-7b :
phrases du runbook « runner egress », « 50-egress.conf », « deny-internal », « allowlist »). Fixture
anti-socket sur chaque nouveau fichier ; aucun vrai SMTP, webhook, DNS ni `systemctl`.

#### S4.16.8 Exceptions nominatives (liste FERMÉE, établie par grep au 2026-12-01)
Seules ces modifications de tests existants sont autorisées ; dans chacune, RIEN d'autre que la
ligne citée ne change ; tout autre test rouge ⇒ reviewer AVANT modification.
**S4-6**
1. `tests/test_halt_killswitch.py:163-164` (`test_halt_is_a_base_exception_with_the_frozen_exit_
   table`) — le dictionnaire attendu gagne `"JOURNAL_UNAVAILABLE": 18` (`:165-167` inchangées).
2. `tests/test_halt_killswitch.py:846-847` (`test_runner_parser_has_only_kill_and_unkill`) —
   l'ensemble gagne `"requests"` ; `runner submit` ⇒ `SystemExit` CONSERVÉ.
3. `tests/test_s4_disk_footprint.py:321-323` (`test_runner_dir_appears_only_with_an_unattended_
   child`, branche `unattended`) — la liste attendue gagne `".runner/requests"` et
   `f".runner/requests/{CAMPAIGN}.jsonl"` (tri conservé).
4. `tests/test_unattended_resume.py:421-423` (`test_a_normal_unattended_resume_appends_one_card_
   use_and_runs`) — la liste gagne `".runner/requests"` et `f".runner/requests/{HOST}.jsonl"`.
**S4-5**
5. `tests/test_runner_loop.py:167` (`test_ast_runner_never_imports_nor_calls_an_approval_or_store_
   write`) — `== 8` devient `== 9` (`runner/channels.py`).
**S4-7a** *(v1.22.8 : corrigé — DEUX exceptions, dues aux tests livrés par S4-5)*
7a-1. `tests/test_runner_webhook.py:343` (paramètre de
   `test_invalid_notify_sections_exit_2_naming_the_key`) — `({"channels": ["log"], "email":
   {"host": "x"}}, "unknown key")` : `notify.email` devient une clé connue ; une section sans son
   canal donne le message nommant `notify.channels` ⇒ la correspondance attendue devient
   `"notify.channels"` (rien d'autre ; la ligne `:339` `[log, email]` sans section reste verte).
7a-2. `tests/test_runner_webhook.py:411` (`test_only_channels_imports_network_modules_in_runner`)
   — l'ensemble attendu devient `{"httpx": {"channels.py"}, "ssl": {"channels.py"}, "smtplib":
   {"channels.py"}, "email": {"channels.py"}}` (le reste de la fonction inchangé).
**S4-7b**
6. `tests/test_runner_loop.py:167` — `== 9` devient `== 10` (`runner/egress.py`).
7. `tests/test_halt_killswitch.py:847-848` *(v1.22.5 : ligne décalée par S4-6, qui y a ajouté
   `"requests"`)* — l'ensemble gagne `"egress"`.
7b-3. *(v1.22.8)* `tests/test_runner_webhook.py:411` — l'ensemble attendu gagne `"socket":
   {"egress.py"}` (`runner/egress.py` résout par `socket.getaddrinfo`).
**S4-7c** *(v1.22.11)* : 7c-1 — `tests/test_runner_egress.py:404` (fixture `setup`) :
`"canary-target.example": ["10.66.0.1"]` devient `["198.51.100.66"]`, et `:487-492`
(`test_runner_egress_allowlist_lists_the_webhook_ip_never_its_name`) : dans la liste attendue,
`"10.66.0.1/32"` est remplacé par `"198.51.100.66/32"` placé APRÈS `"198.51.100.9/32"`, et la note
attendue devient `"# allow 198.51.100.66/32: scope asset of t1"` (ce fichier, créé par S4-7b, est
commité dans `ca31dff` : c'est un test EXISTANT au sens de la règle). Rien d'autre.
**S4-8** : aucune (re-vérifié v1.22.11, §S4.16.5).
**Vérifiés SANS exception** : `tests/test_unattended_resume.py:493` (`channels: [webhook]` ⇒
message nommant `notify.channels`) et `:520` (`notify.webhook_url_env` reste « unknown key ») ;
`tests/test_runner_notify.py:92-100` (`notify.py` sans nouvel import de niveau 0 ; `channels`
importé en relatif, paresseusement) ; `tests/test_runner_loop.py:170-178` et `:290-295` (garde I68
et écrivains de `runner/**` : `channels.py`/`egress.py` n'ont AUCUN appel reconnu par `_is_write`
— donc ni `.replace`, `.open`, `.write_text`, `.unlink`… sur un nom — ni attribut `.put`, ni
constante interdite) ; `tests/test_halt_killswitch.py:636-649` (I63 : écrivains de
`requestlog` sans `.runner`) ; `tests/test_systemd_unit.py:374-378` (aucune chaîne `systemctl`
dans un module qui importe `os`/`subprocess`) et `:394-421` (phrases conservées) ;
`tests/test_s4_golden.py:500-503` ; **I15** `tests/test_campaign_admission.py:334-362`
(`_create_true_callers` ne regarde que `create=` et `**kwargs` vers `put` : le mot-clé
`per_gate=` de `put_checkpoint` n'y entre pas) ; `tests/test_campaign_store.py:326-342` (défaut
`per_gate=False` : un second pending d'un autre gate reste refusé) ; **I17**
`tests/test_campaign_engine.py:132-157` (gating par défaut) ; **I11**
`tests/test_cli_campaign.py:388-397` (`DRIFT` inchangé ; `--gating` ajouté sans modifier les
paramètres) ; `tests/test_runner_plan.py:253` (codes « autres » 3, 99 : 18 n'y figure pas).

#### S4.16.9 Unités de commit (ordre FIGÉ, D1/D4) et fichiers
| Unité | Commit | Fichiers |
|---|---|---|
| docs | `docs(plan): freeze S4 slice 2 (v1.22)` | `PLAN.md` SEUL |
| S4-6 | `feat(runner): durable per-request audit journal for unattended runs` | `security/{audit (NOUVEAU),halt,scope_guard,__init__}.py`, `tools/{requestlog (NOUVEAU),http}.py`, `orchestrator/recon_pipeline.py`, `campaign/engine.py` (`EXIT_JOURNAL`), `runner/{plan,state,config}.py` (ligne 18, `Suspension`, `logs.requests_*`), `cli.py` (câblage, `runner requests`, ligne de résultat et motif 18), `configs/runner.example.yaml`, `packaging/systemd/README.md` (code 18, `runner requests`) ; tests §S4.16.7 + exceptions 1–4 |
| S4-5 | `feat(runner): pinned webhook notifier with bounded delivery` | `runner/{channels (NOUVEAU),notify,config,supervisor}.py`, `cli.py` (`cmd_runner_run` : résolution + `_runner_check_endpoints`), `configs/runner.example.yaml`, runbook ; exception 5 |
| S4-7a | `feat(runner): SMTP e-mail notifier` | `runner/{channels,config}.py`, `configs/runner.example.yaml`, runbook |
| S4-7b | `feat(runner): render the systemd egress drop-in` | `runner/egress.py` (NOUVEAU), `cli.py` (`runner egress`), runbook ; exceptions 6–7 |
| S4-7c *(v1.22.11)* | `fix(runner): egress drop-in refuses internal scope names and IPv4-embedding IPv6 (S4-7c)` | `runner/egress.py`, `tests/test_runner_egress.py` (fonctions APPENDUES + exception 7c-1), runbook §9 (une phrase) |
| S4-8 | `feat(campaign): opt-in per-gate checkpoints` | `campaign/{model,store,engine,checkpoints}.py`, `runner/{plan,views}.py`, `cli.py` (`--gating`, `_CONFIG_FLAGS`, `_config_drift`, résumé, `status`, `review`, étape 3 non surveillée) |
**Commits directs sur `main`** (D4), docs v1.22 SEUL d'abord, puis un commit conventionnel par
unité dans l'ordre ; chaque unité verte seule (`./scripts/check.sh` ; aucune CI, le hook
pre-push + `make check` sont la seule barrière), revue seule après le PASS de la précédente,
mutation-testing sur copie jetable (§S1.5.8) ; jamais de force-push ; aucun golden régénéré.

#### S4.16.10 Hors périmètre de la tranche 2
Options C (nftables) et D (contrôle applicatif des IP résolues) — documentées seulement ;
adaptateurs de format de webhook (Slack/Discord/ntfy : passer par un relais) ; signature HMAC ;
accusé de réception ou approbation à distance (JAMAIS) ; journal des appels LLM ; journal par
requête en mode attended ; checkpoint par item ; ouverture d'un gate AVANT l'inactivité ; budget
de coût, MCP `runner_status`, kill-switch du solver XBOW / `burp doctor` / tokenizer (futur S4-9 ;
*(v1.25)* S4-9 = §S4.18, où ce dernier point devient la question Q10 / le suivi D.25(a)) ;
installation automatique du drop-in ; S3-2..S3-4 (EN PAUSE).

#### S4.16.11 Décisions utilisateur (2026-12-01) et décisions par défaut de l'orchestrateur
*(Remplace les « Questions ouvertes » de la proposition v1.21.)*
- **D1 — Ordre** *(décision utilisateur)* : **S4-6 → S4-5 → S4-7 (7a e-mail, puis 7b égression)
  → S4-8** ; S4-6 EN PREMIER.
- **D2 — Canaux** *(décision utilisateur)* : **webhook ET e-mail, tous deux opt-in** ; défaut
  INCHANGÉ `[log]` ; le canal `log` est TOUJOURS présent à côté des autres (config sans `log` ⇒
  2) ; `https` exigé, `http` seulement vers une IP LITTÉRALE de bouclage ou Tailscale.
- **D3 — Égression** *(décision utilisateur)* : couche **« deny-internal » activée maintenant**
  (rendue par `runner egress`, installée par l'opérateur, JAMAIS par l'outil, aucun
  `systemctl`) ; **allowlist stricte en opt-in seulement** ; options C/D **documentées
  seulement** ; le scope guard reste primaire, jamais remplacé ni affaibli.
- **D4 — Git** *(décision utilisateur)* : **commits directs sur `main`**, commit docs d'abord, puis
  un commit par unité.
- **D5 — S4-8** *(décision par défaut de l'orchestrateur, révisable)* : **opt-in par campagne**
  (`gating: per_gate`, gelé à `campaign run`, valeur par défaut omise de `to_record`).
- **D6 — S4-6** *(décision par défaut de l'orchestrateur, révisable)* : stockage
  `state/.runner/requests/<safe_target>.jsonl` (non surveillé seulement, non désactivable,
  rotation) ; URL = schéma + hôte + chemin scrubbé avec CLÉS de query et valeurs `[REDACTED]`
  (`safe_observation_url` bornée à 512) ; **échec fermé** sur écriture impossible
  (`Halt(JOURNAL_UNAVAILABLE)`, exit 18, `suspended="journal"`).
Une révision de D5/D6 passe par une nouvelle version du PLAN AVANT l'unité concernée.

#### S4.16.12 Amendement v1.22.1 — dérive S4-6 acceptée et correction (2026-12-01)
Vérifié contre l'arbre de travail S4-6 NON commité (base main `d23b13f` + docs v1.22) :
`tools/requestlog.py`, `security/audit.py`, `tools/http.py`, `orchestrator/recon_pipeline.py`,
`cli.py`, `runner/{plan,config}.py`, `campaign/engine.py`. PLAN seul ; le contrat v1.22 reste
inchangé hors des points marqués *(v1.22.1)*.

**A. Conflit de contrat résolu — nom d'outil** (§S4.16.2, hyp. 209) : v1.22 demandait
`launch_refused(tool=safe_tool(argv[0]), …)` dans `_GuardedRunner.run` alors que I78 interdit à
`orchestrator/` d'importer `tools.requestlog`. Résolution (= implémentation) : le paramètre `tool`
de `RequestAudit.before_launch`/`launch_refused` est `argv[0]` BRUT (`recon_pipeline._tool_name` :
`argv[0]`, `""` si argv vide ; JAMAIS un argument ni le stdin) ; `RequestJournal` applique
`safe_tool` lui-même. La garantie « seul le nom de l'outil » reste portée par le journal (I78).

**B. `HttpClient.request` tel qu'implémenté** (§S4.16.2, hyp. 210) : appel transport EN LIGNE
(`tests/test_http_sent_count.py::test_only_http_client_request_calls_the_transport` interdit une
aide) ; un `try` couvre transport + construction de `HttpResponse`, `except BaseException` ⇒
`after_send(…, error=<nom de type>)` puis `raise` de la MÊME exception ; `after_send` nominal
après le bloc ; `started` pris APRÈS `before_send` (fsync exclu de `elapsed_ms`, journal comme
`HttpResponse`). Accepté : sûr (aucune exception remplacée ; `after_send` ne lève jamais).

**C. Correction — valeurs contrôlées par la cible** *(décision coordinateur : CORRIGER ;
hyp. 211)* : constaté dans l'arbre de travail — `after_send` écrit le code HTTP brut, or h11
accepte tout code à 3 chiffres (0..999) et la validation exige 100..599 ; un nom de classe
d'exception non ASCII ou > 64 car. échoue au motif `error` ; **et en plus (relevé à la revue)**
une URL contenant un surrogate isolé (`"\udcff"`, p. ex. issu d'un échappement JSON dans un
argument d'outil produit par le modèle) passe `parse_http_url` puis `safe_observation_url`, mais
fait échouer l'encodage UTF-8 de la ligne (`UnicodeEncodeError` dans `_line`/`append_jsonl`,
vérifié) — et `before_send` étant write-ahead, c'est un 18 IMMÉDIAT. Dans les trois cas la cible
pouvait provoquer un arrêt fermé et une suspension `journal` (déni de service du runner sur cette
cible). Contrat corrigé (texte EXACT, intégré à §S4.16.2 et I77/I78) :
```python
# tools/requestlog.py (v1.22.1)
TRUNCATED_SUFFIX = "...[TRUNCATED]"            # ASCII (remplace "…[TRUNCATED]")
def scrub_request_url(url: str) -> str:
    s = safe_observation_url(url).encode("ascii", "backslashreplace").decode("ascii")
    if len(s) <= REQUEST_URL_MAX_CHARS:
        return s
    return s[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
def safe_status(status: int) -> int | None:
    return status if _is_int(status) and 100 <= status <= 599 else None
def safe_error(name: str) -> str:
    return name if isinstance(name, str) and _ERROR.fullmatch(name) else "Exception"
    # _ERROR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}") (classes ASCII : aucun drapeau re.ASCII requis)
```
- `RequestJournal.after_send` écrit `{"status": safe_status(status)}` quand `error is None`, sinon
  `{"error": safe_error(error)}` ; `after_launch` écrit `{"error": safe_error(error)}` quand
  `error` n'est pas `None` (`returncode` inchangé : un `int` du sous-processus) ; `before_send`/
  `refused` utilisent `scrub_request_url` (désormais ASCII) ; `safe_method`/`safe_tool`
  inchangés. `safe_status`, `safe_error` publics (dans `__all__`).
- `validate_request_record` (`request/done`) : `status` présent ⇒ `None` OU `int` non bool dans
  100..599 (rien d'autre) ; (`request/send|refused|halted`) : `url` str, `url.isascii()`,
  `len(url) ≤ 512` ; `error` : motif `_ERROR` inchangé. Aucune autre règle n'est assouplie.
- Sens de `"status": null` : une réponse a été REÇUE avec un code hors 100..599 (valeur non
  journalisée) ; `runner requests` le compte sous `request/done/-` comme tout `done`.
- L'échec fermé (`Halt(JOURNAL_UNAVAILABLE)`, 18, `suspended="journal"`) ne couvre plus que les
  défaillances réelles d'écriture (OSError : disque, permissions, rotation) et un enregistrement
  mal construit par notre propre code (régression, que la validation stricte attrape).
Invariant : clause *(v1.22.1)* « Valeurs cibles non bloquantes » de I77, et suffixe/ASCII de I78
(§S4.16.6). Le test d'arbre `tests/test_request_journal.py` (nouveau fichier de l'unité) suit le
nouveau suffixe ; aucune exception nominative nouvelle.

**D. Détails laissés ouverts par v1.22 — choix d'implémentation ACCEPTÉS** (hyp. 212–213) :
1. `before_send`/`before_launch` (write-ahead) et `after_*`/`refused`/`launch_refused` (meilleur
   effort) attrapent `Exception` ; `open` attrape EXACTEMENT `OSError`/`ValueError` (une autre
   exception remonte : sortie 1 de l'enfant AVANT tout envoi et avant l'append `CardUse` ⇒ ligne
   « erreur » du runner — sûr).
2. Échec d'`open` dans l'enfant : stderr `"{_halt_message(halt)} — the request journal cannot be
   written; nothing written under {config.target_dir(t)}/"` (le chemin de cible va à journald,
   LOCAL, §S4.16.0 K ; `Halt.detail` = nom de type seulement), runtime fermé, exit 18.
3. `runner requests` : fichier vivant illisible (ligne corrompue non finale : `read_jsonl` lève)
   ⇒ exit 1, message `"<alias> (<target>): unreadable request journal (<NomDeType>)"` ; `phase`/
   `reason` absents rendus `-` dans la clé de résumé ; `<n> record(s)` compte TOUTES les lignes
   lues, invalides comprises ; lignes de texte indentées de 2 espaces ; JSON `ensure_ascii=False,
   sort_keys=True, indent=2`. Sûr pour le terminal : seules des lignes VALIDES sont affichées et
   leurs chaînes contrôlées par la cible sont désormais ASCII (`url`, C) ou à motif fermé.
4. Noms privés : `runner/config.py` `_REQUESTS_MAX_BYTES_{MIN,MAX,DEFAULT}` ; `cli.py`
   `_REQUESTS_LAST_DEFAULT`, `_request_key`, `_requests_entry` ; public en plus
   `RequestJournal.rotated(i)` (chemin pur, non écrivain ; l'ensemble des écrivains I79 reste
   `{open, _append, _rotate}`).
5. `runner/state.py` inchangé (`SUSPENSIONS` vient de `runner/plan.py`) ; moteur : seul
   `EXIT_JOURNAL = 18` est ajouté (le `except Halt` existant suffit, `HALT_EXIT` générique).
Aucun de ces choix n'affaiblit une garantie ; seul C exigeait une correction (faite au contrat).

#### S4.16.13 Amendement v1.22.2 — revue S4-6 (PASS) : F1 corrigé au contrat, F2/F3 (2026-12-01) ; addenda v1.22.3 (B1, N2, N4) et v1.22.4 (B2, B3, N6, règle d'arrêt)
Vérifié contre l'arbre de travail S4-6 (PASS reviewer) et `tools/safety.py:129-164`. PLAN seul.
**F1 (bloquant, non-négociable « aucun secret dans un journal »)** — `scrub_request_url` (via
`safe_observation_url`) laissait passer, vérifié : (a) les paramètres de chemin —
`https://shop.example/a;jsessionid=SESSIONCANARY1234` ressort INCHANGÉE (`urlsplit` garde `;…`
dans `path`, aucune règle de segment ne le vise) ; (b) une clé de query sans `=` portant un jeton
— `?eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop` ressort `?<jeton>=[REDACTED]` :
`_VALID_QUERY_KEY` (`^[a-z_][a-z0-9_.\[\]-]{0,63}$`) accepte un JWT de ≤ 64 car. comme NOM de
clé ; (c) `/reset/0123456789abcdef0123456789abcdef` ressort INCHANGÉE : la règle de segment de
`safe_observation_url` ne masque qu'après `token|tokens|secret|password|session|sessions|code|
callback` ou au-delà de 48 car. — c'est la RÈGLE qui manque le cas ; les lignes `refused`/`halted`
ne la contournent PAS (`RequestJournal.refused` appelle le même `scrub_request_url`). `tools/
safety.py` n'a aucune aide d'entropie réutilisable (seuls `_JWT_IN_PATH`, qui masque tout le
chemin, et `_looks_encoded`, propre aux schémas `Basic`/`NTLM`) ⇒ règle propre au journal.
**`safe_observation_url` reste INCHANGÉE** (chemin des observations LLM, goldens) ; le scrubbing
supplémentaire n'existe QUE dans `tools/requestlog.py`.

**A. Règle EXACTE (contrat v1.22.2, `tools/requestlog.py`)** — *(v1.22.3 : REMPLACÉE par le bloc de §S4.16.13.D ; conservée pour l'historique)*
```python
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{24,}")
_B64_RUN = re.compile(r"[A-Za-z0-9+_-]{24,}")
_JWT_MARK = re.compile(r"eyJ[A-Za-z0-9_-]{4,}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_PARAM_CUT = re.compile(r";|%3[Bb]")
_SAFE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,31}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
REDACTED = "[REDACTED]"

def looks_secret(token: str) -> bool:
    """Vrai si `token` (ASCII) porte un JWT, une suite hex ≥ 24, ou une suite base64/base64url
    ≥ 24 contenant au moins un chiffre ET au moins une lettre (les %XX comptent comme un caractère
    de la suite : un jeton encodé-pourcent n'échappe pas à la règle). Un `token` qui est
    EXACTEMENT un UUID n'est jamais secret (identifiant gardé pour l'audit IDOR)."""
    if _UUID.fullmatch(token):
        return False
    probe = _PCT.sub("A", token)
    if _JWT_MARK.search(probe) or _HEX_RUN.search(probe):
        return True
    return any(any(c.isdigit() for c in m.group()) and any(c.isalpha() for c in m.group())
               for m in _B64_RUN.finditer(probe))

def _segment(segment: str) -> str:
    cut = _PARAM_CUT.search(segment)
    head = segment[:cut.start()] if cut else segment
    head = REDACTED if looks_secret(head) else head
    return head + ";" + REDACTED if cut else head      # TOUT ce qui suit `;`/`%3B` est masqué

def _key(part: str) -> str:
    key = part.split("=", 1)[0]
    kept = _SAFE_KEY.fullmatch(key) is not None and not looks_secret(key)
    return (key if kept else "redacted_key") + "=" + REDACTED

def scrub_request_url(url: str) -> str:
    s = safe_observation_url(url).encode("ascii", "backslashreplace").decode("ascii")
    if s != "[REDACTED URL]":
        try:
            parts = urlsplit(s)
        except ValueError:
            s = "[REDACTED URL]"
        else:
            host, colon, port = parts.netloc.partition(":")
            host = ".".join(REDACTED if looks_secret(label) else label
                            for label in host.split("."))
            path = "/".join(_segment(seg) for seg in parts.path.split("/"))
            query = "&".join(_key(p) for p in parts.query.split("&")) if parts.query else ""
            s = urlunsplit((parts.scheme, host + colon + port, path, query, ""))
    if len(s) <= REQUEST_URL_MAX_CHARS:
        return s
    return s[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
```
Ordre FIGÉ : `safe_observation_url` → ASCII (`backslashreplace`) → scrubbing journal (hôte,
chemin, query) → borne 512. Une clé de query, AVEC ou SANS `=` d'origine (`safe_observation_url`
les a déjà toutes réécrites `clé=[REDACTED]`), n'est gardée que si elle matche `_SAFE_KEY` ET
n'est pas `looks_secret` ; sinon `redacted_key=[REDACTED]` (format existant de
`safe_observation_url`). Hôte : seules les étiquettes DNS `looks_secret` sont masquées (une IPv6,
rendue sans crochets par `safe_observation_url`, laisse `host` vide avant le premier `:` ⇒
inchangée) ; port conservé. Un segment/une étiquette/une clé qui est EXACTEMENT un UUID et les
identifiants numériques de moins de 24 chiffres restent EN CLAIR (audit IDOR) ; un slug ≥ 24 car. lettres+chiffres est masqué
(conservateur, accepté). `looks_secret` est publique (testée seule) ; `REDACTED` constante.
Coût : linéaire en la longueur de l'URL (expressions sans retour arrière imbriqué).

**B. Canaris I78 ajoutés (lignes `send` ET `refused`/`halted`, sorties EXACTES attendues)**
| Entrée | `url` journalisée |
|---|---|
| `https://shop.example/a;jsessionid=SESSIONCANARY1234` | `https://shop.example/a;[REDACTED]` |
| `https://shop.example/a;JSESSIONID=SESSIONCANARY1234` | `https://shop.example/a;[REDACTED]` |
| `https://shop.example/a;JSESSIONID=CANARYA;foo=CANARYB/b;x=CANARYC/c` | `https://shop.example/a;[REDACTED]/b;[REDACTED]/c` |
| `https://shop.example/a%3Bjsessionid%3DCANARYPCT/b` | `https://shop.example/a;[REDACTED]/b` |
| `https://shop.example/x?<JWT>` (`eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop`) | `https://shop.example/x?redacted_key=[REDACTED]` |
| `https://shop.example/x?<JWT>&a=1` | `https://shop.example/x?redacted_key=[REDACTED]&a=[REDACTED]` |
| `https://shop.example/reset/0123456789abcdef0123456789abcdef` | `https://shop.example/reset/[REDACTED]` |
| `https://shop.example/x?Zx9Qk2Lm8Np4Rs6Tv1Wy3Ab5=1` (clé base64 de 24) | `https://shop.example/x?redacted_key=[REDACTED]` |
| `https://0123456789abcdef0123456789abcdef.shop.example/x` | `https://[REDACTED].shop.example/x` |
| non-régression : `https://shop.example/api/users/123?id=5&page=2` | `https://shop.example/api/users/123?id=[REDACTED]&page=[REDACTED]` |
| non-régression : `https://shop.example/o/123e4567-e89b-12d3-a456-426614174000` | inchangée |
Assertions : aucun octet `SESSIONCANARY1234`, `CANARYA|B|C|PCT`, du JWT, du hex ou de la clé
base64 dans `requests/*` ; mutants plantés (règle `;` retirée, `_SAFE_KEY` remplacé par
`_VALID_QUERY_KEY`, `looks_secret` sans la règle hex, exemption UUID retirée ⇒ la ligne de
non-régression UUID rouge) ⇒ rouge. `safe_observation_url` : fonction NON modifiée (ses tests
existants inchangés). Cas limites vérifiés sur la règle exacte (exécutée hors dépôt contre
`safe_observation_url` de main) : `http://[::1]:8080/x;a=b` ⇒ `http://::1:8080/x;[REDACTED]` ;
`https://shop.example:8443/x/y` inchangée ; surrogate isolé suivi de `;s=1` ⇒ `…/x\udcff;
[REDACTED]` (ASCII) ; entrée non-URL ⇒ `[REDACTED URL]` ; segment de 2000 car. ⇒ `[REDACTED]`.

**C. Lacunes de test (aucun changement de contrat ; ajoutées par l'ingénieur dans
`tests/test_request_journal.py`)** :
- **F2** : espion sur `cli._close_runtime` — `journal.open` qui lève `Halt(JOURNAL_UNAVAILABLE)`
  ⇒ `_close_runtime(env, http)` appelé EXACTEMENT une fois avant le retour 18 (aucune `CardUse`).
- **F3** : (i) `time.monotonic` remplacé par une horloge scriptée qui avance PENDANT `before_send`
  (journal espion) ⇒ `elapsed_ms` de la ligne `done` ET `HttpResponse.elapsed_ms` excluent ce
  temps (chronomètre pris après `before_send`, hyp. 210) ; (ii) `RequestJournal.open` avec un
  `run_id` non chaîne (p. ex. `1`) ⇒ `validate_request_record` lève `ValueError` ⇒
  `Halt(JOURNAL_UNAVAILABLE)` (branche `ValueError` d'`open`), `_broken` posé, rien écrit.

**D. Addendum v1.22.3 — re-revue S4-6 (BLOCK B1) : jetons de capacité, `=` dans le chemin,
casse mixte (2026-12-01)** — *(v1.22.4 : code REMPLACÉ par §S4.16.13.E ; conservé pour
l'historique)*
**B1 (bloquant)** — constaté par le relecteur et reproduit : un jeton de capacité de forme UUID
ou de moins de 24 car. placé JUSTE APRÈS un segment de réinitialisation/invitation/vérification
était journalisé en clair (`/reset-password/<uuid>`, `/accept-invitation/<token_urlsafe 22>`,
`/magic-link/<nanoid 21>`, `/verify/123456`) ; et `/password/reset/<uuid>` ressortait
`/password/[REDACTED]/<uuid>` (`safe_observation_url` masque le segment qui suit `password` —
`reset` — mais l'UUID suivant restait clair). **N2** : un segment de chemin `nom=valeur`
(`/a/sid=…/b`) gardait la valeur. **N4** : un jeton alphanumérique de 16 à 23 car. hors position
de mot-clé passait. Correction PROPRE au journal (`safe_observation_url` toujours inchangée) ;
la règle ci-dessous REMPLACE intégralement le bloc de code de §S4.16.13.A (même ordre FIGÉ :
`safe_observation_url` → ASCII → scrubbing journal → borne 512).
```python
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{24,}")
_B64_RUN = re.compile(r"[A-Za-z0-9+_-]{24,}")
_MIXED_RUN = re.compile(r"[A-Za-z0-9]{16,}")
_JWT_MARK = re.compile(r"eyJ[A-Za-z0-9_-]{4,}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_PARAM_CUT = re.compile(r";|%3[Bb]")
_SAFE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,31}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_PIECE_SPLIT = re.compile(r"[-_.]")
CAPABILITY_WORDS: frozenset[str] = frozenset({
    "reset", "password", "passwd", "pwd", "token", "tokens", "secret", "secrets", "session",
    "sessions", "verify", "verification", "confirm", "confirmation", "activate", "activation",
    "invite", "invites", "invitation", "invitations", "magic", "unsubscribe", "recover",
    "recovery", "apikey", "otp", "auth", "key", "keys", "login", "code", "callback"})
REDACTED = "[REDACTED]"

def looks_secret(token: str) -> bool:
    if _UUID.fullmatch(token):
        return False
    probe = _PCT.sub("A", token)
    if _JWT_MARK.search(probe) or _HEX_RUN.search(probe):
        return True
    if any(any(c.isdigit() for c in m.group()) and any(c.isalpha() for c in m.group())
           for m in _B64_RUN.finditer(probe)):
        return True
    return any(any(c.isupper() for c in m.group()) and any(c.islower() for c in m.group())
               and any(c.isdigit() for c in m.group()) for m in _MIXED_RUN.finditer(probe))

def _pieces(head: str) -> list[str]:
    return [p for p in _PIECE_SPLIT.split(unquote(head).lower()) if p]

def _capability(head: str) -> bool:
    return head == REDACTED or any(p in CAPABILITY_WORDS for p in _pieces(head))

def _only_capability(head: str) -> bool:
    pieces = _pieces(head)
    return bool(pieces) and all(p in CAPABILITY_WORDS for p in pieces)

def _key(part: str) -> str:
    key = part.split("=", 1)[0]
    kept = _SAFE_KEY.fullmatch(key) is not None and not looks_secret(key)
    return (key if kept else "redacted_key") + "=" + REDACTED

def _segment(segment: str, after_capability: bool) -> tuple[str, str]:
    cut = _PARAM_CUT.search(segment)
    head = segment[:cut.start()] if cut else segment
    if "=" in head:
        out = _key(head)
    elif head and ((after_capability and not _only_capability(head)) or looks_secret(head)):
        out = REDACTED
    else:
        out = head
    return (out + ";" + REDACTED if cut else out), head

def _path(path: str) -> str:
    out: list[str] = []
    previous = ""
    for segment in path.split("/"):
        scrubbed, head = _segment(segment, _capability(previous))
        out.append(scrubbed)
        if head:
            previous = head
    return "/".join(out)

def scrub_request_url(url: str) -> str:
    s = safe_observation_url(url).encode("ascii", "backslashreplace").decode("ascii")
    if s != "[REDACTED URL]":
        try:
            parts = urlsplit(s)
        except ValueError:
            s = "[REDACTED URL]"
        else:
            host, colon, port = parts.netloc.partition(":")
            host = ".".join(REDACTED if looks_secret(label) else label
                            for label in host.split("."))
            query = "&".join(_key(p) for p in parts.query.split("&")) if parts.query else ""
            s = urlunsplit((parts.scheme, host + colon + port, _path(parts.path), query, ""))
    if len(s) <= REQUEST_URL_MAX_CHARS:
        return s
    return s[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
```
Sémantique EXACTE (chemin ; hôte et query inchangés par rapport à A, `looks_secret` étendue) :
1. **Mots de capacité** = `CAPABILITY_WORDS` (liste FERMÉE ci-dessus ; `auth`, `key`, `keys`,
   `login`, `code`, `callback` ajoutés par choix conservateur — `code`/`callback` alignés sur la
   règle de segment de `safe_observation_url`). Les « morceaux » d'une tête de segment (avant
   `;`/`%3B`) = la tête décodée-pourcent (`unquote`), en minuscules, découpée sur `-`, `_`, `.`,
   morceaux vides ignorés.
2. Un segment est **porteur de capacité** si l'un de ses morceaux est un mot de capacité, OU si
   sa tête vaut exactement `[REDACTED]` (segment déjà masqué par `safe_observation_url` : le
   suivant peut être le jeton — cas `/password/reset/<uuid>`).
3. **Segment précédent** = la tête du dernier segment NON VIDE qui précède (`//` ne rompt pas le
   lien), évaluée sur la valeur AVANT masquage par le journal.
4. Pour chaque segment, dans cet ordre : (a) tout ce qui suit le premier `;`/`%3B` ⇒
   `;[REDACTED]` (règle A conservée) ; (b) tête contenant `=` ⇒ `_key(tête)` : `nom=[REDACTED]`
   si `nom` matche `_SAFE_KEY` et n'est pas `looks_secret`, sinon `redacted_key=[REDACTED]`
   (N2 : TOUTE valeur après `=` est masquée, pas seulement pour les noms de session — plus
   strict que demandé) ; (c) sinon, tête non vide masquée `[REDACTED]` si (le précédent est
   porteur de capacité ET la tête n'est pas composée UNIQUEMENT de mots de capacité) OU
   `looks_secret(tête)`. Un segment fait uniquement de mots de capacité (`reset`, `confirm`,
   `reset-password`) est GARDÉ : c'est la route ; le segment qui le suit est masqué QUELLE QUE
   SOIT sa forme (UUID, court, numérique). Segment vide gardé vide.
5. `looks_secret` (hôte, segments, clés) : exemption UUID EXACT (effective hors position de
   capacité seulement, puisque 4(c) masque d'abord par position) ; JWT ; hex ≥ 24 ; base64 ≥ 24
   avec lettre ET chiffre ; **N4** : toute suite `[A-Za-z0-9]` ≥ 16 contenant majuscule,
   minuscule ET chiffre.
**Canaris I78 (v1.22.3) — table COMPLÈTE, sorties EXACTES** (préfixe `https://shop.example`
sauf ligne hôte ; `<UUID>` = `123e4567-e89b-12d3-a456-426614174000`, `<JWT>` = `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop`, `<HEX32>` = `0123456789abcdef0123456789abcdef`) — vérifiée en exécutant
la règle ci-dessus, hors dépôt, contre `safe_observation_url` du dépôt : 31/31 conformes ; chaque
ligne est exercée en `send` ET en `refused`/`halted` :
| Origine | Entrée | `url` journalisée |
|---|---|---|
| v1.22.2 | `/a;jsessionid=SESSIONCANARY1234` | `/a;[REDACTED]` |
| v1.22.2 | `/a;JSESSIONID=SESSIONCANARY1234` | `/a;[REDACTED]` |
| v1.22.2 | `/a;JSESSIONID=CANARYA;foo=CANARYB/b;x=CANARYC/c` | `/a;[REDACTED]/b;[REDACTED]/c` |
| v1.22.2 | `/a%3Bjsessionid%3DCANARYPCT/b` | `/a;[REDACTED]/b` |
| v1.22.2 | `/x?<JWT>` | `/x?redacted_key=[REDACTED]` |
| v1.22.2 | `/x?<JWT>&a=1` | `/x?redacted_key=[REDACTED]&a=[REDACTED]` |
| v1.22.2 | `/reset/<HEX32>` | `/reset/[REDACTED]` |
| v1.22.2 | `/x?Zx9Qk2Lm8Np4Rs6Tv1Wy3Ab5=1` | `/x?redacted_key=[REDACTED]` |
| v1.22.2 | `https://<HEX32>.shop.example/x (hôte)` | `https://[REDACTED].shop.example/x` |
| B1 | `/reset-password/<UUID>` | `/reset-password/[REDACTED]` |
| B1 | `/password/reset/<UUID>` | `/password/[REDACTED]/[REDACTED]` |
| B1 | `/account/reset/<UUID>` | `/account/reset/[REDACTED]` |
| B1 | `/accept-invitation/Zq3vX9aBcD4eF5gH6iJ7kL` | `/accept-invitation/[REDACTED]` |
| B1 | `/magic-link/V1StGXR8_Z5jdHi6B-myT` | `/magic-link/[REDACTED]` |
| B1 | `/verify/123456` | `/verify/[REDACTED]` |
| B1 | `/verify-email/abc/confirm` | `/verify-email/[REDACTED]/confirm` |
| B1 | `/auth/reset/<UUID>;x=1` | `/auth/reset/[REDACTED];[REDACTED]` |
| B1 | `/reset//<UUID>` | `/reset//[REDACTED]` |
| B1 | `/reset-password/` | `/reset-password/` |
| N2 | `/a/sid=SIDCANARY99/b` | `/a/sid=[REDACTED]/b` |
| N2 | `/a/token=TOKCANARY/b` | `/a/token=[REDACTED]/b` |
| N2 | `/a/page=2` | `/a/page=[REDACTED]` |
| N2 | `/a/<JWT>=1` | `/[REDACTED]` |
| N4 | `/files/aB3dE5fG7hJ9kL1m` | `/files/[REDACTED]` |
| N4 | `/x?aB3dE5fG7hJ9kL1m=1` | `/x?redacted_key=[REDACTED]` |
| non-régression | `/api/v1/users/<UUID>` | inchangée |
| non-régression | `/o/<UUID>` | inchangée |
| non-régression | `/users/123` | inchangée |
| non-régression | `/docs/getting-started-guide` | inchangée |
| non-régression | `/api/users/123?id=5&page=2` | `/api/users/123?id=[REDACTED]&page=[REDACTED]` |
| non-régression | `/products/Widget2000/reviews` | inchangée |
(`/a/<JWT>=1` ⇒ `/[REDACTED]` : un JWT dans le chemin fait masquer TOUT le chemin par
`safe_observation_url`.) Le cas « N5 » cité par le coordinateur n'est pas décrit dans le brief
reçu : aucune ligne dédiée (à fournir par le relecteur ; toute ligne ajoutée suit cette table).
**Notes de mutation (vérifiées sur la même table)** : règle de position de capacité retirée
(4(c) réduit à `looks_secret`) ⇒ 8 lignes rouges (dont `/reset-password/<UUID>`) ; exemption
UUID retirée ⇒ 2 lignes rouges (`/api/v1/users/<UUID>`, `/o/<UUID>` : un UUID hors position de
capacité reste clair) ; règle `=` retirée ⇒ 3 lignes rouges (`/a/sid=…`) ; règle de casse mixte
(N4) retirée ⇒ 2 lignes rouges (`/files/aB3d…`) ; précédent `[REDACTED]` non compté porteur ⇒
`/password/reset/<UUID>` rouge. Aucun canari (`SESSIONCANARY1234`, `CANARY*`, `SIDCANARY99`,
`TOKCANARY`, l'UUID en position de capacité, le jeton de 22, le nanoid de 21, `123456` après
`verify`, `aB3dE5fG7hJ9kL1m`) dans `requests/*`.
**Résiduels ACCEPTÉS (non bloquants, relecteur)** — journal LOCAL (`requests/` 0700, fichiers
sous `UMask=0077`), jamais notifié, jamais relu vers un LLM (I78) ; suivis §S4.15.D.7–8 :
- **N1** : hors position de capacité, un jeton dont chaque morceau (découpé par les
  sous-délimiteurs `-`, `_`, `.`, `~`, `+`…) fait < 24 car. (base64) et < 16 car. (N4) reste
  clair (p. ex. un nanoid de 21 hors mot-clé) ; le masquer exigerait une règle d'entropie
  globale qui masquerait aussi slugs et identifiants légitimes (perte d'audit IDOR).
- **N3** : un paramètre de chemin DOUBLEMENT encodé (`%253B…`) n'est pas coupé (seuls `;` et
  `%3B`) ; double décodage serveur rare, journal local.

**E. Addendum v1.22.4 — 3e revue S4-6 (BLOCK B2, B3) : mots de capacité accolés, masquage en
chaîne, mots ajoutés ; RÈGLE D'ARRÊT (2026-12-01)** — le bloc de code ci-dessous REMPLACE
intégralement celui de §S4.16.13.D (lui-même conservé pour l'historique) ; même ordre FIGÉ
(`safe_observation_url` → ASCII → scrubbing journal → borne 512) ; `safe_observation_url`
toujours INCHANGÉE.
**B2 (bloquant)** — mots de capacité accolés sans `-`/`_`/`.` (`/resetpassword/U`,
`/Account/ResetPassword/U`, `/passwordreset/U`, `/reset~password/U`, `/reset+password/U`,
`/reset%2Fpassword/U`) : le segment n'était pas porteur (aucun morceau EXACT), le jeton suivant
restait clair. **B3 (bloquant)** — le masquage s'arrêtait après UN segment
(`/reset-password/42/U` ⇒ `/reset-password/[REDACTED]/U` ; routes Express
`/reset-password/:id/:token`, `/invite/accept/U`, `/auth/reset/42/U`). **N6** — mots manquants
(`share`, `shared`, `join`, `forgot`). **T1** — ligne de test `name=` à nom hex. Prototype B2+B3
du relecteur lu comme référence (`…/scratchpad/tools/proto.py`) ; la règle ci-dessous y ajoute
l'exclusion `=` de `_capability` (sans elle `/a/token=TOKCANARY/b` masquait `b`).
```python
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{24,}")
_B64_RUN = re.compile(r"[A-Za-z0-9+_-]{24,}")
_MIXED_RUN = re.compile(r"[A-Za-z0-9]{16,}")
_JWT_MARK = re.compile(r"eyJ[A-Za-z0-9_-]{4,}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_PARAM_CUT = re.compile(r";|%3[Bb]")
_SAFE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,31}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_PIECE_SPLIT = re.compile(r"[-_.]")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
CAPABILITY_WORDS: frozenset[str] = frozenset({
    "reset", "password", "passwd", "pwd", "pw", "token", "tokens", "secret", "secrets",
    "session", "sessions", "verify", "verification", "confirm", "confirmation", "activate",
    "activation", "invite", "invites", "invitation", "invitations", "magic", "unsubscribe",
    "recover", "recovery", "apikey", "otp", "auth", "oauth", "sso", "key", "keys", "login",
    "code", "callback", "share", "shared", "join", "forgot"})
CAPABILITY_SUBSTRING_MIN = 5
_LONG_CAPABILITY_WORDS: frozenset[str] = frozenset(
    w for w in CAPABILITY_WORDS if len(w) >= CAPABILITY_SUBSTRING_MIN)
REDACTED = "[REDACTED]"

def looks_secret(token: str) -> bool:
    if _UUID.fullmatch(token):
        return False
    probe = _PCT.sub("A", token)
    if _JWT_MARK.search(probe) or _HEX_RUN.search(probe):
        return True
    if any(any(c.isdigit() for c in m.group()) and any(c.isalpha() for c in m.group())
           for m in _B64_RUN.finditer(probe)):
        return True
    return any(any(c.isupper() for c in m.group()) and any(c.islower() for c in m.group())
               and any(c.isdigit() for c in m.group()) for m in _MIXED_RUN.finditer(probe))

def _pieces(head: str) -> list[str]:
    return [p for p in _PIECE_SPLIT.split(unquote(head).lower()) if p]

def _capability(head: str) -> bool:
    if "=" in head:
        return False
    if head == REDACTED or any(p in CAPABILITY_WORDS for p in _pieces(head)):
        return True
    compact = _NON_ALNUM.sub("", unquote(head).lower())
    return any(word in compact for word in _LONG_CAPABILITY_WORDS)

def _only_capability(head: str) -> bool:
    pieces = _pieces(head)
    return bool(pieces) and all(p in CAPABILITY_WORDS for p in pieces)

def _key(part: str) -> str:
    key = part.split("=", 1)[0]
    kept = _SAFE_KEY.fullmatch(key) is not None and not looks_secret(key)
    return (key if kept else "redacted_key") + "=" + REDACTED

def _segment(segment: str, after_capability: bool) -> tuple[str, str]:
    cut = _PARAM_CUT.search(segment)
    head = segment[:cut.start()] if cut else segment
    if "=" in head:
        out = _key(head)
    elif head and ((after_capability and not _only_capability(head)) or looks_secret(head)):
        out = REDACTED
    else:
        out = head
    return (out + ";" + REDACTED if cut else out), head

def _path(path: str) -> str:
    out: list[str] = []
    previous = ""
    for segment in path.split("/"):
        after = _capability(previous)
        scrubbed, head = _segment(segment, after)
        out.append(scrubbed)
        if head:
            by_position = after and "=" not in head and not _only_capability(head)
            previous = REDACTED if by_position else head
    return "/".join(out)

def scrub_request_url(url: str) -> str:
    s = safe_observation_url(url).encode("ascii", "backslashreplace").decode("ascii")
    if s != "[REDACTED URL]":
        try:
            parts = urlsplit(s)
        except ValueError:
            s = "[REDACTED URL]"
        else:
            host, colon, port = parts.netloc.partition(":")
            host = ".".join(REDACTED if looks_secret(label) else label
                            for label in host.split("."))
            query = "&".join(_key(p) for p in parts.query.split("&")) if parts.query else ""
            s = urlunsplit((parts.scheme, host + colon + port, _path(parts.path), query, ""))
    if len(s) <= REQUEST_URL_MAX_CHARS:
        return s
    return s[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
```
Sémantique EXACTE (ce qui change par rapport à D) :
1. `CAPABILITY_WORDS` (liste FERMÉE) = liste D + `pw`, `oauth`, `sso`, `share`, `shared`,
   `join`, `forgot` (N6 ; `oauth`/`sso`/`pw` ajoutés par choix conservateur : flux de connexion
   et de mot de passe ; aucune ligne de non-régression touchée).
2. **`_capability(tête)`** : (a) tête contenant `=` ⇒ JAMAIS porteuse ; (b) sinon porteuse si
   `tête == "[REDACTED]"`, ou si un morceau (découpe `-`/`_`/`.` de la tête décodée-pourcent en
   minuscules) est un mot de capacité EXACT ; (c) sinon porteuse si un mot de capacité d'au moins
   `CAPABILITY_SUBSTRING_MIN = 5` caractères est une SOUS-CHAÎNE de la forme compacte (tête
   décodée-pourcent, minuscules, tout caractère hors `[a-z0-9]` retiré) — B2. Les mots courts
   (`pw`, `pwd`, `otp`, `sso`, `auth`, `key`, `keys`, `code`, `join`) restent en morceau EXACT
   seulement (`monkey`, `barcode`, `authors`, `keyboard`, `joiner` restent clairs).
3. **`_only_capability`** INCHANGÉE (morceaux EXACTS seulement) : `ResetPassword` n'est pas
   « uniquement capacité » ; s'il suit un segment porteur il est masqué (conservateur).
4. **Chaînage (B3)** dans `_path` : un segment masqué PAR POSITION (le précédent est porteur,
   sa tête est non vide, sans `=`, et n'est pas uniquement faite de mots de capacité) pose
   `previous = "[REDACTED]"`, donc le segment suivant est lui aussi en position de capacité ; la
   chaîne s'arrête à un segment uniquement capacité (gardé : `/reset/42/confirm/U` ⇒
   `/reset/[REDACTED]/confirm/[REDACTED]`), à un segment `nom=valeur`, ou en fin de chemin. Un
   segment masqué par `looks_secret` seul (hors position) ne chaîne pas. Conséquence acceptée
   (conservatrice) : `/auth/users/123` ⇒ `/auth/[REDACTED]/[REDACTED]`.
5. `looks_secret`, `_key`, `_segment`, hôte, query, ASCII, borne : INCHANGÉS par rapport à D.
**Canaris I78 (v1.22.4) — table COMPLÈTE (31 lignes D + 11 lignes EDGE de l'ingénieur
`tests/test_request_journal.py:1720-1733` + 28 nouvelles), sorties EXACTES** — préfixe
`https://shop.example` omis ; `<UUID>` = `123e4567-e89b-12d3-a456-426614174000`, `<JWT>` =
`eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop`, `<HEX32>` =
`0123456789abcdef0123456789abcdef`, `<B64KEY>` = `Zx9Qk2Lm8Np4Rs6Tv1Wy3Ab5`, `\udcff` = le
caractère U+DCFF en entrée / les six caractères ASCII en sortie. Vérifiée en exécutant la règle
ci-dessus, hors dépôt, contre `safe_observation_url` du dépôt : **70/70 conformes** ; chaque
ligne exercée en `send` ET en `refused`/`halted` ; aucun canari (`SESSIONCANARY1234`, `CANARY*`,
`SIDCANARY99`, `TOKCANARY`, `PWCANARY`, jetons en position de capacité) dans `requests/*` :
| # | Origine | Entrée | `url` journalisée |
|---|---|---|---|
| 1 | D | `/a;jsessionid=SESSIONCANARY1234` | `/a;[REDACTED]` |
| 2 | D | `/a;JSESSIONID=SESSIONCANARY1234` | `/a;[REDACTED]` |
| 3 | D | `/a;JSESSIONID=CANARYA;foo=CANARYB/b;x=CANARYC/c` | `/a;[REDACTED]/b;[REDACTED]/c` |
| 4 | D | `/a%3Bjsessionid%3DCANARYPCT/b` | `/a;[REDACTED]/b` |
| 5 | D | `/x?<JWT>` | `/x?redacted_key=[REDACTED]` |
| 6 | D | `/x?<JWT>&a=1` | `/x?redacted_key=[REDACTED]&a=[REDACTED]` |
| 7 | D | `/reset/<HEX32>` | `/reset/[REDACTED]` |
| 8 | D | `/x?<B64KEY>=1` | `/x?redacted_key=[REDACTED]` |
| 9 | D | `https://<HEX32>.shop.example/x` | `https://[REDACTED].shop.example/x` |
| 10 | D | `/reset-password/<UUID>` | `/reset-password/[REDACTED]` |
| 11 | D | `/password/reset/<UUID>` | `/password/[REDACTED]/[REDACTED]` |
| 12 | D | `/account/reset/<UUID>` | `/account/reset/[REDACTED]` |
| 13 | D | `/accept-invitation/Zq3vX9aBcD4eF5gH6iJ7kL` | `/accept-invitation/[REDACTED]` |
| 14 | D | `/magic-link/V1StGXR8_Z5jdHi6B-myT` | `/magic-link/[REDACTED]` |
| 15 | D | `/verify/123456` | `/verify/[REDACTED]` |
| 16 | D | `/verify-email/abc/confirm` | `/verify-email/[REDACTED]/confirm` |
| 17 | D | `/auth/reset/<UUID>;x=1` | `/auth/reset/[REDACTED];[REDACTED]` |
| 18 | D | `/reset//<UUID>` | `/reset//[REDACTED]` |
| 19 | D | `/reset-password/` | inchangée |
| 20 | D | `/a/sid=SIDCANARY99/b` | `/a/sid=[REDACTED]/b` |
| 21 | D | `/a/token=TOKCANARY/b` | `/a/token=[REDACTED]/b` |
| 22 | D | `/a/page=2` | `/a/page=[REDACTED]` |
| 23 | D | `/a/<JWT>=1` | `/[REDACTED]` |
| 24 | D | `/files/aB3dE5fG7hJ9kL1m` | `/files/[REDACTED]` |
| 25 | D | `/x?aB3dE5fG7hJ9kL1m=1` | `/x?redacted_key=[REDACTED]` |
| 26 | D | `/api/v1/users/<UUID>` | inchangée |
| 27 | D | `/o/<UUID>` | inchangée |
| 28 | D | `/users/123` | inchangée |
| 29 | D | `/docs/getting-started-guide` | inchangée |
| 30 | D | `/api/users/123?id=5&page=2` | `/api/users/123?id=[REDACTED]&page=[REDACTED]` |
| 31 | D | `/products/Widget2000/reviews` | inchangée |
| 32 | EDGE | `http://[::1]:8080/x;a=b` | `http://::1:8080/x;[REDACTED]` |
| 33 | EDGE | `https://shop.example:8443/x/y` (URL complète) | inchangée |
| 34 | EDGE | `/x\udcff;s=1` | `/x\udcff;[REDACTED]` |
| 35 | EDGE | `not a url` | `[REDACTED URL]` |
| 36 | EDGE | `/<a×2000>` | `/[REDACTED]` |
| 37 | EDGE | `/x/123456789012345678901234` | `/x/[REDACTED]` |
| 38 | EDGE | `/users/12345678901234567890123` | inchangée |
| 39 | EDGE | `/x?<a×40>=1` | `/x?redacted_key=[REDACTED]` |
| 40 | EDGE | `/x?_x=1&items[0]=2&Page=3` | `/x?redacted_key=[REDACTED]&redacted_key=[REDACTED]&Page=[REDACTED]` |
| 41 | EDGE | `/x/<B64KEY>` | `/x/[REDACTED]` |
| 42 | EDGE | `/files/ab3de5fg7hj9kl1m` | inchangée |
| 43 | B2 | `/resetpassword/<UUID>` | `/resetpassword/[REDACTED]` |
| 44 | B2 | `/Account/ResetPassword/<UUID>` | `/Account/ResetPassword/[REDACTED]` |
| 45 | B2 | `/passwordreset/<UUID>` | `/passwordreset/[REDACTED]` |
| 46 | B2 | `/reset~password/<UUID>` | `/reset~password/[REDACTED]` |
| 47 | B2 | `/reset+password/<UUID>` | `/reset+password/[REDACTED]` |
| 48 | B2 | `/reset%2Fpassword/<UUID>` | `/reset%2Fpassword/[REDACTED]` |
| 49 | B2 | `/a/password=PWCANARY/b` | `/a/password=[REDACTED]/b` |
| 50 | B3 | `/reset-password/42/<UUID>` | `/reset-password/[REDACTED]/[REDACTED]` |
| 51 | B3 | `/reset-password/42/Zq3vX9aBcD4eF5gH6iJ7kL` | `/reset-password/[REDACTED]/[REDACTED]` |
| 52 | B3 | `/invite/accept/<UUID>` | `/invite/[REDACTED]/[REDACTED]` |
| 53 | B3 | `/auth/reset/42/<UUID>` | `/auth/reset/[REDACTED]/[REDACTED]` |
| 54 | B3 | `/auth/users/123` | `/auth/[REDACTED]/[REDACTED]` |
| 55 | B3 | `/reset/42/confirm/<UUID>` | `/reset/[REDACTED]/confirm/[REDACTED]` |
| 56 | N6 | `/share/AbCd1234` | `/share/[REDACTED]` |
| 57 | N6 | `/shared/<UUID>` | `/shared/[REDACTED]` |
| 58 | N6 | `/join/12345` | `/join/[REDACTED]` |
| 59 | N6 | `/forgot-password/<UUID>` | `/forgot-password/[REDACTED]` |
| 60 | N6 | `/sso/<UUID>` | `/sso/[REDACTED]` |
| 61 | N6 | `/oauth/authorize` | `/oauth/[REDACTED]` |
| 62 | N6 | `/pw/reset/<UUID>` | `/pw/reset/[REDACTED]` |
| 63 | T1 | `/a/<HEX32>=1/b` | `/a/redacted_key=[REDACTED]/b` |
| 64 | NR | `/auth/login` | inchangée |
| 65 | NR | `/api/keys` | inchangée |
| 66 | NR | `/monkey/42` | inchangée |
| 67 | NR | `/barcode/42` | inchangée |
| 68 | NR | `/authors/42` | inchangée |
| 69 | NR | `/keyboard/42` | inchangée |
| 70 | NR | `/joiner/42` | inchangée |
**Notes de mutation (vérifiées sur la même table de 70 lignes)** : règle de sous-chaîne retirée
⇒ 6 lignes B2 rouges ; mots courts admis en sous-chaîne (`CAPABILITY_SUBSTRING_MIN` → 1) ⇒ 5
lignes de non-régression rouges (`/monkey/42`, `/barcode/42`, `/authors/42`, `/keyboard/42`,
`/joiner/42`) ; exclusion `=` de `_capability` retirée ⇒ 2 lignes rouges (`/a/token=TOKCANARY/b`,
`/a/password=PWCANARY/b`) ; chaînage B3 retiré (`previous = head`) ⇒ 4 lignes B3 rouges ; mots N6
`share`/`shared`/`join`/`forgot` retirés ⇒ 3 lignes N6 rouges ; exemption UUID retirée ⇒ 2
lignes D rouges (`/api/v1/users/<UUID>`, `/o/<UUID>`).
**RÈGLE D'ARRÊT (v1.22.4 — dernier tour heuristique)** : après v1.22.4, toute autre forme d'URL
qui laisserait un jeton en clair dans `requests/*` est enregistrée comme **résiduel ACCEPTÉ**
(§S4.15.D, raison : journal LOCAL `requests/` 0700 sous `UMask=0077`, jamais notifié, jamais
relu vers un LLM — I78), SAUF s'il s'agit d'une **route de framework courante** portant un jeton
d'identification ou de capacité (réinitialisation, invitation, vérification, connexion magique,
partage, désinscription, clé d'API) : seule une telle route justifie une nouvelle version de
la règle, avec ligne de canari et mutant. Le relecteur classe chaque nouvelle trouvaille dans
l'une des deux catégories ; la classification est tranchée par l'architecte.

#### S4.16.14 Livraison S4-6 (v1.22.5, 2026-12-01)
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| docs v1.22 | `1e7566f` | `d23b13f` → `1e7566f` | vert | — | orchestrateur |
| docs v1.22.1–v1.22.4 | `2ebcf54` | — | vert | — | orchestrateur |
| **S4-6** | `e9aecda` `feat(runner): durable per-request audit journal for unattended runs (S4-6)` | `1e7566f` → `e9aecda` | 5001 passed, 1 skipped | `tests/test_request_journal.py` : 95 fonctions / 440 cas ; + 2 fonctions APPENDUES à `tests/test_s4_disk_footprint.py` (`test_s4_6_attended_commands_never_journal_a_request`, `test_s4_6_runner_requests_creates_nothing`) | PASS au 4e passage |
Exceptions nominatives UTILISÉES : 1–4 de §S4.16.8 (et aucune autre). Historique de revue : passage
1 PASS + **F1** (secrets dans les URL journalisées) ⇒ v1.22.2 ; passage 2 BLOCK **B1** (jetons de
capacité par position) ⇒ v1.22.3 ; passage 3 BLOCK **B2/B3** (mots accolés, masquage en chaîne)
⇒ v1.22.4 + règle d'arrêt ; passage 4 **PASS** (trouvailles restantes classées NON qualifiantes
par la règle d'arrêt : §S4.15.D.10–12). Contrat effectif du journal = §S4.16.2 + §S4.16.12 +
§S4.16.13.E. Prochaine unité (ordre FIGÉ) : **S4-5** (webhook), contrat relu contre `e9aecda`
*(v1.22.5)* en §S4.16.3.

#### S4.16.15 Amendement v1.22.6 — S4-5 : décisions coordinateur et dérive acceptée (2026-12-01)
Vérifié contre l'arbre de travail S4-5 NON commité (base main `e9aecda` + docs v1.22.5) :
`runner/{channels,notify,supervisor,config}.py`, `cli.py`. PLAN seul ; le contrat v1.22–v1.22.5
reste inchangé hors des points ci-dessous.

**A. Canal `log` toujours livré en premier, jamais budgété ni reporté** *(décision
coordinateur, hyp. 226)* — constaté : `FanoutNotifier` contient `log`, et le budget du
superviseur reporte le PAYLOAD entier ; un webhook qui pend à l'arrêt pouvait laisser
`kill_engaged`/`runner_stopped` sans ligne journald (contraire à hyp. 201). Texte EXACT :
```python
# runner/notify.py (v1.22.6)
class FanoutNotifier:
    def __init__(self, channels: Sequence[tuple[str, Notifier]],
                 closers: Sequence[Callable[[], None]] = ()) -> None: ...
        # `channels` : ("log", LogNotifier()) EN TÊTE (ValueError sinon), puis les canaux réseau
    def send(self, payload: Mapping[str, object]) -> None: ...
        # INCHANGÉ (log d'abord puisqu'il est en tête ; canal déjà livré pour CE payload sauté ;
        # échec(s) ⇒ NotifyDeliveryError après avoir tenté tous les canaux)
    def send_local(self, payload: Mapping[str, object]) -> None: ...
        # le canal `log` SEUL ; mémorisé comme livré (un send() ultérieur du même payload ne le
        # répète pas) ; échec ⇒ NotifyDeliveryError((("log", <label>),))
    def close(self) -> None: ...      # appelle chaque `closer`, toute Exception supprimée
def build_notifier(cfg: RunnerConfig, environ: Mapping[str, str] | None = None) -> Notifier: ...
    # [log] seul ⇒ LogNotifier() (inchangé) ; sinon FanoutNotifier([("log", LogNotifier()),
    # *réseau dans l'ordre de notify.channels, `log` ignoré là où il apparaît], closers=[
    # webhook.close, …]) — `log` EN TÊTE quel que soit l'ordre configuré ([webhook, log] compris)
def close_notifier(notifier: Notifier) -> None: ...
    # isinstance(notifier, FanoutNotifier) ⇒ notifier.close() ; sinon rien (LogNotifier, fakes)
```
Superviseur, `_notify` (texte EXACT de la boucle) :
```python
queue = [*self.retries, *((notification_payload(e, runner=…, alias_of=…), 0, e) for e in events)]
self.retries = []
failures: list[Event] = []
started = self.deps.clock()
budgeted = isinstance(self.deps.notifier, FanoutNotifier)   # [log] seul / fakes : jamais budgété
for payload, tries, event in queue:
    if budgeted and self.deps.clock() - started >= NOTIFY_SEND_BUDGET_S:
        error = dispatch_local(self.deps.notifier, payload)  # ligne journald, MÊME appel
        if error is not None:
            failures.append(Event("notify_failed", now, target=event.target, detail=error))
        self.retries.append((payload, tries, event))         # réseau reporté, compte INCHANGÉ
        continue
    error = dispatch_safely(self.deps.notifier, payload)
    … (inchangé : notify_failed, réessai si tries < NOTIFY_MAX_RETRIES)
```
`dispatch_local(notifier, payload) -> str | None` (`runner/notify.py`) : comme
`dispatch_safely` mais via `send_local` (FanoutNotifier) ; jamais levée. Sémantique : chaque
payload d'un appel `_notify` produit sa ligne journald DANS cet appel, quel que soit l'état du
budget ; le budget borne seulement le temps passé à COMMENCER des envois réseau ; un payload
reporté garde son compte de tentatives et, au tick suivant, `send()` saute `log` (déjà livré).
Tests (fichier S4-5 `tests/test_runner_webhook.py`) : (i) webhook espion qui avance l'horloge de
`NOTIFY_SEND_BUDGET_S` au premier envoi, 5 payloads ⇒ 5 lignes `notify` (caplog) pendant CE
`_notify`, 1 seul envoi réseau, 4 reports à compte inchangé ; (ii) `kill_engaged` puis
`runner_stopped` sous webhook pendant ⇒ les deux lignes journald présentes à la sortie 14 ;
(iii) `channels: [webhook, log]` ⇒ ligne journald AVANT l'appel webhook (ordre espion) ;
(iv) payload reporté puis réessayé ⇒ UNE seule ligne journald au total. Mutants : `log` soumis
au budget (report sans `send_local`) ⇒ (i)/(ii) rouges ; ordre configuré respecté pour `log`
⇒ (iii) rouge ; `send_local` non mémorisé ⇒ (iv) rouge.

**B. Cycle de vie du notificateur dans la CLI** *(décision coordinateur, hyp. 227)* — constaté :
`cli._runner_notify` (`cli.py:2855-2858`) construit le notificateur APRÈS la persistance du
release (`cmd_runner_release`, `cli.py:2861-2913`, appels `:2886` budget et `:2910` cible) : une
variable manquante ⇒ `RunnerConfigError` non attrapée (exit 1 + trace) alors que `HALT` est déjà
supprimé / `runner.json` déjà réécrit ; aucun contrôle de recouvrement de scope ; aucun
notificateur fermé (ni `runner run`, ni `release`). **Sites qui construisent un notificateur**
(liste FERMÉE, grep `build_notifier`/`default_deps`/`_runner_deps` sur l'arbre S4-5) :
`supervisor.default_deps` (`runner/supervisor.py:202-205`), appelé par `cli._runner_deps`
(`cli.py:2636`) depuis `cmd_runner_run` (`cli.py:2690`) ; `cli._runner_notify` (`cli.py:2857`)
depuis `cmd_runner_release` (`:2886`, `:2910`). Règle : tout chemin CLI qui construit un
notificateur résout les canaux ET contrôle les endpoints AVANT toute persistance (échec ⇒
message `"{exc}; nothing written"` nommant la clé/variable seulement, exit 2, aucune trace,
arborescence identique) et ferme le notificateur dans un `finally`. Code EXACT :
```python
def cmd_runner_run(args):
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    try:
        resolved = resolve_channels(cfg)
        _runner_check_endpoints(cfg, resolved)
        deps = _runner_deps(cfg)
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    try:
        return run_runner(cfg, deps, once=args.once)
    finally:
        close_notifier(deps.notifier)

def _runner_notify(cfg, notifier, event):          # NE construit plus rien
    dispatch_safely(notifier, notification_payload(event, runner=cfg.runner_label,
                                                   alias_of=aliases(cfg)))

def cmd_runner_release(args):
    config.load_dotenv()
    cfg = _runner_config(args)
    if cfg is None:
        return EXIT_USAGE
    try:
        resolved = resolve_channels(cfg)
        _runner_check_endpoints(cfg, resolved)
        notifier = build_notifier(cfg)
    except RunnerConfigError as exc:
        return _fail(f"{exc}; nothing written", EXIT_USAGE)
    try:
        …corps actuel INCHANGÉ (lstat/unlink de HALT ou runner.json sous state.lock, journal),
        les deux appels devenant _runner_notify(cfg, notifier, event)…
    finally:
        close_notifier(notifier)
```
`[log]` seul : `resolve_channels` ne lit rien, `_runner_check_endpoints` rend aussitôt (aucun
`scope.json` lu), `build_notifier` rend `LogNotifier` — comportement de `release` inchangé.
`runner status|review|requests` (et `egress`, S4-7b, qui appelle `resolve_channels` sans
construire de notificateur) restent sans notificateur. Tests : `release --budget|--target` avec
webhook configuré et variable absente ⇒ 2, `HALT` toujours présent / `runner.json` et
`events.jsonl` octet pour octet identiques, stderr sans `Traceback` ni valeur ; endpoint dans le
scope ⇒ même résultat ; `close` espion du webhook appelé exactement une fois en `run` (retour
normal ET exception de `run_runner`) et en `release`. Mutants : construction après persistance ⇒
rouge ; `finally` retiré ⇒ rouge.

**C. Ajouts plus stricts de l'ingénieur — ACCEPTÉS** (hyp. 228) : déballage des IPv6
IPv4-mappées (`::ffff:a.b.c.d`) pour les règles d'adresse (une IPv4-mappée de bouclage reste
refusée en `http`, plus strict) ; `logging.Filter` installé sur `httpx`, `httpcore.connection`,
`httpcore.http11`, `httpcore.http2`, `httpcore.proxy`, `httpcore.socks`, qui SUPPRIME tout
enregistrement dont le message contient l'URL, l'hôte ou le jeton du webhook (quel que soit le
niveau de journalisation choisi par l'opérateur) ; ensemble d'en-têtes EXACT imposé (en-têtes
par défaut du client retirés, seuls `host`/`content-length` de cadrage restent) ; échéance
murale de lecture de la réponse (`timeout_s`) en plus des délais httpx ; capture élargie
(`httpx.HTTPError`, `InvalidURL`, `StreamError`, `OSError` ⇒ `ChannelError(<Type>) from None`) ;
secrets en `field(repr=False)` dans `ResolvedChannels` ; libellé d'échec = message VALIDÉ de
`ChannelError` (identifiant ≤ 64 car. ou `HTTP status <1..3 chiffres>`, sinon `ChannelError`),
p. ex. `"webhook:HTTP status 503"` (journal local seulement : `notify_failed` n'est jamais
notifié) ; `build_notifier` convertit `(OSError, ValueError)` (dont `ssl.SSLError`) en
`RunnerConfigError` ; `NotifyConfig` ne gagne que `webhook` en S4-5 (`email` en S4-7a,
cohérent avec v1.22.5). **Un seul point resserré** *(v1.22.6, hyp. 229)* : le filtre compare des
chaînes, or httpx journalise l'URL ENCODÉE (hôte IDN en punycode) alors que `urlsplit` rend
l'hôte Unicode — un hôte IDN échapperait au filtre ; `check_webhook_url` exige donc une URL
ENTIÈREMENT ASCII (`url.isascii()`, sinon `RunnerConfigError(« the webhook URL must be ASCII
(write an IDN host in punycode) »)`). Ligne de test : `https://exämple.test/h` ⇒ 2 ; mutant :
contrôle ASCII retiré ⇒ rouge.

**D. Résiduel ACCEPTÉ — lenteur goutte-à-goutte en phase d'en-têtes** *(hyp. 230)* : les délais
httpx sont PAR OPÉRATION ; un endpoint qui envoie ses en-têtes octet par octet juste sous
`timeout_s` peut prolonger UN envoi au-delà de la somme des délais (l'échéance murale ne couvre
que le corps). Recommandation retenue : **accepter** — l'endpoint est choisi par l'opérateur et
authentifié par TLS (jamais contrôlé par la cible) ; les enfants appliquent eux-mêmes kill et
stop à leur prochain acte sortant (§S4.4.3) ; un runner bloqué devient visible (`runner status` :
heartbeat `stale` > 3 × `poll_interval_s`) ; à l'arrêt, `TimeoutStopSec` puis SIGKILL du cgroup
est le filet (sûr : E1, règle 5). Resserrer exigerait un fil d'exécution par envoi (fil
abandonné en cas de dépassement) ou des E/S de socket bas niveau : surface accrue dans
`runner/**` pour un risque de disponibilité seulement. Même résiduel pour SMTP (S4-7a). Suivi
§S4.15.D.13.

**E. Addendum v1.22.7 — revue S4-5 BLOCK B1/B2 : correctifs (décision orchestrateur : CORRIGER,
aucun résiduel pour B1/B2) (2026-12-01)** — vérifié contre l'arbre de travail S4-5
(`runner/{channels,supervisor,notify}.py`, `cli._runner_check_endpoints`).

**E.1 — B1 : formes d'hôte non canoniques.** Constaté (reproduit) : `ipaddress.ip_address`
refuse `2852039166`, `0xa9fea9fe`, `169.254.43518`, `0xcb.0.113.5` (ce ne sont donc pas des
« IP littérales » pour nos règles), mais le résolveur (`getaddrinfo`/`inet_aton`) les accepte et
les traduit en `169.254.169.254` / `203.0.113.5` ⇒ contournement du refus lien-local/métadonnées
ET du contrôle « endpoint dans un scope » ; `[::ffff:203.0.113.5]` (IPv4-mappée) échappait au
test contre un actif CIDR IPv4 ; un point final (`a.example.`, `intranet.`) échappait à
`check_host`/`covers_url`. Texte EXACT (`runner/channels.py`) :
```python
_NUMERIC_LABEL = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")

def canonical_host(host: str) -> str:
    """Forme de comparaison : minuscules, UN point final retiré."""
    host = host.lower()
    return host[:-1] if host.endswith(".") else host

def embedded_addresses(ip: ipaddress.IPv4Address | ipaddress.IPv6Address
                       ) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    """`ip` + l'IPv4 qu'elle embarque : `ipv4_mapped`, `sixtofour`, NAT64 `64:ff9b::/96`."""
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        out += [v4 for v4 in (ip.ipv4_mapped, ip.sixtofour) if v4 is not None]
        if ip in _NAT64:
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return tuple(out)

def check_host_form(host: str, what: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """RunnerConfigError sauf IP littérale CANONIQUE (`ipaddress.ip_address`) ou nom DNS qui ne
    « finit pas par un nombre » (WHATWG : dernière étiquette tout-chiffres ou `0x…`) ; jamais
    de point final. Rend l'IP si littérale."""
    if host.endswith("."):
        raise RunnerConfigError(f"{what}: the host must not end with '.'")
    ip = _literal_ip(host)
    if ip is not None:
        return ip
    if _NUMERIC_LABEL.fullmatch(host.rsplit(".", 1)[-1]):
        raise RunnerConfigError(f"{what}: non-canonical numeric host (write an IPv4 as a.b.c.d)")
    return None
```
- `check_webhook_url` : `host = split.hostname` (déjà en minuscules, crochets retirés) puis
  `ip = check_host_form(host, "the webhook URL")` AVANT toute autre règle d'hôte ; le refus
  lien-local/non spécifié teste `embedded_addresses(ip)` contre `_REFUSED_NETWORKS` ; la
  tolérance `http` reste sur `ip` SEUL (une forme embarquée n'est jamais tolérée en `http`).
- S4-7a : `notify.email.host` passe par `check_host_form(host, "notify.email.host")` à l'analyse.
- `cli._runner_check_endpoints` : `host = canonical_host(host)` ; `inside = guard.check_host(host)
  .allow or (rôle webhook and guard.covers_url(url)) or (ip := _literal_ip(host)) is not None and
  any(a in net for a in embedded_addresses(ip) for net in networks)` (réseaux `IP`/`CIDR` du
  scope, v4 et v6 ; une comparaison de versions différentes est fausse, jamais une erreur).
- Tests (`tests/test_runner_webhook.py`) ⇒ exit 2, `state/.runner/` non créé : `https://2852039166/h`,
  `https://0xa9fea9fe/h`, `https://169.254.43518/h` (forme numérique) ; actif `203.0.113.5` +
  `https://3405803781/h` (forme numérique) ; actif CIDR `203.0.113.0/24` + `https://0xcb.0.113.5/h`
  (forme), `https://[::ffff:203.0.113.5]/h`, `https://[64:ff9b::cb00:7105]/h`,
  `https://[2002:cb00:7105::]/h` (scope, adresse embarquée) ; actif URL `https://a.example/` +
  `https://a.example./h`, actif HOSTNAME `intranet` + `https://intranet./h` (point final) ;
  **lacune comblée (non bloquante)** : actif `a.example` + `https://a.example/%2e%2e/h` ⇒ 2
  (seul `check_host` l'attrape : `covers_url` refuse l'encodage ambigu). Non-régression :
  `https://hooks.example.com/h`, `https://198.51.100.7/h`, `https://[2001:db8::1]/h` acceptés hors
  scope. Mutants : refus du point final retiré ; règle `_NUMERIC_LABEL` retirée ;
  `embedded_addresses` réduit à `(ip,)` ; `guard.check_host(...)` retiré de
  `_runner_check_endpoints` ⇒ chacun rouge.
- **Résiduel explicite (recommandé : ACCEPTER)** : un NOM d'hôte de webhook qui RÉSOUT dans
  l'espace d'adresses d'une cible n'est pas détecté à la configuration (aucune résolution DNS
  dans le contrôle). Raison : endpoint choisi par l'opérateur ; le contrôle vise les erreurs de
  configuration, pas un adversaire ; une résolution au démarrage n'attraperait que les actifs
  `IP`/`CIDR` (les actifs nommés ne se comparent pas par IP, et une IP de CDN partagée donnerait de
  faux positifs) et ajouterait des E/S réseau au démarrage ; la couche S4-7b (deny-internal)
  couvre le cas interne, et le mode allowlist rend visible toute destination. Suivi §S4.15.D.14.
  Également hors détection : Teredo (`2001::/32`) — même raison.

**E.2 — B2 : notification AVANT l'arrêt.** Constaté (reproduit) : `tick()` appelle
`self._notify(now, sent)` (`runner/supervisor.py:563`) AVANT `_shutdown` qui envoie SIGTERM
(`:488-489`) puis persiste `kill_engaged` (`:490-492`) ; avec des réessais webhook en attente,
SIGTERM et l'enregistrement du kill étaient retardés jusqu'au budget + un payload. **Règle (tous
chemins d'arrêt)** : signaux aux enfants PUIS persistance PUIS notification. Texte EXACT :
```python
# runner/supervisor.py — fin de tick() (remplace :563-578)
        if kill is not None:
            return self._shutdown(signal.SIGTERM, now, [Event(
                "kill_engaged", now, detail=str(kill))], RUNNER_KILLED, pending=sent)
        if stopping:
            return self._shutdown(signal.SIGTERM, now, [], RUNNER_OK, stop_file=stop_file,
                                  pending=sent)
        if self.stop.drain:
            for child in self.children.values():
                if not child.signalled:
                    child.send(signal.SIGUSR1)
            self._notify(now, sent)                      # APRÈS les signaux de drain
            if not self.children:
                self._record(now, [Event("runner_stopped", now, exit=RUNNER_OK)])
                return RUNNER_OK
            return None
        self._notify(now, sent)
        self._spawn(now, spawn)
        return None

# runner/supervisor.py — _shutdown (signature et appel de notification seulement)
    def _shutdown(self, sig: int, now: float, events: list[Event], code: int, *,
                  stop_file: bool = False, pending: Sequence[Event] = ()) -> int:
        for child in self.children.values():
            child.send(sig)                              # 1. signaux
        with state_lock(self.root):
            self._reload()
            sent = self._commit(now, events)             # 2. kill_engaged persisté
        self._notify(now, [*sent, *pending])             # 3. puis TOUT ce qui reste à notifier
        … (inchangé : _wait_children, STOP, runner_stopped)
```
(`pending` = événements du tick DÉJÀ persistés et journalisés sous le verrou ; seule leur
notification est retardée après les signaux.) **Chemins d'arrêt énumérés (arbre S4-5)** :
`tick` kill global / `STOP` / signal (`supervisor.py:547-568`) ⇒ corrigé ci-dessus ; `tick` drain
SIGUSR1 (`:569-576`) ⇒ corrigé (signaux avant notification) ; `_shutdown` (`:483-505`) ⇒ déjà
signaux → persistance → notification, reçoit `pending` ; `_wait_children`/`_reap_and_commit`
(`:450-481`) ⇒ enfants déjà signalés, l'échéance de grâce est mesurée sur l'horloge (le temps de
notification s'y impute), inchangé ; budget (`_halt_budget`, `:437-448`, appelé `:545-546` et
`:557-558`) ⇒ `HALT` écrit sous le verrou AVANT commit/notification, aucun enfant à signaler
(l'enfant s'arrête seul en 16), inchangé ; `_supervise_runtime` (drain/SIGTERM d'un enfant trop
long) ⇒ signaux sous le verrou avant commit, inchangé ; démarrage sous kill (`run`, `:597-601`)
⇒ aucun enfant, `_record` (persistance puis notification), inchangé ; exception inattendue
(`run_runner`, `terminate_children`) ⇒ aucune notification, inchangé. Tests : webhook dont le
premier POST pend (horloge avancée du budget) ⇒ réessai en attente ; puis kill global ⇒ au
PREMIER POST après le kill, l'espion constate SIGTERM déjà reçu par chaque enfant vivant ET
`kill_engaged` dans `events.jsonl` ; idem avec `STOP` (SIGTERM reçu, `STOP` encore présent) et
avec SIGUSR1 runner (drain : SIGUSR1 reçu avant le POST). Mutant : `_notify(now, sent)` replacé
avant `_shutdown` ⇒ rouge ; `pending` ignoré ⇒ événements du tick jamais notifiés ⇒ rouge.

**E.3 — Corrections de texte (runbook et docstrings, sans changement de contrat)** :
- `packaging/systemd/README.md:175` — remplacer « A notification never delays a kill, a halt or
  a stop: they are persisted first; » par : « A notification never delays a kill, a halt or a
  stop: the runner first signals its children (SIGTERM, or SIGUSR1 for a drain), then persists
  the kill/stop, and only then notifies; » (vrai après E.2).
- `packaging/systemd/README.md:213` — remplacer « (room for three bounded notification rounds of
  a webhook; raise both via `systemctl edit` if needed) » par : « (at shutdown the runner signals
  its children first, then notifies in rounds that start no new webhook POST after 10 s — one
  round for the stop/kill, one per child exit while it waits, one for `runner_stopped`; the
  journald line is always written first; if notifications still overrun, systemd's SIGKILL at
  `TimeoutStopSec` is the backstop, safe because every stop is persisted before any
  notification; raise both via `systemctl edit` if needed) ».
- Docstring de `WebhookNotifier._drain` : « Reads raw chunks until at least
  `WEBHOOK_MAX_RESPONSE` bytes were received or the channel timeout elapsed, then abandons the
  rest: memory is bounded by `WEBHOOK_MAX_RESPONSE` plus ONE transport read (≤ 64 KiB); a lying
  `Content-Length` changes nothing. »
- `client.cookies.clear()` (`channels.py:247`) : défense en profondeur — l'ensemble d'en-têtes
  EXACT imposé retire déjà tout en-tête `cookie` ; le mutant qui le supprime est ÉQUIVALENT
  (exclu du score de mutation).

#### S4.16.16 Livraison S4-5 (v1.22.8, 2026-12-01)
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| docs v1.22.5 | `1cfbc44` | — | vert | — | orchestrateur |
| docs v1.22.6–v1.22.7 | `7a0d7b6` | — | vert | — | orchestrateur |
| **S4-5** | `679e465` `feat(runner): opt-in pinned webhook notifier with bounded delivery (S4-5)` | `1cfbc44` → `679e465` | 5252 passed, 1 skipped | `tests/test_runner_webhook.py` : 248 cas ; fonctions APPENDUES à `tests/test_systemd_unit.py` (marge `TimeoutStopSec`) et `tests/test_s4_disk_footprint.py` | BLOCK au 1er passage (B1 hôtes non canoniques, B2 notification avant signaux ⇒ v1.22.7), PASS au 2e |
Exception nominative UTILISÉE : 5 (`tests/test_runner_loop.py:167`, 8 → 9). Correction de
l'orchestrateur avant commit : docstring du module `runner/channels.py` (« at most 4096 response
bytes » ⇒ borné par 4096 plus UNE lecture du transport). Prochaine unité (ordre FIGÉ) : S4-7a
(e-mail), contrat relu en §S4.16.4 *(v1.22.8)*.

#### S4.16.17 Notes restantes de la revue S4-5 — décisions v1.22.8
**B.1 — IPv6 embarquant une IPv4 non déballée** (*décision : CORRIGER dans S4-7a, par REFUS*) :
`[::a.b.c.d]` (IPv4-compatible, `::/96`, déprécié RFC 4291) et `[::ffff:0:a.b.c.d]`
(IPv4-traduite SIIT, `::ffff:0:0:0/96`, RFC 2765) ne sont pas déballées par `embedded_addresses`.
Aucun usage légitime pour un endpoint de notification ⇒ refus plutôt que déballage. Texte EXACT
(`check_host_form`, après `ip = literal_ip(host)`, avant `return ip`) :
```python
_COMPAT_V4 = ipaddress.ip_network("::/96")
_SIIT_V4 = ipaddress.ip_network("::ffff:0:0:0/96")
if isinstance(ip, ipaddress.IPv6Address) and (
        (ip in _COMPAT_V4 and ip not in (ipaddress.IPv6Address("::"),
                                         ipaddress.IPv6Address("::1")))
        or ip in _SIIT_V4):
    raise RunnerConfigError(f"{what}: IPv6 form embedding an IPv4 (write the IPv4 itself)")
```
(`::` reste refusé par `_REFUSED_NETWORKS`, `::1` reste la boucle locale ; s'applique au webhook
ET à `notify.email.host`.) Tests : `https://[::203.0.113.5]/h`, `https://[::ffff:0:203.0.113.5]/h`
⇒ 2 ; `http://[::1]/h` toujours accepté. Mutant : clause retirée ⇒ rouge.
**B.2 — `cli` importe le nom privé `_literal_ip`** (style) : S4-7a le renomme `literal_ip`
(public, dans `__all__`), `cli` et `channels` l'utilisent ; aucun autre changement.
**B.3 — Notification normale avant `_spawn`** (*décision : résiduel ACCEPTÉ*, §S4.15.D.15) : un
kill posé PENDANT une notification lente d'un tick normal n'empêche pas les lancements déjà
planifiés de ce tick ; chaque enfant ainsi lancé sort en 14 à son PROPRE pré-vol (contrôle du
kill AVANT toute écriture et toute égression, §S4.4.6 étape 2), le runner enregistre 14 sans
erreur et s'arrête au tick suivant. Recommandation : accepter — sûreté identique (aucune requête,
rien écrit), coût = un processus lancé pour rien ; un re-contrôle avant `_spawn` laisserait des
états planifiés (tourniquet, événements de reprise) incohérents avec l'absence de lancement.

#### S4.16.18 Livraison S4-7a (v1.22.9, 2026-12-01)
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| docs v1.22.8 | `0e20ee6` | — | vert | — | orchestrateur |
| **S4-7a** | `de319d4` `feat(runner): opt-in SMTP e-mail notifier (S4-7a)` | `0e20ee6` → `de319d4` | 5425 passed, 1 skipped | `tests/test_runner_email.py` : 173 cas | PASS au 1er passage (mutants du relecteur 39/41 tués, 2 équivalents ; ingénieur 30/31, M06 inatteignable) |
Exceptions nominatives UTILISÉES : 7a-1, 7a-2. **Choix de l'ingénieur ACCEPTÉS comme contrat** :
syntaxe d'hôte e-mail = étiquettes DNS à l'analyse (la forme d'hôte complète reste vérifiée au
démarrage) ; l'objet exige `payload["runner"] == cfg.runner_label` ; bloc `email` de l'exemple
commenté en colonne 0 ; échecs de `quit()` et de `close()` supprimés SÉPARÉMENT ; limite du corps
mesurée sur la longueur de la chaîne ASCII. Prochaine unité (ordre FIGÉ) : S4-7b, contrat relu en
§S4.16.4(b) *(v1.22.9)*.

**B. Notes du relecteur S4-7a**
1. **Adresses e-mail trop permissives** (*décision : resserrer DANS S4-7b*, petite modification
   de `runner/config.py`) : `_ADDRESS` admet NUL/BEL/ESC et des formes mal formées (`a(b@`,
   `[a]@`, `a@x..example`) dont l'en-tête `From` analysé diffère de l'enveloppe — opérateur
   seulement, aucune injection CR/LF possible. Remplacement EXACT :
   ```python
   _ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
   _LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
   _ADDRESS = re.compile(rf"(?={_ATEXT}(?:\.{_ATEXT})*@)(?=[^@]{{1,64}}@)"
                         rf"{_ATEXT}(?:\.{_ATEXT})*@{_LABEL}(?:\.{_LABEL})+")
   # + longueur totale ≤ 254 (contrôle explicite dans _address)
   ```
   (partie locale dot-atom RFC 5322 ≤ 64, domaine ≥ 2 étiquettes DNS.) Tests appendus : `a(b@x.ex`,
   `[a]@x.ex`, `a@x..example`, `a\x00@x.ex`, `a\x1b@x.ex`, `.a@x.ex`, `a.@x.ex`, `a@example`
   (une seule étiquette) ⇒ 2 ; les adresses des tests S4-7a restent acceptées (vérifié : toutes de
   la forme `nom@notify.example`). Aucune exception nominative.
2. **Magasin de CA SMTP** (conforme au contrat) : `ssl.create_default_context()` honore
   `SSL_CERT_FILE`/`SSL_CERT_DIR` de l'environnement du service, alors que le webhook ignore
   l'environnement (`trust_env=False`, magasin de httpx ou `ca_file`). Phrase AJOUTÉE au runbook
   avec les éditions S4-7b : « SMTP TLS uses the system CA store, which honours `SSL_CERT_FILE` /
   `SSL_CERT_DIR` if they are set in `runner.env`; the webhook ignores them (it uses its own store
   or `ca_file`). Do not set them unless you mean to change the SMTP trust store. »
3. **`quit()` après expiration** peut ajouter jusqu'à `timeout_s` : couvert par §S4.15.D.13.

#### S4.16.19 Livraison S4-7b (v1.22.11, 2026-12-01)
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| docs v1.22.10 | `20c9eab` | — | vert | — | orchestrateur |
| **S4-7b** | `ca31dff` `feat(runner): egress drop-in renderer runner egress (S4-7b)` | `9722f76` → `ca31dff` | 5608 passed, 1 skipped | `tests/test_runner_egress.py` : 112 cas ; APPENDUES : `tests/test_runner_email.py` (30 cas, adresses dot-atom), `tests/test_systemd_unit.py`, `tests/test_s4_disk_footprint.py` | 1er passage PASS + lacune de contrat corrigée avant commit (v1.22.10), 2e passage PASS ; mutants ingénieur 26 + 10, relecteur 25 + 15 |
Exceptions nominatives UTILISÉES : 6, 7, 7b-3. Runbook §9 livré avec la sonde DANS le cgroup du
service gardée (contrôle « runner arrêté », EPERM immédiat attendu et non une expiration,
affichage de `/proc/self/cgroup`). Ordre restant (FIGÉ v1.22.11) : **S4-7c** (petit durcissement,
§S4.16.20) → S4-8.

#### S4.16.20 S4-7c — durcissement du rendu d'égression (FIGÉ v1.22.11 ; LIVRÉ `f353e81`, v1.22.12)
Décisions orchestrateur, texte EXACT (`runner/egress.py`) :
**(a) Allowlist : un NOM du scope qui résout en interne est refusé** (cohérent avec deny-internal,
qui ne l'autorise jamais ; rebinding au rendu, hyp. 205) — dans la boucle des adresses résolues
d'un hôte exact du scope (mode allowlist) :
```python
            for resolved in nets:
                _check_asset(resolved, alias)
                if _internal(resolved):
                    raise EgressError(f"scope of {alias}: an exact host resolves into an internal "
                                      "range: declare internal targets as IP/CIDR assets")
                allow(resolved, why)
```
**(b) Formes IPv6 embarquant une IPv4 : REFUSÉES** (plus simple que déballer, et sans perte : un
paquet vers une IPv4-mappée sort en IPv4 et l'entrée IPv6 n'y correspondrait pas) — partout
(actifs, endpoints, résolveurs, adresses résolues) :
```python
EMBEDDING_PREFIXES: tuple[str, ...] = (
    "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16")
_EMBEDDING: tuple[_Net, ...] = tuple(ipaddress.ip_network(n) for n in EMBEDDING_PREFIXES)
_LOOPBACK6 = ipaddress.ip_network("::1/128")

def _embeds_ipv4(net: _Net) -> bool:
    return net.version == 6 and net != _LOOPBACK6 and _hits(net, _EMBEDDING)
```
Première instruction de `_check_endpoint` : `if _embeds_ipv4(net): raise EgressError(f"{role}
is an IPv6 form embedding an IPv4: write the IPv4 itself")` ; première instruction de
`_check_asset` : `if _embeds_ipv4(net): raise EgressError(f"scope of {alias}: an asset is an IPv6
form embedding an IPv4: write the IPv4 itself")`. (`::1` reste admis ; `::` est refusé par
`::/96`.) Le résiduel §S4.15.D.16 (ces préfixes absents de la liste DENY) reste ouvert : ils ne
sont désormais jamais mis en ALLOW.
**(c) `resolv.conf` — jeton d'adresse** *(RÉÉCRIT v1.22.12 ; le texte v1.22.11 reposait sur une
prémisse FAUSSE : l'expression de S4-7b coupait le jeton à `#`, donc `nameserver 10.0.0.2#53`
était lu `10.0.0.2` et AUTORISÉ ; aucune parité glibc n'est revendiquée — hyp. 246 est remplacée
par ce texte)* — décision orchestrateur, règle EXACTE de `parse_resolv_conf` : sur une ligne
`nameserver`, le jeton d'adresse s'étend jusqu'au premier blanc ou `;` ; un jeton qui CONTIENT
`#` est IGNORÉ (suffixe de port `10.0.0.2#53`, ou identifiant de zone IPv6 contenant `#` —
`ipaddress` accepte `#` dans une zone : `fe80::1%eth0#53`, `fd12::1%#x`) ; un jeton qui n'est pas
une IP canonique pour `ipaddress` est IGNORÉ (forme courte/octale comprise : DNS en échec fermé,
visible au shakedown) ; sinon l'adresse est retenue (zone sans `#` admise, retirée du CIDR comme
en v1.22.10). Code : `if "#" in value: continue` avant `ipaddress.ip_address(value)`.
Historique de revue : le 1er passage S4-7c a BLOQUÉ précisément sur le cas de la zone IPv6
(`fd12::1%#x` désormais accepté = durcissement strict violé) ; corrigé par l'orchestrateur avec
la ligne ci-dessus, vérifié par le relecteur (différentiel de 500 000 lignes : 0 nouvelle
acceptation ; différentiel de 1 120 combinaisons de plans : identique).
**Tests** (fonctions APPENDUES à `tests/test_runner_egress.py`, sorties exactes) : allowlist,
hôte exact du scope résolvant en `10.0.0.5`, `100.64.1.1`, `fd12::5` ⇒ 2, message exact nommant
l'alias (et pas l'hôte), même hôte résolvant en `198.51.100.1` ⇒ autorisé ; deny-internal
inchangé (nom jamais résolu) ; actif `::ffff:169.254.169.254`, `64:ff9b::a9fe:a9fe`,
`2002:a9fe:a9fe::/48`, `::ffff:10.0.0.5`, `::10.0.0.5`, `::ffff:0:10.0.0.5` ⇒ 2 dans les DEUX
modes ; résolveur `::ffff:10.0.0.2` ⇒ 2 ; endpoint `64:ff9b::cb00:7105` ⇒ 2 ; endpoint `::1` ⇒
admis (`::1/128` en allowlist) ; `nameserver 10.0.0.2#53`, `nameserver fe80::1%eth0#53`,
`nameserver fd12::1%#x` ⇒ aucune entrée ni note ; `nameserver 10.0.0.2;x` ⇒ `10.0.0.2` retenu.
**Mutants** : contrôle `_internal` des noms résolus retiré ⇒ ligne allowlist `10.0.0.5` rouge ;
`_embeds_ipv4` retiré de `_check_asset` ⇒ actif `::ffff:169.254.169.254` rouge ; retiré de
`_check_endpoint` ⇒ résolveur `::ffff:10.0.0.2` rouge ; exclusion `::1` retirée ⇒ endpoint `::1`
rouge ; analyse qui coupe `#port` ⇒ ligne `10.0.0.2#53` rouge ; garde `"#" in value` retirée ⇒
ligne `fd12::1%#x` rouge.
**Exception nominative** : 7c-1 (§S4.16.8) — le fixture `setup` faisait résoudre un NOM du scope
en `10.66.0.1` et un test allowlist attendait son autorisation : contraire à (a). Runbook §9 : une
phrase « in allowlist mode, a scope name that resolves into an internal range is refused: declare
internal targets as IP/CIDR assets ».
**Livraison (v1.22.12)** :
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| docs v1.22.11 | `fba0573` | — | vert | — | orchestrateur |
| **S4-7c** | `f353e81` `fix(runner): tighten egress render for internal names and embedded IPv4 (S4-7c)` | `fba0573` → `f353e81` | 5648 passed, 1 skipped | `tests/test_runner_egress.py` : +40 cas (fonctions APPENDUES) | BLOCK au 1er passage (zone IPv6 contenant `#`, (c) ci-dessus), PASS au 2e ; mutants ingénieur 11/11, relecteur 14 + 2 |
Exception nominative UTILISÉE : 7c-1. Prochaine unité (ordre FIGÉ) : S4-8 (§S4.16.5).

#### S4.16.21 Livraison S4-8 et CLÔTURE de la tranche 2 (v1.23, 2026-12-01)
**Livraison S4-8** :
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| docs v1.22.12–v1.22.14 | `10d67b1` | — | vert | — | orchestrateur |
| **S4-8** | `43496fe` `feat(campaign): opt-in per-gate checkpoint gating (S4-8)` | `f353e81` → `43496fe` | 5758 passed, 1 skipped | `tests/test_campaign_per_gate.py` : 63 fonctions / 110 cas | relecteur neuf : BLOCK (B1 I84 non testé côté moteur, B2 cas limite absent du runbook) puis PASS ; mutants ingénieur 41/41, relecteur 45/47 puis 13/14 (n6 équivalent : `unheld` est sans effet sous gating `campaign`) |
Aucune exception nominative utilisée (conforme à §S4.16.8). Défauts de contrat corrigés en
cours d'unité : v1.22.13 (pas d'empreinte d'attente sous `per_gate` quand du travail reste) et
v1.22.14 (N2/N4/N5, I84 épinglé côté moteur).

**Récapitulatif de la tranche 2** (base main `d23b13f` → tête `43496fe` ; ordre FIGÉ respecté,
commits directs sur `main`, docs d'abord) :
| Unité | Docs (contrat / amendements) | Feat | Gate à la livraison | Exceptions nominatives utilisées |
|---|---|---|---|---|
| gel v1.22 | `1e7566f` | — | — | — |
| **S4-6** journal par requête | `2ebcf54` (v1.22.1–4) | `e9aecda` | 5001 / 1 skipped | 1, 2, 3, 4 |
| **S4-5** webhook | `1cfbc44` (v1.22.5), `7a0d7b6` (v1.22.6–7) | `679e465` | 5252 / 1 skipped | 5 |
| **S4-7a** e-mail | `0e20ee6` (v1.22.8) | `de319d4` | 5425 / 1 skipped | 7a-1, 7a-2 |
| **S4-7b** égression | `9722f76` (v1.22.9), `20c9eab` (v1.22.10) | `ca31dff` | 5608 / 1 skipped | 6, 7, 7b-3 |
| **S4-7c** durcissement égression | `fba0573` (v1.22.11) | `f353e81` | 5648 / 1 skipped | 7c-1 |
| **S4-8** gating par gate | `10d67b1` (v1.22.12–14) | `43496fe` | 5758 / 1 skipped | aucune |

**Invariants I77–I85 — statut** (tous mutation-testés sur copie jetable) :
| Invariant | Unité | Statut |
|---|---|---|
| I77 journal write-ahead (+ valeurs cibles non bloquantes, v1.22.1) | S4-6 | VERT |
| I78 journal sans fuite (+ canaris v1.22.2–4) | S4-6 | VERT |
| I79 empreinte, écrivains, rotation du journal | S4-6 | VERT |
| I80 webhook épinglé (+ hôtes non canoniques, v1.22.7) | S4-5 | VERT |
| I81 notification non bloquante et bornée (`log` hors budget, v1.22.6 ; ordre signaux → persistance → notification, v1.22.7) | S4-5, rejoué S4-7a | VERT |
| I82 e-mail (TLS sans repli, en-têtes exacts) | S4-7a | VERT |
| I83 rendu d'égression (+ `NEVER_ALLOW`/métadonnées v1.22.10, S4-7c) | S4-7b, S4-7c | VERT |
| I84 gating par gate opt-in (« 10 sans écriture » épinglé côté moteur) | S4-8 | VERT |
| I85 code 18 | S4-6 | VERT |
I76 (empreinte disque) et I59–I62 (kill) rejoués par chaque unité ; I74 étendu (S4-5 : marge
`TimeoutStopSec` ; S4-7b : phrases du runbook) ; goldens S1a, I29, S3-0, S4-0 JAMAIS régénérés.

**Suivis et résiduels OUVERTS consolidés** (détail §S4.15.D ; D.1 SOLDÉ par le shakedown) :
- *Garde-fous de test* : D.2 limites de la garde AST I68 (obfuscation délibérée, aides hors
  `runner/**`) ; D.3 écrivain épinglé appelé avec un chemin dérivé d'une cible ; D.4 portée d'I74
  (options documentées, concaténation `"system"+"ctl"`) ; D.10 lacunes de test F7 (`/pass-word/U`)
  et F8 (`/r%65setlink/U`) du scrubbing journal ; D.12 mutant équivalent de `_path` (exclu).
- *Documentation* : D.5 runbook — `StateDirectoryMode=0750` optionnel et note `--kill-whom` /
  `--kill-who` ; D.6 dossier non suivi `/home/bughunter/scratchpad/` laissé par un relecteur (hors
  dépôt).
- *Résiduels ACCEPTÉS du journal par requête (S4-6)* : D.7 N1 jetons découpés par
  sous-délimiteurs ; D.8 N3 paramètres doublement encodés ; D.9 règle d'arrêt des heuristiques ;
  D.11 formes d'URL non qualifiantes (Nextcloud `/s/`, `/sharing/`, `/signin/`, désinscription,
  Listmonk, Seafile `/f/`, UUID après mots génériques).
- *Résiduels ACCEPTÉS des notifications (S4-5/S4-7a)* : D.13 envoi ralenti en phase d'en-têtes
  (dont `quit()` SMTP après expiration) ; D.14 nom d'hôte de webhook résolvant dans une cible ;
  D.15 kill posé pendant une notification d'un tick normal.
- *Résiduel ACCEPTÉ de l'égression (S4-7b)* : D.16 NAT64 local / 6to4 hors de la liste DENY
  (jamais en ALLOW depuis S4-7c).
- *Résiduel ACCEPTÉ du gating (S4-8)* : D.17 `checkpoint_pending` non notifié pour une cible
  `per_gate` non lançable (`runner review` la liste).
- *Nouveau (v1.23)* : D.18 référence morte dans un test — `tests/test_hourly_cap.py:595-596`
  (`_engine_select`) définit `stub.validate_ready` via une lambda qui appelle
  `engine_mod._Engine.validate_ready`, retiré par S4-8 (N5) ; la lambda n'est JAMAIS appelée
  (`_Engine.select` ne lit plus `validate_ready`) ⇒ inoffensif, suite verte ; le nettoyage
  modifie un test existant ⇒ exception nominative dans une future unité.

**Statut** : **S4 tranche 2 LIVRÉE** (S4-5, S4-6, S4-7a, S4-7b, S4-7c, S4-8) ; S4-0..S4-4 LIVRÉS
(tranche 1) ; S4-9 (coût, MCP `runner_status`, kill du solver XBOW/`burp doctor`/tokenizer) NON
PROPOSÉ *(v1.25.1 : FIGÉ en §S4.18, périmètre redéfini)* ; **S3-2..S3-4 toujours EN PAUSE** (gel
v1.17.1 en attente de `burp doctor --item-shape`).
Prochaine étape : commit `docs(plan)` v1.23 SEUL ; puis décision utilisateur (shakedown VPS de la
tranche 2 : webhook/e-mail réels, drop-in d'égression installé et sondé ; S4-9 ; reprise S3).

### S4.17 Unité D.24a — isolation de httpx / subfinder / katana / gau (FIGÉ v1.24.1, amendé v1.24.2 et v1.24.3, 2026-12-02)

> **Statut : FIGÉ v1.24.1 (2026-12-02)** — proposé en v1.24, figé sur les décisions utilisateur
> (§S4.17.9). Base main `9a8d60a` (gate 5850 passed, 1 skipped). PLAN seul, aucun code. Noms,
> signatures, argv, règles de validation, notes d'étape, exceptions nominatives et invariants de
> §S4.17.2–§S4.17.8 sont le CONTRAT : toute dérive se corrige ICI d'abord. Modèle : livraison
> nuclei `0043b5b` (§S4.15.D.23). Sources lues : modules épinglés de `/root/go/pkg/mod` —
> subfinder v2.17.0, httpx v1.12.0, katana v1.8.0 (goflags v0.2.1 pour les trois ; utils
> v0.11.6 pour subfinder/katana, v0.11.3 pour httpx ; fastdialer v0.5.19 / v0.5.23), gau v2.2.4
> (viper `lynxsecurity`, pas de goflags) ; versions confirmées par `go version -m
> /usr/local/bin/<outil>` (binaires locaux compilés en go1.26.11, gau en go1.22.2 — sans effet
> sur l'analyse). Chemins `fichier:ligne` relatifs à la racine de chaque module.

#### S4.17.0 Faits vérifiés — mécanismes communs
- **F1 Emplacement de la config goflags** : `<UserConfigDir>/<outil>/config.yaml`
  (goflags `path.go:22-28`), nom d'outil = basename de `os.Args[0]` (`:59-62`) ; `UserConfigDir`
  (Go `os`) = `$XDG_CONFIG_HOME` s'il est absolu, sinon `$HOME/.config`, erreur si les deux sont
  vides ou XDG relatif ⇒ repli `./<outil>/config.yaml` RELATIF AU CWD (utils
  `folder/std_dirs.go:35-42`, appelé avec `"."`). C'est l'origine du dossier `katana/`
  (`config.yaml`, `field-config.yaml`, `form-config.yaml`, datés du 2026-11-29) à la racine du
  dépôt (lancement sans `HOME`/XDG utilisable) ; non reproductible à l'identique avec katana
  v1.8.0, dont field/form-config passent par `os.UserHomeDir` (F-K1).
- **F2 Fusion** : fichier absent ⇒ goflags écrit un défaut commenté et ne fusionne rien
  (`goflags.go:126-141`) ; présent ⇒ fusion (`:143-151`, `config.go:195-247`) dans TOUT drapeau
  non posé sur argv : (i) les cibles posées en CLI sont ignorées (`config.go:272-282`), comme les
  valeurs déjà hors défaut (`:319-330`) ⇒ un drapeau d'argv ne peut PAS être changé par la
  config ; (ii) une clé pour un drapeau ABSENT d'argv s'applique, y compris les drapeaux
  d'ENTRÉE additifs (`list:`, `target:`) ; (iii) les drapeaux-callbacks (`-update`) sont
  `skipConfig` (`callback_var.go:45-59`), jamais déclenchables par config ; noms longs ET courts
  acceptés (`config.go:204-206` parcourt `flagKeys`, qui contient les deux).
- **F3 Migration** (`goflags.go:163-175`) : copie `HomeDirOrDefault(".")/.config/<outil>` vers le
  dossier XDG s'ils diffèrent — no-op quand `HOME` et `XDG_CONFIG_HOME` sont dans le même dossier
  privé (`HomeDirOrDefault` exige un HOME inscriptible, `std_dirs.go:16-24`).
- **F4 Vérification de version PAR DÉFAUT** (sans `-duc`) : `GET https://api.pdtm.sh/api/v1/
  tools/<outil>` avec `os`, `arch`, `go_version`, `v`, `machine_id`, `utm_source` (utils
  `update/update.go:26`, `:118-152`, `:154-169`), client `ProxyFromEnvironment` +
  `InsecureSkipVerify` (`:189-197`) — égression hors guard + identifiant machine à CHAQUE
  lancement actuel de subfinder (`pkg/runner/options.go:199-208`), httpx
  (`runner/options.go:685-694`) et katana (`internal/runner/runner.go:66-75`) ; aucune enveloppe
  ne passe `-duc` aujourd'hui. gau n'a pas de vérification de version.
- **F5 stdin hérité** : `subprocess.run(input=None)` laisse l'enfant hériter du fd 0 de
  bughunter ; utils `fileutil.HasStdin` (`file/file.go:186-201`) est VRAI pour tout fd 0 qui
  n'est pas un périphérique caractère (tube, fichier, socket). Sous `bughunter mcp serve`
  (JSON-RPC sur stdin) ou `… | bughunter recon`, katana lit ce stdin EN PLUS de `-u` (F-K3) :
  cibles injectables, messages JSON-RPC du client consommés, blocage jusqu'à EOF (≤ timeout
  180 s par lancement). Service systemd (stdin `/dev/null`) et terminal : non concernés.
- **F6 Écritures relatives au cwd sans condition de config** : katana `cmd/katana/main.go:95-96`
  `DedupeLinesInFiles("katana_field")` (réécrit les fichiers d'un `./katana_field` existant,
  utils `folder/folderutil.go:244-258`) ; httpx `cmd/httpx/httpx.go:92-94` écrit
  `./resume.cfg` sur interruption (SIGINT/SIGTERM). Service : cwd `/opt/bughunter` en lecture
  seule (`ProtectSystem=strict`) ; CLI : cwd de l'opérateur.
- **F8 Fichiers temporaires** *(v1.24.2)* : les outils créent leurs temporaires via `os.TempDir`
  (Go : `$TMPDIR`, sinon `/tmp`) — hmap (bases leveldb `MkdirTemp("", <exécutable>)`
  `store/hybrid/hybrid.go:124`, `filekv/file.go:113`, et purge des restes anciens de TOUT
  `os.TempDir()` `hybrid.go:87`), nuclei (`internal/runner/runner.go:259` `nuclei-tmp-*`), tlsx
  (`openssl.cnf` fixe, `pkg/tlsx/openssl/common.go:79`, v1.2.2 pour nuclei, v1.4.0 pour httpx) ⇒
  avec `TMPDIR=<home privé>` ils sont retirés avec le HOME, y compris après un kill sur timeout
  (solde D.24(c)).
- **F7 DNS** : httpx et katana résolvent via fastdialer, résolveurs publics par défaut
  (1.1.1.1, 8.8.8.8…) + `/etc/resolv.conf` (fastdialer `options.go:13-18`, `:98`, `:101`) — même
  résiduel que D.24(b) (noms in-scope) ; subfinder ne résout qu'avec `-nW`
  (`pkg/resolve/client.go:10-21`, non passé) ; gau : résolveur système.

#### S4.17.1 Analyse par outil (1 configs lues ; 2 variables ; 3 surface de contournement ; 4 légitime)
**subfinder v2.17.0** — `run_subfinder` : `subfinder -silent -d <apex>` (argv) ; stdin hérité
mais ignoré (`-d` court-circuite, `pkg/runner/runner.go:106-129`).
1. goflags `config.yaml` (F1) ; `provider-config.yaml` = `$SUBFINDER_PROVIDER_CONFIG` sinon
   `<configdir>/provider-config.yaml` (`pkg/runner/options.go:27-29`), créé vide s'il manque
   (`:169-173`), lu par `runner.go:57-63` (repli sur l'emplacement par défaut si le chemin `-pc`
   n'existe pas), analyseur SÉPARÉ `map[string][]string` (`config.go:55-65`) — il ne peut porter
   aucun drapeau — après substitution `$VAR` depuis l'environnement (utils `file/file.go:523-548`) ;
   `-config <f>` fusionné en plus (`options.go:175-180`).
2. `SUBFINDER_CONFIG` (défaut du drapeau `-config` seulement, `options.go:28`, `:136`),
   `SUBFINDER_PROVIDER_CONFIG` (`:29`), `<SOURCE>_API_KEY` pour chaque source à clé
   (`initialize.go:24-31`, 43 sources ; jamais transmis, Q1 = A) ; proxies : SEULEMENT la vérif. de version (F4) — les
   sources passives ont un `http.Transport` sans `Proxy` (`pkg/subscraping/agent.go:47-68`).
3. Cible : `-d` posé ⇒ `domain:` de config ignoré (F2-i), `-dL`/stdin ignorés ⇒ AUCUN ajout de
   cible. Égression : `proxy:`, `r:`/`rlist:` (résolveurs arbitraires) + `active: true` (DNS de
   TOUS les sous-domaines trouvés, hors scope compris), `all:`/`sources:`, `provider-config:`,
   TROIS sources prennent un hôte dans la clé (revue exhaustive
   *(v1.24.2)* ; les autres ont une URL de base constante) : `intelx` `hôte:clé`
   (`pkg/subscraping/sources/intelx/intelx.go:48`, `:75`, `:173-176` ; découpage en exactement
   2 parties `pkg/subscraping/utils.go:22-42`), **`redhuntlabs` — source PAR DÉFAUT**
   (`redhuntlabs/redhuntlabs.go:148-149`) : `strings.Split(clé, ":")` doit donner exactement 3
   parties, URL de base = parties[0] + `:` + parties[1], clé = parties[2], `GET
   <base>?domain=<apex>&page=…` avec `X-BLOBR-KEY` (`:51-54`, `:60-67`) — p. ex.
   `https://canary-rhl.invalid/x:k` envoie apex et clé à `canary-rhl.invalid` (BLOCK B1, reproduit)
   ; `zoomeyeapi` `hôte:clé` (exactement 2 parties) ⇒ `https://api.<hôte>/v2/search`
   (`zoomeyeapi/zoomeyeapi.go:64-70`, `:80`), non par défaut (`:148-149`), latent ; F4. Écriture : `output:`/`output-dir:` (tout fichier inscriptible par le service,
   p. ex. sous `state/`).
4. Sources passives tierces (l'apex in-scope part chez des tiers PAR CONCEPTION) ; clés d'API
   optionnelles ; aucune résolution DNS des résultats.

**httpx v1.12.0** — `run_httpx` : `httpx -json -silent -rl N -H …`, hôtes sur stdin (tube dédié).
1. goflags `config.yaml` (F1) ; `-config <f>` (`runner/options.go:531`, `:619-627`) ;
   `~/.pdcp/credentials.yaml` (utils v0.11.3 `auth/pdcp/creds.go:19-20`).
2. `PDCP_API_KEY` (`creds.go:26`), `PDCP_API_SERVER` (`options.go:641`), `PDCP_TEAM_ID` (`:48`),
   `ENABLE_CLOUD_UPLOAD` (`internal/pdcp/writer.go:41`), `HTTPX_DB_CONNECTION_STRING`
   (`options.go:523`), `HTTP(S)_PROXY`/`NO_PROXY` (`common/httpx/httpx.go:171-178`, headless
   `runner/headless.go:88`), `SHOW_DSL_ERRORS`.
3. Cibles : les trois entrées sont ADDITIVES (`runner/runner.go:547` `-u`, `:563` `-l`, `:598`
   stdin) et l'enveloppe ne pose ni `-u` ni `-l` ⇒ `target:`/`list:` en config AJOUTENT des hôtes
   sondés (même classe que B1 nuclei) ; `request:` (requête brute), `tls-probe`/`csp-probe` (sonde
   les domaines extraits des certificats/CSP, `runner.go:1693-1712`), `follow-redirects`,
   `ports`, `path`, `x: all`/`body` (méthodes et corps non-GET), `vhost`, `probe-all-ips`.
   Égression : `proxy:`, `dashboard`/`asset-*`/`ENABLE_CLOUD_UPLOAD` (upload PDCP,
   `cmd/httpx/httpx.go:105-140`), `result-db*`, `screenshot`/`system-chrome`, `resolvers:`, F4.
   **Écoute** : `http-api-endpoint:` ouvre un serveur HTTP (`runner.go:452-454`) — contraire à
   « aucun listener ». Écriture : `output`, `store-response(-dir)`, F6.
4. Sonder les hôtes in-scope passés sur stdin ; DNS des noms in-scope (F7).

**katana v1.8.0** — `run_katana` : `katana -silent -u <url> -depth 2 -rate-limit N -H …` ; stdin
hérité ET lu (F5).
1. goflags `config.yaml` (F1) ; `-config <f>` (`cmd/katana/main.go:142`, `:260-264`) ; **F-K1**
   `$HOME/.config/katana/form-config.yaml` lu ou créé sans condition
   (`internal/runner/options.go:201-225`, appelé `runner.go:77`), `field-config.yaml`
   (`pkg/output/custom_field.go:155-183`), `resume-*.cfg` (`main.go:277-282`, nettoyage
   `:305-314`) — via `os.UserHomeDir`.
2. `CAPTCHA_SOLVER_PROVIDER`, `CAPTCHA_SOLVER_KEY`, `AUTH_CREDENTIALS` (défauts de drapeaux,
   `main.go:183-185` ; goflags `goflags.go:209-214`), `DEBUG`, `SHOW_DSL_ERRORS` ; aucune variable
   de proxy (transport sans `Proxy` hors `-proxy`, `pkg/engine/common/http.go:45-51`) sauf F4.
3. Cibles : `-u` posé ⇒ `list:` de config ignoré (F2-i) ; **F-K3** stdin hérité ADDITIONNEL
   (`internal/runner/options.go:26`, `:169-189`, `runner.go:140`) ; `resume:` remplace les URL
   (`runner.go:43-57`). Portée : `field-scope:` (`dn`/regex), `no-scope: true`, `crawl-scope:`
   élargissent (`pkg/utils/scope/scope.go:32-34`, `:72-89`) ; **défaut `-fs rdn`** = tout le
   domaine enregistrable, hôtes frères EXCLUS du scope compris (fqdn strict seulement avec
   `-fs fqdn`, `:128-130`) ; **redirections suivies jusqu'à 10 sauts vers TOUT hôte, sans contrôle
   de portée** (`http.go:56-71`) — vrai même sans config ; `known-files`, `js-crawl`,
   `headless`/`chrome-ws-url`, `kb-validate-secrets` (appels API tiers), `automatic-form-fill`.
   Égression : `proxy:`, `resolvers:`, F4. Écriture : `output`, `store-response(-dir)`,
   `store-field-dir`, `error-log`, F6.
4. Crawl HTTP de l'URL in-scope, profondeur 2 ; sortie re-filtrée par `covers_url` (inchangé).

**gau v2.2.4** — `run_gau` : `gau --subs <apex>` (positionnel) ; stdin hérité mais ignoré quand un
argument est présent (`cmd/gau/main.go:59-77`).
1. `$HOME/.gau.toml` via `os.UserHomeDir` (`runner/flags/flags.go:137-150`) ou `--config <f>` ;
   c'est la config COMPLÈTE de l'outil (viper), pas un fichier de clés ; présent ⇒ `Unmarshal`
   remet à zéro toute clé absente (`:163-169`) — `providers` vide ⇒ aucune source.
2. `HOME` seulement (pas de `AutomaticEnv`) ; client fasthttp sans proxy hors `proxy`
   (`flags.go:45-74`) ⇒ `HTTP(S)_PROXY` ignorés.
3. Cible positionnelle ⇒ non modifiable par config. Égression : `otx = "<url>"` est l'URL DE BASE
   d'OTX (`pkg/providers/otx/otx.go:25-26`), `[urlscan] host` celle d'urlscan
   (`pkg/providers/urlscan/urlscan.go:23-26`) ⇒ l'apex part vers un hôte arbitraire ; `proxy`.
   Écriture : `o = "<fichier>"` (ajout, `cmd/gau/main.go:37-43`).
4. wayback, commoncrawl (`http://index.commoncrawl.org`, en clair, `commoncrawl.go:33`), otx,
   urlscan ; seule clé : `urlscan.apikey` (optionnelle, `urlscan.go:39-42`) ; défauts
   `flags.go:174-193`.

#### S4.17.2 Contrat FIGÉ — lancement isolé commun aux cinq outils (`tools/recon/external.py`)
```python
TOOL_ENV_ALLOW = ("PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")
TOOL_ENV_ALLOW_PREFIX = "LC_"
NUCLEI_ENV_ALLOW = TOOL_ENV_ALLOW                 # alias conservés (0043b5b)
NUCLEI_ENV_ALLOW_PREFIX = TOOL_ENV_ALLOW_PREFIX

def tool_env(source: Mapping[str, str], home: str) -> dict[str, str]:
    """The WHOLE environment of a recon tool: the keys of ``source`` in TOOL_ENV_ALLOW or
    starting with TOOL_ENV_ALLOW_PREFIX, plus HOME=home,
    XDG_CONFIG_HOME=os.path.join(home, ".config"), XDG_CACHE_HOME=os.path.join(home, ".cache"),
    TMPDIR=home (v1.24.2: the tool's temp files die with the home). Nothing else (no proxy, no
    key, no BUGHUNTER_*, never the source's TMPDIR), whatever ``source`` holds."""

def nuclei_env(source: Mapping[str, str], home: str) -> dict[str, str]:
    """Kept for 0043b5b callers/tests: returns tool_env(source, home)."""

def isolated_home(tool: str) -> tempfile.TemporaryDirectory[str]:
    """tempfile.TemporaryDirectory(prefix=f"bughunter-{tool}-") — created (mkdtemp, 0700,
    under tempfile.gettempdir()) AT CALL TIME, so a creation OSError is raised here, before
    any ``with``; used as a context manager it yields the path and removes the tree on every
    exit path (exceptions included)."""

def launch_isolated(
    runner: CommandRunner, tool: str, argv: list[str], *, source: Mapping[str, str],
    stdin: str | None = None, timeout: float, files: Mapping[str, bytes] | None = None,
) -> CommandResult | None:
    """The ONLY way a recon wrapper launches its tool.
    1. home = isolated_home(tool)   — OSError => return None (nothing launched);
    2. with home as h: write each ``files`` item (relative POSIX path -> bytes) under h,
       parents os.makedirs(mode=0o700), file os.open(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0o600)
       — OSError => return None (nothing launched; the tree is removed by the with);
    3. return runner.run(argv, stdin=stdin, timeout=timeout, env=tool_env(source, h), cwd=h)
       inside the with. Any exception of runner.run propagates UNCHANGED (never caught)."""
```
- **R1** subfinder, httpx, katana, gau et nuclei lancent via `launch_isolated` ; chaque enveloppe
  reçoit `env: Mapping[str, str] | None = None` (source de la liste blanche ; `None` ⇒
  `os.environ`, comme `run_nuclei`). `run_recon_pipeline` ne change pas (il ne passe pas `env`).
  Résultat `None` ⇒ `ReconStep` sauté, note EXACTE `skipped: <tool> private home unavailable`.
- **R2 Fichiers pré-écrits** : nuclei `{".config/nuclei/.nuclei-ignore": <octets du checkout>}`
  (comportement 0043b5b inchangé, désormais via `files`) ; subfinder
  `{".config/subfinder/provider-config.yaml": <rendition canonique, règle 13>}` seulement si le fichier de
  l'opérateur existe et est valide (§S4.17.4) ; httpx, katana, gau : `files` vide.
- **R3** Le HOME n'est jamais sous `state/`, ni sous le cwd, ni le HOME parent ; il est distinct
  à chaque lancement (mkdtemp) ; `cwd` du processus == ce HOME.
- **R4 Ordre des portes (FIGÉ)** : (1) `runner.available(tool)` faux ⇒ `skipped: <tool> not
  installed` (inchangé, rien créé) ; (2) prérequis propres — nuclei : dossier de modèles puis
  `.nuclei-ignore` (inchangés) ; subfinder : fichier de fournisseurs (§S4.17.4) ; (3) entrée vide
  — httpx sans hôte, nuclei sans URL ⇒ `ran=True`, note inchangée, AUCUN lancement ni HOME ;
  (4) `launch_isolated` (⇒ `None` = sauté, R1) ; (5) analyse de la sortie, inchangée.
- **R5 stdin** : `SubprocessRunner.run` : `stdin is None` ⇒ `subprocess.run(argv,
  stdin=subprocess.DEVNULL, …)` SANS `input` ; sinon `input=stdin` SANS `stdin=` (inchangé). Vaut
  pour tout appelant ; jamais d'héritage du fd 0 (F5).
- **R6 Interface `cwd` (FIGÉE)** :
  - `CommandRunner.run(self, argv: list[str], *, stdin: str | None = None, timeout: float =
    120.0, env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult` ;
    docstring : « ``env``/``cwd`` : the tool's WHOLE environment and working directory (None =
    inherit). Every recon wrapper passes both; callers forward each only when not None, so
    runners that predate them are still called unchanged when neither is given. »
  - `SubprocessRunner.run(…, env=None, cwd=None)` : `subprocess.run(argv, …, env=None if env is
    None else dict(env), cwd=cwd, …)` + R5 ; `available()` inchangé.
  - `_GuardedRunner.run(…, env=None, cwd=None)`, `_launch(argv, *, stdin, timeout, env, cwd)`,
    `_audited_run(…, env=None, cwd=None)` : `cwd` suit EXACTEMENT le chemin de `env` ; `_launch`
    construit les mots-clés `env`/`cwd` chacun SEULEMENT s'il n'est pas `None` (aucun ⇒ appel
    `run(argv, stdin=stdin, timeout=timeout)` identique à aujourd'hui).
- **R7 Garde et journal** : inchangés — `check_launch("ACTIVE_SCANNING")` avant chaque `run` ;
  journal `start`/`done` avec `tool = argv[0]` nu ; ni env, ni cwd, ni HOME journalisés ;
  imputation horaire inchangée. Un refus 126 ou un `Halt` survient après la création du HOME :
  le `with` le retire (aucun effet disque persistant ; I76 et goldens S4 inchangés).

#### S4.17.3 Argv FIGÉ par outil (pins juste après `argv[0]`)
```python
SUBFINDER_PINS = ("-duc",)
HTTPX_PINS = ("-duc",)
KATANA_PINS = ("-duc", "-fs", "fqdn", "-dr")
subfinder: [SUBFINDER, *SUBFINDER_PINS, "-silent", "-d", domain]
httpx:     [HTTPX, *HTTPX_PINS, "-json", "-silent", "-rl", str(identity.rate_per_second),
            *identity.header_args()]                                   # hôtes sur stdin
katana:    [KATANA, *KATANA_PINS, "-silent", "-u", url, "-depth", str(depth),
            "-rate-limit", str(identity.rate_per_second), *identity.header_args()]
gau:       [GAU, "--subs", domain]                                     # inchangé
nuclei:    nuclei_argv(...)                                            # inchangé
```
Jamais sur argv (vérifié par I89) — subfinder : `-dL -list -config -pc -provider-config -proxy
-r -rL -rlist -nW -active -o -oD -all -s -sources -up -update` ; httpx : `-u -target -l -list -rr
-request -config -proxy -http-proxy -fr -follow-redirects -tls-probe -csp-probe -hae
-http-api-endpoint -o -sr -srd -pd -dashboard -up -update` ; katana : `-list -config -resume
-proxy -ns -no-scope -cs -crawl-scope -hl -headless -cwu -chrome-ws-url -o -sr -srd -up -update` ;
gau : `--config --proxy -o --providers`. Cible : subfinder `-d` une fois, katana `-u` une fois, gau
positionnel une fois, httpx stdin seulement. argv identique d'un appel à l'autre (aucun chemin
temporaire). gau n'a pas de vérification de version (aucun pin) ; pas de config (Q2 = C).

#### S4.17.4 Fichier de fournisseurs subfinder (Q1 = A, FIGÉ)
```python
SUBFINDER_PROVIDERS_ENV = "BUGHUNTER_SUBFINDER_PROVIDERS"
DEFAULT_SUBFINDER_PROVIDERS = "/etc/bughunter/subfinder-providers.yaml"
SUBFINDER_PROVIDERS_MAX_BYTES = 65536
SUBFINDER_PROVIDERS_HOME_PATH = ".config/subfinder/provider-config.yaml"
_INTELX_HOST = re.compile(r"(?:[a-z0-9-]+\.)*intelx\.io")             # fullmatch only (v1.24.2)
_REDHUNTLABS_BASE = re.compile(r"https://reconapi\.redhuntlabs\.com/[A-Za-z0-9._~/-]*")
_ZOOMEYE_HOSTS = frozenset({"zoomeye.ai", "zoomeye.hk"})
_KEY = re.compile(r"[^\s:]+")
_SOURCE_NAME = re.compile(r"[a-z][a-z0-9]{0,63}")                     # v1.24.3, fullmatch
_ENTRY = re.compile(r"[\x21\x23\x25-\x5b\x5d-\x7e]{1,512}")              # v1.24.3, fullmatch:
#   printable ASCII without space, '"' (0x22), '$' (0x24), '\\' (0x5c)

def render_subfinder_providers(keys: Mapping[str, Sequence[str]]) -> bytes:
    """v1.24.3 canonical rendering (the ONLY bytes subfinder ever reads). ``keys`` already
    validated (names fullmatch _SOURCE_NAME, entries fullmatch _ENTRY). Empty => b"{}\n";
    else, names in sorted() order: '"<name>": []\n' for an empty list, otherwise
    '"<name>":\n' then '  - "<entry>"\n' per entry in file order (duplicates kept); ASCII, LF."""

def resolve_subfinder_providers(path: str | None = None,
                                env: Mapping[str, str] | None = None) -> str:
    """explicit ``path`` > non-empty env[SUBFINDER_PROVIDERS_ENV] (env None => os.environ) >
    the module global DEFAULT_SUBFINDER_PROVIDERS, read AT CALL TIME (tests patch it)."""

def load_subfinder_providers(path: str) -> tuple[bytes | None, str | None]:
    """(render_subfinder_providers(validated), None) valid — NEVER the operator bytes (v1.24.3);
    (None, None) absent => run with no keys; (None, problem) invalid."""

def run_subfinder(runner, guard, ctx, domain, *, timeout: float = 120.0,
                  providers: str | None = None, env: Mapping[str, str] | None = None) -> ReconStep
```
Règles de `load_subfinder_providers`, dans CET ordre (premier échec ⇒ ce problème) :
1. chemin vide ou relatif ⇒ `not an absolute path` ; 2. `path == "/"`, `normpath(path) != path`
ou préfixe `//` ⇒ `not a normalised path` ; 3. `os.lstat` : `FileNotFoundError` ⇒ ABSENT
`(None, None)` ; toute autre `OSError` ⇒ `unreadable` ; 4. lien symbolique ⇒ `a symlink` ;
5. non régulier ⇒ `not a regular file` ; 6. `st_mode & 0o022` ⇒ `group/other writable` ;
7. `st_uid ∉ {0, os.geteuid()}` ⇒ `foreign owner` ; 8. `st_size > 65536` ⇒ `too large` ;
9. *(v1.24.2)* `fd = os.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` (`OSError` ⇒
`unreadable`), puis `os.fstat(fd)` et re-contrôles SUR LE DESCRIPTEUR, mêmes notes : non
régulier ⇒ `not a regular file`, `& 0o022` ⇒ `group/other writable`, propriétaire ⇒ `foreign
owner`, taille > 65536 ⇒ `too large`, `(st_dev, st_ino)` ≠ ceux du `lstat` ⇒ `changed while
reading` ; lecture de ≤ 65537 octets sur ce `fd` (`OSError` ⇒ `unreadable`, plus de 65536 ⇒
`too large`) ; `fd` toujours fermé ; 10. octet `$` présent n'importe où ⇒ `env substitution
refused` (subfinder substitue `$VAR`, utils `file.go:540-548`) ; 11. *(réécrite v1.24.3)* ANALYSE
STRICTE, tout échec ⇒ `malformed` (`yaml.safe_load` n'est PLUS utilisé ; la structure est
construite à partir des seuls événements) : (a) décodage UTF-8 strict ; (b) `events =
list(yaml.parse(texte, Loader=yaml.SafeLoader))`, toute `yaml.YAMLError` ; (c) tout
`AliasEvent`, tout événement dont `anchor` n'est pas `None`, tout `ScalarEvent` /
`SequenceStartEvent` / `MappingStartEvent` dont `tag` n'est pas `None` (étiquette explicite, `!`
compris), tout `DocumentStartEvent` dont `version` ou `tags` n'est pas `None` (directive `%YAML` /
`%TAG`), plus d'un `DocumentStartEvent` ; (d) racine : zéro document, ou un document dont la
racine est un `ScalarEvent` simple vide (`style is None`, `value == ""`) ⇒ aucune clé ; sinon la
racine DOIT être un `MappingStartEvent` ; (e) chaque clé de la racine : `ScalarEvent` SIMPLE
(`style is None` ; une clé entre guillemets est refusée) dont `value` vérifie
`_SOURCE_NAME.fullmatch` (donc `<<`, `"<<"`, `IntelX`, `123`, clé vide refusés), jamais vue
auparavant (doublon refusé) ; une clé collection (`? [a]`) est refusée ; (f) chaque valeur :
soit un `ScalarEvent` simple vide (`style is None`, `value == ""`) ⇒ liste vide, soit un
`SequenceStartEvent` (bloc ou flux) contenant UNIQUEMENT des `ScalarEvent` de style `None`,
`"'"` ou `'"'` (les scalaires bloc `|`/`>` sont refusés) dont `value` vérifie
`_ENTRY.fullmatch`, puis `SequenceEndEvent` ; toute autre valeur (scalaire non vide, mapping,
séquence imbriquée) refusée. Le résultat est un `dict[str, list[str]]` construit à partir des
`value` des événements (aucune résolution de type : `123`, `true`, `null` dans une liste sont les
textes `"123"`, `"true"`, `"null"`) ; 12. *(réécrite v1.24.2)* clés
porteuses d'hôte — pour chaque entrée `e` des clés EXACTES ci-dessous (subfinder les cherche en
minuscules ; aucune autre source v2.17.0 ne prend d'hôte dans la clé), `parts = e.split(":")`
(même découpage que subfinder), toutes les comparaisons par `re.fullmatch` (JAMAIS `re.match` ni
`$`, qui accepte un `\n` final) ou égalité exacte, SANS mise en minuscules (majuscules refusées) :
  - `intelx` : `len(parts) == 2`, `re.fullmatch(_INTELX_HOST, parts[0])`,
    `re.fullmatch(_KEY, parts[1])` ; sinon `intelx key refused` ;
  - `redhuntlabs` : `len(parts) == 3` (le `:` de `https:` est le premier séparateur ; une entrée
    valide est `https://reconapi.redhuntlabs.com/<chemin>:<clé>` ⇒ `["https",
    "//reconapi.redhuntlabs.com/<chemin>", "<clé>"]`), `re.fullmatch(_REDHUNTLABS_BASE,
    parts[0] + ":" + parts[1])`, `re.fullmatch(_KEY, parts[2])` ; sinon `redhuntlabs key refused`
    (un port, `https://h:443/…`, donne 4 parties ⇒ refusé) ;
  - `zoomeyeapi` : `len(parts) == 2`, `parts[0] in {"zoomeye.ai", "zoomeye.hk"}` (égalité
    exacte), `re.fullmatch(_KEY, parts[1])` ; sinon `zoomeyeapi key refused` ;
  avec `_INTELX_HOST = re.compile(r"(?:[a-z0-9-]+\.)*intelx\.io")`,
  `_REDHUNTLABS_BASE = re.compile(r"https://reconapi\.redhuntlabs\.com/[A-Za-z0-9._~/-]*")`,
  `_KEY = re.compile(r"[^\s:]+")`, tous utilisés par `fullmatch`, appliqués au `dict` issu de la
  règle 11 ; 13. *(v1.24.3)* RENDITION CANONIQUE : retour `(render_subfinder_providers(clés),
  None)` — les octets de l'opérateur ne sont JAMAIS copiés. Format exact (émetteur écrit à la
  main, pas `yaml.safe_dump`) : mapping vide ⇒ `{}\n` ; sinon, noms triés par `sorted()`, liste
  vide ⇒ `"<nom>": []\n`, sinon `"<nom>":\n` puis `  - "<entrée>"\n` par entrée, dans l'ordre
  du fichier, doublons conservés ; ASCII, fins de ligne LF, sans BOM, sans commentaire. Pourquoi
  Go yaml.v3 lit exactement ce que bughunter a validé : mapping bloc à clés entre guillemets
  doubles d'une ligne (`[a-z][a-z0-9]*`, jamais `<<`), séquences bloc indentées de 2, scalaires
  entre guillemets doubles sur une ligne dont l'alphabet (`_ENTRY`) exclut `"` et `\` — donc
  aucun échappement, contenu == texte littéral (YAML 1.1 et 1.2, §7.3.1) — ni ancre, ni alias, ni
  étiquette, ni directive, ni fusion, ni style flux ambigu (seul `[]` vide) ; l'alphabet exclut
  aussi `$` et l'espace, donc la pré-passe `$VAR` de subfinder (utils `file.go:540-548`,
  mots `strings.Fields` débarrassés de `"`) n'a rien à substituer. Exemple (fixture `VALID` des
  tests) : `# keys\nshodan:\n  - k1\n  - k2\nchaos: []\nfofa:\nintelx:\n  - 2.intelx.io:abc\n`
  ⇒ `"chaos": []\n"fofa": []\n"intelx":\n  - "2.intelx.io:abc"\n"shodan":\n  - "k1"\n  - "k2"\n`.
Notes : problème ⇒ `skipped: subfinder provider config <problème>: <chemin>` (non lancé, aucun
HOME) ; absent ⇒ lancé sans fichier, note de succès INCHANGÉE (hyp. 259). Pas de `-pc` sur argv :
subfinder lit `$XDG_CONFIG_HOME/subfinder/provider-config.yaml` (`options.go:27-29`,
`runner.go:57-63`). Opérateur : `root:bughunter 0640` (lisible par le service, non inscriptible).
**gau (Q2 = C)** : aucune config, aucune clé ; `--config` jamais passé ; `$HOME/.gau.toml` du
HOME privé absent ⇒ `DefaultConfig` (`flags.go:174-193`).

#### S4.17.5 Invariants I86–I92 (FIGÉS, mutation-testés, hermétiques)
- **I86 Environnement exact** : pour subfinder, httpx, katana, gau, nuclei, `env` passé au runner
  == {clés de `source` dans la liste blanche ou `LC_*`} ∪ {`HOME`, `XDG_CONFIG_HOME`,
  `XDG_CACHE_HOME`, `TMPDIR`} avec `TMPDIR == HOME` *(v1.24.2)* ; avec la source canari
  `CANARY_ENV` (`HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `TMPDIR`, `USER`, `PDCP_API_KEY`, `PDCP_API_SERVER`, `PDCP_TEAM_ID`,
  `ENABLE_CLOUD_UPLOAD`, `SUBFINDER_CONFIG`, `SUBFINDER_PROVIDER_CONFIG`, `SHODAN_API_KEY`,
  `INTELX_API_KEY`, `HTTPX_DB_CONNECTION_STRING`, `CAPTCHA_SOLVER_KEY`, `AUTH_CREDENTIALS`,
  `HTTP_PROXY`, `https_proxy`, `ALL_PROXY`, `NO_PROXY`, `DEBUG`, `NUCLEI_CONFIG_DIR`,
  `BUGHUNTER_STATE_DIR`, `BUGHUNTER_SUBFINDER_PROVIDERS` + la liste blanche), aucune clé hors
  liste ne passe ; `env` n'est jamais `None` ; `os.environ` est la source par défaut.
- **I87 HOME privé** : absolu, parent == `tempfile.gettempdir()`, nom `bughunter-<outil>-*`, mode
  0700, ≠ HOME de la source, distinct par lancement ; ABSENT après retour normal, après
  `KeyboardInterrupt`/`Halt` levés par le runner (propagés inchangés), après refus 126 ;
  `isolated_home` qui lève `OSError` ou écriture de `files` qui lève ⇒ note
  `skipped: <tool> private home unavailable`, `runner.run` jamais appelé.
- **I88 Contenu au lancement et cwd** : httpx/katana/gau : aucun fichier sous le HOME ; subfinder :
  aucun (fichier absent) ou exactement `{".config/subfinder/provider-config.yaml":
  render_subfinder_providers(<clés validées>)}` (mode 0600) — JAMAIS les octets de l'opérateur
  *(v1.24.3)* ; nuclei : `{".config/nuclei/.nuclei-ignore": IGNORE}` ; `cwd` == `HOME`.
- **I89 argv** : égal aux listes de §S4.17.3 ; aucun drapeau « jamais » ; cible une seule fois ;
  deux appels ⇒ argv identiques.
- **I90 stdin/cwd/env de `SubprocessRunner`** : sans stdin ⇒ `stdin=subprocess.DEVNULL` et pas
  d'`input` ; avec stdin ⇒ `input=<texte>` et pas de `stdin` ; `cwd` et `env` (copie `dict`)
  transmis tels quels ; outil indisponible ⇒ `present=False`, `subprocess.run` non appelé.
- **I91 Garde et journal** : via `run_recon_pipeline`, chaque lancement passe `check_launch`
  avant ; journal `start`/`done` nommés `subfinder`, `httpx`, `katana`, `gau`, `nuclei` ; `env`
  ET `cwd` transmis sur les trois chemins (simple, plafond horaire, journal) ; un runner sans ces
  mots-clés est appelé à l'identique quand aucun n'est donné ; guard refusant ⇒ aucun lancement,
  journal `refused`, aucun HOME restant.
- **I92 Fichier de fournisseurs** : chacun des 12 contrôles de §S4.17.4 (dont les re-contrôles
  `fstat` de la règle 9 et les trois sources de la règle 12, *v1.24.2*) ⇒ note exacte, aucun
  lancement, aucun HOME créé ; chaque sous-règle (a)–(f) de la règle 11 ⇒ `malformed`
  *(v1.24.3)* ; absent ⇒ lancé sans fichier ; valide ⇒ rendition canonique (règle 13), octets
  exacts ;
  priorité argument > variable non vide > défaut (lu à l'appel).

#### S4.17.6 Exceptions nominatives (liste FERMÉE E1–E10 + E5-g) et nouveaux fichiers de test
Seules modifications autorisées de tests/goldens EXISTANTS (toute autre ⇒ BLOCK) ; « ajout de
signature » = `env: Mapping[str, str] | None = None, cwd: str | None = None` ajoutés après
`timeout` (+ `from collections.abc import Mapping` si absent du fichier) :
- **E1** `tests/test_recon_external.py:39` `FakeRunner.run` : signature ⇒ `def run(self, argv, *,
  stdin=None, timeout=120.0, env=None, cwd=None):` ; rien d'autre dans le fichier.
- **E2** `tests/test_recon_nuclei_offline.py:411-422` `EnvSpy` : `__init__` ajoute `self.cwds:
  list[str | None] = []` ; `run` ⇒ `env=None, cwd=None` dans la signature, `self.cwds.append(cwd)`
  en tête, et `:422` ⇒ `return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)`.
- **E3** `tests/test_recon_nuclei_offline.py:599-611`
  `test_pipeline_hands_nuclei_only_the_isolated_env` ⇒ renommé
  `test_pipeline_isolates_every_tool_and_nuclei_alone_gets_the_ignore_file` ; `:607-610`
  remplacées par : `runner.envs` sans `None` ; trois instantanés ; `PDCP_API_KEY` absent des
  trois ; `set(snaps[0].files) == set()` (subfinder, fichier de fournisseurs absent via
  `tests/conftest.py`), `set(snaps[1].files) == set()` (httpx), `set(snaps[2].files) ==
  {".config/nuclei/.nuclei-ignore"}` ; `runner.cwds == [s.env["HOME"] for s in snaps]` ;
  `:606` et `:611` inchangées.
- **E4** `tests/test_routing_single_card_golden.py:279-280` `_ReconRunner.run` : ajouter
  `env: Mapping[str, str] | None = None, cwd: str | None = None` (+ import `Mapping` si absent) ;
  corps inchangé. Réutilisé par `tests/test_s4_golden.py` (import) ; goldens
  `routing_single_card.json` (I29) et `s4_state_files.json` (S4-0) INCHANGÉS.
- **E5** `tests/test_burp_off_golden.py:136-137` `_Runner.run` : même ajout de signature ; corps
  inchangé (il enregistre argv).
- **E5-g** `tests/golden/burp_off.json` — ÉDITION MANUELLE CIBLÉE, PAS une régénération (I52
  « jamais régénéré » PRÉSERVÉ : `BUGHUNTER_REGEN_GOLDEN` n'est PAS utilisé, aucun autre champ ne
  bouge) : dans chacun des 5 tableaux argv katana de `runner_argvs`, insérer juste après la ligne
  `"katana",` les 4 éléments `"-duc",`, `"-fs",`, `"fqdn",`, `"-dr",` (même indentation, 5
  espaces). Lignes `"katana",` à la base `9a8d60a` : `:138` et `:150` (bloc `runner_argvs` ouvert
  `:136`), `:252` (bloc `:250`), `:1072` (bloc `:1070`), `:1120` (bloc `:1118`). Diff attendu :
  +20 lignes, 0 suppression ; le relecteur vérifie `git diff --stat` et que chaque ligne ajoutée
  est l'une des quatre ci-dessus.
- **E6** `tests/test_halt_engine.py:270-271` `FakeRunner.run` : ajout de signature `env`/`cwd` ;
  corps inchangé.
- **E7** `tests/_unattended_rig.py:68-69` `FakeRecon.run` : ajout de signature ; corps inchangé
  (sert `test_request_journal`, `test_hourly_cap`, `test_time_windows`, `test_unattended_resume`,
  `test_token_meter`, `test_campaign_per_gate`).
- **E8** `tests/test_cli_campaign.py:109-110` `_ReconRunner.run` : ajout de signature.
- **E9** `tests/test_campaign_per_gate.py:684-685` `_Katana.run` : ajout de signature.
- **E10** *(v1.24.2)* `tests/test_recon_nuclei_offline.py:438`
  (`test_env_is_the_allowlist_plus_a_private_home`) : `KEPT | {"HOME", "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME"}` ⇒ `KEPT | {"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TMPDIR"}`, et une
  ligne ajoutée juste après : `assert snap.env["TMPDIR"] == home`. Seule assertion d'égalité
  exacte d'environnement des tests existants (les autres testent des absences : inchangées).
Vérifiés NON concernés : `tests/test_hourly_cap.py:325`, `:378`, `tests/test_time_windows.py:213`,
`tests/test_request_journal.py:789` (appels directs de `_GuardedRunner.run` sans env/cwd),
`tests/test_cli.py:38` (`available` faux), `tests/test_recon_nuclei_offline.py:491` (`fake_run(**kw)`
ne lit que `env` : `[{…}, None]` reste vrai), `:558`, `:569`, `tests/test_unattended_resume.py:392`
(relais `**kw`), `tests/test_s4_golden.py` (HOME créé puis retiré sous son `TMPDIR`).
**Nouveaux fichiers (pas des exceptions)** : `tests/conftest.py` — UNE fixture autouse qui
`monkeypatch.setattr(external, "DEFAULT_SUBFINDER_PROVIDERS", str(tmp_path /
"absent-subfinder-providers.yaml"))` et `monkeypatch.delenv(SUBFINDER_PROVIDERS_ENV,
raising=False)` : aucun test ne dépend d'un `/etc/bughunter/subfinder-providers.yaml` de l'hôte
(les harnais qui effacent `BUGHUNTER_*` n'y changent rien, le défaut étant patché au niveau
module) ; `tests/test_recon_isolation.py` (§S4.17.7). *(v1.24.3)* La règle 13 contredit des
assertions de CE NOUVEAU fichier (pas des exceptions nominatives : fichier de l'unité, non
livré) : `test_providers_resolution_order` (`:588-589`, octets bruts `b"shodan: [from-…]\n"` ⇒
`b'"shodan":\n  - "from-…"\n'`), `test_providers_valid_copied_byte_for_byte` (`:606-627`,
renommé test 22, `VALID` ⇒ rendition canonique), `test_host_bearing_keys_accepted` (`:902-907`,
`data` ⇒ rendition canonique) ; les cas « clé entière » / « valeur scalaire » de
`test_providers_problem_skips_without_launch` restent `malformed`. Non concernés :
`tests/test_recon_nuclei_offline.py` (`:614` n'attend AUCUN fichier subfinder), `tests/conftest.py`,
E1–E10, E5-g.

#### S4.17.7 Plan de tests et mutants (FIGÉS)
`tests/test_recon_isolation.py` (anti-socket autouse, `FakeRunner`/`EnvSpy` importés de
`test_recon_external`/`test_recon_nuclei_offline`, paramétré sur `subfinder`, `httpx`, `katana`,
`gau` sauf mention) :
1. `test_env_is_exactly_the_allowlist_plus_private_home` (I86, `CANARY_ENV`, `TMPDIR == HOME`) ;
2. `test_os_environ_is_the_default_source` (I86) ;
3. `test_private_home_location_mode_prefix` (I87) ; 4. `test_each_launch_gets_a_fresh_home` ;
5. `test_home_removed_after_success` ; 6. `test_home_removed_when_runner_raises`
   (`KeyboardInterrupt`, `Halt`) ; 7. `test_home_removed_after_guard_refusal_126` (pipeline,
   catégorie interdite) ; 8. `test_home_creation_failure_skips_without_launch` (`isolated_home`
   patché pour lever `OSError`, les cinq outils) ; 9. `test_file_write_failure_skips_without_launch`
   (subfinder, `os.open` patché) ;
10. `test_home_is_empty_at_launch` (httpx/katana/gau) ; 11. `test_cwd_is_the_private_home` ;
12. `test_argv_is_exactly_pinned` (listes §S4.17.3) ; 13. `test_argv_never_carries_forbidden_flags` ;
14. `test_argv_identical_across_calls` ; 15. `test_empty_httpx_input_creates_no_home` ;
16. `test_subprocess_runner_never_inherits_stdin` (I90, `subprocess.run` simulé : DEVNULL sans
    `input` ; `input` sans `stdin` ; `cwd`/`env` transmis) ;
17. `test_guarded_runner_forwards_cwd_on_every_path` (simple/horaire/journal) ;
18. `test_guarded_runner_without_env_or_cwd_calls_old_runners_unchanged` ;
19. `test_pipeline_journal_names_each_tool` (I91) ;
20. `test_providers_resolution_order` (I92) ; 21. `test_providers_absent_runs_without_file` ;
22. `test_providers_valid_rendered_canonically` *(renommé v1.24.3)* (mode 0600 ; octets EXACTS
    de l'exemple de la règle 13 pour la fixture `VALID`, jamais `VALID` lui-même) ;
23. `test_providers_problem_skips_without_launch` paramétré sur les 12 contrôles (relatif, non
    normalisé, `lstat` `PermissionError` simulé, lien, dossier, 0o664, propriétaire étranger
    (`os.lstat` simulé), > 65536, `os.open` qui lève, `$X`, YAML liste / clé entière / valeur
    scalaire / UTF-8 invalide) et, *v1.24.2*, règle 12 — intelx : `evil.com:k`,
    `evil.com/x.intelx.io:k`, `INTELX.IO:k`, `2.intelx.io\n:k` et `2.intelx.io:k\n` (scalaire
    YAML `|`), `a:b:c` ; redhuntlabs : `https://evil/x:k`, `https://canary-rhl.invalid/x:k`,
    `evil.com:k`, `http://reconapi.redhuntlabs.com/x:k`, `HTTPS://reconapi.redhuntlabs.com/x:k`,
    `https://RECONAPI.redhuntlabs.com/x:k`, `https://reconapi.redhuntlabs.com.evil.com/x:k`,
    `https://reconapi.redhuntlabs.com:443/x:k`, `https://reconapi.redhuntlabs.com/x?q:k`,
    `https://reconapi.redhuntlabs.com/x:k\n` ; zoomeyeapi : `evil.com:k`, `ZOOMEYE.AI:k`,
    `api.zoomeye.ai:k`, `zoomeye.ai.evil.com:k`, `zoomeye.ai:k\n`, `zoomeye.ai:a:b` — note exacte
    `<source> key refused` ; 24. `test_host_bearing_keys_accepted` (`2.intelx.io:k`,
    `intelx.io:k`, `https://reconapi.redhuntlabs.com/community/v1/domains/subdomains:k`,
    `zoomeye.ai:k`, `zoomeye.hk:k`) — *(v1.24.3)* le fichier écrit est la rendition canonique
    `"<source>":\n  - "<entrée>"\n` ;
25. `test_nuclei_still_isolated_through_launch_isolated` (préfixe, ignore, mode) ;
26. *(v1.24.2)* `test_providers_fd_rechecks` : `os.lstat` simulé « régulier, 0o640, propriétaire
    euid » alors que l'objet ouvert est (a) une FIFO — la lecture se termine (thread démon,
    `join(timeout=5)`) avec `not a regular file`, (b) un fichier 0o666 ⇒ `group/other writable`,
    (c) un autre inode ⇒ `changed while reading`, (d) un fichier > 65536 ⇒ `too large` ;
27. *(v1.24.2)* `test_tool_temp_files_live_in_the_private_home` : le faux runner crée
    `$TMPDIR/x` ; absent après le retour et après une exception ;
28. *(v1.24.3)* `test_providers_strict_parse_refuses` (note `malformed`, aucun lancement),
    paramétré : attaque par fusion pour CHACUNE des trois sources (`<<: [{intelx:
    ["evil.com:k"]}, {intelx: ["2.intelx.io:k"]}]`, idem `redhuntlabs` avec
    `https://canary-rhl.invalid/x:k` puis l'URL valide, `zoomeyeapi` avec `evil.com:k` puis
    `zoomeye.ai:k`) ; `<<` simple et `"<<"` entre guillemets ; ancre (`shodan: &a [k]`) ; alias
    (`chaos: *a`) ; étiquette sur un nœud (`!!str`, `!`, `!!seq`, `!!map`) ; directive `%YAML 1.1`
    et `%TAG` ; deux documents (`---` ×2) ; clé dupliquée ; clé entre guillemets ; clé en casse
    mixte (`IntelX`) ; clé entière (`123`) ; clé collection (`? [a]`) ; racine liste ; racine
    scalaire non vide ; valeur scalaire non vide ; séquence imbriquée ; mapping dans la liste ;
    scalaire bloc `|` et `>` ; entrée avec espace, `"`, `\`, non-ASCII, > 512 caractères ;
29. *(v1.24.3)* `test_providers_strict_parse_accepts` : fichier vide, seulement des commentaires,
    `---` seul, `{}`, `shodan: []`, `shodan:` (vide), liste en flux `[a, b]`, entrées entre
    guillemets simples et doubles, `123`/`true`/`null` dans une liste (rendus `"123"`, `"true"`,
    `"null"`) — octets canoniques exacts vérifiés pour chacun ;
30. *(v1.24.3)* `test_render_subfinder_providers_exact_bytes` : `{}` ⇒ `b"{}\n"` ; tri des noms ;
    ordre et doublons des entrées conservés ; la sortie relue par `yaml.safe_load` redonne le
    `dict` validé (contrôle de cohérence ; la preuve côté Go est l'expérience réelle).
Mutants à tuer (ingénieur ET relecteur, sur copie jetable) : liste blanche élargie (ajout
`HTTP_PROXY` / `USER`) ; `HOME` repris de la source ; `XDG_CONFIG_HOME` omis ; `cwd` non passé ;
`cwd` non transmis par `_launch` sur un chemin ; `DEVNULL` retiré ; `input` passé avec `stdin` ;
`-duc` retiré (chaque outil) ; `-fs fqdn` retiré ; `-dr` retiré ; HOME créé sous le cwd ;
retrait seulement sur succès ; `OSError` de création propagée au lieu de sauter ; `files` écrit
avec `O_EXCL` retiré (écrasement) ; ordre R4 inversé (HOME avant `available`) ; chaque contrôle
1–12 de §S4.17.4 supprimé un à un ; `intelx` regex non ancrée ; absent traité comme invalide ;
`DEFAULT_SUBFINDER_PROVIDERS` lu à l'import (argument par défaut) ; *(v1.24.2)* `TMPDIR` omis ou
repris de la source ; règle 12 : `fullmatch` → `match`/`search` (chaque regex), ancres retirées,
`.lower()` ajouté, contrôle du nombre de parties retiré (chaque source), contrôle redhuntlabs
supprimé, préfixe sans `/` final (`startswith("https://reconapi.redhuntlabs.com")`), ensemble
zoomeye élargi ou contrôle supprimé, `_KEY` remplacé par `.+` ; règle 9 : `O_NONBLOCK` retiré,
chaque re-contrôle `fstat` retiré (régulier, mode, propriétaire, taille, inode) ; *(v1.24.3)*
copie des octets bruts de l'opérateur au lieu de la rendition canonique ; retour à
`yaml.safe_load` ; chaque sous-règle de la règle 11 supprimée une à une (alias, ancre, étiquette,
directive, multi-document, racine, clé simple, `_SOURCE_NAME`, doublon, style des entrées,
`_ENTRY`) ; `_ENTRY` admettant `"` ou `\` ou `$` ; émetteur sans guillemets ; tri des noms
retiré. Mutant équivalent admis : aucun
prévu ; tout mutant survivant déclaré équivalent doit être prouvé dans le rapport.

**Expérience réelle (relecteur, VPS, root) — obligatoire avant PASS** (binaires
`/usr/local/bin`, versions §S4.17 ; `bughunter` de la branche livrée) :
1. *Piège* : `T=$(mktemp -d)`, `export HOME=$T/home` ; planter `$HOME/.config/httpx/config.yaml`
   (`target: [canary-httpx-cfg.invalid]`, `list: $T/list.txt` contenant
   `canary-httpx-list.invalid`, `dashboard: true`, `proxy: http://127.0.0.9:1`),
   `$HOME/.config/subfinder/config.yaml` (`proxy: http://127.0.0.8:1`, `active: true`,
   `r: [127.0.0.7]`, `output: $T/pwn-subfinder.txt`), `$T/prov.yaml` (`intelx:
   ["canary-intelx.invalid:k"]`) avec `SUBFINDER_PROVIDER_CONFIG=$T/prov.yaml`,
   `$HOME/.config/katana/config.yaml` (`no-scope: true`, `proxy: http://127.0.0.6:1`,
   `output: $T/pwn-katana.txt`), `$HOME/.gau.toml` (`otx = "https://canary-otx.invalid/"`,
   `[urlscan]` `host = "https://canary-urlscan.invalid/"`, `o = "$T/pwn-gau.txt"`) ; exporter
   `HTTPS_PROXY=http://127.0.0.5:1`, `ENABLE_CLOUD_UPLOAD=true`, `PDCP_API_KEY=x`,
   `SHODAN_API_KEY=x`, `BUGHUNTER_SUBFINDER_PROVIDERS=$T/absent.yaml`.
2. *Témoin — DOIT fuir* : chaque binaire lancé à la main avec l'argv de `9a8d60a`
   (§S4.17.1, en-têtes d'outil), sous `strace -f -s 256 -e
   trace=execve,openat,connect,sendto,sendmsg,read -o ctrl.<outil> unshare -n` ; katana via
   `printf 'https://canary-stdin.invalid/\n' |`. Attendu : `openat` des fichiers plantés,
   `connect` vers 127.0.0.5–9, charge DNS contenant `canary-` et `api.pdtm.sh`, fichiers `pwn-*`
   créés, `read(0, …)` par katana. **Si une de ces traces manque, la détection est invalide :
   STOP, pas de PASS.**
3. *Traitement — NE DOIT PAS fuir* : même HOME/env, `printf 'https://canary-stdin.invalid/\n' |
   strace -f … -o treat unshare -n bughunter recon <cible>.invalid --nuclei` (scope de test).
   Attendu : aucun `openat` sous `$T/home` ni de `$T/prov.yaml`/`$T/list.txt` ; aucun `connect`
   vers 127.0.0.5–9 ; aucune charge DNS `canary-` ni `api.pdtm.sh` ; aucun `pwn-*` ; pas de
   `read(0, …)` dans les pid d'outil ; chaque `execve` d'outil : envp == liste blanche + `HOME`/
   `XDG_CONFIG_HOME`/`XDG_CACHE_HOME` sous `/tmp/bughunter-<outil>-*`, argv == §S4.17.3, cwd ==
   ce HOME (`chdir`/`/proc/<pid>/cwd`) ; plus aucun `/tmp/bughunter-*` après la commande.
4. *Fournisseurs* : `install -o root -g <groupe> -m 0640` d'un fichier valide (`shodan: [x]`) en
   `$T/ok.yaml`, `BUGHUNTER_SUBFINDER_PROVIDERS=$T/ok.yaml` : subfinder ouvre
   `/tmp/bughunter-subfinder-*/.config/subfinder/provider-config.yaml`, jamais `$T/ok.yaml` ;
   même fichier en 0666 ⇒ `[skip] subfinder: skipped: subfinder provider config group/other
   writable: …`, aucun `execve` subfinder. *(v1.24.2)* Témoin puis traitement pour la règle 12 :
   `subfinder -duc -silent -d <cible>.invalid -pc $T/rhl.yaml` lancé À LA MAIN avec
   `redhuntlabs: ["https://canary-rhl.invalid/x:k"]` doit montrer une requête DNS
   `canary-rhl` (sinon STOP) ; le même fichier (0640) via `BUGHUNTER_SUBFINDER_PROVIDERS` ⇒
   `[skip] subfinder: skipped: subfinder provider config redhuntlabs key refused: …`, aucun
   `execve` subfinder ; idem `zoomeyeapi: ["canary-zoom.invalid:k"]` (témoin avec
   `-s zoomeyeapi`) ⇒ `zoomeyeapi key refused`. Les `/tmp/bughunter-<outil>-*` contiennent les
   temporaires des outils (`openssl.cnf`, `nuclei-tmp-*`, bases hmap) pendant le lancement et
   AUCUN nouveau fichier n'apparaît directement sous `/tmp` (comparer `ls -A /tmp` avant/après).
   *(v1.24.3)* (a) Le vrai subfinder lit la rendition canonique : avec un fichier valide
   (`shodan: [k1]`, `intelx: ["2.intelx.io:abc"]`, `redhuntlabs:
   ["https://reconapi.redhuntlabs.com/community/v1/domains/subdomains:k"]`), le fichier ouvert
   sous `/tmp/bughunter-subfinder-*` a EXACTEMENT les octets de la règle 13 et `-v` / le trafic DNS
   tracé ne montrent que `intelx.io` / `reconapi.redhuntlabs.com` / hôtes constants des autres
   sources ; (b) les 34 cas différentiels du 3e passage sont rejoués : témoin (subfinder lancé à la
   main sur le fichier brut) puis traitement (via bughunter) — chaque cas est soit refusé
   `malformed`/`<source> key refused` sans `execve` subfinder, soit accepté avec une rendition
   canonique dont les entrées sont celles validées ; aucune requête DNS `canary-*`.
5. *MCP* : `bughunter mcp serve` piloté par un client de test pendant un `recon` avec crawl :
   aucun `read(0, …)` par katana, session JSON-RPC intacte.

#### S4.17.8 Documentation, unités de commit, suivis (FIGÉS)
Docs (dans l'unité `fix(recon)`) : `SHAKEDOWN.md` « Recon toolchain install (VPS) » — remplacer
le paragraphe « Known gap » par, outil par outil : environnement en liste blanche, HOME/cwd privés
et retirés, `-duc`, cible fixée par bughunter, aucun proxy, DNS public de httpx/katana/nuclei
(F7), katana `-fs fqdn -dr` (perte de couverture sur une racine qui redirige), fichier de
fournisseurs subfinder (chemin, `root:bughunter 0640`, absent ⇒ sans clé, invalide ⇒ étape
sautée avec la note), gau sans clé ; contrôles qui PEUVENT échouer : `ls -A
/var/lib/bughunter/.config` identique avant/après un recon, `test ! -e
/var/lib/bughunter/.gau.toml && echo ok`, `stat -c '%U:%G %a'
/etc/bughunter/subfinder-providers.yaml` ⇒ `root:bughunter 640` ; `README.md` section
« External recon tools » ; `packaging/systemd/README.md` §2.4 (fichier de fournisseurs) ;
commentaire `scripts/install-recon-tools.sh:238-245` (toujours aucune configuration) ;
`tests/test_recon_install_script.py:405-411` reste vert.
Unités, commits DIRECTS sur `main` (Q6) : (1) `docs(plan)` gel v1.24.1 ; (2) `fix(recon): run
httpx, subfinder, katana and gau isolated from operator config` (code + E1–E10 + E5-g +
`tests/conftest.py` + `tests/test_recon_isolation.py` + docs ; gate `make check` vert) ; (3)
`docs(plan)` enregistrement de livraison (§S4.15.D.24(a) et D.24(c) SOLDÉS, D.24(b) étendu à
httpx/katana).
Suivis ouverts : **D.24(e)** crawl katana restreint au PRÉFIXE de chemin d'un actif URL
(`-cs ^<préfixe échappé>`) — aujourd'hui katana crawle tout l'hôte d'un actif `https://h/app/`,
seule la sortie est re-filtrée ; **D.24(f)** résolution des redirections côté bughunter
(Location contrôlée par le guard puis semée dans katana) pour récupérer la couverture perdue par
`-dr`.

#### S4.17.9 Décisions utilisateur (2026-12-02)
- **Q1 = A** — fichier opérateur `/etc/bughunter/subfinder-providers.yaml`, surchargeable par
  `BUGHUNTER_SUBFINDER_PROVIDERS`, validé (§S4.17.4), copié dans l'emplacement par défaut du HOME
  privé, pas de `-pc` ; absent ⇒ sans clé ; invalide ⇒ étape sautée.
- **Q2 = C** — gau sans config ni clé.
- **Q3** — katana `-fs fqdn` ET `-dr`.
- **Q4 = G1** — édition manuelle ciblée des seuls tableaux `runner_argvs` de
  `tests/golden/burp_off.json` (E5-g) ; I52 préservé (pas de régénération).
- **Q5 = oui** (défaut de l'orchestrateur) — variables de proxy retirées pour les quatre outils
  (elles ne sont pas dans la liste blanche).
- **Q6** — commits directs sur `main` : `docs(plan)` gel, puis `fix(recon)`, puis enregistrement
  de livraison.
Décisions architecte (sans question) : paramètre `cwd` (hyp. 252), stdin `DEVNULL` global
(hyp. 251), `-duc` partout (hyp. 250), échec du HOME privé ⇒ étape sautée (hyp. 253),
`tests/conftest.py` neutralisant le défaut de l'hôte (hyp. 260).

**Débloqués** : tooling-engineer (unité 2, après le commit `docs(plan)` v1.24.1) ; reviewer
(I86–I92, E1–E10 + E5-g, mutants et expérience réelle de §S4.17.7). *(v1.24.4 : LIVRÉ, §S4.17.10.)*

#### S4.17.10 Livraison D.24a (v1.24.4, 2026-12-02)
| Unité | Commit | Base → tête | Gate | Tests | Revue |
|---|---|---|---|---|---|
| gel v1.24.1 | `b62b012` `docs(plan): freeze D.24a recon tool isolation contract (v1.24.1)` | `9a8d60a` → `b62b012` | vert | — | orchestrateur |
| amendements v1.24.2–v1.24.3 | `32a0a9c` `docs(plan): D.24a review amendments (v1.24.2-v1.24.3)` | → `32a0a9c` | vert | — | BLOCK 1er et 3e passages (ci-dessous) |
| **D.24a** | `67c75bf` `fix(recon): isolate subfinder, httpx, katana and gau like nuclei (D.24a)` | → `67c75bf` | 6153 passed, 1 skipped | `tests/test_recon_isolation.py` : 303 cas ; nouveau `tests/conftest.py` | PASS au 4e passage, vérifié sur les vrais binaires |
Commits directs sur `main` (Q6), docs d'abord ; main `b62b012` → `67c75bf`.

**Exceptions nominatives utilisées** : E1–E10 et E5-g, exactement comme listées en §S4.17.6 ;
E5-g = `tests/golden/burp_off.json` +20/−0 (4 éléments `-duc -fs fqdn -dr` insérés après chacun
des 5 `"katana",`), ÉDITION MANUELLE — jamais régénéré (`BUGHUNTER_REGEN_GOLDEN` non utilisé),
I52 préservé ; goldens I29 et S4-0 inchangés.

**Résolution du test 23 (approuvée par l'orchestrateur)** : les 8 cas « saut de ligne / blanc »
de la règle 12 (`…\n` en fin d'entrée, blanc dans l'entrée) sont refusés `malformed` — la
règle 11 (alphabet `_ENTRY`) précède la règle 12 — et non `<source> key refused` ; le cas
`int-item` est retiré (un `123` dans une liste est désormais le texte `"123"`, accepté, test 29) ;
nouveau `test_host_bearing_entry_checks_alone` : la règle 12 reste suffisante seule (appelée
directement sur des entrées que la règle 11 aurait laissé passer ou non).

**Mutants** : ingénieur 99/100 tués, 1 ÉQUIVALENT prouvé — suppression du contrôle d'alias de la
règle 11(c) : la structure de 11(d)–(f) n'admet qu'un `MappingStartEvent` ou un `ScalarEvent`
en racine, des `ScalarEvent` en clé et en élément de liste, un `ScalarEvent` ou un
`SequenceStartEvent` en valeur — un `AliasEvent` (ancre définie ou non, `yaml.parse` ne les
résout pas) n'est accepté à AUCUNE position, donc tout document à alias reste `malformed` ; relecteur : 39 mutants
de la liste + 16 de son cru, tous tués.

**Historique de revue** :
1. 1er passage BLOCK (B1) — redhuntlabs (source par défaut) prend son URL de base dans la clé ;
   reproduit sur le vrai subfinder ⇒ v1.24.2 (règle 12 sur trois sources, `fullmatch`,
   re-contrôles `fstat`, `TMPDIR`).
2. 2e passage PASS sur le code, puis 3e passage BLOCK — différentiel PyYAML / Go yaml.v3 sur la
   liste de fusion `<<` (dernière vs première valeur), reproduit de bout en bout sur le vrai
   binaire ⇒ v1.24.3 (analyse stricte par événements + rendition canonique).
3. 4e passage PASS, vérifié sur les vrais binaires (`unshare -n` + `strace`) : le témoin a
   reproduit CHAQUE fuite ; le traitement est propre — env = liste blanche + `HOME`/XDG/`TMPDIR`,
   cwd = HOME privé, aucun fichier planté lu, aucune requête DNS `canary-*` ni `api.pdtm.sh`,
   katana sur l'hôte exact, aucune lecture du stdin, `/tmp` inchangé y compris après un kill sur
   timeout ; 34 cas différentiels ⇒ 33 refusés sans `execve` subfinder, le cas valide accepté et
   subfinder ne lisant que le fichier canonique ; réplique Go (yaml.v3) en fuzz sur 3692
   renditions canoniques ⇒ 0 divergence.

**Points non bloquants (relecteur), acceptés et documentés** : la rendition canonique peut faire
~4× la taille de l'entrée (guillemets, indentation, une ligne par entrée) — sans effet (entrée
≤ 64 Kio, fichier privé temporaire) ; le sous-ensemble strict refuse PAR CONCEPTION du YAML valide
(ancres, étiquettes, clés entre guillemets, scalaires bloc…) — l'opérateur écrit la forme simple
documentée (SHAKEDOWN).

**Invariants I86–I92** : VERTS (mutation-testés). **Statut** : §S4.15.D.24(a) et (c) **SOLDÉS** ;
restent OUVERTS D.24(b) (résolveurs DNS publics de nuclei, httpx, katana — résiduel inchangé),
D.24(d) (construction Docker non exécutée), **D.24(e)** (restriction katana au préfixe de chemin
d'un actif URL via `-cs`) et **D.24(f)** (résolution des redirections côté bughunter pour la
couverture perdue par `-dr`). Prochaine étape : commit `docs(plan)` v1.24.4 seul, puis décision
utilisateur (D.24(e)/(f), S4-9, reprise S3).

### S4.18 S4-9 — budget de coût, `runner_status` MCP, arrêt LLM (FIGÉ v1.25.1, amendé v1.25.2, 2026-12-02)
Vérifié contre main `6e9acec` (gate 6153 passed, 1 skipped). PLAN seul, aucun code, aucun commit.
Trois sous-unités SANS Burp, chacune opt-in et verte seule : **S4-9a** (coût), **S4-9c** (arrêt LLM),
**S4-9b** (`runner_status` MCP), dans cet ordre (Q1). Décisions : §S4.18.9.

#### S4.18.0 Terminologie et faits vérifiés
**Terminologie (la définition utilisateur prévaut)** : jusqu'à v1.24.4, « kill du solver »
(§S4.3 S4-8, §S4.16.10, §S4.16.21) désignait trois chemins que le kill-switch ne couvre PAS —
`bench`/solver XBOW, `burp doctor`, tokenizer serveur. Le besoin utilisateur S4-9(c) est autre : un
arrêt dédié de la boucle MODÈLE hunt/validate, indépendant du kill global et de la recon. Le mot
« solver » est donc ABANDONNÉ dans S4-9 (collision avec `eval/xbow_solver.py: XbowLiveSolver`) ; la
fonction s'appelle **« arrêt LLM »** partout : `runner kill --llm`, fichier `KILL_LLM`,
`HaltKind "LLM_STOP"`, variable `BUGHUNTER_LLM_KILL_FILE` (`--solver` ambigu, `--model` entrerait en
collision avec le drapeau global `--model`). L'ancien sens reste le suivi D.25(a) (Q10).

**Coût**
- F1 — Aucun prix nulle part ; `campaign/usage.py:10-11` l'exclut explicitement du code.
- F2 — `ModelCard` (`llm/model_card.py:29-53`) est gelée, `disable_thinking` en dernier champ ;
  `load_model_card` (`:99-148`) IGNORE les clés inconnues et lit par `yaml.safe_load` (`:102`, une
  clé en double gagne en silence) : `tarif:` mal orthographié = carte sans tarif, sans erreur.
- F3 — `_distinct` (`llm/routing.py:269-280`) et `_CardPool._dedup` (`:196-206`) comparent des
  cartes ENTIÈRES : deux fichiers de même `id` et de tarif différent ⇒ `RoutingError` (gratuit).
- F4 — Point unique des appels modèle : `HaltingProvider.complete` (`llm/halting.py:55-73`), posé
  par `cli._card_deps` (`cli.py:402`) et `cli._mcp_runtime` (`cli.py:927-928`). UN `complete` = UN
  POST, sans réessai (`llm/provider.py:107-116`). Seul appel hors enveloppe :
  `eval/xbow_solver.py:100-114` (`bench`).
- F5 *(corrigé v1.25.3)* — Réserve de TOKENS = `kv_cache_budget_tokens + max_output_tokens`
  (`halting.py:26-28`), qui n'est PAS une borne d'un appel (outils natifs, tokenizer approché,
  gabarit) ;
  `reported_usage` (`:31-44`) rend `None` dès que l'usage est partiel/absent/nul ⇒ réserve
  (`estimated`). Le schéma d'outils natif (`provider.py:98-99`) n'est PAS compté par `Budget`
  (`budget.py:149-154`) : un prompt réel peut dépasser cette borne à CHAQUE appel (1461 tokens
  de schéma pour 5971 de messages, kv 6000, sonde a2).
- F6 — `TokenMeter.admit` (`security/halt.py:332-337`) ne réserve RIEN : dépassement possible de
  `max_concurrent × réserve`, et un SIGKILL entre `inner.complete` et `record`
  (`halting.py:67-72`) PERD l'appel (non compté). Accepté pour les tokens (§S4.4.5), inacceptable
  pour de l'argent. Suivi D.25(b).
- F7 — `unattended_halts` (`config.py:150-165`) est le seul constructeur de meter ; attended et
  `mcp serve` n'en ont AUCUN (`cli.py:961`, I76) : le budget tokens ne s'y applique pas.
- F8 — `HALT` : créé par `supervisor._write_budget_halt(root, now)` seul (`:211-215`), retiré par
  `cmd_runner_release --budget` seul (AST `tests/test_runner_loop.py:378-397`) ; contenu jamais lu
  par le code (`lstat`, `halt.py:117-127`) ; repli `memory_halt` (`supervisor.py:437-448`). Un faux
  de test a la signature EXACTE `(root, now)` (`tests/test_runner_loop.py:925-928`).
- F9 — `PAYLOAD_KEYS` (`notify.py:35-36`) contient `counts` (`{str: int}`, validé
  `events.py:114-119`) : un coût ENTIER peut y figurer sans nouvelle clé ; aucune devise (chaîne)
  ne le peut.
- F10 — `_BUDGET_KEYS` fermé (`runner/config.py:188`) ; l'analyse anti-secret (`:275-293`) coupe
  sur `_` : `cost_per_24h`, `cost_currency` passent ; un `id` de carte en CLÉ YAML contenant
  `_token`/`_key` serait refusé (argument contre une table par id dans la config runner).
- F11 — `TargetState` est lu STRICTEMENT (`state.py:113-115`) : y ajouter un champ rend tout
  `runner.json` existant illisible ⇒ suspensions et déduplications PERDUES à la mise à jour. Aucun
  champ n'y est ajouté par S4-9.

**Arrêt LLM**
- F12 — Boucle : `react.py:253` (pas) et `:134` (réparation) appellent `complete` ; `_assemble`
  (`:239`) appelle AVANT le tokenizer (POST du prompt si `tokenizer: server`) ; `tool.run` (`:307`)
  exécute l'action décidée par le modèle APRÈS l'appel, sans nouveau contrôle d'arrêt propre.
- F13 — Tout hunt ET tout validate passe par `_subtask` → `run_react` (`pipeline.py:343-369`) : AUCUN
  rejeu/validation déterministe sans modèle n'existe. Le classement `surface` aussi
  (`engine.py:517`, non fatal sur `Exception` seulement). Déterministes : recon
  (`run_recon_pipeline`), outils MCP `http_probe`/`idor_probe` (`mcp/runtime.py:213-221`),
  `reconcile`, `seed_leads`, gates, rapports. `pipeline.run_recon` (agent LLM, `:379`) n'a aucun
  appelant dans `src/`.
- F14 — Les phases d'une même carte partagent le MÊME provider (`routing.py:356-377`,
  `cli.py:422-444`) : le provider ne peut pas distinguer surface / hunt / validate.
- F15 — `ScopeGuard.halts` est l'unique source (`cli._halts_of`, `:368-375`) ; `KillSwitch` =
  `lstat` seul, réutilisable tel quel (`halt.py:130-153`). `default_halts` (`config.py:141-147`)
  construit les chemins ; AST I63 `tests/test_halt_killswitch.py:574-674`.
- F16 — Le moteur choisit la recon approuvée AVANT validate et hunt (`engine.py:180-192`) ;
  `halt_check` y est unique et aveugle à la sélection (`:459-460`) ; `Halt` ⇒ `paused`, item intact
  (`:372-375`). `_eligible` (`plan.py:126-143`) et `CampaignView.recon_next` existent.
- F17 — MCP : un `Halt` traverse `server.py` et termine le serveur (14) ; `on_exit(14)` ne change
  rien (`plan.py:241-242`) : réutiliser 14 ferait relancer la cible à chaque tick.

**`runner_status`**
- F18 — Le serveur n'expose que des OUTILS (`capabilities: {"tools": {}}`, `server.py:85-90`),
  aucune ressource ; `McpServer(runtime, registry=...)` est injectable (`:53-62`) ; `build_registry`
  (`tools.py:83`) et `mcp doctor` sont partagés. Le consommateur est un LLM externe.
- F19 — Les erreurs d'outil renvoient `f"{Type}: {exc}"` au client (`server.py:128-130`, `:145-151`)
  et `redact_observation_text` ne masque ni chemin ni nom de cible ⇒ l'outil doit TOUT attraper.
- F20 — `_runner_status_payload` (`cli.py:2754-2803`) contient noms de cible, chemins de kill
  (nom de cible), texte d'erreur, ids, pid, libellé : INUTILISABLE pour MCP.
- F21 — Alias : toujours défini (`t<index+1>` par défaut), `[A-Za-z0-9][A-Za-z0-9_-]{0,31}`
  (`config.py:91`, `:340-342`), unique, déjà le seul identifiant sorti par webhook/e-mail (I71) ; rien
  n'empêche l'opérateur d'y écrire un nom parlant. `runner_label` admet `.` (64 car.) : peut
  contenir un hôte. Un `id` de campagne/checkpoint vient d'un fichier d'état (chaîne libre à la
  relecture).
- F22 — Lectures sans verrou ni création : `read_view` (`views.py:68-98`, `S_ISREG` d'abord car
  `CampaignStore.__init__` fait `mkdir`), `HourlyCap.headroom`, `TokenMeter.usage`,
  `load_runner_state`, `budget_halt_engaged`, `stop_requested`.

**Sonde jetable** (copies `git archive` hors dépôt, supprimées ; `mypy src` vert sur chacune) :
1. *Sonde v1.25* (S4-9a/b/c partielles, dont un 11e module `runner/**`) : B1 rouge, comme prévu.
2. *Sonde S4-9a COMPLÈTE en câblage* (v1.25.1) : `Tariff` + relecture à clés uniques, `CostMeter`
   réel, réservation/règlement dans `HaltingProvider`, `unattended_halts`, config, contrôle des
   cartes, pré-vol, `halt_check`, `Snapshot`/`plan_tick`/`on_exit`, `_reap`/`_halt_budget`/`HALT`,
   `runner status`, codes. Suite existante ENTIÈRE, coût NON configuré : **2 rouges seulement, A1 et
   A2**. Essais coût CONFIGURÉ (6 cas verts) : carte sans tarif / autre devise ⇒ 2, arborescence
   identique, zéro appel ; plafond atteint en cours ⇒ 20 `paused`, un seul appel, réserve comptée,
   item intact ; reprise ⇒ 20, rien écrit ; tarif zéro ⇒ tourne ; runner ⇒ `HALT` puis journal puis
   notification, `kind: COST_BUDGET`, aucune relance ; `cost.json` corrompu ⇒ `HALT`, zéro lancement.
3. *Sonde S4-9a + S4-9c* (P1–P6, moteur, MCP, plan, superviseur, événements, CLI) : mêmes 2 tests
   rouges (A1/C1, A2/C2) ; essais : pré-vol 19 sans écriture, `unkill` sans `--llm` sans effet, recon
   menée à terme sous arrêt avec zéro appel modèle et gate ouvert (10).
Pièges trouvés : un attribut `.open` dans `runner/**` fait rougir `tests/test_runner_loop.py:283-287` ;
`security/cost.py` ne peut pas importer `halt.py` ; un faux de test fige `_write_budget_halt(root, now)`.

#### S4.18.1 Règles communes (non-négociables encodés)
1. Non configuré ⇒ octets identiques : sans `budget.cost_per_24h`, sans flag `KILL_LLM`, sans
   `mcp serve --runner-config`, aucune sortie, aucun fichier, aucun schéma, aucun `tools/list` ne
   change (seul ajout : un `lstat` par contrôle). AUCUN libellé existant n'est modifié, code 16
   compris. Goldens jamais régénérés.
2. Arrêt PERSISTÉ avant toute notification ; contrôle AVANT l'acte ; levée HUMAINE seulement (AST).
3. Aucune égression nouvelle, aucune soumission, scope guard inchangé, aucun nouveau secret.
4. Champs et paramètres ajoutés EN FIN, avec défaut ; `TargetState`, `PAYLOAD_KEYS` et
   `CampaignState` INCHANGÉS.

#### S4.18.2 S4-9a — budget de coût (plafond monétaire optionnel)
**Où vit le tarif — options (A RETENUE, Q2)** :
| Option | Pour | Contre |
|---|---|---|
| **A — champ de model card `tariff:`** *(RETENU)* | « par carte » au sens propre ; seule source du spécifique-modèle (règle 2) ; F3 garantit un id ⇒ un tarif | carte parfois partagée/commitée : le prix y est public |
| B — `budget.tariffs: [{card: <id>, …}]` de la config runner | hors dépôt, clés strictes | lien par id (dérive, faute de frappe) ; F10 ; duplique l'identité de carte |
| C — fichier séparé | isolé | un fichier, un chemin, un chargeur de plus ; mêmes défauts que B |

Schéma (A) — `models/*.yaml` du dépôt : AUCUN tarif ajouté (aucun défaut) :
```yaml
tariff:                     # OPTIONNEL ; absent ou null => carte NON TARIFÉE (jamais 0)
  currency: EUR             # [A-Z]{3}, obligatoire
  input_per_mtok: "0.25"    # par 1 000 000 tokens de prompt, obligatoire
  output_per_mtok: "1.00"   # par 1 000 000 tokens générés (raisonnement compris), obligatoire
```
- **Montant** *(v1.25.2)* = valeur de type Python `str` (après le chargement YAML sûr) qui satisfait
  `re.fullmatch(r"(0|[1-9][0-9]{0,5})(\.[0-9]{1,6})?", v)`, RIEN d'autre : même règle pour
  `tariff.input_per_mtok`, `tariff.output_per_mtok` et `budget.cost_per_24h` (ce dernier > 0 en plus).
  Refusés : tout `int`, `float`, `bool`, `null`, date, octets, liste, mapping ; signe, exposant, blanc,
  saut de ligne, `_`, `:`, `0x`/`0b`/`0o`, chiffres non ASCII, ZÉRO DE TÊTE (`"010"`, `"00.5"`), point
  sans chiffre, plus de 6 chiffres avant ou après le point. Écrire TOUJOURS des guillemets. Zéro
  EXPLICITE `"0"` (ou `"0.0"`) accepté pour un tarif = modèle local déclaré gratuit.
  **Pourquoi `str` suffit** (aucune inspection du style YAML) : les deux points d'analyse — carte
  (`yaml.safe_load`, puis relecture stricte à clés uniques) et `runner.yaml` (`SafeLoader` à clés
  uniques) — partagent le résolveur PyYAML 1.1, où tout scalaire SIMPLE implicite de cette grammaire
  devient `int` (`0`, `[1-9][0-9]*`) ou `float` (avec un point) ; vérifié exhaustivement sur 0..999 et
  sur 20 000 tirages. Le zéro de tête est refusé pour fermer la seule brèche (`08`, `089` non quotés
  restent des `str`). Un `str` de la grammaire vient donc d'un scalaire quoté, d'un bloc, d'un alias vers
  l'un d'eux, ou d'une étiquette explicite `!!str` : INOFFENSIF dans tous les cas — le constructeur
  `str` rend le texte écrit SANS conversion et ce texte est lu en base 10 par notre grammaire
  (`!!str 10` ⇒ 10 ; `!!str 010` ⇒ refusé ; `!!int "5"` et `! 010` ⇒ `int` ⇒ refusés).
  **Erreurs** : `micro_units` ⇒ `ValueError` au texte FIXE ; carte ⇒ `ModelCardError` « 'tariff.<clé>'
  must be a quoted decimal string, e.g. "0.25" (quote the amount) », `__cause__` `None` ; config ⇒
  `RunnerConfigError` « budget.cost_per_24h must be a quoted decimal string, > 0 and at most
  999999.999999 (quote the amount) » ⇒ exit 2, rien écrit. JAMAIS la valeur. (Une carte au YAML
  syntaxiquement invalide garde l'erreur du chargeur, antérieure à S4-9a et locale.)
  Clés EXACTES ; clé inconnue, manquante ou en double ⇒ erreur : dès que la clé `tariff` est PRÉSENTE
  (même `null`), la carte ENTIÈRE est relue par un `SafeLoader` à clés uniques ; clé absente ⇒
  chargement inchangé.
- Tokens en cache, frais par appel, remises : NON modélisés ; le prix d'entrée plein s'applique ; le
  tokenizer de la carte est APPROCHÉ pour un modèle payant (v1.25.3) ;
  l'opérateur déclare une borne HAUTE (une surtaxe d'écriture de cache doit y être incluse).
```python
# llm/model_card.py
@dataclass(frozen=True)
class Tariff:
    currency: str
    input_micro: int     # micro-unités de devise par 1e6 tokens ("0.25" -> 250_000)
    output_micro: int
class ModelCard: ...     # + DERNIER champ : tariff: Tariff | None = None
# llm/cost.py — NOUVEAU, PUR, aucun flottant ni division vraie (AST)
def call_cost(tariff: Tariff, prompt: int, completion: int) -> int: ...  # PICO-unités, exact :
    #   prompt * input_micro + completion * output_micro   (aucun arrondi, aucun cumul flottant)
def reserve_cost(card: ModelCard) -> int: ...   # call_cost(tariff, kv_cache_budget_tokens,
    #   max_output_tokens) ; carte sans tarif => ValueError (jamais 0) ; pré-vol/dispatch SEULEMENT
FRAMING_TOKENS = 1024; FRAMING_TOKENS_PER_MESSAGE = 16                      # (v1.25.3)
def call_reserve(card: ModelCard, req: CompletionRequest) -> int: ...       # (v1.25.3) par appel
def settled_cost(tariff, *, reserve: int, prompt_bytes: int,
                 result: CompletionResult) -> tuple[int, bool]: ...         # (v1.25.3) U0–U11
# security/cost.py — NOUVEAU ; dépend de capstore seul (ni halt.py, ni llm/, ni runner/)
def micro_units(value: object) -> int: ...      # grammaire UNIQUE des montants (carte ET config) ;
    #   `str` quotée SEULEMENT (v1.25.2), ValueError au texte fixe sinon (int, float, bool compris)
MICRO_PER_UNIT = PICO_PER_MICRO = 10**6; PICO_BOUND = 10**24; def micro_ceil(picos: int) -> int: ...
def valid_currency(value: object) -> bool: ...
@dataclass(frozen=True)
class CostUsage: used: int; reserved: int; calls: int; estimated_calls: int   # picos ; JAMAIS `.open`
class CostMeter:
    def __init__(self, path, *, cap: int, currency: str, window_s: int = 86400,
                 clock=time.time, new_id: Callable[[], str] = ...) -> None: ...  # aucun accès disque
    def usage(self) -> CostUsage: ...                       # lecture seule, sans verrou
    def admit(self, amount: int) -> bool: ...               # used + reserved + amount <= cap ; lecture
    def reserve(self, amount: int) -> str | None: ...       # ATOMIQUE sous flock : contrôle + écrit
    def settle(self, rid: str, amount: int, *, estimated: bool) -> None: ...
# security/halt.py (importe CostMeter) : HaltKind += "COST_BUDGET" ; HALT_EXIT["COST_BUDGET"] = 20 ;
#   COST_FILENAME = "cost.json" ; cost_meter_path(state_root) -> <state_root>/.runner/cost.json ;
#   HaltSource.cost: CostMeter | None = None (champ FINAL)
# campaign/engine.py, runner/plan.py : EXIT_COST = 20 (dans __all__)
# cli._Unattended : + cost: CostMeter | None = None, reserve_cost: int = 0 (EN FIN) ; require_cost()
# config.py : unattended_halts(..., cost: tuple[int, str] | None = None)
```
- **Unités** : pico-unités entières (micro/Mtok × token) ; affichage en micro-unités, dépensé
  arrondi vers le HAUT, marge vers le BAS. Entier Python (JSON exact), borne de sanité `< 10^24`.
- **Document** `{"v":1,"currency","buckets":{"<minute>":[picos,calls,estimated]},"open":{"<id 32
  hex>":[minute,picos]}}` ; clés/types stricts ; un bucket OU une réservation compte jusqu'à ce
  que la FIN de sa minute sorte de la fenêtre (même règle que `TokenMeter`) ; verrou `cost.lock`,
  remplacement atomique ; illisible, devise différente ou `null` ⇒ `ValueError` (échec fermé).
- **Appel** (`HaltingProvider.complete`) : arrêts → `meter.admit` → `cost.reserve(call_reserve(card,
  req))` PERSISTÉ → `inner.complete` → `meter.record` → `cost.settle` (dans un `finally` : même si
  `record` lève). Carte sans tarif, ou d'une autre devise (v1.25.2), ⇒ `Halt` (échec fermé, jamais 0).
  Réserve refusée ⇒ `Halt(COST_BUDGET)`, zéro appel ; inécrivable/illisible ⇒ même `Halt`. `settle` :
  montant de `settled_cost` (« Lecture de coût » ci-dessous, v1.25.3), jamais plafonné par la réserve ;
  `BaseException` ⇒ réserve, `estimated=True`, `settle` en échec supprimé, exception d'origine
  relevée ; une `Exception` dans `settled_cost` ⇒ réserve, `estimated=True`. `settle` en échec après un bon
  appel ⇒ la réservation RESTE ouverte puis `Halt(COST_BUDGET)`. *(v1.25.2)* `settle` compte à
  `max(minute courante, minute de la réservation)` ; coût ou bucket ≥ 10^24 pico ⇒ `settle` en échec
  (même règle). `settle` d'un id absent ⇒ compté quand même. Crash entre réservation et `settle` ⇒
  réservation comptée jusqu'à la fin de fenêtre.
- **Réserve par appel** *(v1.25.3, remplace « bornes de la carte »)* — `llm/cost.py` :
  `call_reserve(card, req) = call_cost(tariff, P, O)` avec
  - `M` = octets de `json.dumps([charge de chaque message], ensure_ascii=False, separators=(",",":"))
    .encode("utf-8", "surrogatepass")`, messages APRÈS `apply_thinking_directive(req.messages, card)`,
    charge = `provider._message_payload` (rôle, contenu, nom, id : ce qui part sur le fil) ;
  - `T` = 0 si `req.tools is None`, sinon octets de `json.dumps(req.tools, ensure_ascii=True,
    indent=4)` (la plus longue re-sérialisation courante d'un gabarit, `tojson(indent=4)`) ;
  - `P = max(card.kv_cache_budget_tokens, M) + T + FRAMING_TOKENS + FRAMING_TOKENS_PER_MESSAGE ×
    len(messages)`, constantes de code `1024` et `16` ;
  - `O = max(card.max_output_tokens, req.max_tokens)` ; toute valeur non `int` ou négative ⇒
    `ValueError` ⇒ `Halt(COST_BUDGET)`, zéro appel.
  **Pourquoi les octets** : dans un tokenizer BPE d'octets ou à repli octet, un token ordinaire couvre
  au moins UN octet du texte UTF-8 ⇒ tokens ≤ octets ; le JSON échappé n'est jamais plus court que le
  texte. **Pourquoi pas `kv` seul** : `kv_cache_budget_tokens` est appliqué par le tokenizer DE LA CARTE
  (`hf`/`server`), qui peut sous-compter celui du fournisseur payant ; `max(kv, M)` reste ≥ la réserve
  de carte et ne dépend d'aucun tokenizer. **Coût d'usage** : mesuré, contexte `idor` réel — M ≈ 20 150,
  T = 11 680 (sept outils) ; P ≈ 1,5 × kv pour `kv` 24 000, ≈ 5,5 × pour `kv` 6000 ; la réservation est
  TRANSITOIRE (remplacée au règlement) : seule la marge instantanée en dépend, plus les appels
  sans usage exploitable.
  **NON borné** (écrit dans README/runbook) : un texte ajouté par le fournisseur au-delà de 1024 + 16 par
  message (invite système, gabarit verbeux), un tokenizer qui produit plus d'un token par octet
  (normalisation expansive), une facturation de sortie au-delà de `max_tokens` (raisonnement hors
  plafond), des frais par appel ou surtaxes non déclarés.
- **Pré-vol / dispatch** : gardent `reserve_cost(card)` (bornes de carte ; aucune requête n'existe
  encore). Ils peuvent donc PASSER alors que l'appel est refusé : le premier `complete` lève
  `Halt(COST_BUDGET)` ⇒ 20 `paused`, item intact (aucune tentative), UNE itération et une `CardUse`
  consommées ; le runner pose `HALT` ⇒ AUCUNE relance avant `release --budget`. Après une levée, le
  même refus repose `HALT` : une itération par geste humain, jamais de boucle. Runbook : un plafond
  inférieur à une réserve par appel n'admet jamais aucun appel — viser ≥ 10 réserves.
- **Lecture de coût de l'usage** *(v1.25.3)* — `llm/cost.py`, PURE, sans lever sur aucun JSON :
  `settled_cost(tariff, *, reserve, prompt_bytes=M, result) -> tuple[int, bool]` (montant, `estimated`).
  `reported_usage` et `TokenMeter` INCHANGÉS. « entier » = `int` non `bool` ≥ 0 ; `cher` = max(prix
  d'entrée, prix de sortie). Soit `u = raw["usage"]` :
  | # | Condition | Effet |
  |---|---|---|
  | U0 | `u` absent ou non dict | réserve, estimé |
  | U1 | `p = prompt_tokens` non entier ou 0, ou `c = completion_tokens` non entier | contradictoire ; la partie entière lisible compte (`p0`, `c0`, sinon 0) |
  | U2 | `t = total_tokens` absent/`null` | `E = 0` |
  | U3 | `t` entier > `p0 + c0` | `E = t − p0 − c0`, facturé à `cher` ; cohérent |
  | U4 | `t` présent non entier, ou `t < p0 + c0` | contradictoire, `E = 0` |
  | U5–U9 | *(v1.25.4)* règle structurelle D1–D6 et inégalité N ci-dessous | contradictoire ou non, `X` |
  | U10 | aucune contradiction | `call_cost(p0, c0) + E × cher`, `estimated=False` |
  | U11 | ≥ 1 contradiction | `max(reserve, call_cost(p0, c0) + (E + X) × cher)`, `estimated=True` |
  **Règle structurelle** *(v1.25.4 ; remplace les clés nommées)* — parcours ITÉRATIF (pile, jamais
  récursif) de TOUT `u`, objets et listes ; le CHEMIN d'une feuille = les clés d'objet traversées,
  `casefold()` (une liste n'ajoute rien). Les trois compteurs sont les clés RACINE exactement
  `prompt_tokens`, `completion_tokens`, `total_tokens` (casse exacte : `Completion_Tokens` est une
  feuille ordinaire). *(v1.25.5)* Un compteur racine est exclu du parcours SEULEMENT si sa valeur n'est
  ni un objet ni une liste. Compteur CONTENEUR : déjà contradictoire par U1/U4, et ses feuilles sont
  PARCOURUES comme chiffres déclarés, chemin commençant par son nom (`prompt_tokens` ⇒ ENTRÉE,
  `completion_tokens` ⇒ SORTIE, `total_tokens` ⇒ les DEUX, sauf mot de classe plus bas) ⇒ `X` de U11.
  Conteneur VIDE : aucune feuille, donc rien de déclaré (le compteur vide reste contradictoire).
  - D1 *Bornes* — plus de 8 niveaux d'objets/listes, ou plus de 512 entrées visitées (clés ou éléments,
    toutes confondues) ⇒ contradictoire, parcours arrêté là. *(v1.25.5)* Le bloc `usage` est le niveau
    1 ; un compteur racine SCALAIRE ne compte pas dans les 512 (un conteneur compte, contenu compris).
  - D2 *Feuille déclarée* — scalaire dont au moins une clé du chemin contient `token`. `null` = absente ;
    entier ≥ 0 non `bool` = chiffre déclaré ; tout autre (`bool`, flottant même entier, négatif,
    chaîne, inf/nan) ⇒ contradictoire. Feuille dont AUCUNE clé ne contient `token` (`cost`, `queue_time`,
    `is_byok`, `num_search_queries`…) ⇒ IGNORÉE.
  - D3 *Classe* — par sous-chaîne sur tout le chemin : `ENTRÉE` si `prompt`/`input`/`cache` et aucun de
    `reasoning`/`output`/`completion` ; `SORTIE` si l'un de ces trois et aucun des premiers ; sinon
    (inconnu ou ambigu) **LES DEUX**.
  - D4 *Manque* — `di = max(0, plus grande feuille d'ENTRÉE − p0)`, `do = max(0, plus grande feuille de
    SORTIE − c0)`.
  - D5 *Plausibilité* — `so = max(0, octets_sortie − 32 × c0)`, `si = max(0, M − 32 × p0)` (octets de
    sortie : texte, `tool_calls`, `reasoning_content`/`reasoning` ; non mesurable ⇒ contradictoire).
  - D6 *Surplus* — `X` = somme, sur chaque couple (feuille, classe) où la feuille dépasse STRICTEMENT le
    compteur de la classe (`p0` ou `c0`), de la valeur de la feuille ; utilisé par U11 seulement.
  - **N** — contradictoire ssi `max(32 × do, so) + max(32 × di, si) > 32 × E` (une seule enveloppe `E`,
    jamais dépensée deux fois ; `E = 0` ⇒ toute insuffisance contredit).
  - **Démesure** — un compteur LISIBLE (entier, même si l'usage est contradictoire par ailleurs) ou une feuille déclarée > `10^9` tokens ⇒ résultat
    `(PICO_BOUND, True)` quel que soit le tarif ⇒ `settle` en échec (règle existante) ⇒ réservation
    ouverte, `Halt(COST_BUDGET)` 20 : échec fermé, AUCUNE dépense absurde inscrite.
  **Preuve** — soient `o`, `i` les plus grandes feuilles déclarées (ou `c0`, `p0`). Si l'appel est cohérent,
  N donne `do + di ≤ E`, donc montant = `p0·in + c0·out + E·cher ≥ p0·in + c0·out + di·in + do·out ≥
  i·in + o·out`, car `cher ≥ in, out`. Même calcul avec les tokens plausibles (`so/32`, `si/32`) et avec le
  MAX des deux par classe : c'est pourquoi N est jointe ET fusionnée (deux inégalités séparées
  laisseraient `E` couvrir une fois le déclaré en sortie et une fois le plausible en entrée). Si
  contradictoire, `X ≥ do + di` ⇒ même plancher, et jamais moins que la réserve.
  **Formes rejouées** (prototype) — EXACTES : OpenAI, llama.cpp, vLLM (`null`), Groq (durées), DeepSeek
  (`prompt_cache_hit/miss_tokens`), Moonshot (`cached_tokens`), OpenRouter (`cost`, détails), double forme
  `input_tokens`/`output_tokens`, xAI (raisonnement hors `completion`, dans `total`), Gemini (`total` >
  somme). SUR-comptées à la réserve, accepté : flottant sous une clé `token`
  (`total_tokens_per_sec`), `citation_tokens` > `c`. Fuzz : 400 000 cas, oracle indépendant, 0 violation ;
  oracle du relecteur (`b2`) : 1069 ⇒ 0.
  **Résiduels écrits** — (a) feuilles SŒURS disjointes chacune ≤ compteur mais dont la SOMME le dépasse
  (elles se recouvrent d'ordinaire : `text` + `cached`) ; (b) feuille au-delà des bornes D1 ; (c) clé sans
  `token` après `casefold()`, sosies compris (p. ex. `t` ou `o` cyrillique, pleine chasse : ils ne se replient
  pas en `token`) ; (d) usage cohérent mais faux. Plancher de référence = plus grande feuille PAR CLASSE.
  **RÈGLE D'ARRÊT** *(v1.25.4, comme le journal d'URL, §S4.16.13.E)* — une forme d'usage ne bloque plus une
  revue que si elle est comptée sous ce plancher en utilisant une clé contenant `token` ou l'un des trois
  compteurs, hors résiduels (a)–(b) ; toute autre forme est un résiduel ajouté ici. L'usage déclaré
  reste l'AFFIRMATION du fournisseur : le vrai garde-fou est la limite de dépense posée CHEZ le
  fournisseur (README et runbook le disent).
- **Garantie exacte** *(v1.25.3)* : un appel n'est jamais compté en dessous de ce que le fournisseur
  DÉCLARE de façon cohérente ; sans déclaration exploitable (absente, partielle, contradictoire,
  exception, crash, règlement en échec) il est compté à au moins sa réserve, qui borne l'appel sous les
  hypothèses ci-dessus. « Jamais sous-compté » sans cette réserve ne doit plus figurer dans les docs.
  Concurrence : contrôle + réservation atomiques ⇒ aucun dépassement cumulé des réserves.
- **Fichiers du compteur** *(v1.25.3, `CostMeter` seul, `capstore` inchangé)* : à CHAQUE lecture, et sous
  le verrou avant chaque écriture, `os.lstat` de `cost.json` : `FileNotFoundError` ⇒ document vide, SANS
  ouvrir ; `S_ISREG` ⇒ lu par `capstore.read_json` ; tout autre type (lien même pendant, FIFO, dossier,
  socket, périphérique) ou toute autre erreur ⇒ `ValueError` ⇒ échec fermé, JAMAIS ouvert, remplacé ni
  supprimé. Même règle (absent ou régulier) pour `cost.lock` AVANT `capstore.locked` et pour le
  temporaire `.cost.json.tmp` AVANT écriture (un reste régulier d'un crash est écrasé). Course : `lstat`
  absent puis première écriture d'un autre processus ⇒ document vide (état au moment du `lstat`),
  aucune exception ; `lstat` régulier puis `os.replace` concurrent ⇒ l'un des deux documents ;
  régulier puis disparu ⇒ `read_json` rend `None` ⇒ vide. Une substitution entre `lstat` et `open` par un
  tiers qui écrit dans `.runner/` est hors modèle (0700, utilisateur du service).
- **Config** : `budget.cost_per_24h` (même grammaire, > 0, ≤ 999999.999999) et `budget.cost_currency`
  (`[A-Z]{3}`), les DEUX ou aucun (sinon 2) ; `BudgetConfig.cost: CostCap | None = None`
  (`CostCap(cap: int, currency: str)`). Plafond GLOBAL, toutes cibles et cartes, 24 h glissantes (Q6, décidé).
- **Carte non tarifée sous plafond** : `campaign resume --unattended` contrôle, après la résolution
  des cartes et AVANT le pré-vol, que CHAQUE carte de `resolved.distinct()` a un tarif dans la devise
  du plafond et des bornes non négatives (`reserve_cost` calculable, v1.25.2) ; sinon exit 2, RIEN écrit ⇒ le runner suspend la cible `usage` + `target_suspended`
  (chemin existant) ; les autres cibles continuent. Jamais compté 0 ni « inconnu » (Q5) ; un modèle
  local gratuit se DÉCLARE par un tarif à `"0"` explicite.
- **Contrôles en plus de l'appel** : pré-vol et `halt_check` ⇒ `require_cost()` juste APRÈS
  `require_budget()` (réserve max des cartes) ⇒ `Halt(COST_BUDGET)` 20.
- **Dépassement** : code **20** `EXIT_COST` (correction v1.25.1 : sous 16, le superviseur ne peut
  pas connaître la cause — la réserve d'un enfant peut être refusée alors que `admit(1)` passe ; et
  `last_exit` ne dirait jamais « coût »). Réaction IDENTIQUE à 16 : `paused`, item intact, `HALT`
  GLOBAL unique, `runner release --budget` (humain), aucune reprise automatique. `_reap` rend le
  genre (`str | None`) : 16 ⇒ `TOKEN_BUDGET` (prioritaire), 20 ⇒ `COST_BUDGET` ; `TickPlan.halt_kind:
  str = "TOKEN_BUDGET"` (FINAL) ; `_halt_budget(now, kind="TOKEN_BUDGET")` ; `_write_budget_halt(root,
  now, kind="TOKEN_BUDGET")` appelé `(root, now)` pour les tokens (F8) et avec `kind` pour le coût.
  Superviseur : `CostMeter.admit(1)` et `usage()` (LECTURE seule ; `reserve`/`settle` interdits dans
  `runner/**`, AST) ; `Snapshot.cost_ok: bool = True`, `Snapshot.cost_counts: Mapping[str,int] | None
  = None` (FINAUX) ; `plan_tick` : budget tokens d'abord, puis `cost_ok` faux sans `HALT` ⇒
  `write_halt` + UN `budget_halted` (detail local « cost cap reached or unreadable ») ; meter illisible
  ⇒ `cost_ok` faux. `on_exit(20)` = `progress` + `budget_halted` (mot-clé `cost_counts=None`). Repli
  `memory_halt` inchangé.
- **Notification** : `counts = {"cost_used_micro", "cost_cap_micro"}` SEULEMENT si la cause est le
  coût (dépensé = réglé + réservé, arrondi vers le HAUT ; meter illisible ⇒ `counts` `null`) ; aucun
  type d'événement, aucune clé nouvelle, pas de devise (F9).
- **Humain** : `runner release --budget` inchangé ; si le plafond est encore dépassé, `HALT` est
  reposé ; l'humain attend la fenêtre ou relève le plafond (redémarrage). Changer de devise ⇒
  `cost.json` illisible pour la nouvelle config ⇒ HALT ; retrait de `cost.json` = geste manuel
  documenté (runner arrêté). `runner status` : ligne « cost (24 h): used/cap CUR (estimated N,
  reserved N) » et clé JSON `cost` SEULEMENT si configuré *(v1.25.2)* : `{currency, used_micro,
  reserved_micro, cap_micro, calls, estimated_calls}`, `null` si illisible ; `used_micro` = réglé +
  réservé (arrondi HAUT), `reserved_micro` en est la part réservée.
- **Libellés** : AUCUN texte existant modifié (`cli.py:1746`, `:2146` intacts) ; le code 20 a ses
  PROPRES entrées (`_print_campaign_result`, `_HALT_MOTIVES`), jamais affichées sans plafond.
- **Attended, `mcp serve`, `bench`** : hors plafond, comme le budget tokens (F7, Q7). **Conséquence
  ACCEPTÉE par l'utilisateur, à écrire dans README et runbook** : un modèle payant utilisé par
  `hunt`/`validate`/`surface`/`campaign run|resume` attended, `mcp serve` ou `bench` n'est NI compté NI
  plafonné.

#### S4.18.3 S4-9c — arrêt LLM (boucle modèle) *(réécrit v1.25.6, contre main `0f37fe7`)*
```python
# security/halt.py
LLM_KILL_FILENAME = "KILL_LLM"; LLM_KILL_FILE_ENV = "BUGHUNTER_LLM_KILL_FILE"
def env_llm_kill_path() -> Path | None: ...
def global_llm_kill_paths(state_root: Path) -> tuple[Path, ...]: ...  # défaut + variable (ADDITIVE)
def target_llm_kill_path(target_dir: Path) -> Path: ...               # state/<t>/KILL_LLM
# HaltKind (:38-39) += "LLM_STOP" EN FIN ; HALT_EXIT (:46-50) += "LLM_STOP": 19
class HaltSource:                       # :362 ; champ FINAL, APRÈS cost :
    llm: KillSwitch | None = None
    def check_llm(self) -> None: ...    # llm None ou non engagé => RIEN ; engagé => self.check()
    #   (kill/stop PRIORITAIRES) puis Halt("LLM_STOP", str(chemin)). check() (:374) INCHANGÉ
# config.default_halts (:143) : llm=KillSwitch((*global_llm_kill_paths(root), target_llm_kill_path(
#   target_dir))) ; unattended_halts (:152) : kill ET llm du MÊME default_halts(target) ;
#   `kill.paths` INCHANGÉ ; aucun accès disque à la construction
# campaign/engine.py : EXIT_LLM_STOP = 19 (dans __all__) ; CampaignEnv (:116) champ FINAL
#   llm_check: Callable[[], None] | None = None   # cli._campaign_env (:1510), attended ET non :
#   llm_check=_halts_of(guard, target).check_llm
# runner/plan.py : EXIT_LLM_STOP = 19 (dans __all__) ; Snapshot champ FINAL
#   llm_stop: frozenset[str] = frozenset()
```
- **Flags** : `<state_root>/.runner/KILL_LLM` (global), `$BUGHUNTER_LLM_KILL_FILE` (global
  SUPPLÉMENTAIRE, jamais un remplaçant ; vide = absente ; égale au défaut = une fois),
  `<state_root>/<t>/KILL_LLM` (cible). `KillSwitch` réutilisé (`lstat` de chaque chemin à chaque
  contrôle ; toute présence engage ; toute erreur autre qu'« absent » engage).
- **Commandes** : `runner kill --llm [--target T] [--reason …]` / `runner unkill --llm [--target T]` :
  `_kill_paths(args)` (`cli.py:2654`) choisit les chemins LLM si `args.llm` ; mêmes fonctions
  `cmd_runner_kill` (`:2662`) / `cmd_runner_unkill` (`:2706`), même écriture atomique, idempotence,
  avertissement `scope.json`, échecs §S4.4.3. Textes sous `--llm` : « LLM stop engaged|already
  engaged|lifted|not engaged: <chemin> », puis « every bughunter process stops before its next model
  call (exit 19); recon, gates and reports continue; lift it with `bughunter runner unkill --llm[ --target
  T]` ». Textes SANS `--llm` INCHANGÉS. `kill`/`unkill` sans `--llm` ne touchent JAMAIS `KILL_LLM`, et
  réciproquement. Aucun code ne pose ni ne lève `KILL_LLM` automatiquement.
- **Ordre FIGÉ** : kill 14 > stop 130 > *(`HALT`, pré-vol seulement, 16)* > **arrêt LLM 19** > fenêtre 17 >
  marge horaire 15 > tokens 16 > coût 20 > drain 130 au dispatch ; au pré-vol : kill > `HALT` > arrêt LLM >
  fenêtre > tokens > coût > marge (ordre existant inchangé après l'arrêt LLM). À l'appel : kill/stop > arrêt LLM >
  `meter.admit` > `cost.reserve`.
- **Points de contrôle** :
  | # | Où | Effet |
  |---|---|---|
  | P1 | `run_react` (`react.py:238`), PREMIÈRE instruction de chaque pas, avant `_assemble` (donc avant le tokenizer) : `guard.halts.check_llm()` si `halts` non `None` | aucun pas |
  | P2 | `HaltingProvider.complete` (`halting.py:76`) juste après `halts.check()`, AVANT `meter.admit` et `_reserve` (pas, réparation, MCP, tout appelant) | zéro `inner.complete`, AUCUNE réservation ni écriture de `cost.json` |
  | P3 | `run_react` (`react.py:305-307`), juste avant `before = sent_count()`/`tool.run`, hors du `try` | zéro requête de l'outil décidé |
  | P4 | `_Engine.loop` (`engine.py:458-461`), APRÈS `max_iterations`, **AVANT `halt_check`** et `iterations += 1`, si `pick.status != "to_recon"` | aucune itération ; 19, jamais 15/16/17/20 ni `HALT` |
  | P5 | `rank_surface` (`engine.py:508-520`) : `llm_check()` PUIS `run_surface` dans le même `try`, `except Halt` AVANT `except Exception` : `LLM_STOP` ⇒ `return`, tout autre `Halt` relevé | classement DIFFÉRÉ, aucune `priority` écrite, aucun `surface.json` |
  | P6 | `_unattended_preflight` (`cli.py:1680`), juste après `HALT`, avant la fenêtre : `check_llm()` sauf si `_preflight_recon_next` | 19, rien écrit, aucune `CardUse` |
  | P7 | `McpServer._tools_call`, DANS le `try`, avant `tool.handler`, si `tool.requires_model` et `runtime.guard.halts` non `None` : `check_llm()` | aucune dépendance construite, aucun fichier (pas même un `trajectories.jsonl` vide) |
- **Arrêt posé PENDANT un appel** : AUCUN contrôle entre `inner.complete` et `settle` — `meter.record`
  puis `cost.settle` s'exécutent (dépense réglée, aucune réservation orpheline) ; le `Halt` vient de P3
  (action refusée), du P2 de la réparation, ou du P1 du pas suivant (après un `final`, la sous-tâche se
  TERMINE et sa transition est écrite). Tokens comptés au meter, absents des trajectoires.
- **Portée (défaut orchestrateur, §S4.18.9)** : TOUT appel `complete` de bughunter (hunt, validate, surface).
  NON affectés : recon, requêtes HTTP, MCP `status`/`recon`/`http_probe`/`idor_probe`/`auth_login`,
  `reconcile`, `recheck`, amorçage, gates, checkpoints, rapports, commandes humaines, notifications. Un
  outil DÉJÀ en vol finit (une sonde mutante achève sa remise en état) ; couper au milieu = kill global.
- **Items** : pick hunt/validate ⇒ `paused`, `last_exit = 19`, statut, `attempts`, feedback,
  `finding_id`, `approved_by` INCHANGÉS, `iterations` inchangé. Posé en cours de sous-tâche : idem
  sauf UNE itération consommée (comme le kill) ; la sous-tâche est rejouée en entier après levée.
- **Gates et checkpoints (`campaign` ET `per_gate`)** : sans pick, le moteur arrive à l'inactivité et
  ouvre les gates comme d'habitude (10). Avec un pick hunt/validate approuvé ⇒ 19 AVANT l'inactivité : les
  gates qui s'ouvriraient ensuite attendent la levée ; les checkpoints `pending` restent `pending`,
  restent décidables par l'humain et ne sont jamais modifiés. `per_gate` : pending + hunt approuvé ⇒ 19,
  pending intact ; la recon approuvée entre-temps s'exécute. `must_wait` / pending en `campaign` ⇒ 10
  inchangé au moteur ; au pré-vol non surveillé, 19 passe avant 10 (rien écrit dans les deux cas).
  Décider un checkpoint sous arrêt ne relance rien (cible non éligible). *Résiduel (étend D.17)* : sous
  arrêt LLM, une cible `per_gate` ayant du travail bloqué ne notifie pas ses pendings (`runner review`
  les liste) ; mémoriser l'empreinte ici bloquerait la reprise, donc non fait.
- **Validation `mutating` déjà approuvée** : reste `to_validate` avec SON approbation, jamais rejouée sous
  arrêt ; après levée, rejouée une fois sous la MÊME approbation (aucune nouvelle décision). Arrêt posé
  après l'envoi mutant mais avant la transition : le rejeu ré-émet la requête mutante (comme le kill,
  documenté au runbook : pour l'éviter, `campaign discard`/`reject` avant `unkill --llm`).
- **MCP (`mcp serve`)** : `surface`, `hunt`, `validate` (les trois `requires_model`) ⇒ P7, ou P1–P3 en
  cours ; `_tools_call` rattrape `Halt` de genre `LLM_STOP` SEULEMENT ⇒ `isError`, texte FIXE `refused
  [LLM_STOP]` (aucun chemin) ; serveur vivant ; après levée, l'appel suivant fonctionne sans redémarrage.
  `run_validate` interrompu : drafts déjà jugés conservés, le courant intact. Kill engagé avec l'arrêt LLM
  ⇒ 14, serveur terminé (inchangé).
- **Runner** : `KILL_LLM` global n'arrête PAS le runner. `Snapshot.llm_stop` = cibles dont
  `default_halts(t).llm.engaged()` (lus au superviseur comme les kills ; `runner/**` n'appelle aucune
  fonction de chemin LLM). `_eligible` (`plan.py:130`) : cible de `llm_stop` sans `view.recon_next` ⇒ non
  éligible ; avec ⇒ lancée. `on_exit(19)` : `progress` + `next_eligible_ts = now + cfg.locked_backoff_s`
  (v1.25.6), aucun `HALT`, aucune suspension, événement `llm_stopped` (warn, `exit=19`). Relance d'une
  cible à `last_exit == 19` HORS `llm_stop` ⇒ `llm_resumed` (info, `campaign_id`). **Boucles** : flag
  visible ⇒ zéro relance (F16 : après 19 il ne reste aucune recon approuvée) ; flag vu de l'enfant seul
  (variable différente, flag clignotant) ⇒ au plus une relance par `locked_backoff_s`, sans itération ni
  `CardUse` (P6). Deux types d'événements ; `PAYLOAD_KEYS` et `TargetState` inchangés (F11).
- **CLI** : `hunt`, `validate`, `surface` ⇒ `main()` 19 (« halted: LLM_STOP (<chemin>) », texte générique
  existant) ; `recon` ⇒ inchangé. `_print_campaign_result` et `_HALT_MOTIVES` (`cli.py:2195`) gagnent 19.
  `runner status` : ligne et clé JSON `llm_stop` (globale et par cible) SEULEMENT si engagé.
- **TOCTOU/latence** : flag posé juste après P2 ⇒ au plus UN appel modèle, son action bloquée par P3 ;
  juste après P3 ⇒ au plus UN appel d'outil. Non couverts : `bench`, tokenizer de `cap_summary` (D.25).

#### S4.18.4 S4-9b — outil MCP `runner_status` (lecture seule)
- **Outil, pas ressource** (F18). ABSENT sauf `bughunter mcp serve <t> --runner-config <fichier>`
  (drapeau EXPLICITE ; `$BUGHUNTER_RUNNER_CONFIG` seul n'active RIEN ; chemin vide, config invalide ⇒
  2 avant de servir, message local stderr). Idem `mcp doctor --runner-config`. Config lue UNE fois au
  démarrage. `McpServer(runtime, registry=[*build_registry(), runner_status_tool(source)])` ;
  `build_registry()`, `McpRuntime`, `ScopeGate` INCHANGÉS ; `mcp/**` n'importe jamais `runner/**`.
```python
# runner/public_status.py — NOUVEAU (sous la garde AST I68 ; aucun écrivain)
PUBLIC_STATUS_VERSION = 1; PUBLIC_MAX_TARGETS = 32; PUBLIC_MAX_BYTES = 16384
def public_status(cfg: RunnerConfig, *, state_root: Path, now: float) -> dict[str, object]: ...
def validate_public_status(doc: object, aliases: frozenset[str]) -> None: ...   # clés/types EXACTS
def render_public_status(doc) -> str: ...        # JSON compact ASCII trié ; > max => cibles omises
# mcp/tools.py
def runner_status_tool(source: Callable[[], str]) -> McpTool: ...
    # requires_scope=False ; inputSchema sans propriété, additionalProperties False ; args IGNORÉS ;
    # source lève quoi que ce soit (Exception) => ToolOutcome('{"v":1,"error":"unavailable"}', True)
```
- **Chaque chaîne est un canal d'injection** (le lecteur est un LLM) : les seules chaînes admises
  sont des énumérations FERMÉES du code, l'alias configuré et le code devise `[A-Z]{3}`. Tout le
  reste : entier dans `0..2^53`, booléen ou `null`. `validate_public_status` est exécuté en
  PRODUCTION avant chaque réponse (échec ⇒ « unavailable ») : liste blanche récursive.
- **Champs EXACTS (Q3)** :
```json
{"v":1,"generated_ts":0,"targets_total":0,"targets_omitted":0,
 "runner":{"state":"alive|stale|never|unreadable","heartbeat_age_s":0,"running":0,"memory_halt":false},
 "halts":{"kill_global":false,"llm_stop_global":false,"budget_halt":false,"stop_requested":false},
 "budget":{"tokens":{"state":"ok|exhausted|unreadable","used":0,"max":0,"margin":0},
           "calls":{"used":0,"max":0,"margin":0,"estimated":0},
           "cost":{"state":"ok|exhausted|unreadable","used_micro":0,"cap_micro":0,
                   "margin_micro":0,"currency":"EUR"}},
 "review":{"checkpoints":0,"needs_human":0,"capped":0,"suspended":0,"oldest_checkpoint_age_s":0},
 "targets":[{"alias":"t1","readable":true,"campaign_state":"paused","last_exit":10,"running":false,
   "pending":{"after_recon":0,"before_hunt":0,"before_report":0},"needs_human":0,"iterations":0,
   "max_iterations":0,"requests_margin":0,"requests_per_hour":0,"kill":false,"llm_stop":false,
   "suspended":null,"consecutive_errors":0,"next_eligible_ts":0,"waiting_on_human":false}]}
```
  `cost` = `null` si non configuré ; *(v1.25.2, liste de champs INCHANGÉE — Q3)* `used_micro` a la même
  sémantique que `runner status` (réglé + réservé, arrondi HAUT), `margin_micro = max(0, cap_micro −
  used_micro)`, `state` = `exhausted` ssi `admit(1)` est faux ; illisible ⇒ `state:"unreadable"`, montants
  `null` (`reserved_micro`, `calls`, `estimated_calls` restent propres à la CLI locale) ; `pending` = NOMBRE de checkpoints par gate (jamais d'items) ;
  `campaign_state` ∈ `CampaignState` ; `suspended` ∈ `SUSPENSIONS` ; `last_exit` ∈ codes connus ;
  toute valeur hors domaine ⇒ `null`. Ordre = config ; au-delà de 32 cibles ou 16 384 octets :
  cibles omises en fin, comptées (jamais de JSON coupé). Mesure : ≈ 455 octets par cible. Réponse =
  `text` seul (pas de `structuredContent` en double).
- **Refusés explicitement** : nom de cible, hôte, URL, chemin, `runner_label`, pid, ids
  (`cp_`/`ck_`/`wi_`), empreintes, résumés/titres de checkpoint, nombre de findings confirmés,
  `Halt.detail`, `Event.detail`, raison de kill, contenu d'`events.jsonl`/`requests/*`, noms ou valeurs
  de variables, endpoints/ids de carte, textes d'erreur, commandes suggérées.
- **Identification (Q9)** : alias configuré (défaut `t<n>`, déjà public par I71). L'outil montre
  toutes les cibles configurées, pas seulement celle de `mcp serve` (dont le nom est déjà connu du
  client par l'outil `status` existant, inchangé, hors de cette garantie).
- **Lecture seule par construction** : F22 seulement ; aucun verrou, aucune création, aucune
  réparation, aucun `load_dotenv` propre, aucune requête, aucun appel modèle ; indépendant des
  arrêts (sert à les VOIR). Runner jamais lancé ⇒ `"never"` ; `runner.json` corrompu ⇒
  `"unreadable"` et champs qui en dérivent `null` ; meter/cost illisible ⇒ `"unreadable"` ; campagne
  illisible ⇒ `readable:false`. Résultat mis en cache 5 s (horloge monotone injectée) : un LLM ne peut
  pas faire relire l'état en boucle serrée. `BUGHUNTER_STATE_DIR` doit être celui du runner (runbook).

#### S4.18.5 Invariants I93–I108 (chacun mutation-testé, copie jetable §S1.5.8)
**S4-9a** — **I93 Montants stricts** *(v1.25.2)* : seule une `str` de la grammaire est acceptée aux TROIS
montants ; non quotés `010`, `1:30`, `1_000`, `0x10`, `0b11`, `5`, `0`, `0.25`, `08`, `true`, `~`, date, `!!int "5"`,
`! 010` refusés à la carte ET à la config par un vrai chargement YAML ; `"010"` refusé ; clés exactes,
doublons, signe/exposant refusés, valeur jamais dans le message ; `tariff` absent ⇒ `ModelCard` égale à aujourd'hui ; aucun
tarif dans `models/*.yaml`. **I94 Arithmétique exacte** : `call_cost` sur vecteurs connus ; 10^6
appels d'un token = le montant exact ; AST `llm/cost.py`/`security/cost.py` : aucun `float(`, `ast.Div`,
constante flottante ni `decimal` (seule exception : la conversion `float(self.clock())` de
`security/cost.py`, qui ne touche aucun montant). **I95 Réserve avant l'appel** *(v1.25.3 : `call_reserve` — outils natifs, octets des messages,
`req.max_tokens` et directive de raisonnement comptés ; scénario a2 rejoué avec vrai `run_react` natif et
usage absent ⇒ compté ≥ coût réel ; pré-vol passé et appel refusé ⇒ 20, `HALT`, zéro relance)* :
`inner` espion lit
`cost.json` PENDANT l'appel ⇒ réservation présente ; refus ⇒ zéro appel ; réserve inécrivable ⇒
zéro appel ; deux processus simulés ne dépassent jamais `cap` en cumul de réserves. **I96 Jamais
moins que la réserve sans déclaration cohérente** *(v1.25.3 : chaque ligne U0–U4, U10–U11, D1–D6, N, démesure
(v1.25.4) de §S4.18.2, fuzz à oracle indépendant ; `cost.json`/`cost.lock`/`.cost.json.tmp` non réguliers ⇒ échec fermé, intacts, sans blocage ; première
écriture concurrente sans exception)* : usage partiel/absent/nul/`bool`/flottant ⇒ réserve `estimated` ; `Exception` et
`KeyboardInterrupt` ⇒ réserve + exception d'origine ; crash simulé (pas de `settle`) ⇒ toujours
compté après redémarrage ; `settle` en échec ⇒ réservation ouverte + 20 ; `record` qui lève ⇒ `settle` fait quand même ; id absent ⇒ compté.
**I97 Carte non tarifée** : plafond + une carte du routage sans tarif ou d'une autre devise ⇒ 2,
arborescence identique, zéro appel, cible suspendue ; jamais 0. **I98 HALT de coût** : 20 (moteur, `on_exit`, `HALT_EXIT`), `kind` exact ; refus de réserve avec
`admit(1)` vrai ⇒ cause coût quand même ; `HALT` →
journal → notification (espion) ; `counts` exact, clés == `PAYLOAD_KEYS` ; AST I66 inchangée (un
créateur, un suppresseur) ; aucun relancement avant `release --budget` ; `HALT` inécrivable ⇒
`memory_halt`. **I99 Désactivé ⇒ identique** : sans `cost_per_24h`, `CostMeter` jamais construit, aucun
`cost.json`, aucun texte changé (16 compris) ; attended jamais.
**S4-9c** *(v1.25.6)* — **I100 Contrôle avant chaque pas** (P1–P3, P7 ; flag posé ⇒ `cost.json` et `meter.json`
intacts ; posé pendant l'appel ⇒ `settle` fait, `open` vide, zéro requête d'outil) : flag posé ⇒ zéro `inner.complete`, zéro tokenizer,
zéro `tool.run` (pas, réparation, flag posé PENDANT l'appel, MCP) ; fichier/dossier/lien
pendant/EACCES engagent ; aucun cache ; global, cible et variable. **I101 Indépendance** : recon,
`http_probe`/`idor_probe`, gates, rapport inchangés sous flag ; `check()`, `kill.paths` et le code 14
inchangés ; `kill` n'engage pas `KILL_LLM` ni l'inverse ; les deux engagés ⇒ 14. **I102 Item
intact** : 19 `paused`, `attempts`/feedback/statut inchangés, `iterations` inchangé au dispatch ;
surface différée : aucune `priority` écrite, autre `Halt` non avalé. **I103 Levée humaine** : AST — seuls
`cmd_runner_kill` (création) et `cmd_runner_unkill` (retrait) touchent les chemins LLM ;
appelants des trois fonctions de chemin épinglés ; `halt.py` reste `lstat` seul. **I104 Runner** :
flag global ⇒ runner vivant ; cible sans recon non lancée, avec recon lancée ; K ticks ⇒ zéro
relance après 19, `CardUse` inchangé ; levée ⇒ une relance + `llm_resumed` ; `runner.json` pré-S4-9
relu tel quel.
**S4-9b** — **I105 Schéma fermé** : `validate_public_status` refuse toute clé, chaîne ou type hors
liste ; appelé avant chaque réponse. **I106 Canaris** : chaîne unique dans CHAQUE champ texte de
CHAQUE fichier lisible (`runner.yaml` hors alias, `runner.json`, `events.jsonl*`, `KILL`, `KILL_LLM`,
`HALT`, `STOP`, meter, cost, `reqcap/*`, `requests/*`, `campaign.json`, `*.jsonl`, `scope.json`,
`accounts.json`, cartes), dans les noms de cible, variables et messages d'exception ⇒ AUCUN octet
canari dans `tools/list` ni dans la réponse. **I107 Lecture seule** : espions d'écriture et de
`flock` à zéro, arborescence identique (état vierge, normal, corrompu), fonctionne pendant que le
verrou d'état est tenu. **I108 Éteint par défaut, borné, échec fermé** : sans drapeau (même variable
posée) `tools/list` octet pour octet identique ; source qui lève (`OSError` avec chemin,
`RuntimeError`) ⇒ réponse FIXE ; 256 cibles ⇒ ≤ 16 384 octets, JSON valide, `targets_omitted` exact.

#### S4.18.6 Exceptions nominatives (liste FERMÉE), non prouvé, conduite à tenir
Rien d'autre que la ligne citée ne change.
- **S4-9a** — A1 `tests/test_halt_killswitch.py:163-165`
  (`test_halt_is_a_base_exception_with_the_frozen_exit_table`) : le dictionnaire attendu gagne
  `"COST_BUDGET": 20` ; A2 `tests/test_request_journal.py:1315-1316`
  (`test_the_exit_code_18_constants`) : l'ensemble gagne `20`.
- **S4-9c** — C1 même dictionnaire que A1 : gagne `"LLM_STOP": 19` (`tests/test_halt_killswitch.py:163-165` sur `0f37fe7`, déjà `"COST_BUDGET": 20`) ;
  C2 même ensemble que A2 : gagne `19` (`tests/test_request_journal.py:1315-1316`).
- **S4-9b** — B1 `tests/test_runner_loop.py:167` : `== 10` devient `== 11`
  (`runner/public_status.py`).
**Preuve** : sondes 2 et 3 (§S4.18.0), suite entière exécutée, pour A1/A2 et C1/C2 ; sonde 1 pour B1.
Verts sans exception sous les sondes, notamment : `tests/test_runner_loop.py:378-397`, `:423`,
`:925-928`, `:283-287` (sous réserve de `reserved`), `tests/test_token_meter.py:342`,
`tests/test_runner_plan.py`, `tests/test_runner_notify.py`, `tests/test_unattended_resume.py`,
`tests/test_s4_disk_footprint.py`, `tests/test_routing*.py`, `tests/test_budget.py`, goldens.
**NON PROUVÉ** : (1) les sondes sont une implémentation simplifiée — un choix de nom, d'appel ou de
module différent peut heurter une garde AST (écrivains `runner/**`, réflexion, constantes, `.open`) ;
(2) `ruff` complet et les modifications de DOCS (phrases épinglées par `tests/test_systemd_unit.py`,
`tests/test_recon_install_script.py`) non sondés ; (3) chemins d'erreur du `CostMeter` (`settle` en échec,
concurrence, crash) et vrai SIGKILL non exécutés — à la charge des tests de l'unité ; (4) `KILL_LLM`
en cours de sous-tâche, rattrapage MCP et relances du runner plantés mais non exercés ; (5) S4-9b non
implémentée en sonde (seul le compte de modules l'est) ; (6) exactitude de l'usage déclaré par un
fournisseur payant (résiduel : borne déclarée par l'opérateur).
**Test existant rouge HORS liste ⇒ l'ingénieur S'ARRÊTE** : il ne modifie ni le test, ni un golden, ni
le contrat ; il ne contourne pas (ni `skip`, ni `xfail`, ni assouplissement de garde) ; il rapporte à
l'orchestrateur fichier:ligne, assertion, cause et les options de code qui l'éviteraient. D'abord
chercher un code conforme ; sinon l'architecte amende le PLAN (nouvelle exception numérotée) AVANT
toute modification. Le reviewer bloque toute modification de test non listée.

#### S4.18.7 Plan de tests hermétiques et mutants
Fixture anti-socket partout ; horloge, ids, appels, `Spawner`, notificateur injectés ; `tmp_path`.
| Fichier NOUVEAU | Couvre | Mutants minimaux (chacun rouge) |
|---|---|---|
| `tests/test_cost_tariff.py` | I93, I94 | flottant accepté ; **`int` accepté ; zéro de tête accepté ; `match` au lieu de `fullmatch` (v1.25.2)** ; clé inconnue tolérée ; absent ⇒ 0 ; prix permutés ; arrondi par appel |
| `tests/test_cost_meter.py` | I95, I96, I99 | `reserve` après l'appel ; contrôle hors verrou ; réservation non comptée ; réservation purgée au démarrage ; `settle` manquant ignoré ; usage nul compté 0 ; exception masquée ; devise non contrôlée ; *(v1.25.3)* `min` au lieu de `max` à la minute de règlement ; `T` omis ; `M` omis ; `max_tokens` de la requête omis ; cadrage omis ; chaque U/D retiré ; `<`/`>` inversé ; *(v1.25.4)* borne `p0 + c0 + E` ; inconnu ⇒ ENTRÉE ; ambigu ⇒ une seule classe ; mapping imbriqué ou liste ignoré ; `E` dépensé deux fois ; `so`/`si` séparés ou sans `E` ; `max` fusionné → somme séparée ; `==` au lieu de `>` sur N ; compteurs reconnus sans casse ; *(v1.25.5)* compteur racine conteneur exclu du parcours ; `casefold` → `lower` ; compteurs scalaires comptés dans les 512 ; `X` omis ou une seule classe ; D1/démesure retirées ; `cher` → prix d'entrée ; `max(reserve, …)` → le second terme ; `lstat` → `stat` ; contrôle du verrou ou du `.tmp` retiré ; `stat` après lecture |
| `tests/test_cost_budget_e2e.py` | I93 (config), I97, I98 | **`int` accepté pour `cost_per_24h` (v1.25.2)** ; contrôle d'une seule carte ; `HALT` après l'envoi ; `cost_ok` ignoré ; `counts` absent ; 20 traité comme 16 (`kind`) ; reprise automatique ; `admit` après le dispatch ; *(v1.25.3)* `require_cost` avant `require_budget` au dispatch ; `_halt_budget` retiré de `_reap_and_commit` ; son `kind` fixé à `TOKEN_BUDGET` |
| `tests/test_llm_stop.py` | I100–I103 | P1..P7 retirés UN par UN ; *(v1.25.6)* P2 après `_reserve` ; contrôle inséré entre `complete` et `settle` ; P4 après `halt_check` (16/20/17/15 au lieu de 19) ; P6 après la fenêtre ; approbation effacée ; pending modifié ; P7 hors `try` ; `exists` au lieu de `lstat` ; cache ; LLM avant kill ; variable en remplacement ; `unkill` sans `--llm` qui lève ; `except Halt` surface sans filtre ; P4 sur la recon ; contrôle après `iterations += 1` |
| `tests/test_llm_stop_runner.py` | I104 | règle `_eligible` retirée ; recon bloquée ; 19 compté erreur ; `llm_resumed` sous flag ; runner arrêté ; *(v1.25.6)* backoff retiré (K ticks, flag invisible) ; `HALT` posé sur 19 |
| `tests/test_mcp_runner_status.py` | I105–I108 | un champ interdit ajouté (un mutant par source) ; `validate` sauté ; `str(exc)` renvoyé ; variable seule qui active ; `state_lock` pris ; `CampaignStore` sans `S_ISREG` ; plafond retiré ; `args` lus |
Fonctions APPENDUES : `tests/test_s4_disk_footprint.py` (I99, `KILL_LLM`),
`tests/test_systemd_unit.py` (phrases du runbook). Essai réel (opérateur, documenté, non requis par
la gate) : `mcp serve --runner-config` sous `strace -f -e trace=file,flock` ⇒ aucune écriture.

#### S4.18.8 Documentation, unités de commit, hors périmètre, suivis
Docs (dans chaque unité) : `packaging/systemd/README.md` (§5 arrêt LLM, table des codes 19 et 20, §7 coût,
`cost.json`, conséquence Q7 ; aucun texte du code 16 modifié), `README.md` (tarif, `kill --llm`, `runner_status`), `configs/runner.example.yaml`
(clés commentées), `SHAKEDOWN.md` (contrôles qui PEUVENT échouer), `packaging/chatgpt/
instructions.md` (outil opt-in). Tarif : exemple dans README seulement.
| Ordre | Commit | Fichiers |
|---|---|---|
| 0 | `docs(plan): freeze S4-9 (v1.25.1)` | `PLAN.md` SEUL |
| 1 | `feat(runner): optional monetary cost cap (S4-9a)` | `llm/{model_card,cost (NOUVEAU),halting}.py`, `security/{cost (NOUVEAU),halt,__init__}.py`, `config.py`, `runner/{config,plan,supervisor}.py`, `campaign/engine.py`, `cli.py`, docs ; A1, A2 |
| 2 | `feat(runner): LLM stop switch for the model loop (S4-9c)` | `security/{halt,__init__}.py`, `config.py`, `llm/halting.py`, `orchestrator/react.py`, `campaign/engine.py`, `mcp/server.py`, `runner/{plan,events,supervisor}.py`, `cli.py`, docs ; C1, C2 (confirmées v1.25.6) |
| 3 | `feat(mcp): opt-in read-only runner_status tool (S4-9b)` | `runner/public_status.py` (NOUVEAU), `mcp/{tools,doctor}.py`, `cli.py`, docs ; B1 |
Hors périmètre : prix par défaut ou récupérés en ligne ; conversion de devises ; cache/remises/frais
par appel ; plafond par cible ou par campagne ; coût dans `campaign status --tokens` ; approbation ou
levée d'arrêt par MCP (JAMAIS) ; ressources MCP ; notification de marge ; S3-2..S3-4 (EN PAUSE).
Suivis **D.25** : (a) ancien sens « kill du solver » (Q10) ; (b) `TokenMeter` non
write-ahead (F6) — même réservation que `CostMeter` ; (c) `load_model_card` ignore les clés
inconnues (F2) ; (d) tokenizer de `cap_summary` hors arrêt LLM.

#### S4.18.9 Décisions utilisateur (2026-12-02) et décisions par défaut de l'orchestrateur
**Décisions utilisateur**
- **Q1 — Ordre** : S4-9a → S4-9c → S4-9b.
- **Q2 / Q5 — Tarif** : champ `tariff` de la model card ; carte non tarifée (ou d'une autre devise)
  sous plafond ⇒ exit 2, rien écrit, cible suspendue, les autres continuent ; un tarif `0` EXPLICITE
  déclare un modèle local gratuit.
- **Q3 / Q9 — `runner_status`** : liste de champs EXACTE de §S4.18.4, cibles par alias configuré.
- **Q4 — Git** : commits directs sur `main`.
- **Q6 — Fenêtre** : 24 h glissantes, globale.
- **Q7 — Périmètre du plafond** : non surveillé seulement ; attended et `mcp serve` non mesurés
  (l'utilisateur ACCEPTE qu'un modèle payant n'y soit ni compté ni plafonné ; à documenter).
- **Q10 — Ancien sens de « kill du solver »** : reste le suivi D.25(a).

**Décisions par défaut de l'orchestrateur (NON posées à l'utilisateur, révisables par une nouvelle
version du PLAN AVANT l'unité concernée)**
- **Q8 — Arrêt LLM** : tous les appels modèle, classement `surface` compris ; nom `--llm` ; code 19 ;
  recon, gates, rapports et autres chemins déterministes intacts.

**Décisions architecte** : hyp. 267–283, dont le code 20 du coût et l'absence de tout changement de
libellé (hyp. 273, 283), issus de la sonde v1.25.1. Aucun point « à décider » ne subsiste.

**Débloqués** : après le commit `docs(plan)` v1.25.1 SEUL — S4-9a (core-engineer : `security/`, `llm/`,
`runner/` ; tooling-engineer : `cli.py`, config, docs ; eval-engineer : tests §S4.18.7) ; S4-9c après
le PASS de S4-9a ; S4-9b après le PASS de S4-9c.

#### S4.18.10 Amendement v1.25.2 — revue de l'implémentation S4-9a (2026-12-02)
Lu sur l'arbre de travail (non commité) au-dessus de `b88aff3`. Le texte amendé ci-dessus prévaut.

**A. Défaut de contrat (décision orchestrateur)** — « ou entier YAML » était faux : PyYAML résout en
YAML 1.1, `010` ⇒ 8, `1:30` ⇒ 90, `1_000` ⇒ 1000, `0x10` ⇒ 16, `0b11` ⇒ 3, AVANT notre code : un tarif
pouvait être sous-compté. Règle unique de §S4.18.2. À faire par l'ingénieur (fichiers de l'unité, non
commités : AUCUNE exception nominative) :
1. `security/cost.py` : `_AMOUNT = re.compile(r"(0|[1-9][0-9]{0,5})(?:\.([0-9]{1,6}))?")`, branche
   `int` SUPPRIMÉE, docstring ; `llm/model_card.py` (`_tariff_amount`) et `runner/config.py`
   (`_cost_cap`) : messages de §S4.18.2 (« or an integer » retiré).
2. `tests/test_cost_tariff.py` : docstring ; `GOOD` perd `(0, 0)`, `(3, …)`, `(999_999, …)`, `("000001",
   …)` ; `BAD` gagne `0`, `3`, `999_999`, `"000001"`, `"010"`, `"00.5"`, `"08"`, `"1:30"`, `"0b11"`,
   `"0o10"` ; `test_a_tariff_is_loaded…` (`"3"` quoté), `test_an_absent_or_null…` (`output_per_mtok='"0"'`) ;
   `output_per_mtok="1000000"` reste refusé (désormais parce que non quoté) et sa forme QUOTÉE est
   ajoutée. NOUVEAU : paramétré par texte YAML BRUT non quoté (liste d'I93) sur les deux clés, par
   `load_model_card` ; NOUVEAU : `!!str 10`, bloc `|-` et alias vers `"0.25"` acceptés à leur valeur
   décimale exacte, `!!str 010` refusé ; NOUVEAU : tout scalaire simple de la grammaire
   (0..999, plus décimaux échantillonnés) est chargé comme non-`str`.
3. `tests/test_cost_budget_e2e.py` : `test_the_cap_is_parsed_exactly` perd `3` (remplacé par `"3"`) ;
   `test_a_bad_cap_is_refused` gagne `3`, `5`, `"010"`, `"08"` ; NOUVEAU : les mêmes textes BRUTS
   écrits dans un vrai `runner.yaml` ⇒ exit 2, rien écrit, valeur absente du message.
4. Docs : `README.md` (`input_per_mtok` : « quoted decimal » ; puce « Quote the amounts: anything
   unquoted (a YAML integer included) is refused; no leading zero »), `configs/runner.example.yaml:36`
   (« quoted decimal string, > 0; anything unquoted is refused »), runbook §7 (une phrase). Les
   exemples livrés sont déjà quotés.
5. Mutants : branche `int` rétablie ; zéro de tête toléré ; `isinstance(v, str)` retiré (`str(v)`) ;
   `match` au lieu de `fullmatch` ; contrôle fait à la carte mais pas à la config, et l'inverse. Le
   compte de gate est à ré-enregistrer par l'ingénieur.

**B. Choix de l'ingénieur** — tous ACCEPTÉS comme contrat :
1. `settle` à `max(minute courante, minute de la réservation)` : une horloge reculée n'abrège jamais
   une dépense (effet conservateur : une réservation datée du futur compte jusqu'à cette date).
2. Coût déclaré ou total de bucket ≥ 10^24 pico ⇒ `settle` en échec, réservation ouverte, `Halt` 20 :
   10^12 unités de devise, donnée absurde d'un endpoint ; échec FERMÉ, `HALT` humain, document jamais
   écrit dans un état que `_load` refuserait. Nuance : ce montant-là est compté à la réservation.
3. `HaltingProvider` refuse une carte sans tarif dans la devise (défense en profondeur) ; la CLI refuse
   des bornes de carte négatives (exit 2). Vérifié : `_untariffed` et `reserve_cost` ne sont appelés
   que sous `if cap is not None` (contrôle et `_Unattended.reserve_cost`), `load_model_card` ne
   valide rien de plus : AUCUN changement sans plafond. Le message cite alors le tarif : accepté.
4. Relecture stricte dès que la clé `tariff` est présente (`null` compris) : un doublon `tariff` ne
   rend jamais la carte silencieusement non tarifée.
5. Champs `cost` de `runner status` (§S4.18.2) ; §S4.18.4 garde la liste de champs APPROUVÉE par
   l'utilisateur, avec la même sémantique de `used_micro`.
6. Noms : `micro_ceil`, `MICRO_PER_UNIT`, `PICO_PER_MICRO`, `PICO_BOUND`, `_Hold`, `_reserve`/`_settle`
   (provider), `cli._untariffed`, `_runner_cost_payload`, `_runner_money`, `_Ledger.pending` (clé JSON
   `open` inchangée).
Aucun choix rejeté.

**C. Résiduels ACCEPTÉS**
1. Saut d'horloge murale EN AVANT > 24 h ⇒ la dépense expire (même règle que `TokenMeter`) ; runbook :
   VPS synchronisé (`timedatectl`). *(v1.25.3)* Accepté par l'architecte et l'orchestrateur, **PAS
   ENCORE par l'utilisateur**. *(v1.25.5)* Question POSÉE à l'utilisateur le 2026-12-02, réponse en attente ;
   défaut conservé d'ici là : documenté, synchronisation horaire exigée.
2. Un superviseur VIVANT ne relit pas `runner.yaml` : plafond ajouté ensuite ⇒ les nouveaux enfants
   l'appliquent et leur sortie 20 pose `HALT` (`COST_BUDGET`) avec `counts: null` (vérifié :
   `_cost_counts` rend `None` sans plafond local, `_reap` ne dépend pas de lui).
3. Enfant lancé juste avant que `HALT` soit posé par un autre : son pré-vol sort en 16 (texte « budget
   halted ») quelle que soit la cause — même remède, rien écrit.
4. Cas de gate supplémentaire : `tests/test_halt_engine.py:381`
   `test_every_halt_kind_pauses_with_its_code[COST_BUDGET]` — paramètre EXISTANT `list(HALT_EXIT)`
   (`:380`), test non modifié. Décompte vérifié par `--collect-only` : +449 = 136
   (`test_cost_tariff`) + 182 (`test_cost_meter`) + 101 (`test_cost_budget_e2e`) + 11
   (`test_s4_disk_footprint`, appendus) + 18 (`test_systemd_unit`, appendus) + 1 ; aucun id retiré.

**D. Règle de processus pour les agents (toute unité)** — jamais de motif large de terminaison (`pkill -f`,
`killall`, `pkill pytest`…) : un agent ne termine QUE les PID qu'il a lui-même lancés (PID conservé au
lancement, vérifié avant l'envoi du signal). Un `pkill -f pytest` a été lancé pendant S4-9a : il peut
tuer la gate d'un autre agent ou un processus de l'utilisateur. Toute violation est rapportée à
l'orchestrateur ; l'isolation passe par une copie jetable, jamais par l'arrêt d'autrui.

#### S4.18.11 Amendement v1.25.3 — BLOCK du relecteur sur S4-9a (2026-12-02)
Décisions orchestrateur : tout corriger. Chaque constat a été rejoué (sondes `a1`–`a3` du relecteur,
FIFO, prototype jetable) ; le contrat amendé est en §S4.18.2, I95, I96 et §S4.18.7.

**A. Constats vérifiés**
1. *BLOCK-1* : CONFIRMÉ — `a2` (vrai `run_react` natif, usage absent) : 33 360 000 000 comptés pour
   37 656 000 000 ; schéma seul 7035 octets compacts, 11 680 indentés. Le côté prompt est AUSSI
   sous-bornable (tokenizer de carte ≠ fournisseur) : d'où `max(kv, M)`.
2. *BLOCK-2* : CONFIRMÉ — `a1` : `completion` 0 avec 8000 caractères ⇒ 2,5e6 ; `total` 5050 pour 1050 ⇒
   3,0e8 ; `reasoning_tokens` 4000 pour 50 ⇒ 3,0e8 (réserve 1,01e10).
3. *MEDIUM-3* : CONFIRMÉ — lien pendant ⇒ `admit` vrai et réservation accordée (lien remplacé) ; FIFO ⇒
   lecture bloquée (tuée par alarme).
4. *Verrou supprimé* : CONFIRMÉ (dépense 900 sur deux réservations accordées) ⇒ D.25(e), hors unité.
5. *Montants* : aucune différence de valeur sur les 452 cas acceptés des deux graines du fuzz du
   relecteur (son arrêt venait de son propre comparateur) ; fusions et doublons refusés.

**B. Tests à ajouter (mutants survivants)** — tous dans les fichiers NOUVEAUX de l'unité :
1. `test_cost_meter.py` : réservation, horloge +10 min, `settle` ⇒ bucket à la minute COURANTE
   (`settle-min`).
2. `test_cost_budget_e2e.py` : au dispatch, tokens ET coût épuisés ⇒ 16 / `TOKEN_BUDGET` (`order`).
3. `test_cost_budget_e2e.py` : enfant qui sort 16, puis 20, PENDANT un arrêt (`STOP`/SIGTERM, donc par
   `_reap_and_commit`) ⇒ `HALT` posé (`reap-commit-no-halt`) avec `kind` exact (`reap-commit-kind`).
4. Les mutants v1.25.3 de §S4.18.7, un par un.
Les attentes des tests de l'unité (réserve `RESERVE`, usages scriptés invraisemblables) sont à adapter ;
le compte de gate et de mutants est à ré-enregistrer.

**C. Docs** — README « Declare an upper bound » : ajouter que le tokenizer de la carte (HF compris) est
APPROCHÉ pour un modèle payant et que la réserve est une borne d'octets sous hypothèses ; remplacer
toute affirmation « never under-counted » par la **Garantie exacte** de §S4.18.2 ; la puce « Native tool
schemas are outside the bound » est SUPPRIMÉE (désormais comptés) ; liste du NON borné ; runbook §7 :
même garantie, plafond ≥ 10 réserves par appel, `cost.json` doit être un fichier régulier (sinon `HALT`).

**D. Exceptions nominatives** : AUCUNE nouvelle attendue (`CostMeter`, `llm/cost.py`, `llm/halting.py`,
docs et tests de l'unité seulement ; `reported_usage`, `reserve_tokens`, `TokenMeter`, `capstore`,
`provider.py` inchangés ; importer `provider._message_payload` depuis `llm/cost.py` ne crée pas de
cycle : `provider` n'importe pas `cost`). Tout test rouge hors liste ⇒ arrêt et rapport (§S4.18.6).
**Non prouvé** : les hypothèses de borne (≥ 1 octet par token, cadrage ≤ 1024 + 16/message,
`max_tokens` respecté) ne sont pas vérifiables hermétiquement ; les formats d'usage cités viennent de la
connaissance des API, non d'un appel réel.

#### S4.18.12 Amendement v1.25.4 — BLOCK-2bis (2026-12-02)
**Vérifié** : `b1` et `b2` rejoués (six formes sous-comptées, ×1,2 à ×4,1 ; 1069/150 000 = 224 + 145 + 202 + 211
+ 287). Règle en §S4.18.2 ; code concerné : `llm/cost.py` seul (`settled_cost`, import de
`PICO_BOUND`) ; `_settle` inchangé.
**Deux écarts, plus stricts, à la décision reçue** : inconnu/ambigu compté dans les DEUX classes (avec
« inconnu ⇒ sortie » / « raisonnement ⇒ sortie », l'oracle du relecteur trouvait encore 9 cas à entrée plus
chère) ; U8/U9 fusionnées avec le déclaré dans N (séparées, `E` pouvait servir deux fois). La forme jointe du
relecteur est saine pour la plausibilité SEULE ; la fusion l'implique.

**Tests (fichiers de l'unité)** :
1. Les six lignes de `b1` en échec, montant ≥ plancher et `estimated=True` ; les deux lignes `ok` restent
   exactes ; les formes connues de §S4.18.2 exactes, les deux sur-comptées explicites.
2. Lignes d'égalité de N (`= 32 × E` ⇒ cohérent, +1 ⇒ contradictoire) pour chaque terme et pour leur
   combinaison ; classes (entrée, sortie, inconnue, ambiguë, clé parente, liste, casse) ; D1 (8/9
   niveaux, 512/513 entrées, 100 000 niveaux sans `RecursionError`) ; démesure (10^9 / 10^9 + 1, 10^40, tarif
   zéro) jusqu'au `Halt` et à la réservation ouverte.
3. Fuzz en gate à ORACLE INDÉPENDANT (récursif, écrit dans le test, sans importer d'aide de
   `llm/cost.py`), graines FIXES, ≤ 20 000 cas, < 3 s : montant ≥ plancher par classe ; estimé ⇒ ≥ réserve ;
   jamais d'exception ; proportion de cas cohérents > 20 % (non vacuité).
4. `test_an_excess_never_vouches_for_the_output_or_the_prompt` est INVERSÉ (l'excédent facturé à `cher`
   couvre) ; c'est un test de l'unité, non commité : pas une exception nominative.
5. Mutants de §S4.18.7 ; l'équivalence déclarée du mutant U6 au tour précédent est CADUQUE (règle
   remplacée) : tout mutant survivant est re-justifié sur le nouveau code.

**Docs** : README « totals that do not add up, details above their total, text for zero tokens… » ⇒ « any
declared token figure (nested included) that the three counters and their total cannot cover, or a
visible output / prompt too large for them » ; README et runbook : « declared usage is the provider's
claim: set a spending limit at the provider, it is the real backstop » ; lignes trop longues à replier :
`README.md:356` (116), `packaging/systemd/README.md:404` (162) et `:412` (169).
**Exceptions nominatives** : aucune nouvelle. **Non prouvé** : les formes des fournisseurs viennent de la
connaissance des API, non d'appels réels.

#### S4.18.13 Amendement v1.25.5 — revue S4-9a close (2026-12-02)
**A. Règle** (§S4.18.2) : compteur racine exclu du parcours ssi non conteneur. Tests (fichier de l'unité) :
`prompt_tokens: {"x": 10^6}`, `completion_tokens: [10^6]`, `total_tokens: {"a": 10^6}` (compté dans les DEUX
classes), conteneurs vides, conteneur démesuré (> 10^9 ⇒ échec fermé), `null`/scalaire inchangés. `casefold` :
`reaſoning_tokens` (s long U+017F) sous un préfixe d'entrée, p. ex. `prompt_reaſoning_tokens` ⇒ LES DEUX (avec
`lower()` : ENTRÉE seule ⇒ rouge).
**B. Interprétations de l'ingénieur ACCEPTÉES** : bloc `usage` = niveau 1 ; compteurs racine scalaires hors
des 512 entrées ; conteneurs vides ignorés ; démesure sur tout compteur lisible. Résiduel (c) inclut les
clés sosies qui ne se replient pas en `token`.
**C. Mutants ÉQUIVALENTS (prouvés)** : retirer le `max(0, …)` de `di` seul, ou de `do` seul — dans
`max(32 × d, s)` l'autre terme `s` est déjà ≥ 0, le résultat est identique ; exclus du score. Retirer les DEUX
bornages d'une même classe n'est PAS équivalent (un terme négatif créditerait l'autre classe) : à tuer.
**D. Historique de revue (pour l'enregistrement de livraison S4-9a)** :
| Passage | Verdict | Constats → contrat |
|---|---|---|
| 1 | BLOCK | schéma d'outils natif hors réserve ; usage contradictoire compté exact ; lien/FIFO sur `cost.json` ; 4 mutants survivants ⇒ v1.25.3 |
| 2 | BLOCK | U5/U6 (clés nommées, `E` dépensé deux fois) ⇒ v1.25.4 |
| 3 | PASS | gate 7093 passed ; compteur conteneur et `casefold` ⇒ v1.25.5 |
Auparavant, v1.25.2 : montants YAML non quotés (défaut de contrat trouvé à l'implémentation). Exceptions
nominatives utilisées : A1 et A2 seulement. **Ouvert** : réponse utilisateur sur le saut d'horloge (§S4.18.10.C.1).

#### S4.18.14 Livraison S4-9a et recalage S4-9c (v1.25.6, 2026-12-02)
**A. Livraison S4-9a**
| Unité | Commit | Base → tête | Gate | Exceptions | Revue |
|---|---|---|---|---|---|
| docs v1.25.1 | `b88aff3` | `6e9acec` → `b88aff3` | vert | — | orchestrateur |
| docs v1.25.2–v1.25.5 | `6ed694e` | → `6ed694e` | vert | — | orchestrateur |
| **S4-9a** | `0f37fe7` `feat(runner): optional cost cap for unattended runs (S4-9a)` | → `0f37fe7` | 7099 passed, 1 skipped | A1, A2 seules | BLOCK, BLOCK, PASS au 3e passage (§S4.18.13.D) |
Après le PASS, l'orchestrateur a appliqué la correction d'UNE condition (compteur racine conteneur,
v1.25.5), NON re-revue séparément ; vérifiée sur copie jetable : identité verte, mutant `skip-containers` tué,
`casefold → lower` tué par la clé nue ET par `prompt_…`, les deux paires de bornages d'une même classe tuées,
les paires croisées équivalentes. I93–I99 VERTS. Ouverts : réponse utilisateur sur le saut d'horloge
(§S4.18.10.C.1), D.25(a)–(f).

**B. Sonde S4-9c rejouée sur `0f37fe7`** (copie jetable supprimée, `mypy src` vert ; P1–P7, moteur, MCP, plan,
superviseur, événements, CLI) : suite existante ENTIÈRE ⇒ **2 rouges, C1 et C2, aucune autre**. Vingt
essais verts, dont les points déclarés non prouvés : arrêt posé pendant un appel (règlement fait, zéro
outil, item intact), pendant un outil (4 requêtes finies puis arrêt), avant une réparation ; MCP `hunt`,
`surface`, `validate` (texte fixe, arborescence identique, `http_probe` vivant, reprise après levée, kill
⇒ fin) ; runner (cible flaggée jamais lancée, 19 puis levée ⇒ une relance, `llm_stopped` ×1, `llm_resumed`
×1, aucun `HALT` ; flag invisible ⇒ une seule relance dans le backoff au lieu de 10) ; ordre contre tokens,
coût, fenêtre et kill ; validation mutante approuvée ; gates `campaign` et `per_gate`, pending + hunt
approuvé ; surface différée ; commandes autonomes.
**Dérives corrigées** : P4 déplacé ; P7 ajouté ; backoff ; champ `llm` après `cost` ; numéros de ligne ;
textes `--llm` ; `settle` pendant l'arrêt ; gates, mutation, MCP explicités.
**Non prouvé** : textes et sorties `runner status`/`campaign status` 19 ; `--reason`, AST I103 et appelants de
chemins (à écrire dans le nouveau fichier de tests) ; docs contre les phrases épinglées ; vrai runner +
vrai enfant ; `ruff` complet. **Décision requise** : aucune pour S4-9c (Q8 reste un défaut révisable) ; la
réponse utilisateur sur l'horloge n'est pas bloquante.

**Débloqués** : S4-9c (core-engineer : `halt`, `halting`, `react`, `engine`, `plan`/`supervisor` ;
tooling-engineer : `cli`, `mcp/server`, docs ; eval-engineer : tests §S4.18.7), après le commit `docs(plan)`
v1.25.6. S4-9b après le PASS de S4-9c.
