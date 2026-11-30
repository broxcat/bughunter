# PLAN.md — `bughunter` (CLI)

> **Statut : v1.12 — P2 + harnais/solver XBOW + verticales idor/cmdi/xss/sqli/csrf + serveur MCP + export
> Training + interrupteur de raisonnement livrés (sur main) ; contrats S1a/S1b (campagne semi-autonome)
> FIGÉS (v1.12, 2026-11-30), implémentation à venir ; S2–S4 restent PROPOSÉS (roadmap).** Ce document gèle les **interfaces**, les
> **schémas de données** et le **contrat de model card**. Il est la source de vérité ;
> toute dérive d'interface se corrige ICI d'abord (rôle `architect`), puis dans le code.

### Changelog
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
    burp/                     # (S3, PROPOSÉ, non figé) client MCP consommateur de Burp — off par défaut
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
    memory/
      __init__.py
      ledger.py               # append-only JSONL (endpoints, hypotheses, findings)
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
  state/<target>/             # (gitignored) scope.json, *.jsonl, journal.md, raw/
                              # (S1b, FIGÉ v1.12) + campaign.jsonl, checkpoints.jsonl, campaign.json,
                              #   .campaign.lock, reports/<campaign_id>-<NN>.{md,json}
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

Ledgers **append-only JSONL** dans `state/<target>/`.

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
**(S2, PROPOSÉ)** `--routing <routing.yaml>` global optionnel (phase → card) ; absent ⇒ `--model`
reste le seul levier, comportement identique.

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
| **S2** Routing phase→card (PROPOSÉ) | `llm/routing.py` + `--routing` ; sans config = identique | core-engineer, eval-engineer | reviewer |
| **S3** Burp consommateur (PROPOSÉ) | S3a import historique lecture seule scope-gardé ; S3b actif derrière flag + gate (option) | tooling-engineer, core-engineer, eval-engineer | reviewer |
| **S4** 24/7 VPS (PROPOSÉ) | kill-switch au guard, plafonds persistés, logs structurés, supervision par codes de sortie | tooling-engineer, core-engineer, eval-engineer | reviewer |

Fin de phase : `reviewer` valide → commit(s) conventionnel(s), un par unité cohérente.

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
16. **`before_hunt` forcé si `--enable-mutation`** — aucune requête mutante sans décision humaine
    sur le lot.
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
29. **`--gates none` autorisé seulement sans `--enable-mutation`** (refus exit 2 sinon) ; toute
    config avec mutation garde au moins `before_hunt` (défaut adopté).
30. **MCP `campaign_status` différé** (roadmap, hors S1) ; **routing = S2 plus tard, Burp = S3 plus
    tard** (décision utilisateur).
31. **Git : commits directs sur `main`** (décision utilisateur), un commit conventionnel par unité
    S1a-1…S1b-3, chacun vert seul (`./scripts/check.sh`), jamais de force-push ; l'utilisateur
    commite. **Pas de paragraphe « Feedback » dans `AGENTS.md`** : il modifierait tous les prompts
    existants (et le rendu des exports Training) ; la consigne voyage dans chaque entrée de feedback
    (`hint:`), absente quand il n'y a pas de feedback.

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

## Roadmap semi-autonome par phases (v1.11 ; S1 FIGÉ v1.12, S2–S4 PROPOSÉS)

Ordre : **S1a → S1b** (incrément courant, FIGÉ v1.12), puis plus tard **S2 → S3a → S4** (S3b
optionnel). **Commits directs sur `main`**, un commit conventionnel par unité (S1a-1 … S1b-3),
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
- **Critères reviewer (communs)** : invariants **I1–I18** (§S1.13) mutation-testés, chacun dans
  l'unité qui introduit le code concerné ; borne de convergence vérifiée par un provider
  adversarial ; aucun changement de schéma §7 ; aucun nouvel outil ni payload ; aucune commande
  `submit` ; golden S1a toujours vert (aucune requête provider des commandes existantes ne change).
- **Unités de commit** (frontières strictes ; une unité ne modifie pas les fichiers d'une unité
  déjà revue sauf correctif signalé au reviewer) :
  - **S1b-1** `feat(campaign): work-queue model, pure transitions, feedback, scope admission, store`
    — `campaign/{__init__,model,transitions,feedback,admission,store}.py` ; tests
    `test_campaign_{transitions,feedback,admission,store}.py`. Aucun appel LLM, aucun I/O hors
    `store.py`. Invariants : I1, I2, I7, I8, I10, I14, I15. Agents : core-engineer (model,
    transitions, feedback, store), tooling-engineer (admission, verrou), eval-engineer.
  - **S1b-2** `feat(campaign): deterministic engine, human checkpoints, local report` —
    `campaign/{engine,checkpoints,report}.py` ; tests `test_campaign_{engine,checkpoints,report}.py`
    sur `CampaignEnv` injecté. Pas encore de CLI. Invariants : I3, I4, I5, I6, I9, I13 (rapport),
    I16, I17. Agents : core-engineer, eval-engineer.
  - **S1b-3** `feat(cli): campaign subcommands + hermetic end-to-end test` — câblage `cli.py`
    (sous-parseur `campaign`, réutilise `_build_deps` et l'assemblage recon de `cmd_recon`),
    `tests/test_cli_campaign.py` (e2e hermétique : recon FakeRunner → checkpoints `after_recon` →
    `before_hunt` → `before_report` → rapport, via `main([...])`), README + annexe SHAKEDOWN.
    Invariants : I11, I13 (parseur), I18, codes de sortie. Agents : tooling-engineer, eval-engineer.
- **Hors périmètre** : routing (S2), Burp (S3), daemon/24/7 (S4), exposition MCP (dont
  `campaign_status`, différé), création
  automatique de points d'injection, nouvelles familles, auto-soumission (**jamais**).

### S2 — Routing phase → model card (contrat esquissé, NON figé)
```python
# llm/routing.py
# Phase : défini en S1 dans campaign/model.py ; S2 le DÉPLACE ici et campaign/model.py le ré-exporte
# (aucune dépendance llm/ -> campaign/). recon/report : non-LLM, ignorés (note).
@dataclass(frozen=True)
class PhaseRouting:
    default: Path | None                 # sinon la card --model
    phases: Mapping[Phase, Path]         # ex. {"surface": moe-a3b.yaml, "hunt": 27b.yaml, "validate": 27b.yaml}
def load_phase_routing(path: str | Path) -> PhaseRouting: ...        # phase inconnue / card invalide ⇒ lève AU CHARGEMENT
def build_phase_deps(routing: PhaseRouting | None, default_card: ModelCard, *,
                     make_deps: Callable[[ModelCard], RuntimeDeps]) -> Callable[[Phase], RuntimeDeps]: ...
```
- `routing is None` ⇒ `make_deps` appelé **une fois**, chaque phase reçoit **le même objet** ⇒
  requêtes octet pour octet identiques (test : capture des requêtes avec/sans le module chargé).
- Une `RuntimeDeps` (provider, counter, budget, template, logger taggé `model_id`) par card
  distincte ; **guard, memory, ctx.raw_dir partagés (identité d'objet vérifiée)** ;
  `Hypothesis.model_id` = card hunt, `ValidatorVerdict.model_id` = card validate (déjà le cas via
  `deps.card.id`).
- Flag global `--routing` (campaign + surface/hunt/validate) ; `status` affiche la résolution.
- **Agents** : core-engineer, eval-engineer. **Hors périmètre** : MCP runtime (mono-card), routing
  dynamique par difficulté, bascule automatique entre modèles en cas d'échec.

### S3 — Burp comme source MCP consommée (contrat esquissé, NON figé)
- **S3a (lecture seule)** : `burp/client.py` (client MCP stdio vers le serveur MCP de Burp ;
  transport à confirmer — un client SSE localhost serait un client, pas un serveur, donc compatible
  avec la règle n°1) ; `import_history(client, guard, memory, *, limit) -> ImportReport(imported,
  dropped)` : chaque URL ⇒ `parse_http_url` ⇒ `guard.covers_url` ; hors scope ⇒ jamais persisté,
  compté (et `dropped` si en campagne) ; brut requête/réponse ⇒ `write_raw` uniquement ; aucun
  header sensible (Cookie/Authorization/…) dans un ledger ou un contexte ; `Endpoint(source="burp")`.
  Off par défaut (`bughunter burp import <t>` ou `campaign run --burp-history`).
- **S3b (option, gate propre)** : envoi repeater via Burp = MUTANT au sens policy ⇒
  `--enable-burp-active` + `before_hunt` forcé + `guard.check_url(url, category, mutating=…)`
  **consommant** AVANT chaque appel Burp (Burp émet hors de notre `HttpClient`, donc le guard doit
  être appelé explicitement). **Scanner : hors périmètre S3** (volume hors de notre rate-limit).
- **Critères reviewer** : item Burp hors scope jamais persisté (mutation-test) ; canaris de secrets
  absents des ledgers/contextes ; aucun client créé sans flag ; package distinct de `mcp/server.py`.
- **Agents** : tooling-engineer, core-engineer, eval-engineer (faux serveur MCP Burp en mémoire).
  **Hors périmètre** : serveur HTTP, scanner actif, Collaborator (exigerait l'allowlist axe 2).

### S4 — Exécution continue VPS (contrat esquissé, NON figé)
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
> Rien n'est encore implémenté. Noms, signatures, schémas, table de transitions, CLI et codes de
> sortie ci-dessous sont le contrat : toute dérive se corrige ICI d'abord (rôle `architect`, nouvelle
> version du PLAN), puis dans le code. Ordre d'implémentation : S1a-1 → S1a-2 → S1a-3 → S1b-1 →
> S1b-2 → S1b-3 (cf. roadmap).

### S1.1 Non-négociables encodés
- Scope en code AVANT chaque requête : admission (`covers_url`/`check_host`) à l'entrée de la file,
  re-check au `resume` et avant chaque dispatch, puis `check_url` complet du `HttpClient` à l'egress
  (inchangé). **Aucun chemin** ne crée un item sans passer par `campaign/admission.py`.
- L'agent propose, l'humain décide : `approved_by` requis pour toute recon/chasse ; `needs_human`
  ne se quitte que par commande humaine ; `before_hunt` forcé avec mutation.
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
    key: str                         # "<family>:<METHOD>:<path>:<param>" — clé de dédoublonnage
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

@dataclass(frozen=True)
class Transition:
    src: Status | None               # None = création
    dst: Status
    event: str                       # Event, ou "CREATED" / "IMPORTED"
    reason: str                      # = event, ou EXHAUSTED_{NEGATIVE,DISPUTED,UNPROBED,RECON}, SCOPE_REVOKED, CONFIG_REMOVED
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
    source: str = ""                 # scope | recon | config | import
    feedback: tuple[str, ...] = ()   # ≤ FEEDBACK_MAX_ENTRIES, chacune ≤ FEEDBACK_MAX_CHARS, scrubbées
    last: Transition | None = None   # l'historique complet = les lignes successives du JSONL
    def to_record(self) -> dict[str, Any]: ...           # {"type": "work_item", …}
    @classmethod
    def from_record(cls, record: dict[str, Any]) -> WorkItem: ...   # valide kind/status (ASSET_/ENDPOINT_STATUSES)

@dataclass(frozen=True)
class DroppedCandidate:
    id: str                          # "dr_…"
    ts: str
    campaign_id: str
    candidate: str                   # safe_observation_url(...) puis plafonné à 200
    source: str                      # recon | (S3) burp
    reason: Literal["OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "CAP_ITEMS"]
    detail: str = ""

@dataclass(frozen=True)
class Checkpoint:
    id: str                          # "ck_…"
    ts: str
    campaign_id: str
    gate: Gate
    state: Literal["pending", "decided"]
    item_ids: tuple[str, ...]        # ordre FIGÉ : sélecteurs "#1".."#n" de la CLI
    approved_ids: tuple[str, ...] = ()
    rejected_ids: tuple[str, ...] = ()
    note: str = ""
    decided_ts: str | None = None

@dataclass(frozen=True)
class CampaignConfig:
    gates: frozenset[Gate] = frozenset({"after_recon", "before_hunt", "before_report"})  # DEFAULT_GATES (v1.12)
    max_attempts: int = 2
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
def validate_config(config: CampaignConfig) -> None: ...   # ValueError : mutation sans before_hunt, bornes ≤ 0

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
```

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
`run|resume|approve|reject|requeue|discard` (contenu : pid + ts, diagnostic seulement).

```python
# campaign/store.py
class CampaignLocked(RuntimeError): ...
class CampaignStore:
    def __init__(self, target_dir: Path, *, clock: Callable[[], float] = time.time) -> None: ...
    campaign_path: Path; checkpoints_path: Path; meta_path: Path; lock_path: Path
    def lock(self) -> AbstractContextManager[None]: ...   # lève CampaignLocked si tenu ; plateforme sans fcntl => RuntimeError
    @property
    def locked(self) -> bool: ...
    def new_id(self, prefix: str) -> str: ...
    def load_meta(self) -> CampaignMeta | None: ...
    def save_meta(self, meta: CampaignMeta) -> None: ...  # atomique
    def put(self, item: WorkItem, *, create: bool = False) -> WorkItem: ...
        # append (tamponne ts). create=True : id ET key inconnus exigés — SEUL admission.py le passe ;
        # create=False : id connu exigé (mise à jour issue de transition()/with_approval()), sinon KeyError
    def items(self, campaign_id: str) -> list[WorkItem]: ...        # fold last-wins, ordre id
    def put_dropped(self, rec: DroppedCandidate) -> None: ...
    def dropped(self, campaign_id: str) -> list[DroppedCandidate]: ...
    def put_checkpoint(self, ck: Checkpoint) -> Checkpoint: ...
    def checkpoints(self, campaign_id: str) -> list[Checkpoint]: ...
    def pending_checkpoint(self, campaign_id: str) -> Checkpoint | None: ...
```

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
def with_approval(item: WorkItem, approver: str) -> WorkItem: ...
    # seulement to_recon|to_hunt avec approved_by None ; sinon IllegalTransition. Ne change pas le statut.
def initial_lead_status(*, tested: bool, last_finding: Finding | None,
                        retest: bool) -> tuple[Status, str | None, str] | None: ...
    # (status, finding_id, "CREATED"|"IMPORTED") ou None (non admis) :
    # non testé => to_hunt ; testé + dernier finding draft => to_validate ;
    # testé + validated & independent => confirmed (IMPORTED) ; testé sinon => None (to_hunt si retest)
```

| # | De | Événement | Acteur | Vers (épuisé ⇒) | attempts | Garde (sinon `IllegalTransition`) |
|---|---|---|---|---|---|---|
| 1 | to_recon | RECON_DONE | engine | done | = | `approved_by` non nul |
| 2 | to_recon | RECON_FAILED | engine | to_recon (⇒ needs_human, `EXHAUSTED_RECON`) | +1 | `approved_by` non nul |
| 3 | to_hunt | HUNT_POSITIVE | engine | to_validate | = | `approved_by` non nul ; `finding` fourni, `status=="draft"`, `evidence.captured`, refs non vides ; `finding_id := finding.id` ; feedback inchangé |
| 4 | to_hunt | HUNT_NEGATIVE | engine | to_hunt + feedback (⇒ discarded, `EXHAUSTED_NEGATIVE`) | +1 | `approved_by` non nul ; `feedback` fourni |
| 5 | to_hunt | HUNT_UNPROBED | engine | to_hunt + feedback (⇒ needs_human, `EXHAUSTED_UNPROBED`) | +1 | `approved_by` non nul ; `feedback` fourni |
| 6 | to_validate | VALIDATE_CONFIRMED | engine | confirmed | = | `finding.id == item.finding_id`, `status=="validated"`, `validator.verdict=="CONFIRMED"`, `validator.independent`, `validator.evidence_ref` non vide |
| 7 | to_validate | VALIDATE_REJECTED | engine | to_hunt + feedback, `finding_id := None` (⇒ needs_human, `EXHAUSTED_DISPUTED`) | +1 | `finding.id == item.finding_id`, `status=="retracted"` ; `feedback` fourni |
| 8 | to_validate | VALIDATE_UNPROBED | engine | to_validate (⇒ needs_human, `EXHAUSTED_UNPROBED`) | +1 | finding toujours `draft` |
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
  et `max_iterations` borne tout, même avec `max_attempts` arbitraire. Remise à zéro de `attempts`
  : uniquement `HUMAN_REQUEUE`.

### S1.7 Feedback (`campaign/feedback.py`)
```python
def derive_feedback(event: Event, digest: FactsDigest, *, attempt: int) -> str: ...
    # "a{attempt} {EVENT} {family}: k=v k=v; hint: <phrase FIXE (event, family)>"
    # k=v issus de digest.fields UNIQUEMENT ; puis redact_observation_text ; puis plafond FEEDBACK_MAX_CHARS
def push_feedback(existing: tuple[str, ...], entry: str) -> tuple[str, ...]: ...   # garde les FEEDBACK_MAX_ENTRIES derniers
```
- Phrases fixes (anglais, comme les prompts) : `HUNT_NEGATIVE` « previous attempt was negative with
  these facts; change ONE thing (identity order, variant, parameter form) instead of repeating the
  same call » ; `VALIDATE_REJECTED` « an independent re-test did NOT reproduce the signal;
  reformulate the hypothesis, do not re-send the identical request » ; `*_UNPROBED` « no request
  was sent (scope/rate-limit/error); make exactly one in-scope probe call ».
- Le verdict du validator entre dans le feedback **seulement** comme `digest` de SES facts (le
  hunter peut connaître le résultat du re-test ; l'inverse est interdit). Jamais de texte libre du
  validator ni du hunter.
- Injection : `Vertical.hunt(deps, lead, item.feedback)` ⇒ `state_slice["feedback"]` du HUNTER.
  Le moteur ne passe jamais `item.feedback` à `Vertical.validate` (signature sans paramètre).

### S1.8 Admission (`campaign/admission.py`) — seule porte d'entrée
```python
@dataclass(frozen=True)
class Admission:
    admitted: bool
    item: WorkItem | None            # nouveau, ou existant si DUPLICATE
    dropped: DroppedCandidate | None
    reason: Literal["ALLOW", "DUPLICATE", "OUT_OF_SCOPE", "EXCLUDED", "BAD_URL", "CAP_ITEMS"]

def admit_asset(store: CampaignStore, guard: ScopeGuard, meta: CampaignMeta, candidate: str, *,
                source: Literal["scope", "recon"], approved_by: str | None) -> Admission: ...
def admit_lead(store: CampaignStore, guard: ScopeGuard, meta: CampaignMeta, lead: Lead, *,
               status: Status, finding_id: str | None, approved_by: str | None,
               source: Literal["config", "import"]) -> Admission: ...
def in_scope(guard: ScopeGuard, item: WorkItem, lead: Lead | None) -> bool: ...
```
- `source="scope"` : `candidate` doit être ∈ `{a.normalized for a in guard.assets}` (sinon refus).
- `source="recon"` : URL http(s) ⇒ origine `scheme://host[:port]/` ⇒ `guard.covers_url(origine)` ;
  hôte nu ⇒ `guard.check_host(host).allow` (ni l'un ni l'autre ne consomme le rate-limit). Refus ⇒
  `DroppedCandidate` (raison du guard : OUT_OF_SCOPE / EXCLUDED / BAD_URL), **jamais** de WorkItem.
  Candidats : hôtes des endpoints persistés par la recon de l'actif, moins `ReconReport.hosts` (déjà
  reconnus dans le même run), moins les `key` d'actifs connus. Un asset URL path-restreint n'est
  jamais élargi (son origine n'est pas couverte ⇒ pas de candidat).
- Lead : **toutes** `lead.targets` doivent être `covers_url` (même logique que `mcp/gate.py`).
- Dédoublonnage par `key` (item existant renvoyé, `DUPLICATE`) ; nombre d'items ≥ `max_items` ⇒
  `CAP_ITEMS` + dropped.
- `in_scope` = même test, rejoué au `resume` (⇒ `WITHDRAWN/SCOPE_REVOKED` si échec) et avant
  chaque dispatch (⇒ idem, aucune requête).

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
   `EXIT_CHECKPOINT`, aucun travail.
1. **Réconciliation** (crash-safe, idempotente) avec les ledgers : `to_hunt` dont un draft
   capturé plus récent existe pour (endpoint, famille) ⇒ `HUNT_POSITIVE` ; `to_validate` dont le
   finding est déjà `validated`/`retracted` ⇒ `VALIDATE_CONFIRMED`/`VALIDATE_REJECTED`.
2. **Re-check scope/config** des items non terminaux hors `needs_human` ⇒ `WITHDRAWN`.
3. **Amorçage** (campagne vide) : chaque actif de `scope.json` ⇒ `admit_asset(source="scope",
   approved_by="scope")` ; `skip_recon` ⇒ pas d'asset, leads directement.
4. **Boucle** : (a) `meta.iterations >= max_iterations` ⇒ `capped`, `EXIT_CAP`. (b) Quand plus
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
     persisté, `EXIT_INTERRUPTED`.

### S1.10 Checkpoints HITL (`campaign/checkpoints.py`)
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
item `confirmed` ET finding `validated` + `independent` (sinon exclu + avertissement). Aucune
requête réseau.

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
bughunter campaign report  <target>          # ré-écrit le dernier rapport approuvé ; jamais d'envoi
```
- `run` avec une campagne non terminée (`state` ≠ done/abandoned) sans `--new` ⇒ exit 2 ; `--new`
  la passe `abandoned` (items conservés pour audit).
- `--gates` absent ⇒ `DEFAULT_GATES` = `after_recon,before_hunt,before_report` (l'aide CLI affiche
  ce défaut) ; une liste explicite REMPLACE le défaut (gate inconnu ⇒ exit 2).
- `run`/`resume` exigent `--model` et `scope.json` ; assemblent `RuntimeDeps` via `cli._build_deps`
  (assemblage identique à `hunt`) et le callable recon comme `cmd_recon`. `--gates none` refusé
  avec `--enable-mutation` ; `--gates` sans `before_hunt` avec mutation ⇒ exit 2.
- `resume` relit la config gelée ; tout flag de config différent ⇒ exit 2 ; `--extend N` ajoute N
  à `max_iterations` (seule modification admise, décision humaine).
- `status`/`review` : sans modèle, sans réseau, sans verrou. Aucun sous-verbe `submit`/`send`.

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

### S1.13 Invariants — chacun mutation-testé par le reviewer (relâcher le code ⇒ le test tombe)
Unité de rattachement : I12 → S1a-1 (golden IDOR) + S1a-2 (tests d'entrée per-item) ; I1, I2, I7, I8, I10, I14, I15 → S1b-1 ; I3–I6, I9, I13
(rapport), I16, I17 → S1b-2 ; I11, I13 (parseur), I18 → S1b-3.

- **I1** Actif découvert hors scope ⇒ jamais de WorkItem, un `dropped` tracé (retirer `covers_url`
  / `check_host` de `admit_asset` ⇒ test rouge).
- **I2** Lead dont une `target` n'est pas couverte ⇒ refusé ; scope rétréci entre deux runs ⇒
  `WITHDRAWN/SCOPE_REVOKED` au `resume`, zéro requête vers lui.
- **I3** Contexte validator exempt de feedback et de raisonnement hunter : feedback sentinelle
  `"FEEDBACK_SENTINEL_…"` + `thought` sentinelle du hunter ⇒ absents de TOUTES les requêtes provider
  de la phase validate (injecter le feedback dans le claim ⇒ test rouge).
- **I4** Cap `attempts` : provider adversarial (hunter toujours positif capturé, validator toujours
  REJECTED) ⇒ `needs_human` après exactement `max_attempts` rejets, ≤ `2·max_attempts` itérations ;
  négatifs cohérents ⇒ `discarded` (`EXHAUSTED_NEGATIVE`).
- **I5** `max_iterations` arrête (`EXIT_CAP`) même avec `max_attempts=10**6`.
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
  csrf jamais câblé sans flag ; mutation sans `before_hunt` ⇒ exit 2 ; le feedback ne modifie
  aucun flag de la slice.
- **I12** Équivalence S1a : golden IDOR (chemins positif/négatif/non sondé) — requêtes provider
  + appends ledgers identiques avant/après ; cmdi/xss/sqli/csrf couverts par leurs tests EXISTANTS
  verts et inchangés. S1a-2 ajoute : slice sans `feedback` par défaut (`hunt_idor_one`, helper
  partagé) et `ValueError` sqli second-ordre non activé (`hunt_sqli_one`).
- **I13** Rapport : écrit uniquement sous `state/<t>/reports/`, seulement les `confirmed`
  approuvés au `before_report` ; le parseur n'a aucun sous-verbe `submit`/`send` ; aucun réseau.
- **I14** Feedback sûr : facts contenant un canari (`Bearer eyJ…`, corps HTML, `diff`) ⇒ absent du
  feedback (whitelist + regex de valeur) ; longueur ≤ `FEEDBACK_MAX_CHARS`, ≤ 4 entrées.
- **I15** Une seule porte : `put(create=False)` d'un id inconnu ⇒ `KeyError` ; test d'architecture
  (AST) : `admission.py` est le SEUL module qui passe `create=True`.
- **I16** Avant chaque dispatch hunt/validate, `in_scope` est appelé (guard espion) ; guard
  différent dans `deps_for(p)` ⇒ `RuntimeError` au démarrage.
- **I17** Gate `after_recon` : un actif découvert IN-scope n'est pas reconnu sans approbation —
  `FakeRunner` de recon : zéro invocation pour lui, checkpoint `after_recon` ouvert,
  `EXIT_CHECKPOINT` ; après `reject`, il est `discarded` et jamais reconnu ; sans actif découvert,
  aucun checkpoint `after_recon` n'est ouvert.
- **I18** Défauts : `CampaignConfig().gates == DEFAULT_GATES == {after_recon, before_hunt,
  before_report}` et `campaign run` sans `--gates` les applique (lu dans `campaign.json`) ;
  `--gates none --enable-mutation` ⇒ exit 2 ; `--gates none` sans mutation ⇒ accepté.

### S1.14 Plan de tests (nouveaux fichiers ; les 512 existants inchangés)
cmdi/xss/sqli/csrf : aucune nouvelle fixture en S1a — leurs tests existants font foi. Toute fixture
supplémentaire future suit la règle « un fichier par famille » (roadmap).
| Fichier | Unité | Couvre |
|---|---|---|
| `tests/test_pipeline_item_equivalence.py` | S1a-1 | I12 : golden **IDOR seul** enregistré sur main avant refacto (hunt→validate, chemins positif / négatif / non sondé : requêtes provider + appends ledgers) ; absence de clé `feedback` dans la slice des requêtes IDOR enregistrées |
| `tests/test_pipeline_item_entry.py` | S1a-2 | slice sans `feedback` par défaut via `hunt_idor_one` (clé présente si feedback non vide, helper partagé) ; `ValueError` de `hunt_sqli_one` (setter sans `enable_second_order`, avant toute requête) |
| `tests/test_verticals.py` | S1a-3 | `build_verticals` = règles CLI actuelles (csrf/second-ordre gatés) ; `Lead.key`/`targets` ; alias `cli._*_config` intacts |
| `tests/test_campaign_transitions.py` | S1b-1 | table complète (chaque ligne légale + toutes les illégales générées), épuisement, I7, I8, `initial_lead_status`, pureté (pas d'I/O) |
| `tests/test_campaign_store.py` | S1b-1 | fold last-wins, round-trip records, `campaign.json` atomique, `compact_ledger` sur `campaign.jsonl` préserve l'état, I10 |
| `tests/test_campaign_admission.py` | S1b-1 | I1, I2, dédoublonnage, `CAP_ITEMS`, asset URL path-restreint non élargi, I15 |
| `tests/test_campaign_feedback.py` | S1b-1 | dérivation déterministe (golden), I14 |
| `tests/test_campaign_engine.py` | S1b-2 | bout-en-bout sur `CampaignEnv` injecté (FakeRunner recon, provider scripté, `MockTransport`) : chaîne complète idor+cmdi, I3, I4, I5, I6, I16, I17, parcours par défaut à trois gates, réconciliation après crash simulé, surface en échec non fatale, I9 (fixture anti-socket) |
| `tests/test_campaign_checkpoints.py` | S1b-2 | `decide` (`--all/--only/--reject`, `#n`), checkpoint non pending, `requeue` hors scope refusé, `render_review` scrubbé |
| `tests/test_campaign_report.py` | S1b-2 | golden md/json, exclusion des non validés, bandeau, I13 |
| `tests/test_cli_campaign.py` | S1b-3 | e2e hermétique via `main([...])` (recon FakeRunner → `after_recon` → `before_hunt` → `before_report` → rapport), codes de sortie 0/2/10/11/12/13, I11, I18, `status`/`review` sans modèle, pas de `submit` |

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
   item** avec `--all|--only|--reject` explicite ; `--gates none` seulement sans mutation
   *(défauts adoptés, hyp. 28–29)*.
5. **Bornes** → `max_attempts=2`, `max_iterations=200`, `max_items=500` ; négatif propre re-chassé
   **une** fois *(défauts adoptés, hyp. 27)*.
6. **Git** → **commits directs sur `main`**, un commit conventionnel par unité cohérente, jamais de
   force-push ; l'utilisateur commite. *(décision utilisateur)*
7. **MCP `campaign_status`** → **différé** (roadmap, hors S1) *(défaut adopté, hyp. 30)*.
