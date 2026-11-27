# PLAN.md — `bughunter` (CLI)

> **Statut : v1.7 — P2 + harnais + solver XBOW live livrés (sur main).** Ce document gèle les **interfaces**, les
> **schémas de données** et le **contrat de model card**. Il est la source de vérité ;
> toute dérive d'interface se corrige ICI d'abord (rôle `architect`), puis dans le code.

### Changelog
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

---

## 12. Workflow Agent Team ↔ ROADMAP

| Phase | Livrable | Agents BUILD moteurs | Revue |
|---|---|---|---|
| **P0** Fondations | squelette CLI, `llm/*` + 2 model cards, `scope_guard`+`policy`, `budget`, `tool_protocol`, logger trajectoires, 1 wrapper outil parsé, boucle ReAct minimale contre endpoint local ; tests unitaires scope_guard+budget | core-engineer, tooling-engineer, eval-engineer | reviewer |
| **P1** Verticale IDOR | `AGENTS.md` + `recon/SKILL.md` + `idor/SKILL.md` + agents recon/hunter + ledgers + vues ; IDOR bout-en-bout sur Juice Shop, finding avec evidence | skill-author, core-engineer, tooling-engineer | reviewer |
| **P2** Validator + couverture | Validator indépendant + SSRF/XSS/auth-bypass ; harnais XBOW local + baseline chiffrée | core-engineer, skill-author, eval-engineer | reviewer |
| **P3** Durcissement | compaction mémoire, business-logic, rapport final triable, doc multi-modèles (27B vs MoE), métriques comparées | tous | reviewer |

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
```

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
