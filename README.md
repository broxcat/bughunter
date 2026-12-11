# bughunter

CLI assistant for **authorized** web vulnerability research (bug-bounty, YesWeHack
style). Hunting is performed by RUNTIME agents (Recon / Surface / Hunter / Validator)
running on a **cloud LLM** reached through the **native Anthropic API** (Claude Opus /
Sonnet / Haiku — one key, with prompt caching and exact token counting). No web UI, no
server, no server database — CLI + JSONL/MD/YAML files only.

> ⚠️ **Authorized testing only.** Test exclusively targets you have explicit written
> permission to test (your own systems, or an in-scope bug-bounty program). Scope is
> enforced **in code** by a mandatory `scope_guard`; the LLM cannot structurally leave
> scope. You are responsible for staying within your authorization and rate limits.

## Get Started

### 1. Install

```bash
# Install the `bughunter` command for your user, from this checkout:
# `uv tool install --editable .` (else `pipx install .`). Re-running is harmless.
./scripts/install.sh          # --link: also ${PREFIX:-/usr/local}/bin/bughunter (never sudo)
```

### 2. Configure a provider

`bughunter setup` configures the LLM the CLI uses. Run with no option in a terminal, it asks
the questions (provider, card, endpoint, key) and writes nothing before your final `Write?`.
Without a terminal and without `--provider` (scripts), it only creates `config.toml` when
absent, as before. The options below do the same without prompts; no option ever carries a
key — a key is typed at a hidden prompt or read from stdin with `--key-stdin`.

```bash
# In a terminal: the interactive configurator.
bughunter setup

# Anthropic API (shipped Claude cards; --card-name picks one, default: claude-sonnet).
# Key read from a file or a pipe, never from argv:
bughunter setup --provider anthropic --key-stdin < ./anthropic.key
# ...or keep the key in the environment only (nothing stored):
bughunter setup --provider anthropic
export ANTHROPIC_API_KEY=...

# A free local OpenAI-compatible endpoint (no key). --endpoint is the base URL, the part
# before /chat/completions; <model-tag> is the model id your server expects:
bughunter setup --provider openai-compatible --endpoint http://127.0.0.1:11434/v1 --model-id <model-tag> --card-name local

# A hosted OpenAI-compatible endpoint that needs a key (https; plain http only to loopback):
bughunter setup --provider openai-compatible --endpoint https://llm.example.com/v1 --model-id <model-tag> --card-name hosted --api-key-env LLM_API_KEY --key-stdin < ./llm.key
```

It writes only under `~/.config/bughunter/` (folder `0700`): `config.toml` (`0600`; its
top-level `model` line selects the card, nothing else in it changes),
`credentials.env` (`0600`; only when a key is given) and, for an OpenAI-compatible endpoint,
`~/.config/bughunter/models/<card-name>.yaml` (`0600`). Keys: the shell environment wins
over `./.env`, which wins over `credentials.env`; `config.toml` never holds a key. Re-running
with the same answers writes nothing (`unchanged`); a different card under the same name
needs `--force`. `setup` sends no request.

### 3. Check

```bash
bughunter doctor    # cards, config file, recon tools
bughunter status    # what will run: every card name and its origin, recon tools present
```

### 4. Hunt from the CLI

Work from any folder: each target gets `./bughunter_<target>/` in the current folder.

```bash
bughunter recon target.com        # deterministic, no LLM; derives scope.json if absent
bughunter notebook target.com     # offline: ranked hunt.md + findings/ drafts
bughunter hunt target.com         # the ReAct loop, on the configured card
bughunter validate target.com     # independent re-test of draft findings (test accounts)
bughunter report target.com       # findings sorted by severity
bughunter user-agent target.com   # the User-Agent this workspace sends
```

### 5. Drive it from Claude Code

The Claude Code plugin ([`packaging/claude/bughunter-plugin/`](packaging/claude/bughunter-plugin/))
drives the same engine with no API key and no card: Claude Code is the brain (OAuth), the
bughunter MCP server is model-free. Set the plugin's `target` option (`userConfig.target`)
to `target.com`, then launch `claude` in the working folder that holds
`bughunter_target.com/` (run `bughunter recon target.com` there once: the server needs its
`scope.json`):

```bash
claude --plugin-dir /path/to/bughunter/packaging/claude/bughunter-plugin   # this session only
```

Then follow the pipeline: `/scope target.com` → `/recon` → `/notebook` → `/hunt` →
`/validate` → `/report`. IDOR is the only vertical exposed, mutation is OFF, nothing is ever
submitted. Other install options: [`packaging/claude/README.md`](packaging/claude/README.md).

### 6. The workspace

```
bughunter_target.com/
├── scope.json           # the authorized scope: derived by recon if absent, edited by you
├── scope.md             # generated read-only view of scope.json
├── endpoints.jsonl      # endpoint ledger (recon)
├── assets.json          # assets and technologies (recon)
├── recon.md             # recon view (recon)
├── hunt.md              # ranked hunt checklist (notebook, offline)
├── findings/            # one draft per finding (notebook)
├── findings.jsonl       # findings ledger (hunt, validate; read by report)
├── raw/                 # raw evidence, cited by ref
└── trajectories.jsonl   # agent trajectories (hunt, validate)
```

- **Editable install.** The uv install runs THIS checkout: `git pull` updates it, moving or
  deleting the folder breaks it. A pipx install is a copy (`pipx install --force .` to update).
  If `bughunter` is not found afterwards, add `$(uv tool dir --bin)` (usually `~/.local/bin`)
  to `PATH`, or run `pipx ensurepath`.
- **Cards by name.** `--model claude-opus`, `--routing example`, `--model-hunt claude-haiku`
  are names; a value with a `/` or ending in `.yaml` is a path, taken as typed. A name is
  looked up in, first match wins: `--models-dir DIR` > `~/.config/bughunter/models/` > the
  checkout's `models/` (editable install) > the cards embedded in the package. The current
  folder is never searched (write `./card.yaml`). Aliases and routing tiers stay relative to
  their own folder: a routing in `~/.config/bughunter/models/routing/` targets the cards of
  `~/.config/bughunter/models/`. `bughunter status` lists every name and its origin.
- **Precedence.** flag > environment (`./.env` included) > `config.toml` (`model`, `routing`,
  `rps`) > built-in default. API keys: the shell environment > `./.env` > `credentials.env`
  (both files only fill variables that are unset). The User-Agent is the exception, resolved
  per workspace: `scope.json` `user_agent` > `config.toml` `user_agent` >
  `BUGHUNTER_USER_AGENT` > built-in default (see *Rules of engagement*). Any card flag
  ignores BOTH `model` and `routing` of the file; `mcp serve`, `bench`, `export-dataset`
  never read them. The config folder is
  `$XDG_CONFIG_HOME/bughunter/` (default `~/.config/bughunter/`); a `skills/` there with its
  own `_manifest.json` replaces the embedded skills as a whole.
- **Campaigns** freeze card `id`s, not paths: `campaign resume --model <name>` re-resolves the
  name and is accepted while the `id` is unchanged (a package update that changes it needs
  `--reroute`). `campaign_cards.jsonl` keeps the resolved absolute path, which a wheel install
  may move on a Python upgrade.

### Development checkout

`uv` manages Python 3.12 + dependencies.

```bash
# uv is a standalone binary; it may live in ~/.local/bin, which is not on PATH by default
export PATH="$HOME/.local/bin:$PATH"

uv sync                 # create the venv + install deps
uv run bughunter --help
uv run bughunter status # what will run: model cards + which recon tools are present
```

### External recon tools (optional — skipped if absent)

`bughunter recon` can drive the standard ProjectDiscovery / recon toolchain. All are
**optional**: any tool that is not installed is *gracefully skipped* with a logged note,
and `bughunter status` shows you which are present before you run.

Install [Go](https://go.dev/dl/) first, then:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0  # subdomains
go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0             # live hosts
go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0            # crawl
go install github.com/lc/gau/v2/cmd/gau@v2.2.4                             # historical URLs
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1        # light signals
go install github.com/ffuf/ffuf/v2@v2.3.0                                  # path fuzzing
export PATH="$PATH:$(go env GOPATH)/bin"
sudo apt-get install -y --no-install-recommends nmap                       # TCP port scan
```

The seven tools `bughunter status` / `doctor` list: subfinder, httpx, katana, gau, nuclei,
nmap, ffuf. nmap = `apt-get install nmap` — the distribution package, NOT pinned (it follows
the distribution's security updates; bughunter only depends on its `-oX` XML format).
ffuf = `go install`, pinned like the five others.
bughunter drives nmap as a TCP connect scan
(`-n -Pn -sT --noninteractive`, never `-sV` nor NSE scripts, so no application request leaves
without our User-Agent) over in-scope IPv4 literals only, and ffuf as a path fuzz under ONE
in-scope URL (`-u <url>/FUZZ`, our User-Agent and identification headers on every request),
each `<url>/<word>` checked by the scope guard BEFORE launch and every hit re-filtered after.
The nmap and ffuf wrappers are not yet called by the `bughunter recon` pipeline.

nuclei never fetches anything for itself: bughunter passes `-duc -ni -ept whois` (no update
check, no template download, no OAST/interactsh, no third-party RDAP) and the pinned templates
dir with `-ud` — `/opt/nuclei-templates` (installed by `scripts/install-recon-tools.sh`), or
the absolute path in `NUCLEI_TEMPLATES_DIR`. It runs with its own minimal environment and a
private, throwaway HOME (no user `config.yaml`, no PDCP credentials or proxy variables),
holding a copy of the checkout's `.nuclei-ignore`. It still resolves the in-scope names via
its default public DNS resolvers. If the dir or its `.nuclei-ignore` is missing, the nuclei
step is skipped, never launched.

Every tool (subfinder, httpx, katana, gau, nuclei, nmap, ffuf) is isolated the same way: its whole
environment is an allowlist (`PATH`, `LANG`, `LC_*`, `TZ`, `SSL_CERT_FILE`, `SSL_CERT_DIR`)
plus `HOME` / `XDG_CONFIG_HOME` / `XDG_CACHE_HOME` / `TMPDIR` in a fresh private temp dir that
is also its working directory and is removed after the run (with the tools' own temp files);
stdin is `/dev/null` unless bughunter
feeds the target list. So no `~/.config/<tool>/config.yaml`, `~/.gau.toml`, `~/.pdcp`,
`~/.ffufrc`, `~/.nmap`, `NMAPDIR`,
proxy variable or `<SOURCE>_API_KEY` from your shell ever reaches a tool, and the targets
are only the ones bughunter puts on argv/stdin. subfinder, httpx and katana always get
`-duc` (no version check to `api.pdtm.sh`); katana also `-fs fqdn -dr` (crawl the exact
in-scope host, never follow a redirect — a root that only redirects yields no crawled URLs).
Network per tool: subfinder sends the in-scope apex to its passive third-party sources; httpx
probes the in-scope hosts; katana crawls the in-scope URL; gau queries wayback, commoncrawl,
otx and urlscan (no config, no API key); nmap only opens TCP connections to the in-scope
IPv4 addresses (`-n`: no DNS at all); ffuf requests `<url>/<word>` for the checked words, plus
its calibration: 2 fixed bughunter strings (`-acc`), checked by the guard like every word —
never ffuf's built-in strategies (`-ac`); a base URL with a `.`/`..` segment or an escape
(`%2e`, `%2f`, `%5c`, `\`) is refused; httpx, katana and nuclei resolve names through
public DNS resolvers (1.1.1.1, 8.8.8.8…) as well as the system's. Every result is
re-filtered through the scope guard.

subfinder API keys are optional: put them in `/etc/bughunter/subfinder-providers.yaml` (or
the absolute path in `BUGHUNTER_SUBFINDER_PROVIDERS`), subfinder's `provider-config.yaml`
format (`shodan: [key]`), owned by root or you, not group/other writable, ≤ 64 KiB, no `$`.
It must use a strict YAML subset (one mapping of lower-case source names to lists of plain or
quoted strings; no anchors, aliases, tags, directives, merge keys `<<`, duplicate keys or
multiple documents), and bughunter writes its own canonical rendering of the validated keys
into the tool's private HOME (your bytes are never handed to subfinder); absent ⇒ subfinder runs without
keys; invalid ⇒ the subfinder step is skipped with the reason (`[skip] subfinder: skipped:
subfinder provider config <problem>: <path>`). Exported `CHAOS_API_KEY`-style variables are
NOT passed (SHAKEDOWN.md "Recon toolchain install (VPS)"). Three sources take a host from the
key and must name the real provider, exactly (lower case, no port): `intelx:
["<sub>.intelx.io:<key>"]`, `redhuntlabs: ["https://reconapi.redhuntlabs.com/<path>:<key>"]`,
`zoomeyeapi: ["zoomeye.ai:<key>"]` (or `zoomeye.hk`); anything else is refused
(`<source> key refused`).

> Note: the Python `httpx` package also ships an `httpx` CLI. bughunter ignores a
> `httpx` found inside a Python environment so it never masquerades as ProjectDiscovery's.

### Run in Docker (optional)

A `Dockerfile` + `docker-compose.yml` bundle the Python CLI with the Go recon
toolchain, so you don't install Go tools on the host. The LLM is **not** in the image and
nothing runs on the host for it: the cards call the cloud endpoint
`https://api.anthropic.com/v1/messages`. The container only needs `ANTHROPIC_API_KEY` (from `.env`)
and HTTPS egress to `api.anthropic.com`.

```bash
cp .env.example .env            # program identity + ANTHROPIC_API_KEY (.env is gitignored)
docker compose build
docker compose run --rm bughunter status
docker compose run --rm bughunter --model models/claude-haiku.yaml recon example.com
```

The image ships no nuclei templates: `recon --nuclei` skips the nuclei step there unless a
templates checkout is mounted read-only at `/opt/nuclei-templates` (or at the path set in
`NUCLEI_TEMPLATES_DIR`).

`state/` (raw evidence) is a host-mounted volume and stays gitignored. Egress is open for
now — `scope_guard` gates every request in code — with a commented network placeholder in
the compose file for locking egress down later; any such restriction must keep
`api.anthropic.com` (HTTPS) reachable, or every LLM call fails.

## Quality gate (local only)

**There is no GitHub CI.** This is a private repo (Actions minutes are billed), and a local
gate covers the whole suite in ~2s, so the quality gate lives entirely in the repo: a
versioned `pre-push` hook that runs `ruff check` → `mypy` → `pytest` and **blocks the push**
if anything fails.

```bash
make hooks     # once per clone: git config core.hooksPath .githooks (arms the pre-push gate)
make check     # run the gate now (ruff + mypy + pytest, default Python)
make check-all # optional: run it across Python 3.11 / 3.12 / 3.13 (slower; not in the hook)
```

The hook runs `scripts/check.sh` (no network, nothing outside the repo). `make hooks` is
required once per clone — git does not clone hook configuration. To push past a
known-broken gate in an emergency, `git push --no-verify` skips it.

## LLM cloud via the Anthropic API

The endpoint, model and tokenizer always come from the **model card** (`models/*.yaml`);
the card is the only lever. Every shipped card calls the native
[Anthropic API](https://api.anthropic.com) (`https://api.anthropic.com/v1/messages`) with
**one key** — the native transport unlocks prompt caching and exact token counting
(`/v1/messages/count_tokens`):

```bash
cp .env.example .env
# then set ANTHROPIC_API_KEY in .env (or: export ANTHROPIC_API_KEY=...)
```

The card names the env var (`api_key_env: ANTHROPIC_API_KEY`), never the key.

| Card | Anthropic model | Intended use |
|---|---|---|
| `models/claude-opus.yaml`   | `claude-opus-5-5`   | frontier: hunt / validate / report |
| `models/claude-sonnet.yaml` | `claude-sonnet-5-5` | intermediate |
| `models/claude-haiku.yaml`  | `claude-haiku-5-5`  | volume: recon / surface |

Anthropic model ids are stable; set a card's `model:` to the id you want. A small built-in
alias table maps a few retired ids to their current replacement when a card is loaded, so an
old card does not 404.

**Token counting.** The shipped cards declare `tokenizer: anthropic`: an exact count from the
native `/v1/messages/count_tokens` endpoint, used to enforce the card's hard
`kv_cache_budget_tokens` cap **before** a request is sent. Actual usage and cost are read
from the `usage` block of each response. `approx` (a dependency-free upper bound,
`ceil(chars / 3)`) remains available as an alternative, and `hf` / `server` for a custom card.

**Routing.** One card per LLM phase is one file:
[`models/routing/example.yaml`](models/routing/example.yaml) sends `surface` to the volume
tier (Claude Haiku) and `hunt` / `validate` to the frontier tier (Claude Opus):

```bash
uv run bughunter --routing models/routing/example.yaml campaign run acme.com
```

`uv run bughunter doctor` lists every card in `models/` and flags an invalid one.

## Commands

The model is a **single global lever placed BEFORE the command**:

```bash
bughunter --model <name|card.yaml> <command> <target>
```

`recon` is deterministic and **burns no model tokens**; `surface` / `hunt` / `validate`
drive the model.

```bash
# 1. Recon — deterministic enumeration into endpoints.jsonl (no LLM). Scope is derived
#    from the target if bughunter_<target>/scope.json does not exist yet.
uv run bughunter recon acme.com           # alias: r
uv run bughunter recon '*.acme.com'       # wildcard: subdomain-enum + crawl, in scope only
uv run bughunter recon acme.com --nuclei  # add a light nuclei signal sweep
uv run bughunter recon acme.com --no-crawl

# 2. Surface — the model ranks the (script-generated) attack surface for hunting.
uv run bughunter --model models/claude-haiku.yaml surface acme.com

# 3. Hunt — run the ReAct loop. Only --model changes between two models:
uv run bughunter --model models/claude-opus.yaml   hunt acme.com   # alias: h
uv run bughunter --model models/claude-sonnet.yaml hunt acme.com   # SAME command

# 4. Validate — independent re-test of draft findings (needs test accounts, below).
uv run bughunter --model models/claude-opus.yaml validate acme.com   # alias: v

# 5. Report — findings sorted by severity.
uv run bughunter report acme.com
```

### Campaign mode (semi-autonomous, human-in-the-loop)

`campaign` chains recon → leads → hunt/validate (with deterministic feedback between
attempts) on its own, and **pauses at human checkpoints**. It **never submits anything**
(there is no submit/send command; the report is a local file to review and submit by hand)
and **never leaves scope**: every item is admitted against `scope.json`, re-checked before
each dispatch, and every request still goes through the scope guard. It needs an explicit
`bughunter_<target>/scope.json` (and `accounts.json` for the verticals, below).

```bash
M=models/claude-opus.yaml
uv run bughunter --model $M campaign run acme.com      # config is FROZEN here
uv run bughunter campaign status acme.com [--json] [--tokens]  # read-only, no model/lock
uv run bughunter campaign review acme.com [<ck_id>] [--json]
uv run bughunter campaign approve acme.com <ck_id> --all          # or --only #1,#3
uv run bughunter campaign approve acme.com <ck_id> --reject #2    # approve the rest
uv run bughunter campaign reject  acme.com <ck_id> [--note "…"]   # reject every item
uv run bughunter --model $M campaign resume acme.com [--extend N]
uv run bughunter campaign requeue acme.com <wi_id>      # a needs_human item, scope re-checked
uv run bughunter campaign discard acme.com <wi_id>[,<wi_id>…]
uv run bughunter campaign report  acme.com              # (re)write bughunter_<t>/reports/…
```

- **Default gates** (`--gates` absent): `after_recon` (approve newly *discovered* assets
  before their own recon; only opens if something was discovered), `before_hunt` (approve
  each lead before its first hunt), `before_report` (choose the confirmed findings that go
  into the local report). `--gates a,b` replaces the default; `--gates none` is refused
  with `--enable-mutation` or `--enable-second-order`, which always need `before_hunt`.
- **Workflow**: `run` → exit 10 → `review` → `approve`/`reject` → `resume` … until exit 0.
  The report lands in `bughunter_<target>/reports/<campaign>-NN.{md,json}`, marked NOT SUBMITTED.
- **Frozen config**: `resume` refuses any flag that differs from the config frozen by `run`
  (exit 2); only `--extend N` (more iterations) is allowed. `run` on an unfinished campaign
  needs `--new`, which marks the old one `abandoned` (its items are kept for audit).
- **Per-gate checkpoints (opt-in)**: `campaign run --gating per_gate` (frozen like every
  config flag; default `campaign`, which keeps `campaign.json` unchanged) allows at most one
  pending checkpoint PER GATE instead of one per campaign: `after_recon` and `before_hunt` can
  wait side by side while already-approved work keeps running on `resume`; `before_report`
  only opens once nothing else is pending. Nothing is ever approved for you: each checkpoint
  is decided by its own id (`approve|reject <t> <ck_id>`); with several pending,
  `campaign review <t>` needs the id (exit 2 otherwise) and `campaign status` lists them all.
- **Bounds**: `--max-attempts` (default 2, at most 10) per lead, `--max-iterations`
  (default 200) per campaign, `--max-items` (default 500).
- One writer per target: `run|resume|approve|reject|requeue|discard|report` take
  `bughunter_<t>/.campaign.lock`; `status`/`review` work while a campaign is running.
- **Per-phase model cards (optional)**: `surface`, `hunt` and `validate` can each run on
  their own card, with flags placed BEFORE the command, like `--model`:
  `--routing models/routing/<file>.yaml` (free tier labels -> cards, see
  `models/routing/example.yaml`) and/or `--model-surface|--model-hunt|--model-validate
  <card.yaml>`. Per phase the first given wins: `--model-<phase>` > routing `phases` >
  routing `default` > `--model`. `recon` and the report never call a model. Without these
  flags (or when every phase resolves to one card) the requests, ledgers and
  `campaign.json` are exactly those of the single `--model`. An empty value
  (`--routing ""`) is refused (exit 2) by the commands that use these flags; `bench`,
  `mcp` and `export-dataset` refuse them (single card), the non-LLM commands ignore them.
- **Frozen routing**: when several cards are used, `campaign run` freezes the phase ->
  card ids in `campaign.json` (a single-card `campaign.json` is unchanged). `resume` must
  be given cards with the same ids (another routing: exit 2, no model contacted, campaign
  state untouched; the error lists frozen vs given card per phase and, when known, the card
  paths last used as a ready-to-run command). `resume --reroute` accepts other cards (human
  decision, recorded as a `reroute`); with an unchanged routing `--reroute` is ignored
  (note on stderr). Each accepted `run`/`resume` appends one line to
  `bughunter_<t>/campaign_cards.jsonl` (cards per phase, the trajectory `run_id` of each card,
  card paths). `campaign status` shows `routing=surface:<id>,hunt:<id>,validate:<id>`
  instead of `model=<id>` when the phases use different cards, plus `reroutes: <k>` once
  a reroute happened (`--json`: `routing`, `card_uses`, `reroutes`).
- **Tokens per card**: `campaign status <t> --tokens` adds one line per card used by THIS
  campaign — `tokens: <id> prompt=<n> completion=<m> steps=<s>` — summing the
  server-reported usage (0 when the server omits it) of the trajectory records whose
  `run_id` is in `campaign_cards.jsonl`; other campaigns and standalone commands of the
  same target are not counted, a card with no step shows zeros. No price table (prices are
  provider-specific). `--json` adds `"tokens": {id: {"prompt", "completion", "steps"}}` and
  `"tokens_malformed"` (trajectory lines that could not be counted; a torn last line is
  skipped). Without `--tokens` nothing more is read and the output is unchanged.

```bash
R=models/routing/example.yaml   # surface on Claude Haiku, hunt/validate on Claude Opus
uv run bughunter --routing $R campaign run acme.com
uv run bughunter --routing $R campaign resume acme.com
uv run bughunter --routing $R --model-validate models/claude-sonnet.yaml \
    campaign resume acme.com --reroute          # validate moves to Sonnet: explicit, recorded
uv run bughunter --routing $R --model-validate models/claude-sonnet.yaml \
    campaign resume acme.com                    # the new routing is now the frozen one
```

Troubleshooting: `campaign status` exits 2 (`unreadable …/campaign_cards.jsonl`) if a line
in the middle of that history is corrupt (a torn LAST line from a crash is skipped); fix or
remove the bad line by hand — the history is display/accounting only, `campaign.json`
holds the frozen routing.

| Exit | Meaning |
|---|---|
| 0 | done (local report written if confirmed findings were approved) |
| 1 | runtime error (e.g. LLM unreachable) — state is consistent, `resume` |
| 2 | usage / invalid config / no campaign / flags or model cards differ from the frozen ones |
| 10 | paused on a pending checkpoint — `review`, then `approve`/`reject`, then `resume` |
| 11 | only `needs_human` items left — `requeue` or `discard` them |
| 12 | `max_iterations` reached — `resume --extend N` |
| 13 | another command holds the campaign lock for this target |
| 130 | interrupted (Ctrl-C) — state is on disk, `resume` |

### Continuous run (VPS) — unattended runner

`bughunter runner run` supervises the campaigns listed in a runner config (example:
`configs/runner.example.yaml`; copy it outside the repo, no secret in it) and **resumes**
them unattended in child processes (`campaign resume --unattended`) — only campaigns a human
started with `campaign run`, never approving anything, never submitting anything. It pauses
at every human gate; you decide asynchronously:

```bash
C=/etc/bughunter/runner.yaml
uv run bughunter runner run     --config $C [--once]   # the supervisor (systemd runs it)
uv run bughunter runner status  --config $C [--json]   # heartbeat, kill, HALT, meter, targets
uv run bughunter runner review  --config $C [--json]   # what waits for a human, with commands
uv run bughunter campaign review|approve|reject acme.com <ck_id> …   # your decision
uv run bughunter runner stop    [--config $C]          # graceful stop (STOP, consumed)
uv run bughunter runner release --config $C --target acme.com   # clear a suspension
uv run bughunter runner release --config $C --budget            # remove the budget HALT
uv run bughunter runner kill   [--target acme.com] [--reason "…"]   # kill-switch
uv run bughunter runner unkill [--target acme.com]                  # human only
uv run bughunter runner kill   --llm [--target acme.com]   # LLM stop: only what the model drives
uv run bughunter runner unkill --llm [--target acme.com]   # human only
uv run bughunter runner egress --config $C [--egress-mode allowlist] > 50-egress.conf   # review, install
```

Notifications: one JSON line per event on journald (`log`, always); an opt-in webhook
(`notify.webhook`, https POST of the same fixed keys) and opt-in e-mail (`notify.email`,
SMTP with STARTTLS or implicit TLS), secrets only through `*_env` variables — see the runbook.

New exit codes (child `campaign resume --unattended`; also shown by `campaign status` as
`last stop:`): **14** kill-switch engaged (`runner unkill`; a model answer received after the
kill has no effect — item intact, no attempt consumed — except a `final` conclusion or a tool
already launched), **15** hourly request cap of the
target (resumes when the sliding hour frees), **16** global 24 h token budget (`runner
release --budget`), **17** outside the time window (resumes in the window), **19** LLM stop
(below; `runner unkill --llm`), **20** optional
cost cap (below; `runner release --budget`). The runner
itself exits 0 (clean stop), 1, 2 (invalid config), 13 (another runner) or 14.

`runner kill` (with or without `--llm`) engages its flags **whatever `.env` holds**: a `.env` that
cannot be used (not UTF-8, unreadable, not a regular file, more than 1 MiB or 4096 variables, a NUL, an
empty name) is ignored as a whole, the process environment (else the defaults) gives the paths, and the command
warns and exits **1** — a process whose state root or kill variable comes from that `.env` may not
read those flags. Every path is attempted before anything is printed. `runner unkill` then refuses
(exit 2, nothing lifted). A reason that starts with `-` is written `--reason=-text`.

The **stderr** of the `runner` commands and of `campaign resume --unattended` carries no data: fixed
texts, known config keys, exception types, generated ids, aliases and the paths of the global
`.runner/` files — never a target, a host, a path, a card id, a config value, an unknown key or a
traceback (an unexpected error is one line with its type, its errno and the `file.py:line` of
bughunter, exit 1; an unusable runner config is always exit 2). **stdout** is what you asked for and is unchanged, except that the
summary of an unattended exit 1 says `<target>`. For the detail: `runner status`, `runner review`,
or the same `campaign resume` by hand, without `--unattended`.

#### LLM stop (`runner kill --llm`)

Stops the model-driven loop only: every command (unattended or not, `mcp serve` included) stops
before its next model call — hunt, validate, surface ranking — or before the action the model
just chose, exit **19**. Recon, gates, checkpoints and reports continue in a campaign that is
running, and so do the model-free MCP tools (`status`, `recon`, `http_probe`, `idor_probe`); an
unattended target without an approved recon is not launched (no gate, no report) before the lift.
Items, attempts, approvals and pending checkpoints are untouched, and a call already in flight is
still counted; a `final` answer or a tool already launched at the last step ends as without a
stop. Not stopped: `bench`, and the token counting of a tool's output by a `tokenizer: server`
card (nothing is generated). The flag is
`<runner root>/.runner/KILL_LLM` (global) or `bughunter_<t>/KILL_LLM` (one target), plus
`$BUGHUNTER_LLM_KILL_FILE` when set; it is independent of the kill-switch (`kill`/`unkill` without
`--llm` never touch it; both engaged ⇒ exit 14) and only a human lifts it. An `unkill` whose path
is really another stop's flag (a variable aliasing it, links and `..` resolved) exits 2 and lifts
nothing; `kill` always engages the default path. The runner stays up,
launches approved recon only, and `mcp serve` answers `refused [LLM_STOP]` until the lift.

#### Cost cap (optional, unattended only)

Off by default. To cap what the unattended runner may spend on a paid model, declare what the
model costs in its **card**. Every shipped `models/claude-*.yaml` card carries a USD `tariff`
with Anthropic's published per-1M-token prices (Opus 5.5 $4.00 / $20.00, Sonnet 5.5
$2.00 / $10.00, Haiku 5.5 $0.10 / $0.50): verify the live prices and adjust before relying on
the cap. No price is ever fetched at run time:

```yaml
tariff:                     # optional; absent or null = NO tariff (never 0)
  currency: USD
  input_per_mtok: "4.00"    # per 1 000 000 prompt tokens — quoted decimal (Opus 5.5)
  output_per_mtok: "20.00"  # per 1 000 000 generated tokens (reasoning included)
```

and the cap in the runner config (both keys or neither): `budget.cost_per_24h: "10.00"` and
`budget.cost_currency: USD` — global (all targets, all cards), rolling 24 h.

- Quote the amounts: anything unquoted (a YAML integer included) is refused; no leading zero
  (YAML reads an unquoted `010` as 8). An unknown, missing or duplicate key is refused too (a
  card with a `tariff` key is read as strict YAML).
- Declare an **upper bound**: cached-token discounts, per-call fees and surcharges are not
  modelled (a cache-write surcharge must be included in the input price). The cap never relies
  on the card's tokenizer, which (`approx`/`hf`) is **approximate** for a paid model: it uses
  a byte bound (below) instead.
- Every routed card needs a tariff in that currency, else the child exits 2 with nothing
  written and the target is suspended (`usage`); the other targets continue. A free model
  declares it explicitly: `"0"` for both prices.
- Before each model call a reservation is written to disk (`.runner/cost.json`): the
  larger of the card's prompt budget and the **bytes** of the messages, plus the native tool
  schema, plus a framing allowance (1024 + 16 per message), plus the output cap. It is a byte
  bound under hypotheses (a token covers at least one byte), typically several times the real
  cost, and it is transient: the settlement replaces it.
- **Guarantee**: a call is never counted below what the provider coherently **declares**;
  without a usable declaration (absent, partial, contradictory, exception, crash, failed
  settlement) it is counted at its reservation or more. Contradictory usage — any declared
  token figure (nested included) that the three counters and their total cannot cover, or a
  visible output / prompt too large for them — is counted at the larger of its
  reservation and what it declares, as `estimated`; an absurd figure (beyond 10^9 tokens) keeps
  the reservation and halts (exit 20). Declared usage is the provider's claim: set a spending
  limit at the provider, it is the real backstop.
- **Not bounded**: text the provider adds beyond the framing allowance (system prompt, verbose
  template), a tokenizer producing more than one token per byte, output billed beyond
  `max_tokens` (reasoning outside the cap), per-call fees or surcharges not in the tariff. A
  coherent but false usage is believed.
- Set the cap to **at least 10 reservations**: below one reservation no call is ever admitted.
  Order of magnitude with the shipped prices: one `claude-opus` reservation is about
  64 000 prompt tokens × $4/Mtok + 8 192 output tokens × $20/Mtok ≈ **$0.42**, so a cap below
  ~$5 admits fewer than 10 calls.
- **How Anthropic bills**: per token, at the card's model price, metered from the response's
  `usage` block. Reasoning tokens are billed as output and are part of the declared completion
  tokens. Cache discounts and cache-write surcharges are not modelled.
- **No provider-supplied cost**: the Anthropic response reports token `usage`, not a dollar
  amount, so the cap computes cost itself as declared tokens × the card's tariff. Set a
  spending limit on the Anthropic key in the console: that is the real backstop.
- Cap reached (or meter unreadable, or not a regular file): exit 20, the campaign is paused,
  the runner poses `HALT` and launches nothing until a human runs `runner release --budget`.
  Nothing resumes by itself.
- `runner status` shows `cost (24 h): used/cap CUR` (used includes the reservations).

**Not covered, by design**: `hunt`, `validate`, `surface`, attended `campaign run|resume`,
`mcp serve` and `bench` are outside the cap, like the token budget: a paid model used there is
**neither counted nor capped**.

Deployment on an Ubuntu 24.04 VPS without Docker — dedicated user, `/opt/bughunter`
(`uv sync --frozen --no-dev`), `/etc/bughunter/runner.{yaml,env}` (`root:bughunter 0640`),
the hardened unit [`packaging/systemd/bughunter-runner.service`](packaging/systemd/bughunter-runner.service)
(`systemctl enable --now bughunter-runner`, `journalctl -u bughunter-runner`), the stop /
drain / kill semantics, releases and what the kill-switch does not cover — is the runbook
[`packaging/systemd/README.md`](packaging/systemd/README.md). The repo never installs the
unit. Docker is documented there as an option only; egress hardening comes with S4-7.

### MCP server — drive the same engine from Claude / ChatGPT

bughunter is a **provider-agnostic engine** that this build drives with Claude cards. Besides
the built-in `hunt` loop (cloud model card), it can be driven by an **external MCP client**
(Claude Code, ChatGPT) over a single stdio server — the engine, the `scope_guard` and the
skills are shared, and nothing about the built-in path changes.

```bash
# Preview what WOULD be exposed (and what is hidden until --enable-mutation):
uv run bughunter --model models/claude-opus.yaml mcp doctor acme.com

# Serve the scope-gated tools over stdio (JSON-RPC; stdout is the protocol channel):
uv run bughunter --model models/claude-opus.yaml mcp serve acme.com
uv run bughunter mcp serve acme.com            # no model: probe/recon tools only
uv run bughunter --model <card> mcp serve acme.com --enable-mutation   # allow auth/login
uv run bughunter mcp serve acme.com --runner-config /etc/bughunter/runner.yaml  # + runner_status
```

Exposed tools: `status`, `recon`, `surface`, `hunt`, `validate`, `http_probe`,
`idor_probe`, and (only with `--enable-mutation`) `auth_login`. The CLI-only offensive
verticals (`cmdi_probe`, `xss_probe`, `sqli_probe`, and the mutating `csrf_probe`) are **never**
exposed over MCP — IDOR stays the only MCP vulnerability family. **Every `tools/call`
passes the scope gate in code before any network egress** — an out-of-scope host/path is
refused before a single request is sent, the server refuses to start without a loaded
scope, mutating tools are off by default, and credentials never leave the server (probes
take identity **labels**). It is stdio JSON-RPC — no HTTP server, no socket, no DB.

**`runner_status`** (opt-in, read-only): an overview of the unattended runner for the MCP client.
It exists only when `--runner-config <file>` is given **explicitly** to `mcp serve` (and to
`mcp doctor`, which then lists it); `$BUGHUNTER_RUNNER_CONFIG` alone enables nothing. It answers
metadata only — heartbeat, stops, budget margins, number of items waiting for a human, and per
target flags and counts — as JSON with a closed schema: no target name, host, URL, path, id,
label, finding, error text or variable. Targets appear under their configured `alias`; `null`
means unreadable (or none), never 0; a `review` total that is `null` means an unreadable source,
not zero (a configured target without a campaign counts 0); any failure answers
`{"error":"unavailable","v":1}`. It takes no argument, writes nothing, locks nothing, approves and
lifts nothing, and works while the runner runs and under a kill-switch, `HALT` or LLM stop. An
answer is kept 5 seconds and lists at most 32 targets / 16384 bytes (`targets_omitted` counts the
others). Run it with the **same** `BUGHUNTER_STATE_DIR` and kill variables as the runner.
**Choose neutral aliases** (`t1`, `t2`… — always accepted — or a neutral word): the client is a
model and reads them. An alias that contains a segment of 4 characters or more of the name of **any**
configured target (its own or another), or that is — final digits aside — a part of 4 characters or
more of such a name, is refused (exit 2): `acme`, `corp`, `acmeco`, `acme1` for `acmecorp.com`.
**Not detected**: the **hosts of the scope** are not compared (target `h1-prog` with an asset
`acme.com`: alias `acme` is accepted), a compound word (`acme-red`), fewer than 4 characters, an
abbreviation, an IDN, an instruction written as an alias. A harmless word can be refused by
mistake (`ecom` next to `acme.com`, `prod`): choose another one.
A state file larger than 16 MiB is not read (`readable: false`, `null`): this tool only, the runner
and the CLI are unchanged.

Ready-made client bundles (one server, two front-ends — see [`packaging/`](packaging/)):
[`packaging/claude/`](packaging/claude/) (project `.mcp.json`, `claude mcp add`, or a
plugin) and [`packaging/chatgpt/`](packaging/chatgpt/) (connector config + preamble).

### Where bughunter writes

bughunter can be started from any folder (a Claude Code project, a terminal, a VPS unit):

- **Workspace** — each target lives in `./bughunter_<target>/` of the current folder
  (`scope.json`, the generated read-only view `scope.md`, ledgers, `raw/` evidence,
  campaign files, reports). Refs stored in the ledgers stay relative (`bughunter_<t>/raw/…`).
  The benchmark uses `./bughunter_bench/` (a target named `bench` shares it, as it shared
  `state/bench` before). Both are gitignored (`bughunter_*/`).
- **Runner root** — the GLOBAL `.runner/` state (kill / LLM-stop / `HALT` / `STOP` flags,
  token and cost meters, request caps and journals, runner lock and events) lives in
  `$XDG_STATE_HOME/bughunter/` (default `~/.local/state/bughunter/`), never in the
  current folder: one runner per user, and a global `runner kill` stops every workspace.
- **`BUGHUNTER_STATE_DIR`** (VPS, Docker) — when set, it is BOTH the workspace parent and
  the runner root (`$BUGHUNTER_STATE_DIR/bughunter_<t>/`, `$BUGHUNTER_STATE_DIR/.runner/`).
- **Model cards** — looked up by NAME (see [Get Started](#get-started)); `status` / `doctor`
  list the cards of every folder with their origin, MCP the shipped ones. A `./models` of the
  current folder is never consulted (`--model` / `--routing` still take any path).
- **User config** — `~/.config/bughunter/` (`config.toml`, optional `models/`, `skills/`) is
  read, never written, except by `bughunter setup`, which creates `config.toml` when absent.
- `.env` is still read from the current folder.

**Migration from `state/` (nothing is moved automatically).** Stop the runner first. Outside
a VPS the old `state/.runner/` is **no longer read**: a global KILL / KILL_LLM / HALT posed
there **stops nothing any more** — re-engage it with `bughunter runner kill` (`--llm`) before
relaunching; the 24 h token / cost windows restart from zero. Move each target by hand from the
folder you will work in: `mv state/<t> ./bughunter_<t>` (and `state/bench` → `bughunter_bench`).
VPS: see [`packaging/systemd/README.md`](packaging/systemd/README.md).

### Scope

`bughunter_<target>/scope.json` is the single source of truth, enforced in code:

```json
{ "assets": ["*.acme.com", "https://api.acme.com"], "exclusions": ["admin.acme.com"] }
```

A bare `recon acme.com` auto-creates it from the target. A wildcard `*.acme.com` matches
**sub**domains only (not the apex), the YesWeHack convention. Every host a recon tool
discovers is re-checked against the scope before it is probed.

### Rules of engagement & rate limiting

- Every outbound request passes the mandatory `scope_guard` (host + path + category +
  rate limit + no-follow redirects). Out of scope ⇒ the request is never sent.
- Identity headers are forced on every request (internal HTTP client, httpx / katana / nuclei /
  ffuf `-H`, nmap `--script-args http.useragent`, the MCP server's tools, the Burp MCP
  transport). The User-Agent is per workspace: `bughunter user-agent <target> --set "<UA>"`
  stores it in `bughunter_<target>/scope.json` (`--unset` removes it; no option prints the
  resolved value and its source). `scope.md` shows it read-only: editing it has no effect.
  Precedence: `scope.json` > `config.toml` `user_agent` > `BUGHUNTER_USER_AGENT` > built-in
  default. A running `mcp serve` keeps the User-Agent it resolved at start. subfinder and gau
  only query third-party sources, never the target. An optional researcher tag:
  `BUGHUNTER_HUNTER_USERNAME`.
- Rate limit defaults are conservative; recon tools inherit the same rate + headers.
- **No captured raw evidence ⇒ no finding.** A finding requires on-disk request/response
  bytes and is re-tested by an independent validator.

### Test accounts & vulnerability verticals (`hunt` / `validate`)

`hunt`/`validate` drive config-defined verticals, each decided by the CODE from captured
evidence. Put the config in `bughunter_<target>/accounts.json` (gitignored — never committed):

```json
{
  "attacker": "A", "victim": "B",
  "identities": { "A": {"Authorization": "Bearer ..."}, "B": {"Authorization": "Bearer ..."} },
  "id_map": { "/rest/basket/{id}": [6, 7] },

  "cmdi": {
    "identity": "A",
    "points": [{ "endpoint": "/api/ping", "param": "host", "method": "GET",
                 "extra_params": { "Submit": "Submit" } }]
  },

  "xss": {
    "identity": "A",
    "points": [{ "endpoint": "/search", "param": "q", "method": "GET",
                 "extra_params": { "Submit": "Submit" } }]
  },

  "sqli": {
    "identity": "A",
    "points": [{ "endpoint": "/vulnerabilities/sqli/", "param": "id", "method": "GET",
                 "extra_params": { "Submit": "Submit" } }]
  },

  "csrf": {
    "identity": "A",
    "points": [{
      "endpoint": "/vulnerabilities/csrf/",
      "method": "GET",
      "fields":  { "password_new": "bhx-Pw-1", "password_conf": "bhx-Pw-1", "Change": "Change" },
      "success": "Password Changed",
      "restore": { "password_new": "<original>", "password_conf": "<original>", "Change": "Change" }
    }]
  }
}
```

- **IDOR** (CWE-639) — cross-user object access; needs `attacker`/`victim`/`id_map`.
- **cmdi** (CWE-78) — OS command injection; benign computed-arithmetic confirmation.
- **XSS** (CWE-79, WSTG-INPV-01) — **reflected** cross-site scripting; read-only. It injects a
  *benign, inert* nonce-named marker through several context variants (raw tag, attribute
  breakout, case, non-`script` event handler) and confirms only when the marker's `<`/`>` come
  back **un-escaped** in an HTML response, absent from the baseline. Honest by design: this is
  *reflection*, not browser-verified execution (bughunter has no DOM) — the finding says so, so
  replay in a browser to confirm. No armed payload: never steals data, redirects or exfiltrates.
  Regimes it distinguishes (DVWA reflected): low (no filter) → CONFIRMED; medium (`<script>`
  stripped) → CONFIRMED via a non-`script` variant; high (aggressive `script` stripping) →
  CONFIRMED via an event-handler tag; escaped everywhere → **no finding** (true negative).
- **SQLi** (CWE-89, WSTG-INPV-05) — SQL injection; read-only and **benign by construction: it
  proves *injectability*, never extracts data**. It sends a boolean differential (`AND 1=1` vs
  `AND 1=2`) and a syntax-breaking quote across context variants (string / numeric / `-- -` /
  `#` comment) and confirms only when a TRUE payload matches the baseline while a FALSE payload
  diverges **reproducibly**, OR a known per-DBMS SQL error signature appears that was **absent
  from the baseline**. No UNION reads, no `information_schema`/table dumps, no auth bypass, no
  stacked or destructive queries. The time-based (bounded `SLEEP`) signal is OFF by default —
  enable it with `--enable-timing` (it loads the server). Regimes it distinguishes (DVWA
  `/vulnerabilities/sqli/` and `/vulnerabilities/sqli_blind/`), each covered by a test: low
  (string, error + boolean) → CONFIRMED; medium (numeric context, quotes escaped) → CONFIRMED
  via the numeric variant; high (string + `LIMIT 1`) → CONFIRMED; blind (boolean only, no error)
  → CONFIRMED; a trailing-clause filter → CONFIRMED only via the comment variant; a PDO/prepared
  -statement sink → **no finding** (true negative). **Second-order** (stored-then-executed, e.g.
  DVWA-high `session-input.php` → reader): add an optional `setter` to the `sqli` point and run
  with `--enable-second-order` (OFF by default — the setter WRITES state); the payload is posted
  to the setter and the same confirmation is applied to the reader's response.
- **CSRF** (CWE-352, WSTG-SESS-05) — **MUTATING**: it replays a *benign, reversible* state
  change with the anti-CSRF token stripped, verifies it via `success`, then **restores** the
  prior value (`restore`). It is OFF by default and OUT of the MCP surface; run it explicitly
  with `--enable-mutation`:
  ```bash
  uv run bughunter --model <card> hunt     <target> --enable-mutation
  uv run bughunter --model <card> validate <target> --enable-mutation
  ```
  Regimes it distinguishes: no token → CONFIRMED; weak Referer check → CONFIRMED via a forged
  Referer; an unpredictable required token → **no finding** (true negative).

## Provider-agnostic engine & constrained context

Switching models is a card swap, nothing else (this build ships Claude cards). Token counting
is bound to the card (`anthropic` exact count via `/v1/messages/count_tokens` on the shipped
cards — an explicit card choice, never a silent fallback — or `approx` / `server` / `hf` on a
custom card); raw tool output never enters the model — a deterministic parser writes raw to
disk and feeds back only a capped, credential-scrubbed summary; each subtask rebuilds a fresh
minimal context under the card's hard KV-cache budget, trimming oldest history to fit.

## Validating on a real model

The test suite never calls an LLM: it drives the agents with a deterministic brain (the
exploit/evidence/validation are real) and a test-only offline card
(`tests/fixtures/offline-card.yaml`). **Running the full chain against a real Anthropic
card, on an authorized target, is your shakedown** — use the commands above, changing only
`--model`.

## Layout

See [`PLAN.md`](PLAN.md) for the frozen interfaces, data schemas and the model-card
contract. The codebase is built by the Agent Team in `.claude/agents/`.

## Acknowledgements / Crédits

The vulnerability-class skills (`skills/vuln/**/SKILL.md`) — IDOR, command injection,
reflected XSS, **SQL injection**, and CSRF — adapt the detection *methodology* (what each
class is, where it appears, separators/contexts, and filter-bypass techniques) from two
open-source Claude security skill collections. Only the **detection** layer was taken; their
extraction/exploitation layers were deliberately dropped. The methodology was reformulated
into bughunter's binary, evidence-first criteria and its benign-confirmation-only constraint;
no payloads were copied, and no armed payloads are shipped.

- **Claude-Red** — https://github.com/SnailSploit/claude-red — SQLi from
  `Skills/web/offensive-sqli/SKILL.md` (cmdi/xss/csrf from the sibling `Skills/web/offensive-*`).
- **Claude-BugHunter** — https://github.com/elementalsouls/Claude-BugHunter — SQLi from
  `skills/hunt-sqli/SKILL.md` (cmdi/xss/csrf from the sibling `skills/hunt-*`).

The static hunt checklists (`skills/hunt/*.md`) distil the hunting *methodology* of a third
open-source collection under the same rules: detection layer only, exploitation layers
dropped, no payload copied, reformulated into bughunter's binary, evidence-first criteria.

- **BugHunterMethodology** — https://github.com/alihussainzada/BugHunterMethodology —
  `Methodology/` (the README flow and its linked pages, commit `d192319`); its XSS "WAF
  Bypass" and "Payloads" pages were deliberately not used. No license file at that commit.

## License

Proprietary — all rights reserved. See [`LICENSE`](LICENSE). Use the tool only against
targets you are explicitly authorized to test; unauthorized access is illegal (in France,
arts. 323-1 et seq. of the Code pénal).
