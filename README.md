# bughunter

CLI assistant for **authorized** web vulnerability research (bug-bounty, YesWeHack
style). A deterministic recon pipeline (no LLM) maps the in-scope surface, an offline
notebook ranks it into a hunt checklist, and hunting is performed by RUNTIME agents
(Surface / Hunter / Validator) running on the LLM of a **model card**: the shipped cards
reach Claude Opus / Sonnet / Haiku through the **native Anthropic API** (one key, with
prompt caching and exact token counting), and `bughunter setup` can write a card for a local
or OpenAI-compatible endpoint. The same engine can be driven over MCP by Claude Code,
ChatGPT, Pi, OpenCode or Qwen Code. No web UI, no web server, no server database — CLI +
JSONL/MD/YAML files only.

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

Work from any folder: each target gets `./workspaces/bughunter_<target>/` in the current folder.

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
`workspaces/bughunter_target.com/` (run `bughunter recon target.com` there once: the server needs its
`scope.json`):

```bash
claude --plugin-dir /path/to/bughunter/packaging/claude/bughunter-plugin   # this session only
```

Then follow the pipeline: `/scope target.com` → `/recon` → `/notebook` → `/hunt` →
`/validate` → `/report`. IDOR is the only vertical exposed, mutation is OFF, nothing is ever
submitted. Other install options: [`packaging/claude/README.md`](packaging/claude/README.md).

### 6. The workspace

```
workspaces/bughunter_target.com/
├── scope.json           # the authorized scope: derived by recon if absent, edited by you
├── scope.md             # generated read-only view of scope.json
├── endpoints.jsonl      # endpoint ledger (recon)
├── assets.json          # assets and technologies (recon)
├── recon.md             # recon view (recon)
├── hunt.md              # ranked hunt checklist (notebook, offline)
├── findings/            # one draft per finding (notebook)
├── findings.jsonl       # findings ledger (hunt, validate; read by report)
├── escalations.jsonl    # questions for you: reason_code + ask (bughunter escalations)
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
- **Precedence.** flag > environment (`./.env` included; `BUGHUNTER_RPS`) > `config.toml`
  (`model`, `routing`, `rps`) > built-in default (none for cards: `model` / `routing` have no
  environment variable). API keys: the shell environment > `./.env` > `credentials.env`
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

For working ON bughunter. `uv` manages Python 3.12 + dependencies, and `uv run bughunter …`
runs the checkout's code without installing it. That is the only place this README uses
`uv run`: every other example is the installed command, plain `bughunter …` (step 1 above;
the editable uv install also runs this checkout).

```bash
# uv is a standalone binary; it may live in ~/.local/bin, which is not on PATH by default
export PATH="$HOME/.local/bin:$PATH"

uv sync                 # create the venv + install deps
uv run bughunter --help # the checkout's CLI, without installing it
uv run bughunter status # what will run: model cards + which recon tools are present
```

## Recon (deterministic, no LLM)

`bughunter recon <target>` maps the in-scope attack surface with scripts only: it burns no
model tokens and nothing it collects is sent to a model. The scope is
`workspaces/bughunter_<target>/scope.json`, derived from the target on the first run (see [Scope](#scope)).

### The pipeline

subfinder → httpx → nmap → katana / gau → ffuf → nuclei, each step starting only after the
previous one:

1. **Phase 0, scope triage.** Every asset of `scope.json` goes to one of three flows: a
   wildcard `*.acme.com` → subfinder (its apex); an exact host or a URL → httpx; an IPv4
   address or CIDR → nmap (a CIDR larger than 256 hosts is cut to its first 256, with a note;
   an IPv6 asset is noted, not scanned). A bare host is probed only when both its `https://` and
   `http://` roots are in scope; otherwise only through the URL assets that name it.
2. **subfinder** (`-all -recursive`): subdomains of each wildcard apex, from third-party
   passive sources only.
3. **httpx**, first pass: the in-scope hosts and URL assets, with a passive fingerprint read
   from the response it already received (`-cdn -title -cl -td`: CDN, title, content length,
   technologies); `-nfs` keeps a URL asset's scheme. bughunter then fetches each origin's
   `/favicon.ico` itself, through the scope-gated HTTP client (at most 25; never httpx
   `-favicon`, which follows a page's icon link to any host), and hashes it (Shodan-compatible
   mmh3).
4. **Clone clustering.** Hosts with the same favicon hash, title and content length form one
   cluster; only its representative (the smallest host name) is crawled and fuzzed.
5. **nmap**, CDN-aware: a TCP connect scan of the IP/CIDR assets plus the IPv4 addresses httpx
   resolved for in-scope hosts, minus every address that a httpx record flags as CDN (a shared
   CDN edge is never port-scanned; counted as `cdn_excluded`). An IP asset you listed is never
   excluded. Web services found on other ports go to a second httpx pass, each `host:port`
   re-checked by the scope guard on both schemes.
6. **katana / gau** (skipped with `--no-crawl`): katana crawls the URL assets and the live URLs
   of non-clone hosts (at most 25); gau queries public archives for each wildcard apex.
   katana also parses JS and form structure (`-jc -fx`; `--katana-jsluice` adds `-jsl`), and an
   OpenAPI/Swagger spec is fetched from at most 5 live origins through the scope-gated client:
   `endpoints.jsonl` gets parameter names only, never a value.
7. **ffuf** (skipped with `--no-crawl`): a path fuzz of at most 10 live URLs of non-clone
   hosts, with a wordlist picked from the fingerprinted stack (`common` plus `php`,
   `wordpress`, `java`, `dotnet`, `node`, `python`, `api`; at most 80 words, discovery path
   names only). The lists ship in the package; a file
   `~/.config/bughunter/wordlists/<stack>.txt` replaces that one list.
8. **nuclei**, only with `--nuclei`: a light signal sweep (tags
   `tech,panel,login,exposure,swagger,misconfig`). Recon signals, never findings.

**Time cap (off by default).** `BUGHUNTER_RECON_MAX_SECONDS=1800` (environment or `./.env`; a number
of seconds greater than 0, anything else is refused) bounds the wall-clock time of ONE recon:
`bughunter recon`, the MCP `recon` tool, and each asset's recon in a `campaign` (so N assets may
take N times the cap). Past it nothing more is started. A tool already running is left to finish, at
most its own timeout (300 s for nuclei; nmap may be launched twice, 600 s); one of bughunter's own
requests is abandoned once it has lasted about 30 s (longer below 1 request/s), however slowly the
server answers; only name resolution, which keeps the system's own delays, and a TLS exchange that
drips behind an `https://` proxy can make it last longer. What was collected is kept and written,
the exit code stays 0, and what was not reached is listed, never counted as probed: a `time-cap`
line, `## Truncated at the recon time cap` in `recon.md`, `truncated` in `assets.json`. The next
recon starts over, it does not resume. A truncated `bughunter recon` also replaces a fuller earlier
`assets.json`; `endpoints.jsonl` loses nothing. Rate, scope and tool arguments do not change.

Every step's output is re-filtered through the scope guard, on top of the wrapper's own
filter. A refused value is dropped and only counted: `[oos: N dropped]` on each step line,
per phase in `oos_drops` of `assets.json`. It is never written to any file except `raw/`.

Outputs, in `workspaces/bughunter_<target>/`:

- `endpoints.jsonl`: the endpoint ledger. It is always written, even with no tool installed,
  because the in-scope URLs are seeded.
- `assets.json`: the asset inventory (`bughunter/assets@2`). Per host: IPs, status, title,
  technologies, favicon hash, CDN, clone cluster, open ports, live URLs and the response
  signals: `headers` (an allow-list of 7 response headers, values scrubbed), `content_type`
  (the bare response media type) and `cname` (the DNS CNAMEs of the host), and `evidence`
  (what recon observed: root answers, fixed-path probes, crawled or not, and whether it
  received anything about the host that no file keeps whole); plus the phase-0 lists, the
  clusters and the out-of-scope counters. It is byte-deterministic: the same tool
  output gives the same bytes.
- `recon.md`: the human view of `assets.json` (surface triage: one verdict per host,
  `surface: …` / `unknown: …` / `dup-of X` / `skip: …`; phase 0, assets, clone clusters, CDN,
  open ports, response signals, IDOR candidates, out-of-scope counters). It is rewritten on
  every recon and never read by the code, so do not edit it.
- `raw/`: the raw tool output, cited by ref and never sent to a model.

Next, `bughunter notebook <target>` turns these files into the ranked `hunt.md` (see
[Hunt notebook](#hunt-notebook-huntmd-and-findings)). `campaign` runs the same recon
once per asset and writes the same files. When the asset is not the whole scope, its results are
MERGED into the existing `assets.json`: no in-scope host is lost, a host that no longer answers
stays, no verdict is `skip`, and `oos_drops` / `cdn_excluded` are those of the last asset only.
`bughunter recon` rewrites the inventory from scratch, and may find a few more web ports: a
campaign misses a port of a name behind a CDN or silent on 80/443, though its IP is in scope too.
A campaign also does not read a `.js` file, nor attach the parameters of an OpenAPI path with an
id, when only the pages of another asset link to them.
Optional, read-only: `bughunter burp import <target> [--burp-config <f>]` adds the in-scope Burp
proxy history (method, URL, parameter NAMES, `source: burp`, never a value) to `endpoints.jsonl`
and refreshes the `## Surface triage` and `## Parameters` of `recon.md`; then run
`bughunter notebook <target>` again. When the history names a host without adding anything to its
endpoints, the import leaves the note `burp:seen` on one of them.

### External recon tools (optional — skipped if absent)

`bughunter recon` drives the standard ProjectDiscovery / recon toolchain. All are
**optional**: any tool that is not installed is *gracefully skipped* with a logged note,
and `bughunter status` shows you which are present before you run.

On an Ubuntu 24.04 VPS (amd64 or arm64), `sudo bash scripts/install-recon-tools.sh` installs
the whole toolchain reproducibly: the pinned Go (SHA256-checked), the six Go tools below at
the same tags into `/usr/local/bin`, the distribution's nmap with apt, and the pinned nuclei
templates into `/opt/nuclei-templates` (details: SHAKEDOWN.md "Recon toolchain install
(VPS)"). By hand, install [Go](https://go.dev/dl/) first, then:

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
nmap also receives the User-Agent as `--script-args http.useragent=…` (inert without NSE);
a build without NSE support refuses that option, and bughunter then retries once without it.
Both run inside `bughunter recon` (steps 5 and 7 of [the pipeline](#the-pipeline)).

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
its calibration (`-ac`): 2 fixed bughunter strings (`-acc`), checked by the guard like every
word — never the random strings `-ac` alone would request. Those 2 requests go right after the
first answer, outside `-rate`; every result that looks like their answers (same size, else same
word count, else same line count) is dropped, so on a server that answers every path alike, a
real page that looks like that answer is dropped too. A base URL with a `.`/`..` segment or an
escape (`%2e`, `%2f`, `%5c`, `\`) is refused; httpx, katana and nuclei resolve names through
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

## Run in Docker (optional)

A `Dockerfile` + `docker-compose.yml` bundle the Python CLI with the Go recon toolchain and
nmap, so you don't install recon tools on the host. The LLM is **not** in the image and
nothing runs on the host for it: the cards call the cloud endpoint
`https://api.anthropic.com/v1/messages`. The container only needs `ANTHROPIC_API_KEY` (from `.env`)
and HTTPS egress to `api.anthropic.com`.

```bash
cp .env.example .env            # program identity + ANTHROPIC_API_KEY (.env is gitignored)
docker compose build
docker compose run --rm bughunter status
docker compose run --rm bughunter recon example.com
docker compose run --rm bughunter --model claude-haiku hunt example.com
```

The image ships no nuclei templates: `recon --nuclei` skips the nuclei step there unless a
templates checkout is mounted read-only at `/opt/nuclei-templates` (or at the path set in
`NUCLEI_TEMPLATES_DIR`).

The compose file sets `BUGHUNTER_STATE_DIR=/app/state` and mounts the host's `./state/` there.
That variable makes `/app/state` both the workspace parent and the runner root, so on the
host `./state/` holds the workspaces (`./state/bughunter_<target>/`, raw evidence included)
and the container's runner state (`./state/.runner/`). It stays gitignored. `./models` is
mounted read-only. Egress is open for now (`scope_guard` gates every request in code), with
a commented network placeholder in the compose file for locking egress down later. Any such
restriction must keep `api.anthropic.com` (HTTPS) reachable, or every LLM call fails.

## Quality gate (local only)

**There is no GitHub CI.** This is a private repo (Actions minutes are billed), and a local
gate covers the whole suite in a few minutes, so the quality gate lives entirely in the repo:
a versioned `pre-push` hook that runs `ruff check` → `mypy` → `pytest` and **blocks the push**
if anything fails.

```bash
make hooks     # once per clone: git config core.hooksPath .githooks (arms the pre-push gate)
make check     # run the gate now (ruff + mypy + pytest, default Python)
make check-all # optional: run it across Python 3.11 / 3.12 / 3.13 (slower; not in the hook)
```

The hook runs `scripts/check.sh` (no network, nothing outside the repo); without `make`, run
`./scripts/check.sh` directly. `make hooks` is required once per clone — git does not clone
hook configuration. To push past a known-broken gate in an emergency, `git push --no-verify`
skips it.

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
| `models/claude-haiku.yaml`  | `claude-haiku-5-5`  | volume: surface (recon uses no model) |

Anthropic model ids are stable; set a card's `model:` to the id you want. A small built-in
alias table maps a few retired ids to their current replacement when a card is loaded, so an
old card does not 404.

Cards are picked by NAME (`--model claude-opus`) or by path (see *Cards by name* in
[Get Started](#get-started)). Without any card flag, `surface`, `hunt`, `validate` and
`campaign run|resume` use the top-level `model` of `~/.config/bughunter/config.toml`, which
`bughunter setup` writes (default `claude-sonnet`). **Your own endpoint**: `bughunter setup
--provider openai-compatible` writes a card for a local or OpenAI-compatible server to
`~/.config/bughunter/models/<card-name>.yaml` (it refuses the shipped card names), and that
card is then used by name like the shipped ones. A key never goes on the command line: it is
typed at a hidden prompt or piped with `--key-stdin`, and stored in
`~/.config/bughunter/credentials.env` (`0600`). Only the config is written: `setup` sends no
request (Get Started, step 2).

**Token counting.** The shipped cards declare `tokenizer: anthropic`: an exact count from the
native `/v1/messages/count_tokens` endpoint, used to enforce the card's hard
`kv_cache_budget_tokens` cap **before** a request is sent. Actual usage and cost are read
from the `usage` block of each response. `approx` (a dependency-free upper bound,
`ceil(chars / 3)`) remains available as an alternative, and `hf` / `server` for a custom card.

**Routing.** One card per LLM phase is one file:
[`models/routing/example.yaml`](models/routing/example.yaml) sends `surface` to the volume
tier (Claude Haiku) and `hunt` / `validate` to the frontier tier (Claude Opus):

```bash
bughunter --routing example campaign run acme.com    # a NAME: models/routing/example.yaml
```

`bughunter doctor` lists every card it can find (shipped, checkout, `~/.config/bughunter/models/`,
`--models-dir`) with its origin, and flags an invalid one.

## Commands

The model card is a **single global lever placed BEFORE the command**: a NAME listed by
`bughunter status`, or a path to a card YAML. Without it, `surface` / `hunt` / `validate` /
`campaign run|resume` use the `model` of `config.toml` (set by `bughunter setup`).

```bash
bughunter --model <name|card.yaml> <command> <target>
```

`recon`, `notebook`, `report` and `user-agent` never call a model (**no model tokens**);
`surface` / `hunt` / `validate` drive the model.

```bash
# 1. Recon — deterministic, no LLM: endpoints.jsonl, assets.json, recon.md. Scope is
#    derived from the target if workspaces/bughunter_<target>/scope.json does not exist yet.
bughunter recon acme.com           # alias: r
bughunter recon '*.acme.com'       # wildcard: subdomain-enum + crawl, in scope only
bughunter recon acme.com --nuclei  # add a light nuclei signal sweep
bughunter recon acme.com --no-crawl   # skip katana, gau and ffuf

# 2. Notebook — offline, no LLM, no network: ranked hunt.md + findings/ drafts.
bughunter notebook acme.com
bughunter notebook acme.com --show-mutating   # also print the opt-in checklists' checks

# 3. Hunt — run the ReAct loop. Only --model changes between two models:
bughunter --model claude-opus   hunt acme.com   # alias: h
bughunter --model claude-sonnet hunt acme.com   # SAME command

# 4. Validate — independent re-test of draft findings (needs test accounts, below).
bughunter --model claude-opus validate acme.com   # alias: v

# 5. Report — findings sorted by severity (findings.jsonl).
bughunter report acme.com

# Optional — Surface: the model ranks the untested endpoints (surface.json).
bughunter --model claude-haiku surface acme.com
```

**In the CLI and plugin flow, prioritisation comes from `hunt.md`**, scored deterministically
by `bughunter notebook` (below), with no model and no tokens. `surface` stays available as an
optional LLM ranking of endpoints, as a CLI command and as an MCP tool (both need a card). The
Claude Code plugin has no slash command for it. `campaign run` never reads `hunt.md`: it still
ranks with `surface` unless `--no-surface`.

### Hunt notebook: `hunt.md` and `findings/`

`bughunter notebook <target>` reads local files only (`scope.json`, `assets.json`,
`endpoints.jsonl`, `findings.jsonl`), with no card, no scope guard and no HTTP client.
Nothing runs it automatically, so re-run it after a recon or a hunt. Without the workspace
it exits 2 and creates nothing (run `bughunter recon <target>` first). It prints one line per
file: `created`, `updated`, `unchanged` or `stale`.

- **`hunt.md`**, the living hunt checklist. It holds the scope as text (`scope.json` stays
  authoritative), then the assets ranked **P1 / P2 / P3** by an integer score. The score
  counts a live host, authenticated endpoints, `id` path parameters, nuclei signals,
  fingerprinted stacks, input surfaces and non-standard ports; a clone is counted on its
  representative. For each asset it lists the static checklists of
  `src/bughunter/skills/hunt/` that match its stack and surfaces: passive and active ones in
  the main block, mutating ones only in a separate human opt-in block (their checks are
  printed with `--show-mutating`, which enables nothing), then the findings table. Your own
  sections (`Program rules (human)`, `Leads and notes (human)`, `Journal (human)`) sit around
  the generated blocks.
- **`leads.json`** and the `Candidate leads (generated)` block of `hunt.md`: candidate
  (target, vulnerability class) pairs, each with the id of the rule that routed it. bughunter
  evaluates the surface-to-class table of `src/bughunter/skills/vuln/` on the recon already
  captured: parameter names, paths and response media types from `endpoints.jsonl`, response
  headers, tech and CNAMEs from `assets.json`. **Candidates are not findings**: nothing is sent
  to compute them and no model is called. Each target is re-checked against `scope.json` and
  dropped when it is out of scope or excluded; an absent or invalid `scope.json` gives no lead
  at all. The confidence (`high` for a parameter, `medium` for an endpoint, `low` for a whole
  host) is the granularity of the signal, not a score. `leads.json` is rewritten on every run
  when its bytes change. An older `hunt.md` without this block is left as it is: paste a bare
  `leads` marker pair to show it.
- **`findings/<id>.md`**: one YesWeHack / HackerOne submission draft per confirmed finding
  (validated, independent CONFIRMED verdict) whose raw request, response and validator
  evidence exist under `raw/`. A draft holds the facts (title, asset in scope, endpoint, CWE,
  WSTG, and bughunter's own severity, which is not a CVSS score) and the evidence refs to
  attach by hand. Nothing is ever submitted.
- **Your edits survive.** Only the content between bughunter's `<!-- bughunter:begin … -->` /
  `<!-- bughunter:end … -->` markers is regenerated. Human text edited inside a block is moved,
  unchanged, right after it. A malformed marker pair makes bughunter refuse that file (exit 2,
  bytes unchanged). A draft whose finding is no longer eligible is left intact and reported
  `stale`; nothing is ever deleted.

### User-Agent (per workspace)

Every request to a target carries the workspace's User-Agent: the internal HTTP client, the
recon tools, the MCP server's tools.

```bash
bughunter user-agent acme.com                 # the resolved User-Agent and its source
bughunter user-agent acme.com --set "<UA>"    # stored in workspaces/bughunter_acme.com/scope.json
bughunter user-agent acme.com --unset         # back to config.toml / environment / default
```

- **Precedence, deliberate:** `scope.json` `user_agent` > `config.toml` `user_agent` >
  `BUGHUNTER_USER_AGENT` > built-in fallback. The workspace identity beats the global config,
  which beats the environment (for example the value a harness manifest sets). This is the
  reverse of `rps`, where `BUGHUNTER_RPS` beats the file (`model` / `routing` have no
  environment variable).
- The value must be 1 to 256 printable ASCII characters. A refused value is never echoed;
  an invalid `BUGHUNTER_USER_AGENT`, when it is the one in use, stops the command (exit 2).
- `user-agent` needs an existing `scope.json` (exit 2 otherwise, nothing created) and works
  offline. `scope.md` shows the value read-only: editing `scope.md` has no effect. A running
  `mcp serve` or `hunt` keeps its User-Agent until restarted.

### Provider setup (`bughunter setup`)

Configures the LLM the CLI uses (full walk-through: [Get Started](#get-started), step 2):

```bash
bughunter setup                                              # interactive, in a terminal
bughunter setup --provider anthropic --key-stdin < ./anthropic.key
bughunter setup --provider openai-compatible --endpoint http://127.0.0.1:11434/v1 \
    --model-id <model-tag> --card-name local                 # a local server, no key
```

- **Anthropic** (a shipped Claude card), or **a local / OpenAI-compatible endpoint**, for which
  `setup` writes the card `~/.config/bughunter/models/<card-name>.yaml`.
- **No option ever carries a key.** It is typed at a hidden prompt (getpass), or read from a
  pipe or a file with `--key-stdin`, then stored in `~/.config/bughunter/credentials.env`
  (`0600`). Key precedence: shell environment > `./.env` > `credentials.env`. Every entry in
  that file must be a `*_KEY` / `*_TOKEN` name with a valid value, and the file must stay a
  regular file (not a link) of mode `0600` or stricter; otherwise the whole file is ignored,
  with one warning on stderr.
- In an existing `config.toml`, only the top-level `model` line is ever edited. Re-running
  with the same answers writes nothing. `setup` sends no request.

### Campaign mode (semi-autonomous, human-in-the-loop)

`campaign` chains recon → leads → hunt/validate (with deterministic feedback between
attempts) on its own, and **pauses at human checkpoints**. It **never submits anything**
(there is no submit/send command; the report is a local file to review and submit by hand)
and **never leaves scope**: every item is admitted against `scope.json`, re-checked before
each dispatch, and every request still goes through the scope guard. It needs an explicit
`workspaces/bughunter_<target>/scope.json` (and `accounts.json` for the verticals, below).

```bash
M=claude-opus
bughunter --model $M campaign run acme.com      # config is FROZEN here
bughunter campaign status acme.com [--json] [--tokens]  # read-only, no model/lock
bughunter campaign review acme.com [<ck_id>] [--json]
bughunter campaign approve acme.com <ck_id> --all          # or --only '#1,#3'
bughunter campaign approve acme.com <ck_id> --reject '#2'  # approve the rest
bughunter campaign reject  acme.com <ck_id> [--note "…"]   # reject every item
bughunter --model $M campaign resume acme.com [--extend N]
bughunter campaign requeue acme.com <wi_id>      # a needs_human item, scope re-checked
bughunter campaign discard acme.com <wi_id>[,<wi_id>…]
bughunter campaign report  acme.com              # (re)write workspaces/bughunter_<t>/reports/…
```

- **Default gates** (`--gates` absent): `after_recon` (approve newly *discovered* assets
  before their own recon; only opens if something was discovered), `before_hunt` (approve
  each lead before its first hunt), `before_report` (choose the confirmed findings that go
  into the local report). `--gates a,b` replaces the default; `--gates none` is refused
  with `--enable-mutation` or `--enable-second-order`, which always need `before_hunt`.
- **Workflow**: `run` → exit 10 → `review` → `approve`/`reject` → `resume` … until exit 0.
  The report lands in `workspaces/bughunter_<target>/reports/<campaign>-NN.{md,json}`, marked NOT SUBMITTED.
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
  `workspaces/bughunter_<t>/.campaign.lock`; `status`/`review` work while a campaign is running.
- **Per-phase model cards (optional)**: `surface`, `hunt` and `validate` can each run on
  their own card, with flags placed BEFORE the command, like `--model`:
  `--routing <name|file.yaml>` (free tier labels -> cards; the name `example` is
  `models/routing/example.yaml`) and/or `--model-surface|--model-hunt|--model-validate
  <name|card.yaml>`. Per phase the first given wins: `--model-<phase>` > routing `phases` >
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
  `workspaces/bughunter_<t>/campaign_cards.jsonl` (cards per phase, the trajectory `run_id` of each card,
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
R=example   # models/routing/example.yaml: surface on Claude Haiku, hunt/validate on Claude Opus
bughunter --routing $R campaign run acme.com
bughunter --routing $R campaign resume acme.com
bughunter --routing $R --model-validate claude-sonnet \
    campaign resume acme.com --reroute          # validate moves to Sonnet: explicit, recorded
bughunter --routing $R --model-validate claude-sonnet \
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
bughunter runner run     --config $C [--once]   # the supervisor (systemd runs it)
bughunter runner status  --config $C [--json]   # heartbeat, kill, HALT, meter, targets
bughunter runner review  --config $C [--json]   # what waits for a human, with commands
bughunter campaign review|approve|reject acme.com <ck_id> …   # your decision
bughunter runner requests --config $C [--target acme.com] [--last N] [--json]   # request journal
bughunter runner stop    [--config $C]          # graceful stop (STOP, consumed)
bughunter runner release --config $C --target acme.com   # clear a suspension
bughunter runner release --config $C --budget            # remove the budget HALT
bughunter runner kill   [--target acme.com] [--reason "…"]   # kill-switch
bughunter runner unkill [--target acme.com]                  # human only
bughunter runner kill   --llm [--target acme.com]   # LLM stop: only what the model drives
bughunter runner unkill --llm [--target acme.com]   # human only
bughunter runner egress --config $C [--egress-mode allowlist] > 50-egress.conf   # review, install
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
`<runner root>/.runner/KILL_LLM` (global) or `workspaces/bughunter_<t>/KILL_LLM` (one target), plus
`$BUGHUNTER_LLM_KILL_FILE` when set; it is independent of the kill-switch (`kill`/`unkill` without
`--llm` never touch it; both engaged ⇒ exit 14) and only a human lifts it. An `unkill` whose path
is really another stop's flag (a variable aliasing it, links and `..` resolved) exits 2 and lifts
nothing; `kill` always engages the default path. The runner stays up,
launches approved recon only, and `mcp serve` answers `refused [LLM_STOP]` until the lift.

#### Cost cap (optional)

Two caps, both off by default: a rolling 24 h cap of the unattended runner, and a cap of ONE
attended `hunt` (`--max-cost`, below). Both need what the model costs, declared in its
**card**. Every shipped `models/claude-*.yaml` card carries a USD `tariff`
with Anthropic's published per-1M-token prices (Opus 5.5 $4.00 / $20.00, Sonnet 5.5
$2.00 / $10.00, Haiku 5.5 $0.10 / $0.50) and its prompt-cache prices: verify the live prices
and adjust before relying on a cap. No price is ever fetched at run time:

```yaml
tariff:                     # optional; absent or null = NO tariff (never 0)
  currency: USD
  input_per_mtok: "4.00"    # per 1 000 000 prompt tokens — quoted decimal (Opus 5.5)
  output_per_mtok: "20.00"  # per 1 000 000 generated tokens (reasoning included)
  # every key below is optional; a price left out is billed HIGHER, never as a discount
  cache_read_per_mtok: "0.20"      # absent: the full input price
  cache_write_per_mtok: "5.00"     # 5-minute cache entry; absent: 1.25 × input
  cache_write_1h_per_mtok: "8.00"  # 1-hour cache entry; absent: at least 2 × input
  region_multiplier: "1.1"         # every price, if inference is pinned to a region; absent: 1
  # long_prompt_over_tokens / long_prompt_multiplier: two whole numbers, together or not at
  # all — above that many prompt tokens (cache included) every price is multiplied (Haiku 5.5)
```

and the 24 h cap in the runner config (both keys or neither): `budget.cost_per_24h: "10.00"` and
`budget.cost_currency: USD` — global (all targets, all cards), rolling 24 h.

- Quote the amounts: anything unquoted (a YAML integer included) is refused; no leading zero
  (YAML reads an unquoted `010` as 8). An unknown, missing or duplicate key is refused too (a
  card with a `tariff` key is read as strict YAML).
- Declare an **upper bound**: per-call fees and surcharges outside these keys are not modelled,
  nor is the cached-token discount of an OpenAI-compatible provider. The 24 h cap never relies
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
  (64 000 prompt tokens × $5/Mtok, all written to the cache, + 8 192 output tokens × $20/Mtok)
  × 1.1 ≈ **$0.53**, so a cap below ~$5.50 admits fewer than 10 calls.
- **How Anthropic bills**: per token, at the card's model price, metered from the response's
  `usage` block. Reasoning tokens are billed as output and are part of the declared completion
  tokens. Cached tokens are counted at their own price: reads, 5-minute writes and 1-hour
  writes; a write whose lifetime is not stated is counted at the 1-hour price.
- **No provider-supplied cost**: the Anthropic response reports token `usage`, not a dollar
  amount, so the cap computes cost itself as declared tokens × the card's tariff. Set a
  spending limit on the Anthropic key in the console: that is the real backstop.
- Cap reached (or meter unreadable, or not a regular file): exit 20, the campaign is paused,
  the runner poses `HALT` and launches nothing until a human runs `runner release --budget`.
  Nothing resumes by itself.
- `runner status` shows `cost (24 h): used/cap CUR` (used includes the reservations).

**One `hunt`: `--max-cost` and the early stop.** With a tariff, an attended `hunt` counts its own
model calls, in memory, and prints `model cost: …` at its end:

```bash
bughunter hunt target.com --max-cost 2.00     # HARD cap of this run, in the tariff's currency
```

- **Hard**: before each model call, its worst case (whole prompt written to the cache, full
  output) must fit in what is left; otherwise the call is not sent. The run therefore stops a
  little BELOW the cap. On Opus a worst case is $0.25 to $0.55: give **at least $1**. A cap
  smaller than one call sends nothing to the model.
- **Clean stop**: findings, escalations and the trajectory are already saved, the reason is
  the last step of the trajectory and the `stopped: …` line, and the **exit code is 20**. The
  deterministic auto-hunt pass, which calls no model, still runs. No default cap.
- **Early stop** of a track (one goal, or one point of a vertical) that learns nothing new:
  `--stall-calls 40`, `--stall-cost 0.30`, `--stall-seconds 300` (the defaults), each counted
  **since the last new observation**, `0` = off. A newly recorded finding is progress, and so
  is one refused for a NEW reason; the same refusal, the same draft or the same error page
  again is not. The next vertical still runs; the exit code stays 0. `--max-steps` (at most 20) is reached before 40 calls.
- An invalid amount, or `--max-cost` / `--stall-cost` with a card without a tariff: exit 2,
  nothing sent. A hunt that uses no model (auto-hunt only) ignores these flags.

**Not covered, by design**: `validate`, `surface`, attended `campaign run|resume`,
`mcp serve` and `bench` are outside both caps, like the token budget: a paid model used there is
**neither counted nor capped**. `hunt` is outside the 24 h cap: only `--max-cost` limits it.

Deployment on an Ubuntu 24.04 VPS without Docker — dedicated user, `/opt/bughunter`
(`uv sync --frozen --no-dev`), `/etc/bughunter/runner.{yaml,env}` (`root:bughunter 0640`),
the hardened unit [`packaging/systemd/bughunter-runner.service`](packaging/systemd/bughunter-runner.service)
(`systemctl enable --now bughunter-runner`, `journalctl -u bughunter-runner`), the stop /
drain / kill semantics, releases and what the kill-switch does not cover — is the runbook
[`packaging/systemd/README.md`](packaging/systemd/README.md). The repo never installs the
unit. Docker is documented there as an option only; the kernel egress drop-in rendered by
`runner egress` is its §9. On the VPS, the unit sets
`BUGHUNTER_STATE_DIR=/var/lib/bughunter/state`: targets live in
`/var/lib/bughunter/state/bughunter_<target>/`, the runner state in
`/var/lib/bughunter/state/.runner/` (see [Where bughunter writes](#where-bughunter-writes)).

### MCP server — drive the same engine from Claude Code, ChatGPT, Pi, OpenCode, Qwen Code

bughunter is a **provider-agnostic engine** that this build drives with Claude cards. Besides
the built-in `hunt` loop (model card), it can be driven by an **external MCP client**
(Claude Code, ChatGPT, Pi, OpenCode, Qwen Code) over a single stdio server — the engine, the
`scope_guard` and the skills are shared, and nothing about the built-in path changes.

```bash
# Preview what WOULD be exposed (and what is hidden until --enable-mutation):
bughunter mcp doctor acme.com
bughunter --model claude-opus mcp doctor acme.com

# Serve the scope-gated tools over stdio (JSON-RPC; stdout is the protocol channel):
bughunter mcp serve acme.com            # no model: probe/recon tools only
bughunter --model claude-opus mcp serve acme.com   # + surface / hunt / validate on that card
bughunter --model <card> mcp serve acme.com --enable-mutation   # allow auth/login
bughunter mcp serve acme.com --runner-config /etc/bughunter/runner.yaml  # + runner_status
BUGHUNTER_TARGET=acme.com bughunter mcp serve   # no positional: the target comes from the env
```

`mcp serve` never reads the `model` / `routing` of `config.toml`: without `--model` it is
model-free, which is how the harnesses below run it (their own model is the brain). It serves
the workspace `workspaces/bughunter_<target>/` of its working directory
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when set) and refuses to start without its
`scope.json`: launch the client from the folder
that holds it, after one `bughunter recon <target>` there.

Exposed tools: `status`, `recon`, `surface`, `hunt`, `validate`, `http_probe`,
`idor_probe`, and (only with `--enable-mutation`) `auth_login`. `surface` / `hunt` /
`validate` need a card. `recon` takes no URL: it covers the scope loaded from `scope.json`
(options: `nuclei`, `crawl`) and writes `endpoints.jsonl`, `assets.json` and `recon.md`. The
CLI-only offensive verticals (`cmdi_probe`, `xss_probe`, `sqli_probe`, and the mutating
`csrf_probe`) are **never** exposed over MCP — IDOR stays the only MCP vulnerability family.
**Every `tools/call` passes the scope gate in code before any network egress** — an
out-of-scope host/path is refused before a single request is sent, the server refuses to
start without a loaded scope, mutating tools are off by default, and credentials never leave
the server (probes take identity **labels**). It is stdio JSON-RPC — no HTTP server, no
socket, no DB.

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

Ready-made client bundles (one server, five front-ends — see [`packaging/`](packaging/)).
Every manifest is model-free except the ChatGPT connector. The Claude Code, Pi, OpenCode and
Qwen Code ones also register the optional Burp Suite MCP server (`burp`, on loopback, default
`http://127.0.0.1:9876/mcp`; bughunter never reads that entry). The `BUGHUNTER_USER_AGENT` a
manifest sets is only a default: the workspace User-Agent wins (see
[User-Agent](#user-agent-per-workspace)).

| Front-end | Bundle | How the target reaches `mcp serve` |
|---|---|---|
| Claude Code | [`packaging/claude/`](packaging/claude/): project `.mcp.json`, `claude mcp add`, or the plugin [`bughunter-plugin/`](packaging/claude/bughunter-plugin/) | `${BUGHUNTER_TARGET}` / the plugin's `userConfig.target` |
| ChatGPT | [`packaging/chatgpt/`](packaging/chatgpt/): connector config + preamble (serves with `--model models/claude-opus.yaml`, so it needs the Anthropic key) | replace `<TARGET>` in the connector's arguments |
| Pi | [`packaging/pi/`](packaging/pi/): `mcp.json` → `.pi/mcp.json` or `~/.pi/agent/mcp.json`; Pi has native MCP | `BUGHUNTER_TARGET` in the server's `env` (Pi expands `${VAR}` only in `env` / `headers`, never in `args`) |
| OpenCode | [`packaging/opencode/`](packaging/opencode/): `opencode.json` (`mcp.servers`) | `{env:BUGHUNTER_TARGET}` in `command` |
| Qwen Code | [`packaging/qwencode/`](packaging/qwencode/): `settings.json` → `.qwen/settings.json` (`mcpServers`) | `${BUGHUNTER_TARGET}` in `args` |

An unset or empty target makes the server refuse to start (exit 2). Each folder's README
covers the copy, the validation (`claude plugin validate`, `pi mcp list`, `opencode mcp list`,
`qwen mcp list`), the Burp port and the instruction preamble.

**The Claude Code plugin** drives the pipeline with exactly seven slash commands: `/scope`,
`/recon`, `/notebook`, `/hunt`, `/validate`, `/report`, `/campaign`. Claude Code is the brain
(OAuth): no API key, no card. `/recon` takes **no URL**: it recons the scope loaded from
`workspaces/bughunter_<target>/scope.json`, and a new asset is added to that file by hand first.
`/notebook` runs the offline `bughunter notebook`. There is no surface slash command:
prioritisation comes from `hunt.md`, and `/hunt` without an argument shortlists IDOR
candidates from `endpoints.jsonl` following `src/bughunter/skills/surface/SKILL.md`. Only IDOR
is exposed, mutation is OFF, and nothing is ever submitted.

### Where bughunter writes

bughunter can be started from any folder (a Claude Code project, a terminal, a VPS unit):

- **Workspace** — each target lives in `./workspaces/bughunter_<target>/` of the current folder:
  `scope.json`, the generated read-only view `scope.md`, `endpoints.jsonl`, `assets.json`,
  `recon.md`, `hunt.md`, `findings/`, the other ledgers (`findings.jsonl`,
  `trajectories.jsonl`…), `raw/` evidence, `accounts.json` (yours), campaign files and
  `reports/`. Refs stored in the ledgers stay relative (`workspaces/bughunter_<t>/raw/…`). The benchmark
  uses `./workspaces/bughunter_bench/` (a target named `bench` shares it). Both are gitignored
  (`workspaces/`; the legacy `bughunter_*/` stays ignored).
- **Runner root** — the GLOBAL `.runner/` state (kill / LLM-stop / `HALT` / `STOP` flags,
  token and cost meters, request caps and journals, runner lock and events) lives in
  `$XDG_STATE_HOME/bughunter/.runner/` (default `~/.local/state/bughunter/.runner/`), never in
  the current folder: one runner per user, and a global `runner kill` stops every workspace.
  Per-target flags (`workspaces/bughunter_<t>/KILL`,
  `workspaces/bughunter_<t>/KILL_LLM`) stay in the workspace.
- **`BUGHUNTER_STATE_DIR`** (VPS, Docker) — when set, it is BOTH the workspace parent and
  the runner root (`$BUGHUNTER_STATE_DIR/bughunter_<t>/`, `$BUGHUNTER_STATE_DIR/.runner/`).
  The systemd unit sets `/var/lib/bughunter/state`, the compose file `/app/state`.
- **Model cards** — looked up by NAME (see [Get Started](#get-started)); `status` / `doctor`
  list the cards of every folder with their origin, MCP the shipped ones. A `./models` of the
  current folder is never consulted (`--model` / `--routing` still take any path).
- **User config** — `~/.config/bughunter/` (`config.toml`, `credentials.env`, optional
  `models/`, `skills/`, `wordlists/`) is read. Only `bughunter setup` writes there: it creates
  the folder (`0700`) and `config.toml` when absent, edits only the top-level `model` line of
  an existing `config.toml`, and writes `credentials.env` (`0600`) and
  `models/<card-name>.yaml` when asked.
- `.env` is still read from the current folder.

**Migration from `state/` (upgrading a pre-S5 checkout; nothing is moved automatically).**
Stop the runner first. Outside a VPS the old `state/.runner/` is **no longer read**: a global
KILL / KILL_LLM / HALT posed there **stops nothing any more** — re-engage it with
`bughunter runner kill` (`--llm`) before relaunching; the 24 h token / cost windows restart
from zero. Move each target by hand from the folder you will work in:
`mkdir -p workspaces && mv state/<t> workspaces/bughunter_<t>` (and `state/bench` →
`workspaces/bughunter_bench`).
VPS: see [`packaging/systemd/README.md`](packaging/systemd/README.md).

**Upgrading from a root-level layout (before S10-WS).** Per-target folders used to live as
`bughunter_<target>/` directly in the current folder; they now live in
`workspaces/bughunter_<target>/`. Nothing is migrated: an old folder is simply ignored (never
read, moved or deleted). Move it by hand —
`mkdir -p workspaces && mv bughunter_<target> workspaces/` — or rerun
`bughunter recon <target>`. With `$BUGHUNTER_STATE_DIR` set nothing changes. Refs in a moved
folder keep their old form (`bughunter_<t>/raw/…`): `bughunter notebook` still resolves them;
a campaign report prints them as is. Old folders stay gitignored (`bughunter_*/`).

### Scope

`workspaces/bughunter_<target>/scope.json` is the single source of truth, enforced in code:

```json
{ "assets": ["*.acme.com", "https://api.acme.com"], "exclusions": ["admin.acme.com"] }
```

A bare `recon acme.com` auto-creates it from the target. A wildcard `*.acme.com` matches
**sub**domains only (not the apex), the YesWeHack convention. Every host a recon tool
discovers is re-checked against the scope before it is probed. Optional keys:
`time_windows`, and `user_agent` (set with `bughunter user-agent`, see above).

**Typed assets.** An entry of `assets` is a bare string, scanned, or an object
`{asset, type, value}`:

```json
{ "assets": [
    "*.acme.com",
    { "asset": "https://api.acme.com", "type": "api", "value": "critical" },
    { "asset": "com.acme.app", "type": "mobile-android", "value": "high" }
  ],
  "exclusions": [] }
```

- `asset` (required): the asset as the program writes it. With the type `web` or `api` it must be
  a host, a wildcard, a URL, an IP or a CIDR.
- `type` (required): a lower-case token (`a-z`, `0-9`, `-`, first a letter, at most 32
  characters). Only `web` and `api` are scanned; any other type is dropped at load.
- `value` (optional): `critical`, `high`, `medium` or `low`, recorded only: it changes nothing yet.
- `tls` (optional): how the certificate of this one target is judged (see "Self-signed
  certificates" below).

bughunter does not translate the labels of a program page: write the `type` yourself. For
YesWeHack labels:

| Label on the program page | `type` to write | Result |
|---|---|---|
| `Web Application` | `web` | scanned |
| `API` | `api` | scanned |
| `Mobile Application iOS` | `mobile-ios` | dropped: `type-not-scannable` |
| `Mobile Application Android` | `mobile-android` | dropped: `type-not-scannable` |
| anything else | a token of your own, such as `other` | dropped: `type-unknown` |

A label copied as is (`"type": "Web Application"`, `"type": "API"`) is refused: the whole file is
rejected and nothing is scanned. Give a mobile app its type: the bare string `com.acme.app` reads
as a host name and would be scanned. `scope.md` lists every dropped entry with its reason, and
`bughunter recon` prints them (the first 10) when it loads the scope. A dropped entry is not an
exclusion: a host that another entry covers stays in scope.

Optional key `identity`: per-program attribution headers, forced on every request like the
User-Agent. Headers only: the User-Agent stays the top-level `user_agent`.

```json
{ "assets": ["*.acme.com"], "exclusions": [],
  "identity": { "headers": { "X-Bug-Bounty": "your-platform-username" } } }
```

At most 16 headers: each name an HTTP token, each value 1 to 256 printable ASCII characters.
On a same-name header `scope.json` wins over `BUGHUNTER_HUNTER_USERNAME`
(`X-Bughunter-Researcher`), which follows the same value rule (exit 2 otherwise). Refused
(`ScopeError`, nothing sent): `User-Agent`, credentials, framing, routing, forwarding and
client-IP headers (`Host`, `Via`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Client-IP`, …),
conditionals (`If-*`), per-request headers and `X-Bughunter-*` other than
`X-Bughunter-Researcher`. `scope.md` lists them read-only.

**Self-signed certificates.** bughunter's own HTTP client (`hunt`, `validate`, the MCP server, the
requests `recon` makes itself) verifies the certificate of every target; an invalid one is refused.
For one target you are allowed to test, say in its asset what to trust instead:

```json
{ "assets": [
    "192.0.2.0/24",
    { "asset": "https://192.0.2.10:8443/", "type": "web", "tls": { "cert": "router.pem" } }
  ],
  "exclusions": [] }
```

- `{"cert": "router.pem"}` (preferred): the server must present exactly this certificate. Its name
  and its dates are not read, so it works for a device whose certificate does not name its address;
  a certificate that changed is refused. To get it, then compare its fingerprint with the device's:
  `openssl s_client -connect 192.0.2.10:8443 </dev/null | openssl x509 > router.pem`.
- `{"ca": "lab-ca.pem"}`: any certificate this authority signed, its name and dates verified.
- `{"insecure": true}`: last resort, nothing is verified and anyone on the path can read and change
  the exchange, cookies and tokens included. Each command that may send requests says on stderr how
  many such origins there are, and `scope.md` marks them.

The choice holds for that exact host and port, whatever the path of the asset, and authorizes
nothing by itself: exclusions, rate and the rest of the scope are unchanged. The asset must be an
`https://` URL without wildcard; there is no option for a wildcard, a CIDR or all targets. The file is
PEM, without its private key; a relative path starts at the folder of `scope.json`. A file that is
missing or unusable stops `recon`, `hunt`, `validate`, `campaign run` and `mcp serve` (exit 2)
before any request.

- **IP / CIDR assets** (`203.0.113.7`, `203.0.113.0/24`, IPv6 too) admit only IP literals
  inside them, with no DNS resolution in the guard; a name asset never admits an IP literal.
  IP / CIDR exclusions work the same way, and every exclusion is checked first.
- **Port exclusions** (`acme.com:8443`, `http://acme.com:8443/`) exclude that host on that port
  only, whatever the scheme. `acme.com:80` or `acme.com:443` also takes the bare host out of
  recon, which probes both ports at once; to keep the other port, add it as a URL asset
  (`https://acme.com/` or `http://acme.com/`).
- **Path exclusions** (`https://acme.com/admin/*`) are matched on the canonical, decoded path,
  case-insensitively: `/%61dmin/`, `//admin/` and `/ADMIN/` are excluded too. A URL with a
  `.` / `..` segment is refused.

### Rules of engagement & rate limiting

- Every outbound request passes the mandatory `scope_guard` (host + path + category +
  rate limit + no-follow redirects). Out of scope ⇒ the request is never sent.
- Identity headers are forced on every request (internal HTTP client, httpx / katana / nuclei /
  ffuf `-H`, nmap `--script-args http.useragent`, the MCP server's tools, the Burp MCP
  transport). The User-Agent is per workspace: `bughunter user-agent <target> --set "<UA>"`
  stores it in `workspaces/bughunter_<target>/scope.json` (`--unset` removes it; no option prints the
  resolved value and its source). `scope.md` shows it read-only: editing it has no effect.
  Precedence: `scope.json` > `config.toml` `user_agent` > `BUGHUNTER_USER_AGENT` > built-in
  default (see [User-Agent](#user-agent-per-workspace)). A running `mcp serve` keeps the
  User-Agent it resolved at start. subfinder and gau only query third-party sources, never
  the target. An optional researcher tag: `BUGHUNTER_HUNTER_USERNAME`.
- Rate limit defaults are conservative; recon tools inherit the same rate + headers.
- One request of bughunter's own HTTP client lasts at most 120 s in all, connection and whole
  answer included, so a server that drips its answer cannot hang `recon`, `hunt` or `validate`.
  `BUGHUNTER_HTTP_TIMEOUT_SECONDS=300` (environment or `./.env`; a number of seconds greater than
  0, anything else is refused, exit 2) changes it. Past it the request fails like any other
  timeout. A single wait still ends after 30 s; waiting for the rate limit is not counted. Only name
  resolution, which keeps the system's own delays, and a TLS exchange that drips behind an
  `https://` proxy can make it last longer. Below about 10 s, slow but healthy answers and
  time-based checks can be cut.
- **No captured raw evidence ⇒ no finding.** A finding requires on-disk request/response
  bytes and is re-tested by an independent validator.

### Test accounts & vulnerability verticals (`hunt` / `validate`)

`hunt`/`validate` drive config-defined verticals, each decided by the CODE from captured
evidence. Put the config in `workspaces/bughunter_<target>/accounts.json` (gitignored — never committed):

```json
{
  "attacker": "A", "victim": "B",
  "identities": { "A": {"Authorization": "Bearer ..."}, "B": {"Authorization": "Bearer ..."} },
  "model_hunt_identities": { "A": ["https://shop.example"], "B": ["https://shop.example"] },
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

`model_hunt_identities` lists the origins (scheme, host, port) each identity may be sent to.
Without it no identity is sent at all, with or without `--as`: `hunt` tests nothing with it, and
`validate` does not re-test a draft that needs one: it stays `draft`, marked
`INCONCLUSIVE:identity_withheld` (exit 0). An origin outside the scope never counts.
A draft whose recorded proof names an identity (both of them for IDOR) is retracted only by a
re-test that got a result while carrying the same label or labels. Any other re-test that does not
confirm it leaves it `draft`, and its mark says why: `INCONCLUSIVE:identity_not_carried` (a label
was not used: check that the vertical names it and that it still holds its session, or its token
for JWT), `INCONCLUSIVE:no_result` (the probe gave no result: server down, request refused, probe
not run), or a more precise reason. Fix it, then re-run `validate`.
A 5xx, a 429 or a 503 that may have hidden the flaw never retracts a draft, whoever its proof names:
the mark is `INCONCLUSIVE:server_error`, `INCONCLUSIVE:rate_limited` or `INCONCLUSIVE:unavailable`
(also for an origin set aside after too many 429 or 503). Re-run `validate` later, with a lower
`BUGHUNTER_RPS` after a 429. When the proof names an identity and the server now refuses that
identity (401 or 403), the mark is `INCONCLUSIVE:session_expired`: renew the session, then re-run.
Any other answer counts as a result: a 404, a 403 to the attack alone, and also a redirect to a
login page or a login page sent as a 200. Renew a session you doubt before you re-run.
**When the scope covers only a path (`https://h/app/`), declare that path**: the bare origin
(`https://h`) is out of scope, and an identity that declares nothing else is not sent.

An identity may also be a cookie exported from the browser (`{"name", "value", "domain", "path", …}`),
or a list of them: it becomes one `Cookie` header, and stderr says so. Only a cookie the browser
would send to **every** origin declared for that label is kept. The others are left out and said by
their rank in the list, never by name or value; `validate` then retracts nothing with that identity,
so remove the foreign cookies from the file. A cookie limited to `/app` needs `https://h/app/`
declared. When in doubt, write `{"Cookie": "name=value"}`.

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
  bughunter --model <card> hunt     <target> --enable-mutation
  bughunter --model <card> validate <target> --enable-mutation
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
`--model`. The step-by-step runbook (a local Juice Shop, two Claude cards, an observation
grid, and the VPS runner acceptance) is [`SHAKEDOWN.md`](SHAKEDOWN.md).

## Layout

See [`PLAN.md`](PLAN.md) for the frozen interfaces, data schemas and the model-card
contract. The codebase is built by the Agent Team in `.claude/agents/`.

## Acknowledgements / Crédits

The vulnerability-class skills (`src/bughunter/skills/vuln/{idor,cmdi,xss,sqli,csrf}/SKILL.md`) — IDOR, command
injection, reflected XSS, **SQL injection**, and CSRF — adapt the detection *methodology*
(what each class is, where it appears, separators/contexts, and filter-bypass techniques) from two
open-source Claude security skill collections. Only the **detection** layer was taken; their
extraction/exploitation layers were deliberately dropped. The methodology was reformulated
into bughunter's binary, evidence-first criteria and its benign-confirmation-only constraint;
no payloads were copied, and no armed payloads are shipped.

- **Claude-Red** — https://github.com/SnailSploit/claude-red — SQLi from
  `Skills/web/offensive-sqli/SKILL.md` (cmdi/xss/csrf from the sibling `Skills/web/offensive-*`).
- **Claude-BugHunter** — https://github.com/elementalsouls/Claude-BugHunter — SQLi from
  `skills/hunt-sqli/SKILL.md` (cmdi/xss/csrf from the sibling `skills/hunt-*`).

The static hunt checklists (`src/bughunter/skills/hunt/*.md`) distil the hunting
*methodology* of a third open-source collection under the same rules: detection layer only,
exploitation layers dropped, no payload copied, reformulated into bughunter's binary,
evidence-first criteria.

- **BugHunterMethodology** — https://github.com/alihussainzada/BugHunterMethodology —
  `Methodology/` (the README flow and its linked pages, commit `d192319`); its XSS "WAF
  Bypass" and "Payloads" pages were deliberately not used. No license file at that commit.

The vulnerability-class detection skills (`src/bughunter/skills/vuln/{cors,jwt,nosqli,open-redirect,path-traversal,ssrf,ssti,subdomain-takeover,xxe}/SKILL.md`)
and their surface-to-class map (`src/bughunter/skills/vuln/_class_map.json`) distil public
detection methodology under the same rules: detection layer only, exploitation layers
dropped, no payload copied, reformulated into bughunter's binary, evidence-first criteria
with benign confirmation only. The exact pages used are listed in the `source` field of
each skill's frontmatter.

- **PortSwigger Web Security Academy** — https://portswigger.net/web-security
- **OWASP Web Security Testing Guide (WSTG)** — https://owasp.org/www-project-web-security-testing-guide/
- **OWASP Cheat Sheet Series** — https://cheatsheetseries.owasp.org/
- **HackTricks** — https://book.hacktricks.wiki/ — methodology pages only.
- **PayloadsAllTheThings** — https://github.com/swisskyrepo/PayloadsAllTheThings — methodology and detection sections only; its payload lists and Intruder files were deliberately not used.

## License

Proprietary — all rights reserved. See [`LICENSE`](LICENSE). Use the tool only against
targets you are explicitly authorized to test; unauthorized access is illegal (in France,
arts. 323-1 et seq. of the Code pénal).
