# bughunter — Claude Code bundle

Registers the bughunter MCP server with Claude Code and drives it from slash commands.
**Claude Code is the brain** (OAuth): the server runs **model-free** and exposes the
engine's deterministic, read-only tools; Claude Code does the reasoning, using the
**existing** methodology in `src/bughunter/skills/**`. This is the same stdio engine as the
ChatGPT connector and `bughunter mcp serve` — one engine, interchangeable brains.

## Rules of engagement

Authorized testing only · in-scope only (scope enforced in code) · non-destructive PoC ·
mutation OFF by default · redact all evidence · never submit anywhere · no exfiltration.
Full text: [`bughunter-plugin/README.md`](bughunter-plugin/README.md).

## Prerequisites

- `bughunter` on `PATH`, installed for your user from the repo root with
  `./scripts/install.sh` (`uv tool install --editable .`, else `pipx install .`; `--link` adds
  `/usr/local/bin/bughunter`). The `.mcp.json` launches `bughunter` from `PATH`, so it works
  in any project folder, whatever the current directory, without a checkout there.
- A loaded scope for your target: `./workspaces/bughunter_<target>/scope.json` (in the folder where
  Claude Code runs) **must exist** — the server refuses to start without it. Run
  `bughunter recon <target>` once there (it derives the file) or write it by hand.
- There is no API key or card needed for this flow — Claude Code is the model. The
  `.mcp.json` names no model, and `mcp serve` ignores the `model` / `routing` of
  `~/.config/bughunter/config.toml`.
- The workspace User-Agent applies to every request (`bughunter user-agent <target>` shows
  it); the `BUGHUNTER_USER_AGENT` of the `.mcp.json` is only a fallback.

## What Claude Code sees

**MCP tools (model-free):**

| Tool | Runs model-free? | Notes |
|------|------------------|-------|
| `status` | ✅ | loaded scope, recon tools present, mutation flag |
| `recon` | ✅ | deterministic endpoint enumeration (no tokens) |
| `http_probe` | ✅ | GET one in-scope URL → safe facts |
| `idor_probe` | ✅ | cross-user IDOR test, writes raw evidence to disk |
| `surface` / `hunt` / `validate` | ⚠️ catalogued | need `--model <card>`; model-free, Claude Code reasons from the skills instead |
| `auth_login` | ❌ hidden | mutating; only with `--enable-mutation` |

Only **IDOR** is exposed as an offensive probe. XSS/SQLi/CMDi/CSRF stay CLI-only and are
**not** exposed to Claude Code. Mutation is OFF by default.

**Slash commands** (thin façades — no hunting logic or payloads in the markdown; they drive
the tools/CLI and reference the skills), one per pipeline step:

`/scope` → `/recon` → `/notebook` → `/hunt` → `/validate` → `/report`, plus `/campaign`.

| Command | Drives | Reads / writes in `workspaces/bughunter_<target>/` |
|---------|--------|-----------------------------------------------------|
| `/scope <asset>` | MCP `status` | `scope.json` (human-edited), `scope.md` (generated view) |
| `/recon` | MCP `recon` | writes `endpoints.jsonl`, `assets.json`, `recon.md` |
| `/notebook` | `bughunter notebook <target>` (offline; the only pre-approved command) | writes `hunt.md`, `findings/` drafts |
| `/hunt` | `idor_probe`, read-only `http_probe` | reads `hunt.md`, `recon.md`, `endpoints.jsonl` |
| `/validate` | the validate + IDOR skills, controlled `idor_probe` | `findings/`, evidence refs under `raw/` |
| `/report` | `bughunter report <target>` | confirmed `findings/*.md` ⇒ redacted draft, never submitted |
| `/campaign` | `bughunter campaign status\|review\|approve\|reject\|resume` | `campaign.json`; the human decides |

The workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs:

```
workspaces/bughunter_<target>/
├── scope.json  scope.md                     # scope (human) + generated view
├── endpoints.jsonl  assets.json  recon.md   # /recon
├── hunt.md  findings/                       # /notebook (offline)
└── raw/                                     # evidence, cited by ref only
```

## Install

### Option 1 — project `.mcp.json` (simplest)

Copy [`.mcp.json`](.mcp.json) to your project root, set the target, launch Claude Code
there:

```bash
export BUGHUNTER_TARGET=example.com
```

Claude Code handles `${VAR:-default}` expansion and prompts before using a project-scoped
MCP server the first time (reset with `claude mcp reset-project-choices`).

### Option 2 — `claude mcp add` (one command)

```bash
claude mcp add --scope project --transport stdio bughunter \
  -- bughunter mcp serve example.com
```

Everything after `--` goes to the server untouched. Append `--enable-mutation` only to allow
the auth/login tools (off by default).

### Option 3 — the plugin ([`bughunter-plugin/`](bughunter-plugin/))

Install the plugin under `~/.claude` (or point a project `.mcp.json` at it). It registers
the server via a plugin-root `.mcp.json` and declares a `userConfig` so the target is a
per-install value (`${user_config.target}`), not hardcoded. It also ships the slash
commands. To load it for one session only, start Claude Code in your working folder with:

```bash
claude --plugin-dir /path/to/bughunter/packaging/claude/bughunter-plugin
```

`claude plugin configure bughunter` shows its options (`target`) and which are unset.
Validate with `claude plugin validate ./bughunter-plugin` (MCP checks need Claude Code
v2.1.281+).

## Burp Suite MCP (optional, alongside bughunter)

Both `.mcp.json` files also register the **official PortSwigger Burp Suite MCP server** as a
second MCP server (`burp`), so Claude Code can see Burp's tools next to bughunter's.

**Prerequisite:** install the **MCP Server** extension from the Burp **BApp Store** and
enable it in Burp's *MCP* tab. By default it listens on `http://127.0.0.1:9876`, serving
Streamable HTTP at `/mcp` — the transport the `burp` entry points at:

```json
"burp": { "type": "http", "url": "${BURP_MCP_URL:-http://127.0.0.1:9876/mcp}" }
```

- **Optional / non-breaking.** If Burp (or the extension) is not running, Claude Code simply
  cannot reach that one server; the `bughunter` server is independent and unaffected. To
  disable Burp entirely, delete the `burp` block, or set `BURP_MCP_URL` to point elsewhere.
- **Different host/port?** Override with `export BURP_MCP_URL=http://127.0.0.1:<port>/mcp`.
- **Claude Desktop / stdio-only clients** cannot use the HTTP transport directly; they need
  PortSwigger's `mcp-proxy` jar (`--sse-url http://127.0.0.1:9876`). See the extension's
  README. Claude Code supports the HTTP transport natively, so no proxy jar is needed here.

## Enabling mutating tools

Off by default. `auth_login` is hidden from `tools/list` and refused unless the server was
started with `--enable-mutation` (append it to the server `args`). Preview exactly what that
exposes first:

```bash
bughunter mcp doctor example.com --enable-mutation
```

## CVP note (Claude for Vulnerability Research / OAuth) vs. the API-key flow

- **This Claude Code flow is OAuth.** Under a CVP grant, access is through Claude Code
  itself — **no API key, no model card** for this path. The server is model-free; Claude
  Code is the brain.
- **The API-key flow is separate, ordinary API usage.** `bughunter --model <card> …`
  (`hunt`, `validate`, `campaign`, the card-driven `surface` ranking and the systemd runner)
  calls the LLM of the card configured by `bughunter setup` (the Anthropic API, or an
  OpenAI-compatible endpoint), with its own key if any. That is a distinct path and is not
  part of this Claude Code bundle.
