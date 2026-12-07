# bughunter — Claude Code bundle (Livrable B)

Registers the bughunter MCP server with Claude Code and points Claude at the **existing**
methodology. This is the same stdio server as Livrable A (`bughunter mcp serve`) and the
same one the ChatGPT connector uses — one engine, interchangeable brains.

## Prerequisites

- `bughunter` on `PATH` (`uv pip install -e .` or `pipx install .` from the repo root).
- A loaded scope for your target: `state/<target>/scope.json` must exist. Run
  `bughunter recon <target>` once (it derives the file) or write it by hand. **The server
  refuses to start without it.**

## Option 1 — project `.mcp.json` (simplest)

Copy [`.mcp.json`](.mcp.json) to your project root and set the variables, then launch
Claude Code there:

```bash
export BUGHUNTER_TARGET=example.com
export BUGHUNTER_MODEL=models/or-claude-opus.yaml   # optional; defaults to the Claude Opus card
```

`${VAR:-default}` expansion is handled by Claude Code. Claude prompts before using a
project-scoped MCP server the first time (reset with `claude mcp reset-project-choices`).

## Option 2 — `claude mcp add` (one command)

```bash
claude mcp add --scope project --transport stdio bughunter \
  -- bughunter --model models/or-claude-opus.yaml mcp serve example.com
```

Everything after `--` is passed to the server untouched (so bughunter's own flags are not
read as Claude's). Add `--enable-mutation` at the end only to allow the auth/login tools.

## Option 3 — the plugin ([`bughunter-plugin/`](bughunter-plugin/))

A Claude Code plugin that registers the server via a plugin-root `.mcp.json` and declares
a `userConfig` so the target/model are per-install values (`${user_config.target}`), not
hardcoded. Validate it with `claude plugin validate ./bughunter-plugin` (MCP checks need
Claude Code v2.1.281+).

## How the methodology is surfaced (no new skills invented)

bughunter already ships its methodology; this bundle **reuses** it, it does not duplicate
it:

- **Tool descriptions.** Each MCP tool advertised to Claude carries the decision criteria
  from the matching skill (what IDOR cross-user evidence looks like, identities-are-labels,
  no-evidence-no-finding).
- **The engine injects the canonical files.** The server loads
  [`src/bughunter/AGENTS.md`](../../src/bughunter/AGENTS.md) (rules of engagement + finding
  schema) and the triggered [`src/bughunter/skills/**/SKILL.md`](../../src/bughunter/skills)
  into its own agent context — the same files the built-in `hunt` path uses.
- **For Claude's own planning**, point it at those same files in the repo. They are the one
  source of truth; do not copy them into the plugin (that would drift).

## Enabling mutating tools

Off by default. `auth_login` is hidden from `tools/list` and refused unless the server was
started with `--enable-mutation` (append it to `args`). Run
`bughunter --model <card> mcp doctor <target> --enable-mutation` to preview exactly what
that exposes before you turn it on.
