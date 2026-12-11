# bughunter — Claude Code plugin

Drives bughunter's recon + IDOR research from Claude Code. **Claude Code is the brain**
(OAuth); the bughunter MCP server runs **model-free** and exposes the engine's deterministic,
read-only tools. The methodology is **not** duplicated here — it lives in the engine's
skills (`src/bughunter/skills/**`), which the slash commands reference as the single source
of truth.

## Rules of engagement

- **Authorized testing only.** Test exclusively assets you are authorized to test.
- **In-scope only.** Scope is enforced in code (`security/scope_guard.py`,
  `bughunter_<target>/scope.json`). The commands never bypass the guard or widen scope.
- **Non-destructive PoC.** Read-only probes; benign evidence only. Mutation is OFF by
  default.
- **No exfiltration.** Redact tokens, cookies, session ids and other users' PII. Reference
  on-disk evidence refs; never paste raw secrets. Never submit a report to any external
  service.

## What it exposes to Claude Code

- **MCP tools (model-free):** `status`, `recon`, `http_probe`, `idor_probe` run.
  `surface`/`hunt`/`validate` appear in the catalog but need a model card to execute the
  engine's own ReAct loop — model-free, Claude Code does that reasoning itself from the
  skills. Mutating tools (`auth_login`) are hidden unless the server is started with
  `--enable-mutation`. XSS/SQLi/CMDi/CSRF stay CLI-only and are **not** exposed.
- **Slash commands (thin façades):** `/scope` `/recon` `/surface` `/hunt` `/validate`
  `/report` `/campaign`. Each drives the matching MCP tool / CLI and references the existing
  skills — no hunting logic or payloads live in the command markdown.

## Install

See [`../README.md`](../README.md) for the three install options, the Burp MCP wiring, and
the CVP note.

Validate with `claude plugin validate ./bughunter-plugin` (MCP checks need Claude Code
v2.1.281+).
