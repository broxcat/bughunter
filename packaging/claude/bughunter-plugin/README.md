# bughunter — Claude Code plugin

Drives bughunter's authorized web bug-bounty research from Claude Code. **Claude Code is the
brain** (OAuth); the bughunter MCP server runs **model-free** and exposes the engine's
deterministic, read-only tools. The methodology is **not** duplicated here — it lives in the
engine's skills (`src/bughunter/skills/**`), which the slash commands reference as the single
source of truth. There is no API key or card needed for this flow.

## Rules of engagement

- **Authorized testing only.** Test exclusively assets you are authorized to test.
- **In-scope only.** Scope is enforced in code (`security/scope_guard.py`,
  `workspaces/bughunter_<target>/scope.json`). The commands never bypass the guard or widen
  scope.
- **Non-destructive PoC.** Read-only probes; benign evidence only. Mutation is OFF.
- **The workspace User-Agent applies.** `bughunter user-agent <target>` shows it; the
  commands never change it.
- **No exfiltration.** Redact tokens, cookies, session ids and other users' PII. Reference
  on-disk evidence refs; never paste raw secrets. Never submit a report to any external
  service.

## The pipeline

`/scope` → `/recon` → `/notebook` → `/hunt` → `/validate` → `/report`, plus `/campaign`.
Each command is a thin façade over one step: it drives the matching MCP tool or offline CLI
command and points at the skills — no hunting logic or payloads live in the markdown.

| Command | What it does |
|---------|--------------|
| `/scope <asset>` | MCP `status`; is the asset in `scope.json`? Out of scope ⇒ clean refusal |
| `/recon` | MCP `recon`; summarises `endpoints.jsonl`, `assets.json`, `recon.md` |
| `/notebook` | `bughunter notebook <target>` (offline, the only pre-approved command); summarises `hunt.md` and `findings/` |
| `/hunt` | reads `hunt.md`; IDOR shortlist, `idor_probe` on one endpoint, or the checklist of a non-IDOR item |
| `/validate` | confirms or rejects a `findings/` draft from captured evidence |
| `/report` | `bughunter report <target>` + confirmed `findings/*.md` ⇒ a redacted draft, never submitted |
| `/campaign` | relays `bughunter campaign status\|review\|approve\|reject\|resume`; the human decides |

The active target is the one the server was started for (`userConfig.target`, shown on the
`target:` line of the `status` tool). Its workspace is `workspaces/bughunter_<target>/` in the
folder where Claude Code runs (`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that is set):

```
workspaces/bughunter_<target>/
├── scope.json          # the authorized scope — edited by the human only
├── scope.md            # generated read-only view of scope.json
├── endpoints.jsonl     # endpoint ledger            (/recon)
├── assets.json         # assets + technologies      (/recon)
├── recon.md            # recon view                 (/recon)
├── hunt.md             # ranked hunt checklist      (/notebook)
├── findings/           # finding drafts             (/notebook, /validate, /report)
└── raw/                # on-disk evidence, cited by ref only
```

## What it exposes to Claude Code

- **MCP tools (model-free):** `status`, `recon`, `http_probe`, `idor_probe` run.
  `surface`/`hunt`/`validate` appear in the catalog but need a model card to execute the
  engine's own ReAct loop — in this flow Claude Code does that reasoning itself from the
  skills. Mutating tools (`auth_login`) are hidden unless the server is started with
  `--enable-mutation`. IDOR is the only vertical exposed; XSS/SQLi/CMDi/CSRF stay CLI-only.

## Install

See [`../README.md`](../README.md) for the three install options, the Burp MCP wiring, and
the CVP note. To try the plugin for one session, start Claude Code in your working folder
with `claude --plugin-dir <checkout>/packaging/claude/bughunter-plugin`.

Validate with `claude plugin validate ./bughunter-plugin` (MCP checks need Claude Code
v2.1.281+).
