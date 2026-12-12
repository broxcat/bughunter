---
description: Run the deterministic, model-free recon pipeline over the in-scope target and summarise endpoints.jsonl, assets.json and recon.md of workspaces/bughunter_<target>/.
argument-hint: "[nuclei, optional]"
---

Map the in-scope attack surface with the engine — do not guess endpoints yourself.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. Call the bughunter MCP `recon` tool for the active target. It takes no URL: it covers
   the scope loaded from `workspaces/bughunter_<target>/scope.json`. Its only options, set only when
   the user asks: `nuclei: true` (a light nuclei pass) and `crawl: false` (skip crawling).
   To recon another asset, the human must first add it to `workspaces/bughunter_<target>/scope.json`
   by hand. Recon is deterministic and burns no model tokens.
2. It writes three files into `workspaces/bughunter_<target>/`; summarise them, do not dump them:
   - `endpoints.jsonl` — the endpoint ledger: how many endpoints, how many authenticated,
     which carry object-id parameters (the IDOR candidates).
   - `assets.json` — the in-scope assets found and the technologies fingerprinted on them.
   - `recon.md` — the human-readable recon view: point the user at it rather than copying it.
3. Every request stays in scope: the `scope_guard` rejects anything outside
   `workspaces/bughunter_<target>/scope.json`. Recon only maps surface — never present it as a finding.

Next step: `/notebook`, which turns these files into the ranked `hunt.md` checklist.
