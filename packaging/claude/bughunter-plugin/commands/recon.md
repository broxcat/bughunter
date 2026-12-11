---
description: Run the deterministic, model-free recon pipeline over the in-scope target and summarise endpoints.jsonl, assets.json and recon.md of bughunter_<target>/.
argument-hint: "[base-url, optional]"
---

Map the in-scope attack surface with the engine — do not guess endpoints yourself.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `bughunter_<target>/` in the folder where Claude Code runs (under
`$BUGHUNTER_STATE_DIR` when that variable is set). The server serves that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. Call the bughunter MCP `recon` tool for the active target. Pass `$ARGUMENTS` as the base
   URL only if the user gave one (it must be in scope); otherwise let the engine use the
   loaded scope. Recon is deterministic and burns no model tokens.
2. It writes three files into `bughunter_<target>/`; summarise them, do not dump them:
   - `endpoints.jsonl` — the endpoint ledger: how many endpoints, how many authenticated,
     which carry object-id parameters (the IDOR candidates).
   - `assets.json` — the in-scope assets found and the technologies fingerprinted on them.
   - `recon.md` — the human-readable recon view: point the user at it rather than copying it.
3. Every request stays in scope: the `scope_guard` rejects anything outside
   `bughunter_<target>/scope.json`. Recon only maps surface — never present it as a finding.

Next step: `/notebook`, which turns these files into the ranked `hunt.md` checklist.
