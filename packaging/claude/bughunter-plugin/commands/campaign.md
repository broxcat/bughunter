---
description: Drive the semi-automatic, human-in-the-loop campaign flow — surface checkpoints to the human; decide nothing for them.
argument-hint: "[status|review|approve|reject]"
---

Relay the CLI campaign flow (run → review → approve/reject → resume) for the active target.
The engine proposes at checkpoints, **the human decides**. Never approve, reject or widen
anything on the user's behalf.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. **Show state.** The campaign lives in `workspaces/bughunter_<target>/campaign.json`. Use the
   read-only commands (no model, no network):
   - `bughunter campaign status <target>` — items and pending checkpoints.
   - `bughunter campaign review <target>` — the pending checkpoint in detail.
   Present each pending checkpoint clearly (what the engine wants to do next, on which
   in-scope endpoint, with which identity labels), redacting any evidence.
2. **Carry the human's decision only.** When — and only when — the user explicitly decides,
   run `bughunter campaign approve …` or `bughunter campaign reject …` to record it, then
   `bughunter campaign resume <target>` to continue. If the user does not decide, stop and
   wait.
3. **Advancing needs a model card.** `campaign run` / `campaign resume` drive the LLM
   through the card configured by `bughunter setup` (a separate API flow, not this
   model-free Claude Code server). Say so plainly rather than trying to run it through MCP.

Always in scope, mutation OFF, never submit. The checkpoint is the human's to resolve.
