---
description: Drive the semi-automatic, human-in-the-loop campaign flow — surface checkpoints to the human; decide nothing for them.
argument-hint: "[status|review|approve|reject]"
---

Pilot the existing campaign flow (run → review → approve/reject → resume) for the active
target. You are a relay: the engine proposes at checkpoints, **the human decides**. Never
approve, reject, or widen anything on the user's behalf.

1. **Show state.** Use the read-only campaign commands (no model, no network) to surface
   where the campaign stands:
   - `bughunter campaign status <target>` — summary of items and pending checkpoints.
   - `bughunter campaign review <target>` — the pending checkpoint in detail.
   Present each pending checkpoint to the human clearly (what the engine wants to do next,
   on which in-scope endpoint, with which identities), **redacting** any evidence.
2. **Carry the human's decision only.** When — and only when — the user explicitly decides,
   run `bughunter campaign approve …` or `bughunter campaign reject …` to record it, then
   `bughunter campaign resume <target>` to continue. If the user does not decide, stop and
   wait.
3. **Advancing steps needs a model card.** `campaign run` / `campaign resume` drive the LLM
   via a model card (the Anthropic API-key flow, which is separate from this model-free
   Claude Code MCP). Tell the user that explicitly rather than trying to run it through the
   MCP server.

Always in scope, mutation OFF, never submit. The checkpoint is the human's to resolve.
