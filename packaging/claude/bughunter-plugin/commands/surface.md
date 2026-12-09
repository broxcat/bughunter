---
description: Prioritise the recon'd attack surface — rank untested endpoints as IDOR candidates.
argument-hint: "[focus hint, optional]"
---

Rank the script-generated attack surface so the human can pick what to hunt next. Claude
Code is the brain here: the model-free MCP server exposes the facts; you do the reasoning.

1. Read the current endpoint ledger via the bughunter MCP `recon`/`status` tools (run
   `/recon` first if the ledger is empty). Use `http_probe` on individual in-scope URLs only
   when you need a safe, read-only fact to rank them.
2. Follow the methodology in the existing skill — do not invent heuristics here:
   - `src/bughunter/skills/surface/SKILL.md` (how to prioritise untested endpoints)
   - `src/bughunter/skills/vuln/idor/SKILL.md` (what makes a good IDOR candidate)
3. Present a short ranked shortlist: endpoint, why it is a candidate (auth + object-id
   param + not yet `tested_for` IDOR), and the identities/ids it would need.

Stay in scope, surface bounded facts only, and never submit anything. If the server was
started **with** a model card, you may instead call the engine's `surface` tool directly.
