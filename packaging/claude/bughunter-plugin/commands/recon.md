---
description: Run the deterministic, non-LLM recon pipeline over the in-scope target and summarise the endpoint ledger.
argument-hint: "[base-url or path, optional]"
---

Enumerate the in-scope attack surface using the engine — do not guess endpoints yourself.

1. Call the bughunter MCP `recon` tool for the active target (pass `$ARGUMENTS` as the base
   only if the user gave one; otherwise let the engine use the loaded scope). Recon is
   deterministic and burns no model tokens.
2. Read back a concise summary of the resulting endpoint ledger: counts, which endpoints
   are authenticated, and which carry object-id parameters (IDOR candidates). The raw
   output stays on disk in `bughunter_<target>/`; surface only bounded facts here.
3. Keep every request in scope — the `scope_guard` rejects anything outside
   `bughunter_<target>/scope.json`. Do not fabricate findings; recon only maps surface.

Next step is usually `/surface` to prioritise, then `/hunt` on the top IDOR candidate.
