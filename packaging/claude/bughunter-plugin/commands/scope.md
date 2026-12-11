---
description: Check whether an asset is in scope for the current target, and help confirm/build bughunter_<target>/scope.json.
argument-hint: <asset>
---

Verify that `$ARGUMENTS` belongs to the authorized scope **before** any probing. The scope
is authoritative and lives in code + `bughunter_<target>/scope.json` — never widen it from this
chat.

1. Call the bughunter MCP `status` tool to read the loaded scope for the active target
   (confirms the server started with a valid `scope.json`).
2. Decide whether `$ARGUMENTS` is in scope:
   - If it clearly matches the loaded scope, say so and stop — it is safe to `/recon`.
   - If it is **out of scope**, refuse cleanly: do not probe it, do not call any other tool
     against it, and tell the user it must be added to `bughunter_<target>/scope.json` by hand
     first. Do not edit the scope on their behalf without an explicit request.
   - If the target has **no** `bughunter_<target>/scope.json` yet, explain that the server
     refuses to start without one, and help the user draft the file (host/path allowlist)
     from the asset they named — but the user confirms the final scope.

The `scope_guard` in code is the real gate: every outbound request is checked there. This
command only helps the human reason about membership; it never bypasses the guard.
