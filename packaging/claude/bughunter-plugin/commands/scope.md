---
description: Check whether an asset is in scope for the active target (workspaces/bughunter_<target>/scope.json) before anything is probed; refuse cleanly when it is not.
argument-hint: <asset>
---

Verify that `$ARGUMENTS` belongs to the authorized scope **before** any probing. This is the
first step of the pipeline: `/scope` → `/recon` → `/notebook` → `/hunt` → `/validate` →
`/report`.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` belongs to another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs); scope is enforced in code, mutation is OFF, and
nothing is ever submitted.

1. Call the MCP `status` tool. Its `target:` line names the active target, and a running
   server proves `workspaces/bughunter_<target>/scope.json` loaded (the server refuses to start
   without it).
2. Decide whether `$ARGUMENTS` belongs to that scope:
   - **In scope** — say so, quote the matching scope entry, and stop: `/recon` is next.
   - **Out of scope** — refuse cleanly. Do not probe it and call no other tool against it.
     Only the human edits `workspaces/bughunter_<target>/scope.json`, by hand; never widen it from this
     chat, never write it on the user's behalf.
3. To explain the scope, read `workspaces/bughunter_<target>/scope.md`: a generated, read-only view of
   `scope.json`. Do not edit it — bughunter regenerates it.

The `scope_guard` in code is the real gate: every outbound request is checked there. This
command only helps the human reason about membership; it never bypasses the guard.
