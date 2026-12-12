---
description: Regenerate the offline hunt notebook (workspaces/bughunter_<target>/hunt.md + findings/ drafts) and summarise the best-scored items to hunt next.
argument-hint: "[--show-mutating]"
allowed-tools: Bash(bughunter notebook:*)
---

Turn the recon output into the ranked hunt checklist. This step is **offline**: zero
traffic, zero model tokens — local files only.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. Run with Bash, from the folder where Claude Code runs:
   `bughunter notebook <target>`. Add `--show-mutating` only when the user explicitly asks
   for it: it also lists the checks of the human opt-in (mutating) checklists and enables
   nothing.
2. Summarise `workspaces/bughunter_<target>/hunt.md`: the best-scored assets and checklist items, and
   why they rank high. Point at the file for the full list instead of copying it.
3. List the drafts in `workspaces/bughunter_<target>/findings/` (id, endpoint, status). A draft is not
   a finding until `/validate` confirms it from captured evidence.
4. The checklist methodology lives in the skill checklists `src/bughunter/skills/hunt/`
   (relative to the bughunter checkout): name the checklist an item comes from, do not
   restate it.

If `endpoints.jsonl` is missing, run `/recon` first. Next step: `/hunt` on the top item.
