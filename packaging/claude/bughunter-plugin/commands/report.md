---
description: Compile confirmed, redacted findings of workspaces/bughunter_<target>/ into a draft write-up for the human — never submitted anywhere.
argument-hint: "[finding id, optional]"
---

Assemble a human-reviewable report from **confirmed** findings for the active target
(`$ARGUMENTS` selects one finding; omit it for all).

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. Run `bughunter report <target>` (offline: findings sorted by severity) and read the
   drafts in `workspaces/bughunter_<target>/findings/*.md`. Follow the finding rules in
   `src/bughunter/AGENTS.md` and the skill of the vuln class
   (`src/bughunter/skills/vuln/idor/SKILL.md` for IDOR), relative to the bughunter checkout.
   Never invent a finding or upgrade its severity.
2. Keep only findings whose `evidence.captured` is true, with real
   `request_ref`/`response_ref`. Drop everything else, and say what was dropped.
3. Write a non-destructive PoC draft: endpoint, impact, reproduction steps that cite the
   on-disk evidence refs. Redact every token, cookie, session id and other users' PII — cite
   the refs, never paste raw bytes.
4. This is a **draft for the human only**, shaped like a YesWeHack / HackerOne report. Do
   not submit it to any bug-bounty platform, issue tracker or external service, and do not
   exfiltrate evidence. The human decides what to do with it.
