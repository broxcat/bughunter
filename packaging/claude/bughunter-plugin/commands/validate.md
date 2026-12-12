---
description: Re-check a draft IDOR finding of workspaces/bughunter_<target>/findings/ against the captured evidence; confirm or reject it with a reason.
argument-hint: <finding id or endpoint>
---

Validate the draft finding for `$ARGUMENTS` — confirm the evidence actually proves
cross-user access, so no false positive survives.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. Read `src/bughunter/skills/validate/SKILL.md` and `src/bughunter/skills/vuln/idor/SKILL.md`
   (relative to the bughunter checkout) and apply their binary criteria. Do not re-derive
   the methodology here.
2. Locate the draft in `workspaces/bughunter_<target>/findings/` and its evidence on disk: the
   `request_ref`/`response_ref` under `workspaces/bughunter_<target>/raw/`. Judge from those refs; do
   not re-send uncontrolled traffic. Re-run `idor_probe` only for a controlled
   re-confirmation that is still in scope.
3. Decide, and give the reason either way:
   - **Confirmed** — only with captured cross-user evidence (self→other returns the other
     user's object, distinct from the other→other control).
   - **Rejected / unconfirmed** — anything else. A `findings/` draft is never promoted
     without captured evidence.
4. Redact all evidence shown to the user: no tokens, cookies, session ids or other users'
   PII. Never submit the finding anywhere.

Next step: `/report`.
