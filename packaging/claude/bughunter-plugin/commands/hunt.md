---
description: Hunt the active target from hunt.md — shortlist IDOR candidates, probe one endpoint with idor_probe, or present the checklist of a non-IDOR item to the human.
argument-hint: "[endpoint | hunt.md item, optional]"
---

Hunt from the notebook. The decision criteria are owned by the skills; do not restate
payloads or logic here.

**Ground rules.** The active target is the `target:` line of the bughunter MCP `status`
tool; its workspace is `workspaces/bughunter_<target>/` in the folder where Claude Code runs
(`$BUGHUNTER_STATE_DIR/bughunter_<target>/` when that variable is set). The server serves
that one target only:
if `$ARGUMENTS` names another target, stop and tell the user to change the plugin's
`userConfig.target`. The workspace User-Agent applies to every request;
`bughunter user-agent <target>` shows it, and it is never changed from this chat. Report
bounded facts only (counts, paths, refs): cite `raw/` evidence by ref, never paste it. Scope
is enforced in code, mutation is OFF, and nothing is ever submitted.

1. Read `workspaces/bughunter_<target>/hunt.md` (missing ⇒ run `/notebook` first) and
   `workspaces/bughunter_<target>/recon.md` for context.
2. Pick the mode from `$ARGUMENTS`:
   - **Empty, or the target itself** — build a short IDOR shortlist from
     `workspaces/bughunter_<target>/endpoints.jsonl`, following `src/bughunter/skills/vuln/idor/SKILL.md`
     and the ranking skill `src/bughunter/skills/surface/SKILL.md` (paths relative to the
     bughunter checkout): endpoint, why it is a candidate
     (authenticated, object-id parameter, not yet tested for IDOR), the identities and ids it
     needs. Stop there; the human picks.
   - **An endpoint, or an IDOR item of `hunt.md`** — follow
     `src/bughunter/skills/vuln/idor/SKILL.md` step by step and drive the MCP `idor_probe`
     tool with the `url_template` (id replaced by `{id}`), `id_self`/`id_other` and the
     `identity_self`/`identity_other` labels. **Pass identity labels only — never a raw
     token or cookie.** A finding exists only when `facts.cross_user_access` is true with
     captured request/response refs; otherwise say "not confirmed" and stop.
   - **A non-IDOR item of `hunt.md`** — present its checklist
     `src/bughunter/skills/hunt/<id>.md` to the human. You send no traffic for it beyond a
     read-only, in-scope `http_probe` to establish a fact. The CLI verticals
     (`bughunter hunt <target>`) need a model card and are launched by the human, not here.
3. Always redact evidence you show: no tokens, cookies, session ids or other users' PII —
   cite the on-disk `request_ref`/`response_ref` instead.

Only IDOR is exposed to Claude Code. Never submit a report anywhere. Next step: `/validate`.
