---
description: Hunt one endpoint for IDOR (cross-user access) using the engine's idor_probe, following the IDOR skill.
argument-hint: <endpoint or candidate from /surface>
---

Test `$ARGUMENTS` for IDOR — insecure direct object reference / broken access control.
The decision criteria are owned by the skill; do not restate payloads or logic here.

1. Read `src/bughunter/skills/vuln/idor/SKILL.md` and follow it step by step. It defines the
   preconditions (two identity **labels**, each owning an object id) and the
   no-evidence-no-finding rule.
2. Drive the engine's `idor_probe` MCP tool with the endpoint `url_template` (the id
   replaced by `{id}`), `id_self`/`id_other` and the `identity_self`/`identity_other`
   labels. The tool runs self→self, self→other and other→other and writes raw evidence to
   disk. **Pass identity labels only — never a raw token or cookie.**
3. A finding exists only when `facts.cross_user_access` is true with captured
   request/response refs. Otherwise report "not confirmed" and stop.
4. **Redact** evidence in anything you show the user: no tokens, cookies, session ids, or
   other users' PII — reference the on-disk `request_ref`/`response_ref` instead.

Only IDOR is exposed to Claude Code. XSS/SQLi/CMDi/CSRF stay CLI-only. Never submit a
report anywhere, and never enable mutating tools from here.
