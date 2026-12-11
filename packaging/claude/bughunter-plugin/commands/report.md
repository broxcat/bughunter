---
description: Compile confirmed, redacted findings into a draft write-up — never submitted anywhere.
argument-hint: "[finding id, optional]"
---

Assemble a human-reviewable report from **confirmed** findings for the active target
(`$ARGUMENTS` selects one finding; omit for all).

1. Read the finding schema and rules of engagement in `src/bughunter/AGENTS.md`, and the
   relevant `src/bughunter/skills/vuln/*/SKILL.md` for the vuln class. Use the engine's
   `status` tool / the on-disk `bughunter_<target>/` ledger as the source of findings — do not
   invent or upgrade a finding's severity.
2. Include only findings with captured evidence (`evidence.captured == true` with real
   `request_ref`/`response_ref`). Drop anything unconfirmed.
3. Produce a non-destructive PoC write-up: endpoint, impact, reproduction steps that
   reference the on-disk evidence. **Redact** every token, cookie, session id and other
   users' PII — cite the evidence refs, do not paste raw bytes.
4. This is a **draft for the human only**. Do not submit it to any bug-bounty platform,
   issue tracker, or external service. Do not exfiltrate evidence. The human decides what
   to do with it.
