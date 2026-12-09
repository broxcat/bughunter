---
description: Re-check a draft IDOR finding against the captured evidence before it is trusted.
argument-hint: <finding id or endpoint>
---

Validate the draft finding for `$ARGUMENTS` — confirm the evidence actually proves
cross-user access, so no false positive survives.

1. Read `src/bughunter/skills/validate/SKILL.md` and `src/bughunter/skills/vuln/idor/SKILL.md`
   and apply their binary criteria. Do not re-derive the methodology here.
2. Re-examine the captured `request_ref`/`response_ref` bytes on disk (via the engine, not
   by re-sending uncontrolled traffic). Re-run `idor_probe` only if a controlled
   re-confirmation is needed and still in scope.
3. Keep or drop the finding:
   - **Confirmed** only with captured cross-user evidence (self→other returns user B's
     object, distinct from the other→other control).
   - Otherwise mark it **rejected / unconfirmed** and say why.
4. **Redact** all evidence shown to the user. Never submit the finding anywhere.

If the server was started **with** a model card you may call the engine's `validate` tool;
otherwise do the check yourself from the on-disk evidence.
