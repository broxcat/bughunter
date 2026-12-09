# Mass-assignment — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. This is *how to get a BENIGN confirmation that an injected parameter writes
a PROTECTED field* — not a privilege-escalation kit. One deliberate, authorized injected
write per variant, on YOUR OWN object, always with captured evidence, always restored. The
confirmation is ALWAYS a harmless marker landing on a protected field (then restored), NEVER
a real admin/privilege grant or an irreversible escalation.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No real privilege grant** — never actually set yourself admin / elevate for real;
  `role`/`isAdmin` appear only as the CONCEPT, proven with a benign marker value instead.
- **No irreversible escalation** — every write must be undoable; a point without a `restore`
  is rejected before anything runs.
- **Own object only** — the injected write targets the disposable account's own object.
- **Always restore** — the protected field is returned to its baseline value.

## Injected-field forms (benign marker, on your own object)
| Form | Shape (concept) | What it probes |
| --- | --- | --- |
| Extra JSON key | normal body + `{"<protectedField>":"<bhxMARKER>"}` | unlisted keys bound to the model |
| Privileged field (CONCEPT) | `role`/`isAdmin` shown only as concept; send a benign marker to a non-privileged protected field instead | protected attributes autobound |
| Prototype-pollution marker | `{"__proto__":{"bhxMARKER":"1"}}` | `__proto__`/`constructor` keys not rejected |
| Nested object injection | `{"profile":{"<protectedField>":"<bhxMARKER>"}}` | deep-merge binds nested protected keys |

Use a unique, harmless marker (`bhxMARKER`) as the value and read the field back — the proof
is persistence of the marker, not a response echo.

## The control (required)
Send the SAME update WITHOUT the injected field and read the protected field back. On a sound
endpoint the field is unchanged in BOTH runs; a real bug shows it changed ONLY when the
injected key was present. If the control ALSO changes it, the field is legitimately
client-controlled — re-pick a truly protected field.

## Always
- Pass identity **labels**, never tokens/cookies.
- Mutation is OFF by default (`--enable-mutation` to arm) and the protected field is ALWAYS
  restored to baseline after the injected write and the control.
- A positive is a benign marker persisted on a protected field, attributable to the injected
  key via the control, captured on disk; no captured evidence ⇒ no finding.
- The reviewer blocks any armed or irreversible payload (real admin/privilege grant,
  persisted escalation) committed to the repo.
