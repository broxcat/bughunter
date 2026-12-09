---
name: mass-assignment
description: Test an object-write endpoint for mass assignment / prototype pollution. Confirm only with a captured, BENIGN marker written to a PROTECTED field on YOUR OWN object while a control cannot, then restore.
triggers: ["mass assignment", "autobinding", "over-posting", "extra parameter", "prototype pollution", "__proto__", "protected field", "WSTG-APIT-01", "CWE-915"]
wstg: ["WSTG-APIT-01"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether an object-write endpoint binds attacker-supplied parameters to fields the
client should not control — mass assignment / over-posting, including prototype pollution
(Improperly Controlled Modification of Dynamically-Determined Object Attributes —
WSTG-APIT-01, CWE-915). Produce a confirmed hypothesis + finding ONLY when a BENIGN marker is
captured as raw evidence modifying a PROTECTED field on YOUR OWN object through an injected
parameter, while a CONTROL request (without the injection) cannot. This family is
**MUTATING**: it actually changes server state, so it runs ONLY behind an explicit
`--enable-mutation` opt-in, scope-gated, against an authorised target with a disposable test
account — and it RESTORES the field it changed. Honesty: a positive proves a protected field
was writable with a benign marker; it is NEVER a real privilege escalation.

# Ce qu'est la vuln (comprendre pour expliquer)
Mass assignment happens when a handler takes the whole request body and binds every key onto
an internal object/model, including fields the UI never exposes — `role`, `isAdmin`,
`verified`, `balance`, an ownership id. An attacker adds those keys to a normal create/update
and the framework "helpfully" writes them. Prototype pollution is the JavaScript variant:
keys like `__proto__` or `constructor.prototype` write onto the object prototype, changing
behaviour for every object. The defence is an explicit ALLOW-LIST of bindable fields (DTOs /
strong params / `select`), ignoring unknown keys, and rejecting `__proto__`/`constructor`
keys. The bug is binding client keys to protected attributes without that allow-list.

# Préconditions
- An object-write endpoint (create/update) from the ledger with `"mass-assignment"` NOT in
  its `tested_for`, given as `{url, method, fields}` plus the NAMED protected field to probe
  and how to read it back.
- The protected field is a BENIGN, non-privileged marker target — a harmless attribute, OR a
  privileged field proven ONLY with a harmless marker value, never a real admin grant.
- A disposable test account; the write targets ONLY that account's own object.
- `restore`: the step that puts the field back. REQUIRED for this mutating vertical (a point
  with no `restore` is rejected) — the operator leaves the target as found.
- Mutation opt-in: the injected write runs only under `--enable-mutation`. Default read-only.
- An authenticated identity LABEL. Pass the label, never the raw cookie/bearer.

# Signaux de détection (read-only d'abord)
1. Read-only recon first: `recon_probe{base}` to find the write endpoint and its read-back;
   `http_probe{url}` to read the current value of the protected field (baseline). No state
   changed yet.
2. Gated benign mutating confirmation (only under `--enable-mutation`): the operator sends
   the normal update PLUS an INJECTED protected field carrying a BENIGN marker value (an
   extra JSON key, or a prototype-pollution marker `{"__proto__":{"bhxMARKER":"1"}}`), then
   reads the field back. Capture each raw request/response to disk.
3. CONTROL: send the SAME update WITHOUT the injected field. A sound server leaves the
   protected field unchanged in BOTH cases; only the injected request must fail to change it
   on a secure endpoint. The control shows the change came from the injection, not the flow.
4. RESTORE the field to its baseline value.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the PROTECTED field (or a prototype marker property) was MODIFIED to the injected BENIGN
  marker value, confirmed by reading it back, AND
- the CONTROL request (same update, no injected field) did NOT change that field (so the
  change is attributable to the injected parameter, not to the normal update), AND
- the value written was a BENIGN marker on YOUR OWN object (no real privilege granted) and
  the field was RESTORED to baseline, AND
- the raw requests/responses of the injected write, the control and the restore were written
  to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Injected key ignored:** the protected field is unchanged after the injected write
  (allow-list / strong params worked) → the binding is safe.
- **Field writable through the normal flow:** the CONTROL also changes it → the field is
  legitimately client-controlled, not "protected"; re-pick the field.
- **Reflected not persisted:** the response echoes the injected key but a read-back shows the
  stored field unchanged → no actual write.
- **Real privilege escalation:** actually setting yourself admin/privileged, or any
  irreversible escalation → always-rejected; prove only with a harmless marker and restore.
- **Not own object / not restored:** the write hit another user's object, or the field was
  not returned to baseline → always-rejected for this mutating vertical.
- **No captured evidence:** a status code or an assumption alone.

# Critère d'impact
Severity HIGH when the writable protected field would carry privilege or trust in reality
(role, ownership, verification, balance) — demonstrated here with a benign marker so no real
escalation occurs. For prototype pollution, impact scales with what the polluted prototype
reaches; stated from the captured marker property only, never weaponised.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="mass-assignment", wstg=["WSTG-APIT-01"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-915"], wstg:["WSTG-APIT-01"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, method, base fields, the injected protected field +
   benign marker value, the read-back showing the change, the control without injection, that
   NO real privilege was granted, AND that the field was restored to baseline).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never claim mass assignment from a
reflected key, a status code, or an unrestored change.

# Pour aller plus loin
On demand, load `vuln/mass-assignment/payloads.md` for injected-field forms (extra JSON keys,
`role`/`isAdmin` as CONCEPT with a benign marker, prototype-pollution marker, nested object
injection). Conceptual and BENIGN only — a harmless marker on your own object, always
restored; never a real admin/privilege grant.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-APIT-01. See /NOTICE.
