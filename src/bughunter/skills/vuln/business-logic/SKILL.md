---
name: business-logic
description: Test an application workflow for a business-logic flaw. Confirm only with a captured, BENIGN, REVERSIBLE sequence that violates a named invariant while a control respects it, then restore.
triggers: ["business logic", "logic flaw", "workflow", "invariant", "step skip", "negative value", "replay", "coupon stacking", "WSTG-BUSL-01", "CWE-840"]
wstg: ["WSTG-BUSL-01"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether an application WORKFLOW can be driven into a state its rules forbid — a
business-logic flaw where a NAMED invariant is violated by a legitimate-looking but
unintended sequence (WSTG-BUSL-01, CWE-840). Produce a confirmed hypothesis + finding ONLY
when a BENIGN, REVERSIBLE sequence is captured as raw evidence breaking the invariant while a
CONTROL (the honest flow) upholds it. This family is **MUTATING**: it actually changes server
state, so it runs ONLY behind an explicit `--enable-mutation` opt-in, scope-gated, against an
authorised target with a disposable test account — and it RESTORES the state it changed.
Honesty: a positive proves the named invariant broke, nothing more.

# Ce qu'est la vuln (comprendre pour expliquer)
Business-logic flaws are not injection or missing auth — the request is well-formed and the
user is authorised, but the SEQUENCE or the VALUES violate a rule the business assumed could
never be reached. Examples: a price or quantity set negative so a total goes down; a checkout
step skipped by hitting a later state directly; a one-time action replayed; steps reordered to
pass a gate before paying; discounts stacked past their limit. The root cause is trusting
client-supplied state/order instead of enforcing the invariant server-side at every
transition. The defence is to validate each transition against server-held state (bounds on
values, a state machine that rejects out-of-order steps, idempotency on one-time actions,
authoritative recomputation of totals). The bug is the *absence* of that enforcement.

# Préconditions
- A workflow endpoint/sequence from the ledger with `"business-logic"` NOT in its
  `tested_for`, given as the steps `{url, method, fields}` plus the NAMED invariant it must
  keep (e.g. "order total ≥ 0", "cannot ship before payment", "coupon applies once").
- A disposable test account; the sequence touches ONLY that account's own objects.
- `restore`: the step(s) returning the prior state. REQUIRED for this mutating vertical (a
  point with no `restore` is rejected) — the operator leaves the target as found.
- Mutation opt-in: the sequence runs only under `--enable-mutation`. Default is read-only.
- An authenticated identity LABEL. Pass the label, never the raw cookie/bearer.

# Signaux de détection (read-only d'abord)
1. Read-only recon first: `recon_probe{base}` to map the workflow's steps and ordering;
   `http_probe{url}` to read the honest end-state and the invariant's baseline value. No
   state changed yet.
2. Gated benign mutating confirmation (only under `--enable-mutation`): the operator runs the
   UNINTENDED sequence on the disposable account — e.g. a negative/zero value, a skipped
   step, a replay, a reorder, a stacked coupon — all benign and reversible. Capture each raw
   request/response and the resulting state to disk.
3. CONTROL: run the HONEST flow (correct order, in-bounds values, single coupon) and capture
   it. A sound server rejects the unintended sequence and only accepts the honest one.
4. RESTORE the state (cancel/undo the test object, return the value to baseline).

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the NAMED invariant is violated by the benign unintended sequence (the captured end-state
  is one the rules forbid — e.g. total < 0, shipped-without-pay, coupon counted twice), AND
- the CONTROL honest flow upholds the invariant (so the violation is the sequence/values, not
  a pre-existing broken rule), AND
- the sequence was BENIGN and REVERSIBLE and the state was RESTORED to baseline, AND
- the raw requests/responses of the sequence, the control and the restore were written to
  disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Invariant enforced:** the unintended sequence is rejected (bad value bounded, out-of-order
  step refused, replay deduplicated) → the logic is sound.
- **Control also "violates":** the honest flow reaches the same state → the stated invariant
  was wrong or non-existent; re-state it, do not report.
- **Another user's objects:** the sequence touched anything not owned by the test account →
  always-rejected (benign, own-objects only; cross-user is a different class).
- **Not reversible / not restored:** no `restore` or state not returned to baseline →
  always-rejected for this mutating vertical.
- **No captured evidence:** a described sequence, a status code, or a guess alone.

# Critère d'impact
Severity MEDIUM→HIGH by the value of the broken invariant: MEDIUM for a minor rule bypass,
HIGH when it yields real financial loss or a privileged state (free/negative-price order,
skipped payment). Impact is stated from the captured end-state, never extrapolated.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="business-logic", wstg=["WSTG-BUSL-01"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-840"], wstg:["WSTG-BUSL-01"], severity:"MEDIUM"|"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (the ordered sequence, the fields/values, the named
   invariant, the forbidden end-state reached, the honest control, AND that the change was
   restored to baseline).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never claim a logic flaw from a
status code, a plausible sequence, or an unrestored change.

# Pour aller plus loin
On demand, load `vuln/business-logic/payloads.md` for the tampering catalogue (value
sign-flip, step-skip, replay, reorder, coupon stacking). Conceptual and BENIGN only — on your
own objects, reversible, always restored; never a real financial loss, never another user's
data.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-BUSL-01. See /NOTICE.
