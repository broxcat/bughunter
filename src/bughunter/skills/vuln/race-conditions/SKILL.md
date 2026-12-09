---
name: race-conditions
description: Test a state-changing action for a race condition (TOCTOU). Confirm only with a captured, BENIGN, REVERSIBLE bounded parallel burst that breaks a single-request invariant while a sequential control respects it, then restore.
triggers: ["race condition", "race", "toctou", "time-of-check", "concurrency", "parallel", "double spend", "limit overrun", "WSTG-BUSL-04", "CWE-362"]
wstg: ["WSTG-BUSL-04"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether a state-changing action has a RACE CONDITION — concurrent requests
interleaving between a check and its use (TOCTOU), so an invariant that should hold under
one-at-a-time access is broken under parallelism (WSTG-BUSL-04, CWE-362). Produce a
confirmed hypothesis + finding ONLY when a BENIGN, REVERSIBLE bounded parallel burst is
captured as raw evidence exceeding the single-request limit while a SEQUENTIAL control
respects it. This family is **MUTATING**: it actually changes server state, so it runs ONLY
behind an explicit `--enable-mutation` opt-in, scope-gated, against an authorised target
with a disposable test account — and it RESTORES the state it changed. Honesty: a positive
proves the invariant broke under concurrency, not what an attacker would monetise.

# Ce qu'est la vuln (comprendre pour expliquer)
A race condition appears when an action reads state, decides, then writes — and nothing
serialises that read-decide-write against concurrent copies of itself. Two requests both
read "1 use left", both pass the check, both commit: the limit meant to cap at 1 is now
exceeded. This is TOCTOU: the time-of-check and the time-of-use are not atomic. Typical
limit-style invariants: a one-per-account coupon, a withdrawal capped by balance, a single
seat/slot. The defence is to make the check-and-use ATOMIC: a database transaction with the
right isolation, a conditional/compare-and-set update, a row lock, or an idempotency key so
replays collapse to one effect. The bug is the *absence* of that serialisation.

# Préconditions
- A limit-bounded, state-changing endpoint from the ledger with `"race-conditions"` NOT in
  its `tested_for`, given as `{url, method, fields}` plus the NAMED invariant it should keep
  (e.g. "coupon redeemable at most once", "balance never below zero").
- A disposable test account; the action operates ONLY on that account's own objects.
- `restore`: the step(s) that put the prior value back. REQUIRED for this mutating vertical
  (a point with no `restore` is rejected) — the operator leaves the target as found.
- Mutation opt-in: the burst runs only under `--enable-mutation`. Default is read-only.
- An authenticated identity LABEL. Pass the label, never the raw cookie/bearer.

# Signaux de détection (read-only d'abord)
1. Read-only recon first: `recon_probe{base}` to map the action and its confirmation
   endpoint; `http_probe{url}` to read the current count/balance baseline and the
   single-request behaviour. No state changed yet.
2. Gated benign mutating confirmation (only under `--enable-mutation`): the operator fires a
   BOUNDED parallel burst — a small N (e.g. 5-10, never a flood) of the SAME benign request
   released as close together as possible (last-byte-synchronised in concept) so they
   interleave inside the check-use window. Capture each raw request/response to disk and the
   post-burst state (`http_probe`).
3. CONTROL: run the SAME N requests SEQUENTIALLY (one completes before the next starts). An
   honest, non-vulnerable server caps both at the invariant; only the parallel run overruns.
4. RESTORE the state (undo the extra effects, return the count/balance to baseline).

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the invariant is MUTATING and the BOUNDED parallel burst drove the observed count/balance
  PAST the single-request limit (e.g. a once-only action succeeded >1 time), AND
- the SEQUENTIAL control of the same N requests respected the limit (so the overrun is due
  to concurrency, not to the limit being absent), AND
- the action was BENIGN and REVERSIBLE and the state was RESTORED to baseline, AND
- the raw requests/responses of the burst, the control and the restore were written to disk
  (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Sequential control ALSO overruns:** the limit is simply not enforced at all — that is a
  plain logic flaw (see business-logic), not a concurrency race.
- **Invariant held under parallelism:** the burst did not exceed the limit (atomic
  update/lock worked) → the serialisation is sound.
- **Not reversible / not restored:** no `restore`, or the state could not be returned to
  baseline → always-rejected for this mutating vertical, regardless of outcome.
- **High-volume flood:** anything beyond a small bounded N, or a burst aimed at load rather
  than at one check-use window → always-rejected (benign, bounded only).
- **No captured evidence:** a single run, a timing guess, or a status code alone.

# Critère d'impact
Severity HIGH when the broken invariant has real value (limit bypass on money, quota,
one-per-account entitlement). The impact is the gap between the single-request cap and what
the bounded burst achieved — stated from captured counts, never extrapolated to a flood.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="race-conditions", wstg=["WSTG-BUSL-04"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-362"], wstg:["WSTG-BUSL-04"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a
   validator can replay from the steps alone (url, method, benign fields, the bounded N, the
   parallel burst vs the sequential control, the named invariant and its single-request cap,
   the observed overrun, AND that the change was restored to baseline).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never claim a race from one slow
response, a single run, or an unrestored change.

# Pour aller plus loin
On demand, load `vuln/race-conditions/payloads.md` for the bounded-concurrency concept
(small N, last-byte-sync), benign reversible limit targets and the sequential control.
Conceptual and BENIGN only — bounded N, reversible action, always restored; never a flood,
never a real double-spend.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-BUSL-04. See /NOTICE.
