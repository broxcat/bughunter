---
name: broken-access-control
description: Test a function-level endpoint for missing authorization. Confirm only when a captured request SUCCEEDS under the wrong identity AND the baseline blocked identity is REFUSED (both directions), with no destructive admin action.
triggers: ["broken access control", "bac", "authz", "function level", "missing authorization", "forced browsing", "privilege", "admin route", "method swap", "vertical privilege", "WSTG-ATHZ-02", "CWE-285"]
wstg: ["WSTG-ATHZ-02"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether one function-level endpoint enforces authorization — i.e. whether an action
it should restrict can be reached by an identity that must not reach it (Broken / missing
function-level access control — WSTG-ATHZ-02, CWE-285). This is the function-level sibling of
`idor` (object-level). Produce a confirmed hypothesis + finding ONLY when the access is
captured succeeding under the WRONG identity AND the correct boundary is captured refusing it
(both directions). NEVER perform a destructive admin action to prove it.

**Honesty / what is proven.** bughunter proves a function/route is reachable without the
intended privilege (a benign READ or a safe idempotent request), NOT that an attacker can
destroy data — that is left to a human. A positive is the reachability differential, captured.

# Ce qu'est la vuln (comprendre pour expliquer)
Function-level access control gates *which actions a role may invoke* (an admin page, a
privileged API, a management verb). The bug is an authorization check that is missing,
applied inconsistently, or enforced only in the UI: a lower-privileged (or unauthenticated)
caller invokes a privileged function directly. Common shapes: an admin route reachable by a
normal user, a method the server accepts that the UI never offers, an older API version that
skipped the check, or a page only "hidden" rather than authorized. The defence is a
server-side check on every privileged entry point, deny-by-default, keyed to the caller's
role — not to the link being shown. The vuln is the *absence* of that check.

# Préconditions
- Two identities as LABELS: a LOW-privilege (or unauthenticated) caller and the identity the
  function is MEANT for. Pass labels, never raw credentials.
- A target endpoint from the ledger that performs a privileged, function-level action,
  `"broken-access-control"` NOT in its `tested_for`.
- A BENIGN, non-destructive way to exercise it (a read/list/view, or a safe idempotent GET) —
  no delete/modify of real data.

# Signaux de détection (read-only d'abord)
1. `recon_probe{base}` to enumerate candidate privileged routes (admin paths, API versions,
   management verbs) and `http_probe{url}` to observe each one's status under the privileged
   identity (the authorized baseline).
2. There is no dedicated probe for this class. The confirmation is ONE benign manual replay captured to disk:
   invoke the SAME privileged, non-destructive action as the LOW/unauth identity (sibling
   route, swapped method, downgraded API version, or forced-browse to the admin path), and
   capture the raw request/response bytes.
3. Both directions, captured: the privileged identity must SUCCEED (the action exists and is
   normally allowed) AND the low identity's attempt must be compared against it — a true
   finding is the low identity SUCCEEDING where it must be refused.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the privileged action SUCCEEDS (HTTP 200 / expected effect) when invoked by the LOW or
  unauthenticated identity, returning the same privileged result as the authorized baseline,
  AND
- the correct boundary is REFUSED in the control direction — the action is genuinely
  restricted (the server returns 401/403/redirect for the unprivileged path elsewhere, or the
  authorized-only baseline confirms it is meant to be gated), AND
- the action exercised was BENIGN and non-destructive (a read/view or safe idempotent
  request), AND
- the raw request/response of the wrong-identity success AND the control were written to disk
  (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Public / by-design function:** both identities are legitimately allowed (unauthenticated
  endpoint, shared feature) — no authorization boundary exists.
- **"Admin can do X" is NOT a bug:** the privileged identity performing its own privileged
  action is centralization / by-design, never a finding — the finding is the WRONG identity
  succeeding, not the right one.
- **Boundary actually holds:** the low identity's attempt is 401/403/redirect-to-login ⇒
  access was denied → true negative.
- **No control:** the authorized baseline fails too (the function does not exist / errors for
  everyone) ⇒ inconclusive, not a finding.
- **Always-rejected test:** performing a DESTRUCTIVE admin action, or deleting/modifying real
  data to "prove" reach, is NEVER a valid bughunter confirmation — such an attempt is
  discarded, not reported.

# Critère d'impact
Severity HIGH: a missing function-level check lets an unprivileged caller invoke privileged
functionality (vertical privilege escalation), the realistic blast radius of which a human
assesses from the captured reachability — never demonstrated here by a destructive action.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="broken-access-control", wstg=["WSTG-ATHZ-02"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-285"], wstg:["WSTG-ATHZ-02"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (endpoint, both identity labels, the access vector used —
   sibling route / method swap / version downgrade / forced browsing — that the low identity
   must SUCCEED while the boundary REFUSES in the control direction, and that the action was
   non-destructive).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from a status code
alone or from the privileged identity merely doing its own job.

# Pour aller plus loin
On demand, load `vuln/broken-access-control/payloads.md` for the access vectors (sibling
route, method swap, API-version downgrade, forced browsing to admin paths). Conceptual and
BENIGN only — the confirmation stays the non-destructive wrong-identity success against a
boundary that otherwise refuses.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-ATHZ-02. See /NOTICE.
