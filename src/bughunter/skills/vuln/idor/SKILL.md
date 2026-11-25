---
name: idor
description: Test an authenticated object-id endpoint for cross-user access (IDOR). Confirm only with captured cross-user evidence.
triggers: ["authz", "object id", "idor", "/{id}", "/orders/{id}", "/basket/{id}", "broken access control"]
wstg: ["WSTG-ATHZ-04"]
budget_tokens: 2800
version: 1
---

# Objectif
Decide whether one authenticated endpoint that takes an object-id lets user A read user
B's object (Insecure Direct Object Reference). Produce a confirmed hypothesis + finding
ONLY when cross-user access is captured as raw evidence on disk.

# Préconditions
- Two identities exist as LABELS (e.g. `A`, `B`), each owning its own object id:
  `id_self` belongs to A, `id_other` belongs to B.
- A target endpoint from the ledger with an object-id param, `auth == true`, and
  `"idor"` NOT in its `tested_for`.
- `url_template` is the endpoint URL with the id replaced by `{id}` (e.g.
  `https://host/rest/basket/{id}`).

# Méthode pas-à-pas
1. Call `idor_probe` with:
   `{"url_template":"…/{id}", "id_self":"<A's id>", "id_other":"<B's id>",
     "identity_self":"A", "identity_other":"B"}`.
   The tool runs three requests: self→self (baseline), self→other (the IDOR attempt),
   other→other (control), and writes raw request/response bytes to disk.
2. Read `facts.cross_user_access` (bool) and the per-request statuses.
3. Compare the self→other response to the other→other control response using the
   tool-provided `diff` (identical object body ⇒ A obtained B's data).
4. Apply Signal POSITIF / Faux positifs below to the captured facts — never to a guess.
5. Mark the endpoint `tested_for += ["idor"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured facts:
- self→other request returned **HTTP 200**, AND
- its body contains **B's object**, equal to the other→other control body (per `diff`),
- while that request was made **as A** (an access that should have been denied), AND
- the raw request/response for the self→other attempt were written to disk (refs exist).

# Faux positifs à EXCLURE (binary)
Reject (NOT an IDOR) if any holds:
- **Shared/public resource:** both A and B legitimately see it (e.g. unauth or `auth:false`
  endpoint, catalogue item) — not an authorization boundary.
- **200 but own/empty data:** self→other body equals A's own object or is empty/placeholder,
  not equal to the control.
- **Other object absent:** other→other control is 404/empty ⇒ nothing to steal; inconclusive.
- **Auth wall / downgrade:** self→other is 401/403/redirect-to-login, or the session
  silently logged out ⇒ access was denied.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="idor", wstg=["WSTG-ATHZ-04"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-639"], wstg:["WSTG-ATHZ-04"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` that a
   validator can replay from the steps alone (url_template, id_self, id_other, labels A/B,
   expected 200 + control-equal body).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)`
and STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding
whose `evidence.captured` is not `true`; never fabricate refs.

# Pour aller plus loin
On demand, load `vuln/idor/payloads.md` for id-manipulation patterns (sequential, UUID
swap, parameter pollution, nested ids). Conceptual only; not injected by default.
