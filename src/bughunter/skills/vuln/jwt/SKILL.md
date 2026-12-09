---
name: jwt
description: Test one JWT-bearing endpoint for signature-verification bypass. Confirm only when a captured tampered-but-accepted token (alg:none / empty signature, one nonce claim changed) is accepted while a MANDATORY negative control (a genuinely corrupted token) is rejected.
triggers: ["jwt", "json web token", "alg none", "alg:none", "signature bypass", "none algorithm", "hs256", "rs256 confusion", "kid injection", "jku", "session token", "WSTG-SESS-10", "CWE-347"]
wstg: ["WSTG-SESS-10"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether one endpoint that authenticates with a JSON Web Token verifies that token's
signature at all (JWT signature-verification bypass — WSTG-SESS-10, CWE-347). Produce a
confirmed hypothesis + finding ONLY when a BENIGN tampered token is captured being ACCEPTED
while a NEGATIVE CONTROL (a genuinely corrupted token) is captured being REJECTED. The only
claim ever changed is a neutral nonce claim; NEVER forge a privilege, a role, or another
identity.

**Honesty / what is proven.** bughunter proves that the server does not enforce the
signature on a token it issued to *your own* test identity — it does NOT prove account
takeover, which would require forging someone else's claims (prohibited). A positive is the
necessary condition (acceptance of an unsigned/invalid-signed token) that a human replays to
assess impact.

# Ce qu'est la vuln (comprendre pour expliquer)
A JWT carries a header, claims, and a signature over both. The server MUST recompute and
verify that signature with its secret/public key before trusting any claim. The bug is a
server that trusts the claims without a valid signature: it honours `alg:none` (the "no
signature" algorithm), accepts an empty or garbage signature, or confuses an asymmetric
`RS256` token with a symmetric `HS256` one (verifying an attacker-supplied HMAC using the
*public* key as the secret). The defence is a verifier pinned to the expected algorithm and
key, rejecting `none`, rejecting an unexpected `alg`, and validating `kid`/`jku` against an
allow-list. The vuln is the *absence* of that enforcement.

# Préconditions
- A target endpoint from the ledger that authenticates with a JWT, `"jwt"` NOT in its
  `tested_for`, reachable read-only.
- One authenticated test identity LABEL that owns a genuine, server-issued token. Pass the
  label, never the raw token.
- The ability to write the raw request/response bytes of each manual attempt to disk.

# Signaux de détection (read-only d'abord)
1. `recon_probe{base}` to map the authenticated endpoints and `http_probe{url}` on a
   protected URL carrying your valid token — observe the authenticated 200 baseline.
2. There is no dedicated probe for this class. The confirmation is ONE benign manual replay captured to disk:
   take your own valid token, change ONLY a neutral nonce claim (e.g. a `jti`/custom marker),
   re-encode it with `alg:none` (or an empty / invalid signature), and replay the same
   protected request once. Capture the raw request/response bytes.
3. MANDATORY negative control: replay the same request with a genuinely CORRUPTED token
   (valid-looking but a flipped signature byte over unchanged claims). Capture it too. A
   server that enforces signatures rejects BOTH; a vulnerable one accepts the tampered token
   yet still rejects the corrupted control.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the tampered token (one nonce claim changed, `alg:none` or empty/invalid signature) is
  ACCEPTED — the protected resource returns the same authenticated 200 as the valid-token
  baseline, AND
- the negative control (genuinely corrupted token) is REJECTED (401/403/re-auth) — so
  acceptance is due to missing signature verification, not a server that accepts anything, AND
- NO privilege, role, or other-identity claim was altered (only the neutral nonce), AND
- the raw request/response of the tampered attempt AND the negative control were written to
  disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Corrupted control also accepted:** the negative control is accepted too ⇒ the endpoint
  authorises on something other than the JWT (or ignores auth here) — inconclusive, not a
  signature bypass. The negative control is the hard false-positive bar.
- **Both rejected:** the tampered token is rejected ⇒ the signature IS enforced → true
  negative.
- **Non-JWT / opaque session:** the credential is an opaque session id, not a verifiable JWT.
- **Always-rejected test:** a token that forges an admin/role/other-user claim, that actually
  authenticates as someone else, or that was produced by brute-forcing the secret is NEVER a
  valid bughunter confirmation — such an attempt is discarded, not reported.

# Critère d'impact
Severity HIGH: a server that skips signature verification lets a holder of any token mint
trusted claims, so it is the pre-condition for authentication bypass and privilege
escalation — assessed by a human from the captured acceptance, never demonstrated here by
forging a real privilege.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="jwt", wstg=["WSTG-SESS-10"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-347"], wstg:["WSTG-SESS-10"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (endpoint, identity label, the nonce claim changed, the
   `alg:none`/empty-signature form used, that the tampered token must be accepted AND the
   corrupted negative control rejected, and that no privilege/identity claim was forged).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from a status code or a
missing negative control.

# Pour aller plus loin
On demand, load `vuln/jwt/payloads.md` for `alg:none` casing variants, the RS256→HS256
confusion CONCEPT, and `kid`/`jku` header-injection CONCEPTS. Conceptual and BENIGN only —
the confirmation stays the tampered-accepted / corrupted-rejected pair on your own token,
never a forged privilege or identity.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-SESS-10. See /NOTICE.
