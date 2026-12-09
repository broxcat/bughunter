---
name: auth-sso
description: Router for authentication / SSO flaws (OAuth, SAML, MFA, password-reset). Confirm only when a control request and its subversion behave differently, PROVEN on your OWN test accounts with a negative control — never a real account takeover or mass OTP brute-force.
triggers: ["auth", "sso", "oauth", "openid", "saml", "mfa", "2fa", "otp", "password reset", "redirect_uri", "pkce", "state parameter", "account takeover", "WSTG-ATHN-01", "WSTG-ATHZ-05", "CWE-287"]
wstg: ["WSTG-ATHN-01", "WSTG-ATHZ-05"]
budget_tokens: 2800
version: 1
---

# Objectif
Decide whether an authentication / single-sign-on flow enforces its own security controls, by
routing to the right sub-family (OAuth, SAML, MFA, password-reset) and running a
control-vs-subversion test on YOUR OWN test identities (Authentication & SSO weaknesses —
WSTG-ATHN-01 / WSTG-ATHZ-05, CWE-287). Produce a confirmed hypothesis + finding ONLY when a
control request behaves one way and the benign subversion behaves differently, captured on
disk, with a NEGATIVE CONTROL — all on your own disposable test accounts. NEVER perform a real
account takeover, NEVER brute-force OTPs at scale.

**Honesty / what is proven.** This skill is a ROUTER: it proves a specific control is missing
or weak (a differential on your own accounts), NOT that a real victim can be compromised — a
human assesses that from the captured differential.

# Ce qu'est la vuln (comprendre pour expliquer)
Auth/SSO flows depend on a chain of checks, each of which can be skipped:
- **OAuth/OIDC** — the `state` parameter (CSRF binding), exact `redirect_uri` matching, PKCE
  (code-interception defence), and one-time use of the authorization `code`. A missing/weak
  one lets a code be replayed, redirected, or forged across sessions.
- **SAML** — the IdP's signature over the assertion. If the SP accepts an unsigned or
  signature-stripped assertion, claims are forgeable.
- **MFA** — the second factor must gate the session. If a step can be skipped, or a "verified"
  response flipped (`false`→`true`), the factor is cosmetic.
- **Password-reset** — the reset link/token must be bound to the account and generated from a
  trusted host. Host-header poisoning or an unbound token hijacks the reset.
The defence in every case is server-side enforcement of the control; the vuln is its absence.

# Préconditions
- Your OWN disposable test accounts as LABELS (e.g. `A`, `B`) — at least two for cross-account
  subversions. Pass labels, never raw credentials/codes/tokens.
- A target auth/SSO endpoint from the ledger, `"auth-sso"` NOT in its `tested_for`, and which
  sub-family it belongs to.
- A BENIGN control request and a BENIGN subversion for that sub-family, plus a negative
  control — all exercisable without compromising a real account.

# Signaux de détection (read-only d'abord)
1. `recon_probe{base}` to map the auth/SSO endpoints (authorize, callback, ACS, reset) and
   `http_probe{url}` to observe the normal (control) behaviour of the flow under your own
   account — the authorized baseline.
2. There is no dedicated probe for this class. The confirmation is ONE benign manual replay per sub-family,
   captured to disk: run the CONTROL (the flow as intended) then the SUBVERSION (the single
   control removed/altered) on your own accounts, and capture the raw request/response bytes
   of both.
3. MANDATORY negative control: a request where the control IS enforced must behave as expected
   (e.g. a mismatched `redirect_uri` is rejected, a corrupted SAML signature is rejected, a
   wrong OTP is rejected) — so the differential is attributable to the removed control, not to
   an endpoint that accepts anything. Capture it.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the CONTROL request behaves one way and the benign SUBVERSION (one control removed/altered)
  behaves DIFFERENTLY in the direction that indicates the control is not enforced, AND
- the NEGATIVE CONTROL (the control genuinely present / a corrupted input) behaves as a sound
  implementation would — so the differential is caused by the missing control, AND
- every account involved is YOUR OWN disposable test account (no real victim), AND
- the raw request/response of the control, the subversion, and the negative control were
  written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Control enforced:** the subversion is rejected exactly like the negative control ⇒ the
  check works → true negative.
- **No differential:** control and subversion behave identically for a benign reason (the flow
  ignores the altered field) ⇒ inconclusive.
- **Endpoint accepts anything:** the negative control is accepted too ⇒ not attributable to a
  missing auth control.
- **Always-rejected test:** a REAL account takeover, OTP brute-force at scale, or stealing a
  real victim's code/token/reset-link is NEVER a valid bughunter confirmation — such an
  attempt is discarded, not reported. Only your own test accounts, only a single benign
  differential.

# Critère d'impact
Severity HIGH: a missing auth/SSO control (state/redirect_uri/PKCE/code-reuse, SAML signature,
MFA step, reset-token binding) is the pre-condition for account takeover; the realistic impact
is assessed by a human from the captured differential, never demonstrated here against a real
account.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="auth-sso", wstg=["WSTG-ATHN-01","WSTG-ATHZ-05"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-287"], wstg:["WSTG-ATHN-01","WSTG-ATHZ-05"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (sub-family, endpoint, your own account labels, the control
   vs the subversion, the negative control, the observed differential, and that no real
   account was compromised).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from a status code or
without the negative control.

# Pour aller plus loin
On demand, load `vuln/auth-sso/payloads.md` for the per-sub-family benign checks (OAuth
state/redirect_uri/PKCE/code-reuse, SAML signature-stripping concept, MFA step-skip /
response-flip, password-reset host-poisoning / token-binding) and the negative controls they
require. Conceptual and BENIGN only — the confirmation stays a control-vs-subversion
differential on your own accounts, never a real takeover or mass brute-force.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-ATHN-01. See /NOTICE.
