---
name: cors
description: Test one endpoint for a credentialed cross-origin misconfiguration. Confirm only with captured headers reflecting YOUR origin plus credentials-true over a private body.
triggers: ["cors", "cross-origin", "access-control-allow-origin", "acao", "access-control-allow-credentials", "origin reflection", "preflight", "WSTG-CLNT-07", "CWE-942"]
wstg: ["WSTG-CLNT-07"]
budget_tokens: 2500
version: 1
---

# Objectif
Decide whether one endpoint trusts an arbitrary cross origin WITH credentials, letting an
attacker page read a victim's private response (CORS misconfiguration — WSTG-CLNT-07,
CWE-942). Produce a confirmed hypothesis + finding ONLY when the captured response headers
REFLECT your attacker origin AND set `Access-Control-Allow-Credentials: true` AND the body is
private — all three on disk.

**Honesty / what is proven.** bughunter proves the server would hand a credentialed
cross-origin reader the private body. It does NOT exfiltrate another user's data; the proof is
the captured headers plus the fact that the body is private, not stolen victim data.

# Ce qu'est la vuln (comprendre pour expliquer)
CORS lets a page on origin A read a response from origin B only if B opts in. The dangerous
combination is B echoing the REQUEST's `Origin` into `Access-Control-Allow-Origin` AND sending
`Access-Control-Allow-Credentials: true`: the browser will then let ANY origin make a
cookie/credential-bearing request and READ the private response. An attacker page hosted
anywhere reads the victim's authenticated data. The defence is an **exact allow-list of
trusted origins** (never reflect the Origin blindly), and never pairing credentials-true with a
reflected or wildcard origin. The bug is *reflecting an untrusted origin while allowing
credentials over private content*.

# Préconditions
- A target endpoint from the ledger that returns PRIVATE (per-user/authenticated) data,
  `"cors"` NOT in its `tested_for`, given as `{url}`.
- An authenticated identity LABEL for the private body. Pass the label, never the raw
  cookie/bearer.
- A benign attacker `Origin` value YOU control to send in the request header.

# Signaux de détection (read-only d'abord)
1. `http_probe{url}` for the baseline (no/again first-party `Origin`) → read `status`,
   `Content-Type`, and any `Access-Control-*` headers. `recon_probe{base}` surfaces other
   candidate API endpoints returning private data.
2. One BENIGN manual confirmation: re-request the endpoint with the authenticated identity AND
   an `Origin:` header set to your benign attacker origin (try the trust-logic variants in
   `payloads.md` if a bare foreign origin is not reflected). Capture raw request/response
   bytes to disk.
3. The confirmation is the captured `Access-Control-Allow-Origin` echoing YOUR origin together
   with `Access-Control-Allow-Credentials: true`, over a body that is per-user private. Apply
   the criteria to captured bytes — never to a guess.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the response `Access-Control-Allow-Origin` REFLECTS your attacker origin exactly (echoes the
  value you sent, not a first-party constant), AND
- the response sets `Access-Control-Allow-Credentials: true`, AND
- the body is PRIVATE (per-user/authenticated content, not public/anonymous), AND
- the raw request/response bytes were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Wildcard origin:** `Access-Control-Allow-Origin: *`. The browser FORBIDS credentials with a
  wildcard, so a credentialed read is not possible → REJECTED.
- **Reflection WITHOUT credentials:** the origin is reflected but there is NO
  `Access-Control-Allow-Credentials: true` → a cross-origin reader gets only an anonymous
  response → REJECTED.
- **Public body:** the content is the same for everyone (catalogue, static) → no private data
  to read → REJECTED.
- **Exact allow-list:** the server only returns an allowed first-party origin and drops yours →
  configuration is sound.
- **Always-rejected:** NEVER actually exfiltrate another user's credentialed data — the proof is
  the captured headers + the body being private, never stolen victim content.

# Critère d'impact
MEDIUM when a credentialed cross-origin read of private data is proven. It rises to HIGH when
the private body contains secrets that unlock further access (API keys, anti-CSRF tokens,
session-equivalent material) enabling account takeover — noted as a chain, never exploited.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="cors", wstg=["WSTG-CLNT-07"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-942"], wstg:["WSTG-CLNT-07"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, identity label, the attacker `Origin` sent, and that
   ACAO must reflect it, ACAC must be `true`, and the body must be private; HIGH only if the
   private body yields secrets enabling takeover).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding**

# Pour aller plus loin
On demand, load `vuln/cors/payloads.md` for Origin trust-logic variants (null origin,
reflected subdomain, prefix/suffix match, `evil-allowed.com`, `allowed.com.evil.com`).
Conceptual and BENIGN only — the confirmation stays the captured header trio, never exfiltrated
victim data.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-CLNT-07. See /NOTICE.
