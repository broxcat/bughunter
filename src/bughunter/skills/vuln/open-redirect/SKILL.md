---
name: open-redirect
description: Test one redirect parameter for an off-origin open redirect. Confirm only with a captured Location header pointing to YOUR benign origin, reproducible on disk.
triggers: ["open redirect", "open-redirect", "redirect", "redirect_uri", "returnUrl", "next", "url param", "location header", "off-origin", "WSTG-CLNT-04", "CWE-601"]
wstg: ["WSTG-CLNT-04"]
budget_tokens: 2400
version: 1
---

# Objectif
Decide whether one parameter that drives a redirect lets an attacker send the browser to an
arbitrary EXTERNAL origin (Open Redirect — WSTG-CLNT-04, CWE-601). Produce a confirmed
hypothesis + finding ONLY when a BENIGN off-origin redirect is captured as raw evidence: the
response's `Location` points to an origin YOU control (a benign marker origin), not the target.

**Honesty / what is proven.** bughunter proves the parameter controls the redirect TARGET
off-origin. It does NOT prove a victim was redirected, nor that any downstream chain (OAuth
code theft) fired. The finding is INFORMATIONAL unless a chain is demonstrated benignly and
labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
An open redirect happens when a redirect destination is taken from untrusted input and used
without validating it against an allow-list of first-party origins. The app emits a 30x
`Location` (or a client-side `location=`) to wherever the parameter says, so an attacker
crafts a link on the TRUSTED host that bounces the victim to attacker content — phishing with
a legitimate domain in the bar, or a stepping-stone in an OAuth/SSO `redirect_uri` flow. The
defence is a strict server-side **allow-list of exact origins** (scheme+host+port), never a
substring/prefix match, and relative-only redirects where possible. The bug is the *absence
of origin validation* on the redirect sink.

# Préconditions
- A target endpoint from the ledger with a redirect-driving parameter (e.g. `url`, `next`,
  `returnUrl`, `redirect_uri`), `"open-redirect"` NOT in its `tested_for`.
- The injection point as `{url, param}`; `method` is typically `GET`.
- A benign marker origin YOU own as the redirect target (a host label, never a live victim).
- An optional authenticated identity LABEL if the redirect sink is behind auth. Pass the
  label, never the raw credential.

# Signaux de détection (read-only d'abord)
1. `http_probe{url}` on the endpoint with the parameter set to a first-party value → read the
   baseline `status` and `Location` (same-origin redirect expected). `recon_probe{base}` can
   surface other redirecting endpoints under the base.
2. One BENIGN manual confirmation: re-request the endpoint with the parameter set to your
   benign marker origin (and the same-origin bypass variants in `payloads.md` if a naive
   filter blocks the bare origin). Capture the raw request/response bytes to disk.
3. The confirmation is that the captured `Location` (or client-side redirect) resolves to
   YOUR off-origin marker, absent from the baseline. Apply the criteria to captured bytes —
   never to a guess.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the response is a redirect (30x `Location`, or an equivalent client-side `location`/`<meta
  refresh>`) whose target origin is YOUR benign marker origin (scheme+host you control), AND
- that off-origin target is driven by the parameter (it was NOT the baseline same-origin
  `Location`), AND
- the off-origin redirect is reproducible on a second identical request, AND
- the raw request/response bytes were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Same-origin only:** the `Location` stays on the target's own origin (relative path, or the
  host is forced back) — no external redirect.
- **Allow-list enforced:** the off-origin value is rejected/normalised and the redirect goes to
  a default first-party page — validation works.
- **No redirect:** the response is a 200 page that merely reflects the value as text (that is
  an XSS/reflection question, not an open redirect).
- **Always-rejected:** NEVER actually steal an OAuth code/token and NEVER redirect a real
  victim — a run that did either is not a benign confirmation and must not be reported.

# Critère d'impact
INFORMATIONAL on its own (CWE-601): an arbitrary off-origin redirect from a trusted host. It
rises only when a chain is proven benignly — e.g. the endpoint is an OAuth `redirect_uri` whose
off-origin control would leak an auth code → the family escalates toward auth-code theft, but
ONLY the redirect itself is confirmed here; the chain is noted as a lead, never exploited.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="open-redirect", wstg=["WSTG-CLNT-04"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-601"], wstg:["WSTG-CLNT-04"], severity:"INFO", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, param, the benign marker origin used, any bypass
   variant, and that the `Location` must point off-origin to the marker and be absent from
   baseline; severity rises only if a chain is separately proven benignly).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding**

# Pour aller plus loin
On demand, load `vuln/open-redirect/payloads.md` for same-origin-filter bypass variants
(protocol-relative `//`, backslash tricks, scheme-without-slashes, userinfo `@`, fragment and
allow-list-prefix confusions). Conceptual and BENIGN only — the target is always YOUR marker
origin; the confirmation stays the captured off-origin `Location`, never a redirected victim.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-CLNT-04. See /NOTICE.
