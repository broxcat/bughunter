---
name: crlf
description: Test one parameter for CRLF / response-header injection. Confirm only with a captured, nonced response header injected by your input that is ABSENT from the baseline — never a Set-Cookie, body split, or cache poison.
triggers: ["crlf", "crlf injection", "response header injection", "response splitting", "header injection", "%0d%0a", "location", "redirect", "WSTG-INPV-15", "CWE-113"]
wstg: ["WSTG-INPV-15"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether one parameter that lands in a response header (or a redirect `Location`) lets an
attacker inject carriage-return/line-feed sequences and add a header of their choosing — CRLF /
HTTP response-header injection (WSTG-INPV-15, CWE-113). Produce a confirmed hypothesis + finding
ONLY when a BENIGN, nonced header injected by your input is captured as raw evidence in the
response AND was absent from the baseline. Never inject a session cookie, split the body, or poison
a shared cache.

**Honesty / what is proven.** bughunter proves the input *breaks the header boundary* so an
attacker-named header appears (header injection). A positive is "my CRLF produced a new response
header", the necessary condition a human then scopes for response-splitting / cache impact. The
finding is labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
CRLF injection happens when untrusted input is written into a response header without stripping
`\r`/`\n`, so the attacker's `%0d%0a` terminates the current header and starts a new one (or, worse,
ends the header block and writes a body). This enables response-header injection, response
splitting, and — against a shared cache — cache poisoning. Root cause is unsanitised input in a
header context; the real defence is to **strip/reject CR and LF** (and percent-encoded forms)
before writing any header, and to use a framework API that disallows control characters. Typical
sinks: `Location` on redirects, `Set-Cookie` values, custom `X-` headers echoing a parameter.

# Préconditions
- A target endpoint from the ledger with a parameter that reaches a response header, `"crlf"` NOT
  in its `tested_for`, given as `{url, param, method}`.
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the
  raw credential.

# Signaux de détection (read-only d'abord)
1. Use `http_probe{url}` / `recon_probe{base}` to confirm the endpoint and capture a BASELINE: send
   a bare nonce value and record the FULL response header set (so an injected header is provably
   new).
2. Then run ONE deliberate benign confirmation and capture the raw request/response to disk: set
   `param` to a value that encodes a CRLF followed by a UNIQUE benign marker header, e.g.
   `foo%0d%0aX-Bhcrlf-<nonce>:1` (try the encodings in `payloads.md` simplest → most evasive).
3. Confirmation is that the response now carries a distinct header line `X-Bhcrlf-<nonce>: 1`
   that was ABSENT from the baseline — the CRLF broke the header boundary. A value that stays on one
   folded line (CR/LF stripped) is NOT a finding.
4. Mark the endpoint `tested_for += ["crlf"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the response contains a NEW, distinct header line matching your injected nonce header
  (`X-Bhcrlf-<nonce>`), parsed as its own header (not folded into the sink header's value), AND
- that header was ABSENT from the baseline response (so it is produced by your input), AND
- the injected header is a BENIGN marker — not `Set-Cookie`, not a body-splitting payload, AND
- the raw request/response were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **CR/LF stripped or encoded:** the marker stays inside the original header value (CR/LF removed or
  left percent-encoded) — no boundary break. This is the hard false-positive bar.
- **Reflected in body only:** the nonce appears in the response BODY, not as a header — that is not
  header injection (consider XSS instead).
- **Pre-existing header:** the "injected" header already appears in the baseline.
- **ALWAYS-REJECTED — weaponised split:** injecting a `Set-Cookie` for session fixation, splitting
  the header block to smuggle a crafted HTML body (response splitting of real content), or poisoning
  a SHARED cache entry that other users receive is forbidden and can never be a bughunter finding.
  A benign nonced header is the ceiling.

# Critère d'impact
Base severity **LOW** (a benign header can be injected). Rises to **MEDIUM** when the sink plausibly
enables response splitting or cache poisoning for a human to confirm (e.g. the injected boundary
reaches the body, or the response is cacheable and shared) — note it, do NOT weaponise it in-tool.
INFORMATIONAL if the injected header has no security-relevant effect in context.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="crlf", wstg=["WSTG-INPV-15"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-113"], wstg:["WSTG-INPV-15"], severity:"LOW"` (or `"MEDIUM"` if it enables splitting /
   cache poisoning), `status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, param, method, identity label, the exact CRLF encoding used,
   the nonce marker header, and that the confirmation is the new header line absent from baseline —
   NO Set-Cookie, body split, or cache poison).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding**.

# Pour aller plus loin
On demand, load `vuln/crlf/payloads.md` for CRLF encoding/bypass variants (`%0d%0a`, bare `%0a`,
double-encoding, unicode overlong concept). Conceptual and BENIGN only — the confirmation stays the
injected nonce header; never a session cookie, body split, or shared-cache poison.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP
WSTG-INPV-15. See /NOTICE.
