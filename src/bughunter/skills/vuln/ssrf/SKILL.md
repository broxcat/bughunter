---
name: ssrf
description: Test one URL-taking parameter for Server-Side Request Forgery. Confirm only with a captured out-of-band callback from the server to your listener, or a reproducible internal-vs-external differential — never by fetching a secret.
triggers: ["ssrf", "server-side request forgery", "url fetch", "callback", "out-of-band", "oob", "internal", "metadata", "169.254.169.254", "WSTG-INPV-19", "CWE-918", "webhook"]
wstg: ["WSTG-INPV-19"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether one parameter that carries a URL (or a host/port the server will fetch) lets an
attacker make the SERVER issue a request of the attacker's choosing — Server-Side Request Forgery
(WSTG-INPV-19, CWE-918). Produce a confirmed hypothesis + finding ONLY when a BENIGN signal is
captured as raw evidence: either the server reached an out-of-band listener YOU control, or a
reproducible differential shows the server fetching an internal destination it should not.

**Honesty / what is proven.** bughunter proves the server made an *attacker-directed outbound
request* (reachability). It does NOT prove — and must never attempt — that a secret was read. A
positive is "the server fetches where I point it", the necessary condition a human then scopes for
impact. The finding is labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
SSRF happens when a server takes a user-supplied URL/host and fetches it without validating the
destination against an allow-list, so the attacker borrows the server's network position to reach
hosts the attacker cannot reach directly: cloud metadata endpoints, internal admin panels,
link-local addresses, other services on the trusted side of the firewall. Root cause is
trusting user-controlled destinations; the real defence is a strict **allow-list of destinations**
(scheme + host), resolving and re-checking the final IP after redirects, and blocking link-local /
private ranges. Typical sinks: "import from URL", webhooks, PDF/image fetchers, URL previews.

# Préconditions
- A target endpoint from the ledger with a URL/host parameter, `"ssrf"` NOT in its `tested_for`,
  given as `{url, param, method}`.
- An out-of-band listener YOU control and are authorized to use, named by a unique nonce host
  (e.g. `bhssrf-<nonce>.<your-collab-domain>`), for the callback signal.
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the
  raw credential.

# Signaux de détection (read-only d'abord)
1. Use `http_probe{url}` / `recon_probe{base}` to confirm the endpoint and observe the baseline
   response to a benign EXTERNAL control URL (e.g. your own nonce listener) — status, size, timing.
2. Then run ONE deliberate benign confirmation and capture the raw request/response to disk:
   - **OOB:** set `param` to `http://bhssrf-<nonce>.<collab>/` and watch your listener for a hit
     from the target's egress IP carrying the nonce path. The callback itself is the evidence.
   - **Differential:** compare the response for an INTERNAL destination (e.g. `http://127.0.0.1/`
     or a known-internal host) against the external control — a reproducible divergence in
     status/size/timing shows the server reached inside.
3. For the KNOWN metadata target `169.254.169.254`, prove REACHABILITY ONLY (a differential or a
   benign 200/redirect from that address) — NEVER request a credential/metadata path.
4. Mark the endpoint `tested_for += ["ssrf"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the server issued the attacker-directed request — EITHER your out-of-band listener received a
  hit carrying the unique nonce from the target's egress, OR an internal destination produced a
  REPRODUCIBLE differential (status/size/timing) versus the external control, AND
- the signal is attributable to YOUR injected `param` value (nonce present / differential tracks
  the destination you set), not to unrelated background traffic, AND
- the benign destination was reached without fetching any secret or credential path, AND
- the raw request/response (and the captured callback record) were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **No callback, no differential:** the listener never fired and internal vs external responses are
  indistinguishable — the server did not fetch your destination.
- **Client-side only:** the "fetch" happens in the victim's browser, not on the server (no egress
  from the server IP) — that is not SSRF.
- **Flaky one-off differential:** a single divergence that does not reproduce (slow server, caching)
  is not a signal.
- **ALWAYS-REJECTED — secret read:** any attempt that fetches or prints cloud-metadata credentials,
  `file://` contents, or enumerates internal ports is forbidden and can never be a bughunter
  finding, even if it would "prove more". Reachability is the ceiling.

# Critère d'impact
Base severity **MEDIUM** (the server can be aimed at attacker-chosen destinations). Rises to
**HIGH** only when a benign differential shows an INTERNAL/sensitive surface was reached (e.g.
link-local metadata address responds, internal-only service answers) — reachability of internal
data, still without reading the secret. INFORMATIONAL if only an external callback with no internal
reach. Chaining note: SSRF that reaches an internal credential endpoint is the classic pivot to
cloud-account takeover — flag for a human, do not pursue it in-tool.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="ssrf", wstg=["WSTG-INPV-19"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-918"], wstg:["WSTG-INPV-19"], severity:"MEDIUM"` (or `"HIGH"` if an internal
   destination was reached), `status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, param, method, identity label, the nonce listener host or the
   internal-vs-external pair, and that the confirmation is the callback/differential — NOT a secret
   read).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding**.

# Pour aller plus loin
On demand, load `vuln/ssrf/payloads.md` for destination-filter bypass variants (IP notation,
DNS rebinding concept, redirect chains). Conceptual and BENIGN only — the confirmation stays the
OOB callback or the internal differential; never a metadata credential, port scan, or `file://` read.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP
WSTG-INPV-19. See /NOTICE.
