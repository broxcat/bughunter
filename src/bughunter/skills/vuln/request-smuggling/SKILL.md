---
name: request-smuggling
description: Detection-only test for HTTP request-smuggling desync (CL.TE / TE.CL). Confirm only with a bounded, reproducible, self-contained desync timing signal captured on disk.
triggers: ["request smuggling", "request-smuggling", "http desync", "cl.te", "te.cl", "transfer-encoding", "content-length", "chunked", "WSTG-INPV-15", "CWE-444"]
wstg: ["WSTG-INPV-15"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether a front-end and back-end disagree about request boundaries, allowing a desync
(HTTP Request Smuggling — WSTG-INPV-15, CWE-444). This vertical is **DETECTION-ONLY and
CONSERVATIVE**: produce a confirmed hypothesis + finding ONLY when a BOUNDED, reproducible,
SELF-CONTAINED desync SIGNAL (a differential or timing signal) is captured on disk —
NOTHING MORE.

**Honesty / what is proven.** bughunter proves a reproducible desync SIGNAL exists on a
connection it owns. It does NOT smuggle a victim's request, poison a shared queue, or capture
anyone else's traffic. The signal is the whole finding; exploitation is out of scope here.

# Ce qu'est la vuln (comprendre pour expliquer)
HTTP/1.1 lets a message length be given by `Content-Length` (CL) or `Transfer-Encoding:
chunked` (TE). When a front-end proxy and a back-end server parse these differently, one of
them sees a request boundary where the other does not: leftover bytes from one request get
prepended to the NEXT connection's request. Classic shapes are **CL.TE** (front-end uses CL,
back-end uses TE) and **TE.CL** (the reverse). The defence is to **normalise/reject ambiguous
length framing** (reject requests with both CL and TE, or obfuscated TE) and prefer HTTP/2 end
to end. The bug is *ambiguous length-framing across two hops*.

# Préconditions
- A target host/endpoint from the ledger fronted by a proxy/CDN, `"request-smuggling"` NOT in
  its `tested_for`, given as `{url}`.
- A bounded timing budget (a small delay threshold) for the benign timing probe.
- An optional authenticated identity LABEL if the endpoint is behind auth. Pass the label,
  never the raw credential. The probe stays on a connection YOU opened.

# Signaux de détection (read-only d'abord)
1. `http_probe{url}` for the baseline → read `status`, `Server`/`Via`, `Connection` and
   HTTP version (a single-hop HTTP/2-only origin is generally not susceptible). `recon_probe
   {base}` surfaces the fronted endpoints.
2. One BENIGN, SELF-CONTAINED manual confirmation: send a single CL.TE- or TE.CL-ambiguous
   request crafted so it ONLY delays (or differs) if the back-end desyncs — a bounded
   timing/differential probe on a connection you own (see `payloads.md`). Send a timing CONTROL
   (an unambiguous request) alongside. Capture raw request/response bytes and timings to disk.
3. The confirmation is a bounded delay (or response differential) that reproduces on the
   ambiguous request while the control stays fast/consistent. Apply the criteria to captured
   bytes — never to a guess.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- an ambiguous CL.TE / TE.CL request produced a DESYNC SIGNAL — a bounded delay past the
  threshold, or a reproducible response differential vs an unambiguous control, AND
- the control request (unambiguous framing) did NOT show the signal (so it is framing, not a
  slow/variable server), AND
- the signal REPRODUCES on a repeat and stayed SELF-CONTAINED on a connection you own (no
  second party's request involved), AND
- the raw request/response bytes and timings were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Uniformly slow/variable host:** both the ambiguous request and the control are slow, or the
  delay does not reproduce → latency, not desync.
- **Ambiguity rejected:** the front-end returns 400/rejects requests carrying both CL and TE, or
  an obfuscated TE → framing is normalised → sound.
- **HTTP/2 end-to-end / single hop:** no two disagreeing hops → the premise fails.
- **Always-rejected:** NEVER smuggle a victim request, NEVER poison a shared queue/socket, NEVER
  capture another user's request — stop at the reproducible, self-contained desync timing
  signal. Anything beyond it is not a valid confirmation.

# Critère d'impact
HIGH as a class (desync enables request hijacking, cache poisoning, auth bypass) — but here the
finding is DETECTION-ONLY: it reports the reproducible desync SIGNAL as a lead for a human to
assess under a controlled program, never a demonstrated exploit. Severity is recorded HIGH with
the detection-only caveat explicit in `repro_steps`.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="request-smuggling", wstg=["WSTG-INPV-15"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-444"], wstg:["WSTG-INPV-15"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, the CL.TE/TE.CL shape, the bounded delay threshold, the
   unambiguous control, that the signal must reproduce and stay self-contained, AND that this is
   DETECTION-ONLY — no exploitation was performed).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding**

# Pour aller plus loin
On demand, load `vuln/request-smuggling/payloads.md` for the CL.TE vs TE.CL concept, the benign
timing-probe idea (a request that only delays if the back-end desyncs) and `Transfer-Encoding`
obfuscations as CONCEPTS. Conceptual and BENIGN only — stop at the self-contained desync signal;
never smuggle, poison a queue, or capture another user's request.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-INPV-15. See /NOTICE.
