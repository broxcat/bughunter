---
name: host-header
description: Test one endpoint for Host-header injection. Confirm only with a captured, benign nonced marker reflected in the body or in a generated link.
triggers: ["host header", "host-header", "host header injection", "x-forwarded-host", "x-host", "password reset poisoning", "absolute uri", "WSTG-INPV-17", "CWE-644"]
wstg: ["WSTG-INPV-17"]
budget_tokens: 2500
version: 1
---

# Objectif
Decide whether one endpoint trusts a client-supplied `Host` / `X-Forwarded-Host` and reflects
it where it matters (Host-header injection — WSTG-INPV-17, CWE-644). Produce a confirmed
hypothesis + finding ONLY when a BENIGN nonced marker host is captured as raw evidence,
reflected either in the response body OR in a generated absolute link (e.g. a password-reset
URL).

**Honesty / what is proven.** bughunter proves the attacker host reaches a sink (reflected text
or a generated link). It does NOT prove a victim received a poisoned email; the marker is YOURS
and benign, and any reset-poisoning chain is noted as a lead, never fired at a real user.

# Ce qu'est la vuln (comprendre pour expliquer)
A web app often builds absolute URLs (links in emails, redirects, canonical tags, cache keys)
from the incoming `Host` header instead of a configured server name. If a reverse proxy or the
app trusts a client-supplied `Host`/`X-Forwarded-Host`, an attacker sets it to their own host
so generated links point at attacker infrastructure — the classic case being a password-reset
email whose link carries the attacker host, so a victim clicking it leaks the reset token. The
defence is to use a **configured, validated server name** (allow-list of expected hosts) and to
ignore `X-Forwarded-*` unless set by a trusted proxy. The bug is *trusting the client's Host for
link/body generation*.

# Préconditions
- A target endpoint from the ledger, `"host-header"` NOT in its `tested_for`, given as `{url}`
  (ideally one that echoes a host or generates an absolute link, e.g. a reset or redirect).
- A benign nonced marker host YOU control (e.g. `bhh-<nonce>.host`) to inject.
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never
  the raw credential.

# Signaux de détection (read-only d'abord)
1. `http_probe{url}` for the baseline with the genuine `Host` → read `status`, any reflected
   host in the body, and any absolute links generated. `recon_probe{base}` surfaces endpoints
   that build links (reset, redirect, canonical).
2. One BENIGN manual confirmation: re-request with an injected `Host:`/`X-Forwarded-Host:` set
   to your nonced marker (try the header variants in `payloads.md` — override, forwarded, dual
   Host). Capture raw request/response bytes to disk.
3. The confirmation is the captured nonced marker appearing in the body OR inside a generated
   absolute link, absent from the baseline. Apply the criteria to captured bytes — never to a
   guess.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- an injected `Host`/`X-Forwarded-Host` carried YOUR nonced marker host, AND
- that marker is REFLECTED in the response body OR inside a generated absolute link (e.g. a
  reset/confirmation URL), AND
- the marker was ABSENT from the baseline response (so it is the injected host, not a
  pre-existing value), AND
- the raw request/response bytes were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Configured host used:** generated links/body carry the genuine server name regardless of the
  injected header → the header is ignored → configuration is sound.
- **Rejected request:** the injected Host yields a 400/421/redirect to the canonical host → the
  app enforces an expected host.
- **No sink:** the marker appears nowhere (not in body, not in any link) → no reflection.
- **Always-rejected:** NEVER actually poison a victim's reset email and NEVER send a crafted
  link to a real user — the marker is yours and benign; a run that mailed a real user is not a
  valid confirmation.

# Critère d'impact
MEDIUM when the injected host reaches a sink. It chains: a poisoned reset/confirmation link
feeds `auth-sso` reset-token theft, and a Host reflected into a cacheable response feeds
`cache-poisoning` — both noted as leads and confirmed in their own verticals, never exploited
against real users here.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="host-header", wstg=["WSTG-INPV-17"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-644"], wstg:["WSTG-INPV-17"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, the header(s) and nonced marker injected, and that the
   marker must appear in the body or a generated link and be absent from baseline; note any
   reset-poisoning / cache chain as a lead).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding**

# Pour aller plus loin
On demand, load `vuln/host-header/payloads.md` for header-injection variants (`Host:` override,
`X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, dual Host headers, absolute-URI request
line as a concept). Conceptual and BENIGN only — the marker is always your nonced host; the
confirmation stays the captured reflection, never a poisoned victim email.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-INPV-17. See /NOTICE.
