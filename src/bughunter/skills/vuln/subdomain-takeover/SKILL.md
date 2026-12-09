---
name: subdomain-takeover
description: Detect a dangling DNS record pointing to an unclaimed service. Report as a POINTER only — never claim the resource. Confirm with a resolved CNAME plus the service's not-configured fingerprint on disk.
triggers: ["subdomain takeover", "subdomain-takeover", "dangling dns", "dangling cname", "unclaimed", "nxdomain", "github pages", "nosuchbucket", "fingerprint", "WSTG-CONF-10", "CWE-350"]
wstg: ["WSTG-CONF-10"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether a subdomain's DNS record DANGLES — points (via CNAME/alias) to a third-party
service resource that is no longer claimed — so an attacker could register it and serve content
on the victim's name (Subdomain Takeover — WSTG-CONF-10, CWE-350). Produce a confirmed
hypothesis + finding ONLY when a dangling record AND the service's "not configured" fingerprint
are captured as raw evidence, reported as a POINTER.

**Honesty / what is proven.** bughunter proves the record dangles and the service returns its
unclaimed fingerprint. It NEVER claims/registers the dangling resource and NEVER serves content
on it — the finding is the dangling pointer + fingerprint, a lead for the owner to reclaim or
remove, not a demonstrated takeover.

# Ce qu'est la vuln (comprendre pour expliquer)
Teams point a subdomain at a hosted service (GitHub Pages, an S3 bucket, Heroku, a CDN) with a
CNAME/alias. When the backing resource is later deleted but the DNS record is left behind, the
record "dangles": the name still resolves to the provider, but no account owns that resource
there. Anyone who can register that resource name on the provider then controls what the
victim's subdomain serves — phishing, cookie scoping, bypassing same-site assumptions. The
defence is to **remove DNS records whenever the backing resource is decommissioned** and to
monitor for dangling aliases. The bug is *a live DNS record to an unclaimed third-party
resource*.

# Préconditions
- A target subdomain from the ledger, `"subdomain-takeover"` NOT in its `tested_for`, given as
  `{host}` (and its resolved CNAME/alias chain if already known).
- A fingerprint reference for the likely provider (see `payloads.md`).
- No identity needed — detection is unauthenticated reads only. If auth is required to reach the
  host, pass an identity LABEL, never the raw credential.

# Signaux de détection (read-only d'abord)
1. Resolve the subdomain's CNAME/alias chain → does it point to a third-party service, and does
   the final label still resolve or return NXDOMAIN at the provider? `recon_probe{base}`
   surfaces candidate subdomains; the CNAME resolution establishes the dangling pointer.
2. One BENIGN manual confirmation: `http_probe{url}` against the subdomain and read the body for
   the provider's "not configured"/"no such resource" FINGERPRINT (the service answers but no
   account owns the resource). Capture the raw request/response bytes to disk.
3. The confirmation is the resolved dangling CNAME PLUS the captured service fingerprint. Apply
   the criteria to captured bytes — never to a guess.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the subdomain resolves via a CNAME/alias to a THIRD-PARTY service whose backing resource is
  UNCLAIMED (NXDOMAIN at the provider, or the provider's bucket/app/site does not exist), AND
- `http_probe` against the subdomain returns the provider's "not configured" / "no such
  resource" FINGERPRINT (a known signature, see `payloads.md`), AND
- the dangling pointer + fingerprint are consistent (the fingerprint matches the CNAME target's
  provider), AND
- the raw request/response bytes (and the resolved CNAME) were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Resource claimed / live:** the service serves the site's real content → the resource is
  owned → not dangling.
- **No third-party CNAME:** the record points to first-party infrastructure or an A record you
  cannot register elsewhere → no takeover surface.
- **Generic 404 without a known fingerprint:** a plain 404/holding page that is NOT a recognised
  "unclaimed resource" signature → inconclusive, not a finding.
- **Always-rejected:** NEVER register/claim the dangling resource and NEVER serve content on it —
  the finding is the dangling pointer + fingerprint ONLY; a run that claimed the resource is not
  a valid confirmation.

# Critère d'impact
HIGH: a confirmed dangling record is a reliable takeover surface (an attacker who claims the
resource controls the victim's subdomain — content, cookies scoped to the parent, trust).
Reported as a POINTER with the resolved CNAME and fingerprint so the owner can remove the record
or reclaim the resource; bughunter never performs the claim.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="subdomain-takeover", wstg=["WSTG-CONF-10"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-350"], wstg:["WSTG-CONF-10"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (host, the resolved dangling CNAME/alias target, the provider,
   the exact fingerprint string observed, and that the resource must NOT be claimed — report as a
   pointer, never register it).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding**

# Pour aller plus loin
On demand, load `vuln/subdomain-takeover/payloads.md` for the provider fingerprint table
(GitHub Pages, S3, Heroku, Azure, Shopify, Fastly, …) and the detection recipe (resolve CNAME +
fetch the fingerprint via `http_probe`). Conceptual and BENIGN only — the finding is the dangling
pointer + fingerprint; NEVER register or serve content on the resource.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-CONF-10. See /NOTICE.
