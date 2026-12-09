---
name: web2-recon
description: Passive→active recon methodology (crt.sh, subfinder, dns/httpx, crawl, historical URLs, gf triage, JS analysis) that ROUTES to bughunter's deterministic in-code recon engine. Guidance only; the engine does the enumeration and scope-gates every request.
triggers: ["recon", "asset discovery", "subdomain", "attack surface", "crawl", "JS analysis", "endpoints", "waybackurls", "httpx"]
wstg: ["WSTG-INFO-07", "WSTG-INFO-08", "WSTG-INFO-09"]
budget_tokens: 2400
version: 1
---

# Objectif
Describe the passive→active recon pipeline so a hunter knows what surface to seek and how to
triage it — then ROUTE that intent to bughunter's deterministic recon engine, which does the
actual enumeration in code and writes the `endpoints.jsonl` ledger. Pure methodology: this
skill runs nothing itself and invents no endpoint.

**Honesty / what is proven.** Recon in bughunter is DETERMINISTIC and lives in code (not in
this file and not in the LLM). This skill is the map of the territory; the engine's `recon`
tool is what actually probes, in scope, and records rows.

# Ce qu'est la vuln (comprendre pour expliquer)
Recon is not a vuln — it is the surface you then test. Most missed bugs live on forgotten
surface: stale subdomains, historical URLs, JS-referenced endpoints, versioned/sibling routes.
The discipline is to widen the surface passively first (no detection), then probe actively,
always inside scope.

# Préconditions
- A loaded scope (`state/<target>/scope.json`); the engine refuses to run outside it.
- The active target's base host(s). This skill reads/triages surface; it never widens scope.

# Signaux de détection (read-only d'abord)
## Passive first (no active traffic to the target)
- Certificate transparency (crt.sh) for subdomains; passive sources (subfinder, assetfinder).
- Historical URLs (waybackurls / gau) — forgotten endpoints and parameters.
These are CONCEPTS that feed the engine; prefer running the engine's deterministic recon,
which enumerates candidates and records `{method, url, path, auth}` rows in scope.

## Active second (routed through the engine / read-only probes)
- DNS resolution + live-host probing (dnsx / httpx style) → the engine's recon.
- Crawl for linked endpoints; `http_probe{url}` for a safe read-only fact on one in-scope URL.
- Triage the URL set (gf-style patterns) into candidate buckets: id params (IDOR), search/filter
  (SQLi/NoSQLi), URL inputs (SSRF), file endpoints (upload/traversal), auth routes (OAuth/SAML),
  admin/version/sibling paths (broken-access-control).

## JS analysis
- Read bundled JS for referenced endpoints and route patterns to add to the surface. Treat any
  apparent secret as SENSITIVE: note its location, never print or reuse it — hand it to the
  human. The confirmation that a key "works" is out of scope for this benign recon skill.

# Signal POSITIF (binary)
This skill emits no finding. Recon "succeeds" when the engine has written in-scope endpoint
rows and this skill has triaged them into class candidates for `surface` to rank. Any apparent
vuln is a hypothesis for a `vuln/<class>` skill to confirm with captured evidence.

# Faux positifs & always-rejected (binary)
- **Out-of-scope asset:** a discovered host/path outside `scope.json` is not a target — the
  guard rejects it; do not probe it, do not report it as surface to attack.
- **Secret "disclosure" from JS alone:** an apparent key in a bundle is INFORMATIONAL until a
  real, in-scope, benign impact is shown; never verify it by using it.
- **Version/banner alone:** not a finding without a working, in-scope benign confirmation.

# Critère d'impact
Recon sets up impact; it carries none itself. The 5-minute rule: if a host shows nothing
interesting after 5 minutes (all 403 / static / no API / no JS endpoints), rotate to the next.

# Critère de sortie
No finding and no direct ledger write from this skill — the engine's deterministic recon owns
the `endpoints.jsonl` write. Output: a triaged candidate list routed to `surface` (prioritise)
and then to the per-class skills. **No captured raw evidence ⇒ no finding** downstream.

# Pour aller plus loin
Pair with `surface` (rank the ledger), `bb-methodology` (phase flow) and `security-arsenal`
(benign bypass patterns / wordlist pointers). Keep every candidate turning into one in-scope,
benign experiment.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Its passive→active pipeline, URL/gf triage buckets and JS-analysis notes are reformulated into
bughunter's model, where recon is deterministic in code and scope-gated, and this file is
methodology that routes to that engine. See /NOTICE.
