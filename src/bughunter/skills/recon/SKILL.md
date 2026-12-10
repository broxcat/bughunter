---
name: recon
description: Enumerate in-scope endpoints and record them (method, url, path, auth) to the endpoints ledger so hunters have targets.
triggers: ["new target", "empty endpoints ledger", "base url", "enumerate", "map attack surface"]
wstg: ["WSTG-INFO-07", "WSTG-INFO-08", "WSTG-INFO-09"]
budget_tokens: 2200
version: 1
---

# Objectif
Build the attack surface for one in-scope base URL: discover candidate endpoints and
write each as a structured row in the `endpoints.jsonl` ledger. No vulnerability testing
here — recon only produces targets for later hunt skills.

# Préconditions
- An in-scope base URL is known (scope is code-enforced; out-of-scope hosts are blocked).
- The endpoints ledger is empty for this target, or you are extending it.
- No identity/auth is required to run `recon_probe`.

# Méthode pas-à-pas
1. Call `recon_probe` with `{"base": "<in-scope base url>"}`.
2. Read `facts.endpoints`: a list of `{method, url, path, auth}`. Each is a candidate.
3. Optionally confirm a single uncertain endpoint with `http_probe{url}` to read its
   real status/content-type before recording (do not loop over all of them).
4. For every discovered endpoint, record one Endpoint row (see Critère de sortie). Mark
   `tested_for: []` (nothing tested yet). Note any object-id-looking path params
   (`/{id}`, numeric, UUID) in `params` and `notes` — these are IDOR leads.
5. When `facts.endpoints` is exhausted, stop. Do not invent endpoints not returned by a
   tool.

# Signal POSITIF (binary)
`recon_probe` returned at least one endpoint in `facts.endpoints`, and each recorded row
is backed by a tool fact (present in `facts.endpoints` or confirmed by `http_probe`).

# Faux positifs à EXCLURE (binary)
- An endpoint NOT present in any tool's `facts` → never record it (no hallucinated paths).
- A URL whose probe/scope-guard reported out-of-scope or blocked → drop it.
- A duplicate of an already-recorded `method + path` → skip (ledger keeps last state per id).
- A redirect to a login/error page is still a valid endpoint row, but set `auth` and
  `status` to what the tool actually reported, not what you expect.

# Critère de sortie
Append to `endpoints.jsonl` (via the memory façade) one row per discovered endpoint:
```
{id, ts, method, url, host, path, params:[{name,in}], auth, source:"crawl",
 status, content_type, tested_for:[], notes}
```
Fields `method/url/path/auth/status/content_type` must come from tool facts. Finish with
`final{summary}` stating how many endpoints were written and how many carry an object-id
param (IDOR leads). Recon never writes hypotheses or findings.
The deterministic `recon` also writes `assets.json` (consolidated asset inventory); `recon.md` is only its human view.

# Pour aller plus loin
On demand, load `recon/sources.md` for additional passive-discovery source patterns
(robots, sitemaps, JS route hints). Not injected by default.
