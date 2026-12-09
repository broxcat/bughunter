---
name: cache-poisoning
description: Test one cacheable endpoint for web cache poisoning via an unkeyed input. Confirm only with a captured cache-HIT serving back YOUR nonced marker, isolated by your own cache-buster.
triggers: ["cache poisoning", "cache-poisoning", "web cache", "unkeyed input", "x-forwarded-host", "x-cache", "cf-cache-status", "age header", "cache-buster", "WSTG-INPV-17", "CWE-349"]
wstg: ["WSTG-INPV-17"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether one cacheable endpoint reflects an UNKEYED input into a stored response, so a
cache later serves attacker-influenced content (Web Cache Poisoning — WSTG-INPV-17, CWE-349).
Produce a confirmed hypothesis + finding ONLY when a BENIGN nonced marker injected via an
unkeyed header is captured being served back from the cache (a cache HIT), isolated to your own
cache key by a cache-buster, reproducibly on disk.

**Honesty / what is proven.** bughunter proves an unkeyed input lands in a CACHED response on a
key YOU isolated. It does NOT poison a key real users share; the marker is benign and the entry
is scoped to your own cache-buster.

# Ce qu'est la vuln (comprendre pour expliquer)
A cache stores a response under a KEY (usually method + path + some headers). Inputs NOT in the
key are "unkeyed" — e.g. `X-Forwarded-Host` or `X-Forwarded-Scheme`. If the app reflects an
unkeyed input into the response AND the response is cacheable, the first request fixes that
content for everyone who shares the key: subsequent victims get the attacker's value
(a hijacked resource URL, a redirect, injected markup). The defence is to **include every
reflected input in the cache key, or not reflect unkeyed inputs at all**, plus correct
`Cache-Control`/`Vary`. The bug is *a cacheable response reflecting an input the cache does not
key on*.

# Préconditions
- A target cacheable endpoint from the ledger, `"cache-poisoning"` NOT in its `tested_for`,
  given as `{url}` (static-ish or CDN-fronted, carrying cache indicators).
- A benign nonced marker YOU control to inject via a candidate unkeyed header.
- A unique cache-buster value (a query param) YOU own, to ISOLATE your cache key from shared
  keys so no real user's entry is touched.
- An optional authenticated identity LABEL if the endpoint is behind auth. Pass the label,
  never the raw credential.

# Signaux de détection (read-only d'abord)
1. `http_probe{url}` for the baseline → read cache indicators (`Age`, `X-Cache`,
   `CF-Cache-Status`, `Cache-Control`) and whether any header reflects into the body.
   `recon_probe{base}` surfaces other cacheable paths under the base.
2. One BENIGN manual confirmation, ALWAYS with your own cache-buster on the URL to isolate the
   key: request #1 injects the nonced marker via a candidate unkeyed header (see `payloads.md`)
   and observes reflection + a cache MISS/store; request #2 (same URL + cache-buster, WITHOUT
   the injected header) observes whether the cache serves your marker back as a HIT. Capture
   raw request/response bytes of both to disk.
3. The confirmation is request #2 returning YOUR marker with a cache-HIT indicator, on the key
   you isolated. Apply the criteria to captured bytes — never to a guess.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- an UNKEYED input (a header not in the cache key) carried YOUR nonced marker and was
  REFLECTED into a CACHEABLE response (request #1), AND
- a follow-up request WITHOUT that header, on the same isolated cache-buster key, is served
  YOUR marker back with a cache-HIT indicator (`X-Cache: HIT`/`CF-Cache-Status: HIT`/a growing
  `Age`), AND
- the behaviour is reproducible and the key was ISOLATED by your own cache-buster (no shared
  key touched), AND
- the raw request/response bytes of both requests were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Not cacheable:** `Cache-Control: no-store/private` or every response is a MISS → nothing is
  stored to poison.
- **Keyed input:** the reflected input IS part of the cache key (`Vary` includes it, or a
  different value yields a different key) → it cannot poison a shared response.
- **Reflection without a HIT:** the marker reflects on request #1 but the follow-up is a fresh
  MISS / lacks the marker → not actually cached.
- **Always-rejected:** NEVER poison a key that real users share (always isolate with your own
  cache-buster) and NEVER store XSS/redirect content in a shared cache — only a benign marker on
  your own isolated key counts.

# Critère d'impact
MEDIUM when a benign unkeyed reflection is confirmed cached on an isolated key. It rises to HIGH
when the unkeyed input would drive a harmful stored effect at scale (a host/redirect/script that
would hit many users on a shared key) — noted as a chain with `host-header`/`crlf`, never
actually stored on a shared key here.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="cache-poisoning", wstg=["WSTG-INPV-17"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-349"], wstg:["WSTG-INPV-17"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, the cache-buster used to isolate the key, the unkeyed
   header + nonced marker, and that a tokenless follow-up on the same key must return the marker
   with a cache-HIT; HIGH only if a shared-key harmful effect is separately reasoned, never
   stored).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding**

# Pour aller plus loin
On demand, load `vuln/cache-poisoning/payloads.md` for unkeyed-header candidates
(`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`, a cache-buster param) and cache
indicators (`Age`, `X-Cache`, `CF-Cache-Status`). Conceptual and BENIGN only — always isolate
with your own cache-buster; the confirmation stays a benign marker served from your own key.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-INPV-17. See /NOTICE.
