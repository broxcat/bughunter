---
name: xxe
description: Test an XML-parsing endpoint for XML External Entity processing. Confirm only with a captured out-of-band callback from the parser, or an internal entity-expansion differential — never file exfiltration or billion-laughs DoS.
triggers: ["xxe", "xml external entity", "xml injection", "doctype", "entity", "svg upload", "docx", "ooxml", "external dtd", "WSTG-INPV-07", "CWE-611", "soap"]
wstg: ["WSTG-INPV-07"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether an endpoint that parses XML resolves external/declared entities under attacker
control — XML External Entity processing (WSTG-INPV-07, CWE-611). Produce a confirmed hypothesis +
finding ONLY when a BENIGN signal is captured as raw evidence: either the XML parser reached an
out-of-band listener YOU control, or an INTERNAL entity-expansion differential shows a declared
entity being substituted. Never exfiltrate a file; never trigger an entity-expansion DoS.

**Honesty / what is proven.** bughunter proves the parser *resolves entities / fetches external
references* (processing enabled). It does NOT prove — and must never attempt — reading local files
or amplifying entities to exhaust the host. A positive is "the parser resolved my entity", the
necessary condition a human then scopes for impact. The finding is labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
XXE happens when an XML parser processes a `DOCTYPE` with entity declarations that the application
accepts from untrusted input, with external-entity resolution left enabled. The parser then fetches
attacker-named URLs or substitutes declared entities, enabling SSRF-style reachability, file
disclosure, or DoS. Root cause is a permissive parser on untrusted XML; the real defence is to
**disable DOCTYPE / external-entity / parameter-entity processing** (e.g. `disallow-doctype-decl`)
on every XML parser that touches user input. Typical sinks: SOAP/XML APIs, SVG and OOXML (`.docx`,
`.xlsx`) uploads, SAML, RSS/sitemap importers.

# Préconditions
- A target endpoint from the ledger that accepts XML (or an XML-bearing upload: SVG, OOXML),
  `"xxe"` NOT in its `tested_for`, given as `{url, method, content_type}`.
- An out-of-band listener YOU control and are authorized to use, named by a unique nonce host, for
  the external-entity callback signal.
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the
  raw credential.

# Signaux de détection (read-only d'abord)
1. Use `http_probe{url}` / `recon_probe{base}` to confirm the endpoint and capture a BASELINE: a
   well-formed XML document with NO DOCTYPE, recording the normal response.
2. Then run ONE deliberate benign confirmation and capture the raw request/response to disk:
   - **OOB:** declare an external entity pointing at `http://bhxxe-<nonce>.<collab>/` (via an
     external DTD) and watch your listener for a hit carrying the nonce from the target's egress.
   - **Internal differential:** declare an INTERNAL entity bound to a benign literal and reference
     it; a reproducible divergence (the substituted literal appears / the document is accepted
     differently) versus the baseline shows entity substitution is on.
3. For an SVG or OOXML upload, embed the same benign DOCTYPE in the uploaded XML part.
4. Mark the endpoint `tested_for += ["xxe"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the parser processed the entity — EITHER your out-of-band listener received a hit carrying the
  unique nonce from the target's egress, OR an INTERNAL declared entity was reproducibly
  substituted (benign literal appears / differential versus baseline), AND
- the signal is attributable to YOUR injected DOCTYPE/entity (nonce present / substitution tracks
  the entity you declared), AND
- no local file content was read and no entity-expansion amplification was used, AND
- the raw request/response (and any captured callback record) were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Entities ignored:** no callback and the declared entity is not substituted (parser hardened /
  DOCTYPE rejected) — processing is off.
- **Parse error only:** the server returns a generic XML error with no callback and no substitution
  — not proof of external resolution.
- **Flaky one-off differential:** a single divergence that does not reproduce is not a signal.
- **ALWAYS-REJECTED — file exfil / DoS:** any `SYSTEM "file://…"` read of local files, any
  billion-laughs / quadratic-blowup entity-expansion DoS, or parameter-entity exfiltration of local
  file contents is forbidden and can never be a bughunter finding. OOB reachability or benign
  internal substitution is the ceiling.

# Critère d'impact
Base severity **MEDIUM** (the parser resolves attacker-controlled entities). Note for a human when
OOB reachability touches an internal surface (SSRF-style pivot) or when the parser type suggests
file-read is possible — flag it, do NOT attempt the file read. INFORMATIONAL if only a benign
internal substitution with no external reach.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="xxe", wstg=["WSTG-INPV-07"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-611"], wstg:["WSTG-INPV-07"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, method, content-type/upload kind, identity label, the nonce
   listener host or the internal-entity declaration, and that the confirmation is the callback /
   benign substitution — NO file read, NO expansion DoS).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding**.

# Pour aller plus loin
On demand, load `vuln/xxe/payloads.md` for the benign variants (SVG upload, OOXML, external-DTD OOB
concept, internal-entity differential). Conceptual and BENIGN only — the confirmation stays the OOB
callback or the internal substitution; never a `file://` read or a billion-laughs document.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP
WSTG-INPV-07. See /NOTICE.
