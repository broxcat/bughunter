---
name: path-traversal
description: Test one path/filename parameter for directory traversal. Confirm only with a captured BENIGN marker file resolved from OUTSIDE the intended root, or a reproducible in-root-vs-escaped differential — never reading a secret or system file.
triggers: ["path traversal", "directory traversal", "lfi", "local file inclusion", "../", "dot dot slash", "file parameter", "download", "include", "WSTG-ATHZ-01", "CWE-22"]
wstg: ["WSTG-ATHZ-01"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether one parameter that names a file or path lets an attacker escape the intended
directory and resolve a file OUTSIDE it — path / directory traversal (WSTG-ATHZ-01, CWE-22).
Produce a confirmed hypothesis + finding ONLY when a BENIGN signal is captured as raw evidence:
either a known benign MARKER file is served from outside the intended root, or a reproducible
in-root-vs-escaped differential shows the `../` sequence changing which file is resolved. Never read
a secret or system file.

**Honesty / what is proven.** bughunter proves the input *escapes the intended directory*
(the path is resolved relative to attacker-controlled `../`). A positive is "my traversal resolved
outside the root", the necessary condition a human then scopes for impact. It is NOT a demonstration
of reading sensitive data — that is forbidden. The finding is labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
Path traversal happens when untrusted input is concatenated into a filesystem path without
canonicalising and confining it, so `../` (and its encodings) walk up out of the intended base
directory. Depending on the handler this exposes files outside the web root, enables local file
inclusion, or (with uploads) zip-slip writes. Root cause is building a path from user input; the
real defence is to **canonicalise the resolved path and verify it stays within an allow-listed base
directory** (reject anything that resolves outside), plus reject `..` segments and decoded
separators. Typical sinks: `?file=`, `?page=`, download/export handlers, template include params,
archive extractors.

# Préconditions
- A target endpoint from the ledger with a path/filename parameter, `"path-traversal"` NOT in its
  `tested_for`, given as `{url, param, method}` and the name of a KNOWN benign in-root file to use
  as the baseline.
- A known BENIGN marker that exists outside the intended root but is NOT a secret (e.g. a world-
  readable, non-sensitive file the target is authorized to expose for testing), when available.
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the raw
  credential.

# Signaux de détection (read-only d'abord)
1. Use `http_probe{url}` / `recon_probe{base}` to confirm the endpoint and capture a BASELINE:
   request the known in-root file by name and record its status/size/content signature.
2. Then run ONE deliberate benign confirmation and capture the raw request/response to disk:
   - **Marker outside root:** set `param` to a traversal sequence resolving to the authorized BENIGN
     marker outside the root (e.g. `../../<benign-marker>`, encodings in `payloads.md`) and confirm
     that file's distinctive benign content is served.
   - **Differential:** compare an IN-ROOT path to the same path prefixed with `../` that escapes and
     re-enters (or resolves to a different known-benign file) — a reproducible change in the
     resolved content/status shows the escape is honoured.
3. Confirmation is the benign marker (or the reproducible escaped differential); NEVER point the
   traversal at `/etc/passwd`, an app secret, or any sensitive file.
4. Mark the endpoint `tested_for += ["path-traversal"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- a traversal sequence resolved a file from OUTSIDE the intended root — EITHER the authorized benign
  MARKER's distinctive content was served, OR a REPRODUCIBLE in-root-vs-escaped differential shows
  the `../` changed which file is resolved, AND
- the signal tracks the traversal input (removing the `../` sequence returns to the in-root
  baseline), AND
- the resolved file is a BENIGN marker / differential — no secret or system file was read, AND
- the raw request/response were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Traversal neutralised:** the `../` is stripped/canonicalised and the in-root file (or a 404) is
  returned unchanged — confinement works. This is the hard false-positive bar.
- **Flaky one-off differential:** a single divergence that does not reproduce is not a signal.
- **File-not-found only:** an error with no benign marker served and no reproducible differential is
  inconclusive, not a finding.
- **ALWAYS-REJECTED — secret read / RCE:** reading `/etc/passwd`, app config/secrets, or any
  sensitive file; log-poisoning → RCE; or PHP-wrapper / LFI → RCE is forbidden and can never be a
  bughunter finding. A benign marker outside the root (or the escaped differential) is the ceiling.

# Critère d'impact
Base severity **MEDIUM** (the handler resolves files outside its intended root). It would rise to
**HIGH** if a real secret were exposed — but bughunter NEVER reads a secret, so severity stays
MEDIUM and the human is told the escape reaches outside the root and to scope sensitive-file
exposure separately. INFORMATIONAL if the escape only reaches other benign in-scope files with no
sensitivity. Chaining note (for a human): traversal into upload/log paths is the classic LFI→RCE
pivot — flag it, do NOT pursue it in-tool.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="path-traversal", wstg=["WSTG-ATHZ-01"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-22"], wstg:["WSTG-ATHZ-01"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, param, method, identity label, the in-root baseline file, the
   traversal encoding used and the benign marker / escaped differential, and that the confirmation
   is the benign out-of-root resolution — NO secret read, NO LFI→RCE).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding**.

# Pour aller plus loin
On demand, load `vuln/path-traversal/payloads.md` for the traversal encoding table (`..%2f`,
double-encoding, `....//`, absolute path, legacy null-byte concept, zip-slip in archive uploads).
Conceptual and BENIGN only — the confirmation stays the benign marker / escaped differential; never
a secret file, log poisoning, or wrapper RCE.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP
WSTG-ATHZ-01. See /NOTICE.
