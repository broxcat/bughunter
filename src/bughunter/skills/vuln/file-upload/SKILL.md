---
name: file-upload
description: Test a file-upload endpoint for an unrestricted-type bypass. Confirm only with a captured, BENIGN, INERT marker file that crosses the type filter and lands somewhere served, while an honest control is rejected, then delete/restore.
triggers: ["file upload", "unrestricted upload", "upload bypass", "double extension", "content-type spoof", "magic bytes", "web shell", "WSTG-BUSL-09", "CWE-434"]
wstg: ["WSTG-BUSL-09"]
budget_tokens: 2700
version: 1
---

# Objectif
Decide whether a file-upload endpoint lets a disallowed file type cross its filter and land
somewhere it is served or otherwise dangerous (Unrestricted Upload of File with Dangerous
Type — WSTG-BUSL-09, CWE-434). Produce a confirmed hypothesis + finding ONLY when a BENIGN,
INERT marker file is captured as raw evidence crossing the type filter AND landing at a
served/dangerous location, while an HONEST control file is correctly rejected. This family is
**MUTATING**: it writes a file to the server, so it runs ONLY behind an explicit
`--enable-mutation` opt-in, scope-gated, against an authorised target with a disposable test
account — and it DELETES/RESTORES the uploaded marker. Honesty: a positive proves the filter
was bypassed with an INERT file; it does NOT execute a shell — that is proven only with a
benign inert marker, never a live payload.

# Ce qu'est la vuln (comprendre pour expliquer)
An upload handler is dangerous when it decides a file's type from attacker-controlled signals
(the filename extension, the `Content-Type` header, a sniffed prefix) and then stores it where
the server will later serve or execute it. An attacker who gets an executable type past the
check — `shell.php` as `shell.php.jpg`, a spoofed `image/jpeg`, a fake magic-byte prefix — and
whose file lands under a web-served path can achieve code execution or stored XSS. The defence
is to validate type from CONTENT (server-side), pin an allow-list of real types, rename to a
random server-chosen name, strip the extension, and store OUTSIDE the web root or on a
non-executing store. The bug is trusting client-supplied type signals and serving the result.

# Préconditions
- An upload endpoint from the ledger with `"file-upload"` NOT in its `tested_for`, given as
  `{url, method, field}` (the multipart file field) plus, if known, the served path template
  where uploads appear.
- A disposable test account; uploads are attributed only to it.
- The marker is a BENIGN, INERT, nonce-named file (no script that runs) prepared by the
  operator. NEVER a web shell or any live/executable payload.
- `restore`: the delete step that removes the uploaded marker. REQUIRED for this mutating
  vertical (a point with no `restore` is rejected) — the operator leaves the target as found.
- Mutation opt-in: the upload runs only under `--enable-mutation`. Default is read-only.
- An authenticated identity LABEL. Pass the label, never the raw cookie/bearer.

# Signaux de détection (read-only d'abord)
1. Read-only recon first: `recon_probe{base}` to find the upload endpoint and the served
   upload path; `http_probe{url}` to confirm the baseline (the honest allowed type, where
   files appear). No file written yet.
2. Gated benign mutating confirmation (only under `--enable-mutation`): the operator uploads
   the INERT nonce-named marker through a type-filter bypass (double extension, Content-Type
   spoof, magic-byte prefix, inert SVG/HTML marker). Then `http_probe` the served path to see
   whether the marker lands and is returned. Capture each raw request/response to disk.
3. CONTROL: upload an HONEST disallowed file by the book (true disallowed extension AND true
   `Content-Type`, no trick). A sound server REJECTS it. The control distinguishes a real
   bypass from an endpoint that accepts everything.
4. DELETE/RESTORE the uploaded marker and confirm it is gone.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- the INERT marker CROSSED the type filter (accepted despite a disallowed real type) via a
  bypass, AND it LANDED at a served/dangerous location (retrievable via `http_probe`, or
  stored where it would be served/executed), AND
- the HONEST control (genuine disallowed type, no trick) was correctly REJECTED (so the
  filter exists and the marker truly bypassed it), AND
- the uploaded file was a BENIGN INERT nonced marker and it was DELETED/RESTORED, AND
- the raw requests/responses of the upload, the control and the delete were written to disk
  (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Honest control also accepted:** the endpoint accepts any file including an honest
  disallowed one → there is no filter to bypass; note it, but the "bypass" claim is void.
- **Marker rejected:** the bypass marker was refused (content validated, extension pinned) →
  the filter is sound.
- **Accepted but not served/dangerous:** the marker stored outside the web root, renamed to a
  non-executing name, or never served back → crossing alone is not impact.
- **Live/executable payload:** any upload of a web shell or a script that runs (live SVG/HTML
  with executing script) → always-rejected; only an INERT nonced marker is permitted.
- **Not deleted/restored:** the marker left on the server → always-rejected for this mutating
  vertical.
- **No captured evidence:** a status code or an assumption alone.

# Critère d'impact
Severity HIGH when the crossed, served location would execute (a script type under a web root
that runs it) or persist active content (stored XSS). Impact is stated from the captured
served response of the INERT marker — never by uploading anything live to "prove" execution.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="file-upload", wstg=["WSTG-BUSL-09"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-434"], wstg:["WSTG-BUSL-09"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, method, file field, the inert nonced marker, the
   bypass used, where it landed and that it was served, the rejected honest control, that
   browser/shell execution was NOT verified, AND that the marker was deleted/restored).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never claim an upload bug from a 200
alone, and never upload a live payload.

# Pour aller plus loin
On demand, load `vuln/file-upload/payloads.md` for the bypass table (double extension,
Content-Type spoof, magic-byte prefix, inert SVG/HTML marker, trailing-dot/null concept).
Conceptual and BENIGN only — an inert nonced marker, always deleted; never a web shell or any
live payload.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-BUSL-09. See /NOTICE.
