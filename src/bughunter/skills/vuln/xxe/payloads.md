# XXE — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that an XML parser resolves your
entities* — not a file-disclosure kit, not a DoS generator. One deliberate, authorized, benign
request per variant, always with captured evidence. The confirmation is ALWAYS an out-of-band
callback carrying your nonce or a reproducible internal-entity substitution, NEVER the contents of
a local file and NEVER an entity-expansion amplification.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No `SYSTEM "file://…"` reads:** never declare an entity that reads `/etc/passwd` or any local
  file / app secret.
- **No billion-laughs / quadratic-blowup DoS:** never nest entities to amplify and exhaust memory
  or CPU.
- **No parameter-entity exfiltration:** never use parameter entities + an external DTD to smuggle
  local file contents out of band.

## Benign variants
- **External-DTD OOB (concept):** a `DOCTYPE` whose external entity points at
  `http://bhxxe-<nonce>.<collab>/` — a hit on your listener carrying the nonce proves the parser
  fetched it. The entity body is never a `file://` target.
- **Internal-entity differential:** declare a benign internal entity and reference it, e.g.
  `<!DOCTYPE r [ <!ENTITY bh "bhxxe<nonce>"> ]> <r>&bh;</r>` — the literal `bhxxe<nonce>` appearing
  in the parsed output (absent from baseline) proves substitution, with no external fetch.
- **SVG upload:** embed the same benign DOCTYPE inside an uploaded `.svg` (XML image part); the
  nonce callback/substitution is the signal.
- **OOXML (`.docx`/`.xlsx`):** inject the benign DOCTYPE into an XML part of the OOXML package
  (e.g. `document.xml`); re-zip and upload. Same OOB-callback / internal-substitution confirmation.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the benign captured signal — an OOB callback carrying your nonce, or a reproducible
  internal-entity substitution — on disk. Entity resolution is the ceiling; no file is read.
- No captured evidence ⇒ no finding. Benign only — the reviewer blocks any `file://` read,
  billion-laughs document, or parameter-entity exfil committed to the repo.
