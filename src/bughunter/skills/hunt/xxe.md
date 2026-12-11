---
vuln_class: xxe
stack: [any]
surface: [xml-body]
wstg: [WSTG-INPV-07]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/XXE.md"]
---

# XML external entity — hunt checklist
> Source page is a stub: this checklist is bughunter's own generic detection reformulation.

## Applies when
- An endpoint parses an XML request body (plain XML, a SOAP message, or a SAML message).

## Checks
1. Does the parser resolve an external entity to a benign canary? YES: an entity declaration referencing your canary produces a captured out-of-band hit from the server. NO: external entities are not resolved.
2. Does a harmless internal entity expand in the output? YES: a defined internal entity appears expanded in the captured response. NO: there is no expansion.
3. Does the parser error distinguish declaration-enabled from declaration-disabled handling? YES: a captured error differs between a document with and without a prolog declaration. NO: rejection is uniform.

## Benign confirmation
Carry the probe in an XML request body only; use an internal-entity expansion or a
benign out-of-band canary on the guard's callback allowlist; never reference a local or
sensitive resource.

## Out of bounds
Reading local files, request-forgery escalation, any data-exfiltration entity, and any
delivery by file upload (vector images, office documents, feeds).

## Hand-off
Record a candidate lead with the captured expansion or out-of-band hit.
