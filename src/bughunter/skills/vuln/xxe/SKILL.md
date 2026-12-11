---
name: xxe
vuln_class: xxe
wstg: [WSTG-INPV-07]
surface: [xml-body]
param_hints: []
endpoint_hints: [/soap, /xmlrpc]
risk: active
testability: oob
hunt: [xxe]
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/xxe", "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"]
---
# XML external entity injection — detection skill

## Applies when
An endpoint accepts an XML request body (including a SOAP envelope) on a read-only operation
whose answer returns in the same response, and the parser may process the document type
definition. A request media type of application/xml or text/xml, or a SOAP response type, is
the entry signal.

## Checks
1. [active] When the body declares an internal entity bound to a short literal and references it in a text node, does the captured response echo the expanded <MARKER> in place of the reference? YES: captured body shows the expanded marker. NO: the reference stays literal or the request is refused.
2. [active] When the document references an external definition hosted on <OOB_HOST>, does <OOB_HOST> receive an inbound request carrying <MARKER>? YES: a captured hit on <OOB_HOST> with the marker. NO: no outbound resolution is observed.
3. [active] Does a malformed document type raise a parser error that a well-formed one does not, showing the definition subset is processed? YES: a captured error distinct from the well-formed baseline. NO: identical handling.

## Benign confirmation
Internal processing is shown by a captured response echoing the expanded <MARKER>; external
resolution is shown only when <OOB_HOST>, a name the tester owns, records an inbound request
carrying <MARKER>. No local path and no internal address is ever targeted.

## False positives
- The parser refuses the definition or has entity expansion disabled (the request errors, nothing expands).
- The echoed value is reflected input, not an expanded entity.
- The outbound hit is a scanner artifact unrelated to the submitted document.
- A document the server keeps (file upload, office document, feed import) is a mutating flow, out of scope here.
