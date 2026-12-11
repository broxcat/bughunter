---
name: ssrf
vuln_class: ssrf
wstg: [WSTG-INPV-19]
surface: [query-param, json-body, header]
param_hints: [url, uri]
endpoint_hints: []
risk: active
testability: oob
hunt: [ssrf]
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/ssrf", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"]
---
# Server-side request forgery — detection skill

## Applies when
A value in <PARAM> or a header carries a URL or host that the server itself fetches: a link
preview, an image or document proxy, a health check, or a URL-validation read. The `url`-style
hint on a field whose value is then retrieved server-side is the entry signal.

## Checks
1. [active] When <PARAM> points at a tester-controlled name on <OOB_HOST> carrying <MARKER>, does an inbound request reach <OOB_HOST> with that marker? YES: a captured hit on <OOB_HOST> showing <MARKER>. NO: no interaction inside the window.
2. [active] Does the inbound request come from the target's own egress rather than the tester's client? YES: a captured source that differs from the tester and matches the target egress. NO: only the tester's client appears.
3. [active] Does a differential between a reachable name (public, or owned by the tester) and a dead name in <PARAM> yield distinct captured responses, consistent with a server fetch? YES: distinct captured status or timing. NO: identical responses.

## Benign confirmation
Confirmed only when <OOB_HOST>, a name the tester owns, records an inbound request carrying
<MARKER> that correlates with the probe routed through <PARAM>; the tester reads that one
interaction and points the probe at no internal, loopback or cloud-metadata address.

## False positives
- The server validates the URL syntax only and never retrieves it.
- The fetch is made by the browser (client-side), not by the server.
- The URL is kept for later use (a stored webhook): that is a mutating flow, out of scope here.
- The marker hit comes from a shared scanner or a DNS prefetch, not the target egress.
