---
vuln_class: ssrf
stack: [any]
surface: [query-param, json-body, file-upload, header]
wstg: [WSTG-INPV-19]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Server%20Site%20Request%20Forgery%20%28SSRF%29.md"]
---

# Server-side request forgery — hunt checklist

## Applies when
- A feature makes the server fetch a URL or host (webhook, link preview, document or image renderer, import-by-URL, or file upload).

## Checks
1. Does the server itself connect to a benign canary you control? YES: a parameter pointed at your canary produces a captured inbound name-lookup and request from the target's egress, not the browser's. NO: there is no server-side fetch.
2. Does an internal or non-routable target change the response or timing? YES: pointing at an internal host yields a captured status or latency differential versus an external control. NO: it is uniform.
3. Does an alternate-notation address or an allow-list trick reach an internal destination? YES: an alternate numeric form of an internal address, or a userinfo allow-list trick, yields the captured internal differential. NO: it is blocked.
4. Does a renderer or upload fetch a server-side resource? YES: an uploaded document or image whose rendering triggers a captured server-side request to the canary. NO: there is no fetch.

## Benign confirmation
Use a benign out-of-band canary host you control; prove only that the server made the
request; read no internal content.

## Out of bounds
Reading internal files, cloud metadata, internal port or host scanning, non-HTTP
scheme abuse, and any escalation to code execution.

## Hand-off
Record a candidate lead with the captured out-of-band hit.
