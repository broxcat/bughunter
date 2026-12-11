---
vuln_class: ssrf
stack: [any]
surface: [query-param, json-body, header]
wstg: [WSTG-INPV-19]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Server%20Site%20Request%20Forgery%20%28SSRF%29.md"]
---

# Server-side request forgery — hunt checklist

## Applies when
- A request parameter accepts a URL or host that the server fetches in a step that stores nothing (a link preview, URL validation, a webhook test, or an import preview).
- An out-of-band canary host you control is on the guard's `callback_allowlist` (otherwise the guard refuses it).

## Checks
1. Does the server itself connect to your allow-listed canary? YES: the URL-accepting step pointed at the canary produces a captured inbound name-lookup and request from the target's egress, not the browser's. NO: there is no server-side fetch.
2. Does an internal or non-routable target change the response or timing? YES: pointing at an internal host yields a captured status or latency differential versus an external control. NO: it is uniform.
3. Does an alternate-notation address or an allow-list trick reach an internal destination? YES: an alternate numeric form of an internal address, or a userinfo allow-list trick, yields the captured internal differential. NO: it is blocked.
4. Does a non-persisting webhook-test or import-preview step fetch the supplied address? YES: pointed at the canary it yields a captured out-of-band hit, or its response or timing differs reproducibly between a reachable and an unreachable address. NO: no fetch and no differential.

## Benign confirmation
Use only steps that store nothing and a benign canary on the guard's callback allowlist;
prove only that the server made the request; read no internal content.

## Out of bounds
Reading internal files, cloud metadata, internal port or host scanning, non-HTTP
scheme abuse, any escalation to code execution, rendering triggered by an uploaded
document or image, saving a webhook, and running an import that persists.

## Hand-off
Record a candidate lead with the captured out-of-band hit or differential.
