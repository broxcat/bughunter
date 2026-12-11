---
vuln_class: ssti
stack: [any]
surface: [query-param, form-body, json-body]
wstg: [WSTG-INPV-18]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Sever%20Site%20Template%20Injection%20%28SSTI%29.md"]
---

# Server-side template injection — hunt checklist
> Source page is a stub: this checklist is bughunter's own generic detection reformulation.

## Applies when
- A reflected input is rendered by a server-side template engine and the result is visible in the response to the same non-mutating request.

## Checks
1. Is an arithmetic expression in the engine's template delimiters evaluated? YES: a benign arithmetic expression returns a captured response containing its computed result, a value never present in the request. NO: the input comes back literally.
2. Does the evaluated-versus-literal difference distinguish templating from plain reflection? YES: the captured result shows computation, whereas a non-template reflection returns the raw characters. NO: there is only literal reflection.
3. Does the responding delimiter style narrow the engine family? YES: a captured response evaluates one delimiter convention and not the others, naming the engine family. NO: none evaluate.

## Benign confirmation
Use only benign arithmetic or string operations whose result is absent from the input;
capture the computed value as proof; attempt no object traversal.

## Out of bounds
Object or gadget traversal, reading server state, any code-execution chain, and
observing rendering in an email, a notification, or a stored field (seeing it needs a
write or a send).

## Hand-off
Record a candidate lead with the captured evaluated result.
