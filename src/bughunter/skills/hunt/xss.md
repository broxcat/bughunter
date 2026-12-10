---
vuln_class: xss
stack: [any]
surface: [query-param, url-path, form-body, json-body, header, dom]
wstg: [WSTG-INPV-01, WSTG-CLNT-01, WSTG-CLNT-11]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Cross%20Site%20Scripting%20%28XSS%29.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Cross%20Site%20Scripting%20%28XSS%29/XSS%20Discovery.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Cross%20Site%20Scripting%20%28XSS%29/Dom%20Based%20XSS.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Cross%20Site%20Scripting%20%28XSS%29/Methodology.md"]
---

# Cross-site scripting — hunt checklist

## Applies when
- A parameter or field is reflected into a response, or client script passes a source into a sink.

## Checks
1. Is a unique inert marker reflected into the response? YES: the captured response contains the marker, and its rendering context (HTML text, an attribute, or a script string) is identified. NO: it is not reflected.
2. In an HTML-text context, do the angle-bracket delimiters survive un-encoded? YES: the captured response shows the marker's delimiter characters rendered as markup rather than entity-encoded. NO: they are encoded.
3. In an attribute or script-string context, does a context-ending character survive un-encoded? YES: the captured response returns the quote or delimiter that would close the current context raw. NO: it is encoded.
4. Does a client-side source reach a dangerous sink without sanitisation? YES: captured script shows a tainted source (fragment, referrer, name, storage, or a message event) flowing into an execution or markup sink. NO: it is sanitised.
5. Does a message-event handler accept input without checking the origin? YES: captured script registers a handler that consumes the data with no origin check. NO: the origin is validated.

## Benign confirmation
Submit a single inert marker and read the captured response or script; identify the
context and encoding only, and do not execute script.

## Out of bounds
Delivering a working script payload, stealing sessions or data, and any stored payload
that would run for another user.

## Hand-off
Hand a confirmed un-encoded reflection or source-to-sink flow to the `xss` skill.
