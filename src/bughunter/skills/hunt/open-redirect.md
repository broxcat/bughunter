---
vuln_class: open-redirect
stack: [any]
surface: [redirect-param, query-param, auth-flow]
wstg: [WSTG-CLNT-04]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Open%20Redirect.md"]
---

# Open redirect — hunt checklist

## Applies when
- A parameter or endpoint controls a redirect destination (login, logout, language, or a return link).

## Checks
1. Does a redirect parameter send the browser off-origin? YES: supplying an external host yields a captured 3xx whose location header points to that host, or a client navigation to it. NO: the destination is pinned to the origin.
2. Does a look-alike host bypass a host filter? YES: a value where the trusted host is only a substring or is separated by a userinfo or delimiter trick yields a captured off-origin location. NO: it is rejected.
3. Does a decoy second parameter holding the trusted host defeat the check? YES: the captured location follows the attacker value. NO: it is ignored.
4. Does encoding or case variation survive a normaliser? YES: an encoded or mixed-case destination yields a captured off-origin location. NO: it is normalised and rejected.

## Benign confirmation
Point the parameter at a benign host you control and read the captured location header
only; require no victim interaction.

## Out of bounds
Chaining the redirect into server-side request forgery, and phishing a real user.

## Hand-off
Record a candidate lead with the captured off-origin location.
