---
vuln_class: csrf
stack: [any]
surface: [state-change, form-body, json-body, cookie]
wstg: [WSTG-SESS-05, WSTG-SESS-02]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Cross%20Site%20Request%20Forgery.md"]
---

# CSRF token weakness — hunt checklist

## Applies when
- A state-changing request is authenticated by an ambient session cookie.
- You hold a test account and can read its forms and responses.

## Checks
1. What is the session cookie's same-site attribute? YES: the captured set-cookie header shows none, lax, or strict, bounding cross-site reach. NO: it is not determinable.
2. Does the state-changing endpoint lack an unpredictable per-request token? YES: the captured form or JSON response carries no token field, or the same token value recurs across requests. NO: a fresh unpredictable token is bound to each request.
3. Is a token value global rather than session-bound? YES: capturing the token on two separate sessions shows the same value. NO: the tokens differ per session.
4. Is the token carried in the URL instead of the body or a header? YES: a captured form action, link, or redirect location carries the token in its query string. NO: the token travels only in the body or a header.

## Benign confirmation
Inspect tokens and cookie attributes by reading captured responses on your own
account; do not submit the state-changing request from this checklist.

## Out of bounds
Performing the state change or firing an exploit page — both are mutating and are
handed to the opt-in `csrf` skill.

## Hand-off
Hand a confirmed token or same-site weakness to the `csrf` skill (opt-in, mutating).
