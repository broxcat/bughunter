---
vuln_class: auth
stack: [any]
surface: [auth-flow, header, cookie]
wstg: [WSTG-ATHN-04, WSTG-ATHN-09, WSTG-IDNT-04, WSTG-INPV-17]
risk: mutating
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Authentication%20Class.md"]
---

# Authentication flow weaknesses — hunt checklist

## Applies when
- The target exposes login, registration, password-reset, or two-factor flows.
- You hold test accounts and may trigger reset or registration on those accounts.

## Checks
1. Does the reset flow build its link from a client-controlled host? YES: sending the reset request with an attacker host in the Host or a forwarded-host header yields a captured reset artifact whose link host is the attacker value. NO: the link host is fixed server-side.
2. Does recipient-parameter pollution add a second recipient? YES: supplying the address field twice, as a list, or with a header-splitting separator makes the captured flow accept an extra attacker address. NO: a single recipient is enforced.
3. Does the app treat aliased or encoded variants of one address as distinct identities? YES: registering a normalised, tagged, or encoded variant of an existing test address produces a captured second account or a collision. NO: variants are treated consistently.
4. Does a protected resource load after primary login but before the second factor? YES: a captured user-data response succeeds without completing two-factor. NO: the second factor is enforced.
5. Does a client-supplied success flag advance the flow? YES: flipping a client verdict field returns a captured next-step response. NO: the verdict is decided server-side.

## Benign confirmation
Use only identities you own; trigger resets and registrations against your own test
addresses; keep every change reversible and run only on explicit opt-in.

## Out of bounds
Targeting a real user's address, consuming a victim's reset token, and executing an
account takeover.

## Hand-off
Record a candidate lead with the captured host, recipient, or two-factor gap.
