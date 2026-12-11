---
vuln_class: idor
stack: [any]
surface: [url-path, query-param, json-body, api]
wstg: [WSTG-ATHZ-04, WSTG-ATHZ-02]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Insecure%20direct%20Object%20Reference%20%28IDOR%29.md"]
---

# IDOR / broken object-level authorization — hunt checklist

## Applies when
- An endpoint selects data by an object identifier.
- You hold two test accounts, A and B.

## Checks
1. Does account B read account A's object? YES: requesting A's identifier while authenticated as B returns a captured response with A's data that B's own baseline did not contain. NO: access is denied or empty.
2. Does an opaque identifier correlate to a guessable one? YES: a captured response shows an encoded or sequential value that decodes to a predictable key. NO: it is unpredictable and cannot be leaked.
3. Does a duplicate same-key parameter change which object is served? YES: supplying the key twice with A's and B's values returns a captured cross-account result. NO: it has no effect.
4. Does appending a benign format suffix flip a denial to success? YES: the suffixed path returns a captured success with the object the clean path refused. NO: it stays denied.
5. Does a second identifier parameter or an older API version bypass the check? YES: a captured cross-account read for the added parameter or the prior version. NO: it stays denied.

## Benign confirmation
Use only objects owned by your test accounts A and B; read your own cross-account data
to prove the gap, never a real third party's.

## Out of bounds
Enumerating other users' records at scale, and any cross-account write or delete
(mutating).

## Hand-off
Hand a confirmed read gap to the `idor` skill.
