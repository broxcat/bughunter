---
vuln_class: recon
stack: [any]
surface: [url-path, query-param, header, cookie, static-file]
wstg: [WSTG-INFO-02, WSTG-INFO-06, WSTG-INFO-07, WSTG-INFO-08, WSTG-CONF-04, WSTG-CONF-06]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/What%20to%20do.md", "https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Fuzzing%20on%20various%20properities.md"]
---

# Recon and surface discovery — hunt checklist

## Applies when
- A target is in scope and the endpoints ledger is empty or partial.
- You may send a normal visitor's requests plus forged, non-mutating discovery requests.

## Checks
1. Does the stack fingerprint resolve to a known product or framework? YES: a captured response header, body banner, or generator marker names the product and version. NO: record the stack as unknown and keep enumerating.
2. Do unreferenced paths or files answer differently from a known not-found baseline? YES: a captured status and length differential, reproducible, distinguishes a real resource from the baseline. NO: no hidden resource at that guess.
3. Does an endpoint accept an undeclared parameter? YES: adding one candidate name changes the captured status or length, or reflects an inert marker, versus the clean request. NO: the parameter is ignored.
4. Does an old-copy or backup suffix of a known file return content? YES: a captured success with file bytes for the suffixed name. NO: it is not present.
5. Does an endpoint advertise more HTTP methods than its normal use needs? YES: a captured OPTIONS or HEAD response carries an Allow header listing extra methods. NO: only the expected methods are advertised.

## Benign confirmation
Use one unique inert marker to spot reflections; calibrate discovery against a
known-existing resource first so a hit is a real differential, not a soft miss; keep
request volume polite.

## Out of bounds
Brute-forcing credentials, running armed scanners, sending a state-changing method to
see whether it is honoured, and any other state-changing request.

## Hand-off
Feed confirmed endpoints to `recon` and prioritise them with `surface`.
