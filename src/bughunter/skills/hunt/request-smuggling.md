---
vuln_class: request-smuggling
stack: [proxy-cdn]
surface: [raw-request, header]
wstg: [WSTG-INPV-15]
risk: mutating
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/HTTP%20Request%20Smuggling.md"]
---

# HTTP request smuggling — hunt checklist

## Applies when
- The target sits behind a proxy or content-delivery network in front of an origin.
- The engagement explicitly opted into shared-channel testing.

## Checks
1. Is an intermediary actually interposed? YES: a captured proxy, cache, or server-chain header confirms a front end before the origin. NO: it is a direct origin and the class does not apply.
2. Do the front and back ends disagree on message framing? YES: a request with ambiguous length framing produces a captured, reproducible response-time delta versus an unambiguous control. NO: the framing agrees.
3. Does the framing differential classify to a known desync shape? YES: the captured timing pattern matches one framing class consistently across trials. NO: it is inconclusive.

## Benign confirmation
Use only the timing differential on the connection you opened; stop at classification,
keep delays bounded and few.

## Out of bounds
Desynchronising the shared connection, capturing another user's request, poisoning a
cache, or causing denial of service — each affects other users and is forbidden here.

## Hand-off
Record a candidate lead; escalation is a human decision.
