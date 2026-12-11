---
vuln_class: cors
stack: [any]
surface: [header, api]
wstg: [WSTG-CLNT-07]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/CORS%20Misconfigure.md"]
---

# CORS trust misconfiguration — hunt checklist

## Applies when
- An endpoint returns per-user data and relies on cookies or credentials.
- You can set the Origin request header.

## Checks
1. Does the response grant cross-origin reads to a crafted Origin? YES: the captured allow-origin header echoes the submitted Origin and the allow-credentials header is true. NO: the Origin is not reflected or credentials are not allowed.
2. Does the origin check accept a look-alike host? YES: an Origin where the trusted domain appears only as a substring, prefix, or suffix of an attacker-controlled host is reflected in the captured allow-origin header. NO: it is rejected.
3. Is the literal null origin trusted? YES: a request whose Origin is the null token returns a captured allow-origin of null with credentials allowed. NO: it is rejected.
4. Which subdomains are allow-listed? YES: replaying with each live subdomain as Origin and capturing which are reflected maps the real allow-list. NO: only a fixed single origin is accepted.

## Benign confirmation
Use read-only requests with alternate Origin values and observe the response headers
only; never read or forward another user's response body.

## Out of bounds
Writing a browser exploit that reads another user's response, the null-origin frame
technique, and chaining a subdomain script injection to steal data.

## Hand-off
Record a candidate lead with the captured reflecting Origin.
