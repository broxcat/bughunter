---
name: cors
vuln_class: cors
wstg: [WSTG-CLNT-07]
surface: [header, api]
param_hints: []
endpoint_hints: [/api]
risk: active
testability: deterministic
hunt: [cors]
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/cors", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"]
---
# Cross-origin resource sharing — detection skill

## Applies when
An endpoint returns CORS response headers and may echo the request Origin back into them.
API hosts and any route whose response carries Access-Control-Allow-Origin are the entry
signal.

## Checks
1. [active] On a read-only GET carrying Origin set to <FOREIGN_ORIGIN>, does the captured Access-Control-Allow-Origin header echo <FOREIGN_ORIGIN>? YES: a captured ACAO equal to the sent foreign origin. NO: ACAO absent or a fixed value.
2. [active] Is Access-Control-Allow-Credentials true alongside the reflected origin in the same captured response? YES: a captured response holding both the reflected ACAO and ACAC true. NO: the credentials flag is absent or false.
3. [active] Does the reflection accept an arbitrary origin rather than a fixed allow-list (a second distinct <FOREIGN_ORIGIN> is echoed too)? YES: a captured ACAO that follows whatever origin is sent. NO: only known origins are echoed.

## Benign confirmation
Confirmed when a captured read-only response reflects the tester-chosen <FOREIGN_ORIGIN> in
Access-Control-Allow-Origin together with Access-Control-Allow-Credentials true; both headers
are taken from the same captured response of the target, and no credentialed cross-origin
request is actually issued.

## False positives
- ACAO is a single fixed origin that does not follow the sent Origin.
- The wildcard `*` is returned without credentials, which browsers treat as non-sensitive.
- The reflected origin is a documented trusted partner, not an arbitrary site.
