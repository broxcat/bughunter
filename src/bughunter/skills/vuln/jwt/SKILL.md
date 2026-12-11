---
name: jwt
vuln_class: jwt
wstg: [WSTG-SESS-10]
surface: [header, cookie, auth-flow]
param_hints: [id_token]
endpoint_hints: [/.well-known/jwks.json]
risk: active
testability: deterministic
hunt: []
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/jwt", "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html", "https://book.hacktricks.wiki/en/pentesting-web/hacking-jwt-json-web-tokens.html", "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/JSON%20Web%20Token"]
---
# JSON Web Token handling — detection skill

## Applies when
The application carries a JWT in a header, a cookie, or an auth flow, and has a read endpoint
that returns the caller's own identity. The token itself and a `jwks` endpoint are the entry
signals.

## Checks
1. [passive] Does the token, base64url-decoded from the captured value, expose a weak algorithm or an over-long lifetime in its header or payload? YES: captured decoded header or payload showing the setting. NO: a strong algorithm and a short lifetime.
2. [active] On the self-identity read endpoint, is a token whose signature segment is altered (the payload left unchanged) still accepted? YES: a captured success with a broken signature, proving no verification. NO: a captured rejection (signature enforced).
3. [active] Is a token presenting a none-style unsigned algorithm, the payload unchanged, accepted on that same read endpoint? YES: a captured acceptance of the algorithm-downgraded token. NO: a captured rejection.

## Benign confirmation
Confirmed when a captured response from a read endpoint that returns the caller's own identity
accepts a token whose signature is broken or whose algorithm is downgraded while the payload is
left unchanged, and rejects it when integrity holds. No secret is recovered and no payload field
is altered.

## False positives
- The endpoint ignores the token and keys off a session cookie instead.
- Decoding exposes only public metadata, with no change in acceptance.
- The altered token is rejected; the signature is properly verified.
