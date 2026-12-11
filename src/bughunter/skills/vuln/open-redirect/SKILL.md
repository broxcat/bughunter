---
name: open-redirect
vuln_class: open-redirect
wstg: [WSTG-CLNT-04]
surface: [redirect-param, query-param, auth-flow]
param_hints: [redirect, next]
endpoint_hints: []
risk: active
testability: deterministic
hunt: [open-redirect]
budget_tokens: 1200
version: 1
source: ["https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect", "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html", "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Open%20Redirect"]
---
# Open redirect — detection skill

## Applies when
A value in <PARAM> supplies a destination that drives a redirect: a login return target, a
logout target, or a generic `redirect`/`next` parameter. The entry signal is a field whose
value ends up in a response redirect.

## Checks
1. [active] When <PARAM> is set to <FOREIGN_HOST>, does the captured response redirect off-site to that host (a 3xx Location, or a meta/JS refresh target)? YES: a captured Location or refresh target that names <FOREIGN_HOST>. NO: the response stays on the target host.
2. [active] Is the off-site host taken from input rather than a fixed allow-listed value? YES: a captured redirect target that varies with <PARAM>. NO: the target is constant whatever the input.
3. [active] Does the redirect show in the response alone, without the tester following it? YES: a captured 3xx or refresh header that already names <FOREIGN_HOST>. NO: no redirect in the captured response.

## Benign confirmation
Confirmed when a captured response redirects to <FOREIGN_HOST>, a host the tester owns, via a
Location header or a refresh target, and that host tracks the value of <PARAM>. The tester
inspects the captured response only and never follows the redirect.

## False positives
- The redirect only ever points at a fixed, allow-listed path on the same site.
- The value appears in page content but drives no redirect.
- Only a relative path is echoed; the host cannot be controlled.
