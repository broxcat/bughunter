---
name: nosqli
vuln_class: nosqli
wstg: [WSTG-INPV-05]
surface: [query-param, json-body, form-body]
param_hints: [filter, search]
endpoint_hints: []
risk: active
testability: deterministic
hunt: []
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/nosql-injection", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection"]
---
# NoSQL injection — detection skill

## Applies when
A read-only search or filter value in <PARAM> feeds a document-database query (for example a
MongoDB-backed listing). The request body is often JSON and the host tech names a document
database. The `filter`/`search` hint on a listing endpoint is the entry signal.

## Checks
1. [active] Does a query-breaking character in a read-only search <PARAM> change the captured response relative to a clean baseline? YES: a captured status or body delta tied to the character. NO: an identical response.
2. [active] Does a condition that is always true return the full result set while an always-false one returns an empty or reduced set, reproducibly? YES: two captured responses differing exactly along the true/false condition. NO: both identical.
3. [active] Does supplying a not-equal operator object, instead of a plain string value, widen the captured result set on a read-only filter? YES: a captured larger result set under the operator form. NO: no change.

## Benign confirmation
Confirmed when two captured responses from a read-only search or filter endpoint differ
exactly along a boolean condition carried by a query operator (true widens the set, false
empties it), reproducibly, on captured responses of the target only. Only a read-only search
or filter field is exercised.

## False positives
- The field is bound safely and the operator object is handled as a literal string.
- The difference comes from normal pagination or sorting, not the condition.
- The point is a login form, where a differential risks account lockout — out of scope for this read-only skill.
