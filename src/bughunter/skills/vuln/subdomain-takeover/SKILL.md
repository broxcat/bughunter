---
name: subdomain-takeover
vuln_class: subdomain-takeover
wstg: [WSTG-CONF-10]
surface: [dns-record]
param_hints: []
endpoint_hints: []
risk: passive
testability: hitl
hunt: []
budget_tokens: 1200
version: 1
source: ["https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover", "https://book.hacktricks.wiki/en/pentesting-web/domain-subdomain-takeover.html"]
---
# Subdomain takeover — detection skill

## Applies when
A hostname carries a dangling DNS alias that points at a third-party provider which no longer
serves it. The entry signal is a CNAME, or host tech, that names a provider such as GitHub
Pages, Amazon S3 or Heroku on <TARGET_HOST>.

## Checks
1. [passive] Does <TARGET_HOST> resolve through a CNAME to <CNAME_TARGET> at a third-party provider? YES: a captured DNS answer showing the dangling alias. NO: no CNAME, or an in-house target.
2. [passive] When <TARGET_HOST> is visited normally, does the provider return its unclaimed-resource fingerprint (a specific not-found page tied to that provider)? YES: a captured response body matching the provider's unclaimed fingerprint. NO: a normal application response.
3. [passive] Do the CNAME target and the provider fingerprint agree on the same provider? YES: a captured CNAME and body fingerprint that name one provider. NO: they disagree, or the resource is served.

## Benign confirmation
The alias is dangling and the provider shows its unclaimed-resource fingerprint, both read
from a captured DNS answer and a normal visit to <TARGET_HOST>. Whether the dangling
<CNAME_TARGET> is actually takeable is decided and acted on by a person.
HITL: a person decides whether to claim the dangling <CNAME_TARGET>; the skill never attempts it.

## False positives
- The CNAME points at a provider resource that is still active and served.
- The fingerprint is a generic not-found page tied to no claimable provider.
- The alias resolves to in-house infrastructure, not a third party.
