---
name: ssti
vuln_class: ssti
wstg: [WSTG-INPV-18]
surface: [query-param, form-body, json-body]
param_hints: [template]
endpoint_hints: []
risk: active
testability: deterministic
hunt: [ssti]
budget_tokens: 1200
version: 1
source: ["https://portswigger.net/web-security/server-side-template-injection", "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection", "https://book.hacktricks.wiki/en/pentesting-web/ssti-server-side-template-injection/index.html", "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection"]
---
# Server-side template injection — detection skill

## Applies when
A value passed through <PARAM> is placed into server-rendered output by a template
engine (Jinja, Twig, Freemarker, Velocity, ERB, Smarty and similar), visible in the response
to the same read-only request. The `template`-style hint and a response that echoes input into
page structure are the entry signals.

## Checks
1. [active] Does a probe of template metacharacters in <PARAM> change the captured response versus a baseline captured without it? YES: a status or body delta tied to the probe. NO: a byte-identical response.
2. [active] Does the response to the integer expression `{{1337*7331}}` in <PARAM> contain the product 9801547 while the baseline request (same call without the expression) does not? YES: captured body holds 9801547, absent from the baseline. NO: the product is absent.
3. [active] Is 9801547 produced by evaluation and not by echo, i.e. the literal characters of the expression are absent from the response body? YES: captured body has the product but not the expression text. NO: the expression is echoed verbatim.

## Benign confirmation
Evaluation is proven only when a captured response contains the arithmetic product of
`{{1337*7331}}` and the same request, replayed without the expression, returns a baseline
that lacks the product; compare the captured bytes of both responses of the target. No
expression beyond integer arithmetic is ever sent.

## False positives
- The value is reflected verbatim and the product is never computed (plain reflection, not evaluation).
- A client-side framework interpolates the value in the browser, not on the server.
- The number is already present in the baseline (coincidental content).
- A WAF or error page differs but no arithmetic result appears.
- The value is kept and rendered later (profile, comment, email, notification): a mutating flow, out of scope here.
