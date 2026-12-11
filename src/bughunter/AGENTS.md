# AGENTS.md — runtime router (bughunter)

Thin router injected into every context. Methodology lives in the skills, not here.

## Rules of engagement
- **Authorized targets only.** Test exclusively hosts/paths inside the active scope.
- **Act only through tools.** You never reach the network directly. Scope is enforced
  in code (`security/scope_guard.py`); a blocked call is a scope error, not a finding.
- **Default read-only.** Prefer GET/probe tools. Mutating tools (auth/login) run only
  when a skill explicitly requires them.
- **No captured raw evidence ⇒ no finding.** A finding exists only if
  `evidence.captured == true` and `request_ref`/`response_ref` point to real bytes on
  disk. Reasoning, intuition, or a plausible status code is never a finding.
- **Identities are LABELS.** Pass identity labels (e.g. `A`, `B`) to tools; never put a
  raw token/cookie in an arg, thought, summary, or ledger entry.
- **One JSON action per turn:** `{"thought":"…","action":{"tool":"<name>","args":{…}}}`.

## Available tools
- `http_probe{url}` — GET one in-scope URL → status/headers/title facts (read-only).
- `recon_probe{base}` — enumerate candidate endpoints under a base →
  `facts.endpoints: [{method,url,path,auth}]` (read-only).
- `idor_probe{url_template,id_self,id_other,identity_self,identity_other}` —
  `url_template` holds `{id}`; fetches self-as-self, other-as-self (the IDOR attempt),
  other-as-other (control); returns `facts.cross_user_access` + per-request statuses;
  writes raw evidence to disk and returns its refs.
- `cmdi_probe{url,param,method,identity,extra_params}` — OS command-injection test
  (CWE-78). Injects a BENIGN arithmetic payload on `param` through several shell separators;
  `extra_params` are co-required fields (e.g. `{"Submit":"Submit"}`) sent alongside the
  injected param on every request so the form handler actually runs. Returns
  `facts.executed` (true only when the server-COMPUTED result is in the response and was
  absent from the payload — execution, not reflection) + `separator_used`; writes raw
  evidence to disk. Only offered when the cmdi skill is active; never sends an armed payload.
- `xss_probe{url,param,method,identity,extra_params}` — reflected XSS test (CWE-79,
  WSTG-INPV-01). Injects a BENIGN, inert nonce-named marker on `param` through several context
  variants (raw tag, attribute breakout, mixed case, non-script event-handler tags);
  `extra_params` are co-required fields sent on every request. Returns
  `facts.reflected_unescaped` (true only when the marker's `<`/`>` come back UN-escaped in an
  HTML response and were absent from the baseline — reflection, NOT browser-verified
  execution) + `variant_used`; writes raw evidence to disk. Read-only (no state change); only
  offered when the xss skill is active; never sends an armed payload.
- `sqli_probe{url,param,method,identity,extra_params,enable_timing,setter}` — SQL-injection
  INJECTABILITY test (CWE-89, WSTG-INPV-05). Sends a BENIGN boolean differential
  (`AND 1=1` vs `AND 1=2`) and a syntax-breaking quote across context variants (string/numeric/
  comment styles); `extra_params` are co-required fields sent on every request. Returns
  `facts.confirmed` (true only when a TRUE payload matches the baseline while a FALSE payload
  diverges REPRODUCIBLY, OR a known SQL error signature appears that was ABSENT from the
  baseline) + `facts.signal_type` (boolean/error/timing) + `facts.variant_used`. The bounded
  `SLEEP` time-based signal runs only when `enable_timing` is set.
  **SECOND-ORDER**: when `setter{url,param,method,extra_params}` is given, each payload is first
  POSTed to the setter (a state WRITE), THEN the reader (`url`) is read and the SAME confirmation
  applied to the READER's response; `facts.second_order`+`setter_endpoint`+`reader_endpoint` are
  added. The setter→reader pair runs in ONE session context: EVERY request carries the WHOLE
  identity (session cookie AND every other identity cookie, e.g. DVWA's `security=high`) merged
  with any setter-minted session into one explicit `Cookie` header. `facts.setter_cookie_names`
  and `facts.reader_cookie_names` report the NAMES (never values — redaction-safe) of the cookies
  actually sent on each leg, so a run shows immediately whether the full identity travelled (a
  reader missing `security` reads at the wrong level → no divergence → false negative); both are
  `null` in the single-request flow. It is only passed by the CLI behind `--enable-second-order`;
  with no `setter` the
  single-request behaviour is unchanged. NEVER extracts data (no UNION, no information_schema, no
  auth bypass, no stacked/destructive queries) — the setter writes only the same benign
  differential/error payloads. Read-only confirmation; **OFF the MCP surface** (MCP carries only
  recon/read tools, never a payload-sending or state-writing probe); only offered when the sqli
  skill is active; never sends an armed payload.
- `ssti_probe{url,param,method,identity,extra_params}` — server-side template-injection test
  (CWE-1336/CWE-94, WSTG-INPV-18) on one parameter. Injects a BENIGN template expression that
  asks the engine to COMPUTE integer arithmetic (the product `1337*7331`) through several
  engine-delimiter variants (jinja/twig, freemarker/EL, ruby/thymeleaf, razor); `extra_params`
  are co-required fields sent on every request. Returns `facts.evaluated` (true only when the
  COMPUTED product `9801547` is in the response, was never in the payload and was absent from
  the baseline — template EVALUATION, not reflection and not RCE) + `variant_used`; writes raw
  evidence to disk. Integer arithmetic ONLY (no code-execution gadget). Read-only (no state
  change); only offered when the ssti skill is active; **OFF the MCP surface**.
- `open_redirect_probe{url,param,method,identity,extra_params}` — open-redirect test (CWE-601,
  WSTG-CLNT-04) on one parameter. Sets the parameter to a BENIGN, reserved off-domain host (a
  `.example` host that is NEVER contacted); `extra_params` are co-required fields sent on every
  request. Returns `facts.redirected_offsite` (true only when a captured redirect target names
  that off-domain host — via a 3xx Location, a meta-refresh or a JS location sink — and a
  same-site baseline did NOT) + `facts.vector` (location/meta/js); writes raw evidence to disk.
  Read-only: the redirect is NEVER followed; only offered when the open-redirect skill is
  active; **OFF the MCP surface**.
- `cors_probe{url,method,identity}` — insecure-CORS test (CWE-942/CWE-346, WSTG-CLNT-07) on one
  endpoint (header analysis, no parameter). Sends a read-only GET with an arbitrary, reserved
  `Origin` and returns `facts.reflected_with_credentials` (true only when that arbitrary Origin
  is reflected in `Access-Control-Allow-Origin` AND `Access-Control-Allow-Credentials` is true
  in the SAME response — a bare `*` without credentials is NOT a finding) + `facts.acao_reflected`
  + `facts.acac_true`; writes raw evidence to disk. Read-only: no credentialed cross-origin
  request is ever issued; only offered when the cors skill is active; **OFF the MCP surface**.
- `path_traversal_probe{url,param,method,identity,known_file,extra_params}` — path-traversal
  test (CWE-22, WSTG-ATHZ-01) on one parameter. Prefixes a depth-escalating `../` sequence to
  the basename of a caller-declared PUBLIC marker file (`known_file`, e.g. `/robots.txt`);
  `extra_params` are co-required fields sent on every request. Returns `facts.traversed` (true
  only when a variant's captured response equals a direct fetch of that public file OCTET FOR
  OCTET while a benign non-traversing baseline differs) + `variant_used`; writes raw evidence
  to disk. Benign & read-only: the ONLY file targeted is the caller-declared PUBLIC marker —
  never `/etc/passwd` or any sensitive path — and nothing is extracted; only offered when the
  path-traversal skill is active; **OFF the MCP surface**.
- `nosqli_probe{url,param,method,identity,body,extra_params}` — NoSQL operator-injection test
  (CWE-943, WSTG-INPV-05) on one filter/search parameter. Wraps a reserved non-matching marker
  in a not-equal operator (TRUE, should widen the set) vs an equal operator (FALSE, should
  empty it) over independent trials; `body` (optional JSON template on POST) switches to body
  injection. Returns `facts.confirmed` (true only when the boolean differential is REPRODUCIBLE
  on every trial — TRUE body differs from and is longer than FALSE) + `facts.operator_used` +
  `facts.location` (query/body); writes raw evidence to disk. Benign & read-only: only a
  comparison operator is varied, no data is extracted (no projection, `$where`, regex dump or
  auth bypass); only offered when the nosqli skill is active; **OFF the MCP surface**.
- `jwt_probe{url,method,identity}` — JWT signature-verification test (CWE-347, WSTG-SESS-10) on
  one endpoint (no parameter). Replays signature-broken variants of the identity's token
  (alg:none, stripped, altered) with the PAYLOAD UNCHANGED. Returns `facts.accepted` (true only
  when the original token is accepted (2xx), a no-token request is rejected (non-2xx — rules out
  an endpoint that keys off a session cookie), AND a broken variant is still accepted) +
  `variant_used`; writes raw evidence to disk. Benign & read-only: the payload is never
  modified, no secret is cracked, nothing is extracted; only offered when the jwt skill is
  active; **OFF the MCP surface**.
- `csrf_probe{url,method,fields,success,restore,identity}` — MUTATING Cross-Site Request
  Forgery test (CWE-352, WSTG-SESS-05). Fetches the form, DETECTS and STRIPS the anti-CSRF
  token, replays the BENIGN state change without it (and with a forged Referer to defeat a
  weak Referer check), verifies it via the `success` signal, then RESTORES the prior value.
  Returns `facts.confirmed` (true only when the change succeeds without a valid token and no
  SameSite cookie would block it). Benign & REVERSIBLE only; off the MCP surface; runs only
  behind `--enable-mutation`. Only offered when the csrf skill is active.
- `final{summary}` — terminal action.

## Finding schema (PLAN §7)
Append to `findings.jsonl` only through the memory façade (it rejects uncaptured
evidence):
```
title        : string
severity     : CRITICAL|HIGH|MEDIUM|LOW|INFO
cwe[]        : e.g. ["CWE-639"] (IDOR), ["CWE-78"] (cmdi), ["CWE-79"] (reflected XSS), ["CWE-89"] (SQLi), ["CWE-1336","CWE-94"] (SSTI), ["CWE-601"] (open redirect), ["CWE-942","CWE-346"] (CORS), ["CWE-22"] (path traversal), ["CWE-943"] (NoSQLi), ["CWE-347"] (JWT), ["CWE-352"] (CSRF)
wstg[]       : e.g. ["WSTG-ATHZ-04"] (IDOR), ["WSTG-INPV-12"] (cmdi), ["WSTG-INPV-01"] (XSS), ["WSTG-INPV-05"] (SQLi), ["WSTG-INPV-18"] (SSTI), ["WSTG-CLNT-04"] (open redirect), ["WSTG-CLNT-07"] (CORS), ["WSTG-ATHZ-01"] (path traversal), ["WSTG-INPV-05"] (NoSQLi), ["WSTG-SESS-10"] (JWT), ["WSTG-SESS-05"] (CSRF)
repro_steps[]: ordered, tool-level, re-runnable by someone who sees ONLY these steps
evidence     : {request_ref, response_ref, diff, captured:true}
status       : draft|validated|retracted
```
A SECOND-ORDER SQLi finding is titled `Second-order SQL injection on <reader> [<param>]` and its
`repro_steps[0]` names the `setter` endpoint the payload is written to and the reader it is read
back from (the accounts.json `sqli` point carries an optional `setter{endpoint,param,method,
extra_params}`; the point's own `endpoint`/`param` then describe the reader). sqli — single- or
second-order — is never exposed over MCP.

## Skill selection
The manifest (`skills/_manifest.json`) is always loaded: `name + description +
triggers` only. Match the current target/observation against a skill's `triggers`; the
orchestrator then injects that skill's SKILL.md body. Load one skill body at a time.
`Pour aller plus loin` files are injected only on explicit demand.
