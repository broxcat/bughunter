# Hunt notebook — demo.example

> Living notebook for `demo.example`. `bughunter notebook demo.example` rewrites only the content between its begin/end markers; every other line is yours and is kept byte for byte. Nothing here sends a request.

## Program rules (human)

- Program rate limit (requests per second): to fill in
- Program-specific out-of-scope assets or bug types: to fill in
- Required headers, test-account rules, disclosure rules: to fill in

<!-- bughunter:begin scope sha256=dc3e290671151b00 -->
## Scope (generated)

In scope (2):

- DOMAIN "demo.example"
- WILDCARD_DOMAIN "*.demo.example"

Out of scope — exclusions (1):

- "legacy.demo.example"

Time windows (0):

- none (no time restriction recorded)

- Out of scope: send nothing to the exclusions above, to hosts outside the listed assets, or outside the time windows; the program-specific exclusions under Program rules apply too.
- Rate limit: scope.json sets none; bughunter paces itself with BUGHUNTER_RPS, else the config rps, else 5 requests per second. Record the program's own limit under Program rules and stay below the lower of the two.
- scope.json is authoritative and enforced by scope_guard; this notebook applies nothing.
<!-- bughunter:end scope -->

<!-- bughunter:begin assets sha256=1d58db18c157d0c0 -->
## Assets by priority (generated)

| # | priority | score | host | status | stacks | surfaces | signals | checklists | clones |
|---|---|---|---|---|---|---|---|---|---|
| 1 | P1 | 19 | api.demo.example | 200 | any, django, python | api, auth-flow, cookie, form-body, header, json-body, url-path | live+2, auth+3, id+4, nuclei+2, stack+2, surface+5, ports+1 | cors, csrf, fw-django, idor, open-redirect, path-traversal, recon, sqli, ssrf, ssti, xss | 0 |
| 2 | P2 | 10 | app.demo.example | 200 | any, proxy-cdn, react, spa | auth-flow, cookie, dom, form-body, header, query-param, raw-request, redirect-param, static-file, url-path | live+2, stack+3, surface+5 | spa-react, cors, csrf, idor, open-redirect, path-traversal, recon, sqli, ssrf, ssti, xss | 1 |
| 3 | P2 | 10 | blog.demo.example | 200 | any, php, wordpress | header, url-path, xml-body | live+2, nuclei+4, stack+2, surface+1, ports+1 | cms-wordpress, cors, fw-laravel, idor, path-traversal, recon, sqli, ssrf, xss, xxe | 0 |
| 4 | clone | 0 | app2.demo.example | 200 | any, proxy-cdn, react, spa | - | - | - | - |
<!-- bughunter:end assets -->

<!-- bughunter:begin leads sha256=be26387260c3ccf8 -->
## Candidate leads (generated)

> Candidates routed by code from recon signals only: not findings, nothing was sent. Each target was re-checked against scope.json; full list: leads.json.

| # | confidence | host | path | param | classes (signals) |
|---|---|---|---|---|---|
| 1 | high | app.demo.example | /logout | next | open-redirect (or-param); sqli (sqli-param); xss (xss-param) |
| 2 | medium | api.demo.example | /api/session | - | cors (cors-path); jwt (jwt-authpath) |
| 3 | medium | api.demo.example | /api/v1/orders/77 | - | business-logic (bl-flowpath); cors (cors-path); idor (idor-objpath) |
| 4 | medium | api.demo.example | /api/v1/orders/77 | id | sqli (sqli-param, sqli-param-hint); xss (xss-param) |
| 5 | medium | api.demo.example | /api/v1/users/123 | - | cors (cors-path); idor (idor-objpath) |
| 6 | medium | api.demo.example | /api/v1/users/123 | id | sqli (sqli-param, sqli-param-hint); xss (xss-param) |
| 7 | medium | app.demo.example | /logout | - | open-redirect (or-redirpath) |
| 8 | medium | blog.demo.example | /xmlrpc.php | - | xxe (xxe-path) |

Dropped out of scope: 0.
<!-- bughunter:end leads -->

## Leads and notes (human)

- Lead: host, endpoint, what you observed, which checklist item answered YES.

<!-- bughunter:begin checklists sha256=8474d0d0c9204283 -->
## Read-only checklists — passive and active (generated)

Read-only checklists (passive, active) matched to the assets above by stack and surface; a YES is a candidate lead to hand off, never a finding by itself.

### spa-react (passive)
> Rule (passive): Observe only what the target already serves: requests a normal visitor's browser sends, and GETs of resources the served content references; no forged input.

Applies to: app.demo.example

1. Does the app store data client-side that a visitor can read? YES: captured local or session storage, or a cookie, holds tokens or identifiers readable in the browser. NO: nothing sensitive is stored.
2. Do script bundles disclose API endpoints or routes? YES: a captured bundle contains endpoint paths or a route table not linked from the interface. NO: none are exposed.
3. Does a served bundle reference a source map that is served? YES: the captured bundle ends with a source-map URL comment, or its response carries a source-map header, and fetching exactly that referenced map returns it. NO: no map is referenced, so nothing is fetched, or the referenced map is not served.

### cms-wordpress (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: blog.demo.example

1. Does the installation leak its version? YES: a captured generator marker, a readme or licence file, or an asset query-string pins the version. NO: the version is hidden.
2. Is the users route or author query enumerable? YES: a captured JSON list or redirect reveals valid usernames absent from anonymous pages. NO: enumeration is blocked.
3. Is the remote-procedure endpoint reachable? YES: a captured response to a request shows it answering rather than returning a not-found or forbidden status. NO: it is disabled.
4. Is a media or content directory listable? YES: a captured directory index lists files. NO: listing is off.
5. Does a component path confirm an installed plugin or theme with a known advisory? YES: a captured success for the component's own asset path plus its version marker. NO: the component is absent.

### cors (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Does the response grant cross-origin reads to a crafted Origin? YES: the captured allow-origin header echoes the submitted Origin and the allow-credentials header is true. NO: the Origin is not reflected or credentials are not allowed.
2. Does the origin check accept a look-alike host? YES: an Origin where the trusted domain appears only as a substring, prefix, or suffix of an attacker-controlled host is reflected in the captured allow-origin header. NO: it is rejected.
3. Is the literal null origin trusted? YES: a request whose Origin is the null token returns a captured allow-origin of null with credentials allowed. NO: it is rejected.
4. Which subdomains are allow-listed? YES: replaying with each live subdomain as Origin and capturing which are reflected maps the real allow-list. NO: only a fixed single origin is accepted.

### csrf (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example

1. What is the session cookie's same-site attribute? YES: the captured set-cookie header shows none, lax, or strict, bounding cross-site reach. NO: it is not determinable.
2. Does the state-changing endpoint lack an unpredictable per-request token? YES: the captured form or JSON response carries no token field, or the same token value recurs across requests. NO: a fresh unpredictable token is bound to each request.
3. Is a token value global rather than session-bound? YES: capturing the token on two separate sessions shows the same value. NO: the tokens differ per session.
4. Is the token carried in the URL instead of the body or a header? YES: a captured form action, link, or redirect location carries the token in its query string. NO: the token travels only in the body or a header.

### fw-django (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example

1. Is debug mode exposed? YES: a captured error page shows a Django traceback, settings, or the technical error layout instead of a generic page. NO: debug is off.
2. Does an error or not-found path leak framework internals? YES: a captured response reveals template paths, installed apps, or a version. NO: errors are generic.
3. Is a reflected input echoed into an anchor, form, or frame context un-escaped? YES: the captured response renders a unique inert marker into markup without escaping. NO: it is escaped or encoded.
4. Does an OPTIONS or HEAD request on a route alter the error surface? YES: a captured status, Allow header, or body differs from the route's usual response, revealing an unhandled path. NO: handling is uniform.

### fw-laravel (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: blog.demo.example

1. Does a response header or error page reveal the framework and its debug state? YES: a captured header banner or a diagnostic stack trace names Laravel and shows environment detail. NO: it is hidden.
2. Is a diagnostic health endpoint reachable? YES: a captured response from the framework's diagnostic route returns its status object. NO: it is not exposed.
3. Does supplying an array where a scalar is expected leak information? YES: the captured response changes to a type error or a verbose message versus the scalar request. NO: it is handled.
4. Because the public root is a single folder, do file and directory probes reveal sources outside intended routes? YES: a captured success for an unreferenced file under the web root. NO: access is confined.

### idor (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Does account B read account A's object? YES: requesting A's identifier while authenticated as B returns a captured response with A's data that B's own baseline did not contain. NO: access is denied or empty.
2. Does an opaque identifier correlate to a guessable one? YES: a captured response shows an encoded or sequential value that decodes to a predictable key. NO: it is unpredictable and cannot be leaked.
3. Does a duplicate same-key parameter change which object is served? YES: supplying the key twice with A's and B's values returns a captured cross-account result. NO: it has no effect.
4. Does appending a benign format suffix flip a denial to success? YES: the suffixed path returns a captured success with the object the clean path refused. NO: it stays denied.
5. Does a second identifier parameter or an older API version bypass the check? YES: a captured cross-account read for the added parameter or the prior version. NO: it stays denied.

### open-redirect (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example

1. Does a redirect parameter send the browser off-origin? YES: supplying an external host yields a captured 3xx whose location header points to that host, or a client navigation to it. NO: the destination is pinned to the origin.
2. Does a look-alike host bypass a host filter? YES: a value where the trusted host is only a substring or is separated by a userinfo or delimiter trick yields a captured off-origin location. NO: it is rejected.
3. Does a decoy second parameter holding the trusted host defeat the check? YES: the captured location follows the attacker value. NO: it is ignored.
4. Does encoding or case variation survive a normaliser? YES: an encoded or mixed-case destination yields a captured off-origin location. NO: it is normalised and rejected.

### path-traversal (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Does a parent-directory sequence change the resource served? YES: a traversal sequence in the path-like parameter returns a captured response whose content or error differs from the confined request in a reproducible way. NO: access stays confined.
2. Does single or double encoding of the separator defeat a naive filter? YES: an encoded traversal sequence yields the same captured escape differential. NO: it is filtered.
3. Does supplying an alternate in-scope path make the app include a different server resource? YES: a captured response renders content from an unintended but harmless in-app file. NO: the path is fixed.

### recon (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Does the stack fingerprint resolve to a known product or framework? YES: a captured response header, body banner, or generator marker names the product and version. NO: record the stack as unknown and keep enumerating.
2. Do unreferenced paths or files answer differently from a known not-found baseline? YES: a captured status and length differential, reproducible, distinguishes a real resource from the baseline. NO: no hidden resource at that guess.
3. Does an endpoint accept an undeclared parameter? YES: adding one candidate name changes the captured status or length, or reflects an inert marker, versus the clean request. NO: the parameter is ignored.
4. Does an old-copy or backup suffix of a known file return content? YES: a captured success with file bytes for the suffixed name. NO: it is not present.
5. Does an endpoint advertise more HTTP methods than its normal use needs? YES: a captured OPTIONS or HEAD response carries an Allow header listing extra methods. NO: only the expected methods are advertised.

### sqli (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Does a single syntax-breaking character change the response? YES: one quote character yields a captured database error or a response that differs from the clean request, and a balancing input restores it, reproducibly. NO: there is no change.
2. Does a boolean condition flip a visible difference? YES: an always-true predicate matches the baseline while an always-false predicate diverges, reproducibly, and a neutral control does not. NO: the responses are identical.
3. When timing is explicitly enabled, does a conditional delay slow the response? YES: a benign conditional-delay input makes the captured response measurably slower than a zero-delay control and the baseline. NO: there is no latency difference.

### ssrf (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Does the server itself connect to your allow-listed canary? YES: the URL-accepting step pointed at the canary produces a captured inbound name-lookup and request from the target's egress, not the browser's. NO: there is no server-side fetch.
2. Does an internal or non-routable target change the response or timing? YES: pointing at an internal host yields a captured status or latency differential versus an external control. NO: it is uniform.
3. Does an alternate-notation address or an allow-list trick reach an internal destination? YES: an alternate numeric form of an internal address, or a userinfo allow-list trick, yields the captured internal differential. NO: it is blocked.
4. Does a non-persisting webhook-test or import-preview step fetch the supplied address? YES: pointed at the canary it yields a captured out-of-band hit, or its response or timing differs reproducibly between a reachable and an unreachable address. NO: no fetch and no differential.

### ssti (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example

1. Is an arithmetic expression in the engine's template delimiters evaluated? YES: a benign arithmetic expression returns a captured response containing its computed result, a value never present in the request. NO: the input comes back literally.
2. Does the evaluated-versus-literal difference distinguish templating from plain reflection? YES: the captured result shows computation, whereas a non-template reflection returns the raw characters. NO: there is only literal reflection.
3. Does the responding delimiter style narrow the engine family? YES: a captured response evaluates one delimiter convention and not the others, naming the engine family. NO: none evaluate.

### xss (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: api.demo.example, app.demo.example, blog.demo.example

1. Is a unique inert marker reflected into the response? YES: the captured response contains the marker, and its rendering context (HTML text, an attribute, or a script string) is identified. NO: it is not reflected.
2. In an HTML-text context, do the angle-bracket delimiters survive un-encoded? YES: the captured response shows the marker's delimiter characters rendered as markup rather than entity-encoded. NO: they are encoded.
3. In an attribute or script-string context, does a context-ending character survive un-encoded? YES: the captured response returns the quote or delimiter that would close the current context raw. NO: it is encoded.
4. Does a client-side source reach a dangerous sink without sanitisation? YES: captured script shows a tainted source (fragment, referrer, name, storage, or a message event) flowing into an execution or markup sink. NO: it is sanitised.
5. Does a message-event handler accept input without checking the origin? YES: captured script registers a handler that consumes the data with no origin check. NO: the origin is validated.

### xxe (active)
> Rule (active): Read-only: benign probes (inert marker, header variant, discovery) carried only by requests whose normal effect changes no server state; method probing limited to OPTIONS and HEAD; nothing written, uploaded, created, sent, reset or locked.

Applies to: blog.demo.example

1. Does the parser resolve an external entity to a benign canary? YES: an entity declaration referencing your canary produces a captured out-of-band hit from the server. NO: external entities are not resolved.
2. Does a harmless internal entity expand in the output? YES: a defined internal entity appears expanded in the captured response. NO: there is no expansion.
3. Does the parser error distinguish declaration-enabled from declaration-disabled handling? YES: a captured error differs between a document with and without a prolog declaration. NO: rejection is uniform.
<!-- bughunter:end checklists -->

<!-- bughunter:begin optin sha256=58244abcdd53fd05 -->
## Human opt-in only — mutating checklists (never selected by default)

These checklists can change server state: listed for awareness only, to be run solely on explicit human opt-in with tester-owned accounts.

### auth (mutating)
> Rule (mutating): May change server state (write, upload or deposit a file, create an account or record, send an email or SMS, reset or lock, touch a shared cache, connection or another user): tester-owned, reversible, explicit human opt-in only, never auto-selected.

Applies to: api.demo.example, app.demo.example, blog.demo.example

Checks hidden; rerun with --show-mutating to list them (listing enables nothing).

### mass-assignment (mutating)
> Rule (mutating): May change server state (write, upload or deposit a file, create an account or record, send an email or SMS, reset or lock, touch a shared cache, connection or another user): tester-owned, reversible, explicit human opt-in only, never auto-selected.

Applies to: api.demo.example, app.demo.example

Checks hidden; rerun with --show-mutating to list them (listing enables nothing).

### request-smuggling (mutating)
> Rule (mutating): May change server state (write, upload or deposit a file, create an account or record, send an email or SMS, reset or lock, touch a shared cache, connection or another user): tester-owned, reversible, explicit human opt-in only, never auto-selected.

Applies to: app.demo.example

Checks hidden; rerun with --show-mutating to list them (listing enables nothing).
<!-- bughunter:end optin -->

<!-- bughunter:begin findings sha256=b36297bcfb89b5a8 -->
## Findings (generated)

| severity | finding | title | draft |
|---|---|---|---|
| HIGH | fd_1a2b3c4d5e6f708192a3b4c5 | IDOR on user profile by numeric id | findings/fd_1a2b3c4d5e6f708192a3b4c5.md |
| MEDIUM | fd_00112233445566778899aabb | IDOR on order by numeric id | not drafted: response evidence not found under raw/ |
| LOW | fd_aaaaaaaaaaaaaaaaaaaaaaaa | Open redirect via next | not drafted: not confirmable (status draft, verdict -, independent no, validator evidence empty) |
| INFO | fd_bbbbbbbbbbbbbbbbbbbbbbbb | XML parser entity expansion | not drafted: not confirmable (status retracted, verdict REJECTED, independent yes, validator evidence set) |
<!-- bughunter:end findings -->

## Journal (human)

- What you tested, what you saw, what to try next.
