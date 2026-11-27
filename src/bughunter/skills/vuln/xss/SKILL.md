---
name: xss
description: Test one parameter for reflected XSS. Confirm only with a captured, benign, inert marker whose '<' '>' are reflected UN-escaped in a rendered-HTML context (reflection, not browser-verified execution).
triggers: ["xss", "cross-site scripting", "reflected", "reflection", "html injection", "WSTG-INPV-01", "CWE-79", "search param", "echo", "script", "onerror", "unescaped"]
wstg: ["WSTG-INPV-01"]
budget_tokens: 2900
version: 1
---

# Objectif
Decide whether one parameter, whose value is reflected into a response, lets an attacker
inject HTML/JS that the browser would run (Reflected Cross-Site Scripting — WSTG-INPV-01,
CWE-79). Produce a confirmed hypothesis + finding ONLY when a BENIGN, inert marker is
captured as raw evidence coming back with its HTML metacharacters (`<` `>`) UN-escaped, in a
rendered-HTML context. Never send an armed payload (no data theft, redirect or exfiltration).

**Honesty / what is proven.** bughunter has no DOM/browser, so it proves *reflection without
escaping*, NOT that the browser parses and executes the markup. A positive means the input
broke out of its context un-encoded — a necessary condition for XSS and the point where a
human replays it in a browser to confirm execution. The finding is labelled exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
Reflected XSS happens when untrusted input is echoed back into a response without
context-correct output encoding, so `<`, `>`, `"` or `'` keep their syntactic meaning and the
attacker's markup becomes part of the page. A victim who follows an attacker-crafted link
then runs attacker JS in their own session (cookie/session theft, action-on-behalf, UI
redress). The defence is **output encoding matched to the sink context** (HTML-entity-encode
in text, attribute-encode + quote in attributes, JS-string-escape in scripts) plus a
Content-Security-Policy. Reflection is *where* the input lands; the bug is the *absence of
the right encoding* there. Typical sinks: search boxes, error/echo pages, "you searched for
…", query parameters rendered back into HTML.

Contexts that matter (see `payloads.md`): HTML text, an HTML attribute (quoted/unquoted), a
URL attribute, inside `<script>`, inside a comment/`<style>`. Each needs a different breakout.

# Préconditions
- A target endpoint from the ledger with a reflecting parameter, `"xss"` NOT in its
  `tested_for`. The injection point is given as `{url, param, method}`.
- `method` is `GET` (param in the query) or `POST` (param in the form body).
- An optional authenticated identity LABEL if the sink is behind auth (reflected XSS is often
  unauthenticated). Pass the label, never the raw credential.
- `extra_params`: any co-required fields the handler needs to run (e.g. `{"Submit":"Submit"}`).

# Méthode pas-à-pas
1. Call `xss_probe` with:
   `{"url":"…", "param":"<name>", "method":"GET|POST", "identity":"<label or omit>",
     "extra_params":{"<co-required field>":"<value>"}}`.
   The tool sends a benign BASELINE value (a bare nonce, no metacharacters), then injects a
   UNIQUE inert marker through several variants, simplest → most evasive (the first that
   reflects un-escaped wins): `raw` (`<bhxNNNN>` — a bare unknown tag), `attr` (`"><bhxNNNN>`
   — break out of a quoted attribute), `case` (upper-case tag — bypass a case-sensitive
   blacklist), `img-onerror` (`<bhxNNNNimg src=x onerror=1>` — an event handler on a
   NON-script element, survives script-only filters), `svg-onload`. It writes the raw
   request/response bytes of the baseline and every attempt to disk.
2. Read `facts.reflected_unescaped` (bool — the CODE's decision), `facts.variant_used`,
   `facts.reflected_escaped` (the marker came back but entity-encoded → NOT a finding),
   `facts.status`, and the tool-provided `diff`.
3. The confirmation is that the marker's `<` `>` appear VERBATIM (not `&lt;`/`&gt;`, not a
   numeric entity) in an HTML-typed response, and were absent from the baseline — so the
   input escaped its context rather than being encoded.
4. Apply Signal POSITIF / Faux positifs below to the captured facts — never to a guess.
5. Mark the endpoint `tested_for += ["xss"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured facts (`facts.reflected_unescaped == true` encodes exactly this):
- the injected marker's `<` and `>` appear **un-escaped** (verbatim angle brackets, not
  `&lt;`/`&gt;` or a numeric entity) in the response body, AND
- that un-escaped marker was **NOT present in the baseline** response (so it is the reflected
  input, not pre-existing page content), AND
- the response is a **rendered-HTML context** (its `Content-Type` is HTML/XML — not JSON, not
  a bare header echo), AND
- the raw request/response of the successful attempt were written to disk (refs exist).

# Faux positifs à EXCLURE (binary)
Reject (NOT a reflected-XSS finding) if any holds — each maps to `reflected_unescaped == false`:
- **Escaped / encoded reflection:** the marker comes back as `&lt;bhxNNNN&gt;` (or numeric
  entities). Output encoding is doing its job → the markup is inert text → NOT a finding. This
  is the hard false-positive bar: treating `&lt;`/`&gt;` as un-escaped is wrong.
- **Attribute/JS context correctly quoted & escaped:** the value lands inside a quoted
  attribute or a JS string and the quotes/metacharacters are escaped so it cannot break out.
- **Non-rendered context:** the reflection is in `application/json`, a downloadable file, or a
  response header — not parsed as HTML by the browser, so it is not HTML XSS.
- **Text without metacharacters:** only the nonce text reflects while `<`/`>` are stripped or
  encoded — no breakout, so no finding.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="xss", wstg=["WSTG-INPV-01"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-79"], wstg:["WSTG-INPV-01"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (url, param, method, identity label, the variant used, that
   the marker's `<`/`>` must come back un-escaped in HTML and absent from baseline, AND that
   browser execution was NOT verified — replay in a browser to confirm).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from a status code, from
a merely-present nonce, or from an ESCAPED reflection.

# Pour aller plus loin
On demand, load `vuln/xss/payloads.md` for per-context breakouts (text / attribute / URL /
script / comment) and filter-bypass variants (case, no-`<script>`, event handlers, encoding).
Conceptual and BENIGN only — inert nonce-named markers, never a payload that steals data,
redirects, or exfiltrates; the confirmation stays the un-escaped reflection of the marker.

# Credits
Methodology ADAPTED (not copied) from the consolidated Red-Team / Bug-Bounty skill fusing
**Claude-BugHunter** (github.com/elementalsouls/Claude-BugHunter) and **Claude-Red**
(github.com/SnailSploit/claude-red) — their `Skills/web/offensive-xss` notes (contexts,
filter bypass via case / non-`script` tags / event handlers / encoding). Reformulated into
bughunter's binary, evidence-first, benign-marker-only criteria and grounded in OWASP
WSTG-INPV-01.
