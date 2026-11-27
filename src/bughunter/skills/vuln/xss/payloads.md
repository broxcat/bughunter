# Reflected XSS — context breakouts & filter-bypass patterns (reference, loaded on demand)

Methodology only. These are *where the input lands* and *how to get a BENIGN confirmation
past an output-encoding filter* — not an armed kit, not a scanner, not a list to blast. One
deliberate, authorized, benign request per variant, always with captured evidence. The marker
is ALWAYS inert: a unique nonce-named tag (`<bhxNNNN>`) or a non-`script` element with a no-op
handler (`<bhxNNNNimg src=x onerror=1>`). NEVER a payload that steals cookies/data, redirects,
calls out to another origin, or exfiltrates.

## The benign confirmation, restated
`xss_probe` proves REFLECTION WITHOUT ESCAPING, not execution (bughunter has no DOM). The only
thing that counts is the marker's `<` and `>` coming back VERBATIM (not `&lt;`/`&gt;`, not a
numeric entity) in an HTML-typed response, absent from the baseline. An escaped reflection
(`&lt;bhxNNNN&gt;`) is a NEGATIVE — the encoding worked.

## Contexts (where the value lands → how it breaks out)
Each sink context needs a different breakout; the *un-escaped metacharacter* is the proof:
- **HTML text** — `… you searched for <HERE> …`: a bare tag `<bhxNNNN>` breaks out of text.
- **Quoted attribute** — `<input value="HERE">`: close it first — `"><bhxNNNN>` (needs `"`
  un-escaped). Unquoted attribute `<input value=HERE>`: a space + attribute, e.g.
  `x onfocus=1` (needs the space un-filtered).
- **URL attribute** — `<a href="HERE">`: a `javascript:` URI is the classic sink; for a
  BENIGN probe, prove the quote/`>` breakout instead of asserting a scheme payload.
- **Inside `<script>`** — `var q = "HERE";`: break the JS string/statement (`";</script>` or
  `"-bhxNNNN-"`). Confirmation is the un-escaped `"` / `</script>` reflected back.
- **HTML comment / `<style>`** — `<!-- HERE -->`: close the comment `--><bhxNNNN>`.

## Getting a benign marker past a filter (DVWA low → medium → high)
DVWA *low* reflects verbatim — the bare `<bhxNNNN>` tag confirms. DVWA *medium* strips the
literal `<script>` — a non-`script` marker already passes. DVWA *high* strips `script`-shaped
patterns case-insensitively (and some filters also drop bare tags) — use an event handler on a
NON-script element. All of these keep the marker INERT:

- **Case variation** (case-insensitive blacklist of a tag/word): `<BhxNNNN>` / mixed case.
- **No `<script>`** (script-only blacklist): any other tag works — `<bhxNNNN>`,
  `<bhxNNNNimg …>`, `<bhxNNNNsvg …>`.
- **Event handlers on non-script tags** (aggressive `script` stripping): `img`/`svg`/`body`
  with `onerror`/`onload`/`onfocus`. The probe uses `<…img src=x onerror=1>` and
  `<…svg onload=1>` — `=1` is a no-op (it runs nothing of consequence; it only makes the
  element an attributed, non-script tag that survives the filter).
- **Encoding of metacharacters** at the HTTP layer (URL-encode `<` as `%3C`, `>` as `%3E`) so
  a naive request-layer filter misses it while the server still reflects the decoded bytes.
- **Attribute/quote variation**: swap `"` and `'` to match the sink's quote; try an unquoted
  attribute breakout with a leading space.

## DOM-based XSS (a different shape — not auto-confirmed here)
If the sink is client-side (`location.hash` → `innerHTML`, `document.write`, a JS framework
sink) the server reflection check does not apply: the payload may never appear in the HTTP
response yet still execute in the DOM. Record it as a hypothesis with a note; confirming it
needs a browser/DOM, which this probe does not have. Do not claim CWE-79 from the probe alone
for a DOM sink.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the marker's `<` `>` reflected UN-escaped in an HTML response, absent from the
  baseline, captured on disk — and it is REFLECTION, not browser-verified execution. An
  escaped reflection, a JSON/header context, or a stripped-metacharacter echo is a rejected
  hypothesis.
- No captured evidence ⇒ no finding. Benign markers only — the reviewer blocks any armed
  payload (cookie theft, redirect, exfiltration) committed to the repo.
