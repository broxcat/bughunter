# CSRF — bypass & weak-protection patterns (reference, loaded on demand)

Methodology only. These are *how a protection fails* and *how a cross-site attacker gets a
state change through* — not an armed kit, not a mass-forgery generator. One deliberate,
authorized, BENIGN, REVERSIBLE change per test, always with captured evidence, always
RESTORED afterwards. The "attack" is never destructive: it sets an operator-chosen harmless
value and immediately puts the prior one back.

## The benign confirmation, restated
CSRF is proven by a STATE CHANGE that happens without a valid anti-CSRF token. `csrf_probe`
fetches the form, STRIPS the detected token (a cross-site attacker cannot read it), replays
the operator's benign `fields`, checks the `success` signal (which must be absent from the
form page, so it is a real change not a reflection), then RESTORES. A token-protected
endpoint whose tokenless request is rejected is a true negative, not a finding.

## Why the token is stripped (the core of the test)
A legitimate user's browser submits the anti-CSRF token because the page rendered it. An
attacker's cross-origin page CANNOT read that token (same-origin policy). So the only honest
CSRF test replays the request WITHOUT the token. Detecting *which* field is the token
(`user_token`, `csrf_token`, `authenticity_token`, `__RequestVerificationToken`,
`csrfmiddlewaretoken`, a high-entropy hidden input, …) is what lets us strip it. If you do
not strip it, you replay a valid token and "confirm" a protected endpoint — a false positive.

## Referer / Origin check weaknesses (DVWA medium)
A server that merely checks the Referer/Origin *contains* its host is bypassable, because an
attacker can host the forgery at a URL that contains the victim host as a substring:
- `Referer: http://attacker.example/<victim-host>/` — substring match passes.
- `Referer: http://<victim-host>.attacker.example/` — substring match passes.
- Missing-Referer leniency: some servers skip the check when Referer is absent (strip it).
`csrf_probe` sends one no-Referer attempt then one forged-Referer (host-containing) attempt;
a CORRECT check (exact origin match) rejects both and is reported as protected.

## Token weaknesses (still forgeable even if a token exists)
- **Not verified:** the field is present in the form but the server never checks it (remove
  it → still works). This is what the strip-and-replay catches.
- **Reusable / not bound to the session:** one captured token works for everyone / forever.
- **Predictable:** sequential, timestamp-derived, or a hash of known values.
- **Leaked:** token in the URL/Referer, reflected to a third party, or in a GET that logs it.
Record these as notes; the binary confirmation remains the tokenless state change.

## SameSite nuances
- `SameSite=Strict` — cookie never sent cross-site → CSRF via cookies is blocked.
- `SameSite=Lax` — cookie sent on top-level **GET** navigations only → a GET-based CSRF may
  still work, a cross-site POST will not. `csrf_probe` defaults to treating Strict/Lax as
  protected (safe, no false positive); note the GET+Lax exception when you see it.
- No `SameSite` / `SameSite=None` (with `Secure`) — no protection from this axis.

## Method & Content-Type tricks (conceptual)
- **Method override:** an endpoint that accepts the change over `GET` as well as `POST`
  widens the attack (a simple `<img>`/link suffices). Test the method the operator configured.
- **Simple-request Content-Type:** `application/x-www-form-urlencoded`, `multipart/form-data`
  and `text/plain` are CORS "simple" and need no preflight, so a JSON-only API that also
  accepts form-encoded bodies is more forgeable.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is a captured, BENIGN, REVERSIBLE state change succeeding WITHOUT a valid token,
  with no SameSite/Origin protection blocking it — and RESTORED. A rejected tokenless
  request, a SameSite cookie, a reflected form, or a correct Origin check is a rejected
  hypothesis.
- No captured evidence ⇒ no finding. Benign & reversible only — the reviewer blocks any
  destructive or irreversible action, and CSRF stays off the MCP surface (mutating).
