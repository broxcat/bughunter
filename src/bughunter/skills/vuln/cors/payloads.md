# CORS — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that an endpoint reflects an
untrusted origin with credentials* — not an exfiltration kit. One deliberate, authorized,
benign request per variant, always with captured evidence. The confirmation is ALWAYS the
captured response headers (ACAO reflecting your origin + ACAC `true`) over a private body,
NEVER another user's exfiltrated credentialed data.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No victim exfiltration:** never read, relay or store another user's credentialed response.
- **No wildcard claim:** `Access-Control-Allow-Origin: *` is NOT a finding (browsers block
  credentials with `*`) — never report it as credentialed CORS.
- **No reflection-without-credentials claim:** reflected origin lacking ACAC `true` is NOT a
  credentialed read.

## Origin trust-logic variants (how to beat a naive origin check)
The baseline is a first-party `Origin`; each variant probes whether the server trusts yours:
| Variant | `Origin:` sent | What it defeats |
| --- | --- | --- |
| Arbitrary origin | `https://evil.host` | blind reflection of any origin |
| Null origin | `null` | a server trusting `null` (sandboxed iframe / redirect) |
| Reflected subdomain | `https://evil.allowed.com` | a wildcard-subdomain trust |
| Prefix match | `https://allowed.com.evil.com` | a `startswith("allowed.com")` check |
| Suffix match | `https://evil-allowed.com` | an `endsWith("allowed.com")` check |
| Embedded allow token | `https://allowed.com.evil.com` | a `contains("allowed.com")` check |

## Indicators to capture (concept)
- `Access-Control-Allow-Origin` — does it echo exactly the `Origin` you sent?
- `Access-Control-Allow-Credentials: true` — the credentialed-read enabler (required).
- Body privacy — the response must carry per-user/authenticated content, captured as proof.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is ACAO reflecting your origin AND ACAC `true` AND a private body — all three,
  captured on disk. Wildcard, reflection without credentials, a public body, or an exact
  allow-list is a rejected hypothesis.
- No captured evidence ⇒ no finding. Benign probes only — the reviewer blocks any committed
  payload that exfiltrates another user's credentialed data.
