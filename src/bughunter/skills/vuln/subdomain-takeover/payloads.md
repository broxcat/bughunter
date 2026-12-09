# Subdomain-takeover — benign detection fingerprints & recipe (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that a DNS record dangles to an
unclaimed service* — not a takeover kit. One deliberate, authorized, read-only resolution + fetch
per candidate, always with captured evidence. The confirmation is ALWAYS a resolved dangling
CNAME plus the service's captured "not configured" fingerprint, reported as a POINTER, NEVER a
claimed resource and NEVER content served on the victim's subdomain.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **NEVER register/claim** the dangling resource (no bucket creation, no GitHub Pages repo, no
  app/site registration on the provider).
- **NEVER serve content** on the subdomain or the unclaimed resource.
- **Pointer only:** the finding is the dangling CNAME + fingerprint, left for the owner to fix.

## Detection recipe
1. Resolve the subdomain's CNAME/alias chain → confirm it targets a third-party service and the
   backing resource is unclaimed (NXDOMAIN at the provider, or "resource does not exist").
2. `http_probe` the subdomain → capture the provider's unclaimed FINGERPRINT in the body.
3. Positive only when the CNAME target's provider matches the captured fingerprint.

## Provider fingerprint table (representative — capture the exact string seen)
| Provider | CNAME target hint | "Not configured" fingerprint |
| --- | --- | --- |
| GitHub Pages | `*.github.io` | `There isn't a GitHub Pages site here.` |
| AWS S3 | `*.s3.amazonaws.com` | `NoSuchBucket` / `The specified bucket does not exist` |
| Heroku | `*.herokuapp.com` | `No such app` / `herokucdn.com/error-pages/no-such-app.html` |
| Azure | `*.azurewebsites.net`, `*.cloudapp.net` | `404 Web Site not found` |
| Shopify | `*.myshopify.com` | `Sorry, this shop is currently unavailable.` |
| Fastly | `*.fastly.net` | `Fastly error: unknown domain` |

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is a resolved dangling CNAME to an UNCLAIMED third-party resource PLUS the matching
  provider fingerprint, captured on disk, reported as a pointer. A claimed/live resource, a
  first-party record, or a generic 404 without a known fingerprint is a rejected hypothesis.
- No captured evidence ⇒ no finding. Detection-only, benign reads — the reviewer blocks any
  committed step that registers/claims the resource or serves content on it.
