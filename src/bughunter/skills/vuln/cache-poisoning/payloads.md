# Cache-poisoning — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that an unkeyed input lands in a
cached response* — not a mass-poisoning kit. One deliberate, authorized, benign request per
variant, ALWAYS isolated by your own cache-buster, always with captured evidence. The
confirmation is ALWAYS a benign nonced marker served back from YOUR OWN isolated cache key,
NEVER a shared key poisoned for real users and NEVER stored XSS/redirect content.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No shared-key poisoning:** never inject on a cache key real users share — always isolate
  with your own unique cache-buster so only your own entry is affected.
- **No armed stored content:** never store XSS, a redirect, or any harmful value in a cache.
- **Marker only:** the reflected value is always a benign nonced marker on your own key.

## Unkeyed-header candidates (what the cache may ignore but the app reflects)
Each injects your nonced marker; keep your cache-buster on the URL to isolate the key:
| Candidate | Header | What it probes |
| --- | --- | --- |
| Forwarded host | `X-Forwarded-Host: bhc-<nonce>.host` | host reflected into a cached link/body |
| Forwarded scheme | `X-Forwarded-Scheme: http` | scheme downgrade reflected into cached URLs |
| Original URL | `X-Original-URL: /bhc-<nonce>` | path override reflected into a cached response |
| Cache-buster | `?cb=bhc-<nonce>` (query) | ISOLATES your key — a distinct value per probe |

## Cache indicators (how to read store vs HIT)
| Indicator | Meaning |
| --- | --- |
| `X-Cache: MISS` then `HIT` | first request stored, follow-up served from cache |
| `CF-Cache-Status: HIT` | Cloudflare served a cached copy |
| `Age:` growing > 0 | the response is being served from cache |
| `Cache-Control: no-store/private` | not cacheable → rejected |

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is a benign marker, injected via an unkeyed header, served back with a cache-HIT on
  YOUR isolated cache-buster key, reproducibly, captured on disk. A non-cacheable response, a
  keyed input, or reflection without a HIT is a rejected hypothesis.
- No captured evidence ⇒ no finding. Benign probes only — the reviewer blocks any committed
  payload that poisons a shared key or stores harmful content.
