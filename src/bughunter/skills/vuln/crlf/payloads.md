# CRLF — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that your input breaks the response
header boundary* — not a response-splitting or cache-poisoning kit. One deliberate, authorized,
benign request per variant, always with captured evidence. The confirmation is ALWAYS a nonced,
inert marker header appearing in the response (absent from baseline), NEVER a `Set-Cookie`, a split
body, or a poisoned shared-cache entry.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No `Set-Cookie` session fixation:** never inject a `Set-Cookie` header to fix or overwrite a
  victim's session.
- **No response-splitting of an HTML body:** never terminate the header block to smuggle a crafted
  body that other requests would render.
- **No cache poisoning:** never inject into a cacheable, shared response so other users receive the
  tampered content.

## Benign marker
Inject ONE unique, inert custom header, e.g. `X-Bhcrlf-<nonce>: 1`. A positive is that exact header
line appearing as its own header in the response and absent from the baseline. The value is inert.

## CRLF encoding / bypass variants (simplest → most evasive)
| Variant | Form | Idea |
|---|---|---|
| Standard CRLF | `foo%0d%0aX-Bhcrlf-<nonce>:1` | canonical carriage-return + line-feed |
| LF only | `foo%0aX-Bhcrlf-<nonce>:1` | some servers accept a bare `\n` as a line break |
| Double-encoding | `foo%250d%250aX-Bhcrlf-<nonce>:1` | defeats a single URL-decode filter (`%25`→`%`) |
| Unicode overlong (concept) | overlong `嘍`/`嘊` for CR/LF | a lenient decoder may normalise to CR/LF |

Cycle simplest → most evasive; the first encoding that yields a new, separately-parsed header line
(absent from baseline) wins.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the benign injected nonce header — captured on disk — absent from the baseline;
  breaking the header boundary is the ceiling, nothing is weaponised.
- No captured evidence ⇒ no finding. Benign only — the reviewer blocks any `Set-Cookie` fixation,
  body split, or shared-cache poison committed to the repo.
