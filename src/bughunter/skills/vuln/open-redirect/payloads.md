# Open Redirect — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that a redirect parameter sends
the browser off-origin* — not a phishing kit, not an OAuth-code stealer. One deliberate,
authorized, benign request per variant, always with captured evidence. The confirmation is
ALWAYS a captured `Location` pointing to YOUR OWN benign marker origin, NEVER a redirected
real victim and NEVER a stolen OAuth code or token.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No real victim redirect:** never send a crafted link to, or redirect, an actual user.
- **No OAuth/SSO abuse:** never capture, relay or exchange a real `code`/`access_token` via a
  controlled `redirect_uri`. The chain is noted as a lead only — INFORMATIONAL unless proven
  benignly against your own test account/origin.
- **No content on the marker origin that attacks the visitor** (no credential form, no payload).

## Same-origin / allow-list bypass variants (how to beat a naive check)
The baseline is a first-party value; each variant targets your benign marker origin `evil.host`:
| Variant | Form | What it defeats |
| --- | --- | --- |
| Protocol-relative | `//evil.host` | a check that only blocks `http://`/`https://` |
| Backslash confusion | `/\/evil.host`, `\/\/evil.host` | parsers that treat `\` as `/` differently |
| Scheme without slashes | `https:evil.host` | a filter keying on `://` |
| Userinfo trick | `https://allowed.com@evil.host` | a host check reading the part before `@` |
| Fragment smuggle | `https://evil.host#allowlisted` | a check matching an allowed token in the URL |
| Allow-list prefix | `https://allowed.com.evil.host` | a prefix/substring (`startswith`/`contains`) match |

## Cache / client-side notes (concept)
- The redirect may be server-side (`Location`) or client-side (`location=`, `<meta http-equiv=
  "refresh">`, a JS `window.location`). Capture whichever carries the off-origin target.
- Confirm reproducibility: the off-origin `Location` must appear on a second identical request.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is a REPRODUCIBLE off-origin `Location` to YOUR benign marker origin, captured on
  disk. A same-origin redirect, an enforced allow-list, or a plain text reflection is a rejected
  hypothesis.
- No captured evidence ⇒ no finding. INFORMATIONAL unless a chain is separately proven benignly;
  the reviewer blocks any committed victim-redirect or OAuth-theft payload.
