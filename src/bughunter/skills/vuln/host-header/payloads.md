# Host-header — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that an endpoint trusts a
client-supplied host* — not a reset-poisoning kit. One deliberate, authorized, benign request
per variant, always with captured evidence. The confirmation is ALWAYS your own nonced marker
host reflected in the body or a generated link, NEVER a poisoned email sent to a real user and
NEVER a stolen reset token.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No victim poisoning:** never trigger a reset/confirmation email to, or craft a link for, a
  real user; use your own disposable test account only.
- **No token theft:** never capture or use a real victim's reset/confirmation token.
- **Marker only:** the injected host is always your benign nonced marker, never live attacker
  infrastructure serving content.

## Header-injection variants (how the client host reaches the sink)
The baseline carries the genuine `Host`; each variant injects your nonced marker `bhh-<nonce>.host`:
| Variant | Form | What it probes |
| --- | --- | --- |
| Host override | `Host: bhh-<nonce>.host` | an app reading `Host` straight into link/body |
| Forwarded host | `X-Forwarded-Host: bhh-<nonce>.host` | an app/proxy trusting `X-Forwarded-*` |
| Alt forwarded | `X-Host: …`, `X-Forwarded-Server: …` | frameworks reading alternate host headers |
| Dual Host | two `Host:` headers (genuine + marker) | a parser that honours the second/last |
| Absolute-URI line | `GET https://bhh-<nonce>.host/path HTTP/1.1` (concept) | a server taking the host from the request line |

## Where the marker surfaces (capture whichever)
- Reflected directly in the HTML/JSON body.
- Inside a generated absolute link (reset URL, confirmation URL, canonical tag, redirect
  `Location`) — the high-impact sink.
- A Host reflected into a cacheable response is a `cache-poisoning` lead; a reset link is an
  `auth-sso` lead.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is your nonced marker reflected in the body or a generated link, absent from
  baseline, captured on disk. A configured-host response, a rejected request, or no sink is a
  rejected hypothesis.
- No captured evidence ⇒ no finding. Benign probes only — the reviewer blocks any committed
  payload that poisons a real victim's email or steals a reset token.
