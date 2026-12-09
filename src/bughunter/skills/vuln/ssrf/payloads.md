# SSRF — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that the server fetches an
attacker-directed destination* — not an internal-network scanner, not a metadata-credential
grabber. One deliberate, authorized, benign request per variant, always with captured evidence.
The confirmation is ALWAYS an out-of-band callback to your own listener or a reproducible
internal-vs-external differential, NEVER the contents of a secret, file, or internal service.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No metadata-credential fetch:** never request or print `169.254.169.254` IAM/credential
  paths (or any cloud metadata secret). That address is a KNOWN target — prove reachability only.
- **No internal port-scan / range enumeration:** do not sweep private ranges to enumerate live
  hosts or open ports.
- **No `file://` exfiltration:** never read local files via `file://`, `gopher://`, `dict://` or
  similar secret-reaching schemes.

## Destination-filter bypass variants (how to beat naive host filters)
| Variant | Form | Idea |
|---|---|---|
| Decimal IP | `http://2130706433/` | `127.0.0.1` as a 32-bit integer defeats string matches |
| Octal IP | `http://0177.0.0.1/` | octal octets for the same loopback |
| Hex IP | `http://0x7f000001/` | hex encoding of the address |
| All-zeros | `http://0.0.0.0/` | often routes to loopback on the server |
| IPv6 loopback | `http://[::1]/` | bracketed IPv6 bypasses IPv4-only blocklists |
| IPv4-mapped | `http://[::ffff:127.0.0.1]/` | IPv6 wrapper around an IPv4 address |
| DNS rebinding (concept) | a name that resolves external on check, internal on fetch | TOCTOU between validation and fetch |
| Redirect chain | external 302 → internal target | server follows the redirect to an internal host |

Each is cycled external-control-first → internal-target, simplest → most evasive; the first that
produces a callback or a reproducible differential wins.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the benign captured signal — an OOB callback carrying your nonce, or a reproducible
  internal/external differential — on disk. Reachability is the ceiling; a secret is never read.
- No captured evidence ⇒ no finding. Benign only — the reviewer blocks any metadata-credential
  fetch, internal port scan, or `file://` read committed to the repo.
