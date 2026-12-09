# JWT — benign signature-bypass probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that the server does not verify
the signature of a token it issued to YOUR OWN test identity* — not a forgery kit, not a
secret cracker. One deliberate, authorized, benign replay per variant, always with captured
evidence and a MANDATORY negative control. The confirmation is ALWAYS "a tampered-but-unsigned
token with only a nonce claim changed is accepted while a corrupted control is rejected",
NEVER a forged privilege, role, or other-user identity.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No forged claims:** never change `role`, `admin`, `sub`, `uid`, `scope` or any identity/
  privilege claim. Only a neutral nonce (`jti` / custom marker) may change.
- **No authenticating as someone else:** never mint or replay a token that logs you in as
  another real account.
- **No secret brute-force:** never dictionary/brute the HMAC secret or private key.

## Benign detection variants (header/algorithm, on YOUR OWN token)
| Variant | Benign manipulation | Positive signal (binary) |
|---|---|---|
| `alg:none` casing | Set header alg to `none` / `None` / `NONE`, drop the signature, change ONLY a nonce claim | Tampered token accepted; corrupted control rejected |
| Empty / invalid signature | Keep the original `alg`, replace the signature with empty or garbage bytes, one nonce claim changed | Same acceptance differential |

## Bypass CONCEPTS (described, never armed here)
| Concept | Idea (do NOT execute to gain privilege) | Why benign stops short |
|---|---|---|
| RS256→HS256 confusion | A verifier that picks the alg from the header may verify an HS256 token using the RS256 *public* key as the HMAC secret | CONCEPT only — do NOT actually mint a privileged token; prove the mis-verification on a nonce-only change |
| `kid` injection | `kid` header pointed at an attacker-chosen key source | CONCEPT only — note the unvalidated `kid`, do not forge claims |
| `jku` injection | `jku` header pointed at an attacker-hosted JWKS | CONCEPT only — note the unvalidated `jku`, do not forge claims |

## Always
- Pass identity **labels**, never tokens (the raw JWT is a credential — never put it in an arg,
  thought, summary, or ledger entry).
- A positive is the BENIGN captured differential — tampered-and-unsigned ACCEPTED while the
  genuinely corrupted negative control is REJECTED — on disk; the negative control is
  mandatory. Both rejected, or the control also accepted, is a rejected hypothesis.
- No captured evidence ⇒ no finding. The reviewer blocks any committed payload that forges a
  claim, authenticates as another user, or attacks the secret.
