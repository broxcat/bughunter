# Auth / SSO — benign control-vs-subversion checks (reference, loaded on demand)

Methodology only. These are *per-sub-family benign checks* that remove ONE control and look
for a differential — not an armed kit, not a takeover toolkit, not an OTP sprayer. One
deliberate, authorized, benign subversion per check, ALWAYS on your own disposable test
accounts, ALWAYS with a negative control, always with captured evidence. The confirmation is
ALWAYS "a control request and its single-control subversion behave differently on your own
accounts", NEVER a real account takeover or mass OTP brute-force.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No real ATO:** never take over, or attempt to access, a real victim's account.
- **No OTP brute-force at scale:** never spray/guess OTPs beyond a single benign functional
  check on your own account.
- **No stealing a victim's code/token:** never capture or replay a real victim's auth code,
  session, reset link, or assertion.

## OAuth / OIDC (emphasise the negative control)
| Check | Benign subversion (own account) | Negative control |
|---|---|---|
| `state` binding | Replay the callback with a missing/altered `state` | Correct `state` must be accepted |
| `redirect_uri` match | Vary to a near-miss URI you control | Exact registered URI must be accepted; mismatch must be rejected |
| PKCE | Complete without / with a mismatched `code_verifier` | Correct verifier must be accepted |
| Code reuse | Redeem your own `code` a second time | First redemption accepted; a corrupted code rejected |

## SAML
- **Signature-stripping CONCEPT:** describe whether the SP would accept an assertion whose
  signature was removed/altered, proven on your own assertion against a negative control (a
  genuinely corrupted signature must be rejected). CONCEPT only — do not forge another
  identity's claims.

## MFA
- **Step-skip:** request the post-MFA resource directly on your own account and compare to the
  flow that completed MFA. Negative control: a wrong OTP must be rejected.
- **Response-flip:** observe whether a client-trusted `verified:false`→`true` is honoured
  server-side (benign differential on your own account), never a brute-force.

## Password-reset
- **Host-poisoning:** vary the `Host`/`X-Forwarded-Host` on your own reset request and see if
  the generated link adopts it. Negative control: the canonical host must be used normally.
- **Token-binding:** check whether your own reset token works for a different (also your own)
  account — a binding failure is the differential. Never use a real victim's token.

## Always
- Pass identity **labels**, never tokens/codes/cookies (auth codes, OTPs, reset tokens and
  assertions are credentials — never put them in an arg, thought, summary, or ledger entry).
- A positive is the BENIGN captured control-vs-subversion differential on your OWN accounts,
  with the negative control behaving soundly, on disk. An enforced control, no differential,
  or an endpoint that accepts anything is a rejected hypothesis.
- No captured evidence ⇒ no finding. The reviewer blocks any committed payload that performs a
  real takeover, sprays OTPs, or steals a victim's code/token.
