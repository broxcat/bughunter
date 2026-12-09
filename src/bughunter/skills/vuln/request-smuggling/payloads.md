# Request-smuggling — benign detection probes & concept variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN, DETECTION-ONLY confirmation that two hops
disagree about request framing* — not a smuggling kit. One deliberate, authorized, bounded,
self-contained request per variant, always with captured evidence. The confirmation is ALWAYS a
reproducible, self-contained desync TIMING/differential signal on a connection you own, NEVER a
smuggled victim request, a poisoned queue, or another user's captured traffic.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **NEVER smuggle a victim request** or prepend bytes to another connection's request.
- **NEVER poison a shared queue/socket** or any state other connections see.
- **NEVER capture another user's request.** Stop at the reproducible self-contained signal.

## CL.TE vs TE.CL (concept)
| Shape | Front-end uses | Back-end uses | Desync idea |
| --- | --- | --- | --- |
| CL.TE | `Content-Length` | `Transfer-Encoding: chunked` | FE reads CL bytes; BE waits on a chunk terminator |
| TE.CL | `Transfer-Encoding: chunked` | `Content-Length` | FE reads chunked; BE stops at CL bytes |

## The benign timing-probe idea (concept)
Craft ONE self-contained request whose framing is ambiguous so that, IF the back-end desyncs, it
blocks waiting for bytes that never come — producing a BOUNDED delay — while a well-formed
CONTROL returns immediately. The delay (reproducible, past a small threshold, control fast) is
the whole signal. No second request, no victim, no shared state.

## Transfer-Encoding obfuscations (CONCEPTS only — not emitted armed)
| Obfuscation | Form | What it probes |
| --- | --- | --- |
| Space before colon | `Transfer-Encoding : chunked` | a parser trimming/!trimming the header name |
| Tab / whitespace | `Transfer-Encoding:\tchunked` | lenient header-value parsing |
| Double TE | two `Transfer-Encoding` headers | which hop honours which |
| Mixed value | `Transfer-Encoding: chunked, identity` | a hop ignoring a secondary token |

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is a BOUNDED, REPRODUCIBLE, SELF-CONTAINED desync timing/differential signal
  (ambiguous slow, control fast), captured on disk. A uniformly slow host, a rejected ambiguous
  request, or HTTP/2 end-to-end is a rejected hypothesis.
- No captured evidence ⇒ no finding. Detection-only, benign probes — the reviewer blocks any
  committed payload that smuggles, poisons a queue, or captures another user's request.
