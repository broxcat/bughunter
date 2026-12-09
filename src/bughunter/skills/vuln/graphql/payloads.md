# GraphQL — benign authz / IDOR / bounded-cost probes (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation of a GraphQL authorization
differential, a `node()` IDOR, or a BOUNDED cost signal* — not an armed kit, not a scraper,
not a DoS tool. One deliberate, authorized, benign query per check, always with captured
evidence and a control. The confirmation is ALWAYS a minimal cross-identity differential or a
strictly bounded cost measurement, NEVER a bulk data extraction or an unbounded/expensive
query. Introspection being enabled is NEVER itself a finding.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No unbounded/expensive query:** never run a deeply nested or large-alias query to DoS the
  server. Any cost probe uses a small FIXED alias count.
- **No bulk extraction:** never pull another user's data beyond the single field/object needed
  for the minimal cross-identity proof.

## Introspection (read-only — and NOT a finding)
`query { __schema { types { name fields { name } } } }` maps the schema. Use it ONLY to pick
the field/object to test. Schema disclosure alone is context, not a vulnerability — record it
and move to an authz/IDOR/cost check.

## Benign checks
| Check | Benign query (minimal) | Control | Positive signal (binary) |
|---|---|---|---|
| Field-level authz | Request B's field as identity A | Same field fetched as B | A receives B's data, equal to the control |
| `node(id:)` IDOR | `node(id: <B's id>){…}` as A | `node(id: <B's id>){…}` as B | A receives B's object, equal to the control |
| Bounded cost | A small FIXED alias count (`a:f b:f c:f`) | Single-alias baseline | Reproducible, bounded cost/latency differential |

## Why bounded matters
A cost signal is only ever a BOUNDED, reproducible differential over a single-alias baseline —
enough to show a missing complexity limit, never enough to degrade the service. If you cannot
measure it within a small fixed bound, it is not a finding.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the BENIGN captured differential — a minimal cross-identity data leak
  (field/`node()`) or a strictly bounded cost measurement — on disk, with a control. A public
  field, introspection alone, no differential, or an unmeasured cost claim is a rejected
  hypothesis.
- No captured evidence ⇒ no finding. The reviewer blocks any committed payload that runs an
  unbounded/expensive query or extracts data beyond the minimal proof.
