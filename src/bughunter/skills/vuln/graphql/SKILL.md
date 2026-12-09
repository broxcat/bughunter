---
name: graphql
description: Test a GraphQL endpoint for an authorization differential, node() IDOR, or a BOUNDED query-cost signal. Confirm only with captured cross-identity or bounded evidence — introspection ALONE is never a finding.
triggers: ["graphql", "gql", "introspection", "node query", "node(id:)", "field authz", "query cost", "aliased batching", "resolver", "schema", "api authorization", "WSTG-APIT-01", "CWE-285"]
wstg: ["WSTG-APIT-01"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether a GraphQL endpoint enforces authorization at the field/mutation level, exposes
object-level IDOR via `node()`, or lacks query-cost limits (GraphQL authorization & cost
weaknesses — WSTG-APIT-01, CWE-285). Produce a confirmed hypothesis + finding ONLY when one of
these is captured as raw evidence: a field/mutation AUTHZ differential (a field returns data
under the WRONG identity), an IDOR via `node(id:)`, or a BOUNDED query-cost signal.
Introspection being enabled is NOT, by itself, a finding.

**Honesty / what is proven.** bughunter proves a specific authorization or cost differential
on the captured responses, NOT the full data a resolver could expose — the cross-identity
proof is minimal (presence/absence of one field), never a bulk extraction.

# Ce qu'est la vuln (comprendre pour expliquer)
GraphQL exposes a typed graph behind a single endpoint; resolvers run per field. The common
bugs: (1) **field-level authz** — a resolver returns data without checking the caller's
rights, so a field leaks to the wrong identity even when the parent query looks scoped;
(2) **`node()` IDOR** — the global `node(id:)` interface (or any id-taking field) fetches an
object by opaque id without an ownership check, the object-level sibling of `idor`;
(3) **query cost** — nested/aliased queries multiply resolver work with no depth/complexity
limit, enabling denial of service. The defence is authorization enforced in every resolver
(not just at the gateway), ownership checks on id lookups, and depth/complexity/rate limits.
Introspection merely reveals the schema — useful for mapping, not itself a vulnerability.

# Préconditions
- A GraphQL endpoint from the ledger, `"graphql"` NOT in its `tested_for`, reachable
  read-only.
- For authz/IDOR: two identities as LABELS (`A`, `B`), each owning a known object/field. Pass
  labels, never raw tokens.
- A BENIGN way to issue a query/mutation and to bound any cost probe (a small, fixed alias
  count) — no unbounded or expensive query.

# Signaux de détection (read-only d'abord)
1. `recon_probe{base}` to locate the GraphQL endpoint and `http_probe{url}` to confirm it
   responds. A read-only introspection query maps the schema — record it as context ONLY; it
   is NOT a finding on its own.
2. There is no dedicated probe for this class. The confirmation is ONE benign manual query captured to disk,
   for whichever signal applies:
   - **field authz:** request a field as identity A that belongs to B, and compare to the same
     field fetched legitimately as B (the control);
   - **`node()` IDOR:** `node(id: <B's id>)` as A, control `node(id: <B's id>)` as B;
   - **bounded cost:** a small, FIXED number of aliases and measure the response-time / work
     differential against a single-alias baseline — strictly bounded.
3. Capture the raw request/response bytes of the wrong-identity attempt (or bounded-cost pair)
   AND the control.

# Signal POSITIF (binary)
ALL must hold, from captured evidence (for the signal under test):
- **authz differential:** the field/mutation returns B's data when requested as A, equal to
  the legitimate-as-B control (so A obtained data it must not see); OR **`node()` IDOR:**
  `node(id:B)` as A returns B's object, equal to the as-B control; OR **bounded cost:** a
  FIXED small alias multiplier produces a reproducible, bounded cost/latency differential over
  the single-alias baseline (never an unbounded run), AND
- the control direction confirms the data/behaviour is real and normally scoped (the as-B
  request legitimately returns it), AND
- the proof is MINIMAL (one field / one object / a bounded alias count — no bulk extraction),
  AND
- the raw request/response of the attempt AND the control were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Introspection only:** introspection is enabled but no authz differential, no `node()`
  IDOR, and no bounded-cost signal was captured — schema disclosure alone is NOT a finding.
- **Public field:** the field/object is legitimately visible to both identities (public data)
  — no authorization boundary.
- **No differential:** the wrong-identity request returns null/error/own-data, not B's data.
- **Unbounded cost claimed without measure:** a cost "finding" with no bounded, reproducible
  differential captured.
- **Always-rejected test:** running an UNBOUNDED or deliberately expensive query to cause DoS,
  or extracting another user's data beyond the minimal cross-identity proof, is NEVER a valid
  bughunter confirmation — such an attempt is discarded, not reported.

# Critère d'impact
Severity MEDIUM→HIGH: a field-level authz or `node()` IDOR differential exposes other users'
data (raise toward HIGH with the sensitivity of the field); a bounded cost signal indicates a
missing complexity limit (availability risk). Impact is assessed by a human from the captured,
minimal evidence — never by bulk extraction or an actual DoS.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="graphql", wstg=["WSTG-APIT-01"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-285"], wstg:["WSTG-APIT-01"], severity:"MEDIUM"|"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator
   can replay from the steps alone (endpoint, the signal type, identity labels A/B, the exact
   minimal query/mutation or bounded alias count, the expected cross-identity data or bounded
   differential, and the control).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and
STOP. **No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from introspection alone
or from an unmeasured cost claim.

# Pour aller plus loin
On demand, load `vuln/graphql/payloads.md` for the introspection query (read-only, and NOT a
finding), the `node(id:)` IDOR concept, aliased batching for BOUNDED cost, and the field-level
authz differential. Conceptual and BENIGN only — the confirmation stays a minimal
cross-identity differential or a strictly bounded cost signal.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone, github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors"). Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP WSTG-APIT-01. See /NOTICE.
