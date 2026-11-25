# IDOR — id-manipulation patterns (reference, loaded on demand)

Methodology only. These are *where to look* and *how to choose the `id_other`* you pass
to `idor_probe` — not an armed kit, not a scanner, not a list to blast. One deliberate,
authorized cross-user request per test, always with captured evidence.

## Pick a real second identity
IDOR is proven by B's own data leaking to A. Always obtain `id_other` as an object that
genuinely belongs to identity B (create/observe it as B). Guessing an id that belongs to
nobody yields a 404 control and an inconclusive test, not a finding.

## Pattern 1 — Sequential / numeric ids
Many apps expose incrementing integers (`/orders/1001`). If A owns `1001`, B's object is
often an adjacent value. Use B's actual id as `id_other`; neighbours are only a lead for
choosing which real B-object to request. Confirm via the other→other control.

## Pattern 2 — UUID / opaque-id swap
Opaque ids (UUID, hash, slug) are not secret — they leak in B's own responses, emails,
URLs. Treat an id obtained from B's legitimate session as the canonical `id_other`.
"Unguessable" is not "authorized": if the server returns B's object to A, it is still IDOR.

## Pattern 3 — Parameter pollution / id location
The id may travel in path, query, body, or header, and the server may trust a different
one than it displays. Conceptually: the same object-id can be moved between locations
(`?id=`, `{id}` path segment, JSON field) to find the one the authz check forgets. Map
each location back to a single `url_template` with `{id}` for `idor_probe`.

## Pattern 4 — Nested / relational ids
Resources scoped under a parent (`/users/{uid}/cart/{cid}`) may check only the leaf id,
or only the parent. Vary the id that identifies ownership (usually the parent / account
id) while keeping the child consistent, so the cross-user attempt targets the real authz
boundary.

## Pattern 5 — Method / representation variation
A read may be blocked on `GET` but exposed via an export/alternate representation
(`.json`, `/print`, `/download`) of the same object. Record each as its own endpoint and
test independently; the ownership id is unchanged.

## Always
- Pass identity **labels**, never tokens/cookies.
- Require the other→other **control** to return B's object, else the test is inconclusive.
- A positive is HTTP 200 whose body equals the control, captured on disk. Everything else
  is a rejected hypothesis. No captured evidence ⇒ no finding.
