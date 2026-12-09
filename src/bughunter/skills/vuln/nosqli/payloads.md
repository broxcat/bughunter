# NoSQLi — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that a parameter is parsed as a NoSQL
query operator* — not an auth-bypass kit, not a data-extraction toolkit. One deliberate, authorized,
benign request per variant, always with captured evidence. The confirmation is ALWAYS a reproducible
operator-vs-literal behavioural differential on a DATA endpoint, NEVER a login bypass, `$where`
execution, or extracted data.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No auth bypass on login forms:** never submit an operator (e.g. `{"$ne":null}` on a password
  field) to authenticate as a user.
- **No `$where` / `mapReduce` JavaScript:** never emit server-side JS execution operators.
- **No blind extraction loops:** never iterate `$regex`/comparison operators to read out field
  values character by character.

## Operator payload forms (benign, bounded)
JSON-bodied parameter:
| Payload | Compared to | Idea |
|---|---|---|
| `{"$ne":null}` | a literal value | "not equal to null" selects differently from an equality |
| `{"$gt":""}` | a literal value | "greater than empty string" matches where equality would not |
| `{"$regex":"^a"}` (bounded) | a literal value | an anchored, bounded pattern — never an open/extracting loop |

Query-string (bracketed) parameter:
| Payload | Idea |
|---|---|
| `param[$ne]=` | the `[$ne]` bracket injects the operator via form encoding |
| `param[$gt]=` | comparison operator via brackets |

Keep `$regex` **bounded** (a fixed anchor like `^a`, never a per-character oracle). Cycle
simplest → evasive; the first that yields a reproducible differential versus the literal baselines
wins.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the benign reproducible operator-vs-literal differential on a data endpoint —
  captured on disk; injectability is the ceiling, no auth is bypassed and no data is extracted.
- No captured evidence ⇒ no finding. Benign only — the reviewer blocks any login bypass, `$where`
  JS, or extraction loop committed to the repo.
