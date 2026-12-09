# SSTI — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that the template engine evaluates
your input* — not a sandbox-escape kit, not an RCE gadget list. One deliberate, authorized, benign
request per variant, always with captured evidence. The confirmation is ALWAYS a small arithmetic
product COMPUTED by the server, NEVER object-graph traversal, code execution, or a file read.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No object/class traversal:** never emit `__class__`, `__mro__`, `__subclasses__`, `__globals__`,
  `config`, `request`, or any gadget that walks the object graph.
- **No RCE payloads:** never emit `os.system`, `subprocess`, `Runtime.exec`, `popen`, or any
  code-execution construct.
- **No file reads:** never read local files through the engine.

## Benign arithmetic marker
Wrap a UNIQUE nonce around a small product unlikely to occur by chance, e.g. `bhssti<nonce>{{7*41}}`
→ a positive is `bhssti<nonce>287` with the literal `{{7*41}}` absent. Use a product (not a sum) so
the result is distinctive; keep the operands tiny.

## Per-engine delimiters (pick the one the suspected engine evaluates)
| Engine | Delimiter | Benign marker |
|---|---|---|
| Jinja2 (Python) | `{{ … }}` | `{{7*41}}` → `287` |
| Twig (PHP) | `{{ … }}` | `{{7*41}}` → `287` |
| Freemarker (Java) | `${ … }` / `#{ … }` | `${7*41}` → `287` |
| Velocity (Java) | `#set($x=7*41)$x` | `#set` then reference → `287` |
| Smarty (PHP) | `{ … }` | `{7*41}` → `287` |
| ERB (Ruby) | `<%= … %>` | `<%= 7*41 %>` → `287` |
| Thymeleaf (Java) | `${ … }` | `${7*41}` → `287` |

Cycle delimiters simplest → engine-specific; the first that returns the computed product (literal
expression absent, result absent from baseline) wins.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the benign computed arithmetic — captured on disk — with the literal expression
  absent; evaluation is the ceiling, no sandbox escape is attempted.
- No captured evidence ⇒ no finding. Benign only — the reviewer blocks any class/`config`
  traversal, RCE gadget, or file read committed to the repo.
