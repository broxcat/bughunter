# Path traversal — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that a path parameter escapes its
intended root* — not a secret-file reader, not an LFI→RCE kit. One deliberate, authorized, benign
request per variant, always with captured evidence. The confirmation is ALWAYS an authorized benign
MARKER file resolved from outside the root (or a reproducible in-root-vs-escaped differential),
NEVER the contents of `/etc/passwd`, an app secret, or any sensitive file.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No reading `/etc/passwd` or app secrets:** never point the traversal at a system or
  configuration/secret file.
- **No log-poisoning → RCE:** never write to a log/upload path and then include it to execute code.
- **No PHP-wrapper / LFI RCE:** never use `php://`, `data://`, `expect://` or similar wrappers to
  turn inclusion into code execution.

## Traversal encoding / bypass variants (simplest → most evasive)
| Variant | Form | Idea |
|---|---|---|
| Plain | `../../<benign-marker>` | canonical dot-dot-slash |
| URL-encoded slash | `..%2f..%2f<benign-marker>` | `%2f` defeats a literal `../` filter |
| Double-encoded | `..%252f..%252f<benign-marker>` | `%25`→`%` survives one decode pass |
| Stripped-sequence bypass | `....//....//<benign-marker>` | a naive single `../`-strip leaves `../` behind |
| Absolute path | `/<authorized-benign-path>` | the handler honours an absolute path, no `..` needed |
| Legacy null byte (concept) | `../../<benign-marker>%00.ext` | old runtimes truncate an appended extension |
| Zip-slip (archive upload) | an archive entry named `../../<benign-marker>` | extraction writes/reads outside the target dir |

Cycle in-root-baseline-first → escaped, simplest → most evasive; the first that serves the benign
marker or yields a reproducible differential wins.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the benign captured signal — an authorized out-of-root marker file, or a
  reproducible in-root-vs-escaped differential — on disk; escaping the root is the ceiling, no
  secret is read.
- No captured evidence ⇒ no finding. Benign only — the reviewer blocks any secret/system-file read,
  log-poisoning→RCE, or wrapper RCE committed to the repo.
