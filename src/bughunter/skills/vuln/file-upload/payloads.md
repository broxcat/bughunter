# File-upload — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. This is *how to get a BENIGN confirmation that an INERT marker crosses a
type filter and lands served* — not a shell-dropping kit. One deliberate, authorized upload
per variant, always with captured evidence, always deleted after. The confirmation is ALWAYS
an inert nonced marker that bypasses the filter and is then removed, NEVER a web shell, an
executable, or any live script that runs against others.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No web shell or executable payload** — never upload anything that executes server-side.
- **No live SVG/HTML with running script** — no `<script>`/event handler that runs against
  other users; the marker is inert (a static nonce string only).
- **Always delete/restore** — the uploaded marker is removed; a point without a `restore` is
  rejected before anything runs.
- **Own account only** — uploads are attributed to the disposable test account.

## Type-filter bypass table (concept; the file content stays an INERT nonced marker)
| Bypass | Shape (concept) | What it probes |
| --- | --- | --- |
| Double extension | `bhxNNNN.php.jpg` | handler keys off the last/first extension only |
| Content-Type spoof | disallowed body, header `Content-Type: image/jpeg` | type trusted from the header |
| Magic-byte prefix | real image magic bytes, then inert marker, disallowed extension | content-sniff fooled by a prefix |
| Inert SVG/HTML marker | static `.svg`/`.html` holding ONLY a nonce string, no script | served-content type accepted |
| Trailing-dot / null (concept) | `bhxNNNN.php.` / `bhxNNNN.php%00.jpg` | extension-parsing quirks (described, not armed) |

The marker's body is a unique nonce (`bhxNNNN`) and nothing executable — enough to prove it
crossed and is served, inert if it ever runs.

## The honest control (required)
Upload a genuinely disallowed file with its TRUE extension AND TRUE `Content-Type`, no trick.
A sound server rejects it. If the control is accepted, the endpoint takes anything — there is
no filter to bypass, so the bypass claim is void.

## Always
- Pass identity **labels**, never tokens/cookies.
- Mutation is OFF by default (`--enable-mutation` to arm) and the uploaded marker is ALWAYS
  deleted/restored after the test and the control.
- A positive is an inert marker that crosses the filter AND lands served, with a rejected
  honest control, captured on disk; no captured evidence ⇒ no finding.
- The reviewer blocks any armed or irreversible payload (web shell, executable, live script,
  an undeleted upload) committed to the repo.
