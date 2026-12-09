---
name: security-arsenal
description: Cross-class reference of benign bypass patterns, gf-style triage patterns and wordlist pointers, routing to each class's payloads.md. Guidance only; includes a HARD prohibitions section. No armed payloads live here.
triggers: ["arsenal", "bypass", "wordlist", "gf patterns", "payloads", "encoding", "filter bypass", "cheatsheet"]
wstg: ["WSTG-INFO-09"]
budget_tokens: 2400
version: 1
---

# Objectif
Be the cross-class index of BENIGN bypass patterns, triage patterns and wordlist pointers, so
a hunter knows which lever to try for a given class — then route to that class's `payloads.md`
for the detail. Pure guidance: no tool, no armed payload, no scope/execution logic here.

**Honesty / what is proven.** This file proves nothing. Every confirmation happens in a
`vuln/<class>` skill, with a captured benign signal on disk. The patterns below are how to get
a BENIGN marker past a filter — never how to weaponise it.

# Ce qu'est la vuln (comprendre pour expliquer)
Filters, WAFs and allowlists are defences that are often incomplete. A hunter proves the gap
with the SMALLEST benign marker that survives the filter — never with a data-stealing or
destructive payload. The arsenal is organised so the proof stays inert.

# Préconditions
- A specific class hypothesis and its `vuln/<class>/payloads.md` (the authoritative detail).
- A loaded scope; the guard in code gates every outbound request regardless of any pattern here.

# Signaux de détection (read-only d'abord)
## Triage patterns (route a URL/param to a class)
| Pattern in a URL/param | Candidate class |
|---|---|
| `id`, `user`, `order`, `/{id}` | idor, broken-access-control |
| `url`, `next`, `redirect`, `dest`, `callback` | open-redirect, ssrf |
| `q`, `search`, `filter`, `sort`, `query` | sqli, nosqli |
| `file`, `path`, `template`, `include`, `page` | path-traversal, ssti, deserialization |
| `upload`, `avatar`, `attachment`, `import` | file-upload, ssrf, xxe |
| `/graphql`, `/gql` | graphql |
| `Host`, `X-Forwarded-*`, cache headers | host-header, cache-poisoning, crlf |
| `/oauth`, `/saml`, `/login`, `/reset`, JWT cookie | auth-sso, jwt |

## Benign bypass levers (detail lives in each payloads.md)
- **Encoding:** URL / double-URL / unicode of metacharacters so a request-layer filter misses
  the decoded bytes (xss, sqli, crlf, path-traversal).
- **Case / keyword variation:** mixed case or inline comments against case-blind blacklists.
- **IP notation:** decimal/octal/hex, `0.0.0.0`, IPv6/`[::]`, IPv4-mapped (ssrf) — reachability
  only, never the secret.
- **Same-origin tricks:** `//host`, `/\/host`, `@host`, allowlisted-prefix (open-redirect, cors).
- **Multipart/type tricks:** double extension, Content-Type spoof, magic-byte prefix, inert
  SVG/HTML marker (file-upload).
- **Wordlist pointers:** well-known content/param/subdomain lists feed the DETERMINISTIC recon
  engine — this skill points at them; it does not ship or run them.

# Signal POSITIF (binary)
No finding here. A lever "works" only when the owning class skill captures its benign Signal
POSITIF on disk (un-escaped marker, reproducible differential, OOB callback, etc.). The lever
alone is never proof.

# Faux positifs & always-rejected (binary)
- **A bypass with no captured class signal:** interesting, not a finding — route to the class.
- **Any armed variant:** a payload that steals data/cookies, exfiltrates, escalates for real,
  or is destructive is REJECTED and never committed; the reviewer blocks it.
- **A pattern used to widen scope:** irrelevant — scope is the guard's in code, not a pattern.

# Critère d'impact
This skill carries no impact. It only shortens the path to a benign, captured, class-owned proof.

# Critère de sortie
No ledger write and no finding from this skill. Output: a routing decision to a `vuln/<class>`
skill + its `payloads.md`. **No captured raw evidence ⇒ no finding.**

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- No data-exfiltration payloads (UNION reads, schema dumps, file reads, credential theft).
- No destructive or irreversible actions (writes/deletes, stacked queries, live web shells).
- No cookie/session theft, no real redirect of victims, no gadget chains, no DoS payloads.
- No cloud-metadata/secret reads — SSRF proves reachability only.

# Pour aller plus loin
Each `vuln/<class>/payloads.md` is the authoritative, benign detail for its class. Pair with
`bb-methodology` (when to try what) and `web2-recon` (where the surface comes from).

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Its bypass tables, gf-style triage patterns and wordlist pointers are reformulated into
bughunter's benign-only, evidence-first index that routes to per-class payloads.md and keeps
scope/execution in the engine. See /NOTICE.
