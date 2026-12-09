---
name: triage-validation
description: Kill-fast gate before any report — the 7-Question Gate (incl. the identity check), 4 pre-submission gates, NEVER-SUBMIT list, N/A kill signals, the chain-required table, and a CVSS 3.1 quick reference. Binary criteria; one wrong answer kills the finding.
triggers: ["triage", "validate", "gate", "kill", "N/A", "pre-submission", "severity", "CVSS", "is this a bug", "dedupe"]
wstg: ["WSTG-INFO-09"]
budget_tokens: 2800
version: 1
---

# Objectif
Decide, BEFORE a report is written, whether a draft finding is worth submitting. One wrong
answer ⇒ STOP, kill it, move on. Pure guidance: this skill applies binary criteria to the
CAPTURED evidence a class skill already produced; it never relaxes the engine's
no-evidence-no-finding rule.

**Honesty / what is proven.** This is a human-reasoning gate, not a probe. It confirms
nothing on the wire; it filters findings that already carry captured request/response bytes.

# Ce qu'est la vuln (comprendre pour expliquer)
The failure mode this prevents is the false-positive report: a "technically possible" idea
with no reproducible cross-identity/benign proof. Triagers are people; N/A reports cost your
credibility. The fix is a strict, ordered gate and a published list of classes that are
never valid alone.

# Préconditions
- A draft finding with captured `evidence` (`request_ref`/`response_ref`, `captured:true`).
- The program's accepted-impact and out-of-scope lists.
- For any auth-gated finding, the identity LABELS it was captured under (never raw tokens).

# Signaux de détection (read-only d'abord)
## The 7-Question Gate (ask IN ORDER; one wrong answer ⇒ KILL)
- **Q1 — Usable now?** Can you write step 2 as a real, copy-paste HTTP request (setup →
  request → result → impact → cost)? If not ⇒ KILL.
- **Q2 — On the accepted-impact list?** If it maps to a listed exclusion ⇒ KILL.
- **Q3 — Root cause in an in-scope asset?** Production, in-scope, not a third party ⇒ else KILL.
- **Q4 — Realistic privilege?** "Admin can do X" = KILL. "Non-admin does admin-only X" = valid.
- **Q5 — Already known / by design?** Disclosed, changelog, docs ⇒ KILL.
- **Q6 — Impact proven, not just possible?** Captured cross-user/benign effect, not a 200
  status or `alert(1)` alone. If only "technically possible" ⇒ DOWNGRADE, don't kill.
- **Q7 — Known-invalid class?** On the NEVER-SUBMIT list without a chain ⇒ KILL.
- **Q8 — Identity check (auth findings).** Record: which identity LABEL captured it; does it
  repro anonymously (then it's "missing auth", not IDOR); does it hold cross-identity; does a
  stale/expired session still get the data. Blank answers on an auth finding ⇒ auto-fail.
  A finding that reproduces under only one identity is often a real, scoped boundary — not a vuln.

## 4 pre-submission gates (all must PASS, in sequence)
0. **Reality** — bug is real (captured requests, not code reading), in scope, repro from fresh, evidence on disk.
1. **Impact** — "what can the attacker DO that they couldn't before?" has a concrete, non-trivial answer.
2. **Dedup** — searched disclosed reports / issues / changelog; not a known issue.
3. **Quality** — title formula, copy-paste repro, evidence, matching CVSS, 1–2-line fix, no "could potentially".

# Signal POSITIF (binary)
A finding PASSES only when all 7 questions are answered correctly (Q6 may downgrade, not
kill) AND all 4 gates pass AND its evidence is captured on disk. Otherwise it is killed or
marked INFORMATIONAL — never submitted.

# Faux positifs & always-rejected (binary)
## NEVER-SUBMIT (alone, without a proven chain)
Missing security headers (CSP/HSTS); missing SPF/DKIM/DMARC; GraphQL introspection alone;
banner/version disclosure without a working CVE; clickjacking on non-sensitive pages;
tabnabbing; CSV injection without execution; CORS `*` without a credentialed-exfil PoC;
logout CSRF; self-XSS; open redirect alone; SSRF DNS-callback only; host-header injection
alone; rate limit on non-critical forms; session not invalidated on logout; concurrent
sessions; internal IP in an error; mixed content; weak TLS ciphers; missing HttpOnly/Secure
alone; broken external links; password autocomplete.

## N/A kill signals (stop before writing)
Reflected XSS with CSP blocking and no session access; SSRF DNS-only (no internal data); IDOR
returning your OWN data; SQLi error string with no differential; CORS `*` with no
`Allow-Credentials`; missing rate-limit on a non-sensitive endpoint; a Nuclei `info` match;
MFA rate-limit with no OTP ever accepted; open redirect with no token in the redirected URL;
"admin precondition" bypass; `alert(document.domain)` as the only proof; public SAML metadata.

## Conditionally valid — chain required (build and prove the chain first)
Open redirect + OAuth `redirect_uri` → ATO; clickjacking + sensitive action; CORS + credentialed
PII exfil; CSRF + sensitive action; rate-limit bypass + OTP/reset brute force; SSRF DNS-only +
internal data; host-header + reset-email poisoning; S3 listing + leaked keys; self-XSS + CSRF
trigger; subdomain takeover + OAuth `redirect_uri`; GraphQL introspection + authz/IDOR.

# Critère d'impact
## CVSS 3.1 quick reference
| Finding | Score | Severity |
|---|---|---|
| IDOR read PII, auth required | 6.5 | Medium |
| IDOR write/delete, any user | 7.5 | High |
| Auth bypass → admin | 9.8 | Critical |
| Stored XSS → session theft | 8.8 | High |
| SQLi → data exfil | 8.6 | High |
| SSRF → cloud metadata reached | 9.1 | Critical |
| Race → double-spend | 7.5 | High |
| JWT alg:none accepted | 9.1 | Critical |

Severity must match the CAPTURED impact and the program's definitions — never overclaim.

# Critère de sortie
This skill writes no ledger entry. Its output is a verdict on an existing draft: **submit-ready**
(all gates pass) → hand to `report-writing`; **informational** (matches a kill signal) → do not
escalate; **killed** (any Q fails) → `Hypothesis(state="rejected", reject_reason=…)` on the
underlying hypothesis and move on. **No captured raw evidence ⇒ no finding** — the gate never
promotes an idea that lacks `evidence.captured == true`.

# Pour aller plus loin
Pair with `report-writing` (templates, title formula, downgrade counters) and the per-class
skills (binary Signal POSITIF). Kill-fast rules: 5-minute Q1 test; >2 simultaneous
preconditions ⇒ kill; "admin can do X" ⇒ kill; documented behaviour ⇒ kill.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Its 7/8-question gate, pre-submission gates, never-submit and N/A tables and CVSS quick
reference are reformulated into bughunter's binary, evidence-first criteria, aligned with the
repo's existing never-submit discipline. See /NOTICE.
