---
name: report-writing
description: Turn a confirmed, redacted finding into a draft write-up — HackerOne / Bugcrowd / Intigriti templates, the title formula, severity/CVSS, impact-first prose. The tool never submits; the human submits.
triggers: ["report", "write-up", "hackerone", "bugcrowd", "intigriti", "template", "title", "submit", "disclosure", "PoC write-up"]
wstg: ["WSTG-INFO-09"]
budget_tokens: 2600
version: 1
---

# Objectif
Compile a CONFIRMED, redacted finding into a human-reviewable report draft. Pure guidance.
The report is a DRAFT FOR THE HUMAN ONLY — this tool never submits to any platform, issue
tracker or external service, and never exfiltrates evidence.

**Honesty / what is proven.** This skill writes prose from evidence already captured on disk.
It adds no new proof and must not upgrade a finding's severity beyond its captured impact.

# Ce qu'est la vuln (comprendre pour expliquer)
A weak report wastes a real bug: vague titles, theoretical language, no copy-paste repro. The
fix is impact-first prose grounded in the exact captured request/response, with severity that
matches the proof. The golden rule: **never** write "could potentially" / "may allow" — either
it does the thing (and you captured it) or you don't claim it.

# Préconditions
- A finding with `evidence.captured == true` and real `request_ref`/`response_ref`.
- It has passed `triage-validation` (all gates). Unconfirmed drafts are not reported.
- The relevant `vuln/<class>` skill's criteria and the AGENTS.md finding schema.

# Signaux de détection (read-only d'abord)
## Title formula
`[Bug Class] in [exact endpoint/feature] allows [attacker role] to [impact] [victim scope]`.
Specific and impact-first; never "IDOR vulnerability found".

## Report skeleton (platform-agnostic, ≤ ~600 words)
- **Summary** — one paragraph: endpoint, method, parameter, data/impact, required access.
- **Vulnerability details** — type, CVSS 3.1 vector + score, affected endpoint.
- **Steps to reproduce** — environment (two labelled test accounts), exact HTTP request(s),
  the response showing the effect. Reproducible by a triager from a fresh state.
- **Impact** — concrete and quantified (what data, how many users, what the attacker gains).
- **Recommended fix** — 1–2 sentences.
- **Supporting material** — reference the on-disk evidence; do not paste raw secret bytes.

## Platform notes
- **HackerOne** — Summary / Details / Steps / Impact / Fix / Materials; CVSS 3.1 standard.
- **Bugcrowd** — VRT category + priority (P1–P4); Expected vs Actual; severity justification.
- **Intigriti** — `[Bug Class]: [one-line impact]`; researcher-set severity; video valued.

# Signal POSITIF (binary)
A report is ready when: the title follows the formula; sentence 1 states the exact impact;
steps carry a copy-paste request and the response; two labelled accounts are used (not one
account testing itself); CVSS matches the described (captured) impact; the fix is 1–2 lines;
no "could potentially"; everything is redacted. Otherwise it is not ready.

# Faux positifs & always-rejected (binary)
- **Theoretical claim:** any "could/may/appears to" without captured proof ⇒ rewrite or drop.
- **Overclaimed severity:** CVSS above the captured impact ⇒ correct it down.
- **Leaked evidence:** raw tokens/cookies/session ids / other users' PII in the prose ⇒ redact
  and cite the evidence ref instead.
- **Submission attempt:** anything that would POST the report to a platform/tracker ⇒ refuse;
  the human submits. This tool never submits.

# Critère d'impact
Severity = the per-class skill's captured impact, matched to CVSS 3.1 and the program's
definitions. Use downgrade counters ("needs only a free account", "affects N users / PII",
"show me the duplicate report number") only when they are TRUE of the captured evidence.

# Critère de sortie
This skill writes a local report DRAFT, not a ledger finding and not a submission. It leaves a
complete, redacted finding folder on disk (report draft, repro, references, evidence refs) for
the human to review and decide on. **No captured raw evidence ⇒ no report** — there is nothing
to write up without `evidence.captured == true`.

# Pour aller plus loin
Pair with `triage-validation` (run its gate first) and the `vuln/<class>` skill for the
class-correct impact and CWE/WSTG ids. Keep prose human, short, and impact-first.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Its platform templates, title/impact formulas, CVSS quick scoring and downgrade counters are
reformulated into bughunter's evidence-first, redact-always, never-submit-from-the-tool
discipline. See /NOTICE.
