---
name: bb-methodology
description: Session orchestrator — the non-linear 5-phase hunting flow, attacker mindset, session discipline, tool routing and the 20-minute rotation clock. Pure guidance; scope and execution stay in the engine.
triggers: ["methodology", "where do I start", "what next", "lost", "session start", "hunting flow", "rotation", "mindset", "plan the hunt"]
wstg: ["WSTG-INFO-09"]
budget_tokens: 2600
version: 1
---

# Objectif
Orient a hunting session: decide WHAT to work on and WHEN to move on. This skill is pure
METHODOLOGY (data/guidance). It decides nothing about scope or execution — scope is
enforced in code (`security/scope_guard.py`) and every request goes through a tool. Use it
at the start of a session, when switching targets, or when stuck ("what next?").

**Honesty / what is proven.** This skill produces no evidence and no finding. It routes you
to the deterministic engine (recon), the read-only probes (`http_probe`, `recon_probe`) and
the per-class skills, which are where captured evidence and confirmed findings come from.

# Ce qu'est la vuln (comprendre pour expliquer)
Not a vuln class — the frame around them. Hunting is not "find a bug" but "prove an attack
scenario". You pick an attacker goal, choose one or two classes, and drive deliberate,
in-scope, benign experiments until one is confirmed with captured evidence or killed fast.
The defence a program wants from you is a reproducible, evidence-backed report — so the
whole method bends toward binary, captured proof, never intuition.

# Préconditions
- A loaded scope for the active target (`state/<target>/scope.json`); the server refuses to
  start without it. Membership is decided by the guard in code, not here.
- An endpoints ledger (`endpoints.jsonl`) — run the engine's deterministic `recon` first if
  it is empty. This skill reads surface; it never invents endpoints.
- Identity LABELS (e.g. `A`, `B`) for any auth-gated hunting; never a raw token/cookie.

# Signaux de détection (read-only d'abord)
The 5-phase flow is **non-linear** — go back a phase whenever you get stuck:
1. **Recon** — the engine's deterministic recon enumerates the surface (no LLM, no payload).
2. **Map** — understand the app: auth model, roles, state-changing flows, object-id params,
   version/sibling routes. Use `http_probe` for safe read-only facts.
3. **Find** — pick a class and route to its skill (below). Error/diff-based read-only signals
   first; a mutating or gated probe only when the class skill requires it.
4. **Prove** — confirm with CAPTURED benign evidence on disk; apply the class skill's binary
   Signal POSITIF; chain only when it raises real, provable impact.
5. **Report** — hand confirmed, redacted findings to `report-writing`; the human submits.

Session discipline (before any tool): **Define** the target/goal (C / I / A / ATO), **Select**
1–2 classes, **Execute** only those. One attacker goal per session.

# Signal POSITIF (binary)
This skill has no positive/finding of its own. A session is "on track" when, at each step,
the next action is a single deliberate in-scope experiment routed to a named skill/tool —
not wandering. The only findings come from the class skills, with captured evidence.

# Faux positifs & always-rejected (binary)
- **Scanner noise / "just looking around":** no defined goal ⇒ stop and Define first.
- **Rabbit hole:** 45 min on one parameter ⇒ rotate. No methodology output is ever a finding.
- **Reasoning as proof:** a plausible idea with no captured request/response is a hypothesis,
  never a finding — route it to the class skill to confirm or kill.

# Critère d'impact
Impact is owned by the class skill and `triage-validation`. This skill only reminds you to
chase the highest provable impact for your chosen goal and to chain low-severity signals only
when the chain itself is benignly provable.

# Critère de sortie
No ledger write and no finding come from this skill. Its "output" is a routing decision:
hand off to one of —
- `recon` / `surface` → map and prioritise the ledger.
- `web2-recon` → passive→active surface methodology (routes to the deterministic engine).
- a `vuln/<class>` skill (idor, xss, sqli, csrf, cmdi, ssrf, ssti, …) → confirm one class.
- `triage-validation` → gate a draft before writing.
- `report-writing` → compile a confirmed, redacted draft.

**20-minute rotation clock:** every 20 minutes ask "am I making progress?" — if no, rotate
endpoint → class → target. No captured evidence ⇒ no finding, always.

# Pour aller plus loin
Pair with `security-arsenal` for benign bypass patterns and `triage-validation` for the
kill-fast gate. Keep every suggestion turning into exactly one reproducible, in-scope,
benign request.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Its 5-phase non-linear flow, attacker-mindset framing and rotation clock are reformulated
into bughunter's binary, evidence-first, benign-only discipline with scope and execution kept
in the engine, not in this file. See /NOTICE.
