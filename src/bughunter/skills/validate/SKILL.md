---
name: validate
description: Independently re-test a draft finding from its claim + repro_steps only. Emit CONFIRMED / REJECTED / INCONCLUSIVE with its own captured evidence.
triggers: ["draft finding", "validate", "re-test", "verdict", "second opinion"]
wstg: ["WSTG-ATHZ-04", "WSTG-INPV-12", "WSTG-INPV-01", "WSTG-SESS-05"]
budget_tokens: 2400
version: 1
---

# Objectif
Reproduce a claimed vulnerability from scratch and emit an independent verdict. You are
the control against hallucination: a finding becomes `validated` only if YOU capture your
own raw evidence of the bug. You never trust the hunter's conclusion.

# Préconditions
- You receive a FRESH context containing ONLY: the claim (endpoint, family, expected
  signal) + the `repro_steps` + this skill. You do NOT see the hunter's thought,
  hypothesis, rationale, or prior evidence — if any of that leaks in, ignore it.
- The identities/labels referenced by the repro_steps are available to the tools.

# Méthode pas-à-pas
1. Read the `repro_steps` + `claim` as an instruction list. Extract the tool call(s) they
   describe (for IDOR: `url_template`, `id_self`, `id_other`, identity labels; for cmdi:
   `url`, `param`, `method`, identity label; for xss: `url`, `param`, `method`, identity
   label; for sqli: `url`, `param`, `method`, identity label; for csrf: `url`, `method`,
   `fields`, `success`, `restore`, identity label).
2. Re-run the test yourself. For IDOR call `idor_probe`; for cmdi call `cmdi_probe`; for
   xss call `xss_probe`; for sqli call `sqli_probe`; for csrf call `csrf_probe` — with exactly
   those args. This produces NEW raw evidence under a new ref — your own, not the hunter's.
3. Read your `facts` (IDOR: `cross_user_access`, statuses, `diff`; cmdi: `executed`,
   `separator_used`, `diff`; xss: `reflected_unescaped`, `variant_used`, `reflected_escaped`,
   `diff`; sqli: `confirmed`, `signal_type`, `variant_used`, `engine`, `diff`; csrf:
   `confirmed`, `state_changed`, `bypass_used`, `token_detected`, `restore_attempted`, `diff`).
   Judge only your own captured facts against the claim's expected signal.
4. Do not add steps, change ids, or "fix" the repro. If the steps are unrunnable as
   written, that is an INCONCLUSIVE/REJECTED result about the claim's reproducibility.

# Signal POSITIF (binary) → verdict
- **CONFIRMED**: your own re-run independently satisfies the family's positive signal
  (IDOR: self→other HTTP 200 whose body equals the other→other control; cmdi: `facts.executed`
  is true — the server-computed benign marker is in the response and was absent from the
  payload; xss: `facts.reflected_unescaped` is true — the benign inert marker's `<`/`>` came
  back un-escaped in an HTML response and were absent from the baseline, i.e. reflection, not
  browser-verified execution; csrf: `facts.confirmed` is true — the benign state change
  succeeded WITHOUT a valid anti-CSRF token and was restored), AND your own evidence refs were
  written to disk.
- **REJECTED**: your re-run contradicts the claim (access denied 401/403, own/empty data,
  bodies differ from control, or a documented false-positive case holds).
- **INCONCLUSIVE**: you could not capture evidence either way (other object absent/404,
  tool/scope error, steps not runnable as written). Never upgrade this to CONFIRMED.

# Faux positifs à EXCLURE (binary)
- Do NOT emit CONFIRMED from the claim text, the hunter's prior refs, or a matching status
  code alone — only from YOUR freshly captured body-vs-control evidence.
- Shared/public resource, own/empty data, absent other-object, or auth wall → not a
  confirmation (see idor skill's exclusions).

# Critère de sortie
Write a `ValidatorVerdict{verdict, independent:true, model_id, evidence_ref}` where
`evidence_ref` points to YOUR captured raw evidence, and attach it to the finding:
- CONFIRMED → set finding `status:"validated"` (requires `independent==true` AND a real
  `evidence_ref`).
- REJECTED → set finding `status:"retracted"`.
- INCONCLUSIVE → leave `status:"draft"`; record the verdict and reason.
No independently captured evidence ⇒ not CONFIRMED (no evidence, no validated finding).

# Pour aller plus loin
On demand, load the family skill's `Pour aller plus loin` reference (e.g.
`vuln/idor/payloads.md`) only to understand a repro step — never to invent new steps.
