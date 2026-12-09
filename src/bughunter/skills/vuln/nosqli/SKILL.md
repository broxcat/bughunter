---
name: nosqli
description: Test one data-endpoint parameter for NoSQL injection. Confirm only with a captured, reproducible operator-vs-literal differential (e.g. {"$ne":null} behaves unlike a literal) — never an auth bypass, $where JS, or data extraction.
triggers: ["nosqli", "nosql injection", "mongodb", "mongo", "operator injection", "$ne", "$gt", "$regex", "json injection", "WSTG-INPV-05", "CWE-943"]
wstg: ["WSTG-INPV-05"]
budget_tokens: 2600
version: 1
---

# Objectif
Decide whether one parameter on a DATA endpoint is interpreted as a NoSQL query OPERATOR rather
than a literal value — NoSQL injection (WSTG-INPV-05, CWE-943). Produce a confirmed hypothesis +
finding ONLY when a BENIGN, reproducible differential is captured as raw evidence: an operator
payload (e.g. `{"$ne":null}`) behaves differently from a literal value, reproducibly. Never bypass
a login, run `$where` JavaScript, or extract data.

**Honesty / what is proven.** bughunter proves the input *reaches the query as an operator*
(injectability) via a reproducible operator-vs-literal differential. It does NOT prove — and must
never attempt — authentication bypass or data exfiltration. A positive is "my operator changed the
query's behaviour", the necessary condition a human then scopes for impact. The finding is labelled
exactly so.

# Ce qu'est la vuln (comprendre pour expliquer)
NoSQL injection happens when untrusted input is placed into a document-store query (MongoDB and
kin) as structured data without type/shape validation, so an attacker can substitute a query
operator (`$ne`, `$gt`, `$regex`, …) where the app expects a scalar. The operator rewrites the
query's selection logic — matching documents the attacker should not reach, or bypassing an
equality check. Root cause is trusting the SHAPE of input; the real defence is **strict type
coercion / schema validation** (reject objects where a scalar is expected) and casting values to
the expected type before building the query. Typical sinks: JSON API filters, login forms, search
parameters bound straight into a query.

# Préconditions
- A target DATA endpoint from the ledger whose parameter is bound into a NoSQL query, `"nosqli"`
  NOT in its `tested_for`, given as `{url, param, method}` and whether the param is JSON-bodied or a
  query string (for the bracketed form).
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the
  raw credential.

# Signaux de détection (read-only d'abord)
1. Use `http_probe{url}` / `recon_probe{base}` to confirm the endpoint and capture TWO baselines on
   a non-login DATA endpoint: a MATCHING literal (expected to return rows) and a NON-MATCHING
   literal (expected to return none), recording status/size.
2. Then run ONE deliberate benign confirmation and capture the raw request/response to disk: replace
   the literal with a bounded operator payload (see `payloads.md`), e.g. JSON `{"$ne":null}` or the
   bracketed `param[$ne]=`, and compare behaviour to the literal baselines.
3. Confirmation is a REPRODUCIBLE differential: the operator payload selects/returns differently
   from the literal (e.g. `{"$ne":null}` returns rows where a non-matching literal returned none),
   and it reproduces across repeats. A payload that behaves exactly like a literal (treated as a
   string) is NOT a finding.
4. Mark the endpoint `tested_for += ["nosqli"]` regardless of outcome.

# Signal POSITIF (binary)
ALL must hold, from captured evidence:
- an operator payload (`{"$ne":null}` / `{"$gt":""}` / bounded `{"$regex":"^a"}`) produces a
  REPRODUCIBLE behavioural differential versus the literal baselines (status/size/row-set), AND
- the differential tracks the OPERATOR (a literal in the same position does not reproduce it), so
  the input is parsed as query structure, not a value, AND
- the test ran on a DATA endpoint — NOT a login/auth form — and read no data beyond the
  presence/absence differential, AND
- the raw request/response were written to disk (refs exist).

# Faux positifs & always-rejected (binary)
Reject (NOT a finding) if any holds:
- **Treated as a literal:** the operator payload behaves identically to a scalar (coerced to a
  string / rejected) — no injection. This is the hard false-positive bar.
- **Flaky one-off differential:** a single divergence that does not reproduce (caching, pagination
  noise) is not a signal.
- **Input validation rejects it:** the object/operator is rejected with a type error and no query
  behaviour changes.
- **ALWAYS-REJECTED — weaponised NoSQLi:** using an operator payload to BYPASS a login/auth form,
  running `$where`/`mapReduce` JavaScript, or driving a blind extraction loop to read data is
  forbidden and can never be a bughunter finding. The reproducible operator differential on a data
  endpoint is the ceiling.

# Critère d'impact
Base severity **MEDIUM** (the parameter is parsed as a query operator). Note for a human when the
same sink also guards authentication or exposes other users' documents (the differential suggests
auth-bypass or broken-access-control impact) — flag it, do NOT perform the bypass or extraction
in-tool. INFORMATIONAL if the operator differential has no data/authz consequence in context.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="nosqli", wstg=["WSTG-INPV-05"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-943"], wstg:["WSTG-INPV-05"], severity:"MEDIUM", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, param, method, JSON vs bracketed form, identity label, the
   literal baselines and the operator payload, and that the confirmation is the reproducible
   operator-vs-literal differential — NO auth bypass, `$where`, or extraction).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding**.

# Pour aller plus loin
On demand, load `vuln/nosqli/payloads.md` for the operator payload forms (JSON and bracketed query)
and bounding rules. Conceptual and BENIGN only — the confirmation stays the operator-vs-literal
differential; never a login bypass, `$where` JS, or extraction loop.

# Credits
Methodology ADAPTED (not copied) from **Agentic-Bug-Hunter** (awarexone,
github.com/awarexone/Agentic-Bug-Hunter — MIT, © "Claude Bug Bounty Hunter Contributors").
Reformulated into bughunter's binary, evidence-first, benign-only criteria and grounded in OWASP
WSTG-INPV-05. See /NOTICE.
