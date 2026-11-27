---
name: sqli
description: Test one parameter for SQL injection. Confirm only with a captured, benign injectability signal — a reproducible boolean differential, or a known SQL error signature absent from the baseline (never data extraction).
triggers: ["sql injection", "sqli", "WSTG-INPV-05", "CWE-89", "boolean blind", "error-based", "time-based", "union", "id param", "sleep", "' OR", "database error", "mysql", "postgres", "mssql", "oracle", "sqlite"]
wstg: ["WSTG-INPV-05"]
budget_tokens: 3000
version: 1
---

# Objectif
Decide whether one parameter reaches a SQL query unsafely (SQL Injection — WSTG-INPV-05,
CWE-89). Produce a confirmed hypothesis + finding ONLY when a BENIGN injectability signal is
captured as raw evidence. **This probe proves INJECTABILITY, never data.** It never extracts
rows, never reads `information_schema`, never bypasses auth, never runs a destructive or stacked
query. Escalation to data impact is a human's job, in scope.

**What is proven.** A positive means the parameter's value is interpreted as SQL (a controllable
boolean predicate changes the result set the same way every time, OR a stray quote makes the
database's own error surface). That is a necessary, high-signal condition for SQLi and the point
where a human confirms impact.

# Ce qu'est la vuln (comprendre pour expliquer)
SQL injection happens when untrusted input is concatenated into a SQL statement instead of being
passed as a bound parameter, so the input's quotes/keywords change the query's structure. Impact
ranges from authentication bypass and cross-account data theft to full database read/write and,
via file or command primitives, host compromise. The defence is **parameterised queries /
prepared statements** (and least-privilege DB accounts); input filtering alone is bypassable. A
PDO/prepared sink is NOT injectable — that is a TRUE NEGATIVE and must yield zero findings.

Signal shapes (see `payloads.md`): in-band **error-based** (the DB error leaks into the page),
**boolean-blind** (no error/data, but a true/false condition flips a visible difference), and
**time-based blind** (a conditional `SLEEP` delays the response). This probe uses the first two
by default and the third only when timing is explicitly enabled.

# Préconditions
- A target endpoint from the ledger with an injectable parameter, `"sqli"` NOT in its
  `tested_for`. The point is given as `{url, param, method}`.
- `method` is `GET` (param in the query) or `POST` (param in the form body).
- An optional authenticated identity LABEL if the sink is behind auth. Pass the label, never the
  raw credential.
- `extra_params`: co-required fields the handler needs (e.g. DVWA's `{"Submit":"Submit"}`).
- `enable_timing`: pass `true` ONLY when the run opted into the time-based signal
  (`--enable-timing`); it is OFF by default because it loads the server.

# Méthode pas-à-pas
1. Call `sqli_probe` with:
   `{"url":"…", "param":"<name>", "method":"GET|POST", "identity":"<label or omit>",
     "extra_params":{"<co-required>":"<value>"}, "enable_timing": false}`.
   The tool fetches a benign BASELINE (the raw value, e.g. `1`), then, per context variant
   (string / numeric / `-- -` comment / `#` comment), sends a syntax-breaking quote and a
   boolean TRUE/FALSE pair, simplest → most evasive, stopping at the first confirmed signal. It
   writes the raw request/response bytes of the baseline and every attempt to disk.
2. Read `facts.confirmed` (bool — the CODE's decision), `facts.signal_type`
   (`boolean`/`error`/`timing`), `facts.variant_used`, `facts.engine` (for error/timing),
   `facts.status`, and the tool-provided `diff`.
3. Apply Signal POSITIF / Faux positifs below to the captured facts — never to a guess.
4. Mark the endpoint `tested_for += ["sqli"]` regardless of outcome.

# Signal POSITIF (binary)
A finding needs AT LEAST ONE of these, reproducible and absent from the baseline
(`facts.confirmed == true` encodes exactly this):
- **Boolean differential:** the TRUE payload (`… AND 1=1`) makes the page match the BASELINE
  AND the FALSE payload (`… AND 1=2`) makes it DIVERGE from the baseline AND the two differ —
  and this holds across BOTH independent trials (reproducible, not a one-off on a flaky page).
- **Error-based:** a syntax-breaking value (a stray `'`) makes a KNOWN per-DBMS SQL error
  signature appear in the response that was ABSENT from the baseline.
- **Time-based (only if `enable_timing`):** one bounded `SLEEP(n)` payload is slow while a
  `SLEEP(0)` control and the baseline are both fast.
In all cases the raw request/response of the successful attempt were written to disk (refs exist).

# Faux positifs à EXCLURE (binary)
Reject (NOT a SQLi finding) if any holds — each maps to `facts.confirmed == false`:
- **Parameterised / escaped sink:** TRUE and FALSE both look like the baseline (or both differ
  the same way) — the predicate is not interpreted as SQL. A prepared statement is a true
  negative; report NOTHING.
- **Non-reproducible / flaky differential:** the TRUE≈baseline, FALSE≠baseline pattern appears
  in one trial but not the other (dynamic page, caching, random content). One coincidence is not
  injectability.
- **Pre-existing error:** the SQL error signature is ALSO present in the baseline response — the
  page always shows it, so it was not caused by the injection.
- **Uniformly slow host (timing):** the sleep payload is slow but so is the `SLEEP(0)` control
  or the baseline — the latency is the server, not a conditional delay.

# Critère de sortie
If Signal POSITIF holds with captured refs:
1. Append `Hypothesis(family="sqli", wstg=["WSTG-INPV-05"], state="confirmed", endpoint_id=…)`.
2. Append `Finding`:
   `cwe:["CWE-89"], wstg:["WSTG-INPV-05"], severity:"HIGH", status:"draft",`
   `evidence:{request_ref, response_ref, diff, captured:true}`, and `repro_steps` a validator can
   replay from the steps alone (url, param, method, identity label, the variant + signal_type
   used, and that the proof is benign INJECTABILITY — no data was extracted).
If Signal POSITIF does NOT hold, write `Hypothesis(state="rejected", reject_reason=…)` and STOP.
**No captured raw evidence ⇒ no finding** — the memory façade rejects a finding whose
`evidence.captured` is not `true`; never fabricate refs, never report from a status code, a
one-off differential, or an error that already lived in the baseline.

# Pour aller plus loin
On demand, load `vuln/sqli/payloads.md` for per-context benign probes (string / numeric /
comment styles), the per-DBMS error signatures, and the gated time-based form. Conceptual and
BENIGN only — boolean predicates, a syntax-breaking quote and a bounded `SLEEP`; NEVER a `UNION`
read, an `information_schema` dump, an `OR 1=1` auth bypass, a stacked `;` statement, or any
`DROP`/`UPDATE`/`DELETE`/`INTO OUTFILE`. The confirmation stays the injectability differential.

# Credits
Methodology ADAPTED (not copied) from two open-source Claude security skill collections —
**Claude-Red** (github.com/SnailSploit/claude-red, `Skills/web/offensive-sqli/SKILL.md`) and
**Claude-BugHunter** (github.com/elementalsouls/Claude-BugHunter, `skills/hunt-sqli/SKILL.md`).
Taken from them: the DETECTION layer only — a single quote to trigger a DB error, the boolean
true/false differential, and the per-engine time-based signals + error strings. Deliberately
DROPPED (out of scope here): their extraction/exploitation layer (UNION column dumps,
`information_schema`/`sqlite_master` reads, `OR 1=1` auth bypass, sqlmap/ghauri automation).
Reformulated into bughunter's binary, evidence-first, benign-injectability-only criteria and
grounded in OWASP WSTG-INPV-05.
