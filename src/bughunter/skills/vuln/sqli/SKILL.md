---
name: sqli
description: Test one parameter for SQL injection. Confirm only with a captured, benign injectability signal — a reproducible boolean differential, or a known SQL error signature absent from the baseline (never data extraction).
triggers: ["sql injection", "sqli", "WSTG-INPV-05", "CWE-89", "boolean blind", "error-based", "time-based", "second-order", "stored", "union", "id param", "sleep", "' OR", "database error", "mysql", "postgres", "mssql", "oracle", "sqlite"]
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

# Second-order (stored-then-executed) — WSTG-INPV-05
Some sinks don't execute the input where it is submitted: the value is STORED at one endpoint
(the *setter*, a state WRITE) and only later interpolated into a SQL query when a DIFFERENT
endpoint (the *reader*) renders it. DVWA-high is the canonical shape:
`POST /vulnerabilities/sqli/session-input.php` stores `id`, then `GET /vulnerabilities/sqli/`
runs `WHERE user_id='<stored>' LIMIT 1`.

- **Gated**: because the setter WRITES server state, second-order mode is OFF by default and runs
  only behind the CLI's `--enable-second-order`. The accounts.json point adds an optional
  `setter{endpoint,param,method,extra_params}`; its own `endpoint`/`param` then describe the
  reader. Without a `setter`, the point stays single-request (unchanged).
- **Method (DVWA-high)**: `sqli_probe` POSTs each benign payload to the setter, then reads the
  reader, and applies the binary confirmation to the READER's response. The baseline is a benign
  **non-existent id** (`999`) posted via the setter then read → the reader returns ZERO rows.
  The boolean oracle is the widening pair `999' OR '1'='1' -- -` (→ ONE `LIMIT`-bounded row — a
  reproducible divergence) vs `999' OR '1'='2' -- -` (→ still zero rows, like the baseline); the
  error signal is a known SQL error (from `999'`) absent from the reader's baseline. Confirmed
  only when the widening TRUE diverges AND the FALSE stays at the baseline, reproducibly over 2
  trials, and/or the error signal fires.
- **Divergence is measured size-independently**: the reader surfaces at most ONE `LIMIT`-bounded
  row (~tens of chars) inside a full page of chrome (a DVWA reader is ~4 KB), so the whole-page
  similarity ratio used single-request would read that one-row delta as "same page" and MISS it.
  The second-order path instead counts the DIFFERING characters (independent of how much identical
  chrome surrounds them), so a true 1/0 divergence is caught on a real target.
- **Session continuity (load-bearing)**: the setter→reader pair runs in ONE session context. EVERY
  request carries the WHOLE identity — the session cookie AND every other identity cookie, notably
  DVWA's `security=high` — merged with any session the setter mints (`Set-Cookie`) into one explicit
  `Cookie` header. If only the session cookie travels, the reader reads at the WRONG level (DVWA
  falls back to the parameterised default) → no divergence → false negative. Verify this on a run:
  `facts.setter_cookie_names` / `facts.reader_cookie_names` list the cookie NAMES actually sent
  (names only — never values, redaction-safe). On a real DVWA-high target `reader_cookie_names` MUST
  contain both `PHPSESSID` and `security`; if `security` is missing, the reader is reading at the
  wrong level and a zero result is a measurement artefact, NOT a true negative.
- **Signal POSITIF** is identical to the single-request case, measured on the reader, and
  `facts` additionally carry `second_order=true`, `setter_endpoint`, `reader_endpoint`,
  `setter_cookie_names`, `reader_cookie_names`.
- **Faux positifs à EXCLURE** (same binary bar, on the reader): a flaky reader, a one-off
  non-reproducible divergence, a SQL error already present in the reader's baseline, OR a setter
  whose write has no effect on the reader (no divergence) — all ⇒ no finding. A PDO/prepared
  reader is a true negative (zero false positive).
- **Still benign**: the `OR '1'='1'` / `OR '1'='2'` pair is the standard boolean DETECTION
  payload (see the source skills), used here ONLY as a 0/1 divergence oracle on a DATA reader and
  **bounded by the reader's `LIMIT`** — it surfaces at most one row, never reads a column, never
  dumps a table, and is NOT a login/auth bypass (that — "an auth bypass that connects" — stays
  forbidden; it is a different, out-of-scope target). The setter only ever writes these benign
  differential/error payloads — no UNION, no `information_schema`, no stacked or destructive
  statement.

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
