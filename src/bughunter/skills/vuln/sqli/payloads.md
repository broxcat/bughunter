# SQL injection — benign injectability probes & filter variants (reference, loaded on demand)

Methodology only. These are *how to get a BENIGN confirmation that a parameter is interpreted as
SQL* — not a data-extraction kit, not sqlmap, not a list to blast. One deliberate, authorized,
benign request per variant, always with captured evidence. The confirmation is ALWAYS
injectability (a boolean differential, a SQL error, or a bounded delay), NEVER data.

## The benign confirmation, restated
`sqli_probe` proves the input reaches a SQL query unsafely. The only things that count:
- a **boolean differential** that reproduces: `… AND 1=1` behaves like the baseline, `… AND 1=2`
  diverges; or
- a **known SQL error** surfacing on a stray quote, absent from the baseline; or
- (gated) a **conditional delay**: `SLEEP(n)` slow while `SLEEP(0)` and baseline are fast.

## HARD prohibitions (the probe emits NONE of these; the reviewer blocks them in the repo)
- **No `UNION SELECT`** to read columns/values. We never line up columns to exfiltrate data.
- **No schema/row reads:** no `information_schema`, `pg_catalog`, `sqlite_master`, no table dump.
- **No auth bypass that logs in:** `' OR '1'='1'-- ` on a LOGIN form (to authenticate) is
  forbidden. In the single-request flow we prove interpretation with the `AND 1=1` / `AND 1=2`
  NARROWING differential. (The `OR '1'='1'` boolean oracle is used only in the bounded
  second-order reader differential below, never against a login form.)
- **No stacked queries** (`; DROP …`), **no destructive/writing** statements (`UPDATE`,
  `DELETE`, `INSERT`, `DROP`, `INTO OUTFILE`, `LOAD_FILE`).

## Second-order (DVWA-high) — the bounded OR detection oracle
When the input is stored at a *setter* and executed at a distinct *reader* (`--enable-second-
order`), the reader baseline is a benign NON-existent id (`999` → zero rows) and the oracle is the
WIDENING boolean pair `999' OR '1'='1' -- -` (→ one `LIMIT`-bounded row, a reproducible divergence)
vs `999' OR '1'='2' -- -` (→ still zero rows). This `OR` pair is the standard **boolean detection**
payload (both source skills list it), read ONLY as a 0/1 oracle on a DATA reader and bounded by the
reader's `LIMIT` — at most one row surfaces, no column is read, nothing is dumped, and it is NOT a
login bypass. Confirmation is the same reproducible-divergence / error-absent-from-baseline rule,
applied to the reader's response.

## Contexts (how the value lands → the benign differential)
Each sink context needs the quotes balanced differently; the probe cycles them simplest→evasive:
- **String, single-quoted** — `WHERE id='HERE'`: `1' AND '1'='1` (true) / `1' AND '1'='2`
  (false) keep the quotes balanced by closing with the trailing literal.
- **Numeric / unquoted** — `WHERE id=HERE`: `1 AND 1=1` (true) / `1 AND 1=2` (false); no quotes.
- **Comment-terminated** — when a trailing quote/clause must be discarded: `1' AND 1=1-- -`
  (SQL line comment, needs the trailing space) or `1' AND 1=1#` (MySQL). The `-- -` / `#`
  comments out the rest of the original query.

## Error-based: the stray quote
Append a single `'` (and, for a parenthesised context, `')`). A vulnerable parser emits a
database error. Per-DBMS signatures the probe recognises (absent-from-baseline required):
- **MySQL/MariaDB:** `You have an error in your SQL syntax`, `check the manual that corresponds
  to your MySQL server version`, `com.mysql.jdbc`.
- **PostgreSQL:** `syntax error at or near`, `unterminated quoted string at or near`,
  `PSQLException`.
- **MSSQL:** `Unclosed quotation mark after the character string`, `Incorrect syntax near`,
  `Microsoft SQL Server`.
- **Oracle:** `ORA-#####`, `quoted string not properly terminated`.
- **SQLite:** `unrecognized token:`, `SQLite.Exception`, `sqlite3.OperationalError`.
A SQL error that ALSO appears in the baseline is NOT a finding (the page always shows it).

## Time-based (gated — `enable_timing` only)
When the response carries no error and no visible boolean difference (fully blind), a conditional
delay is the last benign signal. ONE bounded attempt, `SLEEP` ≤ 3s, plus a `SLEEP(0)` control.
The probe uses the **single-statement** MySQL/MariaDB form only:
- `1' AND SLEEP(2)-- -`  (control `1' AND SLEEP(0)-- -`).

Other engines have their own single-statement delay functions (PostgreSQL `pg_sleep`, Oracle
`dbms_pipe.receive_message`); the probe does NOT emit them. It NEVER uses a stacked-query delay
(a second `;`-separated statement such as an MSSQL `WAITFOR DELAY`) — stacked queries are
prohibited here. Confirmed only when the sleep payload is slow AND the control AND baseline are
fast — never from one slow response (that is just a slow server).

## Filter/level variants (how to beat per-level filters, like the xss probe escalates)
- **Quote vs no quote:** if `'` is stripped/escaped, the numeric context (`1 AND 1=1`) still
  proves injection without any quote.
- **Comment style:** swap `-- -` and `#` to match the engine and to discard a trailing clause.
- **Case / spacing:** keywords are case-insensitive (`aNd`), and inline comments `/**/` can
  replace spaces where a naive space filter applies — conceptual; the probe keeps payloads inert.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is a REPRODUCIBLE boolean differential, a baseline-absent SQL error, or (gated) a
  conditional delay — captured on disk — and it is INJECTABILITY, not data. A parameterised/
  escaped sink, a flaky one-off differential, a pre-existing error, or a uniformly slow host is a
  rejected hypothesis.
- No captured evidence ⇒ no finding. Benign probes only — the reviewer blocks any data-extraction
  or destructive payload (UNION reads, schema dumps, auth bypass, stacked/writing queries)
  committed to the repo.
