---
vuln_class: sqli
stack: [any]
surface: [query-param, form-body, json-body, url-path, header, cookie]
wstg: [WSTG-INPV-05]
risk: active
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/SQL%20Injection.md"]
---

# SQL injection — hunt checklist
> Source page is a stub: this checklist is bughunter's own generic detection reformulation.

## Applies when
- A parameter value reaches a database query (search, filter, sort, id, or pagination).

## Checks
1. Does a single syntax-breaking character change the response? YES: one quote character yields a captured database error or a response that differs from the clean request, and a balancing input restores it, reproducibly. NO: there is no change.
2. Does a boolean condition flip a visible difference? YES: an always-true predicate matches the baseline while an always-false predicate diverges, reproducibly, and a neutral control does not. NO: the responses are identical.
3. When timing is explicitly enabled, does a conditional delay slow the response? YES: a benign conditional-delay input makes the captured response measurably slower than a zero-delay control and the baseline. NO: there is no latency difference.

## Benign confirmation
Use the smallest break-and-restore or boolean pair that proves parsing; keep any delay
short and gated; never read columns, dump tables, or bypass authentication.

## Out of bounds
Union-based column reads, schema or data dumping, stacked statements, destructive
writes, authentication bypass, and probing a login form (failed attempts feed lockout
counters).

## Hand-off
Hand a confirmed injectability signal to the `sqli` skill.
