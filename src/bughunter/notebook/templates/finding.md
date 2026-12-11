<!-- bughunter:begin facts -->
<!-- bughunter:end facts -->

> Submission draft for finding `$finding_id` on `$target`. `bughunter notebook $target` rewrites only the two marked blocks; every (human) section is yours. Nothing is submitted for you.

## Summary (human)

One or two sentences: what is wrong, where, and who can abuse it.

<!-- bughunter:begin evidence -->
<!-- bughunter:end evidence -->

## Impact (human)

What an attacker gains in this program's context (data, accounts, money, integrity). Stay within what the evidence shows.

## Severity — CVSS v3.1 (human)

- Vector: to fill in (bughunter never computes CVSS; its own severity is in the table above)
- Score: to fill in
- Why: one line per metric you are unsure about

## Remediation (human)

The fix you recommend, in one or two sentences (for example: enforce authorization server-side, encode output for its context).

## Platform notes — YesWeHack / HackerOne (human)

- YesWeHack: Title, Scope (asset in scope), Bug type, Endpoint, CVSS vector; Description = Summary + Steps to reproduce + Impact; Remediation in its field or at the end of the description.
- HackerOne: Title, Asset, Weakness, Severity (CVSS); Description = Summary + Steps to reproduce; Impact in its field.
- Both: attach the raw/ files listed under Evidence; redact secrets and personal data; re-test once and re-check scope before submitting.
