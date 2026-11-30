# bughunter campaign report cp_report-01

> **NOT SUBMITTED — NON SOUMIS : manual review and MANUAL submission only; bughunter sends nothing to any platform.**

- campaign: `cp_report`
- target: `t`
- findings: 2

## 1. [CRITICAL] IDOR on /items/2

- item: `wi_2` — finding: `fd_2` — family: idor
- CWE: CWE-639 — WSTG: WSTG-ATHZ-04
- endpoint: `GET https://shop.example/items/2?sid=[REDACTED]`
- verdict: CONFIRMED (validator model: `validator-card`; hunter model: `hunter-card`)
- evidence: request `raw/idor_probe/req-2.txt`, response `raw/idor_probe/res-2.txt`, validator `raw/idor_probe/res-2.txt`

### Reproduction

1. Authenticate as two users.
2. Send header Authorization: [REDACTED CREDENTIAL]

### Diff (scrubbed, capped)

```
xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

## 2. [MEDIUM] IDOR on /items/1

- item: `wi_1` — finding: `fd_1` — family: idor
- CWE: CWE-639 — WSTG: WSTG-ATHZ-04
- endpoint: `GET https://shop.example/items/1?sid=[REDACTED]`
- verdict: CONFIRMED (validator model: `validator-card`; hunter model: `hunter-card`)
- evidence: request `raw/idor_probe/req-1.txt`, response `raw/idor_probe/res-1.txt`, validator `raw/idor_probe/res-1.txt`

### Reproduction

1. Authenticate as two users.
2. Fetch the object as the other user.

### Diff (scrubbed, capped)

```
status 200 vs 403
```

## Warnings — excluded at write time

- `wi_3`: finding is not confirmable (validated + CONFIRMED + independent + evidence_ref)
- `wi_4`: finding is not confirmable (validated + CONFIRMED + independent + evidence_ref)
- `wi_5`: finding is not confirmable (validated + CONFIRMED + independent + evidence_ref)
- `wi_6`: status is to_validate
- `wi_404`: unknown item
