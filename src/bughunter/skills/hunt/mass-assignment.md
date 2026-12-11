---
vuln_class: mass-assignment
stack: [any]
surface: [json-body, form-body, api, state-change]
wstg: [WSTG-BUSL-02, WSTG-ATHZ-03]
risk: mutating
source: ["https://github.com/alihussainzada/BugHunterMethodology/blob/d192319c328bad446f339eb05ef11eec53072e40/Methodology/Methodology%20Flow/Mass%20assignment.md"]
---

# Mass assignment — hunt checklist

## Applies when
- A create or update endpoint binds a request object to a data model.
- You can read the object's fields from a corresponding read request.
- You hold a test account whose own object you will modify.

## Checks
1. Does the read endpoint expose field names absent from the write form? YES: a captured read lists attributes such as role, owner, or status that the update request never sends. NO: the fields match.
2. Does adding a benign extra key to a create or update of your own object persist? YES: the response echoes the new field, or a follow-up captured read shows it changed on your own record. NO: it is ignored.
3. Does hidden-parameter discovery surface an accepted but undocumented key? YES: a captured differential shows the server consumed an undeclared field. NO: none is accepted.

## Benign confirmation
Write only to your own test record, set a harmless non-privileged extra field, and
revert it; never set a real privilege, ownership, or financial attribute, and never
touch another user's object.

## Out of bounds
Escalating privilege, changing ownership or balances, and any write to an object you
do not own.

## Hand-off
Record a candidate lead with the captured accepted field.
