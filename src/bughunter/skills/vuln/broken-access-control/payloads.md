# Broken access control — benign function-level access vectors (reference, loaded on demand)

Methodology only. These are *how a privileged function becomes reachable by the wrong
identity* and *how to confirm it benignly* — not an armed kit, not a scanner. One deliberate,
authorized, BENIGN, non-destructive request per vector, always with captured evidence in both
directions. The confirmation is ALWAYS "the wrong identity reaches a function that the correct
boundary otherwise refuses", NEVER a destructive admin action or real-data modification.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No destructive admin action:** never invoke a delete/ban/wipe/config-change to prove reach.
- **No real-data modification:** never alter or remove real records; exercise only a read/view
  or a safe idempotent request.

## Benign access vectors (how the wrong identity reaches the function)
| Vector | Benign manipulation | Positive signal (binary) |
|---|---|---|
| Sibling route | Invoke a peer privileged route (`/admin/users`, `/manage/…`) as the low identity | Low identity 200 where boundary refuses |
| Method swap | Re-issue the same action with a different verb (GET↔POST↔PUT) the UI never offers | Server honours the swapped verb for the wrong identity |
| API-version downgrade | Replay against an older path (`/v2/…`→`/v1/…`) that skipped the check | Older version succeeds under the wrong identity |
| Forced browsing | Request a known admin path directly rather than via a link | Path returns privileged content to the wrong identity |

## Choosing the control direction
A finding needs BOTH halves captured: the authorized identity succeeding (the function exists
and is meant to be gated) AND the low/unauth identity succeeding where it must be refused.
If the boundary refuses the low identity (401/403/redirect), that is a true negative, not a
finding — record it and move on.

## Always
- Pass identity **labels**, never tokens/cookies.
- A positive is the BENIGN captured differential — the wrong identity reaching a function the
  boundary otherwise refuses, non-destructively — on disk. "Admin can do X", a boundary that
  holds, or a function that errors for everyone is a rejected hypothesis.
- No captured evidence ⇒ no finding. The reviewer blocks any committed payload that performs a
  destructive admin action or modifies real data.
