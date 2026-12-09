# Business-logic — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. This is *how to get a BENIGN, REVERSIBLE confirmation that a named
invariant breaks* — not an exploitation kit. One deliberate, authorized sequence per variant,
on YOUR OWN objects, always with captured evidence. The confirmation is ALWAYS a reversible
invariant violation that is then restored, NEVER a real financial loss, an irreversible
state, or a touch on another user's objects.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No real financial loss** — never actually cash out, ship, or keep value from the flaw.
- **No irreversible state** — every tampered object must be undoable; a point without a
  `restore` is rejected before anything runs.
- **No other user's objects** — operate only on the disposable account's own workflow.

## Tampering catalogue (benign + reversible, on your own objects)
| Variant | Benign tamper (concept) | Invariant it probes | Restore |
| --- | --- | --- | --- |
| Value sign-flip | set a quantity/price negative or zero | total/amount ≥ 0 | cancel the test order |
| Step-skip | POST a later state directly, skipping a gate | cannot reach state N without N-1 | revert the object's state |
| Replay | re-send a once-only action with the same token | action applies at most once | undo the duplicate effect |
| Reorder | swap step order (e.g. confirm before pay) | ordering is enforced server-side | cancel/reset the workflow |
| Coupon/discount stacking | apply the same/overlapping discount twice | discount applies within its limit | remove the extra discount |

## The honest control (required)
Run the INTENDED flow: correct order, in-bounds values, a single coupon, no replay. A sound
server upholds the invariant on the honest flow and rejects every tampered sequence. If the
honest control reaches the same forbidden state, the stated invariant was wrong — re-state it
rather than report.

## Always
- Pass identity **labels**, never tokens/cookies.
- Mutation is OFF by default (`--enable-mutation` to arm) and the state is ALWAYS restored to
  baseline after the tamper and the control.
- A positive is a reversible invariant violation with a compliant control, captured on disk;
  no captured evidence ⇒ no finding.
- The reviewer blocks any armed or irreversible payload (real loss, destructive state,
  cross-user tamper) committed to the repo.
