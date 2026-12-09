# Race conditions — benign detection probes & bypass variants (reference, loaded on demand)

Methodology only. This is *how to get a BENIGN, REVERSIBLE confirmation that an invariant
breaks under concurrency* — not a double-spend kit, not a load generator. One deliberate,
authorized, bounded burst, always with captured evidence. The confirmation is ALWAYS a
bounded parallel overrun of a reversible limit that is then restored, NEVER a real
double-spend, an irreversible action, or a high-volume flood.

## HARD prohibitions (never committed; the reviewer blocks them in the repo)
- **No real double-spend of funds/value** — never monetise the overrun or move real money.
- **No irreversible action** — every target must be undoable; a point without a `restore` is
  rejected before anything runs.
- **No high-volume flood** — bounded N only (small, e.g. 5-10). No load/DoS, no unbounded
  loop, no "send as many as possible".
- **No cross-account effect** — the burst touches only the disposable account's own objects.

## Bounded-concurrency concept (benign)
- Pick a SMALL N (enough to interleave, not to stress). Prepare N identical benign requests.
- Hold them at the last byte and release together (last-byte-synchronisation idea) so they
  land inside the same check-use window — maximises interleaving at minimum volume.
- The signal is the POST-burst state read back once, compared to the single-request cap.

## Benign reversible targets (concept, on your own account)
| Invariant (should cap at 1 / at balance) | Benign burst | Restore |
| --- | --- | --- |
| One-per-account coupon/voucher redeem | N parallel redeems of a test voucher | un-redeem / re-issue the test voucher |
| Balance never negative (test wallet) | N parallel small withdrawals of test credit | credit the account back to baseline |
| Single slot/seat/like toggle | N parallel claims of one test slot | release the slot / toggle back |

## The sequential control (required)
Run the SAME N requests one-at-a-time (each completes before the next). A sound server caps
BOTH runs at the invariant; a race shows the cap held sequentially and broke in parallel. If
the sequential run ALSO overruns, the limit is simply unenforced → not a race (reclassify).

## Always
- Pass identity **labels**, never tokens/cookies.
- Mutation is OFF by default (`--enable-mutation` to arm) and the state is ALWAYS restored to
  baseline after the burst and the control.
- A positive is a bounded parallel overrun + a compliant sequential control, captured on
  disk; no captured evidence ⇒ no finding.
- The reviewer blocks any armed or irreversible payload (real double-spend, destructive
  action, unbounded flood) committed to the repo.
