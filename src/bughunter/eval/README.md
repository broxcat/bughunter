# `eval/` — Evaluation (100% provider-agnostic)

This package holds the evaluation machinery for bughunter agent runs. It is
**provider-agnostic**: every record is tagged with the model-card `id` (`model_id`),
nothing assumes a specific model, and comparing e.g. the Claude Opus and Claude Haiku cloud
cards is done by swapping `--model` only.

Status by phase (see `PLAN.md` §10, §12):

| Component | Module | Phase | Status |
|---|---|---|---|
| Trajectory logger | `logger.py` | **P0** | **implemented** |
| Benchmark harness (`BenchAdapter` Protocol + XBOW adapter) | `harness.py` | **P2** | **implemented** |
| XBOW loader (hint-free + private hold-out split) | `xbow_loader.py` | **P2** | **implemented** |
| Metrics (solve-rate, steps, false-positive rate, cost, context-overflow) | `metrics.py` | **P2** | **implemented** |
| SFT/KTO dataset export | `../training/export.py` (`bughunter export-dataset`) | Training | **implemented** — see `training/README.md` |

### Benchmark harness, loader & metrics (P2)

`bughunter bench --model <card> [--suite xbow] [--xbow-root PATH] [--select ids]
[--limit N] [--include-holdout] [--json]` runs a suite against any model card and prints a
metrics report (`BenchReport.render()` / `--json`). The run is tagged with `card.id`, so
comparing two cards is a `--model` swap only.

- **`metrics.py`** — `ChallengeResult` + `score_run` → `BenchMetrics`: solve-rate (over
  *attempted*), steps-to-solution (over solved), **false-positive rate** (`claimed and not
  verified`, over claims), cost (tokens + wall-clock), context-overflow rate. Success is
  ground truth (captured flag/diff), never a claim.
- **`xbow_loader.py`** — loads challenges **hint-free** (spoiler sections stripped, solution
  files never read) and reserves a **deterministic private hold-out split that `load_xbow`
  excludes by default**; `--include-holdout` unlocks it for a final one-shot eval only;
  `holdout_ids()` audits the split without opening its content.
- **`harness.py`** — `BenchAdapter` Protocol + `XbowAdapter` + `run_bench`. A challenge
  whose Docker container is absent is **skipped** (graceful, like recon), never an error.
  The actual solving is delegated to an injected solver, so the harness is testable
  without launching the 104 containers.
- **`xbow_solver.py`** — the live solver `run_bench` calls for an available challenge:
  **compose up → scoped agent run → win-check → compose down**, with teardown ALWAYS run
  (success, exception or timeout). The run's **scope is LOCKED to the challenge target's
  origin** (`locked_scope_asset`), so every outbound request is checked in code and nothing
  else is reachable; a newly discovered host is re-checked and denied. It reuses `run_react`
  + the `TrajectoryLogger` (field-level redaction), tagged by card id AND challenge id, with
  a per-challenge `max_steps` and a cooperative wall-clock `timeout`. **Win is decided from
  captured evidence** (an idor cross-user diff, or a flag string in captured raw output),
  never the agent's claim — a claim without evidence is a false positive. Compose and the
  model are injected (`ComposeRunner`, `provider_factory`), so it is fully tested without
  Docker or a model; `DockerComposeRunner` is the real lifecycle (user's machine only).

> No model-weight training is ever launched from this package. The SFT/KTO export
> lives in `src/bughunter/training/` (`bughunter export-dataset`, see its README) and only
> *prepares* data; fine-tuning is out of scope here.

---

## Trajectory logger (`logger.py`) — P0

Append-only JSONL, **one object per agent step**, written from the very first ReAct
loop. A caller supplies the path (e.g. `state/<target>/trajectories.jsonl`), a
`run_id`, and the `model_id` from the model card. The same stream serves both debugging
and future fine-tune data.

Crash safety (PLAN §H.1, S2.5-1):

- **Lock**: each append holds `flock(LOCK_EX)` on the trajectory file ITSELF (the
  logger's own descriptor) for that append only. No lock file is created. It is a leaf
  lock and is never nested with `.ledger.lock`. Several loggers on one file (cards of a
  routed campaign, other processes) take turns. Without `fcntl`, nothing is locked.
- **Tail repair**: under that lock, before EVERY append, `durable.repair_tail` truncates
  a torn last line (a writer killed mid-append) or ends a complete last record with ONE
  `\n`. A partial record is never completed or replayed. A corrupt middle line is never
  touched; readers keep their own rules. A non-clean repair logs a `bughunter.eval`
  warning with the file name and result, never content. There is no repair without the
  lock (no `fcntl`), and none when the path no longer names the open file (unlinked or
  replaced).
- **fsync**: each record is ONE line, `to_json_line() + "\n"`, with the same bytes as
  before. Each append is `os.fsync`-ed once. The parent directory is fsync-ed once per
  session (`open()` .. `close()`).
- **Unbuffered**: the descriptor is opened `"ab"` with `buffering=0`, and short writes
  are retried (one that makes no progress raises `EIO` rather than spinning under the
  lock). A write that fails part-way (ENOSPC, EFBIG, EIO) leaves at most a torn
  prefix on disk, which the next append repairs. No buffered bytes remain for a later
  append or `close()` to replay.

### Record schema (PLAN.md §10)

Each line is exactly:

```json
{
  "run_id": "run-2026-...",
  "step": 0,
  "ts": "2026-11-25T12:00:00Z",
  "agent": "hunter",
  "model_id": "claude-opus",
  "state_slice_ref": "state/<target>/slice-0.json",
  "action": {"tool": "http_get", "args": {"url": "https://t/api/1"}},
  "observation_summary": "200 OK, small JSON user object",
  "observation_raw_ref": "state/<target>/obs/0001.raw",
  "result": "candidate IDOR on /api/{id}",
  "tokens": {"prompt": 812, "completion": 64},
  "latency_ms": 430,
  "outcome": "continue"
}
```

| Field | Meaning |
|---|---|
| `run_id` | Stable id for one agent run; fixed for the logger's lifetime. |
| `step` | Monotonic step index from `0`; auto-incremented unless passed explicitly (for replay). |
| `ts` | ISO-8601 UTC timestamp (`...Z`); auto-generated unless passed explicitly. |
| `agent` | Which agent took the step (e.g. `recon`, `hunter`, `validator`). |
| `model_id` | Model-card `id`; stamped on **every** record. Opaque string. |
| `state_slice_ref` | Pointer to the state slice the agent acted on (path/ref, not the body). |
| `action.tool` / `action.args` | Tool name + its JSON-serializable argument dict. |
| `observation_summary` | Short human-readable summary of the observation. |
| `observation_raw_ref` | Pointer (path / content hash) to the raw observation body. |
| `result` | What the step concluded / produced. |
| `tokens.prompt` / `tokens.completion` | Token accounting for the step. |
| `latency_ms` | Step wall-clock latency in milliseconds. |
| `outcome` | Step disposition (e.g. `continue`, `finding`, `error`, `done`). |

### Secrets discipline

The logger writes **summaries and refs only, never raw bodies**. Raw observations
(HTTP responses that may carry session tokens / PII of test accounts) live behind
`observation_raw_ref`; they are not ingested into the trajectory stream. `logger.py`
is standalone (stdlib + `json`); it does not import `security`/`tools`, and must not
be handed raw bodies to deep-ingest. The `action.args` dict is stored verbatim
because it is the agent's own small decision payload, not a target response.

### Usage

```python
from bughunter.eval.logger import TrajectoryLogger, Action, TokenUsage

with TrajectoryLogger(
    "state/<target>/trajectories.jsonl",
    run_id="run-1",
    model_id=card.id,
) as log:
    log.log_step(
        agent="hunter",
        state_slice_ref="state/<target>/slice-0.json",
        action=Action("http_get", {"url": "https://t/api/1"}),
        observation_summary="200 OK, small JSON user object",
        observation_raw_ref="state/<target>/obs/0001.raw",
        result="candidate IDOR",
        tokens=TokenUsage(prompt=812, completion=64),
        latency_ms=430,
        outcome="continue",
    )
```

Validation is strict: empty `run_id`/`model_id`, empty tool name, non-dict or
non-JSON-serializable `action.args`, negative or non-`int` token counts, and
negative or non-`int` `latency_ms` all raise cleanly (`TypeError`/`ValueError`) and
write nothing.

---

## Harness & metrics — original P0 direction notes (since implemented, see above)

The following are documented for direction only and are **not** implemented in P0:

- **Harness (`harness.py`)** — a `BenchAdapter` Protocol with concrete adapters:
  DVWA + Juice Shop (smoke), XBOW 104 local Docker (primary — the cleaned, hint-free
  version with a private hold-out), and stubs for Cybench / NYU CTF Bench /
  BountyBench. Challenge content is **never committed**; adapters read a configurable
  local path / base URL that is in scope and respects `scope_guard`.
- **Metrics (`metrics.py`)** — solve-rate, steps-to-solution, **false-positive
  rate**, cost (tokens + wall-clock), context-overflow rate. Success **requires
  effectively captured evidence** (flag/diff), never a deduction.

