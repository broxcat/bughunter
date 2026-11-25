"""Append-only JSONL trajectory logger for bughunter agent runs.

One JSON object is written per agent *step*, from the very first ReAct loop. The
record schema is fixed by PLAN.md §10 and is tagged with the model-card ``id`` so
the same stream serves both debugging and future fine-tune data preparation.

Design constraints (see task brief + PLAN §10):

* **Append-only**: every step is one line; the file is opened in append mode and
  flushed per line, so an interrupted run never truncates earlier steps.
* **Model-agnostic**: ``model_id`` is just an opaque string taken from the model
  card; nothing here assumes a particular model or provider.
* **Summaries and refs only, never raw bodies**: the logger records
  ``observation_summary`` (a short string) and ``observation_raw_ref`` (a pointer
  such as a file path or content hash). It never ingests raw HTTP bodies or other
  large/secret blobs, so the trajectory stream is not a channel for secrets.
* **Standalone**: stdlib + :mod:`json` only. It does not import ``security`` or
  ``tools`` and must not be given raw observation bodies to deep-ingest.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

__all__ = [
    "Action",
    "TokenUsage",
    "TrajectoryStep",
    "TrajectoryLogger",
]


def _utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with a trailing ``Z``."""

    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _require_str(name: str, value: Any, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str, got {type(value).__name__}")
    if not allow_empty and not value:
        raise ValueError(f"{name} must be a non-empty str")
    return value


def _require_int(name: str, value: Any, *, minimum: int | None = None) -> int:
    # bool is a subclass of int; reject it explicitly to avoid silent misuse.
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True)
class Action:
    """The tool call an agent decided to take at a step: ``{tool, args}``.

    ``args`` must be JSON-serializable. It is stored verbatim because it is the
    agent's own (small) decision payload; it is *not* a channel for raw target
    responses, which belong in ``observation_raw_ref`` instead.
    """

    tool: str
    args: dict[str, Any] = field(default_factory=dict)

    def validated(self) -> Action:
        _require_str("action.tool", self.tool, allow_empty=False)
        if not isinstance(self.args, dict):
            raise TypeError(
                f"action.args must be a dict, got {type(self.args).__name__}"
            )
        try:
            json.dumps(self.args)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"action.args must be JSON-serializable: {exc}") from exc
        return self


@dataclass(frozen=True)
class TokenUsage:
    """Token accounting for a step: ``{prompt, completion}``."""

    prompt: int
    completion: int

    def validated(self) -> TokenUsage:
        _require_int("tokens.prompt", self.prompt, minimum=0)
        _require_int("tokens.completion", self.completion, minimum=0)
        return self


@dataclass(frozen=True)
class TrajectoryStep:
    """A single trajectory record, matching PLAN.md §10 exactly.

    Field order here defines the key order written to JSONL.
    """

    run_id: str
    step: int
    ts: str
    agent: str
    model_id: str
    state_slice_ref: str
    action: Action
    observation_summary: str
    observation_raw_ref: str
    result: str
    tokens: TokenUsage
    latency_ms: int
    outcome: str

    def validated(self) -> TrajectoryStep:
        _require_str("run_id", self.run_id, allow_empty=False)
        _require_int("step", self.step, minimum=0)
        _require_str("ts", self.ts, allow_empty=False)
        _require_str("agent", self.agent)
        _require_str("model_id", self.model_id, allow_empty=False)
        _require_str("state_slice_ref", self.state_slice_ref)
        if not isinstance(self.action, Action):
            raise TypeError(
                f"action must be an Action, got {type(self.action).__name__}"
            )
        self.action.validated()
        _require_str("observation_summary", self.observation_summary)
        _require_str("observation_raw_ref", self.observation_raw_ref)
        _require_str("result", self.result)
        if not isinstance(self.tokens, TokenUsage):
            raise TypeError(
                f"tokens must be a TokenUsage, got {type(self.tokens).__name__}"
            )
        self.tokens.validated()
        _require_int("latency_ms", self.latency_ms, minimum=0)
        _require_str("outcome", self.outcome)
        return self

    def to_record(self) -> dict[str, Any]:
        """Return the ordered dict serialized to one JSONL line."""

        return asdict(self)

    def to_json_line(self) -> str:
        # One compact line; ensure_ascii=False keeps unicode summaries readable.
        return json.dumps(self.to_record(), ensure_ascii=False, separators=(",", ":"))


class TrajectoryLogger:
    """Append-only JSONL writer, one line per :meth:`log_step` call.

    Example::

        with TrajectoryLogger(path, run_id="run-1", model_id=card.id) as log:
            log.log_step(
                agent="hunter",
                state_slice_ref="state/t/slice-3.json",
                action=Action("http_get", {"url": "https://t/api/1"}),
                observation_summary="200 OK, 1.2kB JSON user object",
                observation_raw_ref="state/t/obs/0007.raw",
                result="candidate IDOR on /api/{id}",
                tokens=TokenUsage(prompt=812, completion=64),
                latency_ms=430,
                outcome="continue",
            )

    ``run_id`` and ``model_id`` are fixed for the logger's lifetime and stamped on
    every record. ``step`` auto-increments from ``0`` and ``ts`` defaults to the
    current UTC time; both can be overridden per call when replaying.
    """

    def __init__(
        self,
        path: str | Path,
        run_id: str,
        model_id: str,
        *,
        start_step: int = 0,
    ) -> None:
        self.path = Path(path)
        self.run_id = _require_str("run_id", run_id, allow_empty=False)
        self.model_id = _require_str("model_id", model_id, allow_empty=False)
        self._next_step = _require_int("start_step", start_step, minimum=0)
        self._fh: Any = None

    # -- lifecycle ---------------------------------------------------------
    def open(self) -> TrajectoryLogger:
        if self._fh is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Append mode: never truncate an existing trajectory file.
            self._fh = self.path.open("a", encoding="utf-8")
        return self

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __enter__(self) -> TrajectoryLogger:
        return self.open()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def next_step(self) -> int:
        """The step index that the next :meth:`log_step` will assign."""

        return self._next_step

    # -- writing -----------------------------------------------------------
    def log_step(
        self,
        *,
        agent: str,
        action: Action,
        observation_summary: str,
        observation_raw_ref: str,
        result: str,
        tokens: TokenUsage,
        latency_ms: int,
        outcome: str,
        state_slice_ref: str = "",
        step: int | None = None,
        ts: str | None = None,
    ) -> TrajectoryStep:
        """Validate, write (as one flushed JSONL line) and return the step."""

        resolved_step = self._next_step if step is None else step
        record = TrajectoryStep(
            run_id=self.run_id,
            step=resolved_step,
            ts=ts if ts is not None else _utc_now_iso(),
            agent=agent,
            model_id=self.model_id,
            state_slice_ref=state_slice_ref,
            action=action,
            observation_summary=observation_summary,
            observation_raw_ref=observation_raw_ref,
            result=result,
            tokens=tokens,
            latency_ms=latency_ms,
            outcome=outcome,
        ).validated()
        self.write(record)
        # Advance only past the highest step seen, so explicit steps stay sane.
        self._next_step = max(self._next_step, resolved_step + 1)
        return record

    def write(self, record: TrajectoryStep) -> None:
        """Append a pre-built, validated step as one flushed line."""

        if not isinstance(record, TrajectoryStep):
            raise TypeError(
                f"record must be a TrajectoryStep, got {type(record).__name__}"
            )
        if self._fh is None:
            self.open()
        assert self._fh is not None  # for type-checkers; open() sets it
        self._fh.write(record.to_json_line() + "\n")
        self._fh.flush()
