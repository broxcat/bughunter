"""Bounded-concurrency lane dispatcher (PLAN §BH85.5, I1137).

Hard invariants:
- at most ``concurrency`` specialists in flight at any instant;
- a wall ``timeout_seconds`` per dispatch attempt;
- on timeout/exception, retry up to ``max_retries`` then ``status="gave_up"`` —
  ``attempts ∈ 1..(1+max_retries)``, NEVER an infinite loop;
- the dispatcher NEVER calls a model itself — it only calls the injected ``run_specialist``
  (a deterministic stub in tests, the ReAct/vertical wrapper in prod, PLAN §BH85.11 hyp. 1498);
- ``DispatchResult.error`` is the exception CLASS name ONLY, never ``str(exc)`` (secret-free,
  hyp. 1501);
- the returned list is deterministically ordered by ``wstg_id``.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal, Protocol

from bughunter.memory import Finding

from .schema import Lane, LaneLead

DispatchStatus = Literal["done", "timeout", "gave_up", "skipped"]


@dataclass(frozen=True)
class LaneDispatch:
    """One lane + the leads already filtered to it."""

    lane: Lane
    leads: tuple[LaneLead, ...]


@dataclass(frozen=True)
class DispatchResult:
    """Outcome of dispatching one lane (PLAN §BH85.5)."""

    lane: str  # wstg_id
    status: DispatchStatus
    findings: tuple[Finding, ...]
    attempts: int  # 1..(1+max_retries); a hard bound, never infinite
    error: str | None  # exception class name, never str(exc)


class RunSpecialist(Protocol):
    """Run ONE lane specialist and return its findings. Injected — never a model call here."""

    def __call__(self, dispatch: LaneDispatch) -> tuple[Finding, ...]: ...


class _TimedOut(Exception):
    """Internal: an attempt exceeded its wall timeout."""


def _call_with_timeout(
    run_specialist: RunSpecialist, dispatch: LaneDispatch, timeout_seconds: float
) -> tuple[Finding, ...]:
    """Run ``run_specialist(dispatch)`` with a wall timeout.

    The call runs in a daemon thread joined for ``timeout_seconds``; on expiry ``_TimedOut`` is
    raised and the (uninterruptible) thread is abandoned — the dispatcher never blocks on it.
    An exception raised by the specialist is re-raised to the caller.
    """
    box: dict[str, object] = {}

    def target() -> None:
        try:
            box["ok"] = run_specialist(dispatch)
        except BaseException as exc:  # noqa: BLE001 - re-raised verbatim to the worker
            box["err"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        raise _TimedOut
    if "err" in box:
        exc = box["err"]
        assert isinstance(exc, BaseException)
        raise exc
    result = box.get("ok", ())
    assert isinstance(result, tuple)
    return result


def _run_dispatch(
    dispatch: LaneDispatch,
    run_specialist: RunSpecialist,
    *,
    timeout_seconds: float,
    max_retries: int,
    gate: threading.Semaphore,
) -> DispatchResult:
    """The bounded retry loop for ONE dispatch. ``attempts`` is hard-bounded by construction."""
    wstg = dispatch.lane.wstg_id
    last_status: DispatchStatus = "gave_up"
    last_error: str | None = None
    total_attempts = 1 + max(0, max_retries)
    for attempt in range(1, total_attempts + 1):
        with gate:  # bounds the in-flight specialists to `concurrency`
            try:
                findings = _call_with_timeout(run_specialist, dispatch, timeout_seconds)
            except _TimedOut:
                last_status, last_error = "timeout", None
                continue
            except BaseException as exc:  # noqa: BLE001 - class name only, never str(exc)
                last_status, last_error = "gave_up", type(exc).__name__
                continue
            return DispatchResult(
                lane=wstg, status="done", findings=findings, attempts=attempt, error=None
            )
    # Exhausted every attempt: a timeout on the last try is still a give-up (bounded).
    return DispatchResult(
        lane=wstg,
        status="gave_up" if last_status == "timeout" else last_status,
        findings=(),
        attempts=total_attempts,
        error=last_error,
    )


def dispatch_lanes(
    dispatches: Sequence[LaneDispatch],
    *,
    run_specialist: RunSpecialist,
    concurrency: int,
    timeout_seconds: float,
    max_retries: int,
) -> list[DispatchResult]:
    """Dispatch every lane under a hard concurrency bound (PLAN §BH85.5, I1137).

    Each dispatch runs its bounded retry loop in a worker thread; a shared semaphore of size
    ``concurrency`` guarantees at most ``concurrency`` specialists run at once. The result list
    is ordered by ``wstg_id``. ``concurrency``/``timeout_seconds`` are assumed already validated
    by the caller (> 0); ``max_retries >= 0``.
    """
    if not dispatches:
        return []
    workers = max(1, concurrency)
    gate = threading.Semaphore(workers)
    results: list[DispatchResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(
                _run_dispatch,
                dispatch,
                run_specialist,
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
                gate=gate,
            )
            for dispatch in dispatches
        ]
        for future in futures:
            results.append(future.result())
    return sorted(results, key=lambda result: result.lane)
