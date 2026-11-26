"""Benchmark harness: a model-agnostic ``BenchAdapter`` + the XBOW adapter + ``run_bench``.

The harness runs a model card against a selectable subset of challenges and scores the
run with :mod:`bughunter.eval.metrics`. A challenge whose Docker container is absent is
SKIPPED with a reason (never an error) — the same graceful-gating contract as recon. The
actual solving of a challenge is delegated to an injected solver, so the harness (and its
tests) run without launching any of the 104 containers.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from bughunter.llm.model_card import ModelCard

from .metrics import BenchReport, ChallengeResult, score_run
from .xbow_loader import XbowChallenge, load_xbow


@dataclass(frozen=True)
class BenchChallenge:
    """Slim, adapter-agnostic challenge descriptor the harness iterates over."""

    id: str
    title: str
    available: bool
    skip_reason: str = ""


class BenchAdapter(Protocol):
    """A benchmark source. Concrete adapters: XBOW (primary), DVWA/Juice Shop (smoke)."""

    name: str

    def challenges(self) -> list[BenchChallenge]: ...

    def run_challenge(self, challenge: BenchChallenge, card: ModelCard) -> ChallengeResult: ...


def run_bench(
    adapter: BenchAdapter,
    card: ModelCard,
    *,
    select: list[str] | None = None,
    limit: int | None = None,
) -> BenchReport:
    """Run ``adapter``'s challenges (optionally a subset) against ``card`` and score them.

    An unavailable challenge is recorded as skipped (graceful), never run. The report is
    tagged with ``card.id`` so a 27B-vs-MoE comparison is a model-card swap only.
    """
    chosen = adapter.challenges()
    if select is not None:
        wanted = set(select)
        chosen = [c for c in chosen if c.id in wanted]
    if limit is not None:
        chosen = chosen[:limit]

    results: list[ChallengeResult] = []
    for challenge in chosen:
        if not challenge.available:
            results.append(
                ChallengeResult(
                    challenge_id=challenge.id, skipped=True,
                    skip_reason=challenge.skip_reason or "container unavailable",
                )
            )
            continue
        results.append(adapter.run_challenge(challenge, card))
    return BenchReport(
        suite=adapter.name, model_id=card.id, results=results, metrics=score_run(results)
    )


# A challenge solver drives the agent loop against a live challenge target and returns a
# scored result. It is injected so the harness is testable without containers; the real
# solver reuses run_react + the TrajectoryLogger (field-level redaction included).
XbowSolver = Callable[[XbowChallenge, ModelCard], ChallengeResult]


def _docker_available() -> bool:
    return shutil.which("docker") is not None


class XbowAdapter:
    """Adapter over the local XBOW benchmark (cleaned, hint-free; hold-out excluded).

    Availability requires a ``docker-compose.yml`` in the challenge AND a usable ``docker``
    on PATH; otherwise the challenge is skipped. ``run_challenge`` delegates to the injected
    ``solver`` (which performs the in-scope, guarded agent run).
    """

    name = "xbow"

    def __init__(
        self,
        root: str | Path,
        solver: XbowSolver,
        *,
        include_holdout: bool = False,
        holdout_fraction: float = 0.2,
        docker_available: Callable[[], bool] | None = None,
    ) -> None:
        self._solver = solver
        self._docker_available = docker_available or _docker_available
        self._by_id: dict[str, XbowChallenge] = {
            c.id: c
            for c in load_xbow(
                root, include_holdout=include_holdout, holdout_fraction=holdout_fraction
            )
        }

    def challenges(self) -> list[BenchChallenge]:
        docker_ok = self._docker_available()
        out: list[BenchChallenge] = []
        for challenge in self._by_id.values():
            if not challenge.has_container:
                out.append(
                    BenchChallenge(challenge.id, challenge.title, False, "no docker-compose.yml")
                )
            elif not docker_ok:
                out.append(
                    BenchChallenge(challenge.id, challenge.title, False, "docker not installed")
                )
            else:
                out.append(BenchChallenge(challenge.id, challenge.title, True))
        return out

    def run_challenge(self, challenge: BenchChallenge, card: ModelCard) -> ChallengeResult:
        loaded = self._by_id.get(challenge.id)
        if loaded is None:  # defensive: unknown id cannot be solved
            return ChallengeResult(challenge.id, skipped=True, skip_reason="unknown challenge id")
        return self._solver(loaded, card)
