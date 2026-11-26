"""Benchmark metrics (PLAN §10) — model-agnostic scoring over challenge results.

Success is ground truth: a challenge counts as SOLVED only when evidence was effectively
captured (a flag match / captured diff), never because the agent *claimed* it. A claim
without captured evidence is a FALSE POSITIVE — the metric the anti-hallucination design
exists to drive down.

Metrics: solve-rate, steps-to-solution, false-positive rate, cost (tokens + wall-clock),
context-overflow rate. All are pure functions of a list of :class:`ChallengeResult`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from statistics import mean


@dataclass(frozen=True)
class ChallengeResult:
    """Outcome of ONE benchmark challenge run.

    ``verified_solved`` is ground truth (captured flag/diff). ``claimed_solved`` is what
    the agent asserted. A false positive is ``claimed_solved and not verified_solved``.
    A ``skipped`` challenge (e.g. its container is absent) is excluded from every rate.
    """

    challenge_id: str
    skipped: bool = False
    skip_reason: str = ""
    claimed_solved: bool = False
    verified_solved: bool = False
    steps: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    wall_clock_s: float = 0.0
    context_overflow: bool = False

    @property
    def false_positive(self) -> bool:
        return self.claimed_solved and not self.verified_solved

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass(frozen=True)
class BenchMetrics:
    """Aggregate metrics over the ATTEMPTED (non-skipped) challenges."""

    total: int
    skipped: int
    attempted: int
    solved: int
    solve_rate: float
    mean_steps_to_solution: float | None
    claims: int
    false_positives: int
    false_positive_rate: float
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    wall_clock_s: float
    context_overflows: int
    context_overflow_rate: float

    def as_dict(self) -> dict[str, object]:
        return {
            "total": self.total,
            "skipped": self.skipped,
            "attempted": self.attempted,
            "solved": self.solved,
            "solve_rate": round(self.solve_rate, 4),
            "mean_steps_to_solution": (
                None if self.mean_steps_to_solution is None
                else round(self.mean_steps_to_solution, 2)
            ),
            "claims": self.claims,
            "false_positives": self.false_positives,
            "false_positive_rate": round(self.false_positive_rate, 4),
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "wall_clock_s": round(self.wall_clock_s, 3),
            "context_overflows": self.context_overflows,
            "context_overflow_rate": round(self.context_overflow_rate, 4),
        }


def _rate(numerator: int, denominator: int) -> float:
    """Safe rate: 0.0 when there is nothing to divide by (never a ZeroDivisionError)."""
    return numerator / denominator if denominator else 0.0


def score_run(results: list[ChallengeResult]) -> BenchMetrics:
    """Aggregate per-challenge results into :class:`BenchMetrics`.

    Rates are computed over ATTEMPTED challenges (skipped ones are excluded), except the
    false-positive rate which is over the CLAIMS (how many assertions were wrong).
    """
    attempted = [r for r in results if not r.skipped]
    solved = [r for r in attempted if r.verified_solved]
    claims = [r for r in attempted if r.claimed_solved]
    false_positives = [r for r in attempted if r.false_positive]
    overflows = [r for r in attempted if r.context_overflow]
    solved_steps = [r.steps for r in solved]

    return BenchMetrics(
        total=len(results),
        skipped=len(results) - len(attempted),
        attempted=len(attempted),
        solved=len(solved),
        solve_rate=_rate(len(solved), len(attempted)),
        mean_steps_to_solution=(mean(solved_steps) if solved_steps else None),
        claims=len(claims),
        false_positives=len(false_positives),
        false_positive_rate=_rate(len(false_positives), len(claims)),
        prompt_tokens=sum(r.prompt_tokens for r in attempted),
        completion_tokens=sum(r.completion_tokens for r in attempted),
        total_tokens=sum(r.total_tokens for r in attempted),
        wall_clock_s=sum(r.wall_clock_s for r in attempted),
        context_overflows=len(overflows),
        context_overflow_rate=_rate(len(overflows), len(attempted)),
    )


@dataclass(frozen=True)
class BenchReport:
    """A scored benchmark run, tagged with the model-card id (model-agnostic)."""

    suite: str
    model_id: str
    results: list[ChallengeResult] = field(default_factory=list)
    metrics: BenchMetrics | None = None

    def render(self) -> str:
        m = self.metrics or score_run(self.results)
        lines = [
            f"benchmark: {self.suite}   model: {self.model_id}",
            f"  challenges: {m.total}  attempted: {m.attempted}  skipped: {m.skipped}",
            f"  solve-rate: {m.solve_rate:.1%} ({m.solved}/{m.attempted})",
            (
                "  steps-to-solution (mean): "
                + ("n/a" if m.mean_steps_to_solution is None else f"{m.mean_steps_to_solution:.1f}")
            ),
            f"  false-positive rate: {m.false_positive_rate:.1%} "
            f"({m.false_positives}/{m.claims} claims)",
            f"  cost: {m.total_tokens} tokens ({m.prompt_tokens}p+{m.completion_tokens}c), "
            f"{m.wall_clock_s:.1f}s",
            f"  context-overflow rate: {m.context_overflow_rate:.1%} "
            f"({m.context_overflows}/{m.attempted})",
        ]
        if m.skipped:
            skipped = [r for r in self.results if r.skipped]
            lines.append(f"  skipped: {', '.join(r.challenge_id for r in skipped)}")
        return "\n".join(lines)
