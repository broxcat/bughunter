"""Cost control of ONE model-driven command (CC1, PLAN §CC1): the hard cap of the run and the
early stop of a track that learns nothing.

A TRACK is one ``run_react`` call: one goal. It PROGRESSES when a step brings an observation
it has not had yet. Two observations are the same when they differ only by what the model
itself sent, by a token holding a digit (time, counter, id, nonce, evidence file name) or by
a long opaque token. So the same refusal repeated, or one error page under many URLs, is not
progress, while a verifier that refuses for a NEW reason is: a predicate not satisfied YET is
work, not a failure. A finding the verifier ACCEPTED under an id not seen yet is progress
whatever its text; a draft emitted again is not when the ledger gives it the same id (BH25.1:
its title names the parameter). Pure: no I/O, no network; the clock is injected.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

from bughunter.llm import ModelCard, ToolCall, canonical_action_json
from bughunter.llm.cost import RunCost, money
from bughunter.security.cost import PICO_PER_MICRO, micro_units

StopKind = Literal["cost_cap", "early_stop"]
STOPPED_TOOL = "<stopped>"           # the pseudo-action of the step that logs the reason

DEFAULT_STALL_CALLS = 40             # MAPTA; above MAX_STEPS_CAP, see PLAN §CC1.5
DEFAULT_STALL_COST = "0.30"
DEFAULT_STALL_SECONDS = 300
MAX_NOVEL_PER_ACTION = 3             # the very same call cannot "progress" forever
_MIN_ECHO = 4                        # shorter sent values are not masked

_VOLATILE = re.compile(r"[A-Za-z0-9_\-]*\d[A-Za-z0-9_\-]*|[A-Za-z0-9_\-]{24,}")


@dataclass(frozen=True)
class TrackLimits:
    """What a track may use SINCE ITS LAST PROGRESS; ``None`` = that threshold is off."""

    tool_calls: int | None = DEFAULT_STALL_CALLS
    cost: int | None = None          # pico-units
    seconds: int | None = DEFAULT_STALL_SECONDS


def _leaves(value: object) -> Iterator[str]:
    """Every string of ``value``; an explicit stack: no nesting makes it raise."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _sent(args: dict[str, Any]) -> list[str]:
    """What the model sent that a target may echo, longest first."""
    out: set[str] = set()
    for text in _leaves(args):
        out.add(text)
        try:
            url = urlsplit(text)
            out |= {url.path, url.query, *(v for _, v in parse_qsl(url.query))}
        except ValueError:
            continue
    out |= {unquote(text) for text in out}
    return sorted((t for t in out if len(t) >= _MIN_ECHO), key=lambda t: (-len(t), t))


def fingerprint(call: ToolCall, summary: str, facts: dict[str, Any]) -> tuple[object, ...]:
    """What the step taught: tool, HTTP status, id of the finding it recorded (``None`` unless
    the verifier accepted one), masked observation."""
    for text in _sent(call.args):
        summary = summary.replace(text, "\0")
    finding = facts.get("finding_id") if facts.get("accepted") is True else None
    return call.tool, str(facts.get("status")), finding, _VOLATILE.sub("#", summary)


class Track:
    """The progress of one ``run_react`` call."""

    def __init__(self, control: RunControl, label: str) -> None:
        self._control = control
        self._label = label
        self._seen: set[tuple[object, ...]] = set()
        self._novel: Counter[str] = Counter()
        self._calls = 0
        self._mark()

    def _mark(self) -> None:
        self._calls, self._spent = 0, self._control.spent()
        self._since = self._control.clock()

    def observe(self, call: ToolCall, summary: str, facts: dict[str, Any] | None) -> None:
        """One tool call is over; ``facts`` ``None`` = it returned no observation (refused by
        the guard, failed, unknown tool): never a progress."""
        self._calls += 1
        if facts is None:
            return
        seen = fingerprint(call, summary, facts)
        try:
            action = canonical_action_json(call)
        except RecursionError:     # too deep to serialise: such calls share ONE allowance
            action = call.tool
        if seen not in self._seen and self._novel[action] < MAX_NOVEL_PER_ACTION:
            self._seen.add(seen)
            self._novel[action] += 1
            self._mark()

    def stop(self) -> tuple[StopKind, str] | None:
        """Checked before each model call: why the track ends here, or ``None``."""
        run, limits = self._control.cost, self._control.limits
        if run is not None and run.refused is not None:
            return "cost_cap", run.reason()
        spent = self._control.spent() - self._spent
        seconds = self._control.clock() - self._since
        over: list[str] = []
        if limits.tool_calls is not None and self._calls >= limits.tool_calls:
            over.append(f"{self._calls} tool call(s) >= {limits.tool_calls}")
        if limits.cost is not None and run is not None and spent >= limits.cost:
            over.append(f"{money(spent)} >= {money(limits.cost)} {run.currency}")
        if limits.seconds is not None and seconds >= limits.seconds:
            over.append(f"{int(seconds)} s >= {limits.seconds} s")
        if not over:
            return None
        reason = "no progress since the last new observation: " + ", ".join(over)
        self._control.stops.append(f"{self._label}: {reason}")
        return "early_stop", reason


@dataclass
class RunControl:
    """The cost control of one command, handed to every ``run_react`` it makes."""

    limits: TrackLimits = field(default_factory=TrackLimits)
    cost: RunCost | None = None                         # None: a card without a tariff
    clock: Callable[[], float] = time.monotonic
    stops: list[str] = field(default_factory=list)      # early stops, in order

    @classmethod
    def for_card(cls, card: ModelCard, *, max_cost: str | None = None,
                 stall_calls: int = DEFAULT_STALL_CALLS, stall_cost: str | None = None,
                 stall_seconds: int = DEFAULT_STALL_SECONDS) -> RunControl:
        """From the command line; a ``ValueError`` (fixed text, flag named) is a usage error.
        A zero turns an early-stop threshold off; ``--max-cost`` must be above 0."""
        cap = _amount("--max-cost", max_cost)
        stall = _amount("--stall-cost", DEFAULT_STALL_COST if stall_cost is None else stall_cost)
        if cap == 0:
            raise ValueError("--max-cost must be above 0")
        for flag, number in (("--stall-calls", stall_calls), ("--stall-seconds", stall_seconds)):
            if number < 0:
                raise ValueError(f"{flag} must be 0 (off) or more")
        if card.tariff is None and (max_cost is not None or stall_cost is not None):
            raise ValueError("--max-cost and --stall-cost need a model card with a `tariff` "
                             "(a free model declares an explicit \"0\")")
        run = None if card.tariff is None else RunCost(currency=card.tariff.currency, cap=cap)
        return cls(TrackLimits(stall_calls or None, stall or None, stall_seconds or None), run)

    def spent(self) -> int:
        return 0 if self.cost is None else self.cost.spent

    def track(self, label: str) -> Track:
        return Track(self, label)

    @property
    def capped(self) -> bool:
        return self.cost is not None and self.cost.refused is not None

    def summary(self) -> list[str]:
        """The lines a command prints at its end (nothing without a tariff nor a stop)."""
        lines = [f"early stop: {text}" for text in self.stops]
        if self.cost is not None:
            lines.append(f"model cost: {money(self.cost.spent)} {self.cost.currency}, "
                         f"{self.cost.calls} call(s), {self.cost.estimated_calls} estimated")
            if self.capped:
                lines.append(f"stopped: {self.cost.reason()}; everything found so far is saved "
                             "(--max-cost)")
        return lines


def _amount(flag: str, value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return micro_units(value) * PICO_PER_MICRO
    except ValueError:
        raise ValueError(f"{flag} must be an amount such as 2 or 0.50") from None


__all__ = ["DEFAULT_STALL_CALLS", "DEFAULT_STALL_COST", "DEFAULT_STALL_SECONDS",
           "MAX_NOVEL_PER_ACTION", "STOPPED_TOOL", "RunControl", "StopKind", "Track",
           "TrackLimits", "fingerprint"]
