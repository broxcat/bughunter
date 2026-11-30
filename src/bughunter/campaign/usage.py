"""Per-card token totals of ONE campaign (S2-4, PLAN §S2.6, invariant I37).

``bughunter campaign status <t> --tokens`` sums the SERVER-REPORTED usage
(``tokens.prompt`` / ``tokens.completion`` of each trajectory record, 0 when the server
omitted it) of the trajectory records whose ``run_id`` belongs to THIS campaign — the run
ids recorded in its ``campaign_cards.jsonl`` card uses (S2-3) —, grouped by ``model_id``.
Other campaigns and standalone commands of the same target share ``trajectories.jsonl``:
their records carry other run ids and are ignored.

Read-only and deterministic: no lock, no model, no network, no price table (prices are
provider-specific: out of a model-agnostic tool). The trajectory file is streamed
(possibly large) and read TOLERANTLY, like ``training.read_steps``: a line that cannot be
counted is skipped and COUNTED as malformed, never fatal. Unlike a middle line, a torn LAST
line (an append in progress or killed — ``memory.durable.torn_tail``) was never
acknowledged to its writer: it is skipped WITHOUT being counted, as the durable readers do.
A missing trajectory file means no step yet: every card at zero.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from bughunter.memory.durable import torn_tail

from .model import CardUse

__all__ = [
    "CampaignTokenUsage",
    "TokenTotals",
    "campaign_run_ids",
    "card_token_totals",
    "read_token_usage",
]


@dataclass(frozen=True)
class TokenTotals:
    """Server-reported usage of one card over a campaign: sums + number of records."""

    prompt: int = 0
    completion: int = 0
    steps: int = 0

    def add(self, prompt: int, completion: int) -> TokenTotals:
        return TokenTotals(self.prompt + prompt, self.completion + completion, self.steps + 1)

    def to_record(self) -> dict[str, int]:
        return {"prompt": self.prompt, "completion": self.completion, "steps": self.steps}


@dataclass(frozen=True)
class CampaignTokenUsage:
    """Totals per card id (first-use order, then any other ``model_id`` sorted) and the
    number of trajectory lines that could not be counted."""

    totals: dict[str, TokenTotals] = field(default_factory=dict)
    malformed: int = 0


def campaign_run_ids(uses: Sequence[CardUse]) -> frozenset[str]:
    """Every trajectory run id recorded by the campaign's card uses."""
    return frozenset(run_id for use in uses for _card, run_id in use.run_ids)


def _count(value: object) -> int | None:
    """A token count as the logger writes it (a non-negative int, never a bool)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _torn(raw: bytes) -> bool:
    """``durable.torn_tail`` on ONE line; a last line too deeply nested to decode is torn
    too (its ``RecursionError`` is never a traceback). Lines ending in ``\\n`` are never
    decoded here."""
    try:
        return torn_tail(raw)
    except RecursionError:
        return True


def read_token_usage(uses: Sequence[CardUse], trajectories: Path) -> CampaignTokenUsage:
    """Stream ``trajectories`` and total the usage of the records of ``uses``' run ids.

    Every card named by a card use is present (zero when it logged nothing — e.g. a
    ``reroute`` execution that stopped before any step). A record of another run is ignored
    without inspection beyond its ``run_id``. Counted as malformed: a non-torn line that is
    not UTF-8 JSON, not an object or without a non-empty ``run_id`` string (it cannot be
    attributed), and a record of this campaign whose ``step`` / ``model_id`` / ``tokens``
    are invalid. A repeated ``(run_id, step)`` keeps its first valid occurrence, like
    ``training.read_steps`` (a hand-duplicated line is not counted twice, nor as malformed).
    ``OSError`` other than a missing file propagates (the caller reports it).
    """
    run_ids = campaign_run_ids(uses)
    totals: dict[str, TokenTotals] = {}
    for use in uses:
        for card, _run_id in use.run_ids:
            totals.setdefault(card, TokenTotals())
    extra: dict[str, TokenTotals] = {}
    seen: set[tuple[str, int]] = set()
    malformed = 0
    try:
        fh = trajectories.open("rb")
    except FileNotFoundError:
        return CampaignTokenUsage(totals, 0)
    with fh:
        for raw in fh:
            if not raw.strip() or _torn(raw):
                continue  # blank, or a torn last line (never acknowledged): not counted
            try:
                record = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                malformed += 1
                continue
            run_id = record.get("run_id") if isinstance(record, dict) else None
            if not isinstance(run_id, str) or not run_id:
                malformed += 1
                continue
            if run_id not in run_ids:
                continue  # another campaign / a standalone command: not ours
            model_id, tokens = record.get("model_id"), record.get("tokens")
            step = _count(record.get("step"))
            if (step is None or not isinstance(model_id, str) or not model_id
                    or not isinstance(tokens, dict)):
                malformed += 1
                continue
            prompt, completion = _count(tokens.get("prompt")), _count(tokens.get("completion"))
            if prompt is None or completion is None:
                malformed += 1
                continue
            if (run_id, step) in seen:
                continue  # a repeated step: the first occurrence wins
            seen.add((run_id, step))
            bucket = totals if model_id in totals else extra
            bucket[model_id] = bucket.get(model_id, TokenTotals()).add(prompt, completion)
    totals.update(sorted(extra.items()))
    return CampaignTokenUsage(totals, malformed)


def card_token_totals(uses: Sequence[CardUse], trajectories: Path) -> dict[str, TokenTotals]:
    """PLAN §S2.6 signature: the per-card totals of :func:`read_token_usage`."""
    return read_token_usage(uses, trajectories).totals
