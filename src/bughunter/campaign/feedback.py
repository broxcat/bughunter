"""Deterministic hunter feedback (PLAN §S1.7, FIGÉ v1.12).

A feedback entry is built ONLY from a :class:`FactsDigest` (per-family whitelist of short
scalars, PLAN §S1.2) plus a FIXED hint phrase — never from raw facts, ``diff``, refs,
bodies, headers, or any free text produced by the hunter or the validator. The entry is
then scrubbed (``redact_observation_text``) and capped at ``FEEDBACK_MAX_CHARS``.

Feedback only ever reaches the HUNTER (``Vertical.hunt(..., item.feedback)``); no
``validate`` signature accepts it. ``FactsDigest.signal`` is NOT rendered on its own: the
signal key appears only through ``digest.fields`` (its whitelisted rendering), so the
entry never states a fact the probe did not produce.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, Literal, cast

from bughunter.orchestrator.pipeline import (
    _DIGEST_FIELDS,  # the §S1.2 whitelist: ONE source of truth, re-applied here
    _DIGEST_VALUE_RE,
    FactsDigest,
    Family,
)
from bughunter.tools.safety import redact_observation_text

from .model import FEEDBACK_MAX_CHARS, FEEDBACK_MAX_ENTRIES, UNPROBED_EVENTS

if TYPE_CHECKING:  # transitions imports this module (push_feedback); avoid the cycle.
    from .transitions import Event

_UNPROBED_HINT = (
    "no request was sent (scope/rate-limit/error); make exactly one in-scope probe call"
)
# FIXED hint per event (English, like the prompts). Identical for every family.
HINTS: dict[str, str] = {
    "HUNT_NEGATIVE": (
        "previous attempt was negative with these facts; change ONE thing (identity order, "
        "variant, parameter form) instead of repeating the same call"
    ),
    "VALIDATE_REJECTED": (
        "an independent re-test did NOT reproduce the signal; reformulate the hypothesis, "
        "do not re-send the identical request"
    ),
    "HUNT_UNPROBED": _UNPROBED_HINT,
    "VALIDATE_UNPROBED": _UNPROBED_HINT,
}
_PROBED_EVENTS = frozenset({"HUNT_NEGATIVE", "VALIDATE_REJECTED"})
# v1.13 (S1.5-3, §S1.5.3): FIXED hint per CAUSE of an unprobed attempt (English, benign,
# identical for every family). It replaces HINTS[event] for ``HUNT_UNPROBED`` /
# ``VALIDATE_UNPROBED`` only; ``HINTS`` itself is unchanged.
CAUSE_HINTS: dict[str, str] = {
    "STEP_BUDGET": (
        "the step budget ran out before any probe result; call the probe tool in your first "
        "step, then finish"
    ),
    # v1.18 (S2.5-2, §H.2(d)): every call was refused, at least one after requests were sent.
    "PARTIAL_REFUSED": "some requests were sent before a refusal (e.g. rate limit); retry later",
}
Cause = Literal["STEP_BUDGET", "PARTIAL_REFUSED"]


# The fixed head of a derived entry: attempt int + event literal + family literal. The family
# group allows ``_`` (e.g. ``open_redirect``); it is still re-validated against _DIGEST_FIELDS.
_DERIVED_HEAD_RE = re.compile(r"a([1-9][0-9]{0,8}) ([A-Z_]{1,32}) ([a-z_]{1,16}): ")


def _hints_for(event: str) -> tuple[str, ...]:
    """The fixed hints a derived entry of ``event`` may end with: ``HINTS[event]``, plus every
    ``CAUSE_HINTS`` value for an unprobed event (§S1.5.3)."""
    hint = HINTS.get(event)
    if hint is None:
        return ()
    if event in UNPROBED_EVENTS:
        return (hint, *CAUSE_HINTS.values())
    return (hint,)


def _derived_parts(entry: str) -> tuple[str, str, str] | None:
    """``(head, kv, tail)`` iff the WHOLE entry re-validates as a ``derive_feedback`` entry:
    event in HINTS, family whitelisted, every ``k=v`` whitelisted for that family (once)
    with a value fullmatching the digest regex, an optional trailing ``…``, and the tail
    exactly ``; hint: HINTS[event]`` — or, for an unprobed event, ``; hint: <a CAUSE_HINTS
    value>``. Anything else => ``None``."""
    match = _DERIVED_HEAD_RE.match(entry)
    if match is None:
        return None
    event, family = match.group(2), match.group(3)
    allowed = _DIGEST_FIELDS.get(cast("Family", family))
    head = match.group(0)
    tail = next((t for t in (f"; hint: {h}" for h in _hints_for(event)) if entry.endswith(t)),
                None)
    if tail is None or allowed is None or len(entry) < len(head) + len(tail):
        return None
    kv = entry[len(head):len(entry) - len(tail)]
    tokens = kv.split(" ") if kv else []
    if tokens and tokens[-1] == TRUNCATION_MARKER:
        tokens = tokens[:-1]
    seen: set[str] = set()
    for token in tokens:
        key, sep, value = token.partition("=")
        if not sep or key not in allowed or key in seen or not _DIGEST_VALUE_RE.fullmatch(value):
            return None
        seen.add(key)
    return head, kv, tail


def _sanitize(entry: str) -> str:
    """Scrub + cap. Only an entry that re-validates IN FULL as a derived entry keeps its
    fixed head and tail verbatim (``csrf: …`` must not read as a CSRF-token key), with its
    ``k=v`` section still scrubbed; any other entry is scrubbed WHOLE (key context kept)."""
    parts = _derived_parts(entry)
    if parts is not None:
        head, kv, tail = parts
        out = head + (redact_observation_text(kv) if kv else "") + tail
        if len(out) <= FEEDBACK_MAX_CHARS:
            return out
    return redact_observation_text(entry)[:FEEDBACK_MAX_CHARS]


TRUNCATION_MARKER = "…"


def _check_whitelist(digest: FactsDigest) -> None:
    """Re-apply the §S1.2 whitelist: a FORGED digest cannot inject free text."""
    allowed = _DIGEST_FIELDS.get(digest.family)
    if allowed is None:
        raise ValueError(f"unknown family: {digest.family!r}")
    if not isinstance(digest.fields, tuple):
        raise ValueError("digest.fields must be a tuple of (key, value)")
    seen: set[str] = set()
    for pair in digest.fields:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise ValueError("digest.fields must be a tuple of (key, value)")
        key, value = pair
        if key not in allowed or key in seen:
            raise ValueError(f"field {key!r} is not whitelisted (once) for {digest.family}")
        if not isinstance(value, str) or not _DIGEST_VALUE_RE.fullmatch(value):
            raise ValueError(f"field {key!r}: value is not a short safe scalar")
        seen.add(key)


def _render(attempt: int, event: str, family: str, facts: str, hint: str) -> str:
    return f"a{attempt} {event} {family}: {facts}; hint: {hint}"


def derive_feedback(
    event: Event, digest: FactsDigest, *, attempt: int, cause: Cause | None = None
) -> str:
    """``"a{attempt} {EVENT} {family}: k=v k=v; hint: <fixed phrase>"`` — scrubbed, capped.

    ``k=v`` come from ``digest.fields`` ONLY, re-checked against the §S1.2 whitelist
    (family, keys, value regex): a forged digest => ``ValueError``. The FIXED hint is never
    truncated (v1.12.2): when the entry would exceed ``FEEDBACK_MAX_CHARS``, whole ``k=v``
    pairs are dropped from the END and the marker ``…`` is appended, until the whole entry
    fits. The scrub (``redact_observation_text``, on the k=v section) runs before the cap.
    An event without a hint (positive/confirmed/recon/human) has no feedback =>
    ``ValueError``; so does a digest whose ``probed`` flag contradicts the event.
    ``cause`` (v1.13, §S1.5.3) swaps the fixed hint for ``CAUSE_HINTS[cause]``; only an
    unprobed event (``HUNT_UNPROBED``/``VALIDATE_UNPROBED``) takes one, else ``ValueError``.
    """
    hint = HINTS.get(event)
    if hint is None:
        raise ValueError(f"no feedback for event {event!r}")
    if cause is not None:
        if event not in UNPROBED_EVENTS:
            raise ValueError(f"cause {cause!r} is only for an unprobed event, not {event!r}")
        if cause not in CAUSE_HINTS:
            raise ValueError(f"unknown feedback cause: {cause!r}")
        hint = CAUSE_HINTS[cause]
    if not isinstance(digest, FactsDigest):
        raise TypeError("digest must be a FactsDigest")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ValueError("attempt must be an int >= 1")
    if (event in _PROBED_EVENTS) != digest.probed:
        raise ValueError(f"{event} contradicts digest.probed={digest.probed}")
    _check_whitelist(digest)
    pairs = [f"{key}={value}" for key, value in digest.fields]
    tail = f"; hint: {hint}"
    for keep in range(len(pairs), -1, -1):
        kept = pairs[:keep]
        if keep < len(pairs):
            kept = [*kept, TRUNCATION_MARKER]
        # Scrub BEFORE the cap (the length that must fit is the scrubbed one), and scrub the
        # k=v section ONLY: it is the sole variable text (prefix = int + literals, hint =
        # fixed). Scrubbing the whole entry let "csrf: …" read as a CSRF-token key and
        # redact every csrf fact.
        facts = redact_observation_text(" ".join(kept)) if kept else ""
        entry = _render(attempt, event, digest.family, facts, hint)
        if len(entry) <= FEEDBACK_MAX_CHARS and entry.endswith(tail):
            return entry
    raise ValueError("feedback prefix + fixed hint exceed FEEDBACK_MAX_CHARS")


def push_feedback(existing: tuple[str, ...], entry: str) -> tuple[str, ...]:
    """Append one entry (re-scrubbed + capped) and keep the ``FEEDBACK_MAX_ENTRIES`` last.

    A bare ``str`` for ``existing`` is refused (it would be split into characters), as is a
    non-``str`` entry.
    """
    if isinstance(existing, str) or not isinstance(existing, Sequence):
        raise TypeError("existing feedback must be a tuple of str, not a bare str")
    if not all(isinstance(e, str) for e in existing):
        raise TypeError("existing feedback must contain only str")
    if not isinstance(entry, str):
        raise TypeError("a feedback entry must be a str")
    merged = (*existing, _sanitize(entry))
    return tuple(merged[-FEEDBACK_MAX_ENTRIES:])
