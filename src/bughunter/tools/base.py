"""Tool contract shared by every bughunter tool.

A tool NEVER lets raw output reach the LLM: the full raw bytes are written to disk
(``raw_dir``), and only a deterministic, credential-scrubbed ``summary`` capped to
``tool_output_max_tokens`` is returned for context. The token count is MODEL-BOUND:
``RunCtx.count_tokens`` is injected by the orchestrator from the active model card's
counter, never a private heuristic.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from bughunter.memory.replay import ReplayProof
from bughunter.security import Decision, ScopeGuard
from bughunter.security.policy import TestCategory


class ScopeViolation(RuntimeError):
    """Raised when a tool tries to act without an allowing :class:`Decision`."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(f"scope denied [{decision.reason}]: {decision.detail}")


@dataclass(frozen=True)
class Identity:
    """An authenticated identity. ``headers`` carry its credential (e.g. a bearer).

    Tools receive identities by LABEL (via a :class:`SessionStore`), so a raw token
    never travels through a tool-call's ``args`` and never reaches a trajectory.
    """

    label: str
    headers: dict[str, str]
    # BH77 (PLAN §BH77.2): "" when it can be carried as written, else why not: a reason of the
    # closed list, never a value. Set by ``parse_identities``; not part of what it IS.
    defect: str = field(default="", compare=False)


class SessionStore:
    """Holds identities by label for the duration of a run."""

    def __init__(self) -> None:
        self._by_label: dict[str, Identity] = {}

    def set(self, identity: Identity) -> None:
        self._by_label[identity.label] = identity

    def get(self, label: str) -> Identity:
        try:
            return self._by_label[label]
        except KeyError:
            raise KeyError(f"unknown identity label: {label!r}") from None


@dataclass
class ToolResult:
    """What a tool returns. ``summary`` is scrubbed and ≤ ``tool_output_max_tokens``."""

    tool: str
    summary: str
    facts: dict[str, Any]
    raw_ref: str
    truncated: bool
    # RE1: the replayable proof of a POSITIVE probe. Never in ``facts`` (MCP output unchanged).
    replay: ReplayProof | None = None

    def facts_with_proof(self) -> dict[str, Any]:
        return self.facts if self.replay is None else {**self.facts, "replay": self.replay}


@dataclass(frozen=True)
class SentRequest:
    """What the caller handed to ``HttpClient.request`` (IN MEMORY only: may hold secrets)."""

    method: str
    url: str
    headers: Mapping[str, str] = field(repr=False)
    content: bytes | None = field(repr=False)


@dataclass(frozen=True)
class Exchange:
    """A sent request + the compact reference of its response (no body kept)."""

    sent: SentRequest
    status: int
    length: int
    sha256: str
    elapsed_ms: int


@dataclass
class RunCtx:
    """Per-run context handed to every tool call."""

    target: str
    raw_dir: Path
    tool_output_max_tokens: int
    count_tokens: Callable[[str], int]
    clock: Callable[[], float] = time.time
    # RE1: resolved artefact path -> its exchange, for THIS run (in memory, never persisted).
    exchanges: dict[str, Exchange] = field(default_factory=dict, repr=False)


@runtime_checkable
class Tool(Protocol):
    """Uniform tool interface. Every network egress inside ``run`` goes through ``guard``."""

    name: str
    category: TestCategory

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult: ...


def write_raw(ctx: RunCtx, tool: str, data: bytes | str, ext: str) -> str:
    """Write raw tool output to ``bughunter_<target>/raw/<tool>/`` and return its path."""
    directory = ctx.raw_dir / tool
    directory.mkdir(parents=True, exist_ok=True)
    stamp = f"{ctx.clock():.6f}".replace(".", "_")
    path = directory / f"{stamp}-{uuid.uuid4().hex[:8]}.{ext}"
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    return str(path)


_TRUNCATION_MARKER = "\n…[truncated — fetch_raw for the full output]"


def cap_summary(text: str, ctx: RunCtx) -> tuple[str, bool]:
    """Truncate ``text`` to fit ``tool_output_max_tokens`` using the model-bound counter."""
    if ctx.count_tokens(text) <= ctx.tool_output_max_tokens:
        return text, False
    cut = text
    # Geometric shrink; the counter is the single source of truth for the budget.
    while cut and ctx.count_tokens(cut + _TRUNCATION_MARKER) > ctx.tool_output_max_tokens:
        cut = cut[: max(1, int(len(cut) * 0.8))]
        if len(cut) == 1:
            break
    return cut + _TRUNCATION_MARKER, True


# Convenience default for simple token accounting in tests / offline use. This is NOT
# used for LLM budgeting (that path is model-bound via make_counter); it only lets a
# tool be exercised without a live tokenizer. Orchestrator always injects the real one.
def whitespace_token_count(text: str) -> int:
    return len(text.split())
