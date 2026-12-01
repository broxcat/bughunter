"""The per-request audit hook (S4-6, PLAN « Incrément S4 » §S4.16.2) — PURE: no I/O.

A :class:`RequestAudit` is what ``tools/http.py`` (``HttpClient.request``) and the recon
launcher (``orchestrator/recon_pipeline._GuardedRunner.run``) tell about EVERY target request
and EVERY recon tool launch presented to them: allowed (a write-ahead ``send``/``start``
record, durable BEFORE the transport / the tool), refused or halted. The guard itself never
calls it: ``ScopeGuard.audit`` is only a public slot (``None`` => no journal at all, the
attended code path). The one implementation is ``tools.requestlog.RequestJournal``,
activated by the unattended child only.

The audit decides NOTHING: it never turns a refusal into anything else and never relaxes a
check. ``before_send``/``before_launch`` are the only methods that raise — a
``Halt("JOURNAL_UNAVAILABLE")`` (fail closed: no request without its record); every other
method swallows its own failure and marks the journal broken, so the NEXT ``before_*`` halts.

``reason`` is the guard's ``Decision.reason`` typed ``str`` (this module does not import
``scope_guard``: no cycle). Imports ⊆ {``__future__``, ``typing``, ``.policy``}.
"""

from __future__ import annotations

from typing import Protocol

from .policy import TestCategory


class RequestAudit(Protocol):
    """The journal of target requests and recon launches (local audit, never notified)."""

    def before_send(self, *, method: str, url: str, category: TestCategory,
                    mutating: bool) -> int:
        """Durable ``request/send`` record BEFORE the transport; returns its ``seq``.
        A failed write or a broken journal => ``Halt("JOURNAL_UNAVAILABLE")``."""
        ...

    def after_send(self, seq: int, *, status: int | None, error: str | None,
                   elapsed_ms: int) -> None:
        """``request/done`` record of ``seq``; never raises (failure => broken)."""
        ...

    def refused(self, *, method: str, url: str, category: TestCategory, mutating: bool,
                reason: str, halt: bool) -> None:
        """``request/refused`` (``halt`` False) or ``request/halted`` (``halt`` True); never
        raises (a refusal / halt is neither blocked nor transformed)."""
        ...

    def before_launch(self, *, tool: str) -> int:
        """Durable ``launch/start`` record BEFORE the tool runs; like :meth:`before_send`."""
        ...

    def after_launch(self, seq: int, *, returncode: int | None, error: str | None,
                     elapsed_ms: int, charged: int) -> None:
        """``launch/done`` record of ``seq``; like :meth:`after_send`."""
        ...

    def launch_refused(self, *, tool: str, reason: str, halt: bool) -> None:
        """``launch/refused`` | ``launch/halted``; like :meth:`refused`."""
        ...


__all__ = ["RequestAudit"]
