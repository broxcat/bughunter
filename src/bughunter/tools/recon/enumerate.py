"""recon_probe — deterministic endpoint enumeration over a curated candidate list.

No LLM, no fuzzing: it GETs a fixed set of candidate paths and classifies each by the
observed status (absent vs present, and auth-required when the anonymous read is 401/403).
Object-id endpoints are reported with a ``{id}`` template so the hunter can target them.
"""

from __future__ import annotations

import time
from typing import Any

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, ScopeViolation, ToolResult, cap_summary, write_raw
from ..http import HttpClient, HttpResponse
from .candidates import CANDIDATES


class ReconProbe:
    name = "recon_probe"
    category: TestCategory = "ACTIVE_SCANNING"

    def __init__(self, http: HttpClient, *, backoff_s: float = 1.05, max_backoff: int = 5) -> None:
        self._http = http
        self._backoff_s = backoff_s
        self._max_backoff = max_backoff

    def _get(self, url: str) -> HttpResponse:
        """GET, backing off when the scope guard throttles (recon makes many requests)."""
        for attempt in range(self._max_backoff + 1):
            try:
                return self._http.get(url, self.category)
            except ScopeViolation as sv:
                if sv.decision.reason != "RATE_LIMITED" or attempt == self._max_backoff:
                    raise
                time.sleep(self._backoff_s)
        raise RuntimeError("unreachable")

    def run(self, args: dict[str, Any], guard: ScopeGuard, ctx: RunCtx) -> ToolResult:
        del guard
        base = str(args["base"]).rstrip("/")
        endpoints: list[dict[str, Any]] = []
        raw_lines: list[str] = []
        for template, method, has_id in CANDIDATES:
            probe_path = template.replace("{id}", "1") if has_id else template
            resp = self._get(f"{base}{probe_path}")
            raw_lines.append(f"GET {probe_path} -> {resp.status}")
            if resp.status == 404:
                continue
            endpoints.append(
                {
                    "method": method,
                    "url": f"{base}{template}",
                    "path": template,
                    "auth": resp.status in (401, 403),
                    "has_id": has_id,
                    "status": resp.status,
                }
            )
        raw_ref = write_raw(ctx, self.name, "\n".join(raw_lines), "txt")
        facts: dict[str, Any] = {"endpoints": endpoints, "count": len(endpoints)}
        lines = [f"recon_probe {base}: {len(endpoints)} endpoint(s)"]
        lines += [f"  {e['method']} {e['path']} auth={e['auth']}" for e in endpoints]
        summary, truncated = cap_summary("\n".join(lines), ctx)
        return ToolResult(
            tool=self.name, summary=summary, facts=facts, raw_ref=raw_ref, truncated=truncated
        )
