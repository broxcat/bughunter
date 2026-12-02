"""Deterministic, NON-LLM recon pipeline (inspired by Agentic-Bug-Hunter's recon).

subdomain enum (subfinder) -> live hosts (httpx) -> URL/endpoint crawl (katana, gau) ->
optional light signal sweep (nuclei). Every discovered host/URL is re-checked against the
scope guard before it is probed or recorded, and the structured result is written to
``endpoints.jsonl``. It burns NO model tokens.

Graceful gating: any absent tool is a skipped step with a logged note; the pipeline still
records the scope seeds, so ``recon`` always produces an ``endpoints.jsonl``.

Halts (S4-1, §S4.4.4): the pipeline wraps whatever runner it is given in ONE
:class:`_GuardedRunner`, so every tool launch passes ``guard.check_launch`` first — a
kill-switch / stop request raises :class:`Halt` (the tool is never launched), any other
refusal is a ``returncode=126`` result. Passing a raw runner cannot bypass it.
Per-launch journal (S4-6, §S4.16.2): when the guard carries an ``audit`` (unattended child
only), a refusal / halt is journaled before today's outcome, and an allowed launch gets a
DURABLE ``start`` record BEFORE the tool, then a ``done`` record in every case.
"""

from __future__ import annotations

import math
import re
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from urllib.parse import urlsplit

from bughunter.memory import Endpoint, Memory
from bughunter.security import Halt, HourlyCap, RequestAudit, Scope, ScopeGuard, halt_for
from bughunter.tools.base import RunCtx
from bughunter.tools.recon.external import (
    CommandResult,
    CommandRunner,
    ReconIdentity,
    ReconStep,
    SubprocessRunner,
    run_gau,
    run_httpx,
    run_katana,
    run_nuclei,
    run_subfinder,
)

# Bound the crawl fan-out so a large live surface cannot explode the step count.
_MAX_CRAWL_TARGETS = 25
# A path segment that is all digits or a UUID is treated as an object id (IDOR candidate).
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})$")


@dataclass
class ReconReport:
    """What the deterministic recon produced, for the CLI summary + status line."""

    steps: list[ReconStep]
    endpoints: list[Endpoint]
    hosts: list[str]
    scope_assets: int = 0

    def tool_lines(self) -> list[str]:
        lines = []
        for step in self.steps:
            if step.ran:
                lines.append(f"  [ran ] {step.tool}: {step.note}")
            else:
                lines.append(f"  [skip] {step.tool}: {step.note}")
        return lines


def _monotonic() -> float:
    """The recon duration clock (a seam: tests inject theirs)."""
    return time.monotonic()


class _GuardedRunner:
    """The ONE launch gate of the pipeline: ``check_launch`` before every ``run``.

    Unattended (the guard's halt source has an ``hourly`` cap, S4-2, §S4.4.5): after each
    tool — whatever its outcome — ``ceil(rate × duration)`` requests are CHARGED to the cap
    (never refused: the margin was checked once, before the asset's dispatch; checking
    between two tools would loop forever on a recon longer than the cap, hyp. 132). The
    duration is measured on a MONOTONIC clock; the booked timestamps are the cap's own. A
    charge that fails (unreadable cap) is ``Halt(RATE_CAP)`` — unless an exception is already
    in flight from the tool (``Halt``, ``KeyboardInterrupt``…), which is never masked."""

    def __init__(self, runner: CommandRunner, guard: ScopeGuard, rate: int, *,
                 monotonic: Callable[[], float] | None = None) -> None:
        self._runner = runner
        self._guard = guard
        self._rate = rate  # requests/s the tools are throttled to (S4-2: hourly charge)
        self._monotonic = monotonic if monotonic is not None else _monotonic

    def available(self, tool: str) -> bool:
        return self._runner.available(tool)  # a PATH lookup, not an egress

    def run(
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
        env: Mapping[str, str] | None = None, cwd: str | None = None,
    ) -> CommandResult:
        audit = self._guard.audit  # S4-6: the unattended journal; None => today's code path
        decision = self._guard.check_launch("ACTIVE_SCANNING")
        if not decision.allow:
            halting = self._guard.is_halt(decision)
            if audit is not None:  # journaled, then EXACTLY today's outcome
                audit.launch_refused(tool=_tool_name(argv), reason=decision.reason,
                                     halt=halting)
            if halting:
                raise halt_for(decision)  # never launched
            return CommandResult(present=True, returncode=126, stdout="",
                                 stderr=f"refused [{decision.reason}]")
        hourly = self._guard.halts.hourly if self._guard.halts is not None else None
        if audit is not None:
            return self._audited_run(audit, hourly, argv, stdin=stdin, timeout=timeout,
                                     env=env, cwd=cwd)
        if hourly is None:
            return self._launch(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        started = self._monotonic()
        try:
            result = self._launch(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        except BaseException:
            with suppress(Halt):  # the tool's own exception wins (never masked)
                self._charge(hourly, started)
            raise
        self._charge(hourly, started)
        return result

    def _launch(self, argv: list[str], *, stdin: str | None, timeout: float,
                env: Mapping[str, str] | None, cwd: str | None) -> CommandResult:
        """The wrapped runner's ``run``. ``env`` / ``cwd`` (the tool's whole environment and
        private working directory) are each forwarded only when not None: with neither, the
        runner is called exactly as before they existed."""
        if env is None and cwd is None:
            return self._runner.run(argv, stdin=stdin, timeout=timeout)
        if cwd is None:
            return self._runner.run(argv, stdin=stdin, timeout=timeout, env=env)
        if env is None:
            return self._runner.run(argv, stdin=stdin, timeout=timeout, cwd=cwd)
        return self._runner.run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)

    def _audited_run(
        self, audit: RequestAudit, hourly: HourlyCap | None, argv: list[str], *,
        stdin: str | None, timeout: float, env: Mapping[str, str] | None = None,
        cwd: str | None = None,
    ) -> CommandResult:
        """S4-6 (§S4.16.2): the durable ``start`` record BEFORE the tool (``Halt`` => never
        launched), the tool, the hourly charge, then — in EVERY case, after the charge
        attempt — the ``done`` record: ``charged`` = what was booked (0 without a cap or when
        the charge failed), ``error`` = the TYPE name of the tool's exception. The tool's own
        exception, else the ``Halt(RATE_CAP)`` of a failed charge, propagates unchanged."""
        seq = audit.before_launch(tool=_tool_name(argv))
        started = self._monotonic()
        returncode: int | None = None
        error: str | None = None
        charged = 0
        try:
            try:
                result = self._launch(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
            except BaseException as exc:
                error = type(exc).__name__
                if hourly is not None:
                    with suppress(Halt):  # the tool's own exception wins (never masked)
                        charged = self._charge(hourly, started)
                raise
            returncode = result.returncode
            if hourly is not None:
                charged = self._charge(hourly, started)
            return result
        finally:
            elapsed = max(0.0, float(self._monotonic()) - float(started))
            audit.after_launch(seq, returncode=returncode, error=error,
                               elapsed_ms=int(elapsed * 1000), charged=charged)

    def _charge(self, hourly: HourlyCap, started: float) -> int:
        """Book ``ceil(rate × duration)`` requests; returns the number booked."""
        elapsed = max(0.0, float(self._monotonic()) - float(started))
        booked = math.ceil(round(self._rate * elapsed, 6))
        try:  # rounded to 1e-6 first: float noise never adds a phantom request
            hourly.charge(booked)
        except (OSError, ValueError):
            raise Halt("RATE_CAP", "hourly cap state unreadable (fail closed)") from None
        return booked


def _tool_name(argv: list[str]) -> str:
    """``argv[0]`` only — never an argument nor stdin. The journal stores
    ``tools.requestlog.safe_tool`` of it (that module is not imported here: no module of
    ``orchestrator/`` imports the journal, I78)."""
    return argv[0] if argv else ""


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _templated(path: str) -> tuple[str, bool]:
    """Return (path-with-{id}, has_id): replace numeric/UUID segments with ``{id}``."""
    has_id = False
    segs = []
    for seg in path.split("/"):
        if seg and _ID_SEGMENT.match(seg):
            has_id = True
            segs.append("{id}")
        else:
            segs.append(seg)
    return "/".join(segs), has_id


def _endpoint_record(
    url: str, *, status: int | None = None, auth: bool = False
) -> dict[str, object]:
    split = urlsplit(url)
    path = split.path or "/"
    templated, has_id = _templated(path)
    return {
        "method": "GET",
        "url": url,
        "path": path,
        "templated_path": templated,
        "host": split.hostname or "",
        "auth": auth,
        "status": status,
        "has_id": has_id,
    }


def _seed_targets(scope: Scope) -> tuple[list[str], list[str], list[str]]:
    """Classify scope assets into (enum_domains, direct_hosts, url_seeds)."""
    enum_domains: list[str] = []
    direct_hosts: list[str] = []
    url_seeds: list[str] = []
    for asset in scope.assets:
        if asset.fmt == "WILDCARD_DOMAIN":
            # *.example.com -> enumerate the apex; its hostname is None by design.
            apex = asset.normalized[2:] if asset.normalized.startswith("*.") else asset.normalized
            if apex:
                enum_domains.append(apex)
                direct_hosts.append(apex)
            continue
        host = asset.hostname or ""
        if not host:
            continue
        if asset.fmt == "DOMAIN":
            enum_domains.append(host)
            direct_hosts.append(host)
        elif asset.fmt in ("SUBDOMAIN", "HOSTNAME", "IP", "CIDR"):
            direct_hosts.append(host)
        elif asset.fmt == "URL":
            # A URL asset is PATH-restricted: seed the URL itself, but do NOT widen it to
            # its bare host (probing https://host/ could leave the authorised path scope).
            url_seeds.append(asset.normalized)
    return _dedupe(enum_domains), _dedupe(direct_hosts), _dedupe(url_seeds)


def run_recon_pipeline(
    *,
    scope: Scope,
    guard: ScopeGuard,
    ctx: RunCtx,
    memory: Memory,
    runner: CommandRunner | None = None,
    identity: ReconIdentity | None = None,
    light_nuclei: bool = False,
    crawl: bool = True,
) -> ReconReport:
    identity = identity or ReconIdentity.from_guard(guard)
    # Installed HERE, on any runner (injected or default): no launch escapes the guard.
    runner = _GuardedRunner(runner or SubprocessRunner(), guard, identity.rate_per_second)
    steps: list[ReconStep] = []

    enum_domains, direct_hosts, url_seeds = _seed_targets(scope)

    # 1. subdomain enumeration; every discovered host is re-filtered by the guard inside
    #    run_subfinder, so an out-of-scope subdomain is dropped before it is probed.
    discovered: set[str] = set(direct_hosts)
    for domain in enum_domains:
        step = run_subfinder(runner, guard, ctx, domain)
        steps.append(step)
        discovered.update(step.hosts)
    candidate_hosts = sorted(h for h in discovered if guard.check_host(h).allow)

    # Always seed endpoints from the in-scope hosts so recon yields output even with no
    # external tools installed.
    records: dict[tuple[str, str], dict[str, object]] = {}

    def _record(rec: dict[str, object]) -> None:
        key = (str(rec["method"]), str(rec["url"]))
        if key in records:
            # Prefer a concrete status / auth signal over a bare seed.
            if rec.get("status") is not None:
                records[key] = rec
        else:
            records[key] = rec

    for host in candidate_hosts:
        _record(_endpoint_record(f"https://{host}/"))
    # URL-path assets are seeded directly (they are not probed as a bare host); they are
    # in scope by construction, but re-check keeps a single enforcement path.
    for seed in url_seeds:
        if guard.covers_url(seed):
            _record(_endpoint_record(seed))

    # 2. live-host probing.
    httpx_step = run_httpx(runner, guard, ctx, candidate_hosts, identity)
    steps.append(httpx_step)
    for ep in httpx_step.endpoints:
        _record(
            _endpoint_record(
                str(ep["url"]), status=ep.get("status"), auth=bool(ep.get("auth"))  # type: ignore[arg-type]
            )
        )
    live_urls = httpx_step.urls or [f"https://{h}/" for h in candidate_hosts]

    # 3. URL/endpoint discovery (katana per live URL, gau per apex domain).
    if crawl:
        for url in _dedupe([*url_seeds, *live_urls])[:_MAX_CRAWL_TARGETS]:
            katana_step = run_katana(runner, guard, ctx, url, identity)
            steps.append(katana_step)
            for found in katana_step.urls:
                _record(_endpoint_record(found))
        for domain in enum_domains:
            gau_step = run_gau(runner, guard, ctx, domain)
            steps.append(gau_step)
            for found in gau_step.urls:
                _record(_endpoint_record(found))

    # 4. optional light signal sweep — recon signals, NEVER findings (PLAN §9).
    if light_nuclei:
        sweep_urls = _dedupe([str(r["url"]) for r in records.values()]) or live_urls
        nuclei_step = run_nuclei(runner, guard, ctx, sweep_urls, identity)
        steps.append(nuclei_step)
        for signal in nuclei_step.endpoints:
            matched = str(signal.get("matched_at", ""))
            if not matched:
                continue
            note = f"nuclei:{signal.get('template', '')}({signal.get('severity', '')})"
            rec = _endpoint_record(matched)
            key = (str(rec["method"]), str(rec["url"]))
            existing = records.get(key, rec)
            prior = str(existing.get("notes", ""))
            existing["notes"] = f"{prior}; {note}".strip("; ")
            records[key] = existing

    # 5. persist deterministically (stable order by url).
    persisted: list[Endpoint] = []
    for _, rec in sorted(records.items(), key=lambda kv: kv[0][1]):
        params = [{"name": "id", "in": "path"}] if rec.get("has_id") else []
        status_val = rec.get("status")
        endpoint = Endpoint(
            id=memory.new_id("ep"), ts="", method=str(rec["method"]),
            url=str(rec["url"]), host=str(rec["host"]), path=str(rec["path"]),
            params=params, auth=bool(rec.get("auth", False)), source="recon",
            status=int(status_val) if isinstance(status_val, int) else None,
            tested_for=[], notes=str(rec.get("notes", "")),
        )
        persisted.append(memory.add_endpoint(endpoint))

    return ReconReport(
        steps=steps, endpoints=persisted, hosts=candidate_hosts, scope_assets=len(scope.assets)
    )
