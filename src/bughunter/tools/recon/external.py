"""Wrappers around external recon CLIs (subfinder / httpx / katana / gau / nuclei).

These are DETERMINISTIC, NON-LLM steps. Each wrapper:
  (a) receives ONLY in-scope inputs from the caller;
  (b) re-filters every NEWLY discovered host/URL through the scope guard BEFORE it is
      returned for probing — a subdomain-enum result is never trusted blindly;
  (c) parses the tool's stdout deterministically into a compact structure, writes the
      raw stdout to disk, and never lets raw output reach an LLM;
  (d) shares the rate limit + identity headers derived from the guard's policy;
  (e) GRACEFUL GATING: a tool that is not installed yields a skipped step with a logged
      note — never an error.

The subprocess boundary is behind :class:`CommandRunner` so the pipeline is fully
testable without any tool installed (the tests inject canned stdout).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import sysconfig
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory

from ..base import RunCtx, write_raw

# Recon egress is active scanning; the guard applies the same axis-1 checks as any tool.
_CATEGORY: TestCategory = "ACTIVE_SCANNING"

# External recon tools we know how to drive. Order is the pipeline order.
SUBFINDER = "subfinder"
HTTPX = "httpx"
KATANA = "katana"
GAU = "gau"
NUCLEI = "nuclei"
KNOWN_TOOLS = (SUBFINDER, HTTPX, KATANA, GAU, NUCLEI)


@dataclass(frozen=True)
class CommandResult:
    """Outcome of attempting to run one external command."""

    present: bool
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """The subprocess boundary. Injected so wrappers are testable without the tools."""

    def available(self, tool: str) -> bool: ...

    def run(
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0
    ) -> CommandResult: ...


def _python_script_dirs() -> set[str]:
    """Directories that hold Python console scripts (venv/interpreter bin).

    Our recon tools are Go binaries installed system-wide; they are NEVER Python console
    scripts. Excluding these dirs stops a name collision — e.g. the ``httpx`` CLI from the
    Python ``httpx`` package shadowing ProjectDiscovery's ``httpx`` — from a false positive.
    """
    import contextlib

    dirs = {os.path.dirname(os.path.realpath(sys.executable))}
    for key in ("scripts", "purelib"):
        with contextlib.suppress(KeyError, OSError):  # exotic layouts
            dirs.add(sysconfig.get_path(key))
    return {os.path.realpath(d) for d in dirs if d}


class SubprocessRunner:
    """Default runner: resolves tools via PATH and runs them without a shell."""

    def available(self, tool: str) -> bool:
        path = shutil.which(tool)
        if path is None:
            return False
        real = os.path.realpath(path)
        return not any(real.startswith(d + os.sep) for d in _python_script_dirs())

    def run(
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0
    ) -> CommandResult:
        if not self.available(argv[0]):
            return CommandResult(present=False, returncode=127, stdout="", stderr="")
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, no shell, trusted tool names
                argv,
                input=stdin,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - env dep
            return CommandResult(present=True, returncode=1, stdout="", stderr=str(exc))
        return CommandResult(
            present=True, returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr
        )


@dataclass(frozen=True)
class ReconIdentity:
    """Rate limit + identity headers shared across every external tool."""

    user_agent: str
    rate_per_second: int
    extra_headers: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def from_guard(cls, guard: ScopeGuard) -> ReconIdentity:
        policy = guard.policy
        rps = max(1, int(policy.requests_per_second))
        return cls(
            user_agent=policy.required_user_agent,
            rate_per_second=rps,
            extra_headers=list(policy.required_headers),
        )

    def header_args(self, flag: str = "-H") -> list[str]:
        """Render ``-H 'Name: value'`` args for a tool that accepts custom headers."""
        args = [flag, f"User-Agent: {self.user_agent}"]
        for name, value in self.extra_headers:
            args += [flag, f"{name}: {value}"]
        return args


@dataclass
class ReconStep:
    """Result of one external step. ``ran`` is False when the tool was absent/skipped."""

    tool: str
    ran: bool
    note: str = ""
    hosts: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    endpoints: list[dict[str, object]] = field(default_factory=list)
    raw_ref: str = ""
    dropped_out_of_scope: int = 0


def _skipped(tool: str, reason: str) -> ReconStep:
    return ReconStep(tool=tool, ran=False, note=f"skipped: {reason}")


def _in_scope_host(guard: ScopeGuard, host: str) -> bool:
    return guard.check_host(host).allow


def _in_scope_url(guard: ScopeGuard, url: str) -> bool:
    # Read-only enumeration: a non-mutating check (rate limit is evaluated here too, but
    # recon egress is the tool's own; we only use the guard to decide scope membership).
    split = urlsplit(url)
    if split.scheme not in ("http", "https") or not split.hostname:
        return False
    return guard.check_host(split.hostname).allow


def _nonblank_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


def _dedupe(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


# --- subfinder: subdomain enumeration ----------------------------------------


def run_subfinder(
    runner: CommandRunner, guard: ScopeGuard, ctx: RunCtx, domain: str, *, timeout: float = 120.0
) -> ReconStep:
    """Enumerate subdomains of ``domain``; keep ONLY hosts the guard still allows."""
    if not runner.available(SUBFINDER):
        return _skipped(SUBFINDER, "subfinder not installed")
    res = runner.run([SUBFINDER, "-silent", "-d", domain], timeout=timeout)
    raw_ref = write_raw(ctx, SUBFINDER, res.stdout, "txt")
    in_scope: list[str] = []
    dropped = 0
    for host in _dedupe(h.lower() for h in _nonblank_lines(res.stdout)):
        if _in_scope_host(guard, host):
            in_scope.append(host)
        else:
            dropped += 1  # a discovered subdomain outside scope is never probed
    return ReconStep(
        tool=SUBFINDER, ran=True, hosts=sorted(in_scope), raw_ref=raw_ref,
        dropped_out_of_scope=dropped,
        note=f"{len(in_scope)} in-scope subdomain(s), {dropped} dropped out of scope",
    )


# --- httpx: live-host probing -------------------------------------------------


def _parse_httpx(stdout: str, guard: ScopeGuard) -> tuple[list[dict[str, object]], int]:
    """Parse httpx ``-json`` (one JSON object per line); tolerate plain URL lines."""
    endpoints: list[dict[str, object]] = []
    dropped = 0
    for line in _nonblank_lines(stdout):
        url = ""
        rec: dict[str, object] = {}
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            url = str(obj.get("url") or obj.get("input") or "")
            rec = {
                "status": obj.get("status_code"),
                "title": obj.get("title", ""),
                "server": obj.get("webserver", ""),
                "tech": obj.get("tech", []),
            }
        else:
            url = line
        if not url or not _in_scope_url(guard, url):
            dropped += 1 if url else 0
            continue
        split = urlsplit(url)
        endpoints.append(
            {
                "method": "GET",
                "url": url,
                "path": split.path or "/",
                "host": split.hostname or "",
                "auth": rec.get("status") in (401, 403),
                "status": rec.get("status"),
                "title": rec.get("title", ""),
                "server": rec.get("server", ""),
            }
        )
    return endpoints, dropped


def run_httpx(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    hosts: list[str],
    identity: ReconIdentity,
    *,
    timeout: float = 120.0,
) -> ReconStep:
    """Probe which of the in-scope ``hosts`` are live; keep only in-scope results."""
    if not runner.available(HTTPX):
        return _skipped(HTTPX, "httpx not installed")
    if not hosts:
        return ReconStep(tool=HTTPX, ran=True, note="no in-scope hosts to probe")
    argv = [
        HTTPX, "-json", "-silent", "-rl", str(identity.rate_per_second), *identity.header_args()
    ]
    res = runner.run(argv, stdin="\n".join(hosts), timeout=timeout)
    raw_ref = write_raw(ctx, HTTPX, res.stdout, "jsonl")
    endpoints, dropped = _parse_httpx(res.stdout, guard)
    live_hosts = sorted({str(e["host"]) for e in endpoints if e["host"]})
    live_urls = _dedupe(str(e["url"]) for e in endpoints)
    return ReconStep(
        tool=HTTPX, ran=True, hosts=live_hosts, urls=live_urls, endpoints=endpoints,
        raw_ref=raw_ref, dropped_out_of_scope=dropped,
        note=f"{len(live_urls)} live in-scope URL(s), {dropped} dropped out of scope",
    )


# --- katana / gau: URL & endpoint discovery ----------------------------------


def _urls_step(
    tool: str, res: CommandResult, guard: ScopeGuard, ctx: RunCtx, ext: str
) -> ReconStep:
    raw_ref = write_raw(ctx, tool, res.stdout, ext)
    in_scope: list[str] = []
    dropped = 0
    for url in _dedupe(_nonblank_lines(res.stdout)):
        if _in_scope_url(guard, url):
            in_scope.append(url)
        else:
            dropped += 1
    return ReconStep(
        tool=tool, ran=True, urls=in_scope, raw_ref=raw_ref, dropped_out_of_scope=dropped,
        note=f"{len(in_scope)} in-scope URL(s), {dropped} dropped out of scope",
    )


def run_katana(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    url: str,
    identity: ReconIdentity,
    *,
    depth: int = 2,
    timeout: float = 180.0,
) -> ReconStep:
    """Crawl ``url`` for in-scope endpoints (plain URL output, one per line)."""
    if not runner.available(KATANA):
        return _skipped(KATANA, "katana not installed")
    argv = [
        KATANA, "-silent", "-u", url, "-depth", str(depth),
        "-rate-limit", str(identity.rate_per_second), *identity.header_args(),
    ]
    res = runner.run(argv, timeout=timeout)
    return _urls_step(KATANA, res, guard, ctx, "txt")


def run_gau(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    domain: str,
    *,
    timeout: float = 180.0,
) -> ReconStep:
    """Pull historical URLs for ``domain`` (gau has no header/rate flags we rely on)."""
    if not runner.available(GAU):
        return _skipped(GAU, "gau not installed")
    res = runner.run([GAU, "--subs", domain], timeout=timeout)
    return _urls_step(GAU, res, guard, ctx, "txt")


# --- nuclei: light signal sweep (NOT findings) -------------------------------


def run_nuclei(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    urls: list[str],
    identity: ReconIdentity,
    *,
    severity: str = "info,low",
    timeout: float = 300.0,
) -> ReconStep:
    """Light nuclei sweep over in-scope URLs. Results are recon SIGNALS, never findings.

    A nuclei hit is an informational signal recorded as an endpoint note; it never
    becomes a :class:`Finding` (those require captured cross-user evidence, PLAN §9).
    """
    if not runner.available(NUCLEI):
        return _skipped(NUCLEI, "nuclei not installed")
    if not urls:
        return ReconStep(tool=NUCLEI, ran=True, note="no in-scope URLs to sweep")
    argv = [
        NUCLEI, "-jsonl", "-silent", "-severity", severity,
        "-rate-limit", str(identity.rate_per_second), *identity.header_args(),
    ]
    res = runner.run(argv, stdin="\n".join(urls), timeout=timeout)
    raw_ref = write_raw(ctx, NUCLEI, res.stdout, "jsonl")
    signals: list[dict[str, object]] = []
    dropped = 0
    for line in _nonblank_lines(res.stdout):
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        matched = str(obj.get("matched-at") or obj.get("host") or "")
        if matched and not _in_scope_url(guard, matched):
            dropped += 1
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        signals.append(
            {
                "template": obj.get("template-id", ""),
                "severity": (info or {}).get("severity", ""),
                "matched_at": matched,
            }
        )
    return ReconStep(
        tool=NUCLEI, ran=True, endpoints=signals, raw_ref=raw_ref, dropped_out_of_scope=dropped,
        note=f"{len(signals)} signal(s), {dropped} dropped out of scope",
    )
