"""Deterministic, NON-LLM recon pipeline (inspired by Agentic-Bug-Hunter's recon).

PLAN « Incrément S6-2 » (frozen order, S6-2.3): Phase 0 routing (wildcard -> subfinder,
exact host / URL -> httpx, IP / CIDR -> nmap) -> subfinder -> httpx pass 1 (passive
fingerprint) -> favicon (guarded ``HttpClient``) -> clone clustering -> nmap (CDN IPs
excluded) -> httpx pass 2 on the HTTP ports found -> katana / gau / ffuf (per stack) ->
optional nuclei discovery sweep. S10-PD: katana also reports JS endpoints and form
structure, and an ``openapi`` step (after ffuf) fetches OpenAPI/Swagger specs of the live
origins through the guarded ``HttpClient``; every record carries parameter NAMES (never a
value) merged from the katana JS/forms, its own query string, the spec and the legacy path
id. S17: a ``js-extract`` step (after ``openapi``) fetches the in-scope ``.js`` the recon already
recorded on a live origin, once each through the same client, and merges the endpoint + param
NAMES a pure extraction finds (never a JS body nor a value persisted). RF1: before the crawl, a
3xx of a live httpx record is followed ONLY to a same-origin, in-scope, safe, new target
(bounded hops, no loop; hops >= 2 through the same guarded client), which becomes one more
crawl seed and endpoint — katana itself still follows nothing. After EVERY step the
pipeline re-filters what it keeps against the guard and counts each
refusal per phase (``oos_drops``); the structured result is written to ``endpoints.jsonl``
and, when ``views_dir`` is given, to ``assets.json`` (+ its human view ``recon.md``). It
burns NO model tokens (nothing of ``bughunter.llm`` / ``bughunter.agents`` is imported here).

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

import hashlib
import ipaddress
import itertools
import json
import math
import os
import re
import stat
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final
from urllib.parse import urlsplit

from bughunter.memory import Endpoint, Memory
from bughunter.security import (
    Halt,
    HourlyCap,
    RequestAudit,
    Scope,
    ScopeAsset,
    ScopeGuard,
    halt_for,
    is_safe_read_url,
)
from bughunter.security.scope import asset_allows_host
from bughunter.tools.base import RunCtx
from bughunter.tools.recon.external import (
    MAX_CNAMES,
    RESPONSE_HEADER_ALLOWLIST,
    CommandResult,
    CommandRunner,
    ReconIdentity,
    ReconStep,
    SubprocessRunner,
    run_ffuf,
    run_gau,
    run_httpx,
    run_katana,
    run_nmap,
    run_nuclei,
    run_subfinder,
    scrub_header_value,
)
from bughunter.tools.recon.fingerprint import favicon_hash
from bughunter.tools.recon.jsextract import (
    MAX_JS_BYTES,
    MAX_JS_FILES,
    JsExtract,
    extract_js,
    is_js_url,
    resolve_js_url,
)
from bughunter.tools.recon.openapi import (
    MAX_SPEC_ORIGINS,
    SPEC_CANDIDATE_PATHS,
    SPEC_REJECT_REASONS,
    SpecOperation,
    SpecResult,
    parse_openapi,
    template_matches,
)
from bughunter.tools.recon.params import (
    PARAM_SOURCES,
    ParamItem,
    merge_params,
    path_id_param,
    query_params,
)
from bughunter.tools.recon.wordlists import select_wordlist

if TYPE_CHECKING:  # I78: no module of orchestrator/ imports the journal at runtime
    from bughunter.tools.http import HttpClient

# Bound the CIDR expansion of Phase 0 (S6-2.2, hyp. 396).
_MAX_CIDR_HOSTS = 256
# Bound the crawl fan-out so a large live surface cannot explode the step count.
_MAX_CRAWL_TARGETS = 25
_MAX_FUZZ_TARGETS = 10
_MAX_FAVICONS = 25
# MH1 (PLAN §MH1.5): a cap that drops >= 1 item leaves ONE synthetic, never-persisted step.
CAP_STEP_TOOL: Final = "cap"
CAP_NOTE: Final = "{phase}: {dropped} of {total} {item} dropped by cap {cap}"
NUCLEI_DISCOVERY_TAGS: Final = "tech,panel,login,exposure,swagger,misconfig"
# One counter per phase, in pipeline order (S6-2.4, S10-PD.5): 0 for a phase that did not run.
OOS_KEYS: Final = ("phase0", "subfinder", "httpx", "nmap", "httpx_ports", "katana", "gau",
                   "ffuf", "openapi", "nuclei")
ASSETS_SCHEMA: Final = "bughunter/assets@2"
ASSETS_FILE: Final = "assets.json"
RECON_MD_FILE: Final = "recon.md"
RECON_MD_HEADER: Final = (
    "<!-- GENERATED by bughunter recon from assets.json — not authoritative, do not edit -->"
)
_MAX_MD_CANDIDATES = 50
_MAX_MD_PARAM_ROWS: Final = 50
# S11.6: a source listed in the ``- by source:`` line ONLY when its count is > 0, so a view
# without it is byte-identical to the pre-S11 one (goldens unchanged, hyp. 605). S17.6: the
# same for "js-extract".
_MD_OPTIONAL_SOURCES: Final = frozenset({"burp", "js-extract"})
_MD_PARAMETERS_TITLE: Final = "## Parameters"
_MAX_MD_TITLE = 80
_MAX_MD_HEADER: Final = 120
# A path segment that is all digits or a UUID is treated as an object id (IDOR candidate).
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})$")


@dataclass
class ReconReport:
    """What the deterministic recon produced, for the CLI summary + status line."""

    steps: list[ReconStep]
    endpoints: list[Endpoint]
    hosts: list[str]
    scope_assets: int = 0
    # S6-2.8: = assets.json["assets"], even when views_dir is None.
    assets: list[dict[str, object]] = field(default_factory=list)
    # S6-2.4: exactly OOS_KEYS, in that order, when returned by run_recon_pipeline.
    oos_drops: dict[str, int] = field(default_factory=dict)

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


def _dedupe(items: Iterable[str]) -> list[str]:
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


def templated_path(path: str) -> tuple[str, bool]:
    """PUBLIC alias of :func:`_templated` (S11.6): the recon's ``{id}`` rule, reused by the
    Burp importer so both sides agree on ``has_id``."""
    return _templated(path)


def _endpoint_record(
    url: str, *, method: str = "GET", status: int | None = None, auth: bool = False,
    content_type: str = "",
) -> dict[str, object]:
    split = urlsplit(url)
    path = split.path or "/"
    templated, has_id = _templated(path)
    return {
        "method": method,
        "url": url,
        "path": path,
        "templated_path": templated,
        "host": split.hostname or "",
        "auth": auth,
        "status": status,
        "has_id": has_id,
        "content_type": content_type,
    }




def _params_of(item: Mapping[str, object]) -> list[ParamItem]:
    """The ``params`` of a katana endpoint item, re-validated (``merge_params`` drops anything
    malformed): what a wrapper hands over is never trusted as-is."""
    raw = item.get("params")
    return merge_params(p for p in raw if isinstance(p, Mapping)) if isinstance(raw, list) else []


def _status(value: object) -> int | None:
    """An httpx / ffuf status kept only when it is an int (what the ledger persists)."""
    return value if isinstance(value, int) else None


def _str_list(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _asset_headers(rec: object) -> dict[str, str]:
    """S10-C1.5: the allow-list is RE-APPLIED here (defence in depth over the parser)."""
    headers = rec.get("headers") if isinstance(rec, dict) else None
    if not isinstance(headers, dict):
        return {}
    kept = [(k, v) for k, v in headers.items()
            if k in RESPONSE_HEADER_ALLOWLIST and isinstance(v, str) and v]
    return dict(sorted(kept))  # filtered BEFORE sorting: only str keys are ever compared


def _asset_media(rec: object) -> str | None:
    media = rec.get("content_type") if isinstance(rec, dict) else None
    return media if isinstance(media, str) and media else None


def _ipv4_int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def _ip_key(ip: str) -> tuple[int, int]:
    addr = ipaddress.ip_address(ip)
    return addr.version, int(addr)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _is_ipv4(value: str) -> bool:
    try:
        return str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


# --- Phase 0 (S6-2.2) -----------------------------------------------------------------------

@dataclass(frozen=True)
class ReconSeeds:
    """Phase 0 routing of ``scope.assets`` (pure: no launch, no I/O, no rate consumed)."""

    subfinder: list[str]        # apex of each WILDCARD_DOMAIN — NOT filtered (passive, hyp. 379)
    httpx_hosts: list[str]      # DOMAIN/SUBDOMAIN/HOSTNAME hostnames + wildcard apexes, through
    #                             the pass-1 gate (S6-2.12(1): check_host + BOTH scheme roots)
    httpx_urls: list[str]       # URL assets (normalized), guarded by covers_url; never widened
    nmap_ips: list[str]         # IPv4 + expanded IPv4 CIDRs — NOT filtered (run_nmap guards)
    dropped: int = 0            # refused hosts + URLs => oos_drops["phase0"]
    notes: list[str] = field(default_factory=list)  # CIDR truncation, IPv6 not scanned


@dataclass(frozen=True)
class _AssetSeeds:
    apex: str | None = None
    host: str | None = None
    url: str | None = None
    ips: tuple[str, ...] = ()
    note: str | None = None


def _asset_seeds(asset: ScopeAsset) -> _AssetSeeds:
    """What ONE scope asset seeds (S6-2.2(1)); an unparsable value or another fmt => nothing."""
    if asset.fmt == "WILDCARD_DOMAIN":
        normalized = asset.normalized
        apex = normalized[2:] if normalized.startswith("*.") else normalized
        return _AssetSeeds(apex=apex, host=apex) if apex else _AssetSeeds()
    if asset.fmt in ("DOMAIN", "SUBDOMAIN", "HOSTNAME"):
        return _AssetSeeds(host=asset.hostname or None)
    if asset.fmt == "URL":
        return _AssetSeeds(url=asset.normalized)
    if asset.fmt == "IP":
        try:
            address = ipaddress.ip_address(asset.normalized)
        except ValueError:
            return _AssetSeeds()
        if address.version != 4:
            return _AssetSeeds(note=f"ipv6 asset not scanned: {asset.normalized}")
        return _AssetSeeds(ips=(str(address),))
    if asset.fmt == "CIDR":
        try:
            network = ipaddress.ip_network(asset.normalized, strict=False)
        except ValueError:
            return _AssetSeeds()
        if network.version != 4:
            return _AssetSeeds(note=f"ipv6 asset not scanned: {asset.normalized}")
        # islice: a /8 is never enumerated past the cap (+1 detects the truncation).
        hosts = [str(h) for h in itertools.islice(network.hosts(), _MAX_CIDR_HOSTS + 1)]
        if len(hosts) > _MAX_CIDR_HOSTS:
            return _AssetSeeds(
                ips=tuple(hosts[:_MAX_CIDR_HOSTS]),
                note=f"cidr {asset.normalized} truncated to {_MAX_CIDR_HOSTS} hosts",
            )
        return _AssetSeeds(ips=tuple(hosts))
    return _AssetSeeds()


def _pass1_host_ok(guard: ScopeGuard, host: str) -> bool:
    """S6-2.12(1) (hyp. 399): a BARE host enters httpx pass 1 only if the guard admits it AND
    covers both scheme roots — httpx probes https then http (F8) and ``check_host`` ignores the
    path (F7), so a host named only by a path-restricted URL asset never goes bare."""
    return (guard.check_host(host).allow and guard.covers_url(f"https://{host}/")
            and guard.covers_url(f"http://{host}/"))


def phase0(scope: Scope, guard: ScopeGuard) -> ReconSeeds:
    """Route each asset to its flow (S6-2.2): wildcard -> subfinder (+ its apex as a host
    candidate), exact host -> httpx, URL -> httpx (never widened to its bare host), IP/CIDR
    -> nmap. Host candidates pass the pass-1 gate (``check_host`` + both scheme roots under
    ``covers_url``, S6-2.12(1)), URL candidates ``covers_url``; each distinct
    refused value counts once in ``dropped``. ``subfinder`` / ``nmap_ips`` are NOT filtered
    here (routing stays observable). Lists are deduplicated and sorted (IPs numerically)."""
    apexes: list[str] = []
    hosts: set[str] = set()
    urls: set[str] = set()
    ips: set[str] = set()
    notes: list[str] = []
    for asset in scope.assets:
        seeds = _asset_seeds(asset)
        if seeds.apex:
            apexes.append(seeds.apex)
        if seeds.host:
            hosts.add(seeds.host)
        if seeds.url:
            urls.add(seeds.url)
        ips.update(seeds.ips)
        if seeds.note:
            notes.append(seeds.note)
    kept_hosts = sorted(h for h in hosts if _pass1_host_ok(guard, h))
    kept_urls = sorted(u for u in urls if guard.covers_url(u))
    return ReconSeeds(
        subfinder=sorted(set(apexes)), httpx_hosts=kept_hosts, httpx_urls=kept_urls,
        nmap_ips=sorted(ips, key=_ipv4_int),
        dropped=(len(hosts) - len(kept_hosts)) + (len(urls) - len(kept_urls)),
        notes=_dedupe(notes),
    )


# --- OOS accounting + per-step re-filter (S6-2.4) -------------------------------------------

class _Oos:
    """``oos_drops`` keyed by PHASE (the caller names it by position, never ``step.tool``)."""

    def __init__(self, steps: list[ReconStep]) -> None:
        self.steps = steps
        self.drops: dict[str, int] = dict.fromkeys(OOS_KEYS, 0)

    def close(self, phase: str, step: ReconStep, refused: int = 0) -> ReconStep:
        """Book the wrapper's drops + the pipeline's own refusals of THIS step, suffix the
        note of a step that ran (hyp. 387), append the step."""
        count = step.dropped_out_of_scope + refused
        self.drops[phase] += count
        if step.ran:
            step.note = f"{step.note} [oos: {count} dropped]"
        self.steps.append(step)
        return step


def _cap_note(steps: list[ReconStep], phase: str, item: str, total: int, cap: int) -> None:
    """MH1 (PLAN §MH1.5): append ``ReconStep(tool=CAP_STEP_TOOL, ran=False, note=CAP_NOTE...)``
    to ``steps`` iff ``total > cap`` (``dropped = total - cap``). Appended DIRECTLY — never via
    ``_Oos.close``: no ``[oos: …]`` suffix, ``oos_drops`` / ``OOS_KEYS`` untouched."""
    if total > cap:
        steps.append(ReconStep(tool=CAP_STEP_TOOL, ran=False, note=CAP_NOTE.format(
            phase=phase, dropped=total - cap, total=total, item=item, cap=cap)))


def _refilter_hosts(guard: ScopeGuard, step: ReconStep) -> int:
    """subfinder: a discovered host is kept only through the pass-1 gate (S6-2.12(1))."""
    refused = {h for h in step.hosts if not _pass1_host_ok(guard, h)}
    step.hosts = [h for h in step.hosts if h not in refused]
    return len(refused)


def _refilter_urls(guard: ScopeGuard, step: ReconStep) -> int:
    """katana / gau / ffuf: ``urls`` and URL-bearing ``endpoints`` by ``covers_url``."""
    refused = {u for u in step.urls if not guard.covers_url(u)}
    refused |= {str(e.get("url", "")) for e in step.endpoints
                if not guard.covers_url(str(e.get("url", "")))}
    step.urls = [u for u in step.urls if u not in refused]
    step.endpoints = [e for e in step.endpoints if str(e.get("url", "")) not in refused]
    step.hosts = sorted({str(e.get("host", "")) for e in step.endpoints if e.get("host")}
                        | {urlsplit(u).hostname or "" for u in step.urls} - {""})
    return len(refused)


def _refilter_httpx(guard: ScopeGuard, step: ReconStep) -> int:
    """A record whose URL is refused is removed whole; a refused IP leaves its record."""
    refused: set[str] = set()
    kept: list[dict[str, object]] = []
    for rec in step.endpoints:
        url = str(rec.get("url", ""))
        if not guard.covers_url(url):
            refused.add(url)
            continue
        ips: list[str] = []
        for ip in _str_list(rec.get("ips")):
            if guard.check_host(ip).allow:
                ips.append(ip)
            else:
                refused.add(ip)
        kept.append({**rec, "ips": ips})
    step.endpoints = kept
    step.urls = _dedupe(str(r["url"]) for r in kept)
    step.hosts = sorted({str(r.get("host", "")) for r in kept} - {""})
    return len(refused)


def _refilter_nmap(guard: ScopeGuard, step: ReconStep) -> int:
    refused = {str(s.get("host", "")) for s in step.services
               if not guard.check_host(str(s.get("host", ""))).allow}
    step.services = [s for s in step.services if str(s.get("host", "")) not in refused]
    step.hosts = [h for h in step.hosts if h not in refused and guard.check_host(h).allow]
    return len(refused)


def _refilter_signals(guard: ScopeGuard, step: ReconStep) -> int:
    refused = {str(s.get("matched_at", "")) for s in step.endpoints
               if s.get("matched_at") and not guard.covers_url(str(s.get("matched_at", "")))}
    step.endpoints = [s for s in step.endpoints if str(s.get("matched_at", "")) not in refused]
    return len(refused)


# --- favicon + clustering (S6-2.3(2), S6-2.5) -----------------------------------------------

def _record_key(rec: Mapping[str, object]) -> tuple[bool, str]:
    """PRIMARY order of an httpx record: https first, then by url (S6-2.5(2))."""
    return rec.get("scheme") != "https", str(rec.get("url", ""))


def _by_host(records: Iterable[dict[str, object]]) -> dict[str, list[dict[str, object]]]:
    grouped: dict[str, list[dict[str, object]]] = {}
    for rec in records:
        host = str(rec.get("host", ""))
        if host:
            grouped.setdefault(host, []).append(rec)
    return {h: sorted(recs, key=_record_key) for h, recs in sorted(grouped.items())}


def _origin(url: str) -> str:
    split = urlsplit(url)
    return f"{split.scheme}://{split.netloc}"


def _fetch_favicon(http: HttpClient, url: str) -> str | None:
    """``favicon_hash`` of a 200 non-empty body; any ``Exception`` (guard refusal, transport
    error…) => None. ``Halt`` is a BaseException: it propagates UNCHANGED."""
    try:
        response = http.get(url, "ACTIVE_SCANNING")
        if response.status != 200 or not response.body:
            return None
        return favicon_hash(response.body)
    except Exception:  # noqa: BLE001 - a favicon is a hint, never a failure (hyp. 382)
        return None


def _favicons(http: HttpClient | None, guard: ScopeGuard,
              primaries: Mapping[str, Mapping[str, object]],
              ) -> tuple[dict[str, str | None], int]:
    """Host -> hash of ``<origin of its primary>/favicon.ico``, fetched ONLY through the
    guarded ``HttpClient`` (never httpx ``-favicon``, never a page ``href``, F2). Candidates
    kept by ``covers_url``, unique, sorted, THEN capped. ``http is None`` => no request.
    MH1 (PLAN §MH1.5): also returns the UNCAPPED candidate count (``0`` if ``http is None``)."""
    if http is None:
        return dict.fromkeys(primaries, None), 0
    icon_of = {h: f"{_origin(str(rec.get('url', '')))}/favicon.ico"
               for h, rec in primaries.items()}
    covered = sorted({c for c in icon_of.values() if guard.covers_url(c)})
    candidates = covered[:_MAX_FAVICONS]
    hashes = {c: _fetch_favicon(http, c) for c in candidates}
    return {h: hashes.get(icon) for h, icon in icon_of.items()}, len(covered)


# --- OpenAPI / Swagger specs (S10-PD.5(3)) --------------------------------------------------

def _fetch_spec(http: HttpClient, url: str, origin: str) -> SpecResult | None:
    """``parse_openapi`` of a 200 non-empty body, else None (=> next candidate); any
    ``Exception`` (guard refusal, transport error…) => None. ``Halt`` (a BaseException)
    propagates UNCHANGED. Mirrors :func:`_fetch_favicon`."""
    try:
        response = http.get(url, "ACTIVE_SCANNING")
        if response.status != 200 or not response.body:
            return None
        return parse_openapi(response.body, origin=origin)
    except Exception:  # noqa: BLE001 - a spec is a hint, never a failure (hyp. 594)
        return None


@dataclass
class _Specs:
    """What the candidate fetches of the live origins gave: the ACCEPTED specs (at most one
    per origin, in origin order), the candidates never requested (``covers_url`` false) and
    the rejections counted per reason."""

    accepted: list[tuple[str, SpecResult]]
    refused: int
    rejected: dict[str, int]


def _fetch_specs(http: HttpClient, guard: ScopeGuard, origins: Sequence[str]) -> _Specs:
    """Per origin, the :data:`SPEC_CANDIDATE_PATHS` in order, stopping at the first accepted
    spec. A candidate is gated by the NON-consuming ``covers_url`` only — never ``check_url``
    as a pre-check (it would consume a rate token, hyp. 567): the client's own ``check_url``
    still gates the send."""
    accepted: list[tuple[str, SpecResult]] = []
    refused = 0
    rejected = dict.fromkeys(SPEC_REJECT_REASONS, 0)
    for origin in origins:
        for path in SPEC_CANDIDATE_PATHS:
            candidate = origin + path
            if not guard.covers_url(candidate):
                refused += 1  # never requested
                continue
            spec = _fetch_spec(http, candidate, origin)
            if spec is None:
                continue
            if not spec.ok:
                rejected[spec.reason] = rejected.get(spec.reason, 0) + 1
                continue
            accepted.append((origin, spec))
            break
    return _Specs(accepted=accepted, refused=refused, rejected=rejected)


# --- passive extraction from the in-scope .js bodies (S17.5) ---------------------------------

def _fetch_js(http: HttpClient, url: str) -> bytes | None:
    """The body of a 200 non-empty answer, else None (=> file skipped); any ``Exception``
    (guard refusal, ``RATE_LIMITED``, transport error…) => None. ``Halt`` (a BaseException)
    propagates UNCHANGED. Mirrors :func:`_fetch_spec`; the body is never persisted."""
    try:
        response = http.get(url, "ACTIVE_SCANNING")
        if response.status != 200 or not response.body:
            return None
        return response.body
    except Exception:  # noqa: BLE001 - a .js body is a hint, never a failure (hyp. 740)
        return None


@dataclass
class _JsTally:
    """Counters of step (7c): what the guarded fetches and the pure extraction gave."""

    parsed: int = 0
    kept: set[tuple[str, str]] = field(default_factory=set)
    names: int = 0
    dynamic: int = 0
    relative: int = 0
    too_large: int = 0
    refused: int = 0

    def note(self, targets: int) -> str:
        return (f"{self.parsed} of {targets} JS file(s) parsed, {len(self.kept)} endpoint(s), "
                f"{self.names} param name(s), {self.dynamic} dynamic skipped, "
                f"{self.relative} relative skipped, {self.too_large} too large")


def _js_extract(http: HttpClient, url: str, tally: _JsTally) -> JsExtract | None:
    """One guarded fetch + the pure extraction; > :data:`MAX_JS_BYTES` => never parsed."""
    body = _fetch_js(http, url)
    if body is None:
        return None
    if len(body) > MAX_JS_BYTES:
        tally.too_large += 1
        return None
    tally.parsed += 1
    return extract_js(body.decode("utf-8", errors="replace"))


def _binds_ids(template: str, path: str) -> bool:
    """A path param belongs to its declaring path only: ``template_matches`` AND every path
    segment bound to a ``{var}`` segment of the template is an object id (numeric / UUID,
    the ``has_id`` definition) — ``/api/Products/{id}`` binds ``/api/Products/1``, never
    ``/api/Products/search``. (Concrete-before-template precedence is the caller's.)"""
    if not template_matches(template, path):
        return False
    return all(_ID_SEGMENT.match(seg) is not None
               for t_seg, seg in zip(template.split("/"), path.split("/"), strict=True)
               if "{" in t_seg)


def _spec_note(specs: _Specs, origins: int, ops: int, unmatched: int) -> str:
    note = (f"{len(specs.accepted)} spec(s) from {origins} origin(s), {ops} operation(s), "
            f"{unmatched} templated unmatched")
    rejected = [f"{r} {n}" for r in SPEC_REJECT_REASONS if (n := specs.rejected.get(r, 0))]
    return note + ("; rejected: " + ", ".join(rejected) if rejected else "")


def _title(rec: Mapping[str, object] | None) -> str:
    title = None if rec is None else rec.get("title")
    return title if isinstance(title, str) else ""


def _content_length(rec: Mapping[str, object] | None) -> int | None:
    value = None if rec is None else rec.get("content_length")
    return value if type(value) is int else None


def cluster_id(fav: str | None, title: str, content_length: int | None,
               target: str | None = None) -> str | None:
    """S6-2.5(4): hash of the KEY (never of the members, hyp. 394); null key => None, with or
    without ``target`` (HL1: the resolved redirect target of a 3xx, added to its key)."""
    if (fav, title, content_length) == (None, "", None):
        return None
    key = [fav, title, content_length, *([] if target is None else [target])]
    payload = json.dumps(key).encode("utf-8")
    return "c" + hashlib.sha256(payload).hexdigest()[:10]


@dataclass(frozen=True)
class _Clusters:
    ids: dict[str, str | None]           # host of the domain -> cluster_id
    clone_of: dict[str, str | None]      # host of the domain -> representative or None
    entries: list[dict[str, object]]     # assets.json["clusters"], sorted by id


def _cluster(primaries: Mapping[str, Mapping[str, object]],
             favicons: Mapping[str, str | None]) -> _Clusters:
    ids: dict[str, str | None] = {}
    keys: dict[str, tuple[str | None, str, int | None]] = {}
    for host, rec in primaries.items():
        key = (favicons.get(host), _title(rec), _content_length(rec))
        cid = cluster_id(*key)
        # HL1 (PLAN §HL1.3): an empty-body 3xx has no title and length 0, which proves no
        # likeness: two 3xx are clones only if they ALSO lead to the same absolute URL
        # (compared, never requested here); no usable target => never a clone.
        if _status(rec.get("status")) in REDIRECT_STATUSES:
            target = redirect_target(_asset_headers(rec).get("location"), str(rec.get("url", "")))
            cid = None if target is None else cluster_id(*key, target)
        ids[host] = cid
        if cid is not None:
            keys[cid] = key
    members: dict[str, list[str]] = {}
    for host, cid in ids.items():
        if cid is not None:
            members.setdefault(cid, []).append(host)
    clone_of: dict[str, str | None] = {}
    for host, cid in ids.items():
        representative = min(members[cid]) if cid is not None else None
        clone_of[host] = representative if representative != host else None
    entries: list[dict[str, object]] = [
        {"id": cid, "favicon_hash": keys[cid][0], "title": keys[cid][1],
         "content_length": keys[cid][2], "members": sorted(hosts)}
        for cid, hosts in sorted(members.items())
    ]
    return _Clusters(ids=ids, clone_of=clone_of, entries=entries)


# --- httpx pass 2 targets (S6-2.3(3), R1) ---------------------------------------------------

def _pass2_targets(guard: ScopeGuard, scope: Scope, seeds: ReconSeeds,
                   candidate_hosts: Sequence[str], pass1: Sequence[Mapping[str, object]],
                   services: Sequence[Mapping[str, object]]) -> tuple[list[str], int]:
    """``t:p`` of each nmap ``http`` service, and the number of distinct R1 refusals."""
    url_hosts = {a.hostname for a in scope.assets if a.fmt == "URL" and a.hostname}
    seed_ips = set(seeds.nmap_ips)
    candidates = set(candidate_hosts)
    ips_of: dict[str, set[str]] = {}
    for rec in pass1:
        host = str(rec.get("host", ""))
        if host in candidates:
            ips_of.setdefault(host, set()).update(_str_list(rec.get("ips")))
    kept: set[str] = set()
    refused: set[str] = set()
    for svc in services:
        if svc.get("http") is not True:
            continue
        ip, port = str(svc.get("host", "")), svc.get("port")
        targets = [ip] if ip in seed_ips or ip in url_hosts else []
        targets += [h for h in candidate_hosts if ip in ips_of.get(h, set())]
        for target in targets:
            if port in (80, 443) and target in candidates:
                continue  # already probed by pass 1 on its default port
            value = f"{target}:{port}"
            # R1 (S6-2.9): httpx tries https THEN http on a scheme-less input (F8).
            if guard.covers_url(f"https://{value}/") and guard.covers_url(f"http://{value}/"):
                kept.add(value)
            else:
                refused.add(value)
    return sorted(kept), len(refused)


# --- assets.json + recon.md (S6-2.6, S6-2.7) ------------------------------------------------

def _scope_fmts(scope: Scope, guard: ScopeGuard, seeds: ReconSeeds) -> dict[str, str]:
    """Host -> fmt of the FIRST asset of ``scope.assets`` whose ADMITTED seed names it."""
    hosts, urls = set(seeds.httpx_hosts), set(seeds.httpx_urls)
    ips = {ip for ip in seeds.nmap_ips if guard.check_host(ip).allow}
    fmts: dict[str, str] = {}
    for asset in scope.assets:
        seeded = _asset_seeds(asset)
        names: list[str] = []
        if seeded.host and seeded.host in hosts:
            names.append(seeded.host)
        if seeded.url and seeded.url in urls:
            names.append(urlsplit(seeded.url).hostname or "")
        names += [ip for ip in seeded.ips if ip in ips]
        for name in names:
            if name:
                fmts.setdefault(name, asset.fmt)
    return fmts


def _build_assets(
    scope: Scope, seeds: ReconSeeds, fmts: Mapping[str, str], subfinder_hosts: set[str],
    candidate_hosts: Sequence[str], pass1: Sequence[dict[str, object]],
    pass2: Sequence[dict[str, object]], services: Sequence[Mapping[str, object]],
    favicons: Mapping[str, str | None], clusters: _Clusters,
) -> list[dict[str, object]]:
    recs1, recs2 = _by_host(pass1), _by_host(pass2)
    open_ports: dict[str, set[int]] = {}
    for svc in services:
        port = svc.get("port")
        if isinstance(port, int):
            open_ports.setdefault(str(svc.get("host", "")), set()).add(port)
    httpx_ips = {ip for rec in [*pass1, *pass2] for ip in _str_list(rec.get("ips"))}
    url_hosts = {urlsplit(u).hostname or "" for u in seeds.httpx_urls} - {""}
    hosts = set(candidate_hosts) | url_hosts | {ip for ip in seeds.nmap_ips if ip in fmts}
    hosts |= httpx_ips
    assets: list[dict[str, object]] = []
    for host in sorted(hosts):
        if host in fmts:
            source, fmt = "scope", fmts[host]
        elif host in subfinder_hosts:
            source, fmt = "subfinder", "WILDCARD_DOMAIN"
        else:
            source = "httpx"
            fmt = next((a.fmt for a in scope.assets if asset_allows_host(a, host)), "")
        first, second = recs1.get(host, []), recs2.get(host, [])
        records = [*first, *second]
        if _is_ip(host):
            ips = [host]
        else:
            ips = sorted({ip for r in records for ip in _str_list(r.get("ips"))}, key=_ip_key)
        ports = sorted({p for ip in ips for p in open_ports.get(ip, set())})
        base = first[0] if first else (second[0] if second else None)
        status = None if base is None else _status(base.get("status"))
        if status is None and second:
            status = _status(second[0].get("status"))  # pass 2 fills a missing status only
        headers = _asset_headers(base)
        if not headers and second:
            headers = _asset_headers(second[0])  # S10-C1.5: mirror of the status rule
        content_type = _asset_media(base)
        if content_type is None and second:
            content_type = _asset_media(second[0])
        # A DNS property of the host, not of the port: the union over every record.
        cname = sorted({c for r in records for c in _str_list(r.get("cname"))})[:MAX_CNAMES]
        cdn_records = [r for r in records if r.get("cdn") is True]
        cdn_name = cdn_records[0].get("cdn_name") if cdn_records else None
        assets.append({
            "host": host, "ips": ips, "fmt": fmt, "source": source, "status": status,
            "title": _title(base),
            "tech": sorted({t for r in records for t in _str_list(r.get("tech"))}),
            "favicon_hash": favicons.get(host), "content_length": _content_length(base),
            "cdn": bool(cdn_records),
            "cdn_name": cdn_name if isinstance(cdn_name, str) else None,
            "cluster_id": clusters.ids.get(host), "clone_of": clusters.clone_of.get(host),
            "ports": ports, "urls": sorted({str(r.get("url", "")) for r in records}),
            "headers": headers, "content_type": content_type, "cname": cname,
        })
    return assets


def _md_clean(value: object) -> str:
    return str(value).replace("\r", "").replace("\n", "").replace("|", "\\|")


def _md_value(value: object) -> str:
    """S6-2.7(3): None / empty list => ``-``; a list is joined by ``", "``."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(_md_clean(v) for v in value) if value else "-"
    return _md_clean(value)


def _md_title(value: object) -> str:
    return _md_clean(value if isinstance(value, str) else "")[:_MAX_MD_TITLE]


def _md_header(value: object) -> str:
    return _md_clean(value)[:_MAX_MD_HEADER]


def _md_map(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _md_maps(value: object) -> list[Mapping[str, object]]:
    return [v for v in value if isinstance(v, Mapping)] if isinstance(value, list) else []


def _md_list(value: object) -> list[object]:
    return list(value) if isinstance(value, list) else []


def _md_section(title: str, lines: list[str]) -> str:
    return "\n".join([title, *(lines or ["- none"])])


def _md_parameters(parameters: Sequence[Endpoint]) -> list[str]:
    """S10-PD.6: the ``by source`` counts (over the MERGED params of every group, before the
    cap), then one line per ``(host, path, method)`` carrying >= 1 param, sorted, capped.
    Names, locations and sources only: never a query string nor a value."""
    groups: dict[tuple[str, str, str], list[Mapping[str, object]]] = {}
    for ep in parameters:
        items = ep.params if isinstance(ep.params, list) else []
        groups.setdefault((str(ep.host), str(ep.path), str(ep.method)), []).extend(
            p for p in items if isinstance(p, Mapping))
    merged = {key: merge_params(items) for key, items in groups.items()}
    counts = dict.fromkeys(PARAM_SOURCES, 0)
    for params in merged.values():
        for param in params:
            counts[param["source"]] += 1
    shown = [s for s in PARAM_SOURCES if s not in _MD_OPTIONAL_SOURCES or counts[s] > 0]
    lines = ["- by source: " + ", ".join(f"{s} {counts[s]}" for s in shown)]
    rows = [(key, params) for key, params in sorted(merged.items(), key=lambda kv: kv[0])
            if params]
    for (host, path, method), params in rows[:_MAX_MD_PARAM_ROWS]:
        names = "; ".join(f"{_md_clean(p['name'])} ({_md_clean(p['in'])}, "
                          f"{_md_clean(p['source'])})" for p in params)
        lines.append(f"- {_md_clean(method)} {_md_clean(host)}{_md_clean(path)}: {names}")
    if (more := len(rows) - _MAX_MD_PARAM_ROWS) > 0:
        lines.append(f"- (+{more} more)")
    return lines


def render_recon_md(assets: Mapping[str, object], candidates: Sequence[str],
                    parameters: Sequence[Endpoint] = ()) -> str:
    """The HUMAN view of ``assets.json`` (S6-2.7) and of the persisted endpoints' parameter
    names (S10-PD.6): pure, byte-deterministic, never read back as data (not authoritative,
    like the scope view) — :func:`refresh_parameters_view` only re-renders its ``## Parameters``
    section in place (S11.6)."""
    phase = _md_map(assets.get("phase0"))
    entries = _md_maps(assets.get("assets"))
    table: list[str] = []
    if entries:
        table = ["| host | status | title | tech | cdn | cluster | ports |",
                 "| --- | --- | --- | --- | --- | --- | --- |"]
        for a in entries:
            cells = [_md_value(a.get("host")), _md_value(a.get("status")),
                     _md_title(a.get("title")), _md_value(a.get("tech")),
                     _md_value(a.get("cdn")), _md_value(a.get("cluster_id")),
                     _md_value(a.get("ports"))]
            table.append("| " + " | ".join(cells) + " |")
    clones = [f"- {_md_value(c.get('id'))} ({_md_title(c.get('title'))}): "
              f"{_md_value(c.get('members'))}"
              for c in _md_maps(assets.get("clusters")) if len(_md_list(c.get("members"))) >= 2]
    cdn = [f"- {_md_value(a.get('host'))} ({_md_value(a.get('cdn_name'))})"
           for a in entries if a.get("cdn") is True]
    ports = [f"- {_md_value(a.get('host'))}: {_md_value(a.get('ports'))}"
             for a in entries if a.get("ports")]
    signals: list[str] = []
    for a in entries:
        headers = _md_map(a.get("headers"))
        if a.get("content_type") is None and not a.get("cname") and not headers:
            continue
        line = (f"- {_md_value(a.get('host'))}: type={_md_value(a.get('content_type'))}; "
                f"cname={_md_value(a.get('cname'))}")
        line += "".join(f"; {name}={_md_header(value)}"
                        for name, value in sorted(headers.items()))
        signals.append(line)
    drops = _md_map(assets.get("oos_drops"))
    oos = [f"- exclusions: {_md_value(assets.get('exclusions'))}"]
    oos += [f"- {key}: {_md_value(drops.get(key, 0))}" for key in OOS_KEYS]
    oos.append(f"- cdn_excluded: {_md_value(assets.get('cdn_excluded', 0))}")
    sections = [
        RECON_MD_HEADER,
        "# Recon",
        _md_section("## Phase 0", [f"- {k}: {_md_value(phase.get(k))}"
                                   for k in ("subfinder", "httpx", "nmap")]),
        _md_section("## Assets in scope", table),
        _md_section("## Clone clusters", clones),
        _md_section("## CDN", cdn),
        _md_section("## Open ports", ports),
        _md_section("## Response signals", signals),
        _md_section("## Candidates", [f"- {_md_clean(c)}" for c in candidates]),
        _md_section(_MD_PARAMETERS_TITLE, _md_parameters(parameters)),
        _md_section("## Out-of-Scope", oos),
    ]
    return "\n\n".join(sections) + "\n"


def _write_atomic(path: Path, data: bytes) -> None:
    """Temporary file IN the target folder, then ``os.replace``: a reader never sees a
    partial view; the temporary is removed on any failure."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp)
        raise


def _write_views(views_dir: Path, obj: Mapping[str, object], candidates: Sequence[str],
                 parameters: Sequence[Endpoint]) -> None:
    views_dir.mkdir(parents=True, exist_ok=True)
    data = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    _write_atomic(views_dir / ASSETS_FILE, data.encode("ascii"))
    view = render_recon_md(obj, candidates, parameters)
    _write_atomic(views_dir / RECON_MD_FILE, view.encode("utf-8"))


def splice_parameters_section(text: str, endpoints: Sequence[Endpoint]) -> str | None:
    """``text`` with its ``## Parameters`` section re-rendered from ``endpoints`` (S11.6), or
    None when no line is exactly that title. Pure. The section runs from its title up to the
    blank line preceding the next ``## `` title (or the end of the text); everything else is
    kept byte for byte, so ``splice(render_recon_md(a, c, P), Q) == render_recon_md(a, c, Q)``.
    """
    lines = text.split("\n")
    try:
        start = lines.index(_MD_PARAMETERS_TITLE)
    except ValueError:
        return None
    end = next((i for i in range(start + 1, len(lines) - 1)
                if lines[i] == "" and lines[i + 1].startswith("## ")), None)
    if end is None:  # the last section: up to the end, its final newline kept
        end = len(lines) - 1 if lines[-1] == "" else len(lines)
    section = _md_section(_MD_PARAMETERS_TITLE, _md_parameters(endpoints)).split("\n")
    return "\n".join([*lines[:start], *section, *lines[end:]])


def refresh_parameters_view(views_dir: Path, endpoints: Sequence[Endpoint]) -> bool:
    """Splice the ``## Parameters`` section of the EXISTING human view in ``views_dir`` (S11.6,
    hyp. 605): the rest of the view (candidates, assets…) is not re-rendered — what it was
    rendered from is not persisted. Absent, not a regular file, not UTF-8 or without the
    section => ``False`` and NOTHING is created nor written. Otherwise ``True``; the file is
    replaced atomically only when its bytes change. Any other ``OSError`` propagates."""
    path = views_dir / RECON_MD_FILE
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return False
    except (FileNotFoundError, NotADirectoryError):
        return False
    current = path.read_bytes()
    try:
        text = current.decode("utf-8")
    except UnicodeDecodeError:
        return False
    spliced = splice_parameters_section(text, endpoints)
    if spliced is None:
        return False
    data = spliced.encode("utf-8")
    if data != current:
        _write_atomic(path, data)
    return True


# --- bounded, same-origin, in-scope 3xx follow (RF1) ---------------------------------------

# RF1 (PLAN §RF1.3): bounded, same-origin, in-scope 3xx follow at recon.
REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS: Final = 5          # followed targets per chain (hop 1 = the httpx record)
MAX_REDIRECT_REQUESTS: Final = 25     # guarded GETs for hops >= 2, per pipeline run
REDIRECT_STEP_TOOL: Final = "redirects"
REDIRECT_NOTE: Final = (
    "{followed} followed, {ignored} ignored (out-of-scope: {out_of_scope}, cross-origin: "
    "{cross_origin}, loop: {loop}, cap: {cap}, known: {known}, unsafe: {unsafe}, unusable: "
    "{unusable}); {requests} hop request(s)")
# Placeholders of the scrub (requestlog.REDACTED / TRUNCATED_SUFFIX): never a seed.
_REDIRECT_UNUSABLE_MARKS: Final = ("[REDACTED", "[TRUNCATED]")


def origin_key(url: str) -> tuple[str, str, int] | None:
    """(scheme lower, hostname lower, port) with the DEFAULT port made explicit (http 80,
    https 443) — for COMPARISON only, never written back. None unless scheme in {http, https},
    a hostname, and a valid port (``ValueError`` => None). PURE."""
    try:
        split = urlsplit(url)
        port = split.port
    except ValueError:
        return None
    scheme = split.scheme.lower()
    default = {"http": 80, "https": 443}.get(scheme)
    host = (split.hostname or "").lower()
    if default is None or not host:
        return None
    return scheme, host, default if port is None else port


def _redirect_key(url: str) -> tuple[tuple[str, str, int] | None, str, str]:
    """(origin_key(url), path or "/", query) — the seen/chain identity; fragment ignored;
    total (a ``ValueError`` of urlsplit => ``(None, url, "")``). PURE."""
    try:
        split = urlsplit(url)
    except ValueError:
        return None, url, ""
    return origin_key(url), split.path or "/", split.query


def redirect_target(location: object, base_url: str) -> str | None:
    """The crawl seed a 3xx ``Location`` designates, or None (= unusable). FIXED order:
    1. the SAME scrub as the httpx signal (``scrub_header_value("location", …)``: non-str /
       empty => None; a RELATIVE Location resolved against ``base_url``; credentials and
       fragment stripped; query VALUES masked; 512 cap);
    2. None or truncated => None;
    3. ``scheme://netloc`` + (path or ``/``) — query and fragment DROPPED;
    4. a scrub placeholder in it, or no http(s) origin => None.
    PURE (no I/O). Idempotent on an already scrubbed httpx ``location``. A non-``str``
    Location (``None``, a number, a list…) is unusable BEFORE the scrub, which would
    otherwise join a list of ``str``."""
    if not isinstance(location, str):
        return None
    v = scrub_header_value("location", location, base_url)
    if v is None or v.endswith("[TRUNCATED]"):
        return None
    try:
        split = urlsplit(v)
    except ValueError:
        return None
    target = f"{split.scheme}://{split.netloc}{split.path or '/'}"
    if any(mark in target for mark in _REDIRECT_UNUSABLE_MARKS) or origin_key(target) is None:
        return None
    return target


@dataclass
class RedirectTally:
    """What :func:`follow_redirects` did: the new seeds (follow order), one ignore bucket per
    reason (§RF1.4) and the hop GETs presented to the client."""

    followed: list[str] = field(default_factory=list)  # new seeds, in follow order
    out_of_scope: int = 0
    cross_origin: int = 0
    loop: int = 0
    cap: int = 0
    known: int = 0
    unsafe: int = 0
    unusable: int = 0
    requests: int = 0          # hop GETs PRESENTED to the client (raised ones included)

    @property
    def ignored(self) -> int:
        """The sum of the 7 ignore buckets (``requests`` excluded)."""
        return (self.out_of_scope + self.cross_origin + self.loop + self.cap + self.known
                + self.unsafe + self.unusable)

    def note(self) -> str:
        return REDIRECT_NOTE.format(
            followed=len(self.followed), ignored=self.ignored, out_of_scope=self.out_of_scope,
            cross_origin=self.cross_origin, loop=self.loop, cap=self.cap, known=self.known,
            unsafe=self.unsafe, unusable=self.unusable, requests=self.requests)


def follow_redirects(
    sources: Sequence[tuple[str, int | None, object]],
    known: Iterable[str],
    covers: Callable[[str], bool],
    fetch: Callable[[str], tuple[int, str | None] | None] | None,
    *, max_hops: int = MAX_REDIRECT_HOPS, max_requests: int = MAX_REDIRECT_REQUESTS,
) -> RedirectTally:
    """Follow each 3xx source (``(url, status, location)`` of an httpx record) to its
    same-origin, in-scope (``covers``, non-consuming), safe, NEW targets, at most ``max_hops``
    per chain, without a loop. Hop 1 is the record's own Location (no request); a hop >= 2 is
    ONE ``fetch`` of the last followed target (``None`` => hop 1 only), at most
    ``max_requests`` per call. Each Location counts ONCE, in the FIXED order unusable ->
    cross-origin -> out-of-scope -> unsafe -> loop -> known -> cap; an ignored target is never
    fetched nor followed. PURE given its callables (no clock, no I/O of its own)."""
    tally = RedirectTally()
    seen = {_redirect_key(u) for u in known}
    for src, status, first_location in sources:
        if status not in REDIRECT_STATUSES:
            continue  # not a redirect: nothing counted
        chain = [_redirect_key(src)]
        base: str = src
        location: object = first_location
        while True:
            target = redirect_target(location, base)
            if target is None:
                tally.unusable += 1
                break
            if origin_key(target) != origin_key(base):
                tally.cross_origin += 1
                break
            if not covers(target):
                tally.out_of_scope += 1
                break
            if not is_safe_read_url(target):
                tally.unsafe += 1
                break
            key = _redirect_key(target)
            if key in chain:
                tally.loop += 1
                break
            if key in seen:
                tally.known += 1
                break
            if len(chain) > max_hops:
                tally.cap += 1
                break
            tally.followed.append(target)
            seen.add(key)
            chain.append(key)
            if fetch is None or tally.requests >= max_requests:
                break  # followed, no longer resolved: nothing counted
            tally.requests += 1
            hop = fetch(target)
            if hop is None or hop[0] not in REDIRECT_STATUSES:
                break  # no 3xx observed: nothing to ignore
            base, location = target, hop[1]
    return tally


def _fetch_redirect(http: HttpClient, url: str) -> tuple[int, str | None] | None:
    """ONE ``http.get(url, "ACTIVE_SCANNING")`` (no-follow by construction) => ``(status,
    response.location)`` (RAW Location, in memory only — it goes through
    :func:`redirect_target`); any ``Exception`` (guard refusal incl. ``RATE_LIMITED`` /
    ``UNSAFE_ACTION`` / quarantine, transport error) => None. ``Halt`` (a BaseException)
    propagates UNCHANGED. Mirrors :func:`_fetch_favicon`."""
    try:
        response = http.get(url, "ACTIVE_SCANNING")
    except Exception:  # noqa: BLE001 - a hop is a hint, never a failure (hyp. 914)
        return None
    return response.status, response.location


# --- the pipeline (S6-2.3) ------------------------------------------------------------------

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
    http: HttpClient | None = None,
    views_dir: Path | None = None,
    jsluice: bool = False,
) -> ReconReport:
    identity = identity or ReconIdentity.from_guard(guard)
    # Installed HERE, on any runner (injected or default): no launch escapes the guard.
    runner = _GuardedRunner(runner or SubprocessRunner(), guard, identity.rate_per_second)
    steps: list[ReconStep] = []
    oos = _Oos(steps)

    # (0) Phase 0: routing of the scope assets (pure).
    seeds = phase0(scope, guard)
    note = (f"{len(seeds.subfinder)} apex, {len(seeds.httpx_hosts)} host(s), "
            f"{len(seeds.httpx_urls)} URL(s), {len(seeds.nmap_ips)} IP(s)")
    if seeds.notes:
        note += "; " + "; ".join(seeds.notes)
    oos.close("phase0", ReconStep(tool="phase0", ran=True, note=note,
                                  dropped_out_of_scope=seeds.dropped))

    # (1) subdomain enumeration of each wildcard apex (passive sources).
    subfinder_hosts: set[str] = set()
    for apex in seeds.subfinder:
        step = run_subfinder(runner, guard, ctx, apex)
        oos.close("subfinder", step, _refilter_hosts(guard, step))
        subfinder_hosts.update(step.hosts)
    candidate_hosts = sorted(set(seeds.httpx_hosts) | subfinder_hosts)

    # Always seed endpoints from the in-scope hosts so recon yields output even with no
    # external tools installed.
    records: dict[tuple[str, str], dict[str, object]] = {}
    # S10-PD.5(1): the discovered parameter NAMES per (method, url), SEPARATE from `records`
    # (a record replaced by `_record` loses none of them); merged at persistence (9).
    found: dict[tuple[str, str], list[ParamItem]] = {}

    def _record(rec: dict[str, object]) -> None:
        key = (str(rec["method"]), str(rec["url"]))
        if key in records:
            # Prefer a concrete status / auth signal over a bare seed.
            if rec.get("status") is not None:
                prior = records[key].get("content_type")
                if rec.get("content_type") == "" and isinstance(prior, str) and prior:
                    rec = {**rec, "content_type": prior}  # S10-C1.7: keep a known media
                records[key] = rec
        else:
            records[key] = rec

    def _record_httpx(recs: Iterable[dict[str, object]]) -> None:
        for ep in recs:
            _record(_endpoint_record(
                str(ep["url"]), status=_status(ep.get("status")), auth=bool(ep.get("auth")),
                content_type=ct if isinstance(ct := ep.get("content_type"), str) else ""))

    for host in candidate_hosts:
        if guard.covers_url(f"https://{host}/"):  # S6-2.12(2): never an uncovered root
            _record(_endpoint_record(f"https://{host}/"))
    for seed in seeds.httpx_urls:  # URL assets: the URL itself, never its bare host
        _record(_endpoint_record(seed))

    # (2) httpx pass 1: hosts, then the URL assets, on stdin (passive fingerprint flags).
    step1 = run_httpx(runner, guard, ctx, [*candidate_hosts, *seeds.httpx_urls], identity)
    oos.close("httpx", step1, _refilter_httpx(guard, step1))
    pass1 = list(step1.endpoints)
    _record_httpx(pass1)

    # (3) favicon through the guarded HttpClient, (4) clone clustering.
    primaries = {h: recs[0] for h, recs in _by_host(pass1).items()}
    favicons, favicon_total = _favicons(http, guard, primaries)
    _cap_note(steps, "favicon", "favicon URL(s)", favicon_total, _MAX_FAVICONS)  # MH1
    clusters = _cluster(primaries, favicons)

    # (5) nmap: Phase-0 IPs + the in-scope IPv4 resolved by pass 1, minus CDN-fronted ones.
    seed_ips = set(seeds.nmap_ips)
    resolved: set[str] = set()
    fronted: set[str] = set()
    for rec in pass1:
        for ip in filter(_is_ipv4, _str_list(rec.get("ips"))):
            resolved.add(ip)
            if rec.get("cdn") is True:
                fronted.add(ip)  # ANY record listing it with cdn => excluded
    excluded = fronted - seed_ips  # a Phase-0 IP is never excluded (pass 1 never probes it)
    nmap_step = run_nmap(runner, guard, ctx, sorted(seed_ips | (resolved - excluded),
                                                     key=_ipv4_int), identity)
    oos.close("nmap", nmap_step, _refilter_nmap(guard, nmap_step))

    # (6) httpx pass 2 on the HTTP ports nmap found (present iff >= 1 http service).
    pass2: list[dict[str, object]] = []
    if any(s.get("http") is True for s in nmap_step.services):
        targets, r1_refused = _pass2_targets(guard, scope, seeds, candidate_hosts, pass1,
                                             nmap_step.services)
        step2 = run_httpx(runner, guard, ctx, targets, identity)
        oos.close("httpx_ports", step2, _refilter_httpx(guard, step2) + r1_refused)
        pass2 = list(step2.endpoints)
        _record_httpx(pass2)

    live = sorted({str(r["url"]) for r in [*pass1, *pass2]
                   if clusters.clone_of.get(str(r.get("host", ""))) is None})
    tech_of: dict[str, set[str]] = {}
    host_of: dict[str, str] = {}
    for rec in [*pass1, *pass2]:
        host_of.setdefault(str(rec["url"]), str(rec.get("host", "")))
        tech_of.setdefault(str(rec.get("host", "")), set()).update(_str_list(rec.get("tech")))

    # (7) URL/endpoint discovery: katana, gau (passive), ffuf per stack.
    if crawl:
        crawl_live = live
        if not pass1:  # no live URL known (httpx absent / silent): the pre-S6-2 host roots
            fallback = [f"https://{h}/" for h in candidate_hosts]
            crawl_live = sorted({*(u for u in fallback if guard.covers_url(u)), *live})
        crawl_targets = _dedupe([*seeds.httpx_urls, *crawl_live])
        # RF1 (PLAN §RF1.5): the 3xx of the live (non-clone) httpx records, first record per
        # URL, sorted by URL, followed same-origin + in scope; the new seeds are APPENDED.
        live_set = set(crawl_live)
        first: dict[str, tuple[str, int | None, object]] = {}
        for rec in [*pass1, *pass2]:  # pass1 first; FIRST record per URL wins
            rec_url = str(rec["url"])
            if rec_url in live_set and rec_url not in first:
                first[rec_url] = (rec_url, _status(rec.get("status")),
                                  _asset_headers(rec).get("location"))
        client = http
        redirects = follow_redirects(
            [first[u] for u in sorted(first)], crawl_targets, guard.covers_url,
            None if client is None else (lambda u: _fetch_redirect(client, u)))
        if redirects.followed or redirects.ignored:  # <=> >= 1 source in REDIRECT_STATUSES
            steps.append(ReconStep(tool=REDIRECT_STEP_TOOL, ran=True, note=redirects.note()))
        for target in redirects.followed:
            _record(_endpoint_record(target))  # GET, status None, source "recon"
        crawl_targets = _dedupe([*crawl_targets, *redirects.followed])  # APPENDED at the end
        for url in crawl_targets[:_MAX_CRAWL_TARGETS]:
            katana_step = run_katana(runner, guard, ctx, url, identity, jsluice=jsluice)
            oos.close("katana", katana_step, _refilter_urls(guard, katana_step))
            for item in katana_step.endpoints:  # S10-PD.5(2): JS endpoints + forms, with params
                method, item_url = str(item.get("method", "GET")), str(item.get("url", ""))
                _record(_endpoint_record(item_url, method=method))
                found.setdefault((method, item_url), []).extend(_params_of(item))
        _cap_note(steps, "katana", "crawl target(s)", len(crawl_targets),  # MH1
                  _MAX_CRAWL_TARGETS)
        for apex in seeds.subfinder:
            gau_step = run_gau(runner, guard, ctx, apex)
            oos.close("gau", gau_step, _refilter_urls(guard, gau_step))
            for gau_url in gau_step.urls:
                _record(_endpoint_record(gau_url))
        wordlists: dict[str, list[str]] = {}
        for url in live[:_MAX_FUZZ_TARGETS]:
            host = host_of.get(url, "")
            if host not in wordlists:
                wordlists[host] = select_wordlist(sorted(tech_of.get(host, set())))[1]
            ffuf_step = run_ffuf(runner, guard, ctx, url, identity, wordlists[host])
            oos.close("ffuf", ffuf_step, _refilter_urls(guard, ffuf_step))
            for hit in ffuf_step.endpoints:
                _record(_endpoint_record(str(hit["url"]), status=_status(hit.get("status"))))
        _cap_note(steps, "ffuf", "live URL(s)", len(live), _MAX_FUZZ_TARGETS)  # MH1

        # (7b) OpenAPI / Swagger specs of the live origins (S10-PD.5(3)): only through the
        # guarded client, only with >= 1 live origin (hyp. 585) — else no step, no request.
        live_origin_list = sorted({_origin(u) for u in live})
        origins = live_origin_list[:MAX_SPEC_ORIGINS]
        if http is not None and origins:
            specs = _fetch_specs(http, guard, origins)
            refused, ops, unmatched = specs.refused, 0, 0
            templated: list[tuple[str, SpecOperation]] = []
            concrete: set[tuple[str, str]] = set()  # (origin, path) declared untemplated
            for origin, spec in specs.accepted:
                ops += len(spec.operations)
                for op in spec.operations:
                    if op.templated:  # never a record (hyp. 581): attached below
                        templated.append((origin, op))
                        continue
                    concrete.add((origin, op.path))
                    op_url = origin + op.path  # the FETCHED origin only, never a spec host
                    if not guard.covers_url(op_url):
                        refused += 1
                        continue
                    _record(_endpoint_record(op_url, method=op.method))
                    found.setdefault((op.method, op_url), []).extend(op.params)
            for origin, op in templated:  # after the plain ops of EVERY origin
                matches = [key for key, rec in records.items()
                           if key[0] == op.method and _origin(key[1]) == origin
                           and (origin, str(rec["path"])) not in concrete
                           and _binds_ids(op.path, str(rec["path"]))]
                for key in matches:
                    found.setdefault(key, []).extend(op.params)
                unmatched += 0 if matches else 1
            oos.close("openapi", ReconStep(tool="openapi", ran=True,
                                           note=_spec_note(specs, len(origins), ops, unmatched)),
                      refused)
            _cap_note(steps, "openapi", "live origin(s)", len(live_origin_list),  # MH1
                      MAX_SPEC_ORIGINS)

        # (7c) passive extraction from the .js ALREADY recorded (S17.5): GET records on a LIVE
        # origin, status absent or < 400, sorted — else no step, no request (hyp. 736). Each
        # target is fetched ONCE through the guarded client; never a probe of what it names,
        # never a body / value persisted (hyp. 740), refusals booked under "katana" (hyp. 735).
        live_origins = {_origin(u) for u in live}
        js_cands = sorted({url for (m, url), rec in records.items()
                           if m == "GET" and is_js_url(url) and _origin(url) in live_origins
                           and not (isinstance(st := rec.get("status"), int) and st >= 400)})
        if http is not None and js_cands:
            tally = _JsTally()
            js_targets: list[str] = []
            for js_url in js_cands:  # NON-consuming pre-check only, never check_url (hyp. 567)
                if guard.covers_url(js_url):
                    js_targets.append(js_url)
                else:
                    tally.refused += 1  # never requested
            js_total = len(js_targets)  # MH1: after covers_url, before the cap
            js_targets = js_targets[:MAX_JS_FILES]
            for js_url in js_targets:
                extract = _js_extract(http, js_url, tally)
                if extract is None:
                    continue
                tally.dynamic += extract.dynamic_skipped
                tally.relative += extract.relative_skipped
                for js_ep in extract.endpoints:
                    ep_url = resolve_js_url(js_url, js_ep.url)
                    if ep_url is None:
                        tally.dynamic += 1
                        continue
                    if not guard.covers_url(ep_url):
                        tally.refused += 1
                        continue
                    _record(_endpoint_record(ep_url, method=js_ep.method))
                    found.setdefault((js_ep.method, ep_url), []).extend(js_ep.params)
                    tally.kept.add((js_ep.method, ep_url))
                    tally.names += len(js_ep.params)
            oos.close("katana", ReconStep(tool="js-extract", ran=True,
                                          note=tally.note(len(js_targets))),
                      tally.refused)
            _cap_note(steps, "js-extract", "in-scope JS file(s)", js_total, MAX_JS_FILES)  # MH1

    # (8) optional light discovery sweep — recon signals, NEVER findings (PLAN §9).
    if light_nuclei:
        # S6-2.12(3) (hyp. 401): nothing reaches nuclei's stdin without covers_url
        sweep = _dedupe(str(r["url"]) for r in records.values())
        sweep_urls = [u for u in sweep if guard.covers_url(u)]
        unswept = len(sweep) - len(sweep_urls)
        nuclei_step = run_nuclei(runner, guard, ctx, sweep_urls, identity,
                                 tags=NUCLEI_DISCOVERY_TAGS)
        oos.close("nuclei", nuclei_step, _refilter_signals(guard, nuclei_step) + unswept)
        for signal in nuclei_step.endpoints:
            matched = str(signal.get("matched_at", ""))
            if not matched:
                continue
            signal_note = f"nuclei:{signal.get('template', '')}({signal.get('severity', '')})"
            rec = _endpoint_record(matched)
            key = (str(rec["method"]), str(rec["url"]))
            existing = records.get(key, rec)
            prior = str(existing.get("notes", ""))
            existing["notes"] = f"{prior}; {signal_note}".strip("; ")
            records[key] = existing

    # (9) persist deterministically (stable order by (url, method), hyp. 593). Params: the
    # discovered names + the URL's own query names + the legacy path id, merged (S10-PD.5(4)).
    persisted: list[Endpoint] = []
    for key, rec in sorted(records.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        params = merge_params([*found.get(key, []), *query_params(key[1], "url-query"),
                               *([path_id_param()] if rec.get("has_id") else [])])
        status_val = rec.get("status")
        endpoint = Endpoint(
            id=memory.new_id("ep"), ts="", method=str(rec["method"]),
            url=str(rec["url"]), host=str(rec["host"]), path=str(rec["path"]),
            params=[dict(p) for p in params], auth=bool(rec.get("auth", False)),
            source="recon",
            status=int(status_val) if isinstance(status_val, int) else None,
            tested_for=[], notes=str(rec.get("notes", "")),
            content_type=str(rec.get("content_type") or ""),
        )
        persisted.append(memory.add_endpoint(endpoint))

    # (10) the consolidated inventory (+ its human view) — only when a folder is given.
    assets = _build_assets(
        scope, seeds, _scope_fmts(scope, guard, seeds), subfinder_hosts, candidate_hosts,
        pass1, pass2, nmap_step.services, favicons, clusters,
    )
    drops = dict(oos.drops)
    if views_dir is not None:
        inventory: dict[str, object] = {
            "schema": ASSETS_SCHEMA,
            "phase0": {"subfinder": seeds.subfinder,
                       "httpx": [*seeds.httpx_hosts, *seeds.httpx_urls],
                       "nmap": seeds.nmap_ips},
            "assets": assets, "clusters": clusters.entries, "oos_drops": drops,
            "cdn_excluded": len(excluded), "exclusions": sorted(set(scope.exclusions)),
        }
        candidates = sorted({str(r["host"]) + str(r["templated_path"])
                             for r in records.values() if r.get("has_id")})
        _write_views(views_dir, inventory, candidates[:_MAX_MD_CANDIDATES], persisted)

    return ReconReport(
        steps=steps, endpoints=persisted, hosts=candidate_hosts, scope_assets=len(scope.assets),
        assets=assets, oos_drops=drops,
    )
