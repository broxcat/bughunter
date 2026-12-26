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
import html
import ipaddress
import itertools
import json
import math
import os
import re
import socket
import stat
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, ParamSpec, TypeVar, cast
from urllib.parse import urlsplit

import httpx

from bughunter.memory import Endpoint, Memory
from bughunter.security import (
    Halt,
    HourlyCap,
    RequestAudit,
    Scope,
    ScopeAsset,
    ScopeGuard,
    TestCategory,
    halt_for,
    is_safe_read_url,
)
from bughunter.security.scope import asset_allows_host
from bughunter.tools.base import RunCtx
from bughunter.tools.recon.external import (
    MAX_CNAMES,
    NMAP_DEFAULT_PORTS_SET,
    RESPONSE_HEADER_ALLOWLIST,
    CommandResult,
    CommandRunner,
    ReconIdentity,
    ReconStep,
    SubprocessRunner,
    _launch_refused,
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
    from bughunter.notebook.scoring import HostTriage
    from bughunter.tools.http import HttpClient, HttpResponse

_P = ParamSpec("_P")
_T = TypeVar("_T")

# Bound the CIDR expansion of Phase 0 (S6-2.2, hyp. 396).
_MAX_CIDR_HOSTS = 256
# Bound the crawl fan-out so a large live surface cannot explode the step count.
_MAX_CRAWL_TARGETS = 25
_MAX_FUZZ_TARGETS = 10
_MAX_FAVICONS = 25
# MH1 (PLAN §MH1.5): a cap that drops >= 1 item leaves ONE synthetic, never-persisted step.
CAP_STEP_TOOL: Final = "cap"
CAP_NOTE: Final = "{phase}: {dropped} of {total} {item} dropped by cap {cap}"
# BH38 (PLAN §BH38.3): the wall-clock cap of ONE recon; what it cut is never called probed.
TIME_CAP_STEP_TOOL: Final = "time-cap"
TIME_CAP_NOTE: Final = "truncated at the recon time cap ({seconds:g} s): not reached = {phases}"
TIME_CAP_SKIPPED: Final = "not reached (recon time cap)"
TIME_CAP_REQUESTS: Final = "; not sent (recon time cap): {bound}{count} request(s)"
TIME_CAP_ABANDONED: Final = "; sent, then abandoned (recon time cap): 1 request(s)"
_REQUEST_SECONDS: Final = 30.0  # a request running at the cap may last this in all (== HttpClient)
_MAX_NOTE_HOSTS: Final = 5
_MD_TRUNCATED_TITLE: Final = "## Truncated at the recon time cap"
_MD_TRUNCATED_LEGEND: Final = (
    "- this inventory is INCOMPLETE: nothing was started after the cap. A host was not looked at, "
    "or only in part, by a phase that lists it; targets not known = they depend on a phase above")
_NOT_REACHED: Final = "unknown: not-reached"
_MD_TRIAGE_NOT_REACHED: Final = (
    "; not-reached = left unasked by a recon cut at its time cap, and not asked since")
_PASSIVE_PHASES: Final = ("subfinder", "gau")  # they ask third parties, about an apex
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
_MD_TRIAGE_TITLE: Final = "## Surface triage"
_MD_TRIAGE_TIERS: Final = ("surface", "unknown", "dup-of", "skip")  # == notebook.scoring.TIERS
_MD_TRIAGE_LEGEND: Final = (
    "- skip = looked at, nothing to hunt seen; dup-of X = same root page as X, not examined "
    "itself: hunt X first; unknown = not enough evidence to skip")
_MD_TRIAGE_STALE: Final = "- unavailable: assets.json or the ledger is unreadable; run recon again"
# BH65 (PLAN §BH65.3(2)): the CLOSED description of an answer that only says "denied" or "go to
# another host". Any key, header name, value, technology, title, tag or sentence outside of it
# makes the answer not plain, and a host with one such answer is never skipped. The table of
# §BH65.3(2) says, for every field received, whether it is closed, bounded or why it is ignored.
# Each pattern has ONE way to read a text (no token can end where the next one may start) and only
# reads texts shorter than _PLAIN_SIZE: a hostile answer cannot hold recon.
_PLAIN_SERVER: Final = (
    r"(?:nginx|apache|openresty|caddy|litespeed|varnish|cloudflare|cloudfront|akamaighost|awselb)"
    r"(?:/\d{1,5}(?:\.\d{1,5}){0,3})?"
    r"(?: \((?:ubuntu|debian|centos|red hat enterprise linux|amazon linux|unix)\))?")
_HTTP_DATE: Final = r"[a-z]{3}, \d\d[ -][a-z]{3}[ -]\d{4} \d\d:\d\d:\d\d gmt"
_PLAIN_HEADERS: Final = {name: re.compile(value, re.ASCII) for name, value in {
    "date": _HTTP_DATE, "expires": rf"{_HTTP_DATE}|0|-1", "content-length": r"1?\d{1,3}",
    "connection": "keep-alive|close", "keep-alive": r"timeout=\d+(?:, ?max=\d+)?",
    "transfer-encoding": "chunked", "vary": "accept-encoding", "pragma": "no-cache",
    "cache-control": r"(?:(?:private|public|no-cache|no-store|must-revalidate|(?:s-)?max-?age=\d+)"
                     r"(?:, ?|$))*",
    "content-type": r"text/html(?:; ?charset=(?:utf-8|iso-8859-1|us-ascii|windows-1252))?",
    "server": _PLAIN_SERVER,
    # no credentials, query, fragment nor escape: any of them may carry a way back
    "location": r"(?:https?:)?//[a-z0-9.-]+(?::\d+)?(?:/[\w./~-]*)?",
    "strict-transport-security": r"max-age=\d+(?:; ?includesubdomains)?(?:; ?preload)?",
    "x-frame-options": "deny|sameorigin", "x-content-type-options": "nosniff",
    "x-xss-protection": "[01](?:; ?mode=block)?",
    "referrer-policy": "no-referrer(?:-when-downgrade)?|(?:strict-)?origin"
                       "(?:-when-cross-origin)?|same-origin|unsafe-url",
    "mime-version": r"1\.0", "cf-ray": "[0-9a-f]{16}-[a-z]{3}",
    "cf-cache-status": "dynamic|hit|miss|expired|bypass|stale|revalidated|updating|none",
    "x-amz-cf-id": r"[\w=-]{1,80}", "x-amz-cf-pop": r"[a-z]{3}\d+-[cp]\d+",
    "x-cache": "(?:hit|refreshhit|miss|error|redirect) from cloudfront",
    "via": r"[\d.]{1,3} [0-9a-f]{32}\.cloudfront\.net \(cloudfront\)"}.items()}
_PLAIN_TECH: Final = frozenset({
    "nginx", "apache http server", "openresty", "caddy", "litespeed", "varnish", "hsts", "http/3",
    "cloudflare", "amazon cloudfront", "akamai", "amazon web services", "amazon elb", "ubuntu",
    "debian", "centos", "red hat"})
_PLAIN_TAG: Final = re.compile(
    r'<(?:!doctype html(?: public "-//ietf//dtd html 2\.0//en")?'
    r'|/?(?:html|head|title|body|center|address|pre|h1|h2|hr|br|p|a)'
    r'|!-- a padding to disable msie and chrome friendly error page --)\s*/?>')
_PLAIN_TEXT: Final = re.compile(
    r"(?:(?:(?:403 )?(?:forbidden|access denied)|(?:30[12378] )?(?:moved permanently|found"
    r"|moved temporarily|see other|temporary redirect|permanent redirect)"
    r"|you don't have permission to access"
    r" (?:this resource|\"?@\"?)(?: on this server)?|the document has moved here"
    r"|(?:reference #|https://errors\.edgesuite\.net/)[0-9a-f]+(?:\.[0-9a-f]+)*|" + _PLAIN_SERVER
    + r"(?: @)?) ?\.?(?: |$))*")
_PROBE_PATHS: Final = ("/favicon.ico", *SPEC_CANDIDATE_PATHS)
_PLAIN_SIZE: Final = range(-1, 2000)  # bytes or characters; -1 = the tool did not know
_PLAIN_COUNT: Final = range(200)  # words, lines
_HTTPX_DNS: Final = frozenset({"a", "aaaa", "cname", "resolvers", "host", "host_ip"})
_HTTPX_KEYS: Final = _HTTPX_DNS | {
    "url", "input", "timestamp", "time", "port", "scheme", "path", "method", "failed",
    "status_code", "lines",
    "words", "content_length", "cdn", "cdn_name", "cdn_type", "title", "webserver", "tech",
    "header", "content_type", "location", "knowledgebase"}
_KATANA_KEYS: Final = (frozenset({"timestamp", "request", "response"}),
                       frozenset({"method", "endpoint", "tag", "attribute", "source"}),
                       frozenset({"status_code", "headers", "technologies", "content_length"}))
_FFUF_KEYS: Final = frozenset({"commandline", "time", "results", "config"})
# Parent/element -> the attributes nmap may give there; ``=`` : required, with that value.
_NMAP: Final = {
    "/nmaprun": "scanner args start startstr version xmloutputversion",
    "nmaprun/scaninfo": "type protocol numservices services",
    "nmaprun/verbose": "level", "nmaprun/debugging": "level", "nmaprun/hosthint": "",
    "hosthint/status": "state=up reason reason_ttl", "hosthint/address": "addr addrtype=ipv4",
    "hosthint/hostnames": "", "nmaprun/host": "starttime endtime",
    "host/status": "state=up reason reason_ttl", "host/address": "addr addrtype=ipv4",
    "host/hostnames": "", "host/ports": "", "host/times": "srtt rttvar to",
    "ports/extraports": "state=closed|filtered count",
    "extraports/extrareasons": "reason count proto ports",
    "ports/port": "protocol=tcp portid=" + "|".join(map(str, sorted(NMAP_DEFAULT_PORTS_SET))),
    "port/state": "state=open|closed|filtered reason reason_ttl",
    "port/service": "name method conf",  # nmap's own table of ports, never what a port said
    "nmaprun/runstats": "", "runstats/finished": "time timestr elapsed summary exit=success",
    "runstats/hosts": "up down total"}
# One escape, whole: \n and co, a named entity, then a code in base 16 (three forms), 10 and 8.
_ESCAPE: Final = re.compile(
    r"\\[nrtbfv]|&[a-z][a-z0-9]{1,31};?|(?:&#x0*|\\u\{0*)([0-9a-f]{1,6})[;}]?"
    r"|[\\%]u([0-9a-f]{4})|(?:\\x|%)([0-9a-f]{2})|&#0*([0-9]{1,7});?|\\([0-3][0-7]{2}|[0-7]{1,2})",
    re.IGNORECASE | re.ASCII)
# The longest text searched for names (characters): what recon already accepts to read of a .js.
# Longer, it is not judged (:func:`_judge`): one text can then cost some 200 MiB, not gigabytes.
_MAX_JUDGED: Final = MAX_JS_BYTES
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

    @property
    def truncated(self) -> bool:
        """BH38: the recon time cap left something unreached (the time-cap step says what)."""
        return any(s.tool == TIME_CAP_STEP_TOOL for s in self.steps)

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


def _judge(least: _T, judge: Callable[_P, _T], *args: _P.args, **kwargs: _P.kwargs) -> _T:
    """``judge(...)``, or ``least`` when it raises: THE boundary between what a target or a tool
    wrote and the run (BH65, PLAN §BH65.2(8)). ``least`` must be what proves the LEAST, so a
    failure costs a ``skip``, never a host nor the recon. ``Halt`` is no ``Exception``: it goes
    through."""
    try:
        return judge(*args, **kwargs)
    except Exception:
        return least


def _host_of(url: str) -> str:
    """The host of an http(s) URL as the guard folds it (lowercase, no final dot), ``""`` for
    anything else. TOTAL."""
    return (origin_key(url) or ("", "", 0))[1].rstrip(".")


def _host_label(item: str) -> str:
    """BH38: the host of a URL, a ``host:port`` or a bare host, in the ONE form every host set of
    the time cap holds: lowercase, no final dot, no port, no IPv6 brackets. TOTAL."""
    return _host_of(item if "://" in item else f"http://{item}") or item.lower()


def _internal(host: str) -> bool:
    """Whether ``host`` can only be reached from inside: an address that is not public, a name
    without a dot or under a suffix reserved for private use (RFC 6761, RFC 6762, ICANN)."""
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        last = host.rpartition(".")[2]
        return last == host or not last[:1].isalpha() or last in ("localhost", "local", "internal")


def named_hosts(text: str, hosts: Set[str], own: str = "") -> set[str]:
    """The ``hosts`` other than ``own`` that ``text`` names (:func:`_names`); ALL of them when
    that cannot be told. TOTAL."""
    return _judge({h for h in hosts if h != own}, _names, text, hosts, own)


def _named_in(lines: Iterable[str], hosts: Set[str], own: str = "") -> set[str]:
    """:func:`named_hosts` over the output of a tool, whole lines at a time and never more than
    ``_MAX_JUDGED`` at once (a line longer than that alone cannot be told)."""
    found: set[str] = set()
    block: list[str] = []
    room = _MAX_JUDGED
    for line in lines:
        if block and len(line) >= room:
            found |= named_hosts("\n".join(block), hosts, own)
            block, room = [], _MAX_JUDGED
        block.append(line)
        room -= len(line) + 1
    return found | named_hosts("\n".join(block), hosts, own)


def _undo(text: str, level: int) -> str:
    """``text`` with each escape replaced by its character, by what that is: 0, a dot, a dash or
    an escape sign; 1, any ASCII character but a letter or a digit; 2, anything."""
    def one(match: re.Match[str]) -> str:
        if match.lastindex:
            code = int(match[match.lastindex], (16, 16, 16, 10, 8)[match.lastindex - 1])
            done = chr(min(code, 0x10FFFF))
        else:
            done = html.unescape(match[0]) if match[0][0] == "&" else " "
        known = done.isascii() and not done.isalnum() if level else done in ".-%\\&#;"
        return done if known or level == 2 else match[0]

    return _ESCAPE.sub(one, text)


@lru_cache(maxsize=1 << 16)
def _reduced(name: str) -> str:
    """The letters and digits of a host name: computed once, not once per text."""
    return re.sub(r"[^a-z0-9]+", "", name.lower())


def _named_as_written(text: str, hosts: Set[str], own: str) -> set[str]:
    """One stage of :func:`_names`."""
    flat = text.lower()
    whole, mine = re.sub(r"[^a-z0-9]+", "", flat), _reduced(own)
    found = {h for h in hosts if h != own and _reduced(h) in whole}
    if own and (inside := {h for h in found if _reduced(h) in mine}):
        rest = re.sub(r"[^a-z0-9]+", "", flat.replace(own.lower(), " "))
        found -= {h for h in inside if _reduced(h) not in rest}
    return found


def _names(text: str, hosts: Set[str], own: str) -> set[str]:
    """COARSE on purpose: only letters and digits are compared, IPs included, so quotes, slashes,
    dots written apart or literals side by side never hide a name. ``text`` is searched as written
    AND after each undoing of its escapes (nested too), the least destructive first (:func:`_undo`):
    undoing one may damage a name written in clear. A host whose letters are part of ``own``'s is
    searched where ``own``, as WRITTEN, has been taken out."""
    if len(text) > _MAX_JUDGED:
        raise ValueError("too long to be judged")
    found = _named_as_written(text, hosts, own)
    for level in range(3):
        for _ in range(6):
            if (done := _undo(text, level)) == text:
                break
            text = done  # one stage in memory at a time
            found |= _named_as_written(text, hosts - found, own)
    return found


def _head_names(headers: Mapping[object, object]) -> dict[str, object]:
    """``headers`` by normalised name; shorter than ``headers`` when one is given twice."""
    return {str(k).strip().lower().replace("_", "-"): v for k, v in headers.items()}


def _plain(url: str, status: object, headers: object, *, tech: object = (), title: object = "",
           size: object = 0, body: str = "") -> bool:
    """Whether an answer of ``url`` matches the CLOSED description: a 403 or a redirect to another
    host (or to the same path of another origin of this one) and nothing else. TOTAL; fails
    closed on whatever is unknown, malformed or unexpected."""
    if (not isinstance(headers, Mapping) or not isinstance(tech, list | tuple)
            or not isinstance(title, str) or type(size) is not int or size not in _PLAIN_SIZE
            or len(title) + len(body) not in _PLAIN_SIZE or (key := origin_key(url)) is None):
        return False
    heads = _head_names(headers)
    location = heads.get("location")
    away = redirect_class(status if type(status) is int else None, location, url)
    if away not in ("cross-host", "upgrade") and (
            status != 403 or location is not None or "content-type" not in heads):
        return False
    if len(heads) != len(headers) or not all(k in _PLAIN_HEADERS and isinstance(v, str)
               and len(v) in _PLAIN_SIZE and _PLAIN_HEADERS[k].fullmatch(v.strip().lower())
               for k, v in heads.items()):
        return False
    if not all(isinstance(t, str) and re.sub(r":[\d.]+$", "", t.lower()) in _PLAIN_TECH
               for t in tech):
        return False
    if named_hosts(urlsplit(str(location or "")).path, {key[1]}):
        return False
    text = html.unescape(f"{title} {body}").lower().replace(f'<a href="{location}">'.lower(), "<a>")
    host, path = re.escape(key[1]), re.escape(urlsplit(url).path or "/")
    asked = rf"(?:https?://{host})?{path}(?=\"| on )|server at {host} port {key[2]}\b"
    text = re.sub(asked, "@", " ".join(_PLAIN_TAG.sub(" ", text).split()))
    return _PLAIN_TEXT.fullmatch(text) is not None


def _json(line: str) -> dict[str, object]:
    """``line`` as a JSON object; ``{}`` for anything else, a key given twice or a line longer
    than ``_MAX_JUDGED`` included."""
    if len(line) > _MAX_JUDGED:
        return {}

    def once(pairs: list[tuple[str, object]]) -> dict[str, object]:
        if len(record := dict(pairs)) != len(pairs):
            raise ValueError("duplicate key")
        return record

    try:
        parsed: object = json.loads(line, object_pairs_hook=once)
    except (ValueError, RecursionError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _httpx_plain(rec: Mapping[str, object]) -> bool:
    """:func:`_plain` on one raw httpx record, whose keys must ALL be known and which must speak
    of its own ``url``."""
    base, header, url = rec.get("knowledgebase", {}), rec.get("header", {}), str(rec.get("url"))
    key = origin_key(url)
    if (key is None or set(rec) - _HTTPX_KEYS or rec.get("failed")
            or not isinstance(header, Mapping) or not isinstance(base, Mapping)
            or set(base) - {"PageType", "pHash"} or base.get("pHash")
            or base.get("PageType", "") not in ("", "error", "nonerror")
            or any(str(rec.get(k, v)) != v for k, v in (
                ("method", "GET"), ("scheme", key[0]), ("port", str(key[2])),
                ("path", urlsplit(url).path or "/")))
            or any(type(n := rec.get(k, 0)) is not int or n not in _PLAIN_COUNT
                   for k in ("words", "lines"))):
        return False
    extra = {"content-type": rec.get("content_type"), "server": rec.get("webserver"),
             "location": rec.get("location")}
    extra = {k: v for k, v in extra.items() if v}
    heads = _head_names(header)
    return len(heads) == len(header) and all(
        _plain(url, rec.get("status_code"), both, tech=rec.get("tech", []),
               title=rec.get("title", ""), size=rec.get("content_length", 0))
        for both in ({**extra, **heads}, {**heads, **extra}))  # they must agree


def _katana_plain(line: str, seed: str) -> bool:
    """Whether a katana line only repeats ``seed``: its bare URL, or a record with known keys,
    found in no page (``tag``, ``attribute``, ``source``) and with a :func:`_plain` answer."""
    def echo(url: str) -> bool:
        return not set("#@") & set(url) and _redirect_key(url) == _redirect_key(seed)

    rec = _json(line)
    if not rec:
        return echo(line)
    request, response = rec.get("request"), rec.get("response")
    if not isinstance(request, dict) or not isinstance(response, dict):
        return False
    url = request.get("endpoint")
    return (not any(set(d) - keys for d, keys in zip((rec, request, response), _KATANA_KEYS,
                                                     strict=True))
            and isinstance(url, str) and echo(url)
            and request.get("method") == "GET"
            and not any(request.get(k) for k in ("tag", "attribute", "source"))
            and _plain(url, response.get("status_code"), response.get("headers"),
                       tech=response.get("technologies", []),
                       size=response.get("content_length", 0)))


def _ffuf_plain(lines: Sequence[str]) -> bool:
    """Whether ffuf printed nothing but ONE report without any result."""
    rec = _json(lines[0]) if len(lines) == 1 else {}
    return rec.get("results") == [] and not set(rec) - _FFUF_KEYS


def _nmap_plain(text: str, launched: Set[str]) -> bool:
    """Whether ``ports`` carries all that nmap said: a whole document of :data:`_NMAP` elements,
    without text, on each ``launched`` IP once, each port told once with its state."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return False
    for path, e in [("/nmaprun", root),
                    *((f"{up.tag}/{e.tag}", e) for up in root.iter() for e in up)]:
        rule = dict(word.partition("=")[::2] for word in _NMAP.get(path, "").split())
        if (path not in _NMAP or set(e.keys()) - set(rule) or (e.text or "").strip()
                or (e.tail or "").strip()
                or any(v and e.get(k) not in v.split("|") for k, v in rule.items())):
            return False
    hosts = root.findall("host")
    ports = [[p.get("portid") for p in h.iter("port")] for h in hosts]
    return (sorted([a.get("addr", "") for a in h.findall("address")] for h in hosts)
            == [[ip] for ip in sorted(launched)]
            and all(len(set(ids)) == len(ids) for ids in ports)
            and all(len(p.findall("state")) == 1 for p in root.iter("port")))


def _some(items: Sequence[str]) -> str:
    """The first :data:`_MAX_NOTE_HOSTS` items, and how many more there are."""
    more = len(items) - _MAX_NOTE_HOSTS
    return ", ".join(items[:_MAX_NOTE_HOSTS]) + (f", +{more} more" if more > 0 else "")


@contextmanager
def _ends_by(limit: float) -> Iterator[None]:
    """Inside this block httpcore's waits for the network get at most the time left before
    ``limit`` (``time.monotonic``) and, past it, its next read or write raises ITS OWN timeout:
    httpcore and httpx clean up after it as after any other, so the client stays usable. Bounded at
    the CLASS: a connection already open obeys too. PRIVATE names of httpcore, imported here so that
    a recon without a cap never needs them."""
    import httpcore
    from httpcore._backends.sync import SyncBackend, SyncStream, TLSinTLSStream

    def left(timeout: float | None) -> float:
        return min(1e6 if timeout is None else timeout, max(limit - time.monotonic(), 0.001))

    def wait(own: Callable[..., Any]) -> Callable[..., Any]:
        def call(stream: object, *data: Any, **named: Any) -> Any:
            """httpcore passes the data and the timeout by position or by name (SOCKS)."""
            if time.monotonic() >= limit:  # data that is always ready never times out
                raise httpcore.ReadTimeout("recon time cap")
            named["timeout"] = left(data[1] if len(data) > 1 else named.get("timeout"))
            return own(stream, *data[:1], **named)
        return call

    def start_tls(stream: SyncStream, ssl_context: Any, server_hostname: str | None = None,
                  timeout: float | None = None) -> Any:
        return tls(stream, ssl_context, server_hostname, left(timeout))

    def connect_tcp(backend: SyncBackend, host: str, port: int, timeout: float | None = None,
                    **options: Any) -> Any:
        """httpcore gives its timeout to EACH address of ``host``."""
        try:
            found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        for n, (*_, address) in enumerate(found, 1):
            try:
                return connect(backend, str(address[0]), port, left(timeout), **options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                if n == len(found):  # every address was tried: its answer, as without a cap
                    raise
                if time.monotonic() >= limit:
                    raise httpcore.ConnectTimeout("recon time cap") from exc
        raise httpcore.ConnectError("getaddrinfo returned no address")

    tls, connect = SyncStream.start_tls, SyncBackend.connect_tcp
    bounds: list[tuple[type, str, Callable[..., Any]]] = [
        (SyncBackend, "connect_tcp", connect_tcp), (SyncStream, "start_tls", start_tls),
        *((cls, name, wait(vars(cls)[name]))
          for cls in (SyncStream, TLSinTLSStream) for name in ("read", "write"))]
    owned = [(cls, name, vars(cls)[name]) for cls, name, _ in bounds]
    try:
        for cls, name, bound in bounds:
            setattr(cls, name, bound)
        yield
    finally:
        limit = math.inf  # first: whatever interrupts the next lines, nothing is bounded any more
        for cls, name, own in owned:
            setattr(cls, name, own)


class _TimeCap:
    """BH38 (PLAN §BH38.3): the wall-clock cap of ONE recon. Asked before every launch, httpx batch
    and native request. A tool that started is never cut, its own timeout bounds it; a native
    request has none, so :meth:`bounded` is it. Without a cap the clock is never read, httpcore is
    left alone and nothing is ever skipped. ``window``: the rate limiter's, in seconds."""

    def __init__(self, seconds: float | None, window: float = 0.0) -> None:
        self.seconds = seconds
        if seconds is not None:
            with _ends_by(math.inf):  # httpcore has changed: refused here, before any launch
                pass
        # waiting for the rate comes first: the pacer, then one RATE_LIMITED wait (campaign)
        self._request_seconds = _REQUEST_SECONDS + 2 * window
        self.abandoned: str | None = None  # the phase whose last request was abandoned
        self._end = None if seconds is None else _monotonic() + seconds
        self._phase = ""
        self.missed: dict[str, list[str]] = {}  # phase -> the host of each thing not started
        self.asked: set[str] = set()  # the hosts a tool was launched at
        self._next: list[str] = []  # the hosts of the launch about to start

    def enter(self, phase: str) -> None:
        """``phase`` starts. After a cut it is listed even without a known target: what it would
        have looked at depends on what was not reached."""
        self._phase = phase
        if self.missed:
            self.missed.setdefault(phase, [])

    def skip(self, items: Sequence[str]) -> bool:
        """True when ``items`` must not be started; they are then recorded under the phase."""
        hosts = [_host_label(i) for i in items]
        if self._end is None or not (items or self.missed) or _monotonic() < self._end:
            self._next = hosts
            return False
        self.missed.setdefault(self._phase, []).extend(hosts)
        return True

    def launched(self, result: CommandResult) -> None:
        """A launch came back: its hosts were asked, unless the gate refused it or its phase only
        asks third parties. A tool that is absent never gets here."""
        if self._phase not in _PASSIVE_PHASES and not _launch_refused(result):
            self.asked.update(self._next)

    @contextmanager
    def bounded(self, url: str) -> Iterator[None]:
        """One native request. Past the cap AND past its own time it is abandoned: a plain failure
        of that request, whose host is then listed under the phase. ``HttpClient``'s timeout is
        per read, so an answer that drips would never end."""
        if self._end is None:
            yield
            return
        # the cap is read first: a stall between the two reads may only push the limit later
        limit = max(self._end - _monotonic(), self._request_seconds) + time.monotonic()
        try:
            with _ends_by(limit):
                yield
        except httpx.TimeoutException:
            if time.monotonic() < limit:
                raise
            self.abandoned = self._phase
            self.missed.setdefault(self._phase, []).append(_host_label(url))
            raise RuntimeError("recon time cap: request abandoned") from None

    def count(self) -> int:
        """What the CURRENT phase did not start."""
        return len(self.missed.get(self._phase, [])) - (self.abandoned == self._phase)

    def requests_note(self, bound: str = "") -> str:
        note = TIME_CAP_REQUESTS.format(bound=bound, count=n) if (n := self.count()) else ""
        return note + (TIME_CAP_ABANDONED if self.abandoned == self._phase else "")

    def phases(self) -> list[dict[str, object]]:
        """``not_reached`` of ``assets.json``: pipeline order, distinct hosts in launch order."""
        return [{"phase": p, "hosts": _dedupe(hosts)} for p, hosts in self.missed.items()]

    def note(self) -> str:
        parts = [f"{phase}: " + (f"{len(hosts)} host(s) ({_some(hosts)})" if hosts
                                 else "targets not known")
                 for phase, hosts in ((p, _dedupe(h)) for p, h in self.missed.items())]
        return TIME_CAP_NOTE.format(seconds=self.seconds or 0.0, phases="; ".join(parts))


class _OutputTap:
    """Forwards every launch UNCHANGED and keeps the raw outputs, by tool, until :meth:`take`.
    In memory only, and no copy: lines are only cut when they are taken."""

    def __init__(self, runner: CommandRunner, time_cap: _TimeCap | None = None) -> None:
        self._runner = runner
        self._time_cap = time_cap
        self._outputs: dict[str, list[str]] = {}

    def available(self, tool: str) -> bool:
        return self._runner.available(tool)

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        result = self._runner.run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        if self._time_cap is not None:
            self._time_cap.launched(result)
        self._outputs.setdefault(_tool_name(argv), []).append(result.stdout)
        return result

    def take(self, tool: str) -> list[str]:
        """The lines ``tool`` printed since the last call, which are then forgotten."""
        return [ln.strip() for out in self._outputs.pop(tool, []) for ln in out.splitlines()
                if ln.strip()]


class _ProbeLog:
    """Forwards ``get`` UNCHANGED to the guarded client and remembers what each answer was.

    BH65 (PLAN §BH65.3(5)): wraps EVERY request of the pipeline (favicon, OpenAPI, redirect hops,
    ``.js``). ``seen``: one fact per request, status None when nothing came back. ``named``: the
    ``hosts`` the headers or the body of ANOTHER host name; every host, the answering one included,
    when an answer cannot be judged. Every exception and ``Halt`` of the client propagates;
    judging an answer never raises (:func:`_judge`) nor changes it. BH33 (PLAN §BH33.3): with
    ``skip_over_cap``, ``Halt(RATE_CAP)`` alone becomes a plain failure of that request. BH38: over
    ``time_cap`` the request is not sent, fails the same way and leaves NO fact in ``seen``; one
    abandoned was sent, so its fact stays, without an answer."""

    def __init__(self, http: HttpClient, hosts: Set[str] = frozenset(), *,
                 skip_over_cap: bool = False, time_cap: _TimeCap | None = None) -> None:
        self._http = http
        self._time_cap = time_cap or _TimeCap(None)
        self._skip_over_cap = skip_over_cap
        self._hosts = hosts
        self.seen: list[tuple[str, dict[str, object]]] = []
        self.named: set[str] = set()

    def get(self, url: str, category: TestCategory) -> HttpResponse:
        if self._time_cap.skip([url]):
            raise RuntimeError("recon time cap: request not sent")
        fact = _judge({}, _seen_fact, url, None, None, False)
        try:
            try:
                with self._time_cap.bounded(url):
                    response = self._http.get(url, category)
            except Halt as halt:
                # BH33 (PLAN §BH33.4): not sent; a halt here would redo this recon for ever
                if not self._skip_over_cap or halt.kind != "RATE_CAP":
                    raise
                raise RuntimeError("hourly cap: request not sent") from None
            named, fact = _judge(({*self._hosts, _host_of(url)}, fact), self._hear, url, response)
            self.named |= named
            return response
        finally:
            self.seen.append((url, fact))

    def _hear(self, url: str, response: HttpResponse) -> tuple[set[str], dict[str, object]]:
        """The hosts ``response`` names and the fact it is."""
        if len(response.body) > _MAX_JUDGED:  # before any copy of it
            raise ValueError("too long to be judged")
        body = response.body.decode("utf-8", "replace")
        heads = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
        named = named_hosts(f"{heads}\n{response.reason}\n{body}", self._hosts, _host_of(url))
        return named, _seen_fact(url, response.status, response.location, _plain(
            url, response.status, response.headers, title=response.reason, body=body))


def _hear_httpx(line: str, known: Set[str]) -> tuple[str, str, set[str], bool]:
    """One raw httpx line: its URL, the host it is about (``""`` when it says none), the hosts it
    names, and whether it is :func:`_httpx_plain`."""
    raw = _json(line)
    url = str(raw.get("url", ""))
    own = _host_of(url)
    said = {k: v for k, v in raw.items() if k not in _HTTPX_DNS}
    named = named_hosts(json.dumps(said, ensure_ascii=False) if own else line, known, own)
    return url, own, named, _httpx_plain(raw)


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
    plain: Mapping[str, bool], probed: Sequence[tuple[str, dict[str, object]]],
    crawled: set[str], specs: set[str], partial: set[str],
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
            # None (it could not be computed) reads as an inventory without evidence: no skip
            "evidence": _judge(None, _host_evidence, host, records, plain, probed, crawled, specs,
                               bool(partial & {host, *ips})),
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


def _triage(assets: object, endpoints: Sequence[Endpoint] | None) -> list[HostTriage] | None:
    """``triage_hosts`` behind a function-local import: a module-level one is a cycle (notebook ->
    writer -> campaign -> engine -> this module)."""
    from bughunter.notebook.scoring import triage_hosts  # local: notebook imports campaign

    triage = None if endpoints is None else _judge(None, triage_hosts, assets, endpoints)
    return triage and _judge(None, _unasked, triage, assets)


def _unasked(triage: list[HostTriage], assets: object) -> list[HostTriage]:
    """BH38 (PLAN §BH38.5): a host without an answer that a cut left unasked reads
    :data:`_NOT_REACHED`, last, not ``no-response``."""
    hosts = {*_str_list(_md_map(assets).get("not_asked"))}
    return sorted((replace(t, verdict=_NOT_REACHED)
                   if t.host in hosts and t.verdict == "unknown: no-response" else t
                   for t in triage), key=lambda t: t.verdict == _NOT_REACHED)


def _md_truncated(cuts: Sequence[Mapping[str, object]]) -> list[str]:
    """BH38: per truncated recon, every phase it did not finish and ALL the hosts not reached."""
    lines = [_MD_TRUNCATED_LEGEND]
    for cut in cuts:
        lines.append(f"- recon of {_md_clean(_some(_str_list(cut.get('assets'))))}, "
                     f"stopped at its cap of {_md_value(cut.get('cap_seconds'))} s")
        for item in _md_maps(cut.get("not_reached")):
            hosts = _md_list(item.get("hosts"))
            lines.append(f"- not reached, {_md_value(item.get('phase'))}: " + (
                f"{len(hosts)} host(s): {_md_value(hosts)}" if hosts else "targets not known"))
    return lines


def _md_triage(triage: Sequence[HostTriage] | None) -> list[str]:
    """BH65 (PLAN §BH65.3(6)): the counts, the legend, one line per host with a surface, then one
    line per other verdict with ALL its hosts (no cap). ``None`` => the stale line, never an old
    verdict."""
    if triage is None:
        return [_MD_TRIAGE_STALE]
    counts = Counter(t.tier for t in triage)
    lines = [f"- hosts: {len(triage)} ("
             + ", ".join(f"{tier} {counts[tier]}" for tier in _MD_TRIAGE_TIERS) + ")",
             _MD_TRIAGE_LEGEND + (_MD_TRIAGE_NOT_REACHED if any(
                 t.verdict == _NOT_REACHED for t in triage) else "")]
    for t in triage:
        if t.tier == "surface":
            lines.append(f"- {_md_clean(t.host)}: {_md_clean(t.verdict)} "
                         f"({t.priority}, score {t.score})")
    for verdict, group in itertools.groupby((t for t in triage if t.tier != "surface"),
                                            key=lambda t: t.verdict):
        hosts = [_md_clean(t.host) for t in group]
        lines.append(f"- {_md_clean(verdict)} ({len(hosts)}): {', '.join(hosts)}")
    return lines


def _triage_lines(triage: Sequence[HostTriage] | None) -> list[str]:
    """:func:`_md_triage` as text a file can hold, the stale line when it cannot be rendered."""
    lines = _judge([_MD_TRIAGE_STALE], _md_triage, triage)
    return [ln.encode("utf-8", "replace").decode("utf-8") for ln in lines]


def render_recon_md(assets: Mapping[str, object], candidates: Sequence[str],
                    parameters: Sequence[Endpoint] = (),
                    triage: Sequence[HostTriage] | None = None) -> str:
    """The HUMAN view of ``assets.json`` (S6-2.7) and of the persisted endpoints' parameter
    names (S10-PD.6): pure, byte-deterministic, never read back as data (not authoritative,
    like the scope view) — :func:`refresh_parameters_view` only re-renders its ``## Parameters``
    section in place (S11.6), and its ``## Surface triage`` one when it has it. BH65: without
    ``triage`` the output is the one from before that section, byte for byte."""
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
    cuts = _md_maps(assets.get("truncated"))
    drops = _md_map(assets.get("oos_drops"))
    oos = [f"- exclusions: {_md_value(assets.get('exclusions'))}"]
    oos += [f"- {key}: {_md_value(drops.get(key, 0))}" for key in OOS_KEYS]
    oos.append(f"- cdn_excluded: {_md_value(assets.get('cdn_excluded', 0))}")
    sections = [
        RECON_MD_HEADER,
        "# Recon",
        *([_md_section(_MD_TRUNCATED_TITLE, _md_truncated(cuts))] if cuts else []),
        *([] if triage is None else [_md_section(_MD_TRIAGE_TITLE, _triage_lines(triage))]),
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


# --- one inventory from several recons (BH33) -----------------------------------------------

# BH33 (PLAN §BH33.3): a campaign runs one recon PER ASSET; their inventories are merged.
_MERGEABLE: Final = ("bughunter/assets@1", ASSETS_SCHEMA)
_PRIMARY_KEYS: Final = ("status", "title", "favicon_hash", "content_length", "cluster_id",
                        "headers", "content_type")


def _rejudged(entry: Mapping[str, object], host: str, guard: ScopeGuard, scanned: Set[str],
              ) -> dict[str, object]:
    """A PRIOR entry under the CURRENT scope, which still has its host: a refused URL or IP leaves
    it. The rest does not say which URL (page facts) or IP (ports) it came from, so it goes too:
    unknown, until a recon says it again. ``scanned``: the prior IPs nmap no longer scans."""
    urls, ips = _str_list(entry.get("urls")), _str_list(entry.get("ips"))
    kept: dict[str, object] = {
        **entry, "host": host, "urls": [u for u in urls if _judge(False, guard.covers_url, u)],
        "ips": [ip for ip in ips if guard.check_host(ip).allow]}
    if kept["urls"] != urls:
        kept |= {**dict.fromkeys(_PRIMARY_KEYS), "title": "", "headers": {}, "tech": [],
                 "evidence": {"answers": [], "probes": [], "crawled": False, "openapi": False,
                              "partial": True}}
    if kept["ips"] != ips or scanned & set(ips):
        kept["ports"] = []
    return kept


def _merge_evidence(old: object, new: object) -> dict[str, object] | None:
    """Every fact of both; None (no evidence, so no ``skip``) when either has none. ``crawled``:
    by each of those that got an answer."""
    if not (isinstance(old, Mapping) and isinstance(new, Mapping)):
        return None
    facts: dict[str, object] = {}
    for key in ("answers", "probes"):
        items = [*_md_maps(old.get(key)), *_md_maps(new.get(key))]
        facts[key] = [f for i, f in enumerate(items) if f not in items[:i]]
    crawled = {e.get("crawled") is True for e in (old, new) if _md_maps(e.get("answers"))}
    return {**facts, "crawled": crawled == {True},
            "openapi": old.get("openapi") is True or new.get("openapi") is True, "partial": True}


def _merge_entry(old: Mapping[str, object], new: Mapping[str, object], listed: Set[str],
                 swept: bool) -> dict[str, object]:
    """ONE host seen by two recons, as :func:`_build_assets` would have shown it from the records
    of both. The lists are united; status, title, favicon, headers… come TOGETHER from the page
    that sorts first there, the new one at equality: an answer to httpx pass 1, then one on a
    port nmap found; then https first; then the URL as written (:func:`_record_key`). The URL
    says the pass, since httpx repeats what it was given: ``https://name`` or an asset URL, which
    always has a path, against ``http://host:port``. Last, a URL the scope does not ask for
    (``listed``): the one of an asset recon discovered, or ``https://name`` once the name is no
    longer an asset; but before the ports of an address the scope does not have ``swept``, since
    only the recon of such a URL looks at them.
    A page without headers takes those of the first port found: from the entry that shows that
    port, or from what the same page had."""
    def found(url: str) -> bool:
        return url.count("/") == 2 and url.count(":") == 2

    def rank(url: str) -> tuple[int, bool, str]:
        late = 2 if found(url) else 0 if url in listed else 3 if swept else 1
        return late, url[:6] != "https:", url

    def page(entry: Mapping[str, object], fresh: bool) -> tuple[int, bool, str]:
        urls = _str_list(entry.get("urls")) if entry.get("status") is not None else []
        if fresh:  # the page is the one THIS recon asked for, listed or not
            urls = sorted(urls, key=lambda u: (found(u), u[:6] != "https:", u))[:1]
        return min(map(rank, urls), default=(4, True, ""))

    def both(key: str) -> set[str]:
        return {*_str_list(old.get(key)), *_str_list(new.get(key))}

    first, last = page(old, False), page(new, True)
    base, other = (old, new) if first < last else (new, old)
    facts = {k: base[k] for k in _PRIMARY_KEYS if k in base}
    ports, own = (any(map(found, _str_list(e.get("urls")))) for e in (other, base))
    if ports and not own and (first == last or max(first, last)[0] == 2):
        for key in ("headers", "content_type"):  # filled from pass 2, as in _build_assets
            facts[key] = facts.get(key) or other.get(key)
    sources = (old.get("source"), new.get("source"))
    return {
        **old, **new, **facts,
        "source": "subfinder" if "subfinder" in sources else new.get("source"),
        "ips": sorted(filter(_is_ip, both("ips")), key=_ip_key),
        "tech": sorted(both("tech")), "urls": sorted(both("urls")),
        "cname": sorted(both("cname"))[:MAX_CNAMES],
        "ports": sorted({p for e in (old, new) for p in _md_list(e.get("ports"))
                         if type(p) is int}),
        "cdn": old.get("cdn") is True or new.get("cdn") is True,
        "cdn_name": base.get("cdn_name") or other.get("cdn_name"),
        "evidence": _merge_evidence(old.get("evidence"), new.get("evidence")),
    }


def merge_inventory(prior: object, new: Mapping[str, object], guard: ScopeGuard,
                    ) -> dict[str, object]:
    """``new``, the inventory of ONE asset, over ``prior`` (the parsed ``assets.json``). PURE.

    No host of ``prior`` still in scope is lost, and nothing of it out of the CURRENT scope is
    kept (:func:`_rejudged`); an unusable ``prior`` counts for nothing. What the CLI takes from
    the whole scope is taken from it again: ``source`` and ``fmt``, and the ports of a host, which
    are those of its IPs. The clusters are regrouped by ``cluster_id``, a hash of the page and
    never of the members, so clones are found across assets. ``partial`` is set on every host: one
    asset's recon does not look for the names of the others' hosts, so no ``skip`` may rest on it.
    ``phase0``: what the current scope lists AND one of the two had, in the CLI's order.
    ``oos_drops``, ``cdn_excluded`` and ``exclusions`` stay those of ``new``."""
    old = prior if isinstance(prior, Mapping) and prior.get("schema") in _MERGEABLE else {}
    scope = Scope(assets=list(guard.assets), exclusions=[])
    seeds = phase0(scope, guard)
    fmts = _scope_fmts(scope, guard, seeds)
    listed = {"subfinder": seeds.subfinder, "httpx": [*seeds.httpx_hosts, *seeds.httpx_urls],
              "nmap": seeds.nmap_ips}
    was, now = ({k: {*_str_list(_md_map(doc.get("phase0")).get(k))} for k in listed}
                for doc in (old, new))
    scanned = was["nmap"] - {*listed["nmap"]}
    entries: dict[str, Mapping[str, object]] = {}
    for entry in _md_maps(old.get("assets")):
        raw = entry.get("host")
        host = raw.lower() if isinstance(raw, str) else ""  # a file edited by hand
        if host not in entries and guard.check_host(host).allow:
            entries[host] = _rejudged(entry, host, guard, scanned)
    for entry in _md_maps(new.get("assets")):
        host = str(entry.get("host"))
        named = host in seeds.httpx_hosts or _pass1_host_ok(guard, host) and any(  # by subfinder
            a.fmt == "WILDCARD_DOMAIN" and asset_allows_host(a, host) for a in scope.assets)
        roots = (f"https://{host}", f"http://{host}") if named else ()
        entries[host] = entry if host not in entries else _merge_entry(
            entries[host], entry, {*seeds.httpx_urls, *roots},
            not _is_ip(host) or host in listed["nmap"])
    members: dict[str, list[str]] = {}
    for host in sorted(entries):
        if isinstance(cid := entries[host].get("cluster_id"), str):
            members.setdefault(cid, []).append(host)
    assets: list[dict[str, object]] = []
    for host in sorted(entries):
        entry, cid = entries[host], entries[host].get("cluster_id")
        first = members[cid][0] if isinstance(cid, str) else host
        seen = entry.get("evidence")
        # source, fmt, ports: as _build_assets says them, from the whole scope and every IP
        source, fmt = "httpx", next((a.fmt for a in scope.assets if asset_allows_host(a, host)), "")
        if host in fmts:
            source, fmt = "scope", fmts[host]
        elif entry.get("source") == "subfinder":
            source, fmt = "subfinder", "WILDCARD_DOMAIN"
        ports = {p for h in (host, *_str_list(entry.get("ips"))) if h in entries
                 for p in _md_list(entries[h].get("ports")) if type(p) is int}
        assets.append({**entry, "source": source, "fmt": fmt, "ports": sorted(ports),
                       "clone_of": None if first == host else first,
                       "evidence": {**seen, "partial": True} if isinstance(seen, Mapping)
                       else None})
    clusters = [{"id": cid, **{k: entries[hosts[0]].get(k) for k in
                               ("favicon_hash", "title", "content_length")}, "members": hosts}
                for cid, hosts in sorted(members.items())]
    return {**new, "assets": assets, "clusters": clusters, "phase0": {
        k: [v for v in values if v in was[k] | now[k]] for k, values in listed.items()}}


def _allows_label(guard: ScopeGuard, host: str) -> bool:
    """Whether the scope allows the host labelled ``host``, written with or without a final dot:
    a URL asset keeps its own, and an exclusion refuses both."""
    return any(guard.check_host(host + dot).allow for dot in ("", "."))


def _not_asked(prior: object, cut: Iterable[str], asked: Set[str], guard: ScopeGuard) -> list[str]:
    """BH38 (PLAN §BH38.5): the hosts a cut left unasked and that no recon has asked since: those
    ``prior`` said, plus those of this recon if it was ``cut``, minus those it ``asked``."""
    known = {_host_label(h) for h in [*_str_list(_md_map(prior).get("not_asked")), *cut]}
    return sorted(h for h in known - asked if _allows_label(guard, h))


def _merge_truncated(prior: object, new: Mapping[str, object], recon: Set[str],
                     guard: ScopeGuard) -> list[dict[str, object]]:
    """BH38 (PLAN §BH38.5): what ``prior`` said was cut stays said until a recon of the same asset
    replaces it: its assets minus those of THIS ``recon``, and nothing out of the current scope."""
    left = {a.normalized for a in guard.assets} - recon
    apexes = phase0(Scope(assets=list(guard.assets), exclusions=[]), guard).subfinder

    def phases(cut: Mapping[str, object]) -> Iterable[dict[str, object]]:
        for item in _md_maps(cut.get("not_reached")):
            hosts = _str_list(item.get("hosts"))
            kept = [h for h in hosts if _allows_label(guard, h)
                    or item.get("phase") in _PASSIVE_PHASES and h in apexes]
            if kept or not hosts:  # an emptied list would read "targets not known"
                yield {**item, "hosts": kept}

    cuts = [{**cut, "assets": kept, "not_reached": [*phases(cut)]}
            for cut in _md_maps(_md_map(prior).get("truncated"))
            if (kept := [a for a in _str_list(cut.get("assets")) if a in left])]
    return [*cuts, *map(dict, _md_maps(new.get("truncated")))]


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
                 parameters: Sequence[Endpoint], triage: Sequence[HostTriage] | None) -> None:
    views_dir.mkdir(parents=True, exist_ok=True)
    data = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    _write_atomic(views_dir / ASSETS_FILE, data.encode("ascii"))
    view = render_recon_md(obj, candidates, parameters, triage or [])
    if triage is None:  # an unreadable ledger is SAID, never a partial triage
        view = splice_triage_section(view, None) or view
    # BH33 (PLAN §BH33.3): a lone surrogate is escaped, as in the JSON just written, never fatal
    _write_atomic(views_dir / RECON_MD_FILE, view.encode("utf-8", "backslashreplace"))


def _splice_section(text: str, title: str, body: list[str]) -> str | None:
    """``text`` with the section ``title`` re-rendered as ``body``, or None when no line is exactly
    that title. Pure. The section runs from its title up to the blank line preceding the next
    ``## `` title (or the end of the text); everything else is kept byte for byte."""
    lines = text.split("\n")
    try:
        start = lines.index(title)
    except ValueError:
        return None
    end = next((i for i in range(start + 1, len(lines) - 1)
                if lines[i] == "" and lines[i + 1].startswith("## ")), None)
    if end is None:  # the last section: up to the end, its final newline kept
        end = len(lines) - 1 if lines[-1] == "" else len(lines)
    return "\n".join([*lines[:start], *_md_section(title, body).split("\n"), *lines[end:]])


def splice_parameters_section(text: str, endpoints: Sequence[Endpoint]) -> str | None:
    """``text`` with its ``## Parameters`` section re-rendered from ``endpoints`` (S11.6), or
    None when no line is exactly that title. Pure (:func:`_splice_section`): everything else is
    kept byte for byte, so ``splice(render_recon_md(a, c, P), Q) == render_recon_md(a, c, Q)``.
    """
    return _splice_section(text, _MD_PARAMETERS_TITLE, _md_parameters(endpoints))


def splice_triage_section(text: str, triage: Sequence[HostTriage] | None) -> str | None:
    """``text`` with its ``## Surface triage`` section re-rendered (BH65); None when the view has
    none — it is never added."""
    return _splice_section(text, _MD_TRIAGE_TITLE, _triage_lines(triage))


def _load_inventory(views_dir: Path) -> object | None:
    """The parsed ``assets.json`` of ``views_dir``, or None when absent or unreadable."""
    try:
        doc: object = json.loads((views_dir / ASSETS_FILE).read_bytes().decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return doc


def refresh_parameters_view(views_dir: Path, endpoints: Sequence[Endpoint],
                            memory: Memory | None = None, guard: ScopeGuard | None = None) -> bool:
    """Splice the ``## Parameters`` section of the EXISTING human view in ``views_dir`` (S11.6,
    hyp. 605): the rest of the view (candidates, assets…) is not re-rendered — what it was
    rendered from is not persisted. Absent, not a regular file, not UTF-8 or without the
    section => ``False`` and NOTHING is created nor written. Otherwise ``True``; the file is
    replaced atomically only when its bytes change. Any other ``OSError`` propagates.
    BH65: an existing ``## Surface triage`` is recomputed from ``assets.json`` and the WHOLE
    ledger of ``memory`` (never the partial ``endpoints``) in the SAME write; any of them missing
    or unusable leaves the stale line, never an old ``skip``."""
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
    spliced = _judge(text, splice_parameters_section, text, endpoints)
    if spliced is None:
        return False
    if _MD_TRIAGE_TITLE in spliced.split("\n"):
        triage = _triage(_load_inventory(views_dir), _ledger_view(memory, guard))
        spliced = splice_triage_section(spliced, triage) or spliced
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


def redirect_class(status: int | None, location: object, url: str) -> str | None:
    """What the ``Location`` of a 3xx answer of ``url`` says (BH65, PLAN §BH65.3(2)). PURE.

    None outside :data:`REDIRECT_STATUSES`; else ``unusable`` (absent, truncated, masked, or to an
    :func:`_internal` host: a live application behind a wrong setting), ``upgrade`` (same host,
    other origin, same path), ``same-host``, ``login`` (other host, with a query — OAuth / OIDC /
    SAML / CAS carry their state there — or an auth word in the host or path) or ``cross-host``.
    Host names are only compared, as the guard folds them, never recognised."""
    if status not in REDIRECT_STATUSES:
        return None
    target = redirect_target(location, url)
    here = origin_key(url)
    there = None if target is None else origin_key(target)
    if target is None or here is None or there is None:
        return "unusable"
    if (away := _host_of(target)) == _host_of(url):
        same_path = (urlsplit(target).path or "/") == (urlsplit(url).path or "/")
        return "upgrade" if there[::2] != here[::2] and same_path else "same-host"
    from bughunter.notebook.scoring import AUTH_WORDS  # local: notebook imports campaign

    full = urlsplit(scrub_header_value("location", location, url) or "")
    named = f"{full.netloc}{full.path}".lower()
    if full.query or any(w in named for w in AUTH_WORDS):
        return "login"
    return "unusable" if _internal(away) else "cross-host"


def _seen_fact(url: str, status: object, location: object, plain: bool) -> dict[str, object]:
    """One observed answer as ``assets.json`` persists it: path, port, status, redirect class and
    whether it is :func:`_plain` — never a Location, a query, a header or a body."""
    key = origin_key(url)
    code = status if type(status) is int else None
    return {"path": (urlsplit(url).path if key else "") or "/",
            "port": None if key is None else key[2], "status": code,
            "redirect": redirect_class(code, location, url), "plain": plain}


def _host_evidence(host: str, records: Sequence[Mapping[str, object]], plain: Mapping[str, bool],
                   probed: Sequence[tuple[str, dict[str, object]]], crawled: set[str],
                   specs: set[str], partial: bool) -> dict[str, object]:
    """The ``evidence`` key of one asset (PLAN §BH65.3(2)), from answers ALREADY received.

    An ``upgrade`` stands only if the origin it names answered itself. ``crawled`` needs EVERY
    other answering URL to be in ``crawled`` (the seeds whose crawl went beyond the seed)."""
    ordered = sorted(records, key=lambda r: str(r.get("url", "")))
    origins = {origin_key(str(r.get("url", ""))) for r in ordered}
    answers: list[dict[str, object]] = []
    for rec in ordered:
        url = str(rec.get("url", ""))
        location = _asset_headers(rec).get("location")
        fact = _seen_fact(url, rec.get("status"), location, plain.get(url, False))
        if fact["redirect"] == "upgrade" and origin_key(
                redirect_target(location, url) or "") not in origins:
            fact["redirect"] = "same-host"
        answers.append(fact)
    probes = [f for u, f in sorted(probed, key=lambda p: p[0])  # any other path (a hop, a .js)
              if _host_of(u) == host and f["path"] in _PROBE_PATHS]  # was RECEIVED
    need = {str(r.get("url", "")) for r, a in zip(ordered, answers, strict=True)
            if a["redirect"] != "upgrade"}
    return {"answers": answers, "probes": probes, "crawled": bool(need) and need <= crawled,
            "openapi": any(_host_of(o) == host for o in specs), "partial": partial}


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


def _ledger_view(memory: Memory | None, guard: ScopeGuard | None) -> list[Endpoint] | None:
    """The WHOLE ledger (every source, every run) still covered by the scope, read without
    consuming a token; None when it is absent or unreadable: no triage from a partial one."""
    if memory is None or guard is None:
        return None
    try:
        return [ep for ep in memory.endpoints() if guard.covers_url(ep.url)]
    except Exception:  # whatever a hand-edited record makes the scope check raise
        return None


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
    merge_views: bool = False,
    skip_over_cap: bool = False,
    max_seconds: float | None = None,
) -> ReconReport:
    cap = _TimeCap(max_seconds, guard.limiter.window_s)  # BH38: first, everything below counts
    identity = identity or ReconIdentity.from_guard(guard)
    # Installed HERE, on any runner (injected or default): no launch escapes the guard.
    runner = tap = _OutputTap(
        _GuardedRunner(runner or SubprocessRunner(), guard, identity.rate_per_second), cap)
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
    cap.enter("subfinder")
    for apex in seeds.subfinder:
        if cap.skip([apex]):
            continue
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
    cap.enter("httpx")
    targets1 = [*candidate_hosts, *seeds.httpx_urls]
    step1 = (ReconStep(tool="httpx", ran=False, note=TIME_CAP_SKIPPED)
             if not targets1 and cap.skip([])  # none KNOWN: subfinder was cut
             else run_httpx(runner, guard, ctx, targets1, identity, skip=cap.skip))
    oos.close("httpx", step1, _refilter_httpx(guard, step1))
    pass1 = list(step1.endpoints)
    _record_httpx(pass1)

    # (3) favicon through the guarded HttpClient, (4) clone clustering.
    primaries = {h: recs[0] for h, recs in _by_host(pass1).items()}
    known = frozenset({*candidate_hosts, *seeds.nmap_ips,
                       *map(_host_of, seeds.httpx_urls)})
    probe_log = None if http is None else _ProbeLog(http, known, skip_over_cap=skip_over_cap,
                                                    time_cap=cap)
    watched = cast("HttpClient | None", probe_log)
    # Hosts recon was told something about that no plain fact carries.
    partial: set[str] = set()
    crawled: set[str] = set()
    spec_origins: set[str] = set()
    cap.enter("favicon")
    favicons, favicon_total = _favicons(watched, guard, primaries)
    _cap_note(steps, "favicon", "favicon URL(s)", favicon_total, _MAX_FAVICONS)  # MH1
    # BH38: a host whose favicon was not asked for is no clone, on less evidence than usual.
    clusters = _cluster({h: r for h, r in primaries.items()
                         if _host_label(h) not in cap.missed.get("favicon", [])}, favicons)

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
    scanned = seed_ips | (resolved - excluded)
    cap.enter("nmap")
    to_scan = sorted(scanned, key=_ipv4_int)
    nmap_step = (ReconStep(tool="nmap", ran=False, note=TIME_CAP_SKIPPED) if cap.skip(to_scan)
                 else run_nmap(runner, guard, ctx, to_scan, identity))
    if (heard := tap.take("nmap")) and not _judge(
            False, _nmap_plain, "\n".join(heard), scanned):
        partial |= scanned  # and, in _build_assets, every host that resolves to one of them
    oos.close("nmap", nmap_step, _refilter_nmap(guard, nmap_step))

    # (6) httpx pass 2 on the HTTP ports nmap found (present iff >= 1 http service).
    pass2: list[dict[str, object]] = []
    cap.enter("httpx_ports")
    if any(s.get("http") is True for s in nmap_step.services):
        targets, r1_refused = _pass2_targets(guard, scope, seeds, candidate_hosts, pass1,
                                             nmap_step.services)
        # BH38: a scanned address that has a web port and no answer yet: only httpx can ask it
        cap.asked -= ({_host_label(t) for t in targets}
                      - {_host_label(str(r["host"])) for r in pass1})
        step2 = run_httpx(runner, guard, ctx, targets, identity, skip=cap.skip)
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
        # no live URL known (httpx absent / silent, not cut): the pre-S6-2 host roots
        if not pass1 and "httpx" not in cap.missed:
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
        client = watched
        cap.enter("redirects")
        redirects = follow_redirects(
            [first[u] for u in sorted(first)], crawl_targets, guard.covers_url,
            None if client is None else (lambda u: _fetch_redirect(client, u)))
        if redirects.followed or redirects.ignored:  # <=> >= 1 source in REDIRECT_STATUSES
            redirects.requests -= cap.count()  # presented to the client, not sent
            steps.append(ReconStep(tool=REDIRECT_STEP_TOOL, ran=True,
                                   note=redirects.note() + cap.requests_note()))
        for target in redirects.followed:
            _record(_endpoint_record(target))  # GET, status None, source "recon"
        crawl_targets = _dedupe([*crawl_targets, *redirects.followed])  # APPENDED at the end
        cap.enter("katana")
        for url in crawl_targets[:_MAX_CRAWL_TARGETS]:
            if cap.skip([url]):
                continue
            katana_step = run_katana(runner, guard, ctx, url, identity, jsluice=jsluice)
            if any(_redirect_key(u) != _redirect_key(url) for u in katana_step.urls):
                crawled.add(url)
            own = _host_of(url)
            heard = tap.take("katana")
            partial |= _named_in(heard, known, own)
            if not all(_judge(False, _katana_plain, line, url) for line in heard):
                partial.add(own)
            oos.close("katana", katana_step, _refilter_urls(guard, katana_step))
            for item in katana_step.endpoints:  # S10-PD.5(2): JS endpoints + forms, with params
                method, item_url = str(item.get("method", "GET")), str(item.get("url", ""))
                _record(_endpoint_record(item_url, method=method))
                found.setdefault((method, item_url), []).extend(_params_of(item))
        _cap_note(steps, "katana", "crawl target(s)", len(crawl_targets),  # MH1
                  _MAX_CRAWL_TARGETS)
        if seeds.subfinder:
            cap.enter("gau")
        for apex in seeds.subfinder:
            if cap.skip([apex]):
                continue
            gau_step = run_gau(runner, guard, ctx, apex)
            oos.close("gau", gau_step, _refilter_urls(guard, gau_step))
            gau_urls = set(gau_step.urls)
            said: dict[str, list[str]] = {}  # own host -> its lines: ONE search per host
            for line in tap.take("gau"):  # a line the ledger keeps names its own host there
                said.setdefault(_host_of(line) if line in gau_urls else "", []).append(line)
            for own, heard in said.items():
                partial |= _named_in(heard, known, own)
            for gau_url in gau_step.urls:
                _record(_endpoint_record(gau_url))
        wordlists: dict[str, list[str]] = {}
        cap.enter("ffuf")
        for url in live[:_MAX_FUZZ_TARGETS]:
            if cap.skip([url]):
                continue
            host = host_of.get(url, "")
            if host not in wordlists:
                wordlists[host] = select_wordlist(sorted(tech_of.get(host, set())))[1]
            ffuf_step = run_ffuf(runner, guard, ctx, url, identity, wordlists[host])
            oos.close("ffuf", ffuf_step, _refilter_urls(guard, ffuf_step))
            report = tap.take("ffuf")
            partial |= _named_in(report, known, host)
            if report and not _judge(False, _ffuf_plain, report):
                partial.add(host)
            for hit in ffuf_step.endpoints:
                _record(_endpoint_record(str(hit["url"]), status=_status(hit.get("status"))))
        _cap_note(steps, "ffuf", "live URL(s)", len(live), _MAX_FUZZ_TARGETS)  # MH1

        # (7b) OpenAPI / Swagger specs of the live origins (S10-PD.5(3)): only through the
        # guarded client, only with >= 1 live origin (hyp. 585) — else no step, no request.
        live_origin_list = sorted({_origin(u) for u in live})
        origins = live_origin_list[:MAX_SPEC_ORIGINS]
        cap.enter("openapi")
        if watched is not None and origins:
            probed = [] if probe_log is None else probe_log.seen
            sent = len(probed)
            specs = _fetch_specs(watched, guard, origins)
            # BH38: after a cut, only the origins that got a request are said to be looked at
            asked = len({_origin(u) for u, _ in probed[sent:]}) if cap.count() else len(origins)
            spec_origins = {origin for origin, _spec in specs.accepted}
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
                                           note=_spec_note(specs, asked, ops, unmatched)
                                           + cap.requests_note("up to ")),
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
        cap.enter("js-extract")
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
                extract = _js_extract(cast("HttpClient", probe_log), js_url, tally)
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
                                          note=tally.note(len(js_targets))
                                          + cap.requests_note()),
                      tally.refused)
            _cap_note(steps, "js-extract", "in-scope JS file(s)", js_total, MAX_JS_FILES)  # MH1

    # (8) optional light discovery sweep — recon signals, NEVER findings (PLAN §9).
    if light_nuclei:
        # S6-2.12(3) (hyp. 401): nothing reaches nuclei's stdin without covers_url
        sweep = _dedupe(str(r["url"]) for r in records.values())
        sweep_urls = [u for u in sweep if guard.covers_url(u)]
        unswept = len(sweep) - len(sweep_urls)
        cap.enter("nuclei")
        nuclei_step = (
            ReconStep(tool="nuclei", ran=False, note=TIME_CAP_SKIPPED) if cap.skip(sweep_urls)
            else run_nuclei(runner, guard, ctx, sweep_urls, identity, tags=NUCLEI_DISCOVERY_TAGS))
        oos.close("nuclei", nuclei_step, _refilter_signals(guard, nuclei_step) + unswept)
        partial |= _named_in(tap.take("nuclei"), known)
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

    if cap.missed:  # BH38: said last, and no host may be skipped on what was not looked at
        steps.append(ReconStep(tool=TIME_CAP_STEP_TOOL, ran=False, note=cap.note()))
        partial |= known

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
    plain: dict[str, bool] = {}
    answered = {str(rec["url"]) for rec in [*pass1, *pass2]}
    for line in tap.take("httpx"):  # both passes
        url, own, named, bare = _judge(("", "", set(known), False), _hear_httpx, line, known)
        partial |= named
        plain[url] = plain.get(url, True) and bare
        if url not in answered and not plain[url]:
            partial.add(own)  # an answer that no asset carries
    if probe_log is not None:
        partial |= probe_log.named
    assets = _build_assets(
        scope, seeds, _scope_fmts(scope, guard, seeds), subfinder_hosts, candidate_hosts,
        pass1, pass2, nmap_step.services, favicons, clusters,
        plain, [] if probe_log is None else probe_log.seen, crawled, spec_origins, partial,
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
        own_assets = sorted({a.normalized for a in scope.assets})
        if cap.missed:
            inventory["truncated"] = [{"assets": own_assets, "cap_seconds": max_seconds,
                                       "not_reached": cap.phases()}]
        before = _load_inventory(views_dir)
        if left := _not_asked(before, [str(x["host"]) for x in [*assets, *records.values()]]
                              if cap.missed else [], cap.asked, guard):
            inventory["not_asked"] = left
        candidates = sorted({str(r["host"]) + str(r["templated_path"])
                             for r in records.values() if r.get("has_id")})
        ledger, shown = _ledger_view(memory, guard), persisted
        if merge_views:
            cuts = _merge_truncated(before, inventory, {*own_assets}, guard)
            inventory = merge_inventory(before, inventory, guard) | (
                {"truncated": cuts} if cuts else {})
            if ledger is not None:
                shown = ledger
                candidates = sorted({f"{ep.host}{t}" for ep in ledger
                                     for t, has_id in [_templated(str(ep.path))] if has_id})
        _write_views(views_dir, inventory, candidates[:_MAX_MD_CANDIDATES], shown,
                     _triage(inventory, ledger))

    return ReconReport(
        steps=steps, endpoints=persisted, hosts=candidate_hosts, scope_assets=len(scope.assets),
        assets=assets, oos_drops=drops,
    )
