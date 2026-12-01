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
import stat
import subprocess
import sys
import sysconfig
import tempfile
from collections.abc import Iterable, Mapping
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
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        """``env``: the tool's WHOLE environment (None = inherit). Only nuclei passes one,
        and callers forward it only when given, so runners of other tools may omit it."""
        ...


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
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
        env: Mapping[str, str] | None = None,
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
                env=None if env is None else dict(env),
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
    # URL-granular membership (path-prefix for URL assets), WITHOUT consuming the rate
    # limit — the external tool performs the egress, we only decide scope membership.
    return guard.covers_url(url)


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

# The pinned templates checkout (scripts/install-recon-tools.sh installs it there by default).
NUCLEI_TEMPLATES_ENV = "NUCLEI_TEMPLATES_DIR"
DEFAULT_NUCLEI_TEMPLATES_DIR = "/opt/nuclei-templates"
# Flags pinned on EVERY nuclei launch, right after the binary (nuclei v3.11.1 source):
#  -duc  disable-update-check (cmd/nuclei/main.go:492, :772-774): with it,
#        internal/runner/runner.go:130 skips the version check, the templates fresh
#        install / update and the ignore-file update (all outbound, outside the guard);
#  -ni   no-interactsh (main.go:393): no OAST client to the public oast.* servers
#        (runner.go:382 -> pkg/protocols/common/interactsh/interactsh.go:79);
#  -ept whois  exclude-type whois (main.go:324): a whois template queries RDAP servers
#        (pkg/protocols/whois/whois.go:122-126), never the in-scope target, and no other
#        flag gates that protocol.
NUCLEI_OFFLINE_FLAGS = ("-duc", "-ni", "-ept", "whois")
# -ud <dir> (update-template-dir, main.go:491) -> config.SetTemplatesDir (main.go:651-657):
# the catalog root (runner.go:203) AND the default template set when no -t is given
# (pkg/catalog/loader/loader.go:257-258). With -duc nothing is ever installed there.
NUCLEI_TEMPLATES_FLAG = "-ud"
# nuclei reads its exclusion list (.nuclei-ignore: weak-matcher / fuzz / dos / bruteforce /
# local tags + files) ONLY from <config dir>/.nuclei-ignore (pkg/catalog/config/
# ignorefile.go:17-18, nucleiconfig.go:178-180; applied at internal/runner/runner.go:598-602),
# a file only its template download writes — disabled by -duc. The checkout's copy is put
# there, byte for byte, so nuclei applies it with its own parser.
NUCLEI_IGNORE_FILE = ".nuclei-ignore"
# The ONLY variables nuclei inherits (B1): its config file, PDCP upload/credentials, config-dir
# redirection, proxies, NUCLEI_ARGS… are never passed. HOME / XDG_* are set by us.
NUCLEI_ENV_ALLOW = ("PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")
NUCLEI_ENV_ALLOW_PREFIX = "LC_"


def nuclei_env(source: Mapping[str, str], home: str) -> dict[str, str]:
    """The whole environment of a nuclei launch: the allowlist from ``source`` plus a
    private ``HOME`` / ``XDG_CONFIG_HOME`` / ``XDG_CACHE_HOME`` under ``home``.

    nuclei's config dir is ``$XDG_CONFIG_HOME/nuclei`` (pkg/catalog/config/nucleiconfig.go:
    380-385 via utils folder/std_dirs.go:36-41; goflags v0.1.75 path.go:14-20); a FRESH one
    has no ``config.yaml``, so goflags writes its default and merges nothing (goflags.go:
    131-138) — no operator/attacker ``target:``, ``dashboard:``, ``proxy:``… is applied.
    ``HOME`` also hides ``~/.pdcp`` credentials (utils auth/pdcp/creds.go:19-20).
    """
    env = {k: v for k, v in source.items()
           if k in NUCLEI_ENV_ALLOW or k.startswith(NUCLEI_ENV_ALLOW_PREFIX)}
    env["HOME"] = home
    env["XDG_CONFIG_HOME"] = os.path.join(home, ".config")
    env["XDG_CACHE_HOME"] = os.path.join(home, ".cache")
    return env


def read_nuclei_ignore(templates_dir: str) -> tuple[bytes | None, str]:
    """``(<tdir>/.nuclei-ignore bytes, "")`` or ``(None, <why it is unusable>)``.

    A regular file is required (a symlink is refused, like the templates dir itself)."""
    path = os.path.join(templates_dir, NUCLEI_IGNORE_FILE)
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return None, "absent"
    if not stat.S_ISREG(mode):
        return None, "not a regular file"
    try:
        with open(path, "rb") as fh:
            return fh.read(), ""
    except OSError:
        return None, "unreadable"


def resolve_nuclei_templates_dir(
    templates_dir: str | None = None, env: Mapping[str, str] | None = None
) -> str:
    """The templates dir nuclei runs from: explicit arg > ``$NUCLEI_TEMPLATES_DIR`` > default.

    An empty env value counts as unset (nuclei itself reads it that way, main.go:651-654).
    """
    if templates_dir is not None:
        return templates_dir
    environ = os.environ if env is None else env
    return environ.get(NUCLEI_TEMPLATES_ENV) or DEFAULT_NUCLEI_TEMPLATES_DIR


def nuclei_templates_dir_problem(path: str) -> str | None:
    """Why ``path`` is not usable as the pinned templates dir, or None when it is.

    Required: absolute, normalised (no ``.``/``..``/``//``, no trailing ``/``), not ``/``,
    and an existing REAL directory — a symlink at the path is refused, so the dir nuclei
    runs from is the one the operator installed and checks (``git -C <dir> rev-parse HEAD``),
    not wherever a link was re-pointed to.
    """
    if not path or not os.path.isabs(path):
        return "not an absolute path"
    if path == "/" or os.path.normpath(path) != path or path.startswith("//"):
        return "not a normalised path"
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return "absent"
    if stat.S_ISLNK(mode):
        return "a symlink"
    if not stat.S_ISDIR(mode):
        return "not a directory"
    return None


def nuclei_argv(templates_dir: str, identity: ReconIdentity, severity: str) -> list[str]:
    """The nuclei command line: offline pins + templates dir FIRST, then the sweep options."""
    return [
        NUCLEI, *NUCLEI_OFFLINE_FLAGS, NUCLEI_TEMPLATES_FLAG, templates_dir,
        "-jsonl", "-silent", "-severity", severity,
        "-rate-limit", str(identity.rate_per_second), *identity.header_args(),
    ]


def run_nuclei(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    urls: list[str],
    identity: ReconIdentity,
    *,
    severity: str = "info,low",
    timeout: float = 300.0,
    templates_dir: str | None = None,
    env: Mapping[str, str] | None = None,
) -> ReconStep:
    """Light nuclei sweep over in-scope URLs. Results are recon SIGNALS, never findings.

    A nuclei hit is an informational signal recorded as an endpoint note; it never
    becomes a :class:`Finding` (those require captured cross-user evidence, PLAN §9).

    nuclei never touches the network for itself: always ``-duc -ni -ept whois`` and the
    pinned templates dir (``templates_dir`` > ``env``/``os.environ`` ``NUCLEI_TEMPLATES_DIR``
    > ``/opt/nuclei-templates``). It runs with a bughunter-owned environment
    (:func:`nuclei_env`, allowlist taken from ``env``/``os.environ``) whose HOME is a fresh
    0700 temp dir holding only the checkout's ``.nuclei-ignore``; the dir is removed after
    the run, whatever happens. An unusable templates dir or ignore file is a skipped step —
    nuclei is NOT launched.
    """
    if not runner.available(NUCLEI):
        return _skipped(NUCLEI, "nuclei not installed")
    source = os.environ if env is None else env
    tdir = resolve_nuclei_templates_dir(templates_dir, source)
    problem = nuclei_templates_dir_problem(tdir)
    if problem is not None:
        return _skipped(NUCLEI, f"nuclei templates dir {problem}: {tdir}")
    ignore, why = read_nuclei_ignore(tdir)
    if ignore is None:
        return _skipped(NUCLEI, f"nuclei ignore file {why}: "
                                f"{os.path.join(tdir, NUCLEI_IGNORE_FILE)}")
    if not urls:
        return ReconStep(tool=NUCLEI, ran=True, note="no in-scope URLs to sweep")
    argv = nuclei_argv(tdir, identity, severity)
    # Private, never under state/: mkdtemp (0700), removed on every exit path.
    with tempfile.TemporaryDirectory(prefix="bughunter-nuclei-") as home:
        tool_env = nuclei_env(source, home)
        config_dir = os.path.join(tool_env["XDG_CONFIG_HOME"], NUCLEI)
        os.makedirs(config_dir, mode=0o700)
        with open(os.path.join(config_dir, NUCLEI_IGNORE_FILE), "wb") as fh:
            fh.write(ignore)
        res = runner.run(argv, stdin="\n".join(urls), timeout=timeout, env=tool_env)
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
