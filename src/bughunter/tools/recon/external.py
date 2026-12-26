"""Wrappers around external recon CLIs (subfinder / httpx / katana / gau / nuclei / nmap / ffuf).

nmap = a TCP connect scan without -sV nor NSE over in-scope IPv4 literals; ffuf = a path fuzz
under ONE in-scope URL, every concrete URL it will request passed to the guard before launch.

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

Isolation (PLAN §S4.17, D.24a): every tool is launched through :func:`launch_isolated` —
a bughunter-owned environment (:func:`tool_env` allowlist, no proxy / key / config variable)
whose ``HOME`` / ``XDG_CONFIG_HOME`` / ``XDG_CACHE_HOME`` and working directory are a fresh
private 0700 temp dir removed after the run, and ``-duc`` (no version check) pinned on the
ProjectDiscovery tools. No operator ``config.yaml`` / ``.gau.toml`` / ``~/.pdcp`` is ever
read; subfinder's only optional input is a validated provider-keys file COPIED into that
private HOME (:func:`load_subfinder_providers`).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Protocol
from urllib.parse import SplitResult, urljoin, urlsplit

import yaml
from yaml.events import (
    AliasEvent,
    CollectionStartEvent,
    DocumentEndEvent,
    DocumentStartEvent,
    Event,
    MappingStartEvent,
    NodeEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)

from bughunter.security import ScopeGuard
from bughunter.security.policy import TestCategory
from bughunter.security.scope import parse_http_url

from ..base import RunCtx, write_raw
from ..requestlog import TRUNCATED_SUFFIX, scrub_request_url
from ..safety import redact_observation_text
from .params import (
    DiscoveredEndpoint,
    ParamItem,
    has_template_markers,
    make_param,
    merge_params,
    query_params,
)

# Recon egress is active scanning; the guard applies the same axis-1 checks as any tool.
_CATEGORY: TestCategory = "ACTIVE_SCANNING"

# External recon tools we know how to drive. Order is the pipeline order.
SUBFINDER = "subfinder"
HTTPX = "httpx"
KATANA = "katana"
GAU = "gau"
NUCLEI = "nuclei"
NMAP = "nmap"
FFUF = "ffuf"
KNOWN_TOOLS = (SUBFINDER, HTTPX, KATANA, GAU, NUCLEI, NMAP, FFUF)


@dataclass(frozen=True)
class CommandResult:
    """Outcome of attempting to run one external command."""

    present: bool
    returncode: int
    stdout: str
    stderr: str
    # MH1 (PLAN §MH1.3): True ONLY when SubprocessRunner killed the tool at its timeout
    # (stdout == "", the partial output is discarded). Every other runner / outcome: False.
    timed_out: bool = False


class CommandRunner(Protocol):
    """The subprocess boundary. Injected so wrappers are testable without the tools."""

    def available(self, tool: str) -> bool: ...

    def run(
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
        env: Mapping[str, str] | None = None, cwd: str | None = None,
    ) -> CommandResult:
        """``env``/``cwd``: the tool's WHOLE environment and working directory (None =
        inherit). Every recon wrapper passes both; callers forward each only when not None,
        so runners that predate them are still called unchanged when neither is given."""
        ...


def _python_script_dirs() -> set[str]:
    """Directories that hold Python console scripts (venv/interpreter bin).

    Our recon tools are native binaries (Go, or nmap from the distro); they are NEVER Python
    console scripts. Under these dirs :meth:`SubprocessRunner.available` accepts a tool ONLY
    if it is an ELF (:func:`_is_elf`, PLAN §S9-C.2): the ``httpx`` CLI of the Python
    ``httpx`` package (a TEXT script with a Python shebang) cannot pass for ProjectDiscovery's
    ``httpx``, while ``/usr/bin/nmap`` next to a system ``python3`` is still found.
    """
    import contextlib

    dirs = {os.path.dirname(os.path.realpath(sys.executable))}
    for key in ("scripts", "purelib"):
        with contextlib.suppress(KeyError, OSError):  # exotic layouts
            dirs.add(sysconfig.get_path(key))
    return {os.path.realpath(d) for d in dirs if d}


ELF_MAGIC: Final = b"\x7fELF"


def _is_elf(path: str) -> bool:
    """True iff ``path`` starts with :data:`ELF_MAGIC`. Reads at most 4 bytes; a short file
    or any ``OSError`` (unreadable, a directory, vanished) => False. Never raises."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(len(ELF_MAGIC))
    except OSError:
        return False
    return head == ELF_MAGIC


class SubprocessRunner:
    """Default runner: resolves tools via PATH and runs them without a shell."""

    def available(self, tool: str) -> bool:
        """PATH lookup (PLAN §S9-C.2): outside every :func:`_python_script_dirs` dir the
        tool is accepted WITHOUT being read; inside one, only an ELF is (a Python console
        script of the same name — text, shebang — stays excluded, fail closed)."""
        path = shutil.which(tool)
        if path is None:
            return False
        real = os.path.realpath(path)
        if not any(real.startswith(d + os.sep) for d in _python_script_dirs()):
            return True
        return _is_elf(real)

    def run(
        self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
        env: Mapping[str, str] | None = None, cwd: str | None = None,
    ) -> CommandResult:
        """Run ``argv`` (no shell). The child NEVER inherits our fd 0: without ``stdin`` it
        reads ``/dev/null`` (katana would otherwise read bughunter's stdin — the MCP JSON-RPC
        stream or a pipe — as extra targets); with ``stdin`` it gets exactly that text."""
        if not self.available(argv[0]):
            return CommandResult(present=False, returncode=127, stdout="", stderr="")
        child_env = None if env is None else dict(env)
        try:
            if stdin is None:
                proc = subprocess.run(  # noqa: S603 - argv list, no shell, trusted tool names
                    argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=timeout, check=False, env=child_env, cwd=cwd,
                )
            else:
                proc = subprocess.run(  # noqa: S603 - argv list, no shell, trusted tool names
                    argv, input=stdin, capture_output=True, text=True,
                    timeout=timeout, check=False, env=child_env, cwd=cwd,
                )
        except subprocess.TimeoutExpired as exc:  # MH1 (PLAN §MH1.3): typed, visible timeout
            return CommandResult(present=True, returncode=1, stdout="", stderr=str(exc),
                                 timed_out=True)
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
    # Open TCP ports ({host, port, proto, service, http}), filled by run_nmap ONLY: a port
    # never goes into ``endpoints`` (HTTP endpoints / nuclei signals). Last field.
    services: list[dict[str, object]] = field(default_factory=list)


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


# --- isolated launch: the ONLY way a wrapper starts its tool (PLAN §S4.17.2) ----------------

# The ONLY variables a recon tool inherits: its config file location, PDCP upload/credentials,
# provider API keys, proxies, NUCLEI_*/SUBFINDER_*… are never passed. HOME / XDG_* are ours.
TOOL_ENV_ALLOW = ("PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")
TOOL_ENV_ALLOW_PREFIX = "LC_"
NUCLEI_ENV_ALLOW = TOOL_ENV_ALLOW  # aliases kept for the 0043b5b callers / tests
NUCLEI_ENV_ALLOW_PREFIX = TOOL_ENV_ALLOW_PREFIX


def tool_env(source: Mapping[str, str], home: str) -> dict[str, str]:
    """The WHOLE environment of a recon tool: the keys of ``source`` in TOOL_ENV_ALLOW or
    starting with TOOL_ENV_ALLOW_PREFIX, plus HOME=home,
    XDG_CONFIG_HOME=os.path.join(home, ".config"), XDG_CACHE_HOME=os.path.join(home, ".cache"),
    TMPDIR=home (the tool's temp files die with the home). Nothing else (no proxy, no key, no
    BUGHUNTER_*, never the source's TMPDIR), whatever ``source`` holds.

    The goflags tools (subfinder / httpx / katana / nuclei) read ``<UserConfigDir>/<tool>/
    config.yaml`` (goflags path.go) and merge it into every flag left off argv; a FRESH
    config dir has none, so goflags writes its default and merges nothing. gau reads
    ``$HOME/.gau.toml``, absent there too. ``HOME`` also hides ``~/.pdcp`` credentials."""
    env = {k: v for k, v in source.items()
           if k in TOOL_ENV_ALLOW or k.startswith(TOOL_ENV_ALLOW_PREFIX)}
    env["HOME"] = home
    env["XDG_CONFIG_HOME"] = os.path.join(home, ".config")
    env["XDG_CACHE_HOME"] = os.path.join(home, ".cache")
    # Go's os.TempDir(): hmap's leveldb dirs (and its sweep of old leftovers), nuclei-tmp-*,
    # tlsx's openssl.cnf… all land in the private home and are removed with it.
    env["TMPDIR"] = home
    return env


def isolated_home(tool: str) -> tempfile.TemporaryDirectory[str]:
    """tempfile.TemporaryDirectory(prefix=f"bughunter-{tool}-") — created (mkdtemp, 0700,
    under tempfile.gettempdir()) AT CALL TIME, so a creation OSError is raised here, before
    any ``with``; used as a context manager it yields the path and removes the tree on every
    exit path (exceptions included)."""
    return tempfile.TemporaryDirectory(prefix=f"bughunter-{tool}-")


def _write_private(home: str, relpath: str, data: bytes) -> None:
    """Write ``data`` at ``home/relpath``: parents 0700, the file created EXCLUSIVELY (never
    through a pre-existing file or symlink) with mode 0600."""
    path = os.path.join(home, *relpath.split("/"))
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)


def _read_fd(fd: int, limit: int) -> bytes:
    """Up to ``limit`` bytes from ``fd`` (OSError on failure)."""
    chunks: list[bytes] = []
    size = 0
    while size < limit:
        chunk = os.read(fd, limit - size)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def launch_isolated(
    runner: CommandRunner, tool: str, argv: list[str], *, source: Mapping[str, str],
    stdin: str | None = None, timeout: float, files: Mapping[str, bytes] | None = None,
) -> CommandResult | None:
    """The ONLY way a recon wrapper launches its tool.

    1. a private HOME (:func:`isolated_home`) — OSError => ``None`` (nothing launched);
    2. inside it, each ``files`` item (relative POSIX path -> bytes), parents 0700, file 0600
       created with O_EXCL|O_NOFOLLOW — OSError => ``None`` (nothing launched, tree removed);
    3. ``runner.run(argv, stdin=stdin, timeout=timeout, env=tool_env(source, h), cwd=h)``
       with the HOME as working directory; any exception of ``runner.run`` propagates
       UNCHANGED, after the HOME is removed. ``None`` never falls back to an inherited env."""
    try:
        home = isolated_home(tool)
    except OSError:
        return None
    with home as h:
        try:
            for relpath, data in (files or {}).items():
                _write_private(h, relpath, data)
        except OSError:
            return None
        return runner.run(argv, stdin=stdin, timeout=timeout, env=tool_env(source, h), cwd=h)


def _home_unavailable(tool: str) -> ReconStep:
    return _skipped(tool, f"{tool} private home unavailable")


# --- subfinder: subdomain enumeration ----------------------------------------

# Pinned right after the binary (subfinder v2.17.0): -duc = no version check to
# api.pdtm.sh (a machine id, outside the guard). A flag on argv cannot be changed by config.
SUBFINDER_PINS = ("-duc",)
# The operator's OPTIONAL provider-keys file (PLAN §S4.17.4): validated, then COPIED to the
# private HOME's default location (subfinder reads $XDG_CONFIG_HOME/subfinder/
# provider-config.yaml) — never referenced with -pc. Absent => subfinder runs without keys.
SUBFINDER_PROVIDERS_ENV = "BUGHUNTER_SUBFINDER_PROVIDERS"
DEFAULT_SUBFINDER_PROVIDERS = "/etc/bughunter/subfinder-providers.yaml"
SUBFINDER_PROVIDERS_MAX_BYTES = 65536
SUBFINDER_PROVIDERS_HOME_PATH = ".config/subfinder/provider-config.yaml"
# The ONLY subfinder v2.17.0 sources that take a HOST from the key (the others have a constant
# base URL); subfinder splits each entry on ":" and sends the apex (+ key) to that host. Every
# pattern is used with fullmatch ONLY (``$`` would accept a trailing newline) and nothing is
# lower-cased (an upper-case host is refused, never rewritten).
_INTELX_HOST = re.compile(r"(?:[a-z0-9-]+\.)*intelx\.io")             # fullmatch only
_REDHUNTLABS_BASE = re.compile(r"https://reconapi\.redhuntlabs\.com/[A-Za-z0-9._~/-]*")
_ZOOMEYE_HOSTS = frozenset({"zoomeye.ai", "zoomeye.hk"})
_KEY = re.compile(r"[^\s:]+")
# Rule 11 (strict parse): source names as subfinder spells them, and entries over an alphabet
# the canonical emitter can write inside "…" with NO escape: printable ASCII without space,
# '"' (0x22), '$' (0x24) and '\\' (0x5c). Both used with fullmatch only.
_SOURCE_NAME = re.compile(r"[a-z][a-z0-9]{0,63}")
_ENTRY = re.compile(r"[\x21\x23\x25-\x5b\x5d-\x7e]{1,512}")
_ENTRY_STYLES = (None, "'", '"')  # plain, single- or double-quoted (never block | / >)


def resolve_subfinder_providers(path: str | None = None,
                                env: Mapping[str, str] | None = None) -> str:
    """explicit ``path`` > non-empty env[SUBFINDER_PROVIDERS_ENV] (env None => os.environ) >
    the module global DEFAULT_SUBFINDER_PROVIDERS, read AT CALL TIME (tests patch it)."""
    if path is not None:
        return path
    environ = os.environ if env is None else env
    return environ.get(SUBFINDER_PROVIDERS_ENV) or DEFAULT_SUBFINDER_PROVIDERS


def _plain_empty(event: Event | None) -> bool:
    return isinstance(event, ScalarEvent) and event.style is None and event.value == ""


def _first_document(events: list[Event]) -> list[Event]:
    """The node events of the first document (Go's yaml Decoder.Decode reads only that one)."""
    body: list[Event] = []
    inside = False
    for event in events:
        if isinstance(event, DocumentStartEvent):
            inside = True
        elif isinstance(event, DocumentEndEvent):
            break
        elif inside:
            body.append(event)
    return body


def _strict_providers(text: str) -> dict[str, list[str]] | None:
    """Rule 11 (b)–(f): the provider keys, built from the PARSE EVENTS only (no constructor:
    no merge key, no alias resolution, no type resolution), or None (=> ``malformed``).

    Refused: any alias, anchor, explicit tag (``!`` included) or directive; more than one
    document; a root that is neither absent / plain-empty nor a mapping; a key that is not a
    plain scalar fullmatching _SOURCE_NAME, or seen before; a value that is neither
    plain-empty nor a sequence of plain / quoted scalars fullmatching _ENTRY."""
    try:
        events = list(yaml.parse(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        return None
    documents = 0
    for event in events:  # (c)
        if isinstance(event, AliasEvent):
            return None
        if isinstance(event, NodeEvent) and event.anchor is not None:
            return None
        if isinstance(event, (ScalarEvent, CollectionStartEvent)) and event.tag is not None:
            return None
        if isinstance(event, DocumentStartEvent):
            if event.version is not None or event.tags is not None:
                return None
            documents += 1
    if documents > 1:
        return None
    body = _first_document(events)  # (d)
    if not body or (len(body) == 1 and _plain_empty(body[0])):
        return {}
    if not isinstance(body[0], MappingStartEvent):
        return None
    inner = iter(body[1:-1])  # body[-1] closes the root mapping
    keys: dict[str, list[str]] = {}
    for key in inner:
        if not (isinstance(key, ScalarEvent) and key.style is None  # (e)
                and _SOURCE_NAME.fullmatch(key.value) and key.value not in keys):
            return None
        value = next(inner, None)  # (f)
        if _plain_empty(value):
            keys[key.value] = []
            continue
        if not isinstance(value, SequenceStartEvent):
            return None
        entries: list[str] = []
        for item in inner:
            if isinstance(item, SequenceEndEvent):
                break
            if not (isinstance(item, ScalarEvent) and item.style in _ENTRY_STYLES
                    and _ENTRY.fullmatch(item.value)):
                return None
            entries.append(item.value)
        else:
            return None  # unterminated sequence
        keys[key.value] = entries
    return keys


def render_subfinder_providers(keys: Mapping[str, Sequence[str]]) -> bytes:
    """v1.24.3 canonical rendering (the ONLY bytes subfinder ever reads). ``keys`` already
    validated (names fullmatch _SOURCE_NAME, entries fullmatch _ENTRY). Empty => b"{}\n";
    else, names in sorted() order: '"<name>": []\n' for an empty list, otherwise
    '"<name>":\n' then '  - "<entry>"\n' per entry in file order (duplicates kept); ASCII, LF.

    Hand-written, not yaml.safe_dump: double-quoted one-line scalars over an alphabet without
    '"' and '\\' need no escape, so Go's yaml.v3 reads exactly the validated text."""
    if not keys:
        return b"{}\n"
    lines: list[str] = []
    for name in sorted(keys):
        entries = keys[name]
        if not entries:
            lines.append(f'"{name}": []\n')
            continue
        lines.append(f'"{name}":\n')
        lines.extend(f'  - "{entry}"\n' for entry in entries)
    return "".join(lines).encode("ascii")


def _intelx_entry_ok(entry: str) -> bool:
    """``<host>.intelx.io:<key>`` (intelx.go: host and key, exactly 2 parts)."""
    parts = entry.split(":")
    return (len(parts) == 2 and re.fullmatch(_INTELX_HOST, parts[0]) is not None
            and re.fullmatch(_KEY, parts[1]) is not None)


def _redhuntlabs_entry_ok(entry: str) -> bool:
    """``https://reconapi.redhuntlabs.com/<path>:<key>`` (redhuntlabs.go: exactly 3 parts,
    base URL = parts[0] + ":" + parts[1]); a port makes 4 parts and is refused."""
    parts = entry.split(":")
    return (len(parts) == 3
            and re.fullmatch(_REDHUNTLABS_BASE, parts[0] + ":" + parts[1]) is not None
            and re.fullmatch(_KEY, parts[2]) is not None)


def _zoomeye_entry_ok(entry: str) -> bool:
    """``zoomeye.ai:<key>`` or ``zoomeye.hk:<key>`` (zoomeyeapi.go: https://api.<host>/…)."""
    parts = entry.split(":")
    return (len(parts) == 2 and parts[0] in _ZOOMEYE_HOSTS
            and re.fullmatch(_KEY, parts[1]) is not None)


# (exact provider key, entry check) — the order the problems are reported in.
_HOST_BEARING_SOURCES: tuple[tuple[str, Callable[[str], bool]], ...] = (
    ("intelx", _intelx_entry_ok),
    ("redhuntlabs", _redhuntlabs_entry_ok),
    ("zoomeyeapi", _zoomeye_entry_ok),
)


def _read_providers_fd(path: str, st: os.stat_result) -> tuple[bytes | None, str | None]:
    """Rule 9: open WITHOUT following a link and WITHOUT blocking (a FIFO swapped in cannot
    hang us), re-check on the descriptor what was checked on the path, then read at most
    MAX + 1 bytes from that same descriptor — what is read is what was checked."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None, "unreadable"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "not a regular file"
        if fst.st_mode & 0o022:
            return None, "group/other writable"
        if fst.st_uid not in {0, os.geteuid()}:
            return None, "foreign owner"
        if fst.st_size > SUBFINDER_PROVIDERS_MAX_BYTES:
            return None, "too large"
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            return None, "changed while reading"
        data = _read_fd(fd, SUBFINDER_PROVIDERS_MAX_BYTES + 1)
    except OSError:
        return None, "unreadable"
    finally:
        os.close(fd)
    if len(data) > SUBFINDER_PROVIDERS_MAX_BYTES:
        return None, "too large"
    return data, None


def load_subfinder_providers(path: str) -> tuple[bytes | None, str | None]:
    """(render_subfinder_providers(validated), None) valid — NEVER the operator bytes;
    (None, None) absent => run with no keys; (None, problem) invalid.

    The checks run in this order, the first failure being the problem: absolute; normalised;
    present (``lstat``); not a symlink; a regular file; not group/other writable; owned by
    root or by us; at most 64 KiB; the same checks again on the descriptor opened with
    O_NOFOLLOW|O_NONBLOCK, which must be the inode checked, and at most 64 KiB read; no ``$``
    (subfinder substitutes ``$VAR`` from its environment); UTF-8 YAML in the strict subset of
    :func:`_strict_providers` (no anchor / alias / tag / directive / merge / duplicate, one
    document, ``name: [entry, …]``); every entry of the three host-bearing sources
    (``intelx``, ``redhuntlabs``, ``zoomeyeapi``) pointing at the real provider. What is
    returned is bughunter's own canonical rendering of the validated keys (rule 13): two YAML
    parsers are never trusted to agree on the operator's bytes."""
    if not path or not os.path.isabs(path):
        return None, "not an absolute path"
    if path == "/" or os.path.normpath(path) != path or path.startswith("//"):
        return None, "not a normalised path"
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, None
    except OSError:
        return None, "unreadable"
    if stat.S_ISLNK(st.st_mode):
        return None, "a symlink"
    if not stat.S_ISREG(st.st_mode):
        return None, "not a regular file"
    if st.st_mode & 0o022:
        return None, "group/other writable"
    if st.st_uid not in {0, os.geteuid()}:
        return None, "foreign owner"
    if st.st_size > SUBFINDER_PROVIDERS_MAX_BYTES:
        return None, "too large"
    data, problem = _read_providers_fd(path, st)
    if data is None:
        return None, problem
    if b"$" in data:
        return None, "env substitution refused"
    try:
        text = data.decode("utf-8")  # (a)
    except UnicodeDecodeError:
        return None, "malformed"
    keys = _strict_providers(text)
    if keys is None:
        return None, "malformed"
    for source, entry_ok in _HOST_BEARING_SOURCES:
        if not all(entry_ok(entry) for entry in keys.get(source, [])):
            return None, f"{source} key refused"
    # Rule 13: subfinder reads bughunter's canonical rendering, NEVER the operator bytes.
    return render_subfinder_providers(keys), None


def _parse_subfinder(stdout: str) -> list[str]:
    """Hosts of subfinder ``-oJ`` lines: a ``{``-line whose object has a non-empty ``host``
    string => that host; any other ``{``-line (invalid JSON, not an object, no ``host``
    string) is IGNORED (neither kept nor counted); a plain line is kept as is (compat)."""
    hosts: list[str] = []
    for line in _nonblank_lines(stdout):
        if not line.startswith("{"):
            hosts.append(line)
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = obj.get("host") if isinstance(obj, dict) else None
        if isinstance(host, str) and host:
            hosts.append(host)
    return hosts


def run_subfinder(
    runner: CommandRunner, guard: ScopeGuard, ctx: RunCtx, domain: str, *,
    timeout: float = 120.0, providers: str | None = None, env: Mapping[str, str] | None = None,
) -> ReconStep:
    """Enumerate subdomains of ``domain``; keep ONLY hosts the guard still allows.

    No User-Agent on argv, by design (PLAN §S9.6(3)): subfinder only queries THIRD-PARTY
    passive sources, never the target itself.

    Isolated launch (:func:`launch_isolated`, allowlist from ``env``/``os.environ``); the
    provider-keys file (``providers`` > ``$BUGHUNTER_SUBFINDER_PROVIDERS`` > default) is
    copied into the private HOME when valid, absent => no keys, invalid => skipped step."""
    if not runner.available(SUBFINDER):
        return _skipped(SUBFINDER, "subfinder not installed")
    source = os.environ if env is None else env
    path = resolve_subfinder_providers(providers, source)
    data, problem = load_subfinder_providers(path)
    if problem is not None:
        return _skipped(SUBFINDER, f"subfinder provider config {problem}: {path}")
    files = {} if data is None else {SUBFINDER_PROVIDERS_HOME_PATH: data}
    # v2.17.0 (S6-2.1(2), F3): -all = every source, -recursive = sources supporting recursive
    # enumeration, -oJ = one {"host","input","source"} object per line. All PASSIVE sources
    # (third-party APIs): nothing is sent to the target.
    argv = [SUBFINDER, *SUBFINDER_PINS, "-all", "-recursive", "-oJ", "-silent", "-d", domain]
    res = launch_isolated(runner, SUBFINDER, argv, source=source, timeout=timeout, files=files)
    if res is None:
        return _home_unavailable(SUBFINDER)
    raw_ref = write_raw(ctx, SUBFINDER, res.stdout, "txt")
    in_scope: list[str] = []
    dropped = 0
    for host in _dedupe(h.lower() for h in _parse_subfinder(res.stdout)):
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

# httpx v1.12.0: -duc = no version check to api.pdtm.sh.
HTTPX_PINS = ("-duc",)
# R2 (S6-2.9, F8): -nfs = no fallback scheme, the scheme of a URL input is respected (an
# ``http://h/app/`` asset never leaves as ``https://h/app/``, an origin the guard never saw).
HTTPX_SCHEME_FLAGS = ("-nfs",)
# F1: PASSIVE, computed on the response already received (cdncheck, title, length,
# wappalyzergo). NEVER "-favicon" (F2): it follows the target page's <link rel=icon href> /
# <base href> to ANY host, unchecked by the guard; the favicon is fetched by HttpClient.
HTTPX_FINGERPRINT_FLAGS = ("-cdn", "-title", "-cl", "-td")
# S10-C1.2: PASSIVE response signals. -irh = the response headers (JSON only) and -ct = the
# media type, both computed on the SAME single response already received; -cname = one DNS
# CNAME query on the input host, already in scope and already resolved by httpx. Zero extra
# HTTP request, zero request to another host. NEVER -irr / -irrb (they also dump the REQUEST,
# identity headers included), -sr / -srd (write outside the workspace), -fr / -fhr (follow a
# 3xx to ANY host), -favicon (F2), -bp (body preview).
HTTPX_SIGNAL_FLAGS: Final = ("-irh", "-ct", "-cname")
# HL1 (PLAN §HL1.3): httpx sends no Accept header of its own; a server that drops such a
# request looks dead while any normal client reaches it. ``*/*`` = what curl sends.
HTTPX_ACCEPT: Final = "Accept: */*"
_HTTPX_PORT_RE = re.compile(r"[0-9]{1,5}")  # fullmatch


def _valid_port(value: int | None) -> int | None:
    return value if value is not None and 1 <= value <= 65535 else None


def _httpx_port(raw: object, split: SplitResult) -> int | None:
    """JSON ``port`` (an int — never a bool — or a ``[0-9]{1,5}`` string) in 1..65535, else
    the URL's explicit port, else None."""
    port: int | None = None
    if isinstance(raw, int) and not isinstance(raw, bool):
        port = _valid_port(raw)
    elif isinstance(raw, str) and _HTTPX_PORT_RE.fullmatch(raw):
        port = _valid_port(int(raw))
    if port is not None:
        return port
    try:
        return _valid_port(split.port)
    except ValueError:  # a non-numeric / out-of-range port in the URL
        return None


def _httpx_ips(obj: Mapping[str, object]) -> list[str]:
    """CANONICAL IP literals (``str(ip_address(x)) == x``) of ``a`` + ``host_ip``, unique,
    sorted by ``(version, int)``; anything else is ignored."""
    raw_a = obj.get("a")
    values: list[object] = list(raw_a) if isinstance(raw_a, list) else []
    values.append(obj.get("host_ip"))
    found: dict[str, ipaddress.IPv4Address | ipaddress.IPv6Address] = {}
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if str(ip) == value:
            found[value] = ip
    return [text for text, _ in sorted(found.items(),
                                       key=lambda item: (item[1].version, int(item[1])))]


def _httpx_fingerprint(obj: Mapping[str, object]) -> dict[str, object]:
    length = obj.get("content_length")
    raw_tech = obj.get("tech")
    tech = raw_tech if isinstance(raw_tech, list) else []
    cdn_name = obj.get("cdn_name")
    return {
        "content_length": length if type(length) is int and length >= 0 else None,
        "tech": sorted({t for t in tech if isinstance(t, str)}),
        "cdn": obj.get("cdn") is True,
        "cdn_name": cdn_name if isinstance(cdn_name, str) and cdn_name else None,
        "ips": _httpx_ips(obj),
    }


def _httpx_no_fingerprint() -> dict[str, object]:
    """The new keys of a plain (non-JSON) line: fresh lists, never shared between records."""
    return {"content_length": None, "tech": [], "cdn": False, "cdn_name": None, "ips": []}


# --- S10-C1.3: response signals — ALLOW-list + per-value scrub (pure functions) ---------------
# The raw httpx JSONL keeps the COMPLETE response headers (local disk only, never re-read);
# only these 7 names, scrubbed value by value, cross the raw -> derived boundary (assets.json,
# the recon markdown and endpoints.jsonl are read by the harness LLM). ALLOW-list, not a
# deny-list: any other name (set-cookie, cookie, authorization, www-authenticate, x-api-key,
# *token*, ...) is ignored by construction. Sorted, frozen.
RESPONSE_HEADER_ALLOWLIST: Final = (
    "access-control-allow-credentials", "access-control-allow-origin",
    "content-security-policy", "content-type", "location", "server", "x-powered-by",
)
HEADER_VALUE_MAX_CHARS: Final = 512
MAX_CNAMES: Final = 10
_CONTROL_CHARS_RE: Final = re.compile(r"[\x00-\x1f\x7f]")
_CSP_NONCE_RE: Final = re.compile(r"'nonce-[^']*'", re.IGNORECASE)
# Every query-parameter VALUE inside a CSP, name-agnostic: a RELATIVE ``report-uri
# /csp?sentry_key=X`` is not a URL to redact_observation_text, only absolute ones are.
_CSP_QUERY_VALUE_RE: Final = re.compile(r"([?&][^=\s;&?#]+=)[^&\s;#]*")
_MEDIA_TYPE_RE: Final = re.compile(  # fullmatch
    r"[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}")
_CNAME_RE: Final = re.compile(  # fullmatch
    r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*")


def canonical_header_name(raw: str) -> str:
    """httpx emits ``access_control_allow_origin``; the stored form is the lower-case dashed
    HTTP name (the header-name form of the vuln class map)."""
    return raw.strip().lower().replace("_", "-")


def scrub_header_value(name: str, value: object, url: str) -> str | None:
    """Scrub ONE allow-listed header value, FIXED order (PLAN §S10-C1.3):

    1. ``str`` as is; a ``list`` of ``str`` joined by ``", "``; anything else => None;
    2. every ``\\x00-\\x1f`` / ``\\x7f`` (CR, LF, TAB included) => one space, then strip;
    3. ``location`` => ``scrub_request_url(urljoin(url, v))`` (``ValueError`` =>
       ``[REDACTED URL]``); ``content-security-policy`` => nonces masked, then EVERY
       query-parameter value masked (relative ``report-uri`` included, name-agnostic), then
       :func:`redact_observation_text`; any other name => :func:`redact_observation_text`;
    4. capped at EXACTLY :data:`HEADER_VALUE_MAX_CHARS`, ending with ``TRUNCATED_SUFFIX``;
    5. ``""`` => None (the key is ABSENT, never null). An empty value is absent BEFORE step 3:
       ``urljoin(url, "")`` would otherwise invent a ``location`` equal to the record URL."""
    if isinstance(value, str):
        v = value
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        v = ", ".join(value)
    else:
        return None
    v = _CONTROL_CHARS_RE.sub(" ", v).strip()
    if not v:
        return None
    if name == "location":
        try:
            joined = urljoin(url, v)
        except ValueError:
            v = "[REDACTED URL]"
        else:
            v = scrub_request_url(joined)
    elif name == "content-security-policy":
        v = _CSP_NONCE_RE.sub("'nonce-[REDACTED]'", v)
        v = _CSP_QUERY_VALUE_RE.sub(r"\1[REDACTED]", v)
        v = redact_observation_text(v)
    else:
        v = redact_observation_text(v)
    if len(v) > HEADER_VALUE_MAX_CHARS:
        v = v[:HEADER_VALUE_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
    return v or None


def select_response_headers(header: object, url: str) -> dict[str, str]:
    """The allow-listed, scrubbed subset of httpx's ``header`` object, keys sorted.

    Non-dict => ``{}``; ``str`` keys only, walked in SORTED raw-key order; a canonical name
    outside :data:`RESPONSE_HEADER_ALLOWLIST` is ignored; on a canonical-name collision the
    first raw key (sorted order) claims the name; a value scrubbed to None is absent."""
    if not isinstance(header, dict):
        return {}
    selected: dict[str, str] = {}
    claimed: set[str] = set()
    for raw in sorted(key for key in header if isinstance(key, str)):
        name = canonical_header_name(raw)
        if name not in RESPONSE_HEADER_ALLOWLIST or name in claimed:
            continue
        claimed.add(name)
        value = scrub_header_value(name, header[raw], url)
        if value is not None:
            selected[name] = value
    return dict(sorted(selected.items()))


def normalize_media_type(value: object) -> str | None:
    """The bare, lower-case media type of a ``Content-Type`` value (parameters dropped), or
    None unless it is a well-formed ``type/subtype``."""
    if not isinstance(value, str):
        return None
    media = value.split(";", 1)[0].strip().lower()
    return media if _MEDIA_TYPE_RE.fullmatch(media) else None


def normalize_cnames(value: object) -> list[str]:
    """httpx ``cname`` list => lower-case names, trailing dot stripped, well-formed DNS names
    (1..253 chars) only, unique, sorted, at most :data:`MAX_CNAMES`. Never passed to the guard
    and never turned into a host / URL / target (out of scope by nature: takeover signal)."""
    if not isinstance(value, list):
        return []
    names: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            continue
        name = item.strip().lower().rstrip(".")
        if 1 <= len(name) <= 253 and _CNAME_RE.fullmatch(name):
            names.add(name)
    return sorted(names)[:MAX_CNAMES]


def _httpx_signals(obj: Mapping[str, object], url: str) -> dict[str, object]:
    """The 3 S10-C1.4 keys of an IN-SCOPE JSON record (never called before the scope test)."""
    headers = select_response_headers(obj.get("header"), url)
    content_type = (normalize_media_type(obj.get("content_type"))
                    or normalize_media_type(headers.get("content-type")))
    return {"headers": headers, "content_type": content_type,
            "cname": normalize_cnames(obj.get("cname"))}


def _httpx_no_signals() -> dict[str, object]:
    """The 3 S10-C1.4 keys of a plain (non-JSON) line: fresh objects, never shared."""
    return {"headers": {}, "content_type": None, "cname": []}


def _parse_httpx(stdout: str, guard: ScopeGuard) -> tuple[list[dict[str, object]], int]:
    """Parse httpx ``-json`` (one JSON object per line); tolerate plain URL lines.

    Keys: ``method url path host auth status title server`` (unchanged) + S6-2.1(1)
    ``scheme port content_length tech cdn cdn_name ips`` + S10-C1.4 ``headers content_type
    cname`` (allow-listed + scrubbed response headers, bare media type, normalized CNAMEs);
    a plain line takes ``scheme`` / ``port`` from its URL, the other new keys at their
    default (None, ``[]``, ``{}``, False). The signals of a JSON record are read only AFTER
    its scope test: an out-of-scope record is counted in ``dropped`` with no header read.
    Pure and deterministic (no I/O, no clock)."""
    endpoints: list[dict[str, object]] = []
    dropped = 0
    for line in _nonblank_lines(stdout):
        url = ""
        rec: dict[str, object] = {}
        raw_port: object = None
        fingerprint = _httpx_no_fingerprint()
        record: Mapping[str, object] | None = None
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
            }
            raw_port = obj.get("port")
            fingerprint = _httpx_fingerprint(obj)
            record = obj
        else:
            url = line
        if not url or not _in_scope_url(guard, url):
            dropped += 1 if url else 0
            continue
        # S10-C1.4: AFTER the scope test, never before.
        signals = _httpx_no_signals() if record is None else _httpx_signals(record, url)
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
                "scheme": split.scheme,
                "port": _httpx_port(raw_port, split),
                **fingerprint,
                **signals,
            }
        )
    return endpoints, dropped


# MH1 (PLAN §MH1.3): httpx is fed in sequential batches of at most this many stdin targets,
# each batch with its OWN timeout, so one timed-out batch no longer erases the others. Same
# argv (same -rl), one launch at a time: the throughput is unchanged.
HTTPX_BATCH_SIZE: Final = 50
HTTPX_BATCH_NOTE: Final = ("; batches: {batches}, timed out: {timed_out}, targets probed: "
                           "{probed}/{total}, not probed (timeout): {unprobed}")
# BH37 (PLAN §BH37.3): appended after HTTPX_BATCH_NOTE only when a batch was refused.
HTTPX_REFUSED_NOTE: Final = ", refused: {refused}, not probed (refused): {unlaunched}"
# BH38 (PLAN §BH38.4): appended last, only when the recon time cap kept a batch from starting.
HTTPX_UNREACHED_NOTE: Final = ", not probed (recon time cap): {unreached}"


def _launch_refused(res: CommandResult) -> bool:
    """True for the result the recon launch gate returns INSTEAD of launching the tool
    (``refused [<reason>]`` with code 126). The code alone is not enough: a tool that really
    ran can exit 126 too. PURE."""
    return res.returncode == 126 and res.stderr.startswith("refused [")


def _join_outputs(chunks: list[str]) -> str:
    """Concatenate the batch outputs IN ORDER; a "\n" is inserted between two chunks only when
    the text so far is non-empty, does not end with "\n" and the next chunk is non-empty.
    PURE. ``_join_outputs([s]) == s`` (verbatim), ``_join_outputs([]) == ""``."""
    text = ""
    for chunk in chunks:
        if text and chunk and not text.endswith("\n"):
            text += "\n"
        text += chunk
    return text


def _httpx_accept_args(identity: ReconIdentity) -> list[str]:
    """``-H 'Accept: */*'``, or ``[]`` when the operator declares an Accept header."""
    if any(name.lower() == "accept" for name, _ in identity.extra_headers):
        return []
    return ["-H", HTTPX_ACCEPT]


def run_httpx(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    hosts: list[str],
    identity: ReconIdentity,
    *,
    timeout: float = 120.0,
    env: Mapping[str, str] | None = None,
    skip: Callable[[Sequence[str]], bool] | None = None,
) -> ReconStep:
    """Probe which of the in-scope ``hosts`` are live; keep only in-scope results.

    The hosts go on stdin ONLY (no -u/-l): httpx's three inputs are additive. Isolated launch
    (:func:`launch_isolated`, allowlist from ``env``/``os.environ``), ``-duc`` pinned.

    MH1 (PLAN §MH1.3): ``hosts`` is cut into consecutive batches of :data:`HTTPX_BATCH_SIZE`
    launched SEQUENTIALLY with the same argv; ``timeout`` applies PER BATCH. A timed-out batch
    (``CommandResult.timed_out``) has its output ignored and its targets counted as not
    probed; every other batch is kept. A private HOME that cannot be created for ANY batch
    fails the whole step closed. The batch summary is appended to the note only when there
    is more than one batch, at least one timeout or at least one refused batch (BH37).

    HL1 (PLAN §HL1.3): the argv ends with :func:`_httpx_accept_args`.

    BH37 (PLAN §BH37.3): a batch refused by the launch gate (:func:`_launch_refused`) was
    never sent: its targets are counted as refused, neither probed nor timed out. Counting
    only, nothing else changes.

    BH38 (PLAN §BH38.4): ``skip`` is asked before each batch; True => that batch is not
    launched, its targets are counted apart, neither probed, timed out nor refused."""
    if not runner.available(HTTPX):
        return _skipped(HTTPX, "httpx not installed")
    if not hosts:
        return ReconStep(tool=HTTPX, ran=True, note="no in-scope hosts to probe")
    argv = [
        HTTPX, *HTTPX_PINS, "-json", "-silent", "-rl", str(identity.rate_per_second),
        *HTTPX_SCHEME_FLAGS, *HTTPX_FINGERPRINT_FLAGS, *HTTPX_SIGNAL_FLAGS,
        *identity.header_args(), *_httpx_accept_args(identity),
    ]
    source = os.environ if env is None else env
    batches = [hosts[i:i + HTTPX_BATCH_SIZE] for i in range(0, len(hosts), HTTPX_BATCH_SIZE)]
    outputs: list[str] = []
    timed_out = 0
    unprobed = 0
    refused = 0
    unlaunched = 0
    unreached = 0
    for batch in batches:
        if skip is not None and skip(batch):
            unreached += len(batch)
            continue
        res = launch_isolated(runner, HTTPX, argv, source=source, stdin="\n".join(batch),
                              timeout=timeout)
        if res is None:
            return _home_unavailable(HTTPX)
        if res.timed_out:
            timed_out += 1
            unprobed += len(batch)
            continue
        if _launch_refused(res):
            refused += 1
            unlaunched += len(batch)
        outputs.append(res.stdout)
    stdout = _join_outputs(outputs)
    raw_ref = write_raw(ctx, HTTPX, stdout, "jsonl")
    endpoints, dropped = _parse_httpx(stdout, guard)
    live_hosts = sorted({str(e["host"]) for e in endpoints if e["host"]})
    live_urls = _dedupe(str(e["url"]) for e in endpoints)
    note = f"{len(live_urls)} live in-scope URL(s), {dropped} dropped out of scope"
    if len(batches) > 1 or timed_out > 0 or refused > 0 or unreached > 0:
        note += HTTPX_BATCH_NOTE.format(
            batches=len(batches), timed_out=timed_out,
            probed=len(hosts) - unprobed - unlaunched - unreached, total=len(hosts),
            unprobed=unprobed,
        )
    if refused > 0:
        note += HTTPX_REFUSED_NOTE.format(refused=refused, unlaunched=unlaunched)
    if unreached > 0:
        note += HTTPX_UNREACHED_NOTE.format(unreached=unreached)
    return ReconStep(
        tool=HTTPX, ran=True, hosts=live_hosts, urls=live_urls, endpoints=endpoints,
        raw_ref=raw_ref, dropped_out_of_scope=dropped, note=note,
    )


# --- katana / gau: URL & endpoint discovery ----------------------------------

# katana v1.8.0: -duc = no version check; -fs fqdn = crawl scope is the exact host (the
# default rdn is the whole registrable domain, out-of-scope siblings included); -dr =
# disable redirects (otherwise followed up to 10 hops to ANY host, unchecked).
KATANA_PINS = ("-duc", "-fs", "fqdn", "-dr")
# PLAN §S10-PD.3, after -silent: -jc = parse JS for endpoints (katana fetches the in-scope JS
# itself, same pins / rate limit); -fx = emit form STRUCTURE (never filled nor submitted);
# -j = jsonl; -or / -ob = drop raw requests/responses and bodies from that jsonl. -jsl
# (jsluice, memory intensive) only on explicit operator opt-in.
KATANA_PARAM_FLAGS: Final = ("-jc", "-fx", "-j", "-or", "-ob")
KATANA_JSLUICE_FLAG: Final = "-jsl"
KATANA_JS_TAGS: Final = frozenset({"js", "jsluice"})
KATANA_METHODS: Final = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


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


@dataclass
class KatanaParse:
    """:func:`parse_katana_output`: what survived the scope re-filter, and the counts."""

    urls: list[str]                      # kept URLs, distinct, first-seen order
    endpoints: list[DiscoveredEndpoint]  # one per distinct (method, url), first-seen order
    dropped: int                         # DISTINCT URL strings refused by guard.covers_url
    js: int                              # distinct kept URLs from a request tagged JS
    forms: int                           # distinct kept (method, action URL) from forms
    templated: int                       # distinct IN-SCOPE jsonl URLs with template markers


def _katana_base(source: object, crawl_url: str) -> str:
    """``request.source`` when it is an absolute http(s) URL, else the crawled URL."""
    if isinstance(source, str):
        try:
            split = urlsplit(source)
        except ValueError:
            return crawl_url
        if split.scheme.lower() in ("http", "https") and split.netloc:
            return source
    return crawl_url


def _katana_method(value: object) -> str:
    method = value.upper() if isinstance(value, str) else ""
    return method if method in KATANA_METHODS else "GET"


def parse_katana_output(stdout: str, guard: ScopeGuard, crawl_url: str) -> KatanaParse:
    """katana stdout -> in-scope URLs and endpoints with parameter NAMES (PLAN §S10-PD.3).

    Each non-blank line: a JSON object is a katana jsonl record, anything else (invalid JSON,
    a non-object) a legacy plain URL (``GET``, no params, no template filter). A record needs
    ``request`` (object) with a non-empty ``endpoint`` string, else it is ignored (uncounted);
    its URL is ``endpoint`` joined on ``request.source`` (absolute http(s)) or ``crawl_url``.
    A JS-tagged request carries its query names (``katana-js``); every ``response.forms``
    entry is a candidate of its own (action joined on the request URL, POST => ``form``
    params, else GET => ``query``). EVERY candidate URL is re-filtered through the guard's
    non-consuming ``covers_url`` (refused => ``dropped``), then jsonl candidates with template
    markers are skipped (``templated``). Never raises on arbitrary input; values never kept."""
    kept: dict[tuple[str, str], list[ParamItem]] = {}
    urls: dict[str, None] = {}
    dropped: set[str] = set()
    templated: set[str] = set()
    js: set[str] = set()
    forms: set[tuple[str, str]] = set()

    def keep(url: str, method: str, params: list[ParamItem], *, jsonl: bool) -> bool:
        if not _in_scope_url(guard, url):
            dropped.add(url)
            return False
        if jsonl and has_template_markers(url):
            templated.add(url)
            return False
        urls.setdefault(url, None)
        kept.setdefault((method, url), []).extend(params)
        return True

    for line in _nonblank_lines(stdout):
        try:
            record: object = json.loads(line)
        except (ValueError, RecursionError):
            record = None
        if not isinstance(record, dict):
            keep(line, "GET", [], jsonl=False)
            continue
        request = record.get("request")
        if not isinstance(request, dict):
            continue
        endpoint = request.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            continue
        try:
            url = urljoin(_katana_base(request.get("source"), crawl_url), endpoint)
        except ValueError:
            continue
        tag = request.get("tag")
        from_js = isinstance(tag, str) and tag in KATANA_JS_TAGS
        params = query_params(url, "katana-js") if from_js else []
        if keep(url, _katana_method(request.get("method")), params, jsonl=True) and from_js:
            js.add(url)
        response = record.get("response")
        found_forms = response.get("forms") if isinstance(response, dict) else None
        if not isinstance(found_forms, list):
            continue
        for form in found_forms:
            if not isinstance(form, dict):
                continue
            action = form.get("action")
            try:
                f_url = urljoin(url, action if isinstance(action, str) else "")
            except ValueError:
                continue
            post = str(form.get("method")).upper() == "POST"
            f_method, where = ("POST", "form") if post else ("GET", "query")
            names = form.get("parameters")
            f_params = [p for n in (names if isinstance(names, list) else [])
                        if (p := make_param(n, where, "form")) is not None]
            if keep(f_url, f_method, f_params, jsonl=True):
                forms.add((f_method, f_url))
    endpoints: list[DiscoveredEndpoint] = [
        {"url": url, "method": method, "params": merge_params(params)}
        for (method, url), params in kept.items()
    ]
    return KatanaParse(urls=list(urls), endpoints=endpoints, dropped=len(dropped),
                       js=len(js), forms=len(forms), templated=len(templated))


def run_katana(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    url: str,
    identity: ReconIdentity,
    *,
    depth: int = 2,
    timeout: float = 180.0,
    env: Mapping[str, str] | None = None,
    jsluice: bool = False,
) -> ReconStep:
    """Crawl ``url`` for in-scope endpoints and their parameter NAMES (jsonl, JS endpoints,
    form structure); ``jsluice`` adds :data:`KATANA_JSLUICE_FLAG` (off by default).

    Isolated launch (:func:`launch_isolated`, allowlist from ``env``/``os.environ``; stdin is
    ``/dev/null``, never bughunter's), :data:`KATANA_PINS` right after the binary. The raw
    stdout is kept as ``.txt``; only :func:`parse_katana_output` reads it.
    BH52 (PLAN §BH52.3): the argv ends with :func:`_httpx_accept_args`, as for httpx."""
    if not runner.available(KATANA):
        return _skipped(KATANA, "katana not installed")
    argv = [
        KATANA, *KATANA_PINS, "-silent", *KATANA_PARAM_FLAGS,
        *([KATANA_JSLUICE_FLAG] if jsluice else []), "-u", url, "-depth", str(depth),
        "-rate-limit", str(identity.rate_per_second), *identity.header_args(),
        *_httpx_accept_args(identity),
    ]
    source = os.environ if env is None else env
    res = launch_isolated(runner, KATANA, argv, source=source, timeout=timeout)
    if res is None:
        return _home_unavailable(KATANA)
    raw_ref = write_raw(ctx, KATANA, res.stdout, "txt")
    parsed = parse_katana_output(res.stdout, guard, url)
    note = f"{len(parsed.urls)} in-scope URL(s), {parsed.dropped} dropped out of scope"
    if parsed.js or parsed.forms or parsed.templated:
        note += (f" ({parsed.js} from JS, {parsed.forms} form(s), "
                 f"{parsed.templated} templated skipped)")
    return ReconStep(
        tool=KATANA, ran=True, urls=parsed.urls,
        endpoints=[dict(e) for e in parsed.endpoints], raw_ref=raw_ref,
        dropped_out_of_scope=parsed.dropped, note=note,
    )


def run_gau(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    domain: str,
    *,
    timeout: float = 180.0,
    env: Mapping[str, str] | None = None,
) -> ReconStep:
    """Pull historical URLs for ``domain`` (gau has no header/rate flags we rely on).

    No User-Agent on argv, by design (PLAN §S9.6(3)): gau only queries THIRD-PARTY archives,
    never the target itself, so there is no target request to identify.

    Isolated launch (:func:`launch_isolated`, allowlist from ``env``/``os.environ``): no
    ``.gau.toml`` in the private HOME => gau's built-in defaults, no API key, no proxy."""
    if not runner.available(GAU):
        return _skipped(GAU, "gau not installed")
    source = os.environ if env is None else env
    res = launch_isolated(runner, GAU, [GAU, "--subs", domain], source=source, timeout=timeout)
    if res is None:
        return _home_unavailable(GAU)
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
# Where the copy goes inside the private HOME: nuclei's config dir is $XDG_CONFIG_HOME/nuclei.
NUCLEI_IGNORE_HOME_PATH = f".config/{NUCLEI}/{NUCLEI_IGNORE_FILE}"


def nuclei_env(source: Mapping[str, str], home: str) -> dict[str, str]:
    """Kept for 0043b5b callers/tests: returns tool_env(source, home).

    nuclei's config dir is ``$XDG_CONFIG_HOME/nuclei`` (pkg/catalog/config/nucleiconfig.go:
    380-385 via utils folder/std_dirs.go:36-41; goflags v0.1.75 path.go:14-20); a FRESH one
    has no ``config.yaml``, so goflags writes its default and merges nothing (goflags.go:
    131-138) — no operator/attacker ``target:``, ``dashboard:``, ``proxy:``… is applied.
    ``HOME`` also hides ``~/.pdcp`` credentials (utils auth/pdcp/creds.go:19-20).
    """
    return tool_env(source, home)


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


# S6-2.1(3): a comma list of lowercase tag names (fullmatch). Validated even though the only
# caller passes a constant: the argv is never built from an unchecked string (hyp. 393).
NUCLEI_TAGS_RE = re.compile(r"[a-z0-9][a-z0-9-]*(?:,[a-z0-9][a-z0-9-]*)*")


def nuclei_argv(templates_dir: str, identity: ReconIdentity, severity: str,
                tags: str | None = None) -> list[str]:
    """The nuclei command line: offline pins + templates dir FIRST, then the sweep options;
    ``tags`` (validated by :func:`run_nuclei`) => ``-tags <tags>`` right after the severity
    pair, None => the S6-1 argv unchanged."""
    tag_args = [] if tags is None else ["-tags", tags]
    return [
        NUCLEI, *NUCLEI_OFFLINE_FLAGS, NUCLEI_TEMPLATES_FLAG, templates_dir,
        "-jsonl", "-silent", "-severity", severity, *tag_args,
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
    tags: str | None = None,
) -> ReconStep:
    """Light nuclei sweep over in-scope URLs. Results are recon SIGNALS, never findings.

    A nuclei hit is an informational signal recorded as an endpoint note; it never
    becomes a :class:`Finding` (those require captured cross-user evidence, PLAN §9).

    nuclei never touches the network for itself: always ``-duc -ni -ept whois`` and the
    pinned templates dir (``templates_dir`` > ``env``/``os.environ`` ``NUCLEI_TEMPLATES_DIR``
    > ``/opt/nuclei-templates``). It is launched like every recon tool
    (:func:`launch_isolated`: :func:`tool_env` allowlist taken from ``env``/``os.environ``)
    with a fresh 0700 temp HOME, also its cwd, holding only the checkout's ``.nuclei-ignore``;
    the dir is removed after the run, whatever happens. An unusable templates dir or ignore
    file is a skipped step — nuclei is NOT launched. ``tags`` (S6-2.1(3)) must fullmatch
    :data:`NUCLEI_TAGS_RE`, else a skipped step and nothing is launched.
    """
    if not runner.available(NUCLEI):
        return _skipped(NUCLEI, "nuclei not installed")
    if tags is not None and NUCLEI_TAGS_RE.fullmatch(tags) is None:
        return _skipped(NUCLEI, "invalid nuclei tags")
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
    argv = nuclei_argv(tdir, identity, severity, tags)
    # Private, never under the workspace: mkdtemp (0700), removed on every exit path.
    res = launch_isolated(runner, NUCLEI, argv, source=source, stdin="\n".join(urls),
                          timeout=timeout, files={NUCLEI_IGNORE_HOME_PATH: ignore})
    if res is None:
        return _home_unavailable(NUCLEI)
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


# --- nmap: TCP connect port scan (PLAN S6-1.2) -------------------------------

# Pinned right after the binary: -n = no DNS (nor reverse) resolution, nothing is resolved
# outside the guard; -Pn = no host discovery probes; -sT = TCP connect (the service runs
# non-root); --noninteractive = no runtime console. NEVER -sV / -sC / -A / --script: version
# probes and scripts would be application requests (hyp. 361). The workspace User-Agent still
# rides on argv right after the pins (``--script-args http.useragent=...``, PLAN §S9.6(2)):
# inert today (no NSE runs), it guarantees the UA if an HTTP script is ever added (hyp. 464).
NMAP_PINS = ("-n", "-Pn", "-sT", "--noninteractive")
# A build WITHOUT NSE (./configure --without-liblua) rejects --script-args at option parsing,
# before any packet (S9-B.6(3), branch B). This is its EXACT stderr (nmap 7.94 built with
# --without-liblua, glibc getopt; argv[0] as passed: bare ``nmap`` or a path ending in it).
# CLOSED: fullmatch on the whole stderr; anything else is a plain failure, never a retry.
NMAP_NOLUA_REFUSAL: Final[re.Pattern[str]] = re.compile(
    r"(?:[^\n]*/)?nmap: unrecognized option '--script-args'\n"
    r"See the output of nmap -h for a summary of options\.\n?"
)
NMAP_NO_NSE_NOTE: Final = "nmap without NSE: --script-args dropped"
NMAP_DEFAULT_PORTS = "80,443,8000,8080,8443,8888"
NMAP_DEFAULT_PORTS_SET = frozenset({80, 443, 8000, 8080, 8443, 8888})
# fullmatch only; [0-9], NEVER \d (int() would accept Unicode digits): no T:/U: prefix, no
# service name => a predictable argv.
NMAP_PORTS_RE = re.compile(r"[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*")
_NMAP_PORTID_RE = re.compile(r"[0-9]{1,5}")  # fullmatch only


def nmap_useragent_arg(user_agent: str) -> str:
    """The ``--script-args`` value carrying ``user_agent`` to NSE HTTP scripts. PURE.

    NSE script-args grammar: inside a double-quoted value a backslash escapes the next
    character, so ``\\`` and ``"`` are backslash-escaped (backslash FIRST); ``,`` and ``=``
    need nothing inside the quotes."""
    escaped = user_agent.replace("\\", "\\\\").replace('"', '\\"')
    return f'http.useragent="{escaped}"'


def _nmap_ports_ok(ports: str) -> bool:
    """NMAP_PORTS_RE fullmatch AND every item ``N`` / ``N-M`` with 1 <= N <= M <= 65535."""
    if NMAP_PORTS_RE.fullmatch(ports) is None:
        return False
    for item in ports.split(","):
        low, _, high = item.partition("-")
        first = int(low)
        last = int(high) if high else first
        if not 1 <= first <= last <= 65535:
            return False
    return True


def _canonical_ipv4(value: str) -> bool:
    """True iff ``value`` is an IPv4 literal in its canonical text form (no hostname, CIDR,
    IPv6, leading zero or whitespace)."""
    try:
        return str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


def _nmap_open_ports(host: ET.Element) -> list[tuple[int, str]]:
    """(port, service name) of each ``ports/port`` that is tcp, 1-65535 and EXACTLY open."""
    found: list[tuple[int, str]] = []
    for port in host.findall("ports/port"):
        if port.get("protocol") != "tcp":
            continue
        portid = port.get("portid", "")
        if _NMAP_PORTID_RE.fullmatch(portid) is None or not 1 <= int(portid) <= 65535:
            continue
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue  # closed / filtered / open|filtered are not facts
        service = port.find("service")
        found.append((int(portid), "" if service is None else service.get("name", "")))
    return found


def _parse_nmap(
    root: ET.Element, launched: set[str], guard: ScopeGuard
) -> tuple[list[dict[str, object]], int]:
    """Services of the ``-oX`` document, re-filtered (launched AND in scope), deduplicated by
    (host, port), sorted numerically; plus the number of ``host`` elements dropped."""
    seen: dict[tuple[str, int], dict[str, object]] = {}
    dropped = 0
    for host in root.findall("host"):
        address = host.find('address[@addrtype="ipv4"]')
        addr = None if address is None else address.get("addr")
        if addr is None:
            continue
        if addr not in launched or not _in_scope_host(guard, addr):
            dropped += 1  # once per <host>, never trusted blindly
            continue
        for port, service in _nmap_open_ports(host):
            seen.setdefault((addr, port), {
                "host": addr, "port": port, "proto": "tcp", "service": service,
                "http": "http" in service or port in NMAP_DEFAULT_PORTS_SET,
            })
    ordered = sorted(seen.items(), key=lambda kv: (int(ipaddress.IPv4Address(kv[0][0])), kv[0][1]))
    return [svc for _key, svc in ordered], dropped


def _nmap_nolua_refused(res: CommandResult) -> bool:
    """A build without NSE refused ``--script-args`` before scanning: non-zero exit, NO
    ``<nmaprun`` on stdout (nothing was scanned, hyp. 479) AND stderr is EXACTLY
    :data:`NMAP_NOLUA_REFUSAL`. Every other failure is reported as is."""
    return (res.returncode != 0 and "<nmaprun" not in res.stdout
            and NMAP_NOLUA_REFUSAL.fullmatch(res.stderr) is not None)


def run_nmap(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    ips: list[str],
    identity: ReconIdentity,
    *,
    ports: str | None = None,
    timeout: float = 300.0,
    env: Mapping[str, str] | None = None,
) -> ReconStep:
    """TCP connect scan of the in-scope IPv4 literals of ``ips`` on ``ports``.

    A malformed input (hostname, CIDR, IPv6, non-canonical form) is REFUSED (a caller error,
    counted in the note only); an IP the guard refuses is dropped and never goes on argv.
    Isolated launch (:func:`launch_isolated`, allowlist from ``env``/``os.environ``); every
    reported host is re-filtered (launched AND in scope); only open TCP ports are kept, in
    ``services`` (never ``endpoints``). A build without NSE that refuses ``--script-args``
    (:func:`_nmap_nolua_refused`) is relaunched ONCE without that pair, noted
    :data:`NMAP_NO_NSE_NOTE` (S9-B.6(3))."""
    if not runner.available(NMAP):
        return _skipped(NMAP, "nmap not installed")
    if ports is None:
        ports = NMAP_DEFAULT_PORTS
    elif not _nmap_ports_ok(ports):
        return _skipped(NMAP, f"invalid nmap ports: {ports!r}")
    kept: list[str] = []
    refused = 0
    dropped = 0
    for ip in _dedupe(ips):
        if not _canonical_ipv4(ip):
            refused += 1
        elif not _in_scope_host(guard, ip):
            dropped += 1  # never on argv
        else:
            kept.append(ip)
    if not kept:
        return ReconStep(tool=NMAP, ran=True, note="no in-scope IPs to scan",
                         dropped_out_of_scope=dropped)
    tail = ["--max-rate", str(identity.rate_per_second), "-p", ports, "-oX", "-", *kept]
    argv = [NMAP, *NMAP_PINS, "--script-args", nmap_useragent_arg(identity.user_agent), *tail]
    source = os.environ if env is None else env
    res = launch_isolated(runner, NMAP, argv, source=source, timeout=timeout)
    if res is None:
        return _home_unavailable(NMAP)
    no_nse = _nmap_nolua_refused(res)
    if no_nse:  # ONE retry, argv minus exactly (--script-args, value); never a second one
        res = launch_isolated(runner, NMAP, [NMAP, *NMAP_PINS, *tail], source=source,
                              timeout=timeout)
        if res is None:
            return _home_unavailable(NMAP)
    suffix = f"; {NMAP_NO_NSE_NOTE}" if no_nse else ""
    raw_ref = write_raw(ctx, NMAP, res.stdout, "xml")
    try:
        root = ET.fromstring(res.stdout)
    except ET.ParseError:
        return ReconStep(tool=NMAP, ran=True, raw_ref=raw_ref, dropped_out_of_scope=dropped,
                         note="nmap XML unparsable" + suffix)
    services, out_dropped = _parse_nmap(root, set(kept), guard)
    dropped += out_dropped
    hosts = sorted({str(s["host"]) for s in services}, key=lambda h: int(ipaddress.IPv4Address(h)))
    note = (f"{len(services)} open port(s) on {len(hosts)} in-scope host(s), {dropped} dropped "
            f"out of scope")
    if refused > 0:
        note += f", {refused} refused"
    return ReconStep(tool=NMAP, ran=True, hosts=hosts, raw_ref=raw_ref, services=services,
                     dropped_out_of_scope=dropped, note=note + suffix)


def nmap_http_targets(step: ReconStep) -> list[str]:
    """``host:port`` of each service flagged ``http``, in ``step.services`` order (pure)."""
    return [f"{s['host']}:{s['port']}" for s in step.services if s["http"] is True]


# --- ffuf: path fuzzing under ONE in-scope URL (PLAN S6-1.3, S6-1.7) ---------

# Pinned right after the binary: -s = one line per result; -noninteractive = no console.
FFUF_PINS = ("-s", "-noninteractive")
# Relative to the private HOME (= cwd): NEVER an operator path.
FFUF_WORDLIST_HOME_PATH = "wordlist.txt"
FFUF_WORD_MAX = 256
# fullmatch only; on top of it, no "." / ".." segment: ffuf requests base/<word>, so a
# traversal, an encoding or a backslash could escape a path-prefix asset or an exclusion.
FFUF_WORD_RE = re.compile(r"[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?")
# Calibration (S6-1.7, BH70): only -ac turns it on (-acc does not, whatever ffuf's help says).
# ALONE, -ac requests strings of its own, base/admin<rand>, base/.htaccess<rand>… that the guard
# never sees. With -acc, ffuf requests ONLY these fixed strings (FUZZ replaced in the same -u
# template => base/<string>), each checked by the guard before launch; two distinct lengths keep
# a path-length-dependent response detectable. No randomness => a deterministic argv. A refused
# string => no launch (fail closed). So: -ac and both -acc, or nothing.
FFUF_CALIBRATION_WORDS = ("bhcal-4f1c9e27", "bhcal-a83d06b5e21f7c94")
# Closed, ordered: the first that applies is the reason; the URL itself is NEVER echoed.
FFUF_URL_REFUSALS = (
    "not an http(s) URL", "query or fragment", "credentials in URL", "contains FUZZ",
    "dot segment or escape in path", "out of scope",
)
_FFUF_PATH_ESCAPES = ("%2e", "%2f", "%5c")


def _ffuf_dot_or_escape(url: str) -> bool:
    """A ``.`` / ``..`` path segment, a ``%2e`` / ``%2f`` / ``%5c`` escape (any case) in the
    path, or a backslash anywhere: the guard would "cover" such a base URL (path-prefix match
    on the raw path) that the server normalises elsewhere (S6-1.7(4), hyp. 375)."""
    path = urlsplit(url).path
    lowered = path.lower()
    return (any(seg in (".", "..") for seg in path.split("/"))
            or any(esc in lowered for esc in _FFUF_PATH_ESCAPES) or "\\" in url)


def _ffuf_url_refusal(guard: ScopeGuard, url: str) -> str | None:
    parsed = parse_http_url(url)
    if parsed is None or parsed.scheme not in ("http", "https"):
        return FFUF_URL_REFUSALS[0]
    if "?" in url or "#" in url:
        return FFUF_URL_REFUSALS[1]
    split = urlsplit(url)
    if split.username is not None or "@" in split.netloc:
        return FFUF_URL_REFUSALS[2]
    if "FUZZ" in url:
        return FFUF_URL_REFUSALS[3]
    if _ffuf_dot_or_escape(url):
        return FFUF_URL_REFUSALS[4]
    if not _in_scope_url(guard, url):
        return FFUF_URL_REFUSALS[5]
    return None


def _ffuf_word_ok(word: str) -> bool:
    return (len(word) <= FFUF_WORD_MAX and FFUF_WORD_RE.fullmatch(word) is not None
            and not any(seg in (".", "..") for seg in word.split("/")))


def _ffuf_number(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _ffuf_report(stdout: str) -> list[object] | None:
    """``results`` of the JSON report on the LAST non-blank line only (ffuf writes it in
    Finalize, after every result line), or None when that line is not such a report."""
    lines = _nonblank_lines(stdout)
    try:
        obj = json.loads(lines[-1] if lines else "")
    except (ValueError, RecursionError):  # JSONDecodeError is a ValueError
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get("results"), list):
        return None
    results: list[object] = obj["results"]
    return results


def _parse_ffuf(
    results: list[object], guard: ScopeGuard
) -> tuple[list[dict[str, object]], int]:
    """In-scope endpoints of the report (deduplicated by url, first kept; sorted by url) and
    the number of results dropped out of scope."""
    by_url: dict[str, dict[str, object]] = {}
    for item in results:
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        if isinstance(url, str) and url and url not in by_url:
            by_url[url] = item
    endpoints: list[dict[str, object]] = []
    dropped = 0
    for url, item in by_url.items():
        if not _in_scope_url(guard, url):
            dropped += 1
            continue
        split = urlsplit(url)
        status = _ffuf_number(item.get("status"))
        endpoints.append({
            "method": "GET", "url": url, "path": split.path or "/",
            "host": split.hostname or "", "auth": status in (401, 403), "status": status,
            "length": _ffuf_number(item.get("length")),
            "words": _ffuf_number(item.get("words")),
            "lines": _ffuf_number(item.get("lines")),
        })
    endpoints.sort(key=lambda e: str(e["url"]))
    return endpoints, dropped


def run_ffuf(
    runner: CommandRunner,
    guard: ScopeGuard,
    ctx: RunCtx,
    url: str,
    identity: ReconIdentity,
    wordlist: list[str],
    *,
    timeout: float = 120.0,
    env: Mapping[str, str] | None = None,
) -> ReconStep:
    """Fuzz paths ``<url>/<word>`` under ONE in-scope ``url``.

    The URL is refused (closed reason, never echoed) unless it is a plain in-scope http(s)
    URL without dot segment or escape; every calibration string ``base/c`` must be in scope,
    else nothing is launched; each word must be a safe relative path AND ``base/word`` in
    scope, else it never reaches the wordlist file (written in the private HOME, never an
    operator path).
    Isolated launch (:func:`launch_isolated`, allowlist from ``env``/``os.environ``);
    ``-maxtime`` stops ffuf (report written) before our timeout; every hit is re-filtered.
    BH60 (PLAN §BH60.3): the argv ends with :func:`_httpx_accept_args`, as for httpx.
    BH70 (PLAN §BH70.3): ``-ac`` turns the calibration on, never without both ``-acc``."""
    if not runner.available(FFUF):
        return _skipped(FFUF, "ffuf not installed")
    reason = _ffuf_url_refusal(guard, url)
    if reason is not None:
        return ReconStep(tool=FFUF, ran=False, note=f"skipped: ffuf url refused: {reason}",
                         dropped_out_of_scope=1 if reason == FFUF_URL_REFUSALS[5] else 0)
    base = url.rstrip("/")
    target = base + "/FUZZ"
    if not all(_in_scope_url(guard, f"{base}/{c}") for c in FFUF_CALIBRATION_WORDS):
        return _skipped(FFUF, "ffuf calibration refused")  # fail closed: never a bare -ac
    kept: list[str] = []
    invalid = 0
    dropped = 0
    for word in _dedupe(wordlist):
        if not _ffuf_word_ok(word):
            invalid += 1
        elif not _in_scope_url(guard, f"{base}/{word}"):
            dropped += 1  # never in the file: ffuf would request it
        else:
            kept.append(word)
    if not kept:
        return ReconStep(tool=FFUF, ran=True, dropped_out_of_scope=dropped,
                         note=f"empty wordlist ({invalid} invalid, {dropped} dropped out of "
                              f"scope)")
    data = ("\n".join(kept) + "\n").encode("utf-8")  # ASCII by construction
    argv = [
        FFUF, *FFUF_PINS, "-u", target, "-w", FFUF_WORDLIST_HOME_PATH,
        "-ac", "-acc", FFUF_CALIBRATION_WORDS[0], "-acc", FFUF_CALIBRATION_WORDS[1],
        "-of", "json", "-o", "/dev/stdout", "-rate", str(identity.rate_per_second),
        "-maxtime", str(max(1, int(timeout) - 5)), *identity.header_args(),
        *_httpx_accept_args(identity),
    ]
    source = os.environ if env is None else env
    res = launch_isolated(runner, FFUF, argv, source=source, timeout=timeout,
                          files={FFUF_WORDLIST_HOME_PATH: data})
    if res is None:
        return _home_unavailable(FFUF)
    raw_ref = write_raw(ctx, FFUF, res.stdout, "txt")
    results = _ffuf_report(res.stdout)
    if results is None:
        return ReconStep(tool=FFUF, ran=True, raw_ref=raw_ref, dropped_out_of_scope=dropped,
                         note=f"no ffuf JSON report, {dropped} dropped out of scope, "
                              f"{invalid} invalid word(s)")
    endpoints, out_dropped = _parse_ffuf(results, guard)
    dropped += out_dropped
    return ReconStep(
        tool=FFUF, ran=True, hosts=sorted({str(e["host"]) for e in endpoints if e["host"]}),
        urls=[str(e["url"]) for e in endpoints], endpoints=endpoints, raw_ref=raw_ref,
        dropped_out_of_scope=dropped,
        note=f"{len(endpoints)} in-scope hit(s), {dropped} dropped out of scope, "
             f"{invalid} invalid word(s)",
    )
