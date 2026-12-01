"""The per-request journal of unattended runs (S4-6, PLAN « Incrément S4 » §S4.16.2).

``<state_root>/.runner/requests/<safe_target>.jsonl`` — a LOCAL audit of every target request
presented to ``HttpClient.request`` and every recon tool launch presented to the recon
launcher: allowed (a write-ahead ``send``/``start`` record, durable BEFORE the transport / the
tool, then a ``done`` record), refused or halted. Never notified, never written to
stderr/journald, never read back into an LLM context (no module of ``orchestrator/``,
``llm/``, ``agents/``, ``memory/``, ``mcp/``, ``campaign/`` imports this one).

This module is the ONLY writer of ``<state_root>/.runner/requests/``; its writers are exactly
``RequestJournal.open``, ``RequestJournal._append`` and ``RequestJournal._rotate`` (AST,
I79), and none of them names the runner directory (I63): only the PURE
:func:`request_log_path` does. A :class:`RequestJournal` is built by the unattended child
only (``cli._cmd_campaign_resume_unattended``); attended commands never journal.

What a record NEVER carries: a header (request or response, ``identify`` included), a body,
a cookie, a ``Location``, ``Decision.detail``, ``Halt.detail``, an exception message (its
type name only), a tool argument or stdin. URLs go through :func:`scrub_request_url`
(``tools.safety.safe_observation_url``: no userinfo, no fragment, every query VALUE
``[REDACTED]``, secret-shaped path segments redacted), then made ASCII and scrubbed further
for the journal only (path parameters after ``;``, ``name=value`` segments, the segment after
a capability word such as reset/invite/verify, hex/base64/JWT/mixed-case-looking host labels,
path segments and query keys — :func:`looks_secret`, v1.22.3), then capped at 512 characters.

Target-controlled values never block (v1.22.1, §S4.16.12.C): they are NORMALISED before the
strict validation — ``url`` (:func:`scrub_request_url`, ASCII), ``status``
(:func:`safe_status`, out of 100..599 => ``null``), ``error`` (:func:`safe_error`, else
``"Exception"``), ``method`` (:func:`safe_method`), ``tool`` (:func:`safe_tool`) — so a
target can never cause a write failure, an exit 18 or a ``journal`` suspension.

Fail closed: a ``send``/``start`` record that cannot be written — or a journal already
broken by a failed ``done``/``refused``/``halted`` write — raises
``Halt("JOURNAL_UNAVAILABLE")`` BEFORE anything is sent or launched (exit 18). That now
covers only real write failures (disk, permissions, rotation) and a record our own code
built wrongly.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any, get_args
from urllib.parse import unquote, urlsplit, urlunsplit

from bughunter.memory.durable import append_jsonl, read_jsonl
from bughunter.security.halt import RUNNER_DIRNAME, Halt
from bughunter.security.policy import TEST_CATEGORIES, TestCategory
from bughunter.security.scope_guard import DecisionReason

from .safety import safe_observation_url

REQUESTS_DIRNAME = "requests"
REQUEST_LOG_VERSION = 1
REQUEST_URL_MAX_CHARS = 512
TRUNCATED_SUFFIX = "...[TRUNCATED]"   # ASCII (v1.22.1)
REQUEST_LAST_MAX = 1000

_REASONS: frozenset[str] = frozenset(get_args(DecisionReason))
_CATEGORIES: frozenset[str] = frozenset(TEST_CATEGORIES)
_LAUNCH_CATEGORY = "ACTIVE_SCANNING"
_METHOD = re.compile(r"[A-Z]{1,16}")
_TOOL = re.compile(r"[A-Za-z0-9._-]{1,32}")
_ERROR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_SESSION = re.compile(r"[0-9a-f]{32}")

_BASE = frozenset({"v", "kind", "ts", "session", "campaign_id"})
_SESSION_KEYS = _BASE | {"pid", "run_ids"}
_STEP = _BASE | {"phase", "seq"}
_REQUEST_KEYS = _STEP | {"method", "url", "category", "mutating", "reason"}
_REQUEST_DONE = _STEP | {"elapsed_ms"}
_LAUNCH_KEYS = _STEP | {"tool", "category", "reason"}
_LAUNCH_DONE = _STEP | {"elapsed_ms", "charged"}
_OPENING = frozenset({"send", "start"})          # write-ahead phases: reason is ALLOW
_REQUEST_PHASES = frozenset({"send", "refused", "halted"})
_LAUNCH_PHASES = frozenset({"start", "refused", "halted"})


def request_log_path(state_root: Path, safe_target: str) -> Path:
    """``<state_root>/.runner/requests/<safe_target>.jsonl`` (PURE: writes nothing)."""
    return state_root / RUNNER_DIRNAME / REQUESTS_DIRNAME / f"{safe_target}.jsonl"


# Journal-only extra scrubbing (v1.22.2 §S4.16.13.A, replaced by v1.22.3 §S4.16.13.D, itself
# REPLACED by v1.22.4 §S4.16.13.E — glued capability words, chained masking):
# safe_observation_url (shared with the LLM observations, UNCHANGED) misses path parameters
# (`;jsessionid=…`), `name=value` path segments, capability tokens right after a
# reset/invite/verify segment (any shape: UUID, short, numeric), token-shaped query KEYS and
# hex/base64/mixed-case secrets outside its keyword rule. Linear patterns (no nested
# backtracking).
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{24,}")
_B64_RUN = re.compile(r"[A-Za-z0-9+_-]{24,}")
_MIXED_RUN = re.compile(r"[A-Za-z0-9]{16,}")
_JWT_MARK = re.compile(r"eyJ[A-Za-z0-9_-]{4,}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_PARAM_CUT = re.compile(r";|%3[Bb]")
_SAFE_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,31}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_PIECE_SPLIT = re.compile(r"[-_.]")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
CAPABILITY_WORDS: frozenset[str] = frozenset({
    "reset", "password", "passwd", "pwd", "pw", "token", "tokens", "secret", "secrets",
    "session", "sessions", "verify", "verification", "confirm", "confirmation", "activate",
    "activation", "invite", "invites", "invitation", "invitations", "magic", "unsubscribe",
    "recover", "recovery", "apikey", "otp", "auth", "oauth", "sso", "key", "keys", "login",
    "code", "callback", "share", "shared", "join", "forgot"})
CAPABILITY_SUBSTRING_MIN = 5
_LONG_CAPABILITY_WORDS: frozenset[str] = frozenset(
    w for w in CAPABILITY_WORDS if len(w) >= CAPABILITY_SUBSTRING_MIN)
REDACTED = "[REDACTED]"


def looks_secret(token: str) -> bool:
    """True if ``token`` (ASCII) carries a JWT, a hex run >= 24, a base64/base64url run >= 24
    with a letter AND a digit (``%XX`` counts as one character of a run), or an alphanumeric
    run >= 16 with an upper-case letter, a lower-case letter AND a digit. A ``token`` that is
    EXACTLY a UUID is never secret here (an identifier kept for the IDOR audit — a UUID in a
    capability position is masked by position, see :func:`_segment`)."""
    if _UUID.fullmatch(token):
        return False
    probe = _PCT.sub("A", token)
    if _JWT_MARK.search(probe) or _HEX_RUN.search(probe):
        return True
    if any(any(c.isdigit() for c in m.group()) and any(c.isalpha() for c in m.group())
           for m in _B64_RUN.finditer(probe)):
        return True
    return any(any(c.isupper() for c in m.group()) and any(c.islower() for c in m.group())
               and any(c.isdigit() for c in m.group()) for m in _MIXED_RUN.finditer(probe))


def _pieces(head: str) -> list[str]:
    """The percent-decoded, lower-cased pieces of a segment head (split on ``-``/``_``/``.``)."""
    return [p for p in _PIECE_SPLIT.split(unquote(head).lower()) if p]


def _capability(head: str) -> bool:
    """A capability-bearing segment (never a ``name=value`` one): the head was already masked
    (``/password/reset/<uuid>``) or chained (B3), one piece is a capability word, or — glued
    words (B2, ``ResetPassword``, ``reset~password``) — a capability word of at least
    :data:`CAPABILITY_SUBSTRING_MIN` characters is a substring of the compact head."""
    if "=" in head:
        return False
    if head == REDACTED or any(p in CAPABILITY_WORDS for p in _pieces(head)):
        return True
    compact = _NON_ALNUM.sub("", unquote(head).lower())
    return any(word in compact for word in _LONG_CAPABILITY_WORDS)


def _only_capability(head: str) -> bool:
    """The head is made of capability words ONLY (``reset``, ``reset-password``): a route."""
    pieces = _pieces(head)
    return bool(pieces) and all(p in CAPABILITY_WORDS for p in pieces)


def _key(part: str) -> str:
    """``name=value`` (query part or path segment): the name is kept only when short-shaped
    and not secret; the value is always masked (``redacted_key=[REDACTED]`` otherwise)."""
    key = part.split("=", 1)[0]
    kept = _SAFE_KEY.fullmatch(key) is not None and not looks_secret(key)
    return (key if kept else "redacted_key") + "=" + REDACTED


def _segment(segment: str, after_capability: bool) -> tuple[str, str]:
    """``(scrubbed segment, head)``: everything after ``;``/``%3B`` is masked; a ``name=value``
    head goes through :func:`_key`; any other non-empty head is masked when it follows a
    capability-bearing segment (unless it is itself only capability words) or looks secret."""
    cut = _PARAM_CUT.search(segment)
    head = segment[:cut.start()] if cut else segment
    if "=" in head:
        out = _key(head)
    elif head and ((after_capability and not _only_capability(head)) or looks_secret(head)):
        out = REDACTED
    else:
        out = head
    return (out + ";" + REDACTED if cut else out), head


def _path(path: str) -> str:
    """Each segment, judged against the last NON-EMPTY segment before it (``//`` never breaks
    the link). A segment masked BY POSITION chains (B3): the next one is in a capability
    position too, until a capability-only route segment, a ``name=value`` one or the end."""
    out: list[str] = []
    previous = ""
    for segment in path.split("/"):
        after = _capability(previous)
        scrubbed, head = _segment(segment, after)
        out.append(scrubbed)
        if head:
            by_position = after and "=" not in head and not _only_capability(head)
            previous = REDACTED if by_position else head
    return "/".join(out)


def scrub_request_url(url: str) -> str:
    """FIXED order: ``safe_observation_url(url)`` -> ASCII (``backslashreplace``: a lone
    surrogate such as U+DCFF becomes the six characters ``\\udcff``, never an encoding failure,
    v1.22.1) -> the journal's extra scrubbing of host labels, path segments and query keys
    (v1.22.4) -> the cap at :data:`REQUEST_URL_MAX_CHARS` (a longer one is cut and ends with
    :data:`TRUNCATED_SUFFIX`, EXACTLY 512 characters)."""
    s = safe_observation_url(url).encode("ascii", "backslashreplace").decode("ascii")
    if s != "[REDACTED URL]":
        try:
            parts = urlsplit(s)
        except ValueError:
            s = "[REDACTED URL]"
        else:
            host, colon, port = parts.netloc.partition(":")
            host = ".".join(REDACTED if looks_secret(label) else label
                            for label in host.split("."))
            query = "&".join(_key(p) for p in parts.query.split("&")) if parts.query else ""
            s = urlunsplit((parts.scheme, host + colon + port, _path(parts.path), query, ""))
    if len(s) <= REQUEST_URL_MAX_CHARS:
        return s
    return s[:REQUEST_URL_MAX_CHARS - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX


def safe_method(method: str) -> str:
    """The upper-cased method when it is ``[A-Z]{1,16}``, else ``"OTHER"``."""
    upper = method.upper()
    return upper if _METHOD.fullmatch(upper) else "OTHER"


def safe_tool(argv0: str) -> str:
    """The basename of ``argv0`` when it is ``[A-Za-z0-9._-]{1,32}``, else ``"other"``."""
    base = argv0.rsplit("/", 1)[-1]
    return base if _TOOL.fullmatch(base) else "other"


def safe_status(status: int) -> int | None:
    """The HTTP status when it is an int in 100..599, else ``None`` (a response WAS received
    with an out-of-range code: h11 accepts 0..999; the value is not journaled, v1.22.1)."""
    return status if _is_int(status) and 100 <= status <= 599 else None


def safe_error(name: str) -> str:
    """An exception TYPE name when it is ``[A-Za-z_][A-Za-z0-9_]{0,63}``, else
    ``"Exception"`` (non-ASCII or over-long class names never break the journal, v1.22.1)."""
    return name if isinstance(name, str) and _ERROR.fullmatch(name) else "Exception"


# --- schema ------------------------------------------------------------------------------------

def _bad(what: str) -> ValueError:
    return ValueError(f"request record: {what}")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _count(record: Mapping[str, Any], key: str, minimum: int) -> None:
    value = record[key]
    if not _is_int(value) or value < minimum:
        raise _bad(f"{key} must be an integer >= {minimum}")


def _outcome(record: Mapping[str, Any], keys: frozenset[str], result: str) -> None:
    """``done``: the exact keys plus EXACTLY one of ``result`` / ``error``."""
    extra = set(record) - keys
    if extra not in ({result}, {"error"}) or not keys <= set(record):
        raise _bad("unexpected keys")
    _count(record, "seq", 1)
    _count(record, "elapsed_ms", 0)
    if "error" in record:
        error = record["error"]
        if not isinstance(error, str) or _ERROR.fullmatch(error) is None:
            raise _bad("error must be an exception type name")


def _exact(record: Mapping[str, Any], keys: frozenset[str]) -> None:
    if set(record) != keys:
        raise _bad("unexpected keys")


def _opening(record: Mapping[str, Any], phase: str) -> None:
    """``reason``: ``ALLOW`` for a write-ahead record, a refusal reason otherwise."""
    reason = record["reason"]
    if reason not in _REASONS or (reason == "ALLOW") != (phase in _OPENING):
        raise _bad("bad reason")
    _count(record, "seq", 1)


def validate_request_record(record: Mapping[str, Any]) -> None:
    """``ValueError`` unless ``record`` follows the v1 schema EXACTLY (§S4.16.2 table)."""
    if not isinstance(record, Mapping) or not {"v", "kind"} <= set(record):
        raise _bad("unexpected keys")
    if not _is_int(record["v"]) or record["v"] != REQUEST_LOG_VERSION:
        raise _bad("bad version")
    kind, phase = record["kind"], record.get("phase")
    if kind == "session":
        _exact(record, _SESSION_KEYS)
        if not _is_int(record["pid"]) or record["pid"] <= 0:
            raise _bad("pid must be an integer > 0")
        run_ids = record["run_ids"]
        if not isinstance(run_ids, list) or not all(isinstance(r, str) for r in run_ids):
            raise _bad("run_ids must be a list of strings")
    elif kind == "request" and phase in _REQUEST_PHASES:
        _exact(record, _REQUEST_KEYS)
        _opening(record, phase)
        method, url = record["method"], record["url"]
        if not isinstance(method, str) or _METHOD.fullmatch(method) is None:
            raise _bad("bad method")
        if (not isinstance(url, str) or not url.isascii()
                or len(url) > REQUEST_URL_MAX_CHARS):
            raise _bad("bad url")
        if record["category"] not in _CATEGORIES or not isinstance(record["mutating"], bool):
            raise _bad("bad category/mutating")
    elif kind == "request" and phase == "done":
        _outcome(record, _REQUEST_DONE, "status")
        status = record.get("status")
        if status is not None and (not _is_int(status) or not 100 <= status <= 599):
            raise _bad("status must be null or an integer in 100..599")
    elif kind == "launch" and phase in _LAUNCH_PHASES:
        _exact(record, _LAUNCH_KEYS)
        _opening(record, phase)
        tool = record["tool"]
        if not isinstance(tool, str) or _TOOL.fullmatch(tool) is None:
            raise _bad("bad tool")
        if record["category"] != _LAUNCH_CATEGORY:
            raise _bad("bad category")
    elif kind == "launch" and phase == "done":
        _outcome(record, _LAUNCH_DONE, "returncode")
        _count(record, "charged", 0)
        if "returncode" in record and not _is_int(record["returncode"]):
            raise _bad("returncode must be an integer")
    else:
        raise _bad("unknown kind/phase")
    ts = record["ts"]
    if isinstance(ts, bool) or not isinstance(ts, int | float) or not math.isfinite(ts):
        raise _bad("ts must be a finite number")
    if not isinstance(record["session"], str) or _SESSION.fullmatch(record["session"]) is None:
        raise _bad("session must be 32 hex characters")
    if not isinstance(record["campaign_id"], str):
        raise _bad("campaign_id must be a string")


def read_request_log(path: Path) -> list[dict[str, Any]]:
    """The LIVE file's records, read-only (``durable.read_jsonl``: a torn last line is
    skipped); a missing file is ``[]``. Rotated files are never read."""
    return read_jsonl(path)


def _line(record: Mapping[str, Any]) -> bytes:
    """The exact bytes ``append_jsonl`` writes for ``record``."""
    return (json.dumps(dict(record), ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def _unavailable(exc: BaseException) -> Halt:
    """Never the path, never the message: the exception TYPE only."""
    return Halt("JOURNAL_UNAVAILABLE", f"request journal unwritable ({type(exc).__name__})")


# --- the journal -------------------------------------------------------------------------------

class RequestJournal:
    """The :class:`~bughunter.security.audit.RequestAudit` of an unattended child.

    ONE writer per file (the target's child, under the campaign lock: no extra lock file);
    each record is ONE durable append (``append_jsonl(…, repair=True)``: fsync, torn tail
    repaired); before an append that would push a non-empty live file past ``max_bytes`` the
    file is rotated (``.1`` … ``.<keep>``, the oldest dropped). ``seq`` is ONE counter per
    session (requests and launches together), +1 at each ``send``/``start``/``refused``/
    ``halted``; a ``done`` repeats the ``seq`` of its ``send``/``start``."""

    def __init__(self, path: Path, *, session: str, campaign_id: str, max_bytes: int,
                 keep: int, clock: Callable[[], float] = time.time) -> None:
        if max_bytes <= 0 or keep <= 0:
            raise ValueError("max_bytes and keep must be > 0")
        self.path = path
        self.session = session
        self.campaign_id = campaign_id
        self.max_bytes = max_bytes
        self.keep = keep
        self.clock = clock
        self._seq = 0
        self._broken: str | None = None   # the type name of the failure that broke it

    # -- writers (I79: exactly open, _append, _rotate) ---------------------------------------

    def open(self, run_ids: Sequence[str]) -> None:
        """Create ``requests/`` (0700) and write the ``session`` record. Any ``OSError`` /
        ``ValueError`` => ``Halt("JOURNAL_UNAVAILABLE")`` (nothing sent yet)."""
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._append({**self._base("session"), "pid": os.getpid(),
                          "run_ids": list(run_ids)})
        except (OSError, ValueError) as exc:
            self._broken = type(exc).__name__
            raise _unavailable(exc) from None

    def _append(self, record: Mapping[str, Any]) -> None:
        validate_request_record(record)
        line_size = len(_line(record))
        try:
            size = os.stat(self.path).st_size
        except FileNotFoundError:
            size = 0
        if size and size + line_size > self.max_bytes:
            self._rotate()
        append_jsonl(self.path, record, repair=True)

    def _rotate(self) -> None:
        """``.<i>`` -> ``.<i+1>`` (the replace drops the old ``.<keep>``), live -> ``.1``."""
        for index in range(self.keep - 1, 0, -1):
            with suppress(FileNotFoundError):
                os.replace(self.rotated(index), self.rotated(index + 1))
        os.replace(self.path, self.rotated(1))

    # -- helpers ------------------------------------------------------------------------------

    def rotated(self, index: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{index}")

    def _base(self, kind: str) -> dict[str, Any]:
        return {"v": REQUEST_LOG_VERSION, "kind": kind, "ts": float(self.clock()),
                "session": self.session, "campaign_id": self.campaign_id}

    def _step(self, kind: str, phase: str, seq: int) -> dict[str, Any]:
        return {**self._base(kind), "phase": phase, "seq": seq}

    def _next(self) -> int:
        self._seq += 1
        return self._seq

    def _write_ahead(self, build: Callable[[int], Mapping[str, Any]]) -> int:
        """A ``send``/``start`` record, durable, or ``Halt`` (also when already broken)."""
        if self._broken is not None:
            raise Halt("JOURNAL_UNAVAILABLE", f"request journal unwritable ({self._broken})")
        seq = self._next()
        try:
            self._append(build(seq))
        except Exception as exc:  # any failure to record => nothing is sent (fail closed)
            self._broken = type(exc).__name__
            raise _unavailable(exc) from None
        return seq

    def _best_effort(self, build: Callable[[], Mapping[str, Any]]) -> None:
        """A ``done``/``refused``/``halted`` record: never raises; a failure breaks the
        journal (the NEXT ``send``/``start`` halts)."""
        try:
            self._append(build())
        except Exception as exc:
            self._broken = type(exc).__name__

    # -- RequestAudit -------------------------------------------------------------------------

    def before_send(self, *, method: str, url: str, category: TestCategory,
                    mutating: bool) -> int:
        return self._write_ahead(lambda seq: {
            **self._step("request", "send", seq), "method": safe_method(method),
            "url": scrub_request_url(url), "category": category, "mutating": mutating,
            "reason": "ALLOW"})

    def after_send(self, seq: int, *, status: int | None, error: str | None,
                   elapsed_ms: int) -> None:
        def build() -> Mapping[str, Any]:
            outcome: dict[str, Any] = (
                {"status": None if status is None else safe_status(status)} if error is None
                else {"error": safe_error(error)})
            return {**self._step("request", "done", seq), "elapsed_ms": elapsed_ms, **outcome}

        self._best_effort(build)

    def refused(self, *, method: str, url: str, category: TestCategory, mutating: bool,
                reason: str, halt: bool) -> None:
        self._best_effort(lambda: {
            **self._step("request", "halted" if halt else "refused", self._next()),
            "method": safe_method(method), "url": scrub_request_url(url),
            "category": category, "mutating": mutating, "reason": reason})

    def before_launch(self, *, tool: str) -> int:
        return self._write_ahead(lambda seq: {
            **self._step("launch", "start", seq), "tool": safe_tool(tool),
            "category": _LAUNCH_CATEGORY, "reason": "ALLOW"})

    def after_launch(self, seq: int, *, returncode: int | None, error: str | None,
                     elapsed_ms: int, charged: int) -> None:
        def build() -> Mapping[str, Any]:
            outcome: dict[str, Any] = ({"returncode": returncode} if error is None
                                       else {"error": safe_error(error)})
            return {**self._step("launch", "done", seq), "elapsed_ms": elapsed_ms,
                    "charged": charged, **outcome}

        self._best_effort(build)

    def launch_refused(self, *, tool: str, reason: str, halt: bool) -> None:
        self._best_effort(lambda: {
            **self._step("launch", "halted" if halt else "refused", self._next()),
            "tool": safe_tool(tool), "category": _LAUNCH_CATEGORY, "reason": reason})


__all__ = [
    "CAPABILITY_SUBSTRING_MIN", "CAPABILITY_WORDS", "REDACTED", "REQUESTS_DIRNAME",
    "REQUEST_LAST_MAX", "REQUEST_LOG_VERSION", "REQUEST_URL_MAX_CHARS", "TRUNCATED_SUFFIX",
    "RequestJournal", "looks_secret", "read_request_log", "request_log_path", "safe_error",
    "safe_method", "safe_status", "safe_tool", "scrub_request_url", "validate_request_record",
]
