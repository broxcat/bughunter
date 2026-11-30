"""stdio client transport over a subprocess (PLAN §S3.3) — the ONLY module of the package
that imports ``subprocess``.

* argv executed WITHOUT a shell (``shell=False``; the program is resolved through ``PATH`` by
  the OS, like ``SubprocessRunner``), spawned lazily at the first message;
* environment = allowlist ``{PATH, HOME, LANG, LC_ALL, JAVA_HOME}`` only: no
  ``BUGHUNTER_*``, no ``*_API_KEY`` / ``*_TOKEN`` ever reaches the proxy;
* stdout read in binary by a reader thread, one newline-delimited message per line, each line
  BOUNDED by ``max_response_bytes`` (an endless line fails, it is never buffered whole);
* stderr drained into a 64 KiB ring buffer that is NEVER printed nor written anywhere: at
  most its byte count appears in a failure note;
* stdout lines wait in a queue bounded in BYTES (``max_response_bytes``), not in lines;
* a per-call deadline; spawned in its own session (``start_new_session``); ``close()``
  closes stdin, SIGTERMs the process GROUP, SIGKILLs it after 5 s (grandchildren included).
"""

from __future__ import annotations

import contextlib
import os
import queue
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import IO, Any, Final, NoReturn

from .config import BurpLimits
from .errors import BurpProtocolError, BurpUnavailable
from .jsonrpc import decode_message, encode_message, is_response

__all__ = [
    "ENV_ALLOWLIST",
    "KILL_GRACE_S",
    "STDERR_RING_BYTES",
    "StdioSubprocessTransport",
    "child_env",
]

ENV_ALLOWLIST: tuple[str, ...] = ("PATH", "HOME", "LANG", "LC_ALL", "JAVA_HOME")
STDERR_RING_BYTES = 64 * 1024
KILL_GRACE_S = 5.0
_CHUNK = 64 * 1024
_monotonic = time.monotonic  # seam for deadline tests
_killpg: Callable[[int, int], None] | None = getattr(os, "killpg", None)  # seam; POSIX only
_SIGKILL: int = getattr(signal, "SIGKILL", signal.SIGTERM)


class _Signal:
    def __init__(self, name: str) -> None:
        self.name = name


_EOF: Final = _Signal("eof")
_OVERFLOW: Final = _Signal("overflow")


class _ByteQueue:
    """FIFO bounded in BYTES (not lines): the stdout reader blocks once ``limit`` bytes of
    lines are pending, so a flooding proxy cannot grow memory (a lone line, ≤ the line cap,
    is always admitted; signals weigh 0 and never block)."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._items: deque[bytes | _Signal] = deque()
        self._cond = threading.Condition()
        self._closed = False
        self.nbytes = 0
        self.peak = 0

    def put(self, item: bytes | _Signal) -> None:
        size = len(item) if isinstance(item, bytes) else 0
        with self._cond:
            while self._items and self.nbytes + size > self._limit and not self._closed:
                self._cond.wait()
            if self._closed:
                return
            self._items.append(item)
            self.nbytes += size
            self.peak = max(self.peak, self.nbytes)
            self._cond.notify_all()

    def get(self, timeout: float) -> bytes | _Signal:
        with self._cond:
            if not self._cond.wait_for(lambda: bool(self._items), timeout=timeout):
                raise queue.Empty
            item = self._items.popleft()
            self.nbytes -= len(item) if isinstance(item, bytes) else 0
            self._cond.notify_all()
            return item

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()


def _read_chunk(stream: IO[bytes]) -> bytes:
    read1 = getattr(stream, "read1", None)
    return bytes(read1(_CHUNK) if read1 is not None else stream.read(_CHUNK))


class _StderrRing:
    """Keeps the LAST ``size`` bytes of stderr (for nothing but its length) + a total."""

    def __init__(self, size: int) -> None:
        self._size = size
        self._buf = bytearray()
        self._lock = threading.Lock()
        self.total = 0

    def add(self, chunk: bytes) -> None:
        with self._lock:
            self.total += len(chunk)
            self._buf += chunk
            if len(self._buf) > self._size:
                del self._buf[: len(self._buf) - self._size]

    def __len__(self) -> int:
        with self._lock:
            return len(self._buf)


def _pump_stdout(stream: IO[bytes], out: _ByteQueue, cap: int) -> None:
    buf = bytearray()
    scanned = 0
    try:
        while True:
            chunk = _read_chunk(stream)
            if not chunk:
                break
            buf += chunk
            while (nl := buf.find(b"\n", scanned)) >= 0:
                line = bytes(buf[:nl]).rstrip(b"\r")
                del buf[: nl + 1]
                scanned = 0
                if len(line) > cap:
                    out.put(_OVERFLOW)
                    return
                if line.strip():
                    out.put(line)
            scanned = len(buf)
            if len(buf) > cap:
                out.put(_OVERFLOW)  # an endless line: never buffered beyond the cap
                return
    except (OSError, ValueError):
        pass
    out.put(_EOF)


def _pump_stderr(stream: IO[bytes], ring: _StderrRing) -> None:
    try:
        while chunk := _read_chunk(stream):
            ring.add(chunk)
    except (OSError, ValueError):
        pass


def child_env(environ: dict[str, str] | None = None) -> dict[str, str]:
    """The proxy's environment: the allowlisted variables of ``environ`` only."""
    env = dict(os.environ) if environ is None else environ
    return {k: env[k] for k in ENV_ALLOWLIST if k in env}


class StdioSubprocessTransport:
    def __init__(
        self,
        argv: Sequence[str],
        *,
        limits: BurpLimits,
        popen: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    ) -> None:
        if isinstance(argv, str | bytes) or not argv:
            raise ValueError("argv must be a non-empty sequence of strings")
        if not all(isinstance(a, str) and "\x00" not in a for a in argv):
            raise ValueError("argv entries must be strings without NUL")
        self._argv = tuple(argv)
        self._limits = limits
        self._popen = popen
        self._proc: subprocess.Popen[bytes] | None = None
        self._messages = _ByteQueue(limits.max_response_bytes)
        self._stderr = _StderrRing(STDERR_RING_BYTES)
        self._threads: list[threading.Thread] = []
        self._broken: str | None = None
        self._closed = False

    @property
    def stderr_bytes(self) -> int:
        """How many stderr bytes the proxy wrote (its CONTENT is never exposed)."""
        return self._stderr.total

    # ------------------------------------------------------------------ public

    def request(self, message: dict[str, Any], *, timeout_s: float) -> dict[str, Any]:
        req_id = message.get("id")
        self._send(message)
        deadline = _monotonic() + timeout_s
        while True:
            remaining = deadline - _monotonic()
            if remaining <= 0:
                self._fail("timed out")
            try:
                item = self._messages.get(timeout=remaining)
            except queue.Empty:
                self._fail("timed out")
            if item is _EOF:
                self._fail("exited")
            if item is _OVERFLOW:
                self._fail(f"sent a line larger than {self._limits.max_response_bytes} bytes")
            assert isinstance(item, bytes)
            try:
                msg = decode_message(item, max_bytes=self._limits.max_response_bytes)
            except BurpUnavailable as exc:
                self._broken = str(exc)
                raise
            if not is_response(msg):
                continue  # notification / server->client request: ignored
            if msg.get("id") != req_id or isinstance(msg.get("id"), bool):
                self._broken = "unexpected id"
                raise BurpProtocolError("Burp MCP response has an unexpected id")
            return msg

    def notify(self, message: dict[str, Any]) -> None:
        self._send(message)

    def close(self) -> None:
        """Close stdin, SIGTERM the proxy's whole process GROUP (its own session: a JVM
        launched by a wrapper dies too), SIGKILL after 5 s, then SIGKILL the group again so
        no grandchild outlives the leader. Idempotent."""
        if self._closed:
            return
        self._closed = True
        self._messages.close()
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            if not self._signal_group(proc, signal.SIGTERM):
                proc.terminate()
            try:
                proc.wait(timeout=KILL_GRACE_S)
            except subprocess.TimeoutExpired:
                if not self._signal_group(proc, _SIGKILL):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=KILL_GRACE_S)
            if self._group_alive(proc):  # stragglers of the group (grandchildren), if any
                self._signal_group(proc, _SIGKILL)
        except OSError:
            pass
        for thread in self._threads:
            thread.join(timeout=1.0)

    @staticmethod
    def _group_id(proc: subprocess.Popen[bytes]) -> int | None:
        """The process group led by ``proc`` (spawned with ``start_new_session``), or None
        when there is no usable one (no ``killpg``, no real pid; never 0 or 1)."""
        pid = getattr(proc, "pid", None)
        if _killpg is None or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
            return None
        return pid

    def _signal_group(self, proc: subprocess.Popen[bytes], sig: int) -> bool:
        """Signal the whole group of ``proc``. False when there is no usable group or the
        signal failed (ESRCH/EPERM): the caller then signals the process itself."""
        pgid, killpg = self._group_id(proc), _killpg
        if pgid is None or killpg is None:
            return False
        try:
            killpg(pgid, sig)
        except OSError:
            return False
        return True

    def _group_alive(self, proc: subprocess.Popen[bytes]) -> bool:
        """Does any member of the group remain? (``killpg(pgid, 0)``; ESRCH = gone, and a
        group that cannot be probed is left alone)."""
        pgid, killpg = self._group_id(proc), _killpg
        if pgid is None or killpg is None:
            return False
        try:
            killpg(pgid, 0)
        except OSError:
            return False
        return True

    # ------------------------------------------------------------------ internals

    def _fail(self, reason: str) -> NoReturn:
        self._broken = reason
        raise BurpUnavailable(
            f"Burp MCP stdio proxy {reason} (stderr: {self._stderr.total} bytes)")

    def _start(self) -> subprocess.Popen[bytes]:
        if self._proc is not None:
            return self._proc
        try:
            proc = self._popen(
                list(self._argv),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=child_env(),
                close_fds=True,
                start_new_session=True,  # own process group: close() kills grandchildren
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self._broken = "could not start"
            raise BurpUnavailable(
                f"cannot start the Burp MCP stdio proxy ({type(exc).__name__})") from None
        self._proc = proc
        if proc.stdout is None or proc.stdin is None or proc.stderr is None:
            self._fail("has no pipes")
        assert proc.stdout is not None and proc.stderr is not None
        for target, args in (
            (_pump_stdout, (proc.stdout, self._messages, self._limits.max_response_bytes)),
            (_pump_stderr, (proc.stderr, self._stderr)),
        ):
            thread = threading.Thread(target=target, args=args, daemon=True,
                                      name="bughunter-burp-stdio")
            thread.start()
            self._threads.append(thread)
        return proc

    def _send(self, message: dict[str, Any]) -> None:
        if self._closed:
            raise BurpUnavailable("Burp MCP transport is closed")
        if self._broken is not None:
            raise BurpUnavailable(
                f"Burp MCP stdio proxy is unusable after an earlier failure ({self._broken})")
        proc = self._start()
        assert proc.stdin is not None
        try:
            proc.stdin.write(encode_message(message) + b"\n")
            proc.stdin.flush()
        except (OSError, ValueError):
            self._fail("closed its input")
