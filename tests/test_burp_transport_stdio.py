"""S3-1 — stdio subprocess transport (PLAN §S3.3): argv without a shell, allowlisted env
(I49), bounded lines and stderr (I45), timeouts, ``close()``. The ``popen`` is injected and
returns in-memory pipes: no process, no JVM."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from _fake_burp_mcp import (
    CANARIES,
    INJECTION,
    READ_TOOL,
    STDIO_CONFIG,
    FakeBurpServer,
    FakePopen,
    no_network,
    write_config,
)
from bughunter.integrations.burp_mcp import (
    BurpLimits,
    BurpProtocolError,
    BurpUnavailable,
    load_burp_config,
)
from bughunter.integrations.burp_mcp import transport_stdio as ts
from bughunter.integrations.burp_mcp.client import BurpMcpClient
from bughunter.integrations.burp_mcp.jsonrpc import make_notification, make_request
from bughunter.integrations.burp_mcp.transport_stdio import (
    ENV_ALLOWLIST,
    STDERR_RING_BYTES,
    StdioSubprocessTransport,
)

assert no_network  # autouse anti-socket fixture (imported for pytest)

ARGV = ["java", "-jar", "/opt/burp/mcp-proxy-all.jar", "--sse-url", "http://127.0.0.1:9876"]
SMALL = BurpLimits(max_response_bytes=64 * 1024)


def _transport(popen: FakePopen, limits: BurpLimits = SMALL) -> StdioSubprocessTransport:
    return StdioSubprocessTransport(ARGV, limits=limits, popen=popen)


def _req(i: int = 1, method: str = "tools/list") -> dict[str, Any]:
    return make_request(i, method, {})


# --------------------------------------------------------------------------- spawn / env


def test_spawn_is_lazy_without_shell_and_with_pipes() -> None:
    popen = FakePopen(FakeBurpServer())
    transport = _transport(popen)
    assert popen.calls == []
    transport.request(_req(1, "initialize"), timeout_s=5)
    transport.request(_req(2), timeout_s=5)
    assert len(popen.calls) == 1  # one process for the whole session
    argv, kwargs = popen.calls[0]
    assert argv == ARGV and isinstance(argv, list)
    assert kwargs["shell"] is False
    assert kwargs["stdin"] == kwargs["stdout"] == kwargs["stderr"] == subprocess.PIPE
    assert kwargs["close_fds"] is True
    assert kwargs["start_new_session"] is True  # own process group (close() kills it whole)
    assert "text" not in kwargs and "universal_newlines" not in kwargs  # binary pipes
    transport.close()


def test_env_is_the_allowlist_only(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {"PATH": "/usr/bin", "HOME": "/home/u", "LANG": "C.UTF-8",
                       "JAVA_HOME": "/opt/jdk", "BUGHUNTER_STATE_DIR": "/s",
                       "BUGHUNTER_BURP_CONFIG": "/c", "OPENAI_API_KEY": "sk-canary",
                       "ANTHROPIC_API_KEY": "canary", "GITHUB_TOKEN": "ghp_canary",
                       "AWS_SECRET_ACCESS_KEY": "canary", "HTTPS_PROXY": "http://x",
                       "LD_PRELOAD": "/evil.so", "PYTHONPATH": "/x"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("LC_ALL", raising=False)
    popen = FakePopen(FakeBurpServer())
    _transport(popen).request(_req(), timeout_s=5)
    env = popen.calls[0][1]["env"]
    assert env == {"PATH": "/usr/bin", "HOME": "/home/u", "LANG": "C.UTF-8",
                   "JAVA_HOME": "/opt/jdk"}
    assert set(env) <= set(ENV_ALLOWLIST)
    assert not [k for k in env if k.startswith("BUGHUNTER_") or k.endswith(("_API_KEY",
                                                                             "_TOKEN"))]
    assert ENV_ALLOWLIST == ("PATH", "HOME", "LANG", "LC_ALL", "JAVA_HOME")


@pytest.mark.parametrize("argv", ["java -jar x.jar", b"java", [], ["java", "a\x00b"],
                                  ["java", 3]])
def test_argv_must_be_a_list_of_strings(argv: Any) -> None:
    with pytest.raises(ValueError):
        StdioSubprocessTransport(argv, limits=SMALL, popen=FakePopen())


@pytest.mark.parametrize("exc", [FileNotFoundError("java"), PermissionError("x"),
                                 OSError("y")])
def test_spawn_failure_is_unavailable(exc: BaseException) -> None:
    popen = FakePopen()
    popen.raise_exc = exc
    transport = _transport(popen)
    with pytest.raises(BurpUnavailable, match=type(exc).__name__):
        transport.request(_req(), timeout_s=5)
    with pytest.raises(BurpUnavailable, match="unusable"):
        transport.request(_req(2), timeout_s=5)
    assert len(popen.calls) == 1


# --------------------------------------------------------------------------- protocol


def test_full_handshake_and_read_over_stdio(tmp_path: Path) -> None:
    server = FakeBurpServer()
    notice = json.dumps({"jsonrpc": "2.0", "method": "notifications/message",
                         "params": {"data": INJECTION}}).encode()
    ask = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "roots/list"}).encode()
    popen = FakePopen(server, preamble=[notice, b"", b"   ", ask])
    cfg = load_burp_config(write_config(tmp_path, STDIO_CONFIG))
    with BurpMcpClient(StdioSubprocessTransport(ARGV, limits=cfg.limits, popen=popen),
                       cfg) as client:
        info = client.connect()
        page = client.read_page("proxy_history", offset=0, count=2)
    assert dict(info.resolved) == {"proxy_history": READ_TOOL}
    assert len(page.texts) == 2 and [c["name"] for c in server.calls] == [READ_TOOL]
    written = [json.loads(line) for line in popen.procs[0].stdin.written]
    # the server->client request (roots/list) was never answered
    assert [m.get("method") for m in written] == [
        "initialize", "notifications/initialized", "tools/list", "tools/call"]
    assert all(b"\n" not in line for line in popen.procs[0].stdin.written)
    proc = popen.procs[0]
    assert proc.stdin.closed and proc.terminated


def test_wrong_id_is_a_protocol_error() -> None:
    popen = FakePopen(None)
    transport = _transport(popen)
    transport.notify(make_notification("x"))  # spawns
    popen.procs[0].stdout.feed(json.dumps({"jsonrpc": "2.0", "id": 5, "result": {}}).encode()
                               + b"\n")
    with pytest.raises(BurpProtocolError, match="unexpected id"):
        transport.request(_req(1), timeout_s=5)


def test_invalid_json_line_is_a_protocol_error() -> None:
    popen = FakePopen(None)
    transport = _transport(popen)
    transport.notify(make_notification("x"))
    popen.procs[0].stdout.feed(INJECTION.encode() + b"\n")
    with pytest.raises(BurpProtocolError) as info:
        transport.request(_req(1), timeout_s=5)
    assert INJECTION not in str(info.value)


# --------------------------------------------------------------------------- I45 bounds


def test_endless_line_without_newline_is_capped() -> None:
    popen = FakePopen(None)
    transport = _transport(popen)
    transport.notify(make_notification("x"))
    for _ in range(40):  # 40 x 4 KiB > 64 KiB, never a newline
        popen.procs[0].stdout.feed(b"x" * 4096)
    with pytest.raises(BurpUnavailable, match="larger than 65536"):
        transport.request(_req(1), timeout_s=5)
    with pytest.raises(BurpUnavailable, match="unusable"):
        transport.request(_req(2), timeout_s=5)


def test_complete_line_over_the_cap() -> None:
    popen = FakePopen(None)
    transport = _transport(popen)
    transport.notify(make_notification("x"))
    popen.procs[0].stdout.feed(b"{" + b" " * 70_000 + b"}\n")
    with pytest.raises(BurpUnavailable, match="larger than"):
        transport.request(_req(1), timeout_s=5)


def test_stderr_is_bounded_and_never_shown(capsys: pytest.CaptureFixture[str]) -> None:
    popen = FakePopen(None, mute=True)
    transport = _transport(popen)
    transport.notify(make_notification("x"))
    proc = popen.procs[0]
    secret = (" ".join(CANARIES) + "\n").encode()
    total = 0
    while total < 1024 * 1024:
        proc.stderr.feed(secret)
        total += len(secret)
    proc.stderr.end()
    transport._threads[1].join(timeout=5)  # the stderr pump drained everything (no race)
    proc.stdout.end()
    with pytest.raises(BurpUnavailable) as info:
        transport.request(_req(1), timeout_s=5)
    assert transport.stderr_bytes == total
    assert len(transport._stderr) == STDERR_RING_BYTES == 64 * 1024
    assert f"stderr: {total} bytes" in str(info.value)
    out = capsys.readouterr()
    for canary in CANARIES:
        assert canary not in str(info.value)
        assert canary not in out.out and canary not in out.err


def test_process_exit_is_unavailable() -> None:
    popen = FakePopen(None)
    transport = _transport(popen)
    transport.notify(make_notification("x"))
    popen.procs[0].exit()
    with pytest.raises(BurpUnavailable, match="exited"):
        transport.request(_req(1), timeout_s=5)


def test_mute_server_times_out() -> None:
    popen = FakePopen(FakeBurpServer(), mute=True)
    transport = _transport(popen)
    start = time.monotonic()
    with pytest.raises(BurpUnavailable, match="timed out"):
        transport.request(_req(1), timeout_s=0.05)
    assert time.monotonic() - start < 2.0  # the per-call deadline, not some longer wait
    with pytest.raises(BurpUnavailable, match="unusable"):
        transport.request(_req(2), timeout_s=5)
    transport.close()


def test_deadline_counts_ignored_notifications(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = iter(range(0, 10_000, 2))
    monkeypatch.setattr(ts, "_monotonic", lambda: float(next(clock)))
    popen = FakePopen(None)
    transport = _transport(popen)
    transport.notify(make_notification("x"))
    notice = json.dumps({"jsonrpc": "2.0", "method": "n"}).encode() + b"\n"
    for _ in range(50):
        popen.procs[0].stdout.feed(notice)
    with pytest.raises(BurpUnavailable, match="timed out"):
        transport.request(_req(1), timeout_s=7)


def test_broken_stdin_is_unavailable() -> None:
    popen = FakePopen(FakeBurpServer())
    transport = _transport(popen)
    transport.request(_req(1, "initialize"), timeout_s=5)
    popen.procs[0].stdin.closed = True
    with pytest.raises(BurpUnavailable, match="closed its input"):
        transport.request(_req(2), timeout_s=5)


# --------------------------------------------------------------------------- close


def test_close_terminates_then_waits() -> None:
    popen = FakePopen(FakeBurpServer())
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    transport.close()
    proc = popen.procs[0]
    assert proc.stdin.closed and proc.terminated and not proc.killed
    assert proc.wait_timeouts == [5.0]
    transport.close()  # idempotent: nothing more
    assert proc.wait_timeouts == [5.0]
    with pytest.raises(BurpUnavailable, match="closed"):
        transport.request(_req(2), timeout_s=5)


def test_close_kills_a_stubborn_proxy_after_5s() -> None:
    popen = FakePopen(FakeBurpServer(), stubborn=True)
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    transport.close()
    proc = popen.procs[0]
    assert proc.terminated and proc.killed
    assert proc.wait_timeouts == [5.0, 5.0]


def test_close_before_any_message_spawns_nothing() -> None:
    popen = FakePopen(FakeBurpServer())
    transport = _transport(popen)
    transport.close()
    transport.close()
    assert popen.calls == []
    with pytest.raises(BurpUnavailable, match="closed"):
        transport.notify(make_notification("x"))
    assert popen.calls == []


# --------------------------------------------------------------------------- reviewer pins


def test_stdout_queue_is_bounded_in_bytes_not_lines() -> None:
    popen = FakePopen(None)
    transport = _transport(popen)  # cap 64 KiB
    transport.notify(make_notification("x"))
    proc = popen.procs[0]
    notice = json.dumps({"jsonrpc": "2.0", "method": "n", "params": {"p": "x" * 4000}}).encode()
    for _ in range(200):  # ~800 KiB of lines with nobody consuming
        proc.stdout.feed(notice + b"\n")
    deadline = time.monotonic() + 5
    while transport._messages.nbytes < 60 * 1024 and time.monotonic() < deadline:
        time.sleep(0.01)
    time.sleep(0.1)  # let the reader try (and block) on the next line
    assert 60 * 1024 <= transport._messages.peak <= 64 * 1024
    assert len(transport._messages._items) < 20  # 4 KiB lines: bytes, not a 64-line count
    assert len(proc.stdout._buf) > 0  # back-pressure: the rest is still in the pipe
    reply = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"done": True}}).encode()
    proc.stdout.feed(reply + b"\n")
    assert transport.request(_req(1), timeout_s=5)["result"] == {"done": True}  # nothing lost
    assert transport._messages.peak <= 64 * 1024
    transport.close()


class _Group:
    """Fake ``killpg``: records calls; SIGTERM ends a non-stubborn leader, SIGKILL always
    does; signal 0 probes the group (ESRCH once every member is gone). ``grandchild`` keeps
    one member alive until a SIGKILL reaches the group."""

    def __init__(self, popen: FakePopen, *, fail: type[OSError] | None = None,
                 grandchild: bool = False) -> None:
        self.popen = popen
        self.fail = fail
        self.grandchild = grandchild
        self.calls: list[tuple[int, int]] = []

    def __call__(self, pgid: int, sig: int) -> None:
        self.calls.append((pgid, sig))
        if self.fail is not None:
            raise self.fail(pgid)
        procs = [p for p in self.popen.procs if getattr(p, "pid", None) == pgid]
        if sig == 0:
            if self.grandchild or any(p.returncode is None for p in procs):
                return
            raise ProcessLookupError(pgid)
        if sig == signal.SIGKILL:
            self.grandchild = False
        for proc in procs:
            if sig == signal.SIGKILL or not proc.stubborn:
                proc.exit()


def test_close_signals_the_process_group(monkeypatch: pytest.MonkeyPatch) -> None:
    popen = FakePopen(FakeBurpServer(), pid=4242)
    group = _Group(popen)
    monkeypatch.setattr(ts, "_killpg", group)
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    transport.close()
    proc = popen.procs[0]
    # SIGTERM to the group, then a probe: nobody left => NO final SIGKILL
    assert group.calls == [(4242, signal.SIGTERM), (4242, 0)]
    assert not proc.terminated and not proc.killed  # the group was signalled, not just it
    assert proc.wait_timeouts == [5.0]


def test_close_sigkills_surviving_grandchildren(monkeypatch: pytest.MonkeyPatch) -> None:
    popen = FakePopen(FakeBurpServer(), pid=4245)
    group = _Group(popen, grandchild=True)
    monkeypatch.setattr(ts, "_killpg", group)
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    transport.close()
    assert group.calls == [(4245, signal.SIGTERM), (4245, 0), (4245, signal.SIGKILL)]
    assert group.grandchild is False


def test_close_sigkills_a_stubborn_group_after_5s(monkeypatch: pytest.MonkeyPatch) -> None:
    popen = FakePopen(FakeBurpServer(), pid=4243, stubborn=True)
    group = _Group(popen)
    monkeypatch.setattr(ts, "_killpg", group)
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    transport.close()
    assert group.calls == [(4243, signal.SIGTERM), (4243, signal.SIGKILL), (4243, 0)]
    assert popen.procs[0].wait_timeouts == [5.0, 5.0]


@pytest.mark.parametrize("error", [ProcessLookupError, PermissionError])
def test_close_falls_back_to_the_process_when_no_group(monkeypatch: pytest.MonkeyPatch,
                                                       error: type[OSError]) -> None:
    popen = FakePopen(FakeBurpServer(), pid=4244)
    group = _Group(popen, fail=error)
    monkeypatch.setattr(ts, "_killpg", group)
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    transport.close()
    assert popen.procs[0].terminated
    assert group.calls[0] == (4244, signal.SIGTERM)


@pytest.mark.parametrize("pid", [None, 0, 1, -5, True])
def test_never_signals_group_0_1_or_a_fake_pid(monkeypatch: pytest.MonkeyPatch,
                                               pid: Any) -> None:
    popen = FakePopen(FakeBurpServer())
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(ts, "_killpg", lambda g, s: calls.append((g, s)))
    transport = _transport(popen)
    transport.request(_req(), timeout_s=5)
    popen.procs[0].pid = pid
    transport.close()
    assert calls == [] and popen.procs[0].terminated


_WRAPPER = """
import subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
open(sys.argv[1], "w").write(str(child.pid))
time.sleep(120)
"""


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as fh:
            return fh.read().split(")")[-1].split()[0] != "Z"  # a zombie is dead
    except (FileNotFoundError, ProcessLookupError):  # ESRCH while the pid is being reaped
        return False


@pytest.mark.skipif(not sys.platform.startswith("linux") or not hasattr(os, "killpg"),
                    reason="needs /proc and process groups")
def test_real_wrapper_and_its_grandchild_both_die_on_close(tmp_path: Path) -> None:
    # The one test with REAL processes (local python only, no JVM, no network): a wrapper
    # (like `java -jar` behind a script) spawns a grandchild; close() must kill both.
    pid_file = tmp_path / "grandchild.pid"
    transport = StdioSubprocessTransport([sys.executable, "-c", _WRAPPER, str(pid_file)],
                                         limits=SMALL)
    grandchild = None
    try:
        transport.notify(make_notification("notifications/initialized"))  # spawns
        deadline = time.monotonic() + 20
        while not (pid_file.exists() and pid_file.read_text()) and time.monotonic() < deadline:
            time.sleep(0.05)
        grandchild = int(pid_file.read_text())
        leader = transport._proc
        assert leader is not None and os.getpgid(grandchild) == leader.pid
        assert _alive(grandchild)
        transport.close()
        assert leader.poll() is not None
        deadline = time.monotonic() + 10
        while _alive(grandchild) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _alive(grandchild)
    finally:
        transport.close()
        if grandchild is not None and _alive(grandchild):
            os.kill(grandchild, signal.SIGKILL)
