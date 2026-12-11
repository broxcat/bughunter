"""S9-B.6 — nmap on a REAL binary + the no-NSE retry (PLAN §S9-B.6, I228).

(1) The real test runs the argv OBTAINED from :func:`run_nmap` (never retyped) through the real
``SubprocessRunner`` / ``launch_isolated`` against a local listener on 127.0.0.1 ONLY; nmap
absent => skipped, never red.

(2) Branch B (applied: nmap 7.94 built ``--without-liblua`` refuses ``--script-args``): a fake
runner replays the EXACT output of that build (exit 255, empty stdout, the stderr below, captured
on 2026-12-11 with run_nmap's argv against 127.0.0.1) => ONE retry, argv minus exactly the
``--script-args`` pair, note :data:`NMAP_NO_NSE_NOTE`. Any other failure => no retry.
"""

from __future__ import annotations

import shutil
import socket
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest

from bughunter.security import ExecutionPolicy, ScopeGuard, detect_scope_asset
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    NMAP,
    NMAP_NO_NSE_NOTE,
    NMAP_NOLUA_REFUSAL,
    NMAP_PINS,
    CommandResult,
    ReconIdentity,
    ReconStep,
    RunCtx,
    SubprocessRunner,
    run_nmap,
)

LOOPBACK = "127.0.0.1"
UA = 'bh-real/1.0 ("x", y=z)'
# The REAL stderr of nmap 7.94 --without-liblua for run_nmap's argv (argv[0] = bare "nmap").
NOLUA_STDERR = ("nmap: unrecognized option '--script-args'\n"
                "See the output of nmap -h for a summary of options.\n")
SA_AT = 1 + len(NMAP_PINS)  # index of "--script-args" in run_nmap's argv


def _guard(port: int | None = None) -> ScopeGuard:
    host = LOOPBACK if port is None else f"{LOOPBACK}:{port}"
    return ScopeGuard([detect_scope_asset(f"http://{host}/")],
                      ExecutionPolicy(required_user_agent=UA, requests_per_second=5))


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _xml(port: int) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
        '<nmaprun scanner="nmap" version="7.94"><host><status state="up"/>'
        f'<address addr="{LOOPBACK}" addrtype="ipv4"/><ports>'
        f'<port protocol="tcp" portid="{port}"><state state="open"/>'
        '<service name="http"/></port></ports></host></nmaprun>\n'
    )


# --- (1) the real binary -------------------------------------------------------------------

class _Recording(SubprocessRunner):
    """The REAL runner (``SubprocessRunner.run``, no shell, launched by ``launch_isolated``);
    it only records what run_nmap handed it and what came back."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], CommandResult]] = []

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        res = super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
        self.calls.append((list(argv), res))
        return res


@pytest.fixture
def listener() -> Iterator[int]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind((LOOPBACK, 0))
    srv.listen(8)
    try:
        yield int(srv.getsockname()[1])
    finally:
        srv.close()


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")
def test_i228_the_real_nmap_runs_run_nmaps_argv_against_loopback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, listener: int) -> None:
    # Only the console-script heuristic is neutralised: when the venv interpreter resolves to
    # /usr/bin (a distro Python), _python_script_dirs() holds /usr/bin and would hide an apt
    # nmap there. Everything else — available()/run(), launch_isolated, the parsing — is real.
    monkeypatch.setattr(external, "_python_script_dirs", lambda: set())
    runner = _Recording()
    guard = _guard(listener)
    step = run_nmap(runner, guard, _ctx(tmp_path), [LOOPBACK], ReconIdentity.from_guard(guard),
                    ports=str(listener), timeout=60.0)
    assert runner.calls, step.note
    first_argv, first = runner.calls[0]
    assert first_argv[0] == NMAP and first_argv[SA_AT] == "--script-args"
    assert first_argv[-3:] == ["-oX", "-", LOOPBACK]          # the ONLY target: 127.0.0.1
    assert first_argv[-5:-3] == ["-p", str(listener)]
    if len(runner.calls) == 2:                               # a build without NSE (branch B)
        assert first.returncode != 0 and "<nmaprun" not in first.stdout
        assert NMAP_NOLUA_REFUSAL.fullmatch(first.stderr) is not None
        assert runner.calls[1][0] == first_argv[:SA_AT] + first_argv[SA_AT + 2:]
        assert step.note.endswith(f"; {NMAP_NO_NSE_NOTE}")
    else:                                                    # a Lua build (F6): accepted
        assert len(runner.calls) == 1
        assert NMAP_NO_NSE_NOTE not in step.note
    _, last = runner.calls[-1]
    assert last.returncode == 0, last.stderr
    assert ET.fromstring(last.stdout).tag == "nmaprun"
    assert step.ran and step.hosts == [LOOPBACK]
    assert [(s["host"], s["port"], s["proto"]) for s in step.services] == [
        (LOOPBACK, listener, "tcp")]


# --- (2) branch B with a fake runner replaying the real output ------------------------------

class _Replay:
    """A fake runner: returns ``results`` in order, records each argv; no process, no socket."""

    def __init__(self, *results: CommandResult) -> None:
        self.results = list(results)
        self.argvs: list[list[str]] = []

    def available(self, tool: str) -> bool:
        return tool == NMAP

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.argvs.append(list(argv))
        return self.results.pop(0)


def _res(returncode: int, stdout: str = "", stderr: str = "") -> CommandResult:
    return CommandResult(present=True, returncode=returncode, stdout=stdout, stderr=stderr)


REFUSED = _res(255, "", NOLUA_STDERR)


def _scan(tmp_path: Path, runner: _Replay) -> ReconStep:
    guard = _guard()
    return run_nmap(runner, guard, _ctx(tmp_path), [LOOPBACK], ReconIdentity.from_guard(guard),
                    ports="8080")


def test_i228_the_signature_is_the_real_stderr_and_closed() -> None:
    assert NMAP_NO_NSE_NOTE == "nmap without NSE: --script-args dropped"
    for ok in (NOLUA_STDERR, NOLUA_STDERR.rstrip("\n"),
               "/opt/nmap-nolua/bin/" + NOLUA_STDERR):     # argv[0] as a path (also observed)
        assert NMAP_NOLUA_REFUSAL.fullmatch(ok) is not None, ok
    for bad in ("", "nmap: unrecognized option '--script-args'\n",
                NOLUA_STDERR.replace("--script-args", "--script"),
                NOLUA_STDERR.replace("--script-args", "--max-rate"),
                "Starting Nmap\n" + NOLUA_STDERR, NOLUA_STDERR + "extra\n",
                "ncat: unrecognized option '--script-args'\n"
                "See the output of nmap -h for a summary of options.\n",
                NOLUA_STDERR.replace("\n", "\r\n")):
        assert NMAP_NOLUA_REFUSAL.fullmatch(bad) is None, bad


def test_i228_a_nolua_refusal_is_retried_once_without_the_pair(tmp_path: Path) -> None:
    runner = _Replay(REFUSED, _res(0, _xml(8080)))
    step = _scan(tmp_path, runner)
    first, second = runner.argvs
    assert first[SA_AT] == "--script-args" and first[SA_AT + 1].startswith("http.useragent=")
    assert second == first[:SA_AT] + first[SA_AT + 2:]       # minus EXACTLY 2 elements
    assert len(second) == len(first) - 2
    assert "--script-args" not in second
    assert step.note == ("1 open port(s) on 1 in-scope host(s), 0 dropped out of scope; "
                         + NMAP_NO_NSE_NOTE)
    assert step.services == [{"host": LOOPBACK, "port": 8080, "proto": "tcp", "service": "http",
                              "http": True}]


def test_i228_a_second_refusal_is_never_retried_again(tmp_path: Path) -> None:
    runner = _Replay(REFUSED, REFUSED)
    step = _scan(tmp_path, runner)
    assert len(runner.argvs) == 2                            # never a double retry
    assert step.note == "nmap XML unparsable; " + NMAP_NO_NSE_NOTE
    assert step.services == []


@pytest.mark.parametrize("result", [
    _res(255, "", "nmap: unrecognized option '--foo'\n"
                  "See the output of nmap -h for a summary of options.\n"),
    _res(1, "", "Failed to open device\nQUITTING!\n"),
    _res(255, "", ""),
    _res(255, '<?xml version="1.0"?><nmaprun scanner="nmap"></nmaprun>', NOLUA_STDERR),
    _res(0, "", NOLUA_STDERR),
    _res(0, _xml(8080), NOLUA_STDERR),
    CommandResult(present=False, returncode=127, stdout="", stderr=""),
    _res(255, "", "Starting Nmap\n" + NOLUA_STDERR),         # fullmatch, never search
    _res(255, "", NOLUA_STDERR + "extra\n"),
], ids=["other-option", "other-error", "empty-stderr", "nmaprun-on-stdout", "exit-0",
        "exit-0-xml", "absent", "refusal-after-a-line", "refusal-before-a-line"])
def test_i228_any_other_outcome_is_not_retried(tmp_path: Path, result: CommandResult) -> None:
    runner = _Replay(result)
    step = _scan(tmp_path, runner)
    assert len(runner.argvs) == 1
    assert runner.argvs[0][SA_AT] == "--script-args"
    assert NMAP_NO_NSE_NOTE not in step.note


def test_i228_a_lua_build_is_launched_once_with_the_ua(tmp_path: Path) -> None:
    runner = _Replay(_res(0, _xml(8080)))
    step = _scan(tmp_path, runner)
    (argv,) = runner.argvs
    assert argv[SA_AT:SA_AT + 2] == ["--script-args", 'http.useragent="bh-real/1.0 (\\"x\\", y=z)"']
    assert step.note == "1 open port(s) on 1 in-scope host(s), 0 dropped out of scope"
