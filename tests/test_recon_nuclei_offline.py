"""nuclei runs OFFLINE for itself: no update check, no OAST, no template download (Unit B).

Every launch is ``nuclei -duc -ni -ept whois -ud <pinned templates dir> …`` — the pins sit
right after the binary, before any option derived from the policy. The templates dir is
``templates_dir=`` > ``NUCLEI_TEMPLATES_DIR`` (injected ``env`` or ``os.environ``) >
``/opt/nuclei-templates``; an absent / relative / non-normalised / non-directory / symlinked
dir is a SKIPPED step and nuclei is never launched (it would try to download templates).

B1/B2: nuclei gets a bughunter-owned environment (allowlist + HOME/XDG_* in a fresh 0700
temp dir, removed after the run, also on an exception): no inherited HOME, so no
``config.yaml`` merge and no ``~/.pdcp``; no PDCP_*/ENABLE_CLOUD_UPLOAD/NUCLEI_CONFIG_DIR/proxy
variable. The checkout's ``.nuclei-ignore`` is copied to ``$XDG_CONFIG_HOME/nuclei/`` (the only
place nuclei reads it); a missing / unusable one is a skipped step.

The pipeline (and ``recon --nuclei`` / MCP ``recon`` on top of it) still launches nuclei
through ``_GuardedRunner``: ``check_launch`` and the request journal see the launch as tool
``nuclei``; the env is forwarded on every launch path (plain, hourly cap, journal).

Hermetic: nuclei is never run — fake runners capture argv; no socket is opened.
"""

from __future__ import annotations

import os
import socket
import stat
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest

from bughunter.cli import main
from bughunter.memory import Memory
from bughunter.orchestrator import recon_pipeline
from bughunter.orchestrator.recon_pipeline import _GuardedRunner, run_recon_pipeline
from bughunter.security import (
    ExecutionPolicy,
    HaltSource,
    HourlyCap,
    KillSwitch,
    Scope,
    ScopeGuard,
    detect_scope_asset,
)
from bughunter.tools.base import RunCtx
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    DEFAULT_NUCLEI_TEMPLATES_DIR,
    NUCLEI_TEMPLATES_ENV,
    CommandResult,
    ReconIdentity,
    SubprocessRunner,
    nuclei_templates_dir_problem,
    resolve_nuclei_templates_dir,
    run_nuclei,
)
from bughunter.tools.requestlog import RequestJournal, read_request_log
from test_recon_external import FakeRunner

_REPO = Path(__file__).resolve().parents[1]
HOST = "api.example.com"
URL = f"https://{HOST}/"
SIGNAL = f'{{"template-id":"tech-detect","info":{{"severity":"info"}},"matched-at":"{URL}"}}\n'


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a nuclei wrapper test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


def _guard(asset: str = "*.example.com", **kw: object) -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset(asset)],
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7,
                        required_headers=[("X-Program", "p")]),
        **kw,  # type: ignore[arg-type]
    )


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


IGNORE = b'tags:\n  - "fuzz"\n  - "dos"\nfiles:\n  - http/fuzzing/\n'


def _tdir(tmp_path: Path, name: str = "templates") -> str:
    """A templates checkout stand-in: a real dir holding the fixture ``.nuclei-ignore``."""
    d = tmp_path / name
    d.mkdir()
    (d / ".nuclei-ignore").write_bytes(IGNORE)
    return str(d)


def _sweep(tmp_path: Path, runner: FakeRunner, **kw: object) -> external.ReconStep:
    guard = _guard()
    return run_nuclei(runner, guard, _ctx(tmp_path), [URL], ReconIdentity.from_guard(guard),
                      **kw)  # type: ignore[arg-type]


def _expected_prefix(tdir: str) -> list[str]:
    return ["nuclei", "-duc", "-ni", "-ept", "whois", "-ud", tdir]


# --- argv ------------------------------------------------------------------------------------


def test_argv_pins_offline_flags_and_the_templates_dir_first(tmp_path: Path) -> None:
    tdir = _tdir(tmp_path)
    runner = FakeRunner({"nuclei": SIGNAL})
    step = _sweep(tmp_path, runner, templates_dir=tdir, env={})
    assert step.ran is True and len(step.endpoints) == 1
    (argv,) = runner.calls
    assert argv[:7] == _expected_prefix(tdir)
    assert argv[7:] == ["-jsonl", "-silent", "-severity", "info,low", "-rate-limit", "7",
                        "-H", "User-Agent: bh/1.0", "-H", "X-Program: p"]
    for flag in ("-duc", "-ni", "-ud", "-ept"):
        assert argv.count(flag) == 1
    # never a template source other than the pinned dir, never an update
    assert not {"-t", "-templates", "-tu", "-ut", "-update-templates", "-up"} & set(argv)


def test_argv_is_identical_across_calls(tmp_path: Path) -> None:
    tdir = _tdir(tmp_path)
    runner = FakeRunner({"nuclei": ""})
    _sweep(tmp_path, runner, templates_dir=tdir, env={})
    _sweep(tmp_path, runner, templates_dir=tdir, env={})
    assert runner.calls[0] == runner.calls[1]


def test_env_mapping_is_honoured(tmp_path: Path) -> None:
    tdir = _tdir(tmp_path)
    runner = FakeRunner({"nuclei": ""})
    _sweep(tmp_path, runner, env={NUCLEI_TEMPLATES_ENV: tdir})
    assert runner.calls[0][:7] == _expected_prefix(tdir)


def test_process_environment_is_the_default_mapping(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    tdir = _tdir(tmp_path)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, tdir)
    runner = FakeRunner({"nuclei": ""})
    _sweep(tmp_path, runner)
    assert runner.calls[0][:7] == _expected_prefix(tdir)


def test_explicit_templates_dir_wins_over_env(tmp_path: Path) -> None:
    tdir, other = _tdir(tmp_path), _tdir(tmp_path, "other")
    runner = FakeRunner({"nuclei": ""})
    _sweep(tmp_path, runner, templates_dir=tdir, env={NUCLEI_TEMPLATES_ENV: other})
    assert runner.calls[0][:7] == _expected_prefix(tdir)


def test_default_dir_when_unset_or_empty() -> None:
    assert DEFAULT_NUCLEI_TEMPLATES_DIR == "/opt/nuclei-templates"
    assert resolve_nuclei_templates_dir(None, {}) == DEFAULT_NUCLEI_TEMPLATES_DIR
    assert resolve_nuclei_templates_dir(None, {NUCLEI_TEMPLATES_ENV: ""}) == (
        DEFAULT_NUCLEI_TEMPLATES_DIR)
    assert resolve_nuclei_templates_dir(None, {NUCLEI_TEMPLATES_ENV: "/x/y"}) == "/x/y"
    assert resolve_nuclei_templates_dir("/a/b", {NUCLEI_TEMPLATES_ENV: "/x/y"}) == "/a/b"


def test_default_matches_the_installer_default() -> None:
    script = (_REPO / "scripts" / "install-recon-tools.sh").read_text(encoding="utf-8")
    assert f'TEMPLATES_DIR="{DEFAULT_NUCLEI_TEMPLATES_DIR}"' in script


def test_default_dir_is_used_when_env_is_unset(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    tdir = _tdir(tmp_path)
    monkeypatch.setattr(external, "DEFAULT_NUCLEI_TEMPLATES_DIR", tdir)
    runner = FakeRunner({"nuclei": ""})
    _sweep(tmp_path, runner, env={})
    assert runner.calls[0][:7] == _expected_prefix(tdir)


def test_absent_default_dir_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = str(tmp_path / "absent")
    monkeypatch.setattr(external, "DEFAULT_NUCLEI_TEMPLATES_DIR", missing)
    runner = FakeRunner({"nuclei": SIGNAL})
    step = _sweep(tmp_path, runner, env={})
    assert (step.ran, step.note) == (False, f"skipped: nuclei templates dir absent: {missing}")
    assert runner.calls == []


# --- unusable dir => skipped, never launched ------------------------------------------------


def _bad_dirs(tmp_path: Path) -> dict[str, tuple[str, str]]:
    real = Path(_tdir(tmp_path, "real"))
    afile = tmp_path / "afile"
    afile.write_text("x")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    return {
        "absent": (str(tmp_path / "nope"), "absent"),
        "file": (str(afile), "not a directory"),
        "symlink": (str(link), "a symlink"),
        "relative": ("nuclei-templates", "not an absolute path"),
        "empty": ("", "not an absolute path"),
        "root": ("/", "not a normalised path"),
        "dotdot": (f"{real}/../real", "not a normalised path"),
        "trailing": (f"{real}/", "not a normalised path"),
        "double": (f"/{real}", "not a normalised path"),
    }


@pytest.mark.parametrize("case", ["absent", "file", "symlink", "relative", "empty", "root",
                                  "dotdot", "trailing", "double"])
def test_unusable_templates_dir_skips_without_launching(tmp_path: Path, case: str) -> None:
    path, reason = _bad_dirs(tmp_path)[case]
    assert nuclei_templates_dir_problem(path) == reason
    runner = FakeRunner({"nuclei": SIGNAL})
    step = _sweep(tmp_path, runner, templates_dir=path, env={})
    assert step.ran is False
    assert step.note == f"skipped: nuclei templates dir {reason}: {path}"
    assert runner.calls == [] and step.endpoints == []


@pytest.mark.parametrize("case", ["absent", "relative"])
def test_unusable_env_dir_skips_without_launching(tmp_path: Path, case: str) -> None:
    path, _reason = _bad_dirs(tmp_path)[case]
    runner = FakeRunner({"nuclei": SIGNAL})
    step = _sweep(tmp_path, runner, env={NUCLEI_TEMPLATES_ENV: path})
    assert step.ran is False and runner.calls == []


def test_unusable_dir_skips_even_with_no_urls(tmp_path: Path) -> None:
    runner = FakeRunner({"nuclei": ""})
    guard = _guard()
    step = run_nuclei(runner, guard, _ctx(tmp_path), [], ReconIdentity.from_guard(guard),
                      templates_dir=str(tmp_path / "nope"), env={})
    assert step.ran is False and runner.calls == []


def test_valid_dir_is_accepted(tmp_path: Path) -> None:
    assert nuclei_templates_dir_problem(_tdir(tmp_path)) is None


def test_not_installed_is_still_the_first_gate(tmp_path: Path) -> None:
    runner = FakeRunner({}, present=set())
    step = _sweep(tmp_path, runner, templates_dir=str(tmp_path / "nope"), env={})
    assert step.note == "skipped: nuclei not installed" and runner.calls == []


# --- the pipeline: the launch still goes through _GuardedRunner -----------------------------


def _scope(asset: str = "*.example.com") -> Scope:
    return Scope(assets=[detect_scope_asset(asset)], exclusions=[])


def _pipeline(tmp_path: Path, runner: FakeRunner, guard: ScopeGuard,
              asset: str = "*.example.com") -> recon_pipeline.ReconReport:
    return run_recon_pipeline(scope=_scope(asset), guard=guard, ctx=_ctx(tmp_path),
                              memory=Memory(tmp_path / "state"), runner=runner,
                              light_nuclei=True, crawl=False)


def _outputs() -> dict[str, str]:
    return {"subfinder": f"{HOST}\n", "httpx": f'{{"url":"{URL}","status_code":200}}\n',
            "nuclei": SIGNAL}


def _journal(tmp_path: Path) -> RequestJournal:
    j = RequestJournal(tmp_path / "journal" / "requests.jsonl", session="0" * 32,
                       campaign_id="cp_test", max_bytes=1 << 20, keep=3,
                       clock=lambda: 1_700_000_000.0)
    j.open(("run-a",))
    return j


def _launches(j: RequestJournal) -> list[tuple[str, str]]:
    """``(phase, tool)`` of every launch record (a ``done`` names its ``start``'s tool)."""
    tools: dict[object, str] = {}
    out: list[tuple[str, str]] = []
    for r in read_request_log(j.path):
        if r["kind"] != "launch":
            continue
        if "tool" in r:
            tools[r["seq"]] = str(r["tool"])
        out.append((str(r["phase"]), tools[r["seq"]]))
    return out


def test_pipeline_launches_nuclei_pinned_and_journaled(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    tdir = _tdir(tmp_path)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, tdir)
    j = _journal(tmp_path)
    runner = FakeRunner(_outputs())
    report = _pipeline(tmp_path, runner, _guard(audit=j))
    nuclei_calls = [a for a in runner.calls if a[0] == "nuclei"]
    assert len(nuclei_calls) == 1 and nuclei_calls[0][:7] == _expected_prefix(tdir)
    assert ("start", "nuclei") in _launches(j) and ("done", "nuclei") in _launches(j)
    assert any("nuclei:tech-detect" in e.notes for e in report.endpoints)


def test_pipeline_skips_nuclei_without_templates_and_journals_no_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = str(tmp_path / "absent")
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, missing)
    j = _journal(tmp_path)
    runner = FakeRunner(_outputs())
    report = _pipeline(tmp_path, runner, _guard(audit=j))
    assert [a[0] for a in runner.calls] == ["subfinder", "httpx"]
    assert all(tool != "nuclei" for _phase, tool in _launches(j))
    assert f"  [skip] nuclei: skipped: nuclei templates dir absent: {missing}" in (
        report.tool_lines())


def test_pipeline_guard_still_refuses_the_nuclei_launch(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    j = _journal(tmp_path)
    runner = FakeRunner(_outputs())
    guard = ScopeGuard([detect_scope_asset(HOST)],
                       ExecutionPolicy(required_user_agent="bh/1.0",
                                       forbidden_categories=["ACTIVE_SCANNING"]),
                       audit=j)
    report = _pipeline(tmp_path, runner, guard, HOST)  # a host asset: httpx + nuclei launch
    assert runner.calls == []  # check_launch refused every tool, nuclei included
    assert _launches(j) == [("refused", "httpx"), ("refused", "nuclei")]
    # S6-2: the synthetic phase0 step heads the steps; nmap (no IP) never launches
    assert [s.tool for s in report.steps] == ["phase0", "httpx", "nmap", "nuclei"]


# --- the entry points: `recon --nuclei` (CLI) and the MCP `recon` tool ----------------------


@pytest.fixture
def _cli_runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    runner = FakeRunner({"httpx": "", "nuclei": ""})
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: runner)
    return runner


def test_cli_recon_nuclei_passes_the_pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          _cli_runner: FakeRunner) -> None:
    tdir = _tdir(tmp_path)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, tdir)
    assert main(["recon", "example.com", "--nuclei", "--no-crawl"]) == 0
    nuclei_calls = [a for a in _cli_runner.calls if a[0] == "nuclei"]
    assert len(nuclei_calls) == 1 and nuclei_calls[0][:7] == _expected_prefix(tdir)


def test_cli_recon_nuclei_skips_without_templates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    _cli_runner: FakeRunner
) -> None:
    missing = str(tmp_path / "absent")
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, missing)
    assert main(["recon", "example.com", "--nuclei", "--no-crawl"]) == 0
    assert all(a[0] != "nuclei" for a in _cli_runner.calls)
    assert f"[skip] nuclei: skipped: nuclei templates dir absent: {missing}" in (
        capsys.readouterr().out)


def test_mcp_recon_nuclei_passes_the_pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                          _cli_runner: FakeRunner) -> None:
    from bughunter.mcp import McpRuntime

    tdir = _tdir(tmp_path)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, tdir)
    runtime = McpRuntime(target="example.com", scope=_scope("example.com"),
                         guard=_guard("example.com"), card=None)
    with runtime:
        out = runtime.run_recon({"nuclei": True, "crawl": False})
    assert "[ran ] nuclei" in out.text
    nuclei_calls = [a for a in _cli_runner.calls if a[0] == "nuclei"]
    assert len(nuclei_calls) == 1 and nuclei_calls[0][:7] == _expected_prefix(tdir)


# --- B1: a bughunter-owned environment in a private, removed HOME ----------------------------

PARENT_ENV = {
    "PATH": "/usr/local/bin:/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
    "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt", "SSL_CERT_DIR": "/etc/ssl/certs",
    "HOME": "/var/lib/bughunter", "XDG_CONFIG_HOME": "/var/lib/bughunter/.config",
    "XDG_CACHE_HOME": "/var/lib/bughunter/.cache", "USER": "bughunter",
    "PDCP_API_KEY": "k", "PDCP_API_SERVER": "https://x", "ENABLE_CLOUD_UPLOAD": "true",
    "NUCLEI_CONFIG_DIR": "/var/lib/bughunter/cfg", "NUCLEI_ARGS": "x",
    "HTTP_PROXY": "http://p:1", "https_proxy": "http://p:1", "ALL_PROXY": "socks5://p:1",
    "NO_PROXY": "*", "BUGHUNTER_STATE_DIR": "/var/lib/bughunter/state",
}
KEPT = {"PATH", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"}


class Snapshot:
    """What nuclei would see AT launch: its env and every file of its private HOME."""

    def __init__(self, env: Mapping[str, str]) -> None:
        self.env = dict(env)
        home = Path(env["HOME"])
        self.home_mode = stat.S_IMODE(home.stat().st_mode)
        self.files = {p.relative_to(home).as_posix(): p.read_bytes()
                      for p in home.rglob("*") if p.is_file()}


class EnvSpy(FakeRunner):
    """FakeRunner that snapshots the env + private HOME of each launch; may raise."""

    def __init__(self, outputs: dict[str, str], raises: BaseException | None = None) -> None:
        super().__init__(outputs)
        self.raises = raises
        self.envs: list[Mapping[str, str] | None] = []
        self.snaps: list[Snapshot] = []
        self.cwds: list[str | None] = []

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        self.cwds.append(cwd)
        self.envs.append(env)
        if env is not None:
            self.snaps.append(Snapshot(env))
        if self.raises is not None:
            raise self.raises
        return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)


def _isolated(tmp_path: Path, runner: EnvSpy, source: Mapping[str, str]) -> Snapshot:
    tdir = _tdir(tmp_path)
    step = _sweep(tmp_path, runner, templates_dir=tdir, env=source)
    assert step.ran is True
    (snap,) = runner.snaps
    return snap


def test_env_is_the_allowlist_plus_a_private_home(tmp_path: Path) -> None:
    snap = _isolated(tmp_path, EnvSpy({"nuclei": ""}), PARENT_ENV)
    home = snap.env["HOME"]
    assert set(snap.env) == KEPT | {"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TMPDIR"}
    assert snap.env["TMPDIR"] == home
    assert {k: snap.env[k] for k in KEPT} == {k: PARENT_ENV[k] for k in KEPT}
    assert home != PARENT_ENV["HOME"] and os.path.isabs(home)
    assert snap.env["XDG_CONFIG_HOME"] == os.path.join(home, ".config")
    assert snap.env["XDG_CACHE_HOME"] == os.path.join(home, ".cache")
    # a private temp dir, never under state/ nor the service home
    assert Path(home).parent == Path(tempfile.gettempdir())
    assert Path(home).name.startswith("bughunter-nuclei-")
    assert snap.home_mode == 0o700


def test_private_home_holds_only_the_copied_ignore_file(tmp_path: Path) -> None:
    snap = _isolated(tmp_path, EnvSpy({"nuclei": ""}), PARENT_ENV)
    # nuclei's config dir is $XDG_CONFIG_HOME/nuclei: the ignore file is there, byte for
    # byte, and there is NO config.yaml (goflags then writes its default, merges nothing)
    assert snap.files == {".config/nuclei/.nuclei-ignore": IGNORE}


def test_os_environ_is_the_allowlist_source_by_default(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in PARENT_ENV.items():
        monkeypatch.setenv(key, value)
    tdir = _tdir(tmp_path)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, tdir)
    runner = EnvSpy({"nuclei": ""})
    assert _sweep(tmp_path, runner).ran is True
    env = runner.snaps[0].env
    assert env["PATH"] == PARENT_ENV["PATH"] and env["HOME"] != PARENT_ENV["HOME"]
    for leaked in ("PDCP_API_KEY", "ENABLE_CLOUD_UPLOAD", "NUCLEI_CONFIG_DIR", "HTTP_PROXY",
                   "https_proxy", "NUCLEI_TEMPLATES_DIR", "USER"):
        assert leaked not in env


def test_private_home_is_removed_after_the_run(tmp_path: Path) -> None:
    runner = EnvSpy({"nuclei": SIGNAL})
    snap = _isolated(tmp_path, runner, PARENT_ENV)
    assert not os.path.exists(snap.env["HOME"])


def test_private_home_is_removed_when_the_runner_raises(tmp_path: Path) -> None:
    runner = EnvSpy({"nuclei": ""}, raises=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        _sweep(tmp_path, runner, templates_dir=_tdir(tmp_path), env=PARENT_ENV)
    (snap,) = runner.snaps
    assert not os.path.exists(snap.env["HOME"])


def test_each_run_gets_a_fresh_home(tmp_path: Path) -> None:
    runner = EnvSpy({"nuclei": ""})
    tdir = _tdir(tmp_path)
    _sweep(tmp_path, runner, templates_dir=tdir, env=PARENT_ENV)
    _sweep(tmp_path, runner, templates_dir=tdir, env=PARENT_ENV)
    assert runner.snaps[0].env["HOME"] != runner.snaps[1].env["HOME"]


def test_subprocess_runner_hands_the_whole_env_to_the_child(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[object] = []

    class Proc:
        returncode, stdout, stderr = 0, "", ""

    def fake_run(argv: list[str], **kw: object) -> Proc:
        seen.append(kw.get("env", "MISSING"))
        return Proc()

    monkeypatch.setattr(external.subprocess, "run", fake_run)
    monkeypatch.setattr(SubprocessRunner, "available", lambda self, tool: True)
    SubprocessRunner().run(["nuclei"], env={"PATH": "/bin", "HOME": "/tmp/x"})
    SubprocessRunner().run(["httpx"])
    assert seen == [{"PATH": "/bin", "HOME": "/tmp/x"}, None]


# --- B2: the checkout's .nuclei-ignore is mandatory ------------------------------------------


@pytest.mark.parametrize("case", ["absent", "dir", "symlink"])
def test_unusable_ignore_file_skips_without_launching(tmp_path: Path, case: str) -> None:
    tdir = Path(_tdir(tmp_path))
    ignore = tdir / ".nuclei-ignore"
    ignore.unlink()
    reason = "absent"
    if case == "dir":
        ignore.mkdir()
        reason = "not a regular file"
    elif case == "symlink":
        (tmp_path / "elsewhere").write_bytes(IGNORE)
        ignore.symlink_to(tmp_path / "elsewhere")
        reason = "not a regular file"
    runner = EnvSpy({"nuclei": SIGNAL})
    step = _sweep(tmp_path, runner, templates_dir=str(tdir), env=PARENT_ENV)
    assert (step.ran, step.note) == (False, f"skipped: nuclei ignore file {reason}: {ignore}")
    assert runner.calls == [] and runner.envs == []


def test_unreadable_ignore_file_skips_without_launching(tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    tdir = _tdir(tmp_path)

    def deny(*_a: object, **_k: object) -> None:
        raise PermissionError("EACCES")

    monkeypatch.setattr(external, "open", deny, raising=False)
    runner = EnvSpy({"nuclei": SIGNAL})
    step = _sweep(tmp_path, runner, templates_dir=tdir, env=PARENT_ENV)
    assert step.note == f"skipped: nuclei ignore file unreadable: {tdir}/.nuclei-ignore"
    assert runner.calls == []


# --- the env crosses _GuardedRunner on every launch path, and only for nuclei ----------------


class Recorder:
    """Records the ``env`` keyword of each launch, only when one is passed."""

    def __init__(self) -> None:
        self.envs: list[Mapping[str, str]] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            **kw: Mapping[str, str]) -> CommandResult:
        if "env" in kw:
            self.envs.append(kw["env"])
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


class NoEnvRunner:
    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0) -> CommandResult:
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


def _launch_guard(tmp_path: Path, path: str) -> ScopeGuard:
    if path == "plain":
        return _guard()
    if path == "hourly":
        cap = HourlyCap(tmp_path / "cap.json", limit=1000, clock=lambda: 1_700_000_000.0)
        return _guard(halts=HaltSource(kill=KillSwitch((tmp_path / "KILL",)), hourly=cap))
    return _guard(audit=_journal(tmp_path))


@pytest.mark.parametrize("path", ["plain", "hourly", "journal"])
def test_guarded_runner_forwards_env_on_every_path(tmp_path: Path, path: str) -> None:
    rec = Recorder()
    guarded = _GuardedRunner(rec, _launch_guard(tmp_path, path), 5)
    guarded.run(["nuclei"], env={"HOME": "/tmp/h"})
    guarded.run(["httpx"])
    assert rec.envs == [{"HOME": "/tmp/h"}]


@pytest.mark.parametrize("path", ["plain", "hourly", "journal"])
def test_guarded_runner_without_env_calls_old_runners_unchanged(tmp_path: Path,
                                                                path: str) -> None:
    guarded = _GuardedRunner(NoEnvRunner(), _launch_guard(tmp_path, path), 5)
    assert guarded.run(["httpx"]).returncode == 0


def test_pipeline_isolates_every_tool_and_nuclei_alone_gets_the_ignore_file(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    monkeypatch.setenv("PDCP_API_KEY", "k")
    j = _journal(tmp_path)
    runner = EnvSpy(_outputs())
    _pipeline(tmp_path, runner, _guard(audit=j))
    assert [a[0] for a in runner.calls] == ["subfinder", "httpx", "nuclei"]
    assert None not in runner.envs  # every tool gets its own isolated env
    snaps = runner.snaps
    assert len(snaps) == 3
    assert all("PDCP_API_KEY" not in s.env for s in snaps)
    assert set(snaps[0].files) == set()  # subfinder: no provider file (tests/conftest.py)
    assert set(snaps[1].files) == set()  # httpx
    assert set(snaps[2].files) == {".config/nuclei/.nuclei-ignore"}
    assert runner.cwds == [s.env["HOME"] for s in snaps]
    assert ("start", "nuclei") in _launches(j)  # still journaled as tool "nuclei"
