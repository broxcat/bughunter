"""D.24a — httpx / subfinder / katana / gau run isolated from operator config (PLAN §S4.17).

Every recon tool (nuclei included) is launched through ``external.launch_isolated``: its
WHOLE environment is the allowlist (``PATH``, ``LANG``, ``LC_*``, ``TZ``, ``SSL_CERT_*``) plus
``HOME`` / ``XDG_CONFIG_HOME`` / ``XDG_CACHE_HOME`` in a fresh private 0700 temp dir that is
also its cwd and is removed on every exit path (I86–I88); argv carries the pins of §S4.17.3
right after the binary (I89); ``SubprocessRunner`` never lets a child inherit fd 0 (I90);
``_GuardedRunner`` forwards ``env``/``cwd`` on all three launch paths and the guard / journal
are unchanged (I91); subfinder's optional provider-keys file is validated (12 checks) and
copied, never referenced (I92).

Hermetic: no tool is ever run (FakeRunner / EnvSpy / a simulated ``subprocess.run``), the
environment and paths are injected, no socket is opened.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

from bughunter.memory import Memory
from bughunter.orchestrator.recon_pipeline import _GuardedRunner, run_recon_pipeline
from bughunter.security import ExecutionPolicy, Halt, Scope, ScopeGuard, detect_scope_asset
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    HTTPX_PINS,
    KATANA_PINS,
    NUCLEI_TEMPLATES_ENV,
    SUBFINDER_PINS,
    SUBFINDER_PROVIDERS_ENV,
    SUBFINDER_PROVIDERS_HOME_PATH,
    CommandResult,
    ReconIdentity,
    ReconStep,
    SubprocessRunner,
    load_subfinder_providers,
    resolve_subfinder_providers,
    run_gau,
    run_httpx,
    run_katana,
    run_nuclei,
    run_subfinder,
)
from test_recon_external import FakeRunner
from test_recon_nuclei_offline import (
    IGNORE,
    EnvSpy,
    NoEnvRunner,
    _ctx,
    _guard,
    _journal,
    _launch_guard,
    _launches,
    _tdir,
)

_REPO = Path(__file__).resolve().parents[1]
APEX = "example.com"
HOST = "api.example.com"
URL = f"https://{HOST}/"
FOUR = ("subfinder", "httpx", "katana", "gau")
FIVE = (*FOUR, "nuclei")
# what bughunter itself sets: HOME / XDG_* / TMPDIR all point into the private home
TRIO = {"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TMPDIR"}
HEADERS = ["-H", "User-Agent: bh/1.0", "-H", "X-Program: p"]
ABSENT_PROVIDERS = "/nonexistent-bughunter-canary/subfinder-providers.yaml"

# I86: everything a tool could pick up from its parent; only the allowlist may cross.
ALLOW = {
    "PATH": "/usr/local/bin:/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    "LC_CTYPE": "C.UTF-8", "TZ": "UTC", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
    "SSL_CERT_DIR": "/etc/ssl/certs",
}
CANARY_ENV = {
    **ALLOW,
    "HOME": "/var/lib/bughunter", "XDG_CONFIG_HOME": "/var/lib/bughunter/.config",
    "XDG_CACHE_HOME": "/var/lib/bughunter/.cache", "TMPDIR": "/var/tmp/canary-tmpdir",
    "USER": "bughunter",
    "PDCP_API_KEY": "k", "PDCP_API_SERVER": "https://pdcp.invalid", "PDCP_TEAM_ID": "t",
    "ENABLE_CLOUD_UPLOAD": "true", "SUBFINDER_CONFIG": "/var/lib/bughunter/sf.yaml",
    "SUBFINDER_PROVIDER_CONFIG": "/var/lib/bughunter/prov.yaml", "SHODAN_API_KEY": "s",
    "INTELX_API_KEY": "i", "HTTPX_DB_CONNECTION_STRING": "postgres://x",
    "CAPTCHA_SOLVER_KEY": "c", "AUTH_CREDENTIALS": "a", "HTTP_PROXY": "http://127.0.0.9:1",
    "https_proxy": "http://127.0.0.8:1", "ALL_PROXY": "socks5://127.0.0.7:1", "NO_PROXY": "*",
    "DEBUG": "true", "NUCLEI_CONFIG_DIR": "/var/lib/bughunter/nuclei",
    "BUGHUNTER_STATE_DIR": "/var/lib/bughunter/state",
    SUBFINDER_PROVIDERS_ENV: ABSENT_PROVIDERS,
}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a recon isolation test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield


# --- rig ---------------------------------------------------------------------------------------


class IsoSpy(EnvSpy):
    """EnvSpy that also records, AT launch, argv, stdin, every entry of the private HOME
    (dirs included) and the mode of each entry."""

    def __init__(self, outputs: dict[str, str] | None = None,
                 raises: BaseException | None = None) -> None:
        super().__init__(outputs if outputs is not None else {t: "" for t in FIVE}, raises)
        self.stdins: list[str | None] = []
        self.entries: list[dict[str, int]] = []

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        self.stdins.append(stdin)
        if env is not None:
            home = Path(env["HOME"])
            self.entries.append({p.relative_to(home).as_posix(): stat.S_IMODE(p.lstat().st_mode)
                                 for p in home.rglob("*")})
        return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)


def _call(tool: str, runner: Any, tmp_path: Path, *, env: Mapping[str, str] | None,
          **kw: Any) -> ReconStep:
    guard = _guard()
    ctx = _ctx(tmp_path)
    ident = ReconIdentity.from_guard(guard)
    if tool == "subfinder":
        return run_subfinder(runner, guard, ctx, APEX, env=env, **kw)
    if tool == "httpx":
        return run_httpx(runner, guard, ctx, kw.pop("hosts", [HOST]), ident, env=env, **kw)
    if tool == "katana":
        return run_katana(runner, guard, ctx, URL, ident, env=env, **kw)
    if tool == "gau":
        return run_gau(runner, guard, ctx, APEX, env=env, **kw)
    tdir = kw.pop("templates_dir", None) or str(tmp_path / "templates")
    if not os.path.isdir(tdir):
        tdir = _tdir(tmp_path)
    return run_nuclei(runner, guard, ctx, kw.pop("urls", [URL]), ident, templates_dir=tdir,
                      env=env, **kw)


def _home_spy(monkeypatch: pytest.MonkeyPatch,
              plant: Callable[[str], None] | None = None) -> list[str]:
    """Wrap ``external.isolated_home``: record every private HOME created (optionally plant
    something in it first)."""
    created: list[str] = []
    real = external.isolated_home

    def spy(tool: str) -> tempfile.TemporaryDirectory[str]:
        td = real(tool)
        created.append(td.name)
        if plant is not None:
            plant(td.name)
        return td

    monkeypatch.setattr(external, "isolated_home", spy)
    return created


def _providers(tmp_path: Path, data: bytes, mode: int = 0o600, name: str = "prov.yaml") -> str:
    p = tmp_path / name
    p.write_bytes(data)
    p.chmod(mode)
    return str(p)


VALID = b"# keys\nshodan:\n  - k1\n  - k2\nchaos: []\nfofa:\nintelx:\n  - 2.intelx.io:abc\n"
# PLAN §S4.17.4 rule 13, the exact example
VALID_RENDERED = (b'"chaos": []\n"fofa": []\n"intelx":\n  - "2.intelx.io:abc"\n'
                  b'"shodan":\n  - "k1"\n  - "k2"\n')


# --- I86: the environment ----------------------------------------------------------------------


@pytest.mark.parametrize("tool", FIVE)
def test_env_is_exactly_the_allowlist_plus_private_home(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    assert _call(tool, runner, tmp_path, env=CANARY_ENV).ran is True
    (env,) = runner.envs
    assert env is not None
    home = env["HOME"]
    assert set(env) == set(ALLOW) | TRIO
    assert {k: env[k] for k in ALLOW} == ALLOW
    assert home != CANARY_ENV["HOME"] and os.path.isabs(home)
    assert env["XDG_CONFIG_HOME"] == os.path.join(home, ".config")
    assert env["XDG_CACHE_HOME"] == os.path.join(home, ".cache")
    assert env["TMPDIR"] == home  # never the source's TMPDIR


@pytest.mark.parametrize("tool", FIVE)
def test_os_environ_is_the_default_source(tmp_path: Path, tool: str,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in CANARY_ENV.items():
        if key != "PATH":
            monkeypatch.setenv(key, value)
    if tool == "nuclei":
        monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    runner = IsoSpy()
    assert _call(tool, runner, tmp_path, env=None).ran is True
    (env,) = runner.envs
    assert env is not None
    expected = {k: v for k, v in os.environ.items()
                if k in external.TOOL_ENV_ALLOW or k.startswith("LC_")}
    assert {k: v for k, v in env.items() if k not in TRIO} == expected
    assert env["HOME"] != os.environ["HOME"] and env["TMPDIR"] == env["HOME"]
    for leaked in set(CANARY_ENV) - set(ALLOW) - TRIO:
        assert leaked not in env


# --- I87: the private HOME ---------------------------------------------------------------------


@pytest.mark.parametrize("tool", FIVE)
def test_private_home_location_mode_prefix(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    (snap,) = runner.snaps
    home = Path(snap.env["HOME"])
    assert home.is_absolute()
    assert home.parent == Path(tempfile.gettempdir())
    assert home.name.startswith(f"bughunter-{tool}-")
    assert snap.home_mode == 0o700
    assert not str(home).startswith(str(Path.cwd()) + os.sep)
    assert not str(home).startswith(str(tmp_path))  # never under state/ (tmp_path/raw, …)


@pytest.mark.parametrize("tool", FOUR)
def test_each_launch_gets_a_fresh_home(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    homes = [s.env["HOME"] for s in runner.snaps]
    assert len(homes) == 2 and homes[0] != homes[1]


@pytest.mark.parametrize("tool", FIVE)
def test_home_removed_after_success(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    assert _call(tool, runner, tmp_path, env=CANARY_ENV).ran is True
    (snap,) = runner.snaps
    assert not os.path.exists(snap.env["HOME"])


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), Halt("KILL_SWITCH", "test")],
                         ids=["KeyboardInterrupt", "Halt"])
@pytest.mark.parametrize("tool", FIVE)
def test_home_removed_when_runner_raises(tmp_path: Path, tool: str,
                                         exc: BaseException) -> None:
    runner = IsoSpy(raises=exc)
    with pytest.raises(type(exc)) as info:
        _call(tool, runner, tmp_path, env=CANARY_ENV)
    assert info.value is exc  # propagated unchanged
    (snap,) = runner.snaps
    assert not os.path.exists(snap.env["HOME"])


def test_home_removed_after_guard_refusal_126(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    created = _home_spy(monkeypatch)
    j = _journal(tmp_path)
    runner = IsoSpy()
    guard = ScopeGuard([detect_scope_asset(APEX)],
                       ExecutionPolicy(required_user_agent="bh/1.0",
                                       forbidden_categories=["ACTIVE_SCANNING"]),
                       audit=j)
    report = run_recon_pipeline(scope=Scope(assets=[detect_scope_asset(APEX)],
                                            exclusions=[]),
                                guard=guard, ctx=_ctx(tmp_path),
                                memory=Memory(tmp_path / "state"), runner=runner,
                                light_nuclei=True, crawl=True)
    assert runner.calls == []  # the guard refused every launch (returncode 126)
    # S6-2: phase0 heads the steps; a DOMAIN feeds httpx only (hyp. 395); nmap (no IP)
    # never launches, so it gets no HOME.
    assert [s.tool for s in report.steps] == ["phase0", "httpx", "nmap", "katana", "nuclei"]
    assert [Path(h).name.split("-")[1] for h in created] == ["httpx", "katana", "nuclei"]
    assert all(not os.path.exists(h) for h in created)
    assert {phase for phase, _tool in _launches(j)} == {"refused"}


@pytest.mark.parametrize("tool", FIVE)
def test_home_creation_failure_skips_without_launch(tmp_path: Path, tool: str,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_tool: str) -> tempfile.TemporaryDirectory[str]:
        raise PermissionError("EACCES")

    monkeypatch.setattr(external, "isolated_home", boom)
    runner = IsoSpy()
    step = _call(tool, runner, tmp_path, env=CANARY_ENV)
    assert (step.ran, step.note) == (False, f"skipped: {tool} private home unavailable")
    assert runner.calls == [] and runner.envs == []


@pytest.mark.parametrize("case", ["os.open raises", "file pre-exists"])
def test_file_write_failure_skips_without_launch(tmp_path: Path, case: str,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    prov = _providers(tmp_path, VALID)
    if case == "os.open raises":
        created = _home_spy(monkeypatch)
        real_open = os.open

        def deny_create(path: Any, flags: int, *a: Any, **k: Any) -> int:
            if flags & os.O_CREAT:
                raise PermissionError("EACCES")
            return real_open(path, flags, *a, **k)

        monkeypatch.setattr(external.os, "open", deny_create)
    else:  # O_EXCL: never written through something already there
        def plant(home: str) -> None:
            target = Path(home, SUBFINDER_PROVIDERS_HOME_PATH)
            target.parent.mkdir(parents=True)
            target.write_bytes(b"planted")

        created = _home_spy(monkeypatch, plant)
    runner = IsoSpy()
    step = _call("subfinder", runner, tmp_path, env=CANARY_ENV, providers=prov)
    assert (step.ran, step.note) == (False, "skipped: subfinder private home unavailable")
    assert runner.calls == []
    assert len(created) == 1 and not os.path.exists(created[0])


# --- I88: content at launch and cwd ------------------------------------------------------------


@pytest.mark.parametrize("tool", ["httpx", "katana", "gau"])
def test_home_is_empty_at_launch(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    assert runner.entries == [{}]


@pytest.mark.parametrize("tool", FIVE)
def test_cwd_is_the_private_home(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    (snap,) = runner.snaps
    assert runner.cwds == [snap.env["HOME"]]


# --- I89: argv ---------------------------------------------------------------------------------


def _expected_argv(tool: str) -> list[str]:
    return {
        # S6-2.1(1)(2): subfinder passive -all -recursive -oJ; httpx -nfs (R2) + passive
        # fingerprint flags + S10-C1.2 passive signal flags.
        "subfinder": ["subfinder", "-duc", "-all", "-recursive", "-oJ", "-silent", "-d", APEX],
        "httpx": ["httpx", "-duc", "-json", "-silent", "-rl", "7", "-nfs",
                  "-cdn", "-title", "-cl", "-td", "-irh", "-ct", "-cname", *HEADERS,
                  "-H", "Accept: */*"],  # HL1 (PLAN §HL1.6): httpx ONLY, last
        # S10-PD.3: -jc -fx -j -or -ob after -silent; -jsl absent by default.
        "katana": ["katana", "-duc", "-fs", "fqdn", "-dr", "-silent", "-jc", "-fx", "-j", "-or",
                   "-ob", "-u", URL, "-depth", "2", "-rate-limit", "7", *HEADERS,
                   "-H", "Accept: */*"],  # BH52 (PLAN §BH52.6): katana too, last
        "gau": ["gau", "--subs", APEX],
    }[tool]


@pytest.mark.parametrize("tool", FOUR)
def test_argv_is_exactly_pinned(tmp_path: Path, tool: str) -> None:
    assert SUBFINDER_PINS == ("-duc",)
    assert HTTPX_PINS == ("-duc",)
    assert KATANA_PINS == ("-duc", "-fs", "fqdn", "-dr")
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    assert runner.calls == [_expected_argv(tool)]


# S6-2.1(2) puts "-all" on the subfinder argv (passive sources only, F3): dropped from this list.
NEVER = {
    "subfinder": "-dL -list -config -pc -provider-config -proxy -r -rL -rlist -nW -active -o "
                 "-oD -s -sources -up -update",
    "httpx": "-u -target -l -list -rr -request -config -proxy -http-proxy -fr -follow-redirects "
             "-tls-probe -csp-probe -hae -http-api-endpoint -o -sr -srd -pd -dashboard -up "
             "-update",
    "katana": "-list -config -resume -proxy -ns -no-scope -cs -crawl-scope -hl -headless -cwu "
              "-chrome-ws-url -o -sr -srd -up -update -xhr -aff -automatic-form-fill",
    "gau": "--config --proxy -o --providers",
}


@pytest.mark.parametrize("tool", FOUR)
def test_argv_never_carries_forbidden_flags(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    (argv,) = runner.calls
    assert not set(NEVER[tool].split()) & set(argv)
    target = {"subfinder": APEX, "httpx": HOST, "katana": URL, "gau": APEX}[tool]
    if tool == "httpx":
        assert target not in argv and runner.stdins == [HOST]  # hosts on stdin only
    else:
        assert argv.count(target) == 1 and runner.stdins == [None]
    if tool == "subfinder":
        assert argv.count("-d") == 1 and argv[argv.index("-d") + 1] == APEX
    if tool == "katana":
        assert argv.count("-u") == 1 and argv[argv.index("-u") + 1] == URL
    if tool == "gau":
        assert argv[-1] == APEX


def test_katana_jsluice_flag_is_opt_in(tmp_path: Path) -> None:
    """S10-PD.3 (I331): ``jsluice=True`` adds ``-jsl`` once, right after ``-ob``; nothing else
    moves, and the forbidden list still holds."""
    runner = IsoSpy()
    _call("katana", runner, tmp_path, env=CANARY_ENV, jsluice=True)
    (argv,) = runner.calls
    default = _expected_argv("katana")
    cut = default.index("-ob") + 1
    assert argv == [*default[:cut], "-jsl", *default[cut:]]
    assert not set(NEVER["katana"].split()) & set(argv)


@pytest.mark.parametrize("tool", FOUR)
def test_argv_identical_across_calls(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy()
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    _call(tool, runner, tmp_path, env=CANARY_ENV)
    assert len(runner.calls) == 2 and runner.calls[0] == runner.calls[1]
    for arg in runner.calls[0]:  # no temp path on argv
        assert tempfile.gettempdir() not in arg


# --- R4: gate order ----------------------------------------------------------------------------


@pytest.mark.parametrize("tool", ["httpx", "nuclei"])
def test_empty_httpx_input_creates_no_home(tmp_path: Path, tool: str,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    created = _home_spy(monkeypatch)
    runner = IsoSpy()
    if tool == "httpx":
        step = _call(tool, runner, tmp_path, env=CANARY_ENV, hosts=[])
        note = "no in-scope hosts to probe"
    else:
        step = _call(tool, runner, tmp_path, env=CANARY_ENV, urls=[])
        note = "no in-scope URLs to sweep"
    assert (step.ran, step.note) == (True, note)
    assert created == [] and runner.calls == []


@pytest.mark.parametrize("tool", FIVE)
def test_not_installed_creates_no_home(tmp_path: Path, tool: str,
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    created = _home_spy(monkeypatch)
    runner = FakeRunner({}, present=set())
    # (1) before (2): an unusable subfinder provider file is not even looked at
    bad = _providers(tmp_path, VALID, mode=0o666)
    step = _call(tool, runner, tmp_path, env={**CANARY_ENV, SUBFINDER_PROVIDERS_ENV: bad})
    assert (step.ran, step.note) == (False, f"skipped: {tool} not installed")
    assert created == [] and runner.calls == []


# --- I90: SubprocessRunner ---------------------------------------------------------------------


def test_subprocess_runner_never_inherits_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[list[str], dict[str, object]]] = []

    class Proc:
        returncode, stdout, stderr = 0, "out", ""

    def fake_run(argv: list[str], **kw: object) -> Proc:
        seen.append((argv, kw))
        return Proc()

    monkeypatch.setattr(external.subprocess, "run", fake_run)
    monkeypatch.setattr(SubprocessRunner, "available", lambda self, tool: tool != "absent")
    env = {"PATH": "/bin", "HOME": "/tmp/h"}
    r1 = SubprocessRunner().run(["katana", "-u", URL], env=env, cwd="/tmp/h")
    r2 = SubprocessRunner().run(["httpx"], stdin="a\nb", env=env, cwd="/tmp/h")
    SubprocessRunner().run(["httpx"])
    assert (r1.present, r1.stdout, r2.returncode) == (True, "out", 0)
    (a1, k1), (a2, k2), (_a3, k3) = seen
    assert a1 == ["katana", "-u", URL] and a2 == ["httpx"]
    assert k1["stdin"] is subprocess.DEVNULL and "input" not in k1
    assert k2["input"] == "a\nb" and "stdin" not in k2
    assert k3["stdin"] is subprocess.DEVNULL and "input" not in k3
    for kw in (k1, k2):
        assert kw["cwd"] == "/tmp/h"
        assert type(kw["env"]) is dict and kw["env"] == env and kw["env"] is not env
    assert k3["env"] is None and k3["cwd"] is None
    res = SubprocessRunner().run(["absent"])
    assert res.present is False and len(seen) == 3


# --- I91: _GuardedRunner and the pipeline ------------------------------------------------------


class KwRecorder:
    """Records exactly which optional keywords each launch received."""

    def __init__(self) -> None:
        self.kws: list[dict[str, object]] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            **kw: object) -> CommandResult:
        self.kws.append(dict(kw))
        return CommandResult(present=True, returncode=0, stdout="", stderr="")


@pytest.mark.parametrize("path", ["plain", "hourly", "journal"])
def test_guarded_runner_forwards_cwd_on_every_path(tmp_path: Path, path: str) -> None:
    rec = KwRecorder()
    guarded = _GuardedRunner(rec, _launch_guard(tmp_path, path), 5)
    guarded.run(["katana"], env={"HOME": "/tmp/h"}, cwd="/tmp/h")
    guarded.run(["gau"], cwd="/tmp/c")
    guarded.run(["subfinder"], env={"HOME": "/tmp/e"})
    guarded.run(["httpx"])
    assert rec.kws == [{"env": {"HOME": "/tmp/h"}, "cwd": "/tmp/h"}, {"cwd": "/tmp/c"},
                       {"env": {"HOME": "/tmp/e"}}, {}]


class EnvOnlyRunner(NoEnvRunner):
    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None) -> CommandResult:
        return CommandResult(present=True, returncode=0, stdout=str(env), stderr="")


@pytest.mark.parametrize("path", ["plain", "hourly", "journal"])
def test_guarded_runner_without_env_or_cwd_calls_old_runners_unchanged(tmp_path: Path,
                                                                       path: str) -> None:
    guard = _launch_guard(tmp_path, path)
    assert _GuardedRunner(NoEnvRunner(), guard, 5).run(["httpx"]).returncode == 0
    res = _GuardedRunner(EnvOnlyRunner(), guard, 5).run(["nuclei"], env={"HOME": "/h"})
    assert res.stdout == str({"HOME": "/h"})


def test_pipeline_journal_names_each_tool(tmp_path: Path,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(tmp_path))
    monkeypatch.setenv("PDCP_API_KEY", "k")
    j = _journal(tmp_path)
    guard = _guard(audit=j)
    events: list[str] = []
    real_check = guard.check_launch

    def check(category: Any) -> Any:
        events.append("check")
        return real_check(category)

    monkeypatch.setattr(guard, "check_launch", check)

    class Ordered(IsoSpy):
        def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
            events.append(argv[0])
            return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)

    runner = Ordered({"subfinder": f"{HOST}\n",
                      "httpx": f'{{"url":"{URL}","status_code":200}}\n',
                      "katana": "", "gau": "", "nuclei": ""})
    run_recon_pipeline(scope=Scope(assets=[detect_scope_asset("*.example.com")],
                                   exclusions=[]),
                       guard=guard, ctx=_ctx(tmp_path), memory=Memory(tmp_path / "state"),
                       runner=runner, light_nuclei=True, crawl=True)
    tools = ["subfinder", "httpx", "katana", "gau", "nuclei"]
    assert [a[0] for a in runner.calls] == tools
    assert events == [x for t in tools for x in ("check", t)]  # check_launch before each
    assert _launches(j) == [(phase, t) for t in tools for phase in ("start", "done")]
    assert None not in runner.envs and len(runner.snaps) == 5
    assert runner.cwds == [s.env["HOME"] for s in runner.snaps]
    assert all("PDCP_API_KEY" not in s.env for s in runner.snaps)
    assert all(not os.path.exists(s.env["HOME"]) for s in runner.snaps)


# --- I92: the subfinder provider-keys file -----------------------------------------------------


def test_providers_resolution_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert SUBFINDER_PROVIDERS_ENV == "BUGHUNTER_SUBFINDER_PROVIDERS"
    source = (_REPO / "src/bughunter/tools/recon/external.py").read_text(encoding="utf-8")
    assert 'DEFAULT_SUBFINDER_PROVIDERS = "/etc/bughunter/subfinder-providers.yaml"' in source
    default = external.DEFAULT_SUBFINDER_PROVIDERS  # patched by tests/conftest.py
    assert resolve_subfinder_providers("/a", {SUBFINDER_PROVIDERS_ENV: "/b"}) == "/a"
    assert resolve_subfinder_providers(None, {SUBFINDER_PROVIDERS_ENV: "/b"}) == "/b"
    assert resolve_subfinder_providers(None, {SUBFINDER_PROVIDERS_ENV: ""}) == default
    assert resolve_subfinder_providers(None, {}) == default
    assert resolve_subfinder_providers() == default
    monkeypatch.setenv(SUBFINDER_PROVIDERS_ENV, "/c")
    assert resolve_subfinder_providers() == "/c"
    monkeypatch.setattr(external, "DEFAULT_SUBFINDER_PROVIDERS", "/read/at/call/time")
    assert resolve_subfinder_providers(None, {}) == "/read/at/call/time"
    # end to end: argument > variable of the injected env > default
    arg = _providers(tmp_path, b"shodan: [from-arg]\n", name="arg.yaml")
    var = _providers(tmp_path, b"shodan: [from-env]\n", name="var.yaml")
    dflt = _providers(tmp_path, b"shodan: [from-default]\n", name="default.yaml")
    monkeypatch.setattr(external, "DEFAULT_SUBFINDER_PROVIDERS", dflt)
    copied: list[bytes] = []
    for kw, env in (({"providers": arg}, {SUBFINDER_PROVIDERS_ENV: var}),
                    ({}, {SUBFINDER_PROVIDERS_ENV: var}),
                    ({}, {SUBFINDER_PROVIDERS_ENV: ""}),
                    ({}, {})):
        runner = IsoSpy()
        assert _call("subfinder", runner, tmp_path, env=env, **kw).ran is True
        copied.append(runner.snaps[0].files[SUBFINDER_PROVIDERS_HOME_PATH])
    assert copied == [b'"shodan":\n  - "from-arg"\n', b'"shodan":\n  - "from-env"\n',
                      b'"shodan":\n  - "from-default"\n', b'"shodan":\n  - "from-default"\n']


@pytest.mark.parametrize("how", ["argument", "env", "default"])
def test_providers_absent_runs_without_file(tmp_path: Path, how: str) -> None:
    absent = str(tmp_path / "absent.yaml")
    assert load_subfinder_providers(absent) == (None, None)
    kw: dict[str, Any] = {"providers": absent} if how == "argument" else {}
    env = {SUBFINDER_PROVIDERS_ENV: absent} if how == "env" else {}
    runner = IsoSpy({"subfinder": f"{HOST}\n"})
    step = _call("subfinder", runner, tmp_path, env=env, **kw)
    assert (step.ran, step.note) == (True, "1 in-scope subdomain(s), 0 dropped out of scope")
    assert runner.entries == [{}]


@pytest.mark.parametrize("owner", ["self", "root"])
def test_providers_valid_rendered_canonically(tmp_path: Path, owner: str,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    prov = _providers(tmp_path, VALID, mode=0o640 if owner == "root" else 0o600)
    if owner == "root":  # root:bughunter 0640 read by a non-root service user
        real_lstat = os.lstat
        fake_euid = os.geteuid() + 1000

        def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
            st = real_lstat(path, *a, **k)
            if os.fspath(path) != prov:
                return st
            fields = list(st)
            fields[4] = 0
            return os.stat_result(fields)

        monkeypatch.setattr(external.os, "lstat", lstat)
        monkeypatch.setattr(external.os, "geteuid", lambda: fake_euid)
    assert load_subfinder_providers(prov) == (VALID_RENDERED, None)
    runner = IsoSpy()
    step = _call("subfinder", runner, tmp_path, env={}, providers=prov)
    assert step.ran is True
    # bughunter's own rendering (PLAN §S4.17.4 rule 13), never the operator's bytes
    assert runner.snaps[0].files == {SUBFINDER_PROVIDERS_HOME_PATH: VALID_RENDERED}
    assert VALID_RENDERED != VALID
    (modes,) = runner.entries
    assert set(modes) == {".config", ".config/subfinder", SUBFINDER_PROVIDERS_HOME_PATH}
    assert modes[".config/subfinder"] == 0o700 and modes[SUBFINDER_PROVIDERS_HOME_PATH] == 0o600
    assert all(not mode & 0o022 for mode in modes.values())
    assert "-pc" not in runner.calls[0] and prov not in runner.calls[0]


def _problem_case(case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    """Build the bad provider file of ``case``; return (path, expected problem)."""
    def patch_lstat(path: str, change: Callable[[os.stat_result], os.stat_result]) -> None:
        real_lstat = os.lstat

        def lstat(p: Any, *a: Any, **k: Any) -> os.stat_result:
            st = real_lstat(p, *a, **k)
            return change(st) if os.fspath(p) == path else st

        monkeypatch.setattr(external.os, "lstat", lstat)

    def with_field(index: int, value: int) -> Callable[[os.stat_result], os.stat_result]:
        def change(st: os.stat_result) -> os.stat_result:
            fields = list(st)
            fields[index] = value
            return os.stat_result(fields)
        return change

    good = _providers(tmp_path, VALID, name="good.yaml")
    if case == "relative":
        return "providers.yaml", "not an absolute path"
    if case == "empty":
        return "", "not an absolute path"
    if case == "dotdot":
        (tmp_path / "sub").mkdir()
        return f"{tmp_path}/sub/../good.yaml", "not a normalised path"
    if case == "double-slash":
        return f"/{good}", "not a normalised path"
    if case == "root":
        return "/", "not a normalised path"
    if case == "lstat-denied":
        real_lstat = os.lstat

        def deny(p: Any, *a: Any, **k: Any) -> os.stat_result:
            if os.fspath(p) == good:
                raise PermissionError("EACCES")
            return real_lstat(p, *a, **k)

        monkeypatch.setattr(external.os, "lstat", deny)
        return good, "unreadable"
    if case == "symlink":
        link = tmp_path / "link.yaml"
        link.symlink_to(good)
        return str(link), "a symlink"
    if case == "directory":
        d = tmp_path / "dir.yaml"
        d.mkdir(mode=0o755)
        d.chmod(0o755)
        return str(d), "not a regular file"
    if case == "mode-664":
        return _providers(tmp_path, VALID, mode=0o664, name="g.yaml"), "group/other writable"
    if case == "mode-602":
        return _providers(tmp_path, VALID, mode=0o602, name="o.yaml"), "group/other writable"
    if case == "lstat-says-dir":  # the path check alone (the opened file is regular)
        patch_lstat(good, with_field(0, stat.S_IFDIR | 0o755))
        return good, "not a regular file"
    if case == "lstat-says-writable":  # the path check alone (the opened file is 0600)
        patch_lstat(good, with_field(0, stat.S_IFREG | 0o664))
        return good, "group/other writable"
    if case == "read-raises":
        target = os.lstat(good)
        real_read = os.read

        def failing_read(fd: int, n: int) -> bytes:
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
                raise OSError(5, "EIO")
            return real_read(fd, n)

        monkeypatch.setattr(external.os, "read", failing_read)
        return good, "unreadable"
    if case == "foreign-owner":
        foreign = 4242 if os.geteuid() != 4242 else 4243
        patch_lstat(good, with_field(4, foreign))
        return good, "foreign owner"
    if case == "too-large":
        return _providers(tmp_path, b"#" * 65537, name="big.yaml"), "too large"
    if case == "too-large-stat":  # stat says too large, the bytes would fit
        patch_lstat(good, with_field(6, 65537))
        return good, "too large"
    if case == "open-raises":
        real_open = os.open

        def deny_open(p: Any, flags: int, *a: Any, **k: Any) -> int:
            if os.fspath(p) == good:
                raise PermissionError("EACCES")
            return real_open(p, flags, *a, **k)

        monkeypatch.setattr(external.os, "open", deny_open)
        return good, "unreadable"
    contents = {
        "dollar": (b"shodan:\n  - $X\n", "env substitution refused"),
        "dollar-comment": (b"# $HOME\nshodan: [k]\n", "env substitution refused"),
        "yaml-list": (b"- shodan\n- k\n", "malformed"),
        "int-key": (b"1: [k]\n", "malformed"),
        "scalar-value": (b"shodan: k\n", "malformed"),
        "bad-utf8": (b"shodan: [\xff]\n", "malformed"),
        "yaml-error": (b"shodan: [k\n", "malformed"),
        "too-large-read": (b"#" * 65537, "too large"),
    }
    if case in contents:
        data, problem = contents[case]
        path = _providers(tmp_path, data, name=f"{case}.yaml")
        if case == "too-large-read":  # (l)stat say it fits, more than 64 KiB is read
            patch_lstat(path, with_field(6, 10))
            _patch_fstat(monkeypatch, path, lambda st: os.stat_result(
                [*list(st)[:6], 10, *list(st)[7:]]))
        return path, problem
    source, entry = HOST_KEY_CASES[case]
    data = _entry_yaml(source, entry)
    doc = yaml.safe_load(data)
    assert doc == {source: [entry]}  # the YAML carries exactly the entry under test
    problem = "malformed" if case in REFUSED_AT_RULE_11 else f"{source} key refused"
    return _providers(tmp_path, data, name="host-key.yaml"), problem


def _entry_yaml(source: str, entry: str) -> bytes:
    """A provider file holding ``entry`` under ``source``; an entry with a newline is written
    as a YAML block scalar (``|`` keeps the final newline, ``|-`` strips it)."""
    if "\n" not in entry:
        return f"{source}:\n  - {json.dumps(entry)}\n".encode()
    style, body = ("|", entry[:-1]) if entry.endswith("\n") else ("|-", entry)
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    return f"{source}:\n  - {style}\n{lines}".encode()


def _patch_fstat(monkeypatch: pytest.MonkeyPatch, path: str,
                 change: Callable[[os.stat_result], os.stat_result]) -> None:
    """``os.fstat`` reports ``change(st)`` for the descriptor of ``path``'s inode."""
    target = os.lstat(path)
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        same = (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino)
        return change(st) if same else st

    monkeypatch.setattr(external.os, "fstat", fstat)


RHL = "https://reconapi.redhuntlabs.com"
# Rule 11 runs first: an entry with a newline (block scalar / _ENTRY) or whitespace (_ENTRY)
# is `malformed` before rule 12 sees it; rule 12 alone is tested on them below.
REFUSED_AT_RULE_11 = frozenset({
    "intelx-newline-host", "intelx-newline-key", "intelx-space-key", "rhl-newline-key",
    "rhl-newline-base", "rhl-space-key", "zoom-newline-key", "zoom-space-key",
})
# rule 12: (source, entry) refused with "<source> key refused"
HOST_KEY_CASES = {
    "intelx-evil": ("intelx", "evil.com:k"),
    "intelx-path": ("intelx", "evil.com/x.intelx.io:k"),
    "intelx-upper": ("intelx", "INTELX.IO:k"),
    "intelx-newline-host": ("intelx", "2.intelx.io\n:k"),
    "intelx-newline-key": ("intelx", "2.intelx.io:k\n"),
    "intelx-colons": ("intelx", "a:b:c"),
    "intelx-suffix": ("intelx", "intelx.io.evil.com:k"),
    "intelx-three-parts": ("intelx", "2.intelx.io:k:x"),
    "intelx-no-key": ("intelx", "2.intelx.io"),
    "intelx-empty-key": ("intelx", "2.intelx.io:"),
    "intelx-space-key": ("intelx", "2.intelx.io:k k"),
    "rhl-evil": ("redhuntlabs", "https://evil/x:k"),
    "rhl-canary": ("redhuntlabs", "https://canary-rhl.invalid/x:k"),
    "rhl-bare-host": ("redhuntlabs", "evil.com:k"),
    "rhl-http": ("redhuntlabs", "http://reconapi.redhuntlabs.com/x:k"),
    "rhl-upper-scheme": ("redhuntlabs", "HTTPS://reconapi.redhuntlabs.com/x:k"),
    "rhl-upper-host": ("redhuntlabs", "https://RECONAPI.redhuntlabs.com/x:k"),
    "rhl-suffix": ("redhuntlabs", "https://reconapi.redhuntlabs.com.evil.com/x:k"),
    "rhl-port": ("redhuntlabs", "https://reconapi.redhuntlabs.com:443/x:k"),
    "rhl-query": ("redhuntlabs", "https://reconapi.redhuntlabs.com/x?q:k"),
    "rhl-newline-key": ("redhuntlabs", "https://reconapi.redhuntlabs.com/x:k\n"),
    "rhl-newline-base": ("redhuntlabs", "https://reconapi.redhuntlabs.com/x\n:k"),
    "rhl-no-slash": ("redhuntlabs", "https://reconapi.redhuntlabs.com:k"),
    "rhl-userinfo": ("redhuntlabs", "https://reconapi.redhuntlabs.com@evil.com/x:k"),
    "rhl-four-parts": ("redhuntlabs", "https://reconapi.redhuntlabs.com/x:k:extra"),
    "rhl-space-key": ("redhuntlabs", "https://reconapi.redhuntlabs.com/x:k k"),
    "zoom-evil": ("zoomeyeapi", "evil.com:k"),
    "zoom-upper": ("zoomeyeapi", "ZOOMEYE.AI:k"),
    "zoom-api": ("zoomeyeapi", "api.zoomeye.ai:k"),
    "zoom-suffix": ("zoomeyeapi", "zoomeye.ai.evil.com:k"),
    "zoom-newline-key": ("zoomeyeapi", "zoomeye.ai:k\n"),
    "zoom-three-parts": ("zoomeyeapi", "zoomeye.ai:a:b"),
    "zoom-space-key": ("zoomeyeapi", "zoomeye.ai:k\tk"),
}


PROBLEM_CASES = [
    "relative", "empty", "dotdot", "double-slash", "root", "lstat-denied", "symlink",
    "directory", "mode-664", "mode-602", "foreign-owner", "too-large", "too-large-stat",
    "too-large-read", "open-raises", "lstat-says-dir", "lstat-says-writable", "read-raises",
    "dollar", "dollar-comment", "yaml-list", "int-key",
    "scalar-value", "bad-utf8", "yaml-error", *HOST_KEY_CASES,
]


# An EMPTY variable means unset (the default applies): "empty" is tested as an argument only.
PROBLEM_PARAMS = [(case, via) for case in PROBLEM_CASES for via in ("argument", "env")
                  if (case, via) != ("empty", "env")]


@pytest.mark.parametrize(("case", "via"), PROBLEM_PARAMS)
def test_providers_problem_skips_without_launch(tmp_path: Path, case: str, via: str,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    path, problem = _problem_case(case, tmp_path, monkeypatch)
    assert load_subfinder_providers(path) == (None, problem)
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"subfinder": f"{HOST}\n"})
    if via == "argument":
        step = _call("subfinder", runner, tmp_path, env={}, providers=path)
    else:
        step = _call("subfinder", runner, tmp_path, env={SUBFINDER_PROVIDERS_ENV: path})
    assert (step.ran, step.note) == (
        False, f"skipped: subfinder provider config {problem}: {path}")
    assert runner.calls == [] and created == [] and step.hosts == []


@pytest.mark.parametrize("case", ["fifo", "mode-666", "other-inode", "too-large",
                                  "fstat-foreign-owner", "fstat-too-large"])
def test_providers_fd_rechecks(tmp_path: Path, case: str,
                               monkeypatch: pytest.MonkeyPatch) -> None:
    """``os.lstat`` says "regular, 0o640, ours, small" while the object actually opened is
    something else: the checks are re-done on the descriptor (a FIFO never blocks)."""
    target = tmp_path / "prov.yaml"
    if case == "fifo":
        os.mkfifo(target, 0o600)
    else:
        target.write_bytes(b"#" * 65537 if case == "too-large" else VALID)
        target.chmod(0o666 if case == "mode-666" else 0o600)
    path = str(target)
    real = os.lstat(path)
    expected = {"fifo": "not a regular file", "mode-666": "group/other writable",
                "other-inode": "changed while reading", "too-large": "too large",
                "fstat-foreign-owner": "foreign owner", "fstat-too-large": "too large"}[case]
    ino = real.st_ino + 1 if case == "other-inode" else real.st_ino
    fake = os.stat_result((stat.S_IFREG | 0o640, ino, real.st_dev, 1, os.geteuid(),
                           real.st_gid, 100, 0, 0, 0))
    real_lstat = os.lstat

    def lstat(p: Any, *a: Any, **k: Any) -> os.stat_result:
        return fake if os.fspath(p) == path else real_lstat(p, *a, **k)

    monkeypatch.setattr(external.os, "lstat", lstat)
    foreign = 4242 if os.geteuid() != 4242 else 4243
    if case == "fstat-foreign-owner":
        _patch_fstat(monkeypatch, path, lambda st: os.stat_result(
            [*list(st)[:4], foreign, *list(st)[5:]]))
    if case == "fstat-too-large":
        _patch_fstat(monkeypatch, path, lambda st: os.stat_result(
            [*list(st)[:6], 65537, *list(st)[7:]]))
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"subfinder": f"{HOST}\n"})
    out: dict[str, Any] = {}

    def work() -> None:
        out["load"] = load_subfinder_providers(path)
        out["step"] = _call("subfinder", runner, tmp_path, env={}, providers=path)

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "reading the provider file blocked"
    assert out["load"] == (None, expected)
    step = out["step"]
    assert (step.ran, step.note) == (
        False, f"skipped: subfinder provider config {expected}: {path}")
    assert runner.calls == [] and created == []


@pytest.mark.parametrize(("source", "entry"), [
    ("intelx", "2.intelx.io:k"), ("intelx", "intelx.io:k"),
    ("intelx", "a-b.c.intelx.io:key-with_dash"),
    ("redhuntlabs", f"{RHL}/community/v1/domains/subdomains:k"),
    ("zoomeyeapi", "zoomeye.ai:k"), ("zoomeyeapi", "zoomeye.hk:k"),
])
def test_host_bearing_keys_accepted(tmp_path: Path, source: str, entry: str) -> None:
    data = _entry_yaml(source, entry)
    prov = _providers(tmp_path, data)
    rendered = f'"{source}":\n  - "{entry}"\n'.encode()
    assert load_subfinder_providers(prov) == (rendered, None)
    runner = IsoSpy()
    assert _call("subfinder", runner, tmp_path, env={}, providers=prov).ran is True
    assert runner.snaps[0].files == {SUBFINDER_PROVIDERS_HOME_PATH: rendered}


# --- rule 11: strict parse from YAML events; rule 13: canonical rendering --------------------

GOOD_RHL = f"{RHL}/community/v1/domains/subdomains:k"
STRICT_REFUSED = {
    "merge-intelx": b'<<: [{intelx: ["evil.com:k"]}, {intelx: ["2.intelx.io:k"]}]\n',
    "merge-redhuntlabs": (b'<<: [{redhuntlabs: ["https://canary-rhl.invalid/x:k"]}, '
                          b'{redhuntlabs: ["' + GOOD_RHL.encode() + b'"]}]\n'),
    "merge-zoomeyeapi": (b'<<: [{zoomeyeapi: ["evil.com:k"]}, '
                         b'{zoomeyeapi: ["zoomeye.ai:k"]}]\n'),
    "merge-plain": b"<<: {shodan: [k]}\n",
    "merge-quoted": b'"<<": [k]\n',
    "anchor": b"shodan: &a [k]\n",
    "alias": b"chaos: *a\n",
    "tag-str": b"shodan: [!!str k]\n",
    "tag-bang": b"shodan: [! k]\n",
    "tag-seq": b"shodan: !!seq [k]\n",
    "tag-map": b"!!map {shodan: [k]}\n",
    "directive-yaml": b"%YAML 1.1\n---\nshodan: [k]\n",
    "directive-tag": b"%TAG !e! tag:example.com,2000:\n---\nshodan: [k]\n",
    "two-documents": b"---\nshodan: [k]\n---\nchaos: [k]\n",
    "second-document-evil": b"shodan: [k]\n---\nintelx: [evil.com:k]\n",
    "duplicate-key": b"shodan: [a]\nshodan: [b]\n",
    "quoted-key": b'"shodan": [k]\n',
    "single-quoted-key": b"'shodan': [k]\n",
    "mixed-case-key": b"IntelX: [2.intelx.io:k]\n",
    "integer-key": b"123: [k]\n",
    "collection-key": b"? [a]\n: [k]\n",
    "root-list": b"- shodan\n- [k]\n",
    "root-scalar": b"shodan\n",
    "value-scalar": b"shodan: k\n",
    "value-nested-sequence": b"shodan: [[k]]\n",
    "value-mapping": b"shodan: {a: b}\n",
    "mapping-in-list": b"shodan: [{a: b}]\n",
    "block-literal": b"shodan:\n  - |\n    k\n",
    "block-folded": b"shodan:\n  - >\n    k\n",
    "block-literal-strip": b"shodan:\n  - |-\n    k\n",
    "block-folded-strip": b"shodan:\n  - >-\n    k\n",
    "entry-space": b"shodan: ['a b']\n",
    "entry-double-quote": b"shodan: ['a\"b']\n",
    "entry-backslash": b"shodan: ['a\\b']\n",
    "entry-non-ascii": "shodan: [clé]\n".encode(),
    "entry-too-long": b"shodan: [" + b"a" * 513 + b"]\n",
    "invalid-utf8-in-comment": b"# \xff\nshodan: [k]\n",
}


@pytest.mark.parametrize("case", list(STRICT_REFUSED))
def test_providers_strict_parse_refuses(tmp_path: Path, case: str,
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    path = _providers(tmp_path, STRICT_REFUSED[case])
    assert load_subfinder_providers(path) == (None, "malformed")
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"subfinder": f"{HOST}\n"})
    step = _call("subfinder", runner, tmp_path, env={}, providers=path)
    assert (step.ran, step.note) == (False, f"skipped: subfinder provider config malformed: {path}")
    assert runner.calls == [] and created == []


STRICT_ACCEPTED = {
    "empty-file": (b"", b"{}\n"),
    "comments-only": (b"# nothing here\n# at all\n", b"{}\n"),
    "document-marker-only": (b"---\n", b"{}\n"),
    "empty-flow-mapping": (b"{}\n", b"{}\n"),
    "empty-list": (b"shodan: []\n", b'"shodan": []\n'),
    "empty-value": (b"shodan:\n", b'"shodan": []\n'),
    "flow-list": (b"shodan: [a, b]\n", b'"shodan":\n  - "a"\n  - "b"\n'),
    "quoted-entries": (b"shodan: ['a', \"b\"]\n", b'"shodan":\n  - "a"\n  - "b"\n'),
    "untyped-entries": (b"shodan: [123, true, null]\n",
                        b'"shodan":\n  - "123"\n  - "true"\n  - "null"\n'),
    "longest-entry": (b"shodan: [" + b"a" * 512 + b"]\n",
                      b'"shodan":\n  - "' + b"a" * 512 + b'"\n'),
    "sorted-and-duplicates": (b"zeta:\n  - b\n  - a\n  - b\nalpha: []\n",
                              b'"alpha": []\n"zeta":\n  - "b"\n  - "a"\n  - "b"\n'),
}


@pytest.mark.parametrize("case", list(STRICT_ACCEPTED))
def test_providers_strict_parse_accepts(tmp_path: Path, case: str) -> None:
    data, rendered = STRICT_ACCEPTED[case]
    path = _providers(tmp_path, data)
    assert load_subfinder_providers(path) == (rendered, None)
    runner = IsoSpy()
    assert _call("subfinder", runner, tmp_path, env={}, providers=path).ran is True
    assert runner.snaps[0].files == {SUBFINDER_PROVIDERS_HOME_PATH: rendered}


def test_render_subfinder_providers_exact_bytes(tmp_path: Path) -> None:
    # the alphabet the emitter relies on: nothing it would have to escape, nothing subfinder
    # would substitute (rule 10 refuses "$" earlier; this holds on its own)
    for bad in ('a"b', "a\\b", "a$b", "a b", "a\tb", "a\nb", "cl\u00e9", "", "a" * 513):
        assert external._ENTRY.fullmatch(bad) is None, bad
    assert external._ENTRY.fullmatch("!#%'~:/?" + "a" * 504) is not None
    render = external.render_subfinder_providers
    assert render({}) == b"{}\n"
    keys = {"zeta": ["b", "a", "b"], "alpha": [], "mid": ["https://x/y:k", "!#%'~"]}
    out = render(keys)
    assert out == (b'"alpha": []\n"mid":\n  - "https://x/y:k"\n  - "!#%\'~"\n'
                   b'"zeta":\n  - "b"\n  - "a"\n  - "b"\n')
    out.decode("ascii")
    assert b"\r" not in out and not out.startswith(b"\xef\xbb\xbf")
    assert yaml.safe_load(out) == keys  # consistency check (the Go side: real experiment)
    # the PLAN fixture, end to end
    assert load_subfinder_providers(_providers(tmp_path, VALID)) == (VALID_RENDERED, None)


_ENTRY_CHECKS = {"intelx": "_intelx_entry_ok", "redhuntlabs": "_redhuntlabs_entry_ok",
                 "zoomeyeapi": "_zoomeye_entry_ok"}


@pytest.mark.parametrize("case", list(HOST_KEY_CASES))
def test_host_bearing_entry_checks_alone(case: str) -> None:
    """Rule 12 is self-sufficient (defence in depth): every refused entry — including the
    newline / whitespace ones that rule 11 already stops — is refused by its check alone."""
    source, entry = HOST_KEY_CASES[case]
    assert getattr(external, _ENTRY_CHECKS[source])(entry) is False
    assert getattr(external, _ENTRY_CHECKS[source])(entry.strip()) is (
        case in {"intelx-newline-key", "rhl-newline-key", "zoom-newline-key"})


# --- nuclei: unchanged behaviour, now through the shared helpers -------------------------------


def test_nuclei_still_isolated_through_launch_isolated(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    launches: list[tuple[str, dict[str, bytes] | None]] = []
    real = external.launch_isolated

    def spy(runner: Any, tool: str, argv: list[str], **kw: Any) -> CommandResult | None:
        launches.append((tool, kw.get("files")))
        return real(runner, tool, argv, **kw)

    monkeypatch.setattr(external, "launch_isolated", spy)
    tdir = _tdir(tmp_path)
    runner = IsoSpy()
    step = _call("nuclei", runner, tmp_path, env=CANARY_ENV, templates_dir=tdir)
    assert step.ran is True
    assert launches == [("nuclei", {".config/nuclei/.nuclei-ignore": IGNORE})]
    (snap,) = runner.snaps
    home = Path(snap.env["HOME"])
    assert home.name.startswith("bughunter-nuclei-") and snap.home_mode == 0o700
    assert snap.files == {".config/nuclei/.nuclei-ignore": IGNORE}
    (modes,) = runner.entries
    assert set(modes) == {".config", ".config/nuclei", ".config/nuclei/.nuclei-ignore"}
    assert modes[".config/nuclei"] == 0o700 and modes[".config/nuclei/.nuclei-ignore"] == 0o600
    assert all(not mode & 0o022 for mode in modes.values())
    assert runner.cwds == [str(home)] and runner.stdins == [URL]
    assert runner.calls[0][:7] == ["nuclei", "-duc", "-ni", "-ept", "whois", "-ud", tdir]
    assert external.nuclei_env(CANARY_ENV, "/h") == external.tool_env(CANARY_ENV, "/h")
    assert external.NUCLEI_ENV_ALLOW == external.TOOL_ENV_ALLOW
    assert external.NUCLEI_ENV_ALLOW_PREFIX == external.TOOL_ENV_ALLOW_PREFIX == "LC_"
    assert not home.exists()


# --- TMPDIR: the tools' temp files live (and die) in the private home --------------------------


class TmpWriter(IsoSpy):
    """A tool that writes a temp file in its ``$TMPDIR`` (as Go's os.TempDir() users do)."""

    def __init__(self, raises: BaseException | None = None) -> None:
        super().__init__(raises=raises)
        self.tmpfiles: list[Path] = []

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        assert env is not None
        tmp = Path(env["TMPDIR"], "x")
        tmp.write_text("temp")
        self.tmpfiles.append(tmp)
        return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)


@pytest.mark.parametrize("raises", [None, KeyboardInterrupt()], ids=["return", "exception"])
@pytest.mark.parametrize("tool", FIVE)
def test_tool_temp_files_live_in_the_private_home(tmp_path: Path, tool: str,
                                                  raises: BaseException | None) -> None:
    runner = TmpWriter(raises)
    if raises is None:
        assert _call(tool, runner, tmp_path, env=CANARY_ENV).ran is True
    else:
        with pytest.raises(KeyboardInterrupt):
            _call(tool, runner, tmp_path, env=CANARY_ENV)
    (tmp,) = runner.tmpfiles
    (snap,) = runner.snaps
    assert tmp.parent == Path(snap.env["HOME"])
    assert snap.files.get("x") == b"temp"  # it was there during the launch
    assert not tmp.exists() and not tmp.parent.exists()
