"""S9 (core) — per-workspace User-Agent (PLAN §S9.2-S9.5, S9.8).

I213 one rule (``config.toml`` and ``scope.json``), I214 the 4-level precedence (truth table
2³ + fallback), I215 the guard / ``HttpClient`` / CLI paths, I217 ``mcp serve`` (the plugin /
connector path), I218 the ``bughunter user-agent`` command, I219 the read-only ``scope.md``
section."""

from __future__ import annotations

import argparse
import itertools
import json
import os
import socket
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter import cli, config
from bughunter.cli import main
from bughunter.mcp import InMemoryTransport
from bughunter.orchestrator import recon_pipeline
from bughunter.security import Scope, ScopeError, detect_scope_asset, load_scope
from bughunter.security.policy import (
    FALLBACK_USER_AGENT,
    USER_AGENT_MAX,
    TimeWindow,
    is_valid_user_agent,
)
from bughunter.security.scope import SCOPE_UA_ERROR
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
TARGET = "example.com"
WS = "bughunter_example.com"
SCOPE_UA = "workspace-ua/9.9 (+scope)"
FILE_UA = "file-ua/2.0"
ENV_UA = "pkg-env/1.0"            # what the packaging's .mcp.json / setup.sh exports
UA_ENV = "BUGHUNTER_" + "USER_AGENT"   # spelled apart: the I217 grep guard scans src/ only
CONFIG_UA_REASON = "user_agent: expected a string of 1 to 256 printable ASCII characters"
HINT = ("set with `bughunter user-agent <target> --set <UA>` (stored in scope.json; "
        "editing this file has no effect)")
NOTE = "note: running sessions (mcp serve, hunt) keep their User-Agent until restarted\n"
ABSENT = ("bughunter user-agent: scope.json not found; create it first "
          "(e.g. bughunter recon example.com)\n")
INVALID = "bughunter user-agent: invalid User-Agent (1 to 256 printable ASCII characters)\n"


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise OSError("network disabled in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A virgin CWD (the parent of ``workspaces/``); no ``BUGHUNTER_*`` identity / rate
    variable; the config dir is the suite's isolated ``XDG_CONFIG_HOME`` (conftest)."""
    cwd = tmp_path / "ws"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    for var in ("BUGHUNTER_STATE_DIR", UA_ENV, "BUGHUNTER_RPS", "BUGHUNTER_HUNTER_USERNAME"):
        monkeypatch.delenv(var, raising=False)
    return cwd


def write_config(text: str) -> Path:
    path = config.user_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def scope_file(ws: Path) -> Path:
    return ws / "workspaces" / WS / "scope.json"


def write_scope(ws: Path, data: Mapping[str, object] | None = None, *,
                text: str | None = None) -> Path:
    path = scope_file(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"assets": [TARGET], "exclusions": []} if data is None else dict(data)
    path.write_text(json.dumps(body) if text is None else text, encoding="utf-8")
    return path


def a_scope(user_agent: str | None = None) -> Scope:
    return Scope(assets=[detect_scope_asset(TARGET)], exclusions=[], user_agent=user_agent)


def tree(root: Path) -> dict[str, bytes | None]:
    return {p.relative_to(root).as_posix(): (None if p.is_dir() else p.read_bytes())
            for p in sorted(root.rglob("*"))}


def stamp(path: Path) -> tuple[int, int]:
    st = path.stat()
    return st.st_ino, st.st_mtime_ns


# --- I213 one rule -------------------------------------------------------------------------

RULE_CASES: list[tuple[object, bool]] = [
    ("", False), ("Z", True), (" ", True), ("~Zq~", True),
    ("Z" * USER_AGENT_MAX, True), ("Z" * (USER_AGENT_MAX + 1), False),
    ("Zq\x1fZq", False), ("Zq\x7fZq", False), ("Zq\x00Zq", False), ("Zq\tZq", False),
    ("ZqéZq", False), ("Zq‮Zq", False),
    (True, False), (False, False), (7777, False), (7.5, False), (["Zq"], False),
    ({"Zq": 1}, False),
]
RULE_IDS = [f"{type(v).__name__}-{len(v) if isinstance(v, str) else v}-{i}"
            for i, (v, _) in enumerate(RULE_CASES)]


def toml_literal(value: object) -> str:
    """``value`` as a TOML literal that parses back to ``value`` (control characters and DEL
    as ``\\uXXXX`` so the FILE parses and only the rule refuses)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return '"' + "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\'
                             else f"\\u{ord(c):04X}" for c in value) + '"'
    if isinstance(value, list):
        return "[" + ", ".join(toml_literal(v) for v in value) + "]"
    assert isinstance(value, dict)
    return "{ " + ", ".join(f"{k} = {toml_literal(v)}" for k, v in value.items()) + " }"


def test_i213_the_bound_and_the_alias() -> None:
    assert USER_AGENT_MAX == 256 and config._USER_AGENT_MAX == USER_AGENT_MAX
    assert SCOPE_UA_ERROR == ("scope.json 'user_agent' must be a string of 1 to 256 "
                              "printable ASCII characters")


@pytest.mark.parametrize(("value", "ok"), RULE_CASES, ids=RULE_IDS)
def test_i213_one_rule_for_config_and_scope(ws: Path, value: object, ok: bool) -> None:
    assert is_valid_user_agent(value) is ok
    # config.toml: the same verdict, the message unchanged
    write_config(f"user_agent = {toml_literal(value)}\n")
    if ok:
        assert config.load_user_config().user_agent == value
    else:
        with pytest.raises(config.ConfigFileError) as info:
            config.load_user_config()
        assert info.value.reason == CONFIG_UA_REASON
    # scope.json: the same verdict, a FIXED message that never carries the value
    path = write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": value})
    if ok:
        assert load_scope(path).user_agent == value
    else:
        with pytest.raises(ScopeError) as err:
            load_scope(path)
        assert str(err.value) == SCOPE_UA_ERROR
        shown = value if isinstance(value, str) else json.dumps(value)
        if shown:
            assert shown not in str(err.value)


def test_i213_absent_or_null_is_none_and_nothing_else_moves(ws: Path) -> None:
    base = {"assets": [TARGET, "*.example.org"], "exclusions": ["admin.example.com"],
            "time_windows": [{"start": "09:00", "end": "18:00", "tz": "Europe/Paris"}],
            "zeta": {"unknown": [1, 2]}}
    plain = load_scope(write_scope(ws, base))
    assert plain.user_agent is None
    assert load_scope(write_scope(ws, {**base, "user_agent": None})).user_agent is None
    with_ua = load_scope(write_scope(ws, {**base, "user_agent": SCOPE_UA}))
    assert with_ua.user_agent == SCOPE_UA
    assert (with_ua.assets, with_ua.exclusions, with_ua.time_windows) == \
        (plain.assets, plain.exclusions, plain.time_windows)
    assert with_ua.time_windows == (TimeWindow("09:00", "18:00", "Europe/Paris"),)
    assert Scope(assets=[], exclusions=[]).user_agent is None          # the LAST, defaulted


# --- I214 precedence -----------------------------------------------------------------------

@pytest.mark.parametrize(("has_scope", "has_config", "has_env"),
                         list(itertools.product([False, True], repeat=3)))
def test_i214_truth_table(ws: Path, monkeypatch: pytest.MonkeyPatch, has_scope: bool,
                          has_config: bool, has_env: bool) -> None:
    scope = a_scope(SCOPE_UA if has_scope else None)
    if has_config:
        write_config(f'user_agent = "{FILE_UA}"\n')
    if has_env:
        monkeypatch.setenv(UA_ENV, ENV_UA)
    expected: tuple[str, str] = (
        (SCOPE_UA, "scope") if has_scope else (FILE_UA, "config") if has_config
        else (ENV_UA, "env") if has_env else (FALLBACK_USER_AGENT, "fallback"))
    assert config.resolve_user_agent(scope) == expected
    assert config.build_policy(scope).required_user_agent == expected[0]
    write_scope(ws)                                       # the guard's rate-limit folder
    assert config.build_guard(scope, TARGET).policy.required_user_agent == expected[0]
    assert config.required_user_agent() == config.resolve_user_agent(None)[0]
    assert config.build_policy().required_user_agent == config.resolve_user_agent(None)[0]


@pytest.mark.parametrize("env", [None, "", ENV_UA])
def test_i214_a_config_file_without_user_agent_falls_through(
        ws: Path, monkeypatch: pytest.MonkeyPatch, env: str | None) -> None:
    write_config("rps = 3\n")
    if env is not None:
        monkeypatch.setenv(UA_ENV, env)
    expected = (ENV_UA, "env") if env else (FALLBACK_USER_AGENT, "fallback")
    assert config.resolve_user_agent(a_scope()) == expected


def test_i214_the_file_is_always_read_without_a_scope_ua(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_config("user_agent = 7\n")
    monkeypatch.setenv(UA_ENV, ENV_UA)
    monkeypatch.setenv("BUGHUNTER_RPS", "4")             # rps never reads the file here
    for scope in (None, a_scope()):
        with pytest.raises(config.ConfigFileError):
            config.resolve_user_agent(scope)
        with pytest.raises(config.ConfigFileError):
            config.build_policy(scope)
    with pytest.raises(config.ConfigFileError):
        config.required_user_agent()
    # a scope UA: the file is NOT read for the UA (an invalid one changes nothing)
    assert config.resolve_user_agent(a_scope(SCOPE_UA)) == (SCOPE_UA, "scope")
    assert config.build_policy(a_scope(SCOPE_UA)).required_user_agent == SCOPE_UA

    def unread() -> config.UserConfig:
        raise AssertionError("config.toml read despite a scope User-Agent")

    monkeypatch.setattr(config, "load_user_config", unread)
    assert config.resolve_user_agent(a_scope(SCOPE_UA)) == (SCOPE_UA, "scope")


def test_i214_the_env_is_validated_only_when_consulted(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """S9-B.5 replaces S9.2(4) / hyp. 460 (deliberate update): a consulted env failing the ONE
    rule => ``UserAgentEnvError``; a stronger layer => not consulted, not validated (hyp. 478).
    Full coverage: tests/test_s9b_ua_env.py (I226-I227)."""
    monkeypatch.setenv(UA_ENV, "x" * 300)
    with pytest.raises(config.UserAgentEnvError):
        config.resolve_user_agent(None)
    assert config.resolve_user_agent(a_scope(SCOPE_UA)) == (SCOPE_UA, "scope")


# --- I215 HttpClient and the CLI paths -----------------------------------------------------

def capture(seen: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="<html><title>ok</title></html>",
                              headers={"content-type": "text/html"})
    return httpx.MockTransport(handler)


def assert_all_carry(seen: list[httpx.Request], ua: str) -> None:
    assert seen
    for request in seen:
        assert request.headers.get_list("user-agent") == [ua], request.url


def test_i215_every_request_of_the_guard_carries_the_scope_ua(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)
    write_config(f'user_agent = "{FILE_UA}"\n')
    write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    scope = config.resolve_scope(TARGET, create=False)
    seen: list[httpx.Request] = []
    http = HttpClient(config.build_guard(scope, TARGET),
                      client=httpx.Client(transport=capture(seen)))
    for headers in (None, {"user-agent": "caller/1"}, {"User-Agent": "caller/2"},
                    {"USER-AGENT": "caller/3", "Accept": "*/*"}):
        http.request("GET", f"https://{TARGET}/", "ACTIVE_SCANNING", headers=headers)
    assert len(seen) == 4
    assert_all_carry(seen, SCOPE_UA)


def test_i215_the_shared_runtime_guard_carries_the_scope_ua(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``cli._shared_runtime`` (hunt / surface / validate / campaign): ONE build_guard."""
    monkeypatch.setenv(UA_ENV, ENV_UA)
    write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    scope = config.resolve_scope(TARGET, create=False)
    shared = cli._shared_runtime(argparse.Namespace(target=TARGET), scope)
    assert shared.guard.policy.required_user_agent == SCOPE_UA
    assert shared.guard.identify({"user-agent": "caller/1"}) == {"User-Agent": SCOPE_UA}


class _Runner:
    """Every recon tool "exists"; httpx reports the target live, katana finds one path; the
    argv of every launch is recorded."""

    def __init__(self, argvs: list[list[str]]) -> None:
        self._argvs = argvs

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self._argvs.append(list(argv))
        name = os.path.basename(argv[0])
        out = ""
        if name == "httpx":
            out = json.dumps({"url": f"https://{TARGET}/", "status_code": 200,
                              "host": TARGET, "title": "ok"}) + "\n"
        elif name == "katana":
            out = f"https://{TARGET}/api/notes/12\n"
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


def header_tools(argvs: list[list[str]]) -> dict[str, list[str]]:
    return {os.path.basename(a[0]): a for a in argvs
            if os.path.basename(a[0]) in ("httpx", "katana", "nuclei", "ffuf")}


def assert_argv_carry(argvs: list[list[str]], ua: str, *,
                      tools_run: frozenset[str] = frozenset({"httpx", "katana", "ffuf"})
                      ) -> None:
    tools = header_tools(argvs)
    assert set(tools) == tools_run, sorted(tools)
    for name, argv in tools.items():
        pairs = list(zip(argv, argv[1:], strict=False))
        assert ("-H", f"User-Agent: {ua}") in pairs, name
        others = {SCOPE_UA, FILE_UA, ENV_UA} - {ua}
        assert not any(o in part for o in others for part in argv), name


def test_i215_cli_recon_argv_carries_the_scope_ua(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)
    write_config(f'user_agent = "{FILE_UA}"\n')
    write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    argvs: list[list[str]] = []
    seen: list[httpx.Request] = []
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: _Runner(argvs))
    real = cli.HttpClient
    monkeypatch.setattr(cli, "HttpClient", lambda guard, **kw: real(
        guard, client=httpx.Client(transport=capture(seen))))
    assert main(["recon", TARGET]) == 0
    assert_argv_carry(argvs, SCOPE_UA)
    for request in seen:                                 # the favicon, when fetched
        assert request.headers.get_list("user-agent") == [SCOPE_UA]


def test_i215_the_supervisor_window_policy_is_the_workspace_one(ws: Path) -> None:
    """runner/supervisor.py builds ``ScopeGuard(scope.assets, config.build_policy(scope))``
    from the loaded scope: the policy carries the scope UA."""
    path = write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    assert config.build_policy(load_scope(path)).required_user_agent == SCOPE_UA
    text = (SRC / "runner" / "supervisor.py").read_text(encoding="utf-8")
    assert "config.build_policy(scope)" in text and "build_policy()" not in text


# --- I217 mcp serve (Claude plugin / ChatGPT connector / setup.sh path) -------------------

def rpc(rid: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


@pytest.mark.parametrize(("scope_ua", "config_ua", "expected"), [
    (SCOPE_UA, FILE_UA, SCOPE_UA), (None, FILE_UA, FILE_UA), (None, None, ENV_UA)],
    ids=["scope", "config", "env"])
def test_i217_mcp_serve_tools_carry_the_workspace_ua(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        scope_ua: str | None, config_ua: str | None, expected: str) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)                    # the packaging's env is ALWAYS set
    templates = ws.parent / "nuclei-templates"                # nuclei's pinned dir: real
    templates.mkdir()
    (templates / ".nuclei-ignore").write_text("tags: []\n", encoding="utf-8")
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(templates))
    if config_ua is not None:
        write_config(f'user_agent = "{config_ua}"\n')
    body: dict[str, object] = {"assets": [TARGET], "exclusions": []}
    if scope_ua is not None:
        body["user_agent"] = scope_ua
    write_scope(ws, body)
    seen: list[httpx.Request] = []
    argvs: list[list[str]] = []
    built: list[Any] = []
    real = cli._mcp_runtime

    def spy(*a: Any, **k: Any) -> Any:
        runtime = real(*a, **k)
        runtime.http_factory = lambda g: HttpClient(
            g, client=httpx.Client(transport=capture(seen)))
        built.append(runtime)
        return runtime

    monkeypatch.setattr(cli, "_mcp_runtime", spy)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: _Runner(argvs))
    talk = [rpc(1, "http_probe", {"url": f"https://{TARGET}/"}),
            rpc(2, "recon", {"crawl": True, "nuclei": True})]
    transports: list[InMemoryTransport] = []

    def transport() -> InMemoryTransport:
        transports.append(InMemoryTransport(list(talk)))
        return transports[-1]

    monkeypatch.setattr(cli, "StdioTransport", transport)
    assert main(["mcp", "serve", TARGET]) == 0
    replies = transports[0].sent
    assert [r["id"] for r in replies] == [1, 2]
    assert not any(r["result"].get("isError") for r in replies), replies
    (runtime,) = built
    assert runtime.guard.policy.required_user_agent == expected
    assert_all_carry(seen, expected)
    assert_argv_carry(argvs, expected,
                      tools_run=frozenset({"httpx", "katana", "ffuf", "nuclei"}))


def test_i217_no_parallel_path_to_the_env_or_the_fallback() -> None:
    """The env variable and the fallback constant are referenced ONLY by security/policy.py
    and config.py: no other module can build a UA outside ``resolve_user_agent``."""
    names = (UA_ENV, "FALLBACK_USER_AGENT")
    holders = sorted(p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")
                     if any(n in p.read_text(encoding="utf-8") for n in names))
    assert holders == ["config.py", "security/policy.py"]


def test_i217_mcp_serve_builds_its_guard_from_the_loaded_scope() -> None:
    src = (SRC / "cli.py").read_text(encoding="utf-8")
    body = src.split("def cmd_mcp_serve(", 1)[1].split("\ndef ", 1)[0]
    assert "guard = config.build_guard(scope, args.target)" in body


# --- I218 the user-agent command -----------------------------------------------------------

def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = main(["user-agent", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def shown(ua: str, source: str) -> str:
    return f"user_agent: {json.dumps(ua)}\nsource: {source}\n"


def test_i218_show(ws: Path, monkeypatch: pytest.MonkeyPatch,
                   capsys: pytest.CaptureFixture[str]) -> None:
    write_scope(ws)
    before = tree(ws)
    assert run(capsys, TARGET) == (0, shown(FALLBACK_USER_AGENT, "fallback"), "")
    monkeypatch.setenv(UA_ENV, ENV_UA)
    assert run(capsys, TARGET) == (0, shown(ENV_UA, "env"), "")
    write_config(f'user_agent = "{FILE_UA}"\n')
    assert run(capsys, TARGET) == (0, shown(FILE_UA, "config"), "")
    write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": 'a"b\\c'})
    assert run(capsys, TARGET) == (0, shown('a"b\\c', "scope"), "")
    assert sorted(tree(ws)) == sorted(before)              # showing writes nothing


def test_i218_set_keeps_order_and_appends_last(ws: Path, capsys: pytest.CaptureFixture[str]
                                               ) -> None:
    original = {"zeta": {"k": [1, 2]}, "assets": [TARGET], "alpha": 1,
                "exclusions": ["admin.example.com"],
                "time_windows": [{"start": "09:00", "end": "18:00", "tz": "UTC"}]}
    path = write_scope(ws, original, text=json.dumps(original, separators=(",", ":")))
    code, out, err = run(capsys, TARGET, "--set", SCOPE_UA)
    assert (code, out, err) == (0, "scope.json: updated\n" + shown(SCOPE_UA, "scope"), NOTE)
    expected = {**original, "user_agent": SCOPE_UA}
    assert path.read_bytes() == (json.dumps(expected, indent=2) + "\n").encode()
    assert list(json.loads(path.read_text(encoding="utf-8"))) == [
        "zeta", "assets", "alpha", "exclusions", "time_windows", "user_agent"]
    view = ws / "workspaces" / WS / "scope.md"
    lines = view.read_text(encoding="utf-8").split("\n")
    assert lines[-5:] == [json.dumps(SCOPE_UA), "~~~", "source: scope", HINT, ""]
    # again: unchanged, NOTHING written (scope.json nor scope.md), no note
    marks = stamp(path), stamp(view)
    assert run(capsys, TARGET, "--set", SCOPE_UA) == (
        0, "scope.json: unchanged\n" + shown(SCOPE_UA, "scope"), "")
    assert (stamp(path), stamp(view)) == marks


def test_i218_set_replaces_in_place(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    original = {"user_agent": "old/1", "assets": [TARGET], "exclusions": []}
    path = write_scope(ws, original)
    assert run(capsys, TARGET, "--set", "new/2")[:2] == (
        0, "scope.json: updated\n" + shown("new/2", "scope"))
    assert path.read_bytes() == (json.dumps(
        {"user_agent": "new/2", "assets": [TARGET], "exclusions": []}, indent=2) + "\n").encode()


def test_i218_unset(ws: Path, monkeypatch: pytest.MonkeyPatch,
                    capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)
    path = write_scope(ws, {"assets": [TARGET], "user_agent": SCOPE_UA, "exclusions": []})
    code, out, err = run(capsys, TARGET, "--unset")
    assert (code, out, err) == (0, "scope.json: updated\n" + shown(ENV_UA, "env"), NOTE)
    assert path.read_bytes() == (json.dumps(
        {"assets": [TARGET], "exclusions": []}, indent=2) + "\n").encode()
    view = (ws / "workspaces" / WS / "scope.md").read_text(encoding="utf-8")
    assert f"{json.dumps(ENV_UA)}\n~~~\nsource: env\n" in view
    # absent key => unchanged, even for a non-canonical file: never rewritten
    compact = write_scope(ws, text='{"assets":["example.com"],"exclusions":[]}')
    before = compact.read_bytes(), stamp(compact)
    assert run(capsys, TARGET, "--unset") == (0, "scope.json: unchanged\n" +
                                              shown(ENV_UA, "env"), "")
    assert (compact.read_bytes(), stamp(compact)) == before


@pytest.mark.parametrize("kind", ["absent", "directory", "symlink"])
def test_i218_a_missing_scope_is_refused_and_nothing_created(
        ws: Path, capsys: pytest.CaptureFixture[str], kind: str) -> None:
    if kind == "directory":
        scope_file(ws).mkdir(parents=True)
    elif kind == "symlink":
        (ws / "workspaces" / WS).mkdir(parents=True)
        (ws / "real.json").write_text('{"assets": ["example.com"]}', encoding="utf-8")
        scope_file(ws).symlink_to(ws / "real.json")
    before = tree(ws)
    for extra in ([], ["--set", SCOPE_UA], ["--unset"]):
        assert run(capsys, TARGET, *extra) == (2, "", ABSENT), extra
    assert tree(ws) == before
    if kind == "absent":
        assert not (ws / "workspaces" / WS).exists()
        with pytest.raises(FileNotFoundError):
            config.set_scope_user_agent(TARGET, SCOPE_UA)
        assert not (ws / "workspaces" / WS).exists()


@pytest.mark.parametrize("value", ["", "Zq\x01Zq", "ZqDEL\x7f", "ZqéZq", "Z" * 257,
                                   "Zq\nZq"])
def test_i218_an_invalid_value_is_refused_and_never_echoed(
        ws: Path, capsys: pytest.CaptureFixture[str], value: str) -> None:
    path = write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": "keep/1"})
    before = tree(ws)
    code, out, err = run(capsys, TARGET, "--set", value)
    assert (code, out, err) == (2, "", INVALID)
    if value:
        assert value not in out + err
    assert tree(ws) == before and load_scope(path).user_agent == "keep/1"


def test_i218_set_and_unset_are_exclusive(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_scope(ws)
    with pytest.raises(SystemExit) as info:
        main(["user-agent", TARGET, "--set", SCOPE_UA, "--unset"])
    assert info.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err
    assert cli.build_parser().parse_args(["user-agent", TARGET]).func is cli.cmd_user_agent


def test_i218_an_invalid_scope_or_candidate_writes_nothing(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for text in ("{not json", '["example.com"]', '{"assets": ["exa mple..com"]}',
                 '{"assets": ["example.com"], "user_agent": 7}'):
        path = write_scope(ws, text=text)
        before = tree(ws)
        code, out, err = run(capsys, TARGET, "--set", SCOPE_UA)
        assert code == 2 and out == "" and err.startswith("bughunter user-agent: invalid "
                                                          "scope.json: "), text
        assert tree(ws) == before
    # the candidate itself goes through the FULL load_scope validation before any write
    path = write_scope(ws)
    before = path.read_bytes()
    with pytest.raises(ScopeError) as err:
        config.set_scope_user_agent(TARGET, "bad\x01")
    assert str(err.value) == SCOPE_UA_ERROR and path.read_bytes() == before
    path = write_scope(ws, text='{"assets": ["exa mple..com"], "exclusions": []}')
    before = path.read_bytes()
    with pytest.raises(ScopeError):
        config.set_scope_user_agent(TARGET, SCOPE_UA)
    assert path.read_bytes() == before


def test_i218_an_invalid_config_file_refuses_before_any_write(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)
    cfg = write_config("user_agent = true\n")
    refused = f"error: invalid config file {cfg}: {CONFIG_UA_REASON}\n"
    write_scope(ws)
    before = tree(ws)
    assert run(capsys, TARGET) == (2, "", refused)
    assert run(capsys, TARGET, "--unset") == (2, "", refused)
    assert tree(ws) == before
    path = write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    before = tree(ws)
    assert run(capsys, TARGET, "--unset") == (2, "", refused)   # resolved BEFORE the write
    assert tree(ws) == before
    # a scope UA: config.toml is not read, so --set and show work
    assert run(capsys, TARGET) == (0, shown(SCOPE_UA, "scope"), "")
    assert run(capsys, TARGET, "--set", "next/3")[0] == 0
    assert load_scope(path).user_agent == "next/3"


# --- I219 scope.md --------------------------------------------------------------------------

def test_i219_the_section_is_last_and_exact() -> None:
    scope = a_scope()
    for source in ("scope", "config", "env", "fallback"):
        ua = 'q"uo\\te/1'
        lines = config.render_scope_md(scope, (ua, source)).split("\n")  # type: ignore[arg-type]
        assert lines[-9:] == ["(none)", "", "## User-Agent (read-only)", "~~~text",
                              json.dumps(ua), "~~~", f"source: {source}", HINT, ""]
        assert json.dumps(ua) == '"q\\"uo\\\\te/1"'
        assert TARGET not in "\n".join(lines[-7:])


def test_i219_the_rendering_is_pure(ws: Path, tmp_path: Path,
                                    monkeypatch: pytest.MonkeyPatch) -> None:
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=["admin.example.com"],
                  time_windows=(TimeWindow("09:00", "18:00", "UTC"),), user_agent=None)
    first = config.render_scope_md(scope, (FILE_UA, "config")).encode()
    other = tmp_path / "elsewhere"
    other.mkdir()
    monkeypatch.chdir(other)
    monkeypatch.setenv(UA_ENV, ENV_UA)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "nowhere"))
    monkeypatch.setenv("TZ", "Pacific/Kiritimati")
    time.tzset()
    try:
        write_config('user_agent = "ignored/1"\n')
        assert config.render_scope_md(scope, (FILE_UA, "config")).encode() == first
    finally:
        monkeypatch.undo()
        time.tzset()


def test_i219_editing_the_view_has_no_effect(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)
    write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    scope = config.resolve_scope(TARGET, create=False)
    view = ws / "workspaces" / WS / "scope.md"
    view.write_text(view.read_text(encoding="utf-8").replace(SCOPE_UA, "edited/0"),
                    encoding="utf-8")
    scope = config.resolve_scope(TARGET, create=False)
    assert config.build_guard(scope, TARGET).policy.required_user_agent == SCOPE_UA
    assert "edited/0" not in view.read_text(encoding="utf-8")       # regenerated


def test_i219_an_invalid_config_keeps_the_view(ws: Path) -> None:
    write_scope(ws)
    scope = config.resolve_scope(TARGET, create=False)
    view = ws / "workspaces" / WS / "scope.md"
    before = view.read_bytes(), stamp(view)
    write_config("user_agent = 1\n")
    assert config.write_scope_view(TARGET, Scope(assets=scope.assets, exclusions=["x.com"]))\
        is False
    assert (view.read_bytes(), stamp(view)) == before
    config.resolve_scope(TARGET, create=False)            # the attended load: swallowed too
    assert (view.read_bytes(), stamp(view)) == before
    # a scope UA does not need the file: the view is written
    assert config.write_scope_view(TARGET, a_scope(SCOPE_UA)) is True
    assert view.read_text(encoding="utf-8").endswith(
        f"{json.dumps(SCOPE_UA)}\n~~~\nsource: scope\n{HINT}\n")
