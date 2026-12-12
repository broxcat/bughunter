"""S5 — CWD-independent roots and the ``bughunter_<target>/`` workspace (PLAN « Incrément S5 »).

I119 virgin workspace, I120 cards outside the CWD, I121 VPS non-regression, I122 XDG roots,
I123 the ``scope.md`` view, I124 ``child_env``, I125 no migration. Every test runs from a
fresh CWD under ``tmp_path``; the XDG roots point under ``tmp_path`` (conftest); recon is
offline (sockets refused, the recon subprocess boundary is a fake ``katana``).
"""

from __future__ import annotations

import ast
import json
import os
import socket
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from bughunter import config
from bughunter.cli import main
from bughunter.mcp.runtime import McpRuntime
from bughunter.runner import supervisor
from bughunter.runner.supervisor import PopenSpawner, child_env
from bughunter.security import StopFlag, detect_scope_asset
from bughunter.security.policy import TimeWindow
from bughunter.security.scope import Scope
from bughunter.tools.base import RunCtx, write_raw
from bughunter.tools.recon.external import CommandResult

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
TARGET = "example.com"
WS = "bughunter_example.com"
CRAWLED = "https://example.com/found/1"


class _KatanaOnly:
    """The recon subprocess boundary: only ``katana`` exists and "finds" one in-scope URL."""

    def available(self, tool: str) -> bool:
        return tool == "katana"

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        return CommandResult(present=True, returncode=0, stdout=CRAWLED + "\n", stderr="")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise OSError("network disabled in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr("bughunter.orchestrator.recon_pipeline.SubprocessRunner", _KatanaOnly)


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A virgin CWD, ``BUGHUNTER_STATE_DIR`` absent (XDG roots: conftest, under tmp_path)."""
    cwd = tmp_path / "ws"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.delenv("BUGHUNTER_STATE_DIR", raising=False)
    return cwd


def xdg_runner(tmp_path: Path) -> Path:
    return tmp_path / "xdg-state" / "bughunter"


def tree(root: Path) -> dict[str, bytes | None]:
    """Every entry under ``root`` (relative posix path -> bytes, ``None`` for a directory)."""
    return {p.relative_to(root).as_posix(): (None if p.is_dir() else p.read_bytes())
            for p in sorted(root.rglob("*"))}


def files_text(root: Path) -> str:
    return "\n".join(p.read_bytes().decode("utf-8", "replace")
                     for p in sorted(root.rglob("*")) if p.is_file())


def raw_refs(value: Any) -> list[str]:
    """Every string under a key ending in ``raw_ref`` in a JSON value (nested)."""
    found: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).endswith("raw_ref") and isinstance(v, str) and v:
                found.append(v)
            found += raw_refs(v)
    elif isinstance(value, list):
        for v in value:
            found += raw_refs(v)
    return found


# --- I119 virgin workspace --------------------------------------------------------------------

def test_i119_recon_in_a_virgin_workspace(ws: Path, tmp_path: Path,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["recon", TARGET]) == 0
    out = capsys.readouterr()
    assert (ws / "workspaces" / WS / "scope.json").is_file()
    assert (ws / "workspaces" / WS / "scope.md").is_file()
    assert [p.name for p in ws.iterdir()] == ["workspaces"]  # nothing else in the CWD
    assert [p.name for p in (ws / "workspaces").iterdir()] == [WS]
    assert not (ws / "state").exists() and not (ws / "models").exists()
    assert not any(p.name == ".runner" for p in ws.rglob("*"))
    assert list((ws / "workspaces" / WS / "raw" / "katana").iterdir())  # raw evidence inside
    # stdout paths stay relative; nothing of the HOME / tmp path anywhere on disk or output
    assert f"-> workspaces/{WS}/endpoints.jsonl" in out.out
    assert str(tmp_path) not in out.out + out.err
    assert str(tmp_path) not in files_text(ws)
    refs: list[str] = []
    for ledger in (ws / "workspaces" / WS).glob("*.jsonl"):
        for line in ledger.read_text(encoding="utf-8").splitlines():
            refs += raw_refs(json.loads(line))
    ctx = RunCtx(target=TARGET, raw_dir=config.raw_dir(TARGET), tool_output_max_tokens=64,
                 count_tokens=len)
    refs.append(write_raw(ctx, "katana", "x", "txt"))       # the ref a tool hands the ledgers
    assert refs
    for ref in refs:
        assert ref.startswith(f"workspaces/{WS}/raw/") and str(tmp_path) not in ref, ref
        assert not Path(ref).is_absolute()


def test_i119_resolvers_are_relative_without_the_variable(ws: Path) -> None:
    assert config.workspace_root() == Path("workspaces")
    assert config.target_dir("t") == Path("workspaces/bughunter_t")
    assert config.target_dir("*.example.com") == Path("workspaces/bughunter_example.com")
    assert config.bench_dir() == Path("workspaces/bughunter_bench")
    assert config.scope_view_path("t") == Path("workspaces/bughunter_t") / "scope.md"


def test_i119_resolvers_create_nothing(ws: Path, tmp_path: Path) -> None:
    before = tree(tmp_path)
    for fn in (config.workspace_root, config.bench_dir, config.runner_state_root,
               config.user_config_dir, config.models_dir, config.xdg_state_home):
        fn()
    config.target_dir(TARGET)
    config.scope_view_path(TARGET)
    assert tree(tmp_path) == before


# --- I120 cards outside the CWD ---------------------------------------------------------------

def _listed_cards(out: str) -> list[str]:
    block = out.split("model cards:\n", 1)[1].split("external recon tools:", 1)[0]
    return [line.split(": ", 1)[0].removeprefix("  - ") for line in block.splitlines()
            if line.startswith("  - ")]


@pytest.mark.parametrize("command", ["status", "doctor"])
def test_i120_cards_come_from_the_repo_never_the_cwd(
        ws: Path, command: str, capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter import doctor

    monkeypatch.setattr(doctor, "bootstrap_checks", lambda cwd, url: [])
    (ws / "models").mkdir()
    (ws / "models" / "decoy.yaml").write_text("id: decoy\n", encoding="utf-8")
    assert main([command]) == 0
    listed = _listed_cards(capsys.readouterr().out)
    shipped = sorted(str(p) for p in (REPO / "models").glob("*.yaml"))
    assert listed == shipped and shipped
    assert config.models_dir() == REPO / "models"


def test_i120_mcp_runtime_default_models_dir(ws: Path) -> None:
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[])
    runtime = McpRuntime(target=TARGET, scope=scope, guard=config.build_guard(scope, TARGET))
    try:
        assert runtime.models_dir == config.models_dir() == REPO / "models"
    finally:
        runtime.close()


def _fake_install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, pyproject: bool,
                  repo_models: bool) -> Path:
    """Relocate ``config.__file__`` to ``<root>/lib/bughunter/config.py`` (parents[2] = root)
    and, since S5-B lists the embedded copy too (§S5.10.5), the package's embedded folders."""
    from bughunter import assets

    root = tmp_path / "install"
    pkg = root / "lib" / "bughunter"
    pkg.mkdir(parents=True)
    if pyproject:
        (root / "pyproject.toml").write_text("", encoding="utf-8")
    if repo_models:
        (root / "models").mkdir()
    monkeypatch.setattr(config, "__file__", str(pkg / "config.py"))
    monkeypatch.setattr(assets, "embedded_dir", lambda kind: pkg / kind)
    return pkg


def test_i120_outside_a_checkout_falls_back_to_the_package(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    pkg = _fake_install(tmp_path, monkeypatch, pyproject=False, repo_models=True)
    assert config.models_dir() == pkg / "models"            # no pyproject: repo/models ignored
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert _listed_cards(out) == [] and "(none found" in out   # absent => zero card, exit 0
    (pkg / "models").mkdir()
    (pkg / "models" / "embedded.yaml").write_text("x: 1\n", encoding="utf-8")
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert _listed_cards(out) == [str(pkg / "models" / "embedded.yaml")]
    assert "[embedded]" in out and "[checkout]" not in out     # S5-B: a wheel has no checkout


def test_i120_checkout_without_models_falls_back_to_the_package(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pkg = _fake_install(tmp_path, monkeypatch, pyproject=True, repo_models=False)
    assert config.models_dir() == pkg / "models"
    _fake_install(tmp_path / "b", monkeypatch, pyproject=True, repo_models=True)
    assert config.models_dir() == tmp_path / "b" / "install" / "models"


# --- I121 VPS non-regression ------------------------------------------------------------------

@pytest.mark.parametrize("absolute", [True, False])
def test_i121_the_variable_roots_everything(ws: Path, tmp_path: Path, absolute: bool,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    value = str(tmp_path / "vps") if absolute else "rel/vps"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", value)
    d = Path(value)
    seen = []
    for cwd in (ws, tmp_path):
        monkeypatch.chdir(cwd)
        assert config.workspace_root() == config.runner_state_root() == d
        assert config.target_dir("t") == d / "bughunter_t"
        assert config.bench_dir() == d / "bughunter_bench"
        kill = config.default_halts("t").kill
        assert d / ".runner" / "KILL" in kill.paths and d / "bughunter_t" / "KILL" in kill.paths
        seen.append((config.target_dir("t"), config.runner_state_root(), config.bench_dir()))
    assert seen[0] == seen[1]


def test_i121_recon_and_kill_land_under_the_variable(ws: Path, tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    d = tmp_path / "vps"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(d))
    assert main(["recon", TARGET]) == 0
    assert (d / WS / "scope.json").is_file() and (d / WS / "scope.md").is_file()
    assert main(["runner", "kill"]) == 0
    assert (d / ".runner" / "KILL").is_file()
    assert list(ws.iterdir()) == []
    assert not xdg_runner(tmp_path).exists()


def test_i121_an_empty_variable_counts_as_unset(ws: Path, tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", "")
    assert config.workspace_root() == Path("workspaces")
    assert config.runner_state_root() == xdg_runner(tmp_path)


# --- I122 XDG roots ---------------------------------------------------------------------------

def test_i122_runner_kill_writes_under_xdg_never_the_cwd(ws: Path, tmp_path: Path) -> None:
    assert main(["runner", "kill"]) == 0
    assert (xdg_runner(tmp_path) / ".runner" / "KILL").is_file()
    assert list(ws.iterdir()) == []
    assert main(["recon", TARGET]) == 14                  # the XDG flag stops an attended run
    assert main(["runner", "unkill"]) == 0
    assert not (tmp_path / "xdg-config").exists()


def test_i122_unattended_halts_and_runner_use_the_xdg_root(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = xdg_runner(tmp_path)
    halts = config.unattended_halts(TARGET, stop=StopFlag(), requests_per_hour=10,
                                    tokens_per_24h=10, llm_calls_per_24h=10, cost=(1, "USD"))
    assert halts.hourly is not None and halts.meter is not None and halts.cost is not None
    assert halts.hourly.path == root / ".runner" / "reqcap" / "example.com.json"
    assert halts.meter.path == root / ".runner" / "meter.json"
    assert halts.cost.path == root / ".runner" / "cost.json"
    roots: list[Path] = []

    def acquire(state_root: Path) -> None:
        roots.append(state_root)

    monkeypatch.setattr(supervisor.RunnerLock, "acquire", staticmethod(acquire))
    assert supervisor.run_runner(Any, Any) == 13  # type: ignore[arg-type]
    assert roots == [root.absolute()]
    assert list(ws.iterdir()) == []


@pytest.mark.parametrize("xdg", ["", "relative/state"])
def test_i122_relative_or_empty_xdg_is_ignored(ws: Path, tmp_path: Path, xdg: str,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", xdg)
    monkeypatch.setenv("XDG_CONFIG_HOME", xdg)
    home = tmp_path / "home"
    assert config.xdg_state_home() == home / ".local" / "state"
    assert config.runner_state_root() == home / ".local" / "state" / "bughunter"
    assert config.user_config_dir() == home / ".config" / "bughunter"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    assert config.user_config_dir() == tmp_path / "cfg" / "bughunter"


def test_i122_state_root_is_gone() -> None:
    assert hasattr(config, "state_root") is False


def test_i122_user_config_dir_is_never_created(ws: Path, tmp_path: Path,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["recon", TARGET], ["status"], ["runner", "kill"], ["runner", "unkill"]):
        main(argv)
    assert not (tmp_path / "xdg-config").exists()


# --- I123 the scope.md view -------------------------------------------------------------------

# S9.5(1): the fixed last line of the User-Agent section (no target name).
UA_HINT = ("set with `bughunter user-agent <target> --set <UA>` (stored in scope.json; "
           "editing this file has no effect)\n")

GOLDEN_FULL = """\
<!-- Generated from scope.json by bughunter. Do not edit: scope.json is authoritative. -->
# Scope

## Assets (3)
~~~text
DOMAIN "example.com"
WILDCARD_DOMAIN "*.example.org"
URL "https://app.example.net/api"
~~~

## Exclusions (2)
~~~text
"admin.example.com"
"https://app.example.net/api/private"
~~~

## Time windows (2)
~~~text
09:00-18:00 Europe/Paris
22:00-06:00 UTC
~~~

## User-Agent (read-only)
~~~text
"t/1.0"
~~~
source: env
""" + UA_HINT

GOLDEN_EMPTY = """\
<!-- Generated from scope.json by bughunter. Do not edit: scope.json is authoritative. -->
# Scope

## Assets (1)
~~~text
CIDR "10.0.0.0/8"
~~~

## Exclusions (0)
(none)

## User-Agent (read-only)
~~~text
"t/1.0"
~~~
source: env
""" + UA_HINT

UA_SHOWN: tuple[str, config.UaSource] = ("t/1.0", "env")  # S9.5: the caller resolves


def _full_scope() -> Scope:
    return Scope(
        assets=[detect_scope_asset(a) for a in
                ("example.com", "*.example.org", "https://app.example.net/api")],
        exclusions=["admin.example.com", "https://app.example.net/api/private"],
        time_windows=(TimeWindow("09:00", "18:00", "Europe/Paris"),
                      TimeWindow("22:00", "06:00", "UTC")))


def test_i123_exact_rendering() -> None:
    assert config.render_scope_md(_full_scope(), UA_SHOWN) == GOLDEN_FULL
    empty = Scope(assets=[detect_scope_asset("10.0.0.0/8")], exclusions=[])
    assert config.render_scope_md(empty, UA_SHOWN) == GOLDEN_EMPTY


def test_i123_rendering_ignores_tz_and_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    first = config.render_scope_md(_full_scope(), UA_SHOWN).encode()
    monkeypatch.setenv("TZ", "Pacific/Kiritimati")
    time.tzset()
    monkeypatch.setattr(time, "time", lambda: 4_000_000_000.0)
    try:
        assert config.render_scope_md(_full_scope(), UA_SHOWN).encode() == first
    finally:
        monkeypatch.undo()
        time.tzset()


@pytest.mark.parametrize("value", ["a\nb", "~~~", "x\n~~~\n# Scope", "café.example",
                                   "‮evil", "tab\there", "\x00nul"])
def test_i123_values_are_escaped(value: str) -> None:
    scope = Scope(assets=[detect_scope_asset("example.com")], exclusions=[value])
    text = config.render_scope_md(scope, UA_SHOWN)
    lines = text.split("\n")
    assert all(line.isascii() for line in lines)
    assert lines.count("~~~text") == 3 and lines.count("~~~") == 3
    body = lines[lines.index("## Exclusions (1)") + 2]
    assert body == json.dumps(value) and json.loads(body) == value


def _scope_json(ws: Path) -> Path:
    return ws / "workspaces" / WS / "scope.json"


def test_i123_second_command_does_not_rewrite(ws: Path) -> None:
    assert main(["recon", TARGET]) == 0
    view = ws / "workspaces" / WS / "scope.md"
    st = view.stat()
    scope_bytes = _scope_json(ws).read_bytes()
    assert main(["recon", TARGET]) == 0
    st2 = view.stat()
    assert (st2.st_ino, st2.st_mtime_ns) == (st.st_ino, st.st_mtime_ns)
    assert _scope_json(ws).read_bytes() == scope_bytes
    scope = config.resolve_scope(TARGET, create=False)
    assert view.read_text(encoding="utf-8") == config.render_scope_md(
        scope, config.resolve_user_agent(scope))


def test_i123_edited_scope_refreshes_the_view(ws: Path) -> None:
    assert main(["recon", TARGET]) == 0
    edited = json.dumps({"assets": [TARGET], "exclusions": ["admin.example.com"]})
    _scope_json(ws).write_text(edited, encoding="utf-8")
    assert main(["recon", TARGET]) == 0
    view = (ws / "workspaces" / WS / "scope.md").read_text(encoding="utf-8")
    assert '"admin.example.com"' in view and "## Exclusions (1)" in view
    assert _scope_json(ws).read_text(encoding="utf-8") == edited


def test_i123_invalid_scope_keeps_the_view(ws: Path, tmp_path: Path,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["recon", TARGET]) == 0
    view = ws / "workspaces" / WS / "scope.md"
    before = view.read_bytes()
    _scope_json(ws).write_text("{not json", encoding="utf-8")
    capsys.readouterr()
    code = main(["recon", TARGET])
    err = capsys.readouterr().err
    view.unlink()                                          # same error without any view
    assert (code, err) == (main(["recon", TARGET]), capsys.readouterr().err)
    assert code == 2 and "invalid scope.json" in err
    assert not view.exists()
    view.write_bytes(before)
    main(["recon", TARGET])
    assert view.read_bytes() == before


def _recon_outcome(capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(["recon", TARGET])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_i123_unwritable_view_changes_nothing(ws: Path, tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    normal = _recon_outcome(capsys)
    for name in ("dir", "readonly"):
        other = tmp_path / name
        other.mkdir()
        monkeypatch.chdir(other)
        (other / "workspaces" / WS).mkdir(parents=True)
        if name == "dir":
            (other / "workspaces" / WS / "scope.md").mkdir()     # a directory where the view goes
        else:  # a read-only folder, emulated (root ignores mode bits): the write is refused
            def refuse(path: Path, text: str) -> None:
                raise PermissionError(13, "Permission denied")
            monkeypatch.setattr("bughunter.memory.durable.atomic_write_text", refuse)
        assert _recon_outcome(capsys) == normal, name
        assert _recon_outcome(capsys)[0] == normal[0]
        assert (other / "workspaces" / WS / "scope.json").is_file()
        assert not (other / "workspaces" / WS / "scope.md").is_file()


def test_i123_write_scope_view_contract(ws: Path) -> None:
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[])
    (ws / "workspaces" / WS).mkdir(parents=True)
    assert config.write_scope_view(TARGET, scope) is True
    assert config.write_scope_view(TARGET, scope) is False          # identical => untouched
    view = ws / "workspaces" / WS / "scope.md"
    view.write_bytes(b"\xff\xfe")                                     # undecodable => False
    assert config.write_scope_view(TARGET, scope) is False
    view.unlink()
    view.symlink_to(ws / "elsewhere.md")
    shown = config.resolve_user_agent(scope)
    (ws / "elsewhere.md").write_text(config.render_scope_md(scope, shown), encoding="utf-8")
    assert config.write_scope_view(TARGET, scope) is True            # not regular => rewritten
    assert not view.is_symlink() and view.read_text(encoding="utf-8") == \
        config.render_scope_md(scope, shown)


def test_i123_unattended_and_runner_paths_never_write_the_view() -> None:
    """The writers are a CLOSED list (``ensure_scope_file``, ``resolve_scope``); the view's
    name appears in ``src/`` only at its definitions; runner modules load scope directly; the
    unattended resume loads it with ``view=False``."""
    callers: set[str] = set()
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(SRC).as_posix()
        if rel != "config.py":
            assert "scope.md" not in text and "SCOPE_VIEW_NAME" not in text, rel
            assert "write_scope_view" not in text and "render_scope_md" not in text, rel
        if rel.startswith("runner/"):
            assert "resolve_scope" not in text and "ensure_scope_file" not in text, rel
        tree_ = ast.parse(text)
        for fn in ast.walk(tree_):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                            and node.func.id == "write_scope_view"):
                        callers.add(f"{rel}:{fn.name}")
    assert callers == {"config.py:ensure_scope_file", "config.py:resolve_scope"}
    cfg = (SRC / "config.py").read_text(encoding="utf-8")
    assert cfg.count("scope.md") == 1 and cfg.count("SCOPE_VIEW_NAME") == 2
    cli_src = (SRC / "cli.py").read_text(encoding="utf-8")
    unattended = cli_src.split("def _cmd_campaign_resume_unattended", 1)[1].split("\ndef ", 1)[0]
    assert "_campaign_scope(args.target, view=False)" in unattended


def test_i123_direct_load_scope_paths_write_no_view(ws: Path) -> None:
    from bughunter.cli import _campaign_scope

    (ws / "workspaces" / WS).mkdir(parents=True)
    _scope_json(ws).write_text(json.dumps({"assets": [TARGET], "exclusions": []}),
                               encoding="utf-8")
    assert _campaign_scope(TARGET, view=False) is not None
    assert not (ws / "workspaces" / WS / "scope.md").exists()
    assert _campaign_scope(TARGET) is not None              # attended: the view appears
    assert (ws / "workspaces" / WS / "scope.md").is_file()


# --- I124 child_env ---------------------------------------------------------------------------

@pytest.mark.parametrize(("base", "expected"), [
    ({"PATH": "/bin", "BUGHUNTER_STATE_DIR": "rel/x"},
     {"PATH": "/bin", "BUGHUNTER_STATE_DIR": str(Path("rel/x").absolute())}),
    ({"PATH": "/bin", "BUGHUNTER_STATE_DIR": "/abs/x"},
     {"PATH": "/bin", "BUGHUNTER_STATE_DIR": "/abs/x"}),
    ({"PATH": "/bin", "HOME": "/h", "XDG_STATE_HOME": "/s"},
     {"PATH": "/bin", "HOME": "/h", "XDG_STATE_HOME": "/s"}),
    ({"PATH": "/bin", "BUGHUNTER_STATE_DIR": ""}, {"PATH": "/bin", "BUGHUNTER_STATE_DIR": ""}),
    ({}, {}),
])
def test_i124_child_env(base: dict[str, str], expected: dict[str, str]) -> None:
    snapshot = dict(base)
    assert child_env(base) == expected
    assert base == snapshot                                   # a copy, never mutated


def test_i124_child_env_defaults_to_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BUGHUNTER_STATE_DIR", raising=False)
    assert child_env() == dict(os.environ)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", "rel/y")
    assert child_env()["BUGHUNTER_STATE_DIR"] == str(Path("rel/y").absolute())


def test_i124_spawner_never_passes_a_cwd() -> None:
    calls: list[dict[str, Any]] = []

    class Proc:
        pid = 4242

    def popen(argv: list[str], **kw: Any) -> Proc:
        calls.append(kw)
        return Proc()

    argv = [sys.executable, "-m", "bughunter", "--model", "/c.yaml", "campaign", "resume",
            "a.example", "--unattended", "--runner-config", "/r.yaml"]
    PopenSpawner(popen).start(argv, child_env({"PATH": "/bin"}))
    assert calls and all("cwd" not in kw for kw in calls)


# --- I125 no migration ------------------------------------------------------------------------

def test_i125_old_state_is_neither_read_nor_touched(ws: Path, tmp_path: Path,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    old = ws / "state"
    (old / TARGET).mkdir(parents=True)
    (old / TARGET / "scope.json").write_text(
        json.dumps({"assets": ["other.example"], "exclusions": []}), encoding="utf-8")
    (old / ".runner").mkdir()
    (old / ".runner" / "KILL").write_text("{}\n", encoding="utf-8")
    before = tree(old)
    capsys.readouterr()
    assert main(["recon", TARGET]) == 0                   # the old KILL stops nothing
    err = capsys.readouterr().err
    new = ws / "workspaces" / WS / "scope.json"
    assert json.loads(new.read_text(encoding="utf-8"))["assets"] == [TARGET]
    assert tree(old) == before
    assert "state" not in err and TARGET not in err
    assert sorted(p.name for p in ws.iterdir()) == ["state", "workspaces"]


# --- review fixes: aliases of a target flag, real-process XDG root, unattended journal ----------

ACME = "bughunter_acme"


def test_unkill_refuses_an_alias_of_a_target_flag_without_the_variable(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    flag = ws / "workspaces" / ACME / "KILL_LLM"       # the target's LLM stop, engaged
    flag.parent.mkdir(parents=True)
    flag.write_text("posed by hand\n", encoding="utf-8")
    monkeypatch.setenv("BUGHUNTER_KILL_FILE", f"workspaces/{ACME}/KILL_LLM")
    assert main(["runner", "unkill"]) == 2
    assert "nothing was lifted" in capsys.readouterr().err
    assert flag.read_text(encoding="utf-8") == "posed by hand\n"


def test_kill_skips_an_alias_of_a_target_flag_as_with_the_variable(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    outcomes = []
    for variable in (False, True):
        root = tmp_path / "vps" if variable else ws / "workspaces"
        if variable:
            monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(root))
        (root / ACME).mkdir(parents=True)
        alias = root / ACME / "KILL"                   # the OTHER family's target flag
        monkeypatch.setenv("BUGHUNTER_LLM_KILL_FILE",
                           str(alias) if variable else f"workspaces/{ACME}/KILL")
        capsys.readouterr()
        code = main(["runner", "kill", "--llm"])
        err = capsys.readouterr().err
        assert not alias.exists()                       # the alias is skipped, never created
        assert (config.runner_state_root() / ".runner" / "KILL_LLM").is_file()  # default: yes
        outcomes.append((code, err))
    assert outcomes[0] == outcomes[1]
    code, err = outcomes[0]
    assert code == 1 and err.count("\n") == 1
    assert err.startswith("error: cannot engage the LLM stop at $BUGHUNTER_LLM_KILL_FILE: ")


def test_runner_kill_in_a_real_process_uses_the_xdg_root(tmp_path: Path) -> None:
    import subprocess

    cwd, xdg = tmp_path / "cwd", tmp_path / "xdg"
    cwd.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("BUGHUNTER_")}
    env.update(XDG_STATE_HOME=str(xdg), PYTHONPATH=str(SRC.parent),
               PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([sys.executable, "-m", "bughunter", "runner", "kill"], cwd=cwd,
                          env=env, capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0, proc.stderr
    assert (xdg / "bughunter" / ".runner" / "KILL").is_file()
    assert list(cwd.iterdir()) == []


def test_an_unattended_resume_journals_under_the_xdg_root(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import dataclasses
    import shutil

    from _unattended_rig import HOST as RIG_HOST
    from _unattended_rig import make_rig

    rig = make_rig(tmp_path / "ws", monkeypatch)
    monkeypatch.delenv("BUGHUNTER_STATE_DIR")         # no variable: workspace = ./workspaces
    cwd = tmp_path / "ws"
    tdir = cwd / "workspaces" / f"bughunter_{RIG_HOST}"
    (cwd / "workspaces").mkdir()
    shutil.move(str(rig.tdir), str(tdir))
    rig.state.rmdir()
    rig = dataclasses.replace(rig, state=cwd / "workspaces", tdir=tdir)
    assert config.target_dir(RIG_HOST).absolute() == tdir
    rig.ready_to_hunt()
    assert rig.unattended() in (0, 11) and rig.target.seen
    journal = tmp_path / "xdg-state" / "bughunter" / ".runner" / "requests" / f"{RIG_HOST}.jsonl"
    assert journal.is_file() and journal.read_text(encoding="utf-8")
    assert not any(p.name == ".runner" for p in cwd.rglob("*"))
    assert not (cwd / "state").exists()


# --- S10-WS: per-target folders under ./workspaces/ (I312, I314, I315, I316) ------------------

def _named_workspaces(root: Path) -> list[Path]:
    return [p for p in root.rglob("*") if p.name == "workspaces"] if root.exists() else []


@pytest.mark.parametrize("absolute", [True, False])
def test_i312_the_override_adds_no_workspaces_level(ws: Path, tmp_path: Path, absolute: bool,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    value = str(tmp_path / "vps") if absolute else "st"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", value)
    d = Path(value)
    assert config.workspace_root() == d
    assert config.target_dir("t") == d / "bughunter_t"
    assert config.bench_dir() == d / "bughunter_bench"
    assert main(["recon", TARGET]) == 0
    assert (d / WS / "scope.json").is_file()
    assert _named_workspaces(ws) == [] and _named_workspaces(d) == []
    assert not (ws / "workspaces").exists()


def test_i314_resolvers_and_a_refused_notebook_create_nothing(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config.workspace_root()
    config.target_dir("t")
    config.bench_dir()
    config.scope_view_path("t")
    assert list(ws.iterdir()) == []
    assert main(["notebook", TARGET]) == 2                # no workspace yet: refused
    assert list(ws.iterdir()) == [] and not (ws / "workspaces").exists()


def test_i315_a_root_level_workspace_is_neither_migrated_nor_touched(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    marker = json.dumps({"assets": ["marker.example"], "exclusions": []})
    (ws / WS).mkdir()
    (ws / WS / "scope.json").write_text(marker, encoding="utf-8")
    (ws / "state").mkdir()
    (ws / "state" / "x").write_text("old\n", encoding="utf-8")
    old_ws, old_state = tree(ws / WS), tree(ws / "state")
    assert main(["recon", TARGET]) == 0
    assert tree(ws / WS) == old_ws and tree(ws / "state") == old_state
    new = (ws / "workspaces" / WS / "scope.json").read_text(encoding="utf-8")
    assert new != marker and json.loads(new)["assets"] == [TARGET]
    assert sorted(p.name for p in ws.iterdir()) == sorted([WS, "state", "workspaces"])


def test_i316_gitignore_keeps_the_legacy_lines_and_adds_workspaces() -> None:
    lines = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    for line in ("workspaces/", "bughunter_*/", "state/"):
        assert line in lines, line
