"""S9-B.4 — ``mcp serve`` takes its target from ``$BUGHUNTER_TARGET`` (PLAN §S9-B.4, S9-B.8; I225).

The positional of ``mcp serve`` ALONE is optional: present (even empty) it wins and the env is
not read; absent, the PROCESS env is read FIRST — before ``.env`` is loaded — and used as is;
neither, or empty => ``MCP_TARGET_MISSING`` on stderr, exit 2, stdout empty, nothing loaded nor
created. Every other command (``recon``, ``mcp doctor``, ...) keeps a mandatory positional and
ignores the env.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
from typing import Any

import pytest

from bughunter import cli, config
from bughunter.cli import MCP_TARGET_ENV, MCP_TARGET_MISSING, main
from bughunter.mcp import InMemoryTransport
from test_s9_user_agent import tree

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
TARGET_ENV = "BUGHUNTER_" + "TARGET"     # spelled apart: the guard below scans src/ only
MISSING = "error: mcp serve needs a target: pass <target> or set BUGHUNTER_TARGET\n"
NO_SCOPE = "error: mcp serve refuses to start without a loaded scope.\n"


@pytest.fixture
def cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A virgin CWD (the workspace root). ``BUGHUNTER_TARGET`` is registered with monkeypatch
    THEN removed, so anything a buggy ``.env`` load adds to ``os.environ`` is undone."""
    root = tmp_path / "ws"
    root.mkdir()
    monkeypatch.chdir(root)
    for var in (TARGET_ENV, "BUGHUNTER_STATE_DIR", "BUGHUNTER_USER_AGENT", "BUGHUNTER_RPS"):
        monkeypatch.setenv(var, "")
        monkeypatch.delenv(var)
    return root


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = main(["mcp", "serve", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


class Seen:
    """Spies on what follows the glue: ``load_dotenv`` and the target ``cmd_mcp_serve`` keeps
    (``_mcp_runner_tools`` is its next step; returning ``None`` stops the command there)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.dotenv = 0
        self.targets: list[str] = []
        real = config.load_dotenv

        def dotenv(*a: Any, **k: Any) -> None:
            self.dotenv += 1
            real(*a, **k)

        def runner_tools(args: argparse.Namespace) -> None:
            self.targets.append(args.target)

        monkeypatch.setattr(config, "load_dotenv", dotenv)
        monkeypatch.setattr(cli, "_mcp_runner_tools", runner_tools)


def test_i225_the_frozen_contract() -> None:
    assert MCP_TARGET_ENV == TARGET_ENV
    assert MCP_TARGET_MISSING + "\n" == MISSING


@pytest.mark.parametrize("env", [None, "", "from-env"], ids=["no-env", "empty-env", "env"])
@pytest.mark.parametrize("positional", ["lab", " lab ", "-"], ids=["plain", "spaces", "dash"])
def test_i225_the_positional_wins_over_the_env(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        env: str | None, positional: str) -> None:
    if env is not None:
        monkeypatch.setenv(TARGET_ENV, env)
    seen = Seen(monkeypatch)
    argv = ["--", positional] if positional.startswith("-") else [positional]
    assert run(capsys, *argv)[0] == 2
    assert seen.targets == [positional] and seen.dotenv == 1


@pytest.mark.parametrize("env", [None, "", "from-env", " from-env "],
                         ids=["no-env", "empty-env", "env", "spaces-env"])
def test_i225_an_empty_positional_wins_too_and_means_no_target(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        env: str | None) -> None:
    if env is not None:
        monkeypatch.setenv(TARGET_ENV, env)
    seen = Seen(monkeypatch)
    assert run(capsys, "") == (2, "", MISSING)
    assert (seen.targets, seen.dotenv) == ([], 0)
    assert tree(cwd) == {}


@pytest.mark.parametrize("value", ["lab", " lab ", "lab\t", "${BUGHUNTER_TARGET}", " "],
                         ids=["plain", "spaces", "tab", "placeholder", "blank"])
def test_i225_the_env_alone_is_used_as_is(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        value: str) -> None:
    """No strip, no normalisation, no placeholder detection (hyp. 476): a blank value is a
    target name like any other (its ``scope.json`` is then simply absent)."""
    monkeypatch.setenv(TARGET_ENV, value)
    seen = Seen(monkeypatch)
    assert run(capsys)[0] == 2
    assert seen.targets == [value] and seen.dotenv == 1


@pytest.mark.parametrize("env", [None, ""], ids=["unset", "empty"])
def test_i225_no_target_at_all_is_refused_and_nothing_is_loaded_nor_created(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        env: str | None) -> None:
    if env is not None:
        monkeypatch.setenv(TARGET_ENV, env)
    seen = Seen(monkeypatch)
    assert run(capsys) == (2, "", MISSING)
    assert run(capsys, "--enable-mutation") == (2, "", MISSING)
    assert (seen.targets, seen.dotenv) == ([], 0)
    assert tree(cwd) == {}


def test_i225_a_dotenv_never_picks_the_target(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """``.env`` carries ``BUGHUNTER_TARGET`` and that target HAS a scope: still refused, the
    file is not even loaded (the env is read before ``load_dotenv``, hyp. 475)."""
    dotenv = cwd / ".env"
    dotenv.write_text(f"{TARGET_ENV}=lab\n", encoding="utf-8")
    scope = config.scope_path("lab")
    scope.parent.mkdir(parents=True)
    scope.write_text(json.dumps({"assets": ["lab.example"], "exclusions": []}), encoding="utf-8")
    before = tree(cwd)
    seen = Seen(monkeypatch)
    assert run(capsys) == (2, "", MISSING)
    assert (seen.targets, seen.dotenv) == ([], 0)
    assert TARGET_ENV not in os.environ
    assert tree(cwd) == before


def test_i225_a_dotenv_does_not_override_the_env_target(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    (cwd / ".env").write_text(f"{TARGET_ENV}=from-dotenv\n", encoding="utf-8")
    monkeypatch.setenv(TARGET_ENV, "from-env")
    seen = Seen(monkeypatch)
    assert run(capsys)[0] == 2
    assert seen.targets == ["from-env"]


def test_i225_the_env_target_reaches_the_real_checks(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Unspied: the env target goes through the unchanged ``scope.json`` check (named as is in
    the hint) and nothing is created on that refusal."""
    monkeypatch.setenv(TARGET_ENV, " lab ")
    code, out, err = run(capsys)
    assert (code, out) == (2, "")
    assert err.startswith(NO_SCOPE) and "`bughunter recon  lab `" in err
    assert tree(cwd) == {}


def test_i225_the_env_target_serves(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """``BUGHUNTER_TARGET`` alone => the server starts on that workspace and answers."""
    monkeypatch.setenv(TARGET_ENV, "lab.example")
    path = config.scope_path("lab.example")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"assets": ["lab.example"], "exclusions": [],
                                "user_agent": "glue-test/1.0"}), encoding="utf-8")
    transports: list[InMemoryTransport] = []

    def transport() -> InMemoryTransport:
        transports.append(InMemoryTransport(
            [{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}]))
        return transports[-1]

    monkeypatch.setattr(cli, "StdioTransport", transport)
    code, out, err = run(capsys)
    assert (code, out) == (0, "")
    assert "bughunter mcp: target=lab.example " in err
    (sent,) = transports[0].sent
    assert "http_probe" in {t["name"] for t in sent["result"]["tools"]}


@pytest.mark.parametrize("argv", [["recon"], ["mcp", "doctor"], ["hunt"], ["user-agent"]],
                         ids=["recon", "mcp-doctor", "hunt", "user-agent"])
def test_i225_other_commands_keep_a_mandatory_positional(
        cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        argv: list[str]) -> None:
    monkeypatch.setenv(TARGET_ENV, "lab")
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2
    assert "the following arguments are required: target" in capsys.readouterr().err
    assert tree(cwd) == {}


def test_i225_the_help_names_the_env_default(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["mcp", "serve", "--help"])
    assert "(default: $BUGHUNTER_TARGET)" in " ".join(capsys.readouterr().out.split())


# --- static guards -------------------------------------------------------------------------

def test_i225_only_cli_py_names_the_env_variable() -> None:
    holders = sorted(p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")
                     if TARGET_ENV in p.read_text(encoding="utf-8"))
    assert holders == ["cli.py"]


def _cli_tree() -> ast.Module:
    return ast.parse((SRC / "cli.py").read_text(encoding="utf-8"))


def test_i225_the_name_lives_only_in_the_two_frozen_constants() -> None:
    """Every string literal of cli.py carrying the name is the value of ``MCP_TARGET_ENV`` or
    ``MCP_TARGET_MISSING``: no second lookup of the variable can be spelled."""
    owners: list[str] = []
    for node in ast.walk(_cli_tree()):
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            value = node.value
            if isinstance(value, ast.Constant) and TARGET_ENV in str(value.value):
                owners.append(node.target.id)
    literals = [n for n in ast.walk(_cli_tree())
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and TARGET_ENV in n.value]
    assert sorted(owners) == ["MCP_TARGET_ENV", "MCP_TARGET_MISSING"]
    assert len(literals) == 2


def test_i225_the_env_is_read_first_in_cmd_mcp_serve() -> None:
    """The first statement after the docstring reads ``MCP_TARGET_ENV`` (before
    ``_refuse_routing`` and ``load_dotenv``); the env is looked up nowhere else in cli.py."""
    (fn,) = [n for n in ast.walk(_cli_tree())
             if isinstance(n, ast.FunctionDef) and n.name == "cmd_mcp_serve"]
    first = fn.body[1]
    assert isinstance(first, ast.Assign)
    assert "MCP_TARGET_ENV" in {n.id for n in ast.walk(first) if isinstance(n, ast.Name)}
    uses = [n for n in ast.walk(_cli_tree())
            if isinstance(n, ast.Name) and n.id == "MCP_TARGET_ENV"
            and isinstance(n.ctx, ast.Load)]
    assert len(uses) == 2                    # the lookup and the --help text
