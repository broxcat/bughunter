"""I241 (PLAN §S9-D.3(9)): the terminal assistant asks EVERYTHING before writing, takes the key
through ``getpass`` only, and builds the same request as the options mode (same files, byte for
byte); « Write? n » writes nothing (exit 0); an EOF / Ctrl-C at any step writes nothing (exit
130); an invalid ``config.toml`` stops it before the first question (exit 2).
"""

from __future__ import annotations

import getpass
import io
import os
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from bughunter import cli, config
from bughunter.cli import main

KEY = "s9d-wizard-key-0123456789ZQ7"
VAR = "S9D_ENDPOINT_KEY"

Step = tuple[str, str]   # ("input" | "getpass", answer)


class FakeStdin(io.TextIOWrapper):
    def __init__(self, data: bytes) -> None:
        super().__init__(io.BytesIO(data), encoding="ascii")

    def isatty(self) -> bool:
        return False


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    cwd = tmp_path / "ws"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    systmp = tmp_path / "systmp"
    systmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(systmp))
    saved = dict(os.environ)
    for name in list(os.environ):
        if name.endswith(("_KEY", "_TOKEN")) or name.startswith("BUGHUNTER_"):
            del os.environ[name]
    yield cwd
    os.environ.clear()
    os.environ.update(saved)


class Script:
    """Scripted answers, in order; the kind of each call is checked (the key can only come
    through ``getpass``). Past the end: ``stop`` is raised."""

    def __init__(self, steps: list[Step], stop: type[BaseException] = EOFError) -> None:
        self.steps, self.stop = list(steps), stop
        self.prompts: list[tuple[str, str]] = []

    def _next(self, kind: str, prompt: str) -> str:
        self.prompts.append((kind, prompt))
        if not self.steps:
            raise self.stop()
        want, answer = self.steps.pop(0)
        assert want == kind, (want, kind, prompt)
        return answer

    def input(self, prompt: str = "") -> str:
        return self._next("input", prompt)

    def getpass(self, prompt: str = "Password: ", stream: object = None) -> str:
        return self._next("getpass", prompt)


def wizard(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
           script: Script) -> tuple[int, str, str]:
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr(cli, "input", script.input, raising=False)
    monkeypatch.setattr(getpass, "getpass", script.getpass)
    code = main(["setup"])
    out, err = capsys.readouterr()
    return code, out, err


def options(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
            argv: list[str], stdin: bytes) -> int:
    monkeypatch.setattr("sys.stdin", FakeStdin(stdin))
    code = main(["setup", *argv])
    capsys.readouterr()
    return code


def config_files(root: Path) -> dict[str, tuple[bytes, int]]:
    return {p.relative_to(root).as_posix(): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in sorted(root.rglob("*")) if p.is_file()}


def tree(root: Path) -> dict[str, object]:
    found: dict[str, object] = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        rel = p.relative_to(root).as_posix()
        if p.is_dir() and not p.is_symlink():
            found[rel] = ("dir", stat.S_IMODE(st.st_mode))
        else:
            found[rel] = (p.read_bytes(), st.st_ino, st.st_mtime_ns)
    return found


ANTHROPIC: list[Step] = [("input", "1"), ("input", "claude-opus"), ("getpass", KEY),
                         ("input", "y")]
ANTHROPIC_ARGV = ["--provider", "anthropic", "--card-name", "claude-opus", "--key-stdin"]
OAI: list[Step] = [("input", "2"), ("input", "http://127.0.0.1:8080/v1/"), ("input", "m-id"),
                   ("input", ""), ("input", ""), ("input", VAR), ("getpass", KEY), ("input", "")]
OAI_ARGV = ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1",
            "--model-id", "m-id", "--api-key-env", VAR, "--key-stdin"]


@pytest.mark.parametrize(("steps", "argv"), [(ANTHROPIC, ANTHROPIC_ARGV), (OAI, OAI_ARGV)],
                         ids=["anthropic", "openai-compatible"])
def test_the_wizard_writes_what_the_options_write(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], steps: list[Step], argv: list[str]) -> None:
    script = Script(steps)
    code, out, err = wizard(monkeypatch, capsys, script)
    assert (code, err) == (0, ""), err
    assert script.steps == []                          # every scripted answer was asked for
    assert KEY not in out + err
    assert all(KEY not in prompt for _, prompt in script.prompts)
    assert [k for k, _ in script.prompts].count("getpass") == 1
    by_wizard = config_files(config.user_config_dir())
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-options"))
    assert options(monkeypatch, capsys, argv, f"{KEY}\n".encode()) == 0
    assert config_files(config.user_config_dir()) == by_wizard
    assert any(KEY.encode() in data for data, _ in by_wizard.values())


def test_defaults_are_the_documented_ones(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    script = Script([("input", ""), ("input", ""), ("getpass", ""), ("input", "")])
    code, out, _ = wizard(monkeypatch, capsys, script)
    assert code == 0
    assert "  [1] Anthropic API (shipped Claude cards)\n" in out
    assert "  [2] OpenAI-compatible endpoint (local or hosted)\n" in out
    assert config.user_config_path().read_bytes() == (
        Path(__file__).resolve().parents[1] / "src" / "bughunter"
        / "config.example.toml").read_bytes()
    assert not config.user_credentials_path().exists()         # empty key: not stored
    assert "key: ANTHROPIC_API_KEY not stored; read from the environment at run time\n" in out


@pytest.mark.parametrize("steps", [ANTHROPIC, OAI], ids=["anthropic", "openai-compatible"])
def test_write_no_writes_nothing(ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                 capsys: pytest.CaptureFixture[str], steps: list[Step]) -> None:
    before = tree(tmp_path)
    code, out, err = wizard(monkeypatch, capsys, Script([*steps[:-1], ("input", "n")]))
    assert (code, err) == (0, "")
    assert out.endswith("nothing written\n") and KEY not in out
    assert tree(tmp_path) == before


@pytest.mark.parametrize("stop", [EOFError, KeyboardInterrupt])
@pytest.mark.parametrize("steps", [ANTHROPIC, OAI], ids=["anthropic", "openai-compatible"])
def test_an_abort_at_any_step_writes_nothing(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], steps: list[Step],
        stop: type[BaseException]) -> None:
    before = tree(tmp_path)
    for n in range(len(steps)):
        script = Script(steps[:n], stop=stop)
        code, _, err = wizard(monkeypatch, capsys, script)
        assert (code, err) == (130, "setup: aborted, nothing written\n"), n
        assert len(script.prompts) == n + 1
        assert tree(tmp_path) == before, n


@pytest.mark.parametrize("data", [b"rps = true\n", b"colour = 1\n", b"\xff"])
def test_an_invalid_config_stops_before_the_first_question(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], data: bytes) -> None:
    path = config.user_config_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    before = tree(tmp_path)
    script = Script(ANTHROPIC)
    code, out, err = wizard(monkeypatch, capsys, script)
    assert code == 2 and out == "" and err.startswith(f"error: setup: invalid config file {path}")
    assert script.prompts == [] and tree(tmp_path) == before


def test_an_invalid_answer_is_asked_again_three_times_at_most(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    code, _, _ = wizard(monkeypatch, capsys,
                        Script([("input", "9"), ("input", "x"), *ANTHROPIC[0:]]))
    assert code == 0
    before = tree(tmp_path)
    script = Script([("input", "9")] * 3 + ANTHROPIC)
    code, out, err = wizard(monkeypatch, capsys, script)
    assert code == 2 and err == "error: setup: no valid answer after 3 tries; nothing written\n"
    assert len(script.prompts) == 3 and tree(tmp_path) == before


def test_a_bad_key_is_asked_again_without_echo(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    bad = "has a space-ZQ7"
    script = Script([("input", "1"), ("input", ""), ("getpass", bad), ("getpass", KEY),
                     ("input", "y")])
    code, out, err = wizard(monkeypatch, capsys, script)
    assert code == 0 and bad not in out + err and KEY not in out + err
    assert config.user_credentials_path().read_text().endswith(f"ANTHROPIC_API_KEY={KEY}\n")


def test_http_remote_with_a_key_name_is_asked_again(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    script = Script([("input", "2"), ("input", "http://10.0.0.5:8080/v1"), ("input", "m"),
                     ("input", ""), ("input", ""), ("input", VAR), ("input", ""),
                     ("input", "y")])
    code, out, _ = wizard(monkeypatch, capsys, script)
    assert code == 0 and "a key is never sent over plain http" in out
    card = (config.user_config_dir() / "models" / "local.yaml").read_text()
    assert "\napi_key_env:" not in card and "keyless endpoint" in card


@pytest.mark.parametrize(("answer", "code"), [("y", 0), ("", 2), ("n", 2)])
def test_a_different_card_asks_to_replace(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], answer: str, code: int) -> None:
    card = config.user_config_dir() / "models" / "local.yaml"
    card.parent.mkdir(parents=True)
    card.write_text("id: local\n")
    before = tree(tmp_path)
    steps: list[Step] = [("input", "2"), ("input", "http://127.0.0.1:8080/v1"), ("input", "m"),
                         ("input", ""), ("input", ""), ("input", ""), ("input", answer)]
    script = Script([*steps, ("input", "y")] if code == 0 else steps)
    got, out, err = wizard(monkeypatch, capsys, script)
    assert got == code, err
    assert any(p == "Replace? [y/N]: " for _, p in script.prompts)
    if code == 0:
        assert f"card: {card} (replaced)\n" in out
    else:
        assert err == f"error: setup: {card} exists and differs; nothing written\n"
        assert tree(tmp_path) == before
