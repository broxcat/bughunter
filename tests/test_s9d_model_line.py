"""I240 (PLAN §S9-D.3(5)-(6)): ``set_model_line`` edits the ONE top-level ``model`` line and no
other byte; an invalid or linked ``config.toml`` is refused intact; ``routing`` is kept with a
note; a file changed under setup is never overwritten (exit 1); ``config.toml`` is written
LAST, after the card and ``credentials.env``.
"""

from __future__ import annotations

import io
import os
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from bughunter import config, provider_setup
from bughunter.cli import main
from bughunter.provider_setup import SetupError, set_model_line

KEY = "s9d-order-key-ZQ7"
VAR = "S9D_ENDPOINT_KEY"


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
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    saved = dict(os.environ)
    for name in list(os.environ):
        if name.endswith(("_KEY", "_TOKEN")) or name.startswith("BUGHUNTER_"):
            del os.environ[name]
    yield cwd
    os.environ.clear()
    os.environ.update(saved)


def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str],
        stdin: bytes = b"") -> tuple[int, str, str]:
    monkeypatch.setattr("sys.stdin", FakeStdin(stdin))
    code = main(["setup", *argv])
    out, err = capsys.readouterr()
    return code, out, err


def tree(root: Path) -> dict[str, object]:
    found: dict[str, object] = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            found[rel] = ("link", os.readlink(p))
        elif p.is_dir():
            found[rel] = ("dir", stat.S_IMODE(st.st_mode))
        else:
            found[rel] = (p.read_bytes(), stat.S_IMODE(st.st_mode), st.st_ino, st.st_mtime_ns)
    return found


def write_config(data: bytes) -> Path:
    path = config.user_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.mark.parametrize(("text", "expected"), [
    ('user_agent = "ua"\nmodel = "claude-opus"\nrps = 2\n',
     'user_agent = "ua"\nmodel = "local"\nrps = 2\n'),
    ('rps = 2\r\nmodel = "x"\r\n# end\r\n', 'rps = 2\r\nmodel = "local"\r\n# end\r\n'),
    ('model = "x"\r\n', 'model = "local"\r\n'),
    ('"model" = "x"\n', 'model = "local"\n'),
    ("'model' = 'x'\n", 'model = "local"\n'),
    ('  model="x"\n', 'model = "local"\n'),
    ('\tmodel\t=\t"x"  # pick one\n# after\n', 'model = "local"\n# after\n'),
    ('model = "x"', 'model = "local"'),
    ('# head\n\nmodel = "x"\n\n# tail\n', '# head\n\nmodel = "local"\n\n# tail\n'),
    ('routing = "example"\nmodel = "x"\n', 'routing = "example"\nmodel = "local"\n'),
    ("rps = 2\n", 'rps = 2\nmodel = "local"\n'),
    ("rps = 2", 'rps = 2\nmodel = "local"\n'),
    ("", 'model = "local"\n'),
    ('# model = "x"\n', '# model = "x"\nmodel = "local"\n'),
    ('#model = "x"\nrps = 1\n', '#model = "x"\nrps = 1\nmodel = "local"\n'),
    ('rps = 2\r\n', 'rps = 2\r\nmodel = "local"\n'),
    ('models_note = 1\n', None),
])
def test_only_the_model_line_changes(text: str, expected: str | None) -> None:
    if expected is None:                               # not a model line, and not a valid key
        with pytest.raises(SetupError):
            set_model_line(text, "local")
        return
    assert set_model_line(text, "local") == expected
    assert set_model_line(expected, "local") == expected   # idempotent


def test_every_other_byte_is_kept(ws: Path) -> None:
    head = '# a "model" comment\r\nuser_agent = "model = x"\n\n'
    tail = "\n# model = 'commented'\nrps = 3.5\n   \n"
    result = set_model_line(f'{head}model = "claude-opus"{tail}', "my-card")
    assert result == f'{head}model = "my-card"{tail}'


@pytest.mark.parametrize("text", [
    'model = "a"\nmodel = "b"\n', 'model = "a"\n"model" = "b"\n', "model='a'\n  model='b'\n",
])
def test_two_model_lines_are_refused(text: str) -> None:
    with pytest.raises(SetupError):
        set_model_line(text, "local")


@pytest.mark.parametrize("text", [
    'model = "a"\nrps = true\n',                    # invalid before: refused
    'user_agent = """x\nmodel = "y"\n"""\n',         # a "model" line inside a string
    "model = [\n]\n",                                 # the line ends inside a value
])
def test_an_unsafe_edit_is_refused(text: str) -> None:
    with pytest.raises(SetupError):
        set_model_line(text, "local")


@pytest.mark.parametrize("name", ["", "a/b", "a b", '"', "x\n"])
def test_an_invalid_name_is_refused(name: str) -> None:
    with pytest.raises(SetupError):
        set_model_line('model = "x"\n', name)


@pytest.mark.parametrize("kind", ["invalid TOML", "unknown key", "bad rps", "not UTF-8",
                                  "two model lines", "link", "dangling link", "directory"])
def test_an_unusable_config_is_refused_intact(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], kind: str) -> None:
    path = config.user_config_path()
    path.parent.mkdir(parents=True)
    data = {"invalid TOML": b"model = \n", "unknown key": b"colour = 1\n",
            "bad rps": b"rps = true\n", "not UTF-8": b"# \xff\n",
            "two model lines": b'model = "a"\n"model" = "b"\n'}.get(kind)
    if data is not None:
        path.write_bytes(data)
    elif kind == "link":
        (tmp_path / "real.toml").write_bytes(b'model = "claude-opus"\n')
        path.symlink_to(tmp_path / "real.toml")
    elif kind == "dangling link":
        path.symlink_to(tmp_path / "nowhere.toml")
    else:
        path.mkdir()
    before = tree(tmp_path)
    for argv in (["--provider", "anthropic"],
                 ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:1/v1",
                  "--model-id", "m"]):
        code, out, err = run(monkeypatch, capsys, argv)
        assert code == 2 and out == "" and err.startswith("error: setup: "), (kind, err)
        assert tree(tmp_path) == before, kind
    if kind in ("link", "dangling link"):
        assert err == f"error: setup: {path} is a symbolic link; edit it by hand\n"


def test_routing_is_kept_with_a_note(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_config(b'routing = "example"\nmodel = "claude-opus"\n')
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--card-name",
                                              "claude-haiku"])
    assert (code, err) == (0, "")
    assert path.read_bytes() == b'routing = "example"\nmodel = "claude-haiku"\n'
    assert (f"note: routing in {path} is kept: the phases it lists use their own cards\n"
            in out)


def test_a_config_changed_under_setup_is_left_to_its_writer(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_config(b'model = "claude-opus"\n')
    real_fsync = os.fsync

    def meddling(fd: int) -> None:
        real_fsync(fd)
        path.write_bytes(b'model = "theirs"\nrps = 1\n')   # between read and replace

    monkeypatch.setattr(os, "fsync", meddling)
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--card-name",
                                              "claude-haiku"])
    assert (code, out) == (1, "")
    assert err == f"error: setup: {path} changed during setup; nothing written to it\n"
    assert path.read_bytes() == b'model = "theirs"\nrps = 1\n'
    assert sorted(os.listdir(path.parent)) == ["config.toml"]   # no temporary left


def test_a_racing_config_creator_wins(ws: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    path = config.user_config_path()
    real_link = os.link

    def racing(src: object, dst: object, **kw: object) -> None:
        if Path(str(dst)) == path:
            path.write_bytes(b"# theirs\n")
        real_link(src, dst, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "link", racing)
    code, _, err = run(monkeypatch, capsys, ["--provider", "anthropic"])
    assert code == 1
    assert err == f"error: setup: {path} changed during setup; nothing written to it\n"
    assert path.read_bytes() == b"# theirs\n"


@pytest.mark.parametrize("existing", [False, True])
def test_config_is_written_after_the_card_and_the_credentials(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        existing: bool) -> None:
    if existing:
        write_config(b'model = "claude-opus"\n')
    order: list[str] = []
    real_link, real_replace = os.link, os.replace

    def link(src: object, dst: object, **kw: object) -> None:
        real_link(src, dst, **kw)  # type: ignore[arg-type]
        order.append(Path(str(dst)).name)

    def replace(src: object, dst: object, **kw: object) -> None:
        real_replace(src, dst, **kw)  # type: ignore[arg-type]
        order.append(Path(str(dst)).name)

    monkeypatch.setattr(os, "link", link)
    monkeypatch.setattr(os, "replace", replace)
    code, _, err = run(monkeypatch, capsys,
                       ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:1/v1",
                        "--model-id", "m", "--api-key-env", VAR, "--key-stdin"], KEY.encode())
    assert code == 0, err
    assert order == ["local.yaml", "credentials.env", "config.toml"]


def test_template_has_the_credentials_line_and_stays_small() -> None:
    data = provider_setup.config_template()
    assert len(data) <= 2048 and data.decode("ascii")
    lines = data.decode().splitlines()
    i = next(n for n, line in enumerate(lines) if "export ANTHROPIC_API_KEY" in line)
    assert lines[i + 1] == ("#   or let `bughunter setup` store it in credentials.env next to "
                            "this file (mode 0600).")
    assert "# API key: environment only, never in this file." in lines
    assert f'model = "{provider_setup.default_card_name()}"' in lines
