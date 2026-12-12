"""I238 (PLAN §S9-D.3): ``bughunter setup --provider anthropic`` — the shipped cards, the key
read from a pipe (``--key-stdin``) into ``credentials.env`` 0600, the ONE ``model`` line of
``config.toml`` changed; idempotent; no option ever carries a key; the matrix refuses with
exit 2 and nothing written; the key never on stdout/stderr nor in any other file.
"""

from __future__ import annotations

import argparse
import errno
import io
import os
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from bughunter import cli, config, provider_setup
from bughunter.cli import main

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = REPO / "src" / "bughunter" / "config.example.toml"
KEY = "sk-ant-S9D-fake-0123456789abcdefZQ7"
HEADER = "# bughunter API keys (mode 0600). Loaded after ./.env; the shell environment wins.\n"
NEXT = ("next steps:\n"
        "  1. bughunter doctor\n"
        "  2. bughunter recon <target>   (workspace: ./workspaces/bughunter_<target>/)\n"
        "  3. bughunter hunt <target>   (or /hunt <target> in Claude Code)\n")


class FakeStdin(io.TextIOWrapper):
    def __init__(self, data: bytes, tty: bool = False) -> None:
        super().__init__(io.BytesIO(data), encoding="ascii")
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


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


def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str],
        stdin: bytes = b"", tty: bool = False) -> tuple[int, str, str]:
    monkeypatch.setattr("sys.stdin", FakeStdin(stdin, tty))
    code = main(["setup", *argv])
    out, err = capsys.readouterr()
    return code, out, err


def tree(root: Path) -> dict[str, object]:
    """Every entry under ``root``: content, mode, inode and mtime (a link: its target)."""
    found: dict[str, object] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        if p.is_symlink():
            found[rel] = ("link", os.readlink(p))
        elif p.is_dir():
            found[rel] = ("dir", stat.S_IMODE(st.st_mode))
        else:
            found[rel] = (p.read_bytes(), stat.S_IMODE(st.st_mode), st.st_ino, st.st_mtime_ns)
    return found


def files_holding(root: Path, needle: bytes) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                  if p.is_file() and not p.is_symlink() and needle in p.read_bytes())


def expected_config(name: str) -> bytes:
    default = provider_setup.default_card_name()
    text = TEMPLATE.read_text()
    assert text.count(f'model = "{default}"\n') == 1
    return text.replace(f'model = "{default}"\n', f'model = "{name}"\n').encode()


def test_anthropic_key_stdin_from_scratch_then_unchanged(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    folder, cfg = config.user_config_dir(), config.user_config_path()
    cred = config.user_credentials_path()
    assert not folder.parent.exists()
    argv = ["--provider", "anthropic", "--card-name", "claude-opus", "--key-stdin"]
    code, out, err = run(monkeypatch, capsys, argv, f"{KEY}\n".encode())
    assert (code, err) == (0, "")
    assert out == (f'config: {cfg} (created; model = "claude-opus")\n'
                   f"credentials: {cred} (ANTHROPIC_API_KEY stored)\n" + NEXT)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600
    assert cfg.read_bytes() == expected_config("claude-opus")
    assert cred.read_text() == f"{HEADER}ANTHROPIC_API_KEY={KEY}\n"
    assert sorted(os.listdir(folder)) == ["config.toml", "credentials.env"]
    assert files_holding(tmp_path, KEY.encode()) == [cred.relative_to(tmp_path).as_posix()]
    assert os.listdir(tmp_path / "systmp") == []
    assert KEY not in out + err
    before = tree(tmp_path)
    code, out, err = run(monkeypatch, capsys, argv, f"{KEY}\n".encode())
    assert (code, err) == (0, "")
    assert out == (f'config: {cfg} (unchanged; model = "claude-opus")\n'
                   f"credentials: {cred} (ANTHROPIC_API_KEY unchanged)\n" + NEXT)
    assert tree(tmp_path) == before                    # same inodes, same mtimes


def test_anthropic_without_key_reads_it_from_the_environment(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = config.user_config_path()
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic"])
    default = provider_setup.default_card_name()
    assert (code, err) == (0, "")
    assert out == (f'config: {cfg} (created; model = "{default}")\n'
                   "key: ANTHROPIC_API_KEY not stored; read from the environment at run time\n"
                   + NEXT)
    assert cfg.read_bytes() == TEMPLATE.read_bytes()   # the default card: not one byte changed
    assert sorted(os.listdir(cfg.parent)) == ["config.toml"]


def test_an_existing_config_only_changes_its_model_line(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = config.user_config_path()
    cfg.parent.mkdir(parents=True)
    cfg.write_bytes(b'# mine\nuser_agent = "my-ua"\nmodel = "claude-opus"  # pick\nrps = 2\n')
    cfg.chmod(0o644)
    code, out, _ = run(monkeypatch, capsys, ["--provider", "anthropic", "--card-name",
                                              "claude-haiku"])
    assert code == 0 and f'config: {cfg} (updated; model = "claude-haiku")\n' in out
    assert cfg.read_bytes() == b'# mine\nuser_agent = "my-ua"\nmodel = "claude-haiku"\nrps = 2\n'
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
    assert sorted(os.listdir(cfg.parent)) == ["config.toml"]


def test_credentials_update_keeps_the_other_lines(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cred = config.user_credentials_path()
    cred.parent.mkdir(parents=True, mode=0o700)
    cred.write_text(f"{HEADER}ANTHROPIC_API_KEY=old-one\nOTHER_KEY=keep\n# note\n"
                    "ANTHROPIC_API_KEY=older\n")
    cred.chmod(0o600)
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                         KEY.encode())
    assert code == 0 and f"credentials: {cred} (ANTHROPIC_API_KEY stored)\n" in out
    assert cred.read_text() == f"{HEADER}OTHER_KEY=keep\n# note\nANTHROPIC_API_KEY={KEY}\n"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600 and KEY not in out + err


def test_notes_env_wins_and_user_card_masks(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    os.environ["ANTHROPIC_API_KEY"] = "shell-value-S9D"
    user_card = config.user_config_dir() / "models" / "claude-opus.yaml"
    user_card.parent.mkdir(parents=True)
    user_card.write_text("id: mine\n")
    cred = config.user_credentials_path()
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--card-name",
                                              "claude-opus", "--key-stdin"], KEY.encode())
    assert code == 0, err
    assert f"note: {user_card} masks the shipped card claude-opus: it is the one used\n" in out
    assert (f"note: ANTHROPIC_API_KEY is already set in the environment: it wins over {cred}\n"
            in out)
    assert "shell-value-S9D" not in out + err and KEY not in out + err
    assert user_card.read_text() == "id: mine\n"


REFUSE_KEY = "error: setup never takes a key as an option: use the prompt or --key-stdin\n"


@pytest.mark.parametrize("argv", [
    ["--key", KEY], [f"--key={KEY}"], ["--api-key", KEY], [f"--api-key={KEY}"], ["--key"],
    ["--provider", "anthropic", "--key", KEY], ["--provider", "anthropic", "--api-key", KEY],
    ["--provider", "openai-compatible", "--endpoint", "https://h.example/v1", "--model-id", "m",
     f"--api-key={KEY}"],
    ["--api-key", KEY, "--provider", "nope"], ["--key", f"-{KEY}"],
])
def test_a_key_option_is_refused_without_echo(
        ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    before = tree(tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(["setup", *argv])
    out, err = capsys.readouterr()
    assert exc.value.code == 2
    assert (out, err) == ("", REFUSE_KEY) and KEY not in out + err
    assert tree(tmp_path) == before


@pytest.mark.parametrize("argv", [
    ["--provider", "anthropic", "--key-std"], ["--provider", "anthropic", "--card", "x"],
    ["--provider", "openai-compatible", "--endpoint", "https://h.example/v1", "--model-id", "m",
     "--api-key-e", "S9D_ENDPOINT_KEY"],
])
def test_no_abbreviation_is_accepted(ws: Path, tmp_path: Path, argv: list[str]) -> None:
    before = tree(tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(["setup", *argv])
    assert exc.value.code == 2
    assert tree(tmp_path) == before


def test_parser_has_no_key_bearing_option() -> None:
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if a.dest == "command")
    setup = sub.choices["setup"]  # type: ignore[index]
    flags = {s for a in setup._actions for s in a.option_strings}
    assert flags == {"-h", "--help", "--provider", "--card-name", "--endpoint", "--model-id",
                     "--api-key-env", "--context-window", "--key-stdin", "--force", "--key",
                     "--api-key"}
    refusing = [a for a in setup._actions if "--key" in a.option_strings]
    assert len(refusing) == 1 and refusing[0].option_strings == ["--key", "--api-key"]
    assert refusing[0].help == argparse.SUPPRESS and "--api-key " not in setup.format_help()
    assert setup.allow_abbrev is False
    assert "key" not in vars(parser.parse_args(["setup"]))


@pytest.mark.parametrize("provider", [
    ["--provider", "anthropic"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1", "--model-id",
     "m", "--api-key-env", "S9D_ENDPOINT_KEY"],
])
def test_key_stdin_from_a_terminal_is_refused(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], provider: list[str]) -> None:
    before = tree(tmp_path)
    code, out, err = run(monkeypatch, capsys, [*provider, "--key-stdin"], KEY.encode(), tty=True)
    assert code == 2 and out == ""
    assert err.startswith("error: setup: --key-stdin: standard input is a terminal")
    assert tree(tmp_path) == before and KEY not in err


MATRIX = [
    ["--provider", "anthropic", "--endpoint", "https://h.example/v1"],
    ["--provider", "anthropic", "--model-id", "m"],
    ["--provider", "anthropic", "--api-key-env", "S9D_ENDPOINT_KEY"],
    ["--provider", "anthropic", "--context-window", "32768"],
    ["--provider", "anthropic", "--force"],
    ["--provider", "anthropic", "--card-name", "nope"],
    ["--provider", "anthropic", "--card-name", "../claude-opus"],
    ["--provider", "anthropic", "--card-name", ""],
    ["--provider", "openai-compatible", "--model-id", "m"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1", "--model-id",
     "m", "--context-window", "4095"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1", "--model-id",
     "m", "--context-window", "1048577"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1", "--model-id",
     "m", "--key-stdin"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1", "--model-id",
     "m", "--api-key-env", "PATH", "--key-stdin"],
    ["--provider", "openai-compatible", "--endpoint", "http://127.0.0.1:8080/v1", "--model-id",
     "two words"],
    ["--card-name", "claude-opus"], ["--endpoint", "https://h.example/v1"], ["--model-id", "m"],
    ["--api-key-env", "S9D_ENDPOINT_KEY"], ["--context-window", "0"], ["--key-stdin"],
    ["--force"],
]


@pytest.mark.parametrize("argv", MATRIX, ids=[" ".join(a) for a in MATRIX])
@pytest.mark.parametrize("existing", [False, True])
def test_matrix_violations_exit_2_and_write_nothing(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], argv: list[str], existing: bool) -> None:
    if existing:
        cfg = config.user_config_path()
        cfg.parent.mkdir(parents=True)
        cfg.write_bytes(b'model = "claude-opus"\n')
    before = tree(tmp_path)
    code, out, err = run(monkeypatch, capsys, argv, f"{KEY}\n".encode())
    assert code == 2 and out == ""
    assert err.startswith("error: setup: ") and err.count("\n") == 1
    assert tree(tmp_path) == before and KEY not in err


def test_option_without_provider_names_the_flag(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(monkeypatch, capsys, ["--force", "--card-name", "x"])
    assert (code, err) == (2, "error: setup: --card-name requires --provider\n")


@pytest.mark.parametrize("data", [
    b"", b"\n", b"\r\n", b"two words\n", b"tab\there\n", b"x" * 1025 + b"\n", b"x" * 1027,
    b"caf\xc3\xa9\n", b"\xff\n", b"key\n\n", b"key\r", b"key\n\r\n", b"key\0\n", b"line1\nline2\n",
])
def test_an_invalid_piped_key_is_refused_without_echo(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], data: bytes) -> None:
    before = tree(tmp_path)
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"], data)
    assert code == 2 and out == ""
    assert err == ("error: setup: --key-stdin: a key is 1 to 1024 printable ASCII characters, "
                   "without spaces, on one line\n")
    assert tree(tmp_path) == before


@pytest.mark.parametrize(("data", "stored"), [
    (b"plain", "plain"), (b"plain\n", "plain"), (b"plain\r\n", "plain"),
    (b"~" * 1024 + b"\r\n", "~" * 1024),
])
def test_a_valid_piped_key_loses_one_line_end(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        data: bytes, stored: str) -> None:
    code, _, _ = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"], data)
    assert code == 0
    assert config.user_credentials_path().read_text() == f"{HEADER}ANTHROPIC_API_KEY={stored}\n"


def test_a_group_writable_folder_refuses_to_store_a_key(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    folder = config.user_config_dir()
    folder.mkdir(parents=True)
    folder.chmod(0o775)
    before = tree(tmp_path)
    code, _, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                       KEY.encode())
    assert code == 2 and err == (f"error: setup: {folder} is writable by group or others; "
                                 f"run: chmod 700 {folder}\n")
    assert tree(tmp_path) == before
    code, _, _ = run(monkeypatch, capsys, ["--provider", "anthropic"])   # no key: allowed
    assert code == 0 and stat.S_IMODE(folder.stat().st_mode) == 0o775


def write_cred(text: str, mode: int) -> Path:
    cred = config.user_credentials_path()
    cred.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    cred.write_text(text)
    cred.chmod(mode)
    return cred


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o666])
def test_an_open_mode_is_restored_in_place(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        mode: int) -> None:
    text = f"{HEADER}ANTHROPIC_API_KEY={KEY}\n"
    cred = write_cred(text, mode)
    before = cred.stat()
    argv = ["--provider", "anthropic", "--key-stdin"]
    code, out, err = run(monkeypatch, capsys, argv, KEY.encode())
    assert (code, err) == (0, "")
    assert f"credentials: {cred} (permissions fixed (0600))\n" in out and KEY not in out
    after = cred.stat()
    assert stat.S_IMODE(after.st_mode) == 0o600 and cred.read_text() == text
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert sorted(os.listdir(cred.parent)) == ["config.toml", "credentials.env"]
    assert config.load_user_credentials() is True and os.environ["ANTHROPIC_API_KEY"] == KEY
    code, out, _ = run(monkeypatch, capsys, argv, KEY.encode())
    assert code == 0 and f"credentials: {cred} (ANTHROPIC_API_KEY unchanged)\n" in out


def test_an_open_mode_with_new_bytes_is_rewritten_0600(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cred = write_cred(f"{HEADER}ANTHROPIC_API_KEY=old\n", 0o644)
    code, out, _ = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                       KEY.encode())
    assert code == 0 and f"credentials: {cred} (ANTHROPIC_API_KEY stored)\n" in out
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600


def test_an_open_mode_not_owned_is_refused(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    cred = write_cred(f"{HEADER}ANTHROPIC_API_KEY={KEY}\n", 0o644)
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 4242)
    before = tree(tmp_path)
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                         KEY.encode())
    assert (code, out) == (2, "")
    assert err == (f"error: setup: {cred} is readable by group or others and not owned by "
                   "you; fix it by hand\n")
    assert tree(tmp_path) == before and stat.S_IMODE(cred.stat().st_mode) == 0o644


def test_a_file_swapped_before_the_chmod_is_left_alone(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    text = f"{HEADER}ANTHROPIC_API_KEY={KEY}\n"
    cred = write_cred(text, 0o644)
    real_create = provider_setup.create_config_dir

    def swap(folder: Path) -> None:
        real_create(folder)
        if folder == cred.parent:                  # another file (new inode), same bytes
            other = cred.with_name("other.env")
            other.write_text(text)
            other.chmod(0o644)
            os.rename(other, cred)

    monkeypatch.setattr(provider_setup, "create_config_dir", swap)
    code, _, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                       KEY.encode())
    assert code == 1
    assert err == f"error: setup: {cred} changed during setup; nothing written to it\n"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o644


@pytest.mark.parametrize("kind", ["link", "directory", "invalid entry", "not UTF-8"])
def test_an_unusable_credentials_file_is_refused(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], kind: str) -> None:
    cred = config.user_credentials_path()
    cred.parent.mkdir(parents=True, mode=0o700)
    if kind == "link":
        (tmp_path / "real").write_text("")
        cred.symlink_to(tmp_path / "real")
    elif kind == "directory":
        cred.mkdir()
    elif kind == "invalid entry":
        cred.write_text("PATH=/x\n")
    else:
        cred.write_bytes(b"# \xff\n")
    before = tree(tmp_path)
    code, _, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                       KEY.encode())
    assert code == 2 and err.startswith("error: setup: ") and KEY not in err
    assert tree(tmp_path) == before


def test_a_write_error_is_exit_1_naming_the_file(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cred = config.user_credentials_path()

    def broken(src: object, dst: object) -> None:
        raise OSError(errno.EIO, os.strerror(errno.EIO), str(src))

    monkeypatch.setattr(os, "replace", broken)
    code, out, err = run(monkeypatch, capsys, ["--provider", "anthropic", "--key-stdin"],
                         KEY.encode())
    assert (code, out) == (1, "")
    assert err == f"error: cannot write {cred}: Input/output error\n"
    assert not cred.exists() and not config.user_config_path().exists()
    assert sorted(os.listdir(cred.parent)) == []       # no temporary left


def test_mode_d_never_reads_stdin_nor_writes_a_key(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    code, out, _ = run(monkeypatch, capsys, [], f"{KEY}\n".encode())
    assert code == 0 and out.startswith(f"config: {config.user_config_path()} (created)\n")
    assert sorted(os.listdir(config.user_config_dir())) == ["config.toml"]


def test_interactive_is_false_on_any_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken:
        def isatty(self) -> bool:
            raise ValueError("closed")

    monkeypatch.setattr("sys.stdout", Broken())
    assert cli._interactive() is False
    monkeypatch.setattr("sys.stdout", FakeStdin(b"", tty=True))
    monkeypatch.setattr("sys.stdin", FakeStdin(b"", tty=False))
    assert cli._interactive() is False
    monkeypatch.setattr("sys.stdin", FakeStdin(b"", tty=True))
    assert cli._interactive() is True


def test_setup_request_never_shows_the_key() -> None:
    req = provider_setup.SetupRequest("anthropic", "claude-opus", key=KEY)
    assert KEY not in repr(req)
    assert req == provider_setup.SetupRequest("anthropic", "claude-opus")


def test_anthropic_card_names_are_the_shipped_native_cards() -> None:
    names = provider_setup.anthropic_card_names()
    assert names == provider_setup.shipped_card_names() == sorted(names)
    assert provider_setup.default_card_name() in names
