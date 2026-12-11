"""I237 (PLAN §S9-D.4): ``credentials.env`` next to ``config.toml``, loaded by ``load_dotenv``
after ``./.env`` — shell > ``./.env`` > ``credentials.env`` — ALL or NOTHING, never raising,
one fixed ``warning:`` line on refusal; ``try_load_dotenv`` (runner kill|unkill) never reads it.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from bughunter import config
from bughunter.cli import main

NAME = "S9D_TEST_KEY"
OTHER = "S9D_OTHER_TOKEN"
THIRD = "S9D_THIRD_KEY"
SECRET = "s9d-Secret-Value-zq7"
HEADER = "# bughunter API keys (mode 0600). Loaded after ./.env; the shell environment wins.\n"


@pytest.fixture
def cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A blank CWD; the process environment restored as a whole afterwards (the loader writes
    ``os.environ`` directly)."""
    d = tmp_path / "ws"
    d.mkdir()
    monkeypatch.chdir(d)
    saved = dict(os.environ)
    for name in (NAME, OTHER, THIRD, config.STATE_DIR_ENV):
        os.environ.pop(name, None)
    yield d
    os.environ.clear()
    os.environ.update(saved)


def write_creds(data: str | bytes, mode: int = 0o600) -> Path:
    path = config.user_credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    path.chmod(mode)
    return path


def test_the_path_is_next_to_the_config_file(cwd: Path) -> None:
    assert config.CREDENTIALS_FILE_NAME == "credentials.env"
    assert config.user_credentials_path() == config.user_config_dir() / "credentials.env"
    assert config.user_credentials_path().parent == config.user_config_path().parent


def test_precedence_shell_then_dotenv_then_credentials(cwd: Path) -> None:
    write_creds(f"{HEADER}{NAME}=from-creds\n{OTHER}=from-creds\n{THIRD}=from-creds\n")
    (cwd / ".env").write_text(f"{NAME}=from-dotenv\n{OTHER}=from-dotenv\n")
    os.environ[NAME] = "from-shell"
    config.load_dotenv()
    assert (os.environ[NAME], os.environ[OTHER], os.environ[THIRD]) == (
        "from-shell", "from-dotenv", "from-creds")


def test_loaded_even_without_a_dotenv(cwd: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_creds(f"{HEADER}\n  {NAME} = {SECRET}  \r\n# {OTHER}=commented\n")
    config.load_dotenv()
    assert os.environ[NAME] == SECRET and OTHER not in os.environ
    assert capsys.readouterr() == ("", "")


def test_the_first_of_a_repeated_name_wins_like_setdefault(cwd: Path) -> None:
    write_creds(f"{NAME}=first\n{NAME}=second\n")
    assert config.load_user_credentials() is True
    assert os.environ[NAME] == "first"


@pytest.mark.parametrize("layout", ["no file", "no folder", "config home is a file"])
def test_absent_is_true_without_effect(cwd: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                       capsys: pytest.CaptureFixture[str], layout: str) -> None:
    if layout == "no file":
        config.user_config_dir().mkdir(parents=True)
    elif layout == "config home is a file":
        (tmp_path / "file").write_text("")
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "file"))
    before = dict(os.environ)
    assert config.load_user_credentials() is True
    config.load_dotenv()
    assert dict(os.environ) == before
    assert capsys.readouterr() == ("", "")


def _too_many() -> str:
    return "".join(f"S9D_N{i}_KEY=v\n" for i in range(config.DOTENV_MAX_PAIRS + 1))


REFUSED = [
    ("permissions 0644", f"{NAME}={SECRET}\n", 0o644, "permissions too open (chmod 600)"),
    ("permissions 0640", f"{NAME}={SECRET}\n", 0o640, "permissions too open (chmod 600)"),
    ("permissions 0601", f"{NAME}={SECRET}\n", 0o601, "permissions too open (chmod 600)"),
    ("oversized", f"{NAME}={SECRET}\n#" + "x" * config.DOTENV_MAX_BYTES, 0o600,
     f"larger than {config.DOTENV_MAX_BYTES} bytes"),
    ("not UTF-8", f"{NAME}={SECRET}\n# \xff\n".encode("latin-1"), 0o600, "not UTF-8"),
    ("PATH", f"{NAME}={SECRET}\nPATH=/tmp/evil\n", 0o600, "invalid entry on line 2"),
    ("state dir", f"{NAME}={SECRET}\n\nBUGHUNTER_STATE_DIR_KEY_NOT=x\n", 0o600,
     "invalid entry on line 3"),
    ("BUGHUNTER_STATE_DIR", f"{NAME}={SECRET}\nBUGHUNTER_STATE_DIR=/tmp/x\n", 0o600,
     "invalid entry on line 2"),
    ("LD_PRELOAD", f"{NAME}={SECRET}\nLD_PRELOAD=/tmp/x.so\n", 0o600, "invalid entry on line 2"),
    ("lowercase name", f"{NAME}={SECRET}\ns9d_key=x\n", 0o600, "invalid entry on line 2"),
    ("value with a space", f"{NAME}={SECRET}\n{OTHER}=two words\n", 0o600,
     "invalid entry on line 2"),
    ("value with a tab", f"{NAME}={SECRET}\n{OTHER}=a\tb\n", 0o600, "invalid entry on line 2"),
    ("non-ASCII value", f"{NAME}={SECRET}\n{OTHER}=café\n", 0o600,
     "invalid entry on line 2"),
    ("empty value", f"{NAME}={SECRET}\n{OTHER}=\n", 0o600, "invalid entry on line 2"),
    ("value too long", f"{NAME}={SECRET}\n{OTHER}={'v' * 1025}\n", 0o600,
     "invalid entry on line 2"),
    ("no equals sign", f"{NAME}={SECRET}\njust-a-word\n", 0o600, "invalid entry on line 2"),
    ("export prefix", f"{NAME}={SECRET}\nexport {OTHER}=x\n", 0o600, "invalid entry on line 2"),
    ("NUL", f"{NAME}={SECRET}\n{OTHER}=a\0b\n", 0o600, "invalid entry on line 2"),
    ("lone CR inside", f"{NAME}={SECRET}\n{OTHER}=a\rb\n", 0o600, "invalid entry on line 2"),
    ("too many entries", f"{NAME}={SECRET}\n" + _too_many(), 0o600,
     f"more than {config.DOTENV_MAX_PAIRS} entries"),
]


@pytest.mark.parametrize(("data", "mode", "reason"), [r[1:] for r in REFUSED],
                         ids=[r[0] for r in REFUSED])
def test_refused_all_or_nothing_with_one_fixed_warning(
        cwd: Path, capsys: pytest.CaptureFixture[str], data: str | bytes, mode: int,
        reason: str) -> None:
    path = write_creds(data, mode)
    before = dict(os.environ)
    assert config.load_user_credentials() is False
    assert dict(os.environ) == before                  # the valid first line NOT loaded either
    out, err = capsys.readouterr()
    assert out == "" and err == f"warning: ignoring {path}: {reason}\n"
    assert SECRET not in err and "evil" not in err and "two words" not in err
    config.load_dotenv()                               # the same through every command
    assert dict(os.environ) == before
    assert capsys.readouterr().err == f"warning: ignoring {path}: {reason}\n"


@pytest.mark.parametrize("kind", ["link to a valid file", "dangling link", "directory", "fifo"])
def test_not_a_regular_file_is_refused(cwd: Path, tmp_path: Path,
                                       capsys: pytest.CaptureFixture[str], kind: str) -> None:
    path = config.user_credentials_path()
    path.parent.mkdir(parents=True, mode=0o700)
    if kind == "link to a valid file":
        real = tmp_path / "real.env"
        real.write_text(f"{NAME}={SECRET}\n")
        real.chmod(0o600)
        path.symlink_to(real)
    elif kind == "dangling link":
        path.symlink_to(tmp_path / "nowhere")
    elif kind == "directory":
        path.mkdir()
    else:
        os.mkfifo(path, 0o600)                         # never opened: an open would block
    before = dict(os.environ)
    assert config.load_user_credentials() is False
    assert dict(os.environ) == before
    assert capsys.readouterr().err == f"warning: ignoring {path}: not a regular file\n"


def test_an_unexpected_error_is_swallowed(cwd: Path, monkeypatch: pytest.MonkeyPatch,
                                          capsys: pytest.CaptureFixture[str]) -> None:
    path = write_creds(f"{NAME}={SECRET}\n")

    def boom(_text: str) -> list[tuple[str, str]]:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(config, "_credential_entries", boom)
    before = dict(os.environ)
    assert config.load_user_credentials() is False
    assert dict(os.environ) == before
    err = capsys.readouterr().err
    assert err == f"warning: ignoring {path}: unreadable\n" and SECRET not in err


def test_try_load_dotenv_never_reads_it(cwd: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_creds(f"{NAME}={SECRET}\n")
    (cwd / ".env").write_text(f"{OTHER}=from-dotenv\n")
    calls: list[str] = []
    real_read = config._read_credentials
    monkeypatch.setattr(config, "load_user_credentials", lambda: calls.append("load") or True)
    monkeypatch.setattr(config, "_read_credentials",
                        lambda p: calls.append("read") or real_read(p))
    assert config.try_load_dotenv(cwd / ".env") is True
    assert calls == [] and NAME not in os.environ and os.environ[OTHER] == "from-dotenv"
    config.load_dotenv(cwd / ".env")                   # the other loader does call it
    assert calls == ["load"]


def test_try_load_dotenv_unpatched_leaves_the_key_out(cwd: Path) -> None:
    write_creds(f"{NAME}={SECRET}\n")
    assert config.try_load_dotenv(cwd / ".env") is True
    assert NAME not in os.environ


def test_a_real_command_sees_the_key(cwd: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_creds(f"{HEADER}{NAME}={SECRET}\n")
    assert main(["notebook", "example.com"]) == 2     # no workspace: after load_dotenv
    assert os.environ[NAME] == SECRET
    out, err = capsys.readouterr()
    assert SECRET not in out + err


def test_a_written_file_keeps_its_mode(cwd: Path) -> None:
    path = write_creds(f"{NAME}={SECRET}\n")
    config.load_dotenv()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_text() == f"{NAME}={SECRET}\n"


@pytest.mark.parametrize(("name", "ok"), [
    ("ANTHROPIC_API_KEY", True), ("A_KEY", True), ("MY_ENDPOINT_TOKEN", True),
    ("X1_2_KEY", True), ("A" * 63 + "_KEY", True), ("A" * 64 + "_KEY", False),
    ("_KEY", False), ("KEY", False), ("1A_KEY", False), ("a_KEY", False), ("A_key", False),
    ("PATH", False), ("LD_PRELOAD", False), ("BUGHUNTER_STATE_DIR", False),
    ("XDG_CONFIG_HOME", False), ("A_KEYS", False), ("A-B_KEY", False), ("A_KEY\n", False),
])
def test_api_key_env_re(name: str, ok: bool) -> None:
    assert (config.API_KEY_ENV_RE.fullmatch(name) is not None) is ok


@pytest.mark.parametrize(("value", "ok"), [
    ("x", True), ("sk-ant-api03-AbC_d=+/", True), ("!" * 1024, True), ("~" * 1025, False),
    ("", False), ("a b", False), ("a\tb", False), ("café", False), ("a\x7f", False),
    ("a\n", False),
])
def test_secret_re(value: str, ok: bool) -> None:
    assert (config.SECRET_RE.fullmatch(value) is not None) is ok
