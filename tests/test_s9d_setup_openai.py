"""I239 (PLAN §S9-D.3, §S9-D.6): ``bughunter setup --provider openai-compatible`` writes a
user card from the DATA template that loads back as asked, on the GENERIC provider; names that
would mask a shipped card and unsafe endpoints are refused; an existing different card needs
``--force``, a link never is replaced.
"""

from __future__ import annotations

import io
import os
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml

from bughunter import assets, cli, config, provider_setup
from bughunter.cli import main
from bughunter.llm import OpenAICompatibleProvider, load_model_card, make_provider
from bughunter.provider_setup import SetupError, SetupRequest, validate_endpoint

REPO = Path(__file__).resolve().parents[1]
CARD_TEMPLATE = REPO / "src" / "bughunter" / "card.openai-compatible.yaml.in"
KEY = "s9d-endpoint-key-0123456789ZQ7"
VAR = "S9D_ENDPOINT_KEY"
HEADER = "# bughunter API keys (mode 0600). Loaded after ./.env; the shell environment wins.\n"
LOCAL = "http://127.0.0.1:8080/v1"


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


def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str],
        stdin: bytes = b"") -> tuple[int, str, str]:
    monkeypatch.setattr("sys.stdin", FakeStdin(stdin))
    code = main(["setup", *argv])
    out, err = capsys.readouterr()
    return code, out, err


def oai(*extra: str, endpoint: str = LOCAL, model: str = "org/model-x:latest") -> list[str]:
    return ["--provider", "openai-compatible", "--endpoint", endpoint, "--model-id", model,
            *extra]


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


def user_card(name: str) -> Path:
    return config.user_config_dir() / "models" / f"{name}.yaml"


def test_a_keyed_card_round_trips_on_the_generic_provider(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    argv = oai("--api-key-env", VAR, "--card-name", "myep", "--context-window", "65536",
               "--key-stdin", endpoint="https://llm.example.net/v1/")
    code, out, err = run(monkeypatch, capsys, argv, f"{KEY}\n".encode())
    path, cfg, cred = user_card("myep"), config.user_config_path(), config.user_credentials_path()
    assert (code, err) == (0, "")
    assert out == (f'config: {cfg} (created; model = "myep")\n'
                   f"card: {path} (created)\n"
                   "endpoint: https://llm.example.net/v1/chat/completions\n"
                   f"credentials: {cred} ({VAR} stored)\n"
                   "next steps:\n"
                   "  1. bughunter doctor\n"
                   "  2. bughunter recon <target>   (workspace: ./workspaces/bughunter_<target>/)\n"
                   "  3. bughunter hunt <target>   (or /hunt <target> in Claude Code)\n")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    card = load_model_card(path)
    assert (card.id, card.endpoint, card.model, card.api_key_env, card.provider) == (
        "myep", "https://llm.example.net/v1", "org/model-x:latest", VAR, None)
    assert (card.context_window, card.max_output_tokens, card.kv_cache_budget_tokens,
            card.tool_output_max_tokens) == (65536, 8192, 57344, 4000)
    assert (card.tokenizer, card.chat_template, card.tool_calling, card.reasoning) == (
        "approx", "generic", "prompted", "never")
    assert (card.temperature, card.top_p, card.stop, card.request_timeout_s, card.tariff) == (
        0.2, 0.95, [], 600, None)
    assert isinstance(make_provider(card), OpenAICompatibleProvider)
    raw = yaml.safe_load(path.read_text())
    assert "provider" not in raw and "tariff" not in raw
    assert cred.read_text() == f"{HEADER}{VAR}={KEY}\n"
    assert KEY.encode() not in path.read_bytes() + cfg.read_bytes()
    assert KEY not in out + err
    assert os.listdir(tmp_path / "systmp") == []        # the validation folder is gone
    assert assets.resolve_card_ref("myep") == path
    args = cli.build_parser().parse_args(["hunt", "example.com"])
    assert cli._apply_card_refs(args) is None and args.model == str(path)
    before = tree(tmp_path)
    code, out, _ = run(monkeypatch, capsys, argv, f"{KEY}\n".encode())
    assert code == 0 and f"card: {path} (unchanged)\n" in out
    assert f"credentials: {cred} ({VAR} unchanged)\n" in out
    assert tree(tmp_path) == before


def test_a_keyless_card_has_no_api_key_env(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(monkeypatch, capsys, oai(endpoint="http://192.168.1.10:11434/v1"))
    assert (code, err) == (0, "")
    path = user_card(provider_setup.DEFAULT_CUSTOM_CARD)
    assert "api_key_env" not in yaml.safe_load(path.read_text())
    assert load_model_card(path).api_key_env is None
    assert "key:" not in out and "credentials:" not in out
    assert sorted(os.listdir(config.user_config_dir())) == ["config.toml", "models"]
    cfg = config.load_user_config()
    assert cfg.model == "local"


def test_a_named_variable_without_key_says_so(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(monkeypatch, capsys, oai("--api-key-env", VAR))
    assert code == 0
    assert f"key: {VAR} not stored; read from the environment at run time\n" in out
    assert not config.user_credentials_path().exists()


@pytest.mark.parametrize("model", ['a"b\\c#d: e', "x" * 128, "!~", "m'q"])
def test_any_printable_model_id_round_trips(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        model: str) -> None:
    model = model.replace(" ", "")
    code, _, err = run(monkeypatch, capsys, oai(model=model))
    assert code == 0, err
    assert load_model_card(user_card("local")).model == model


@pytest.mark.parametrize("model", ["x" * 129, "two words", "tab\t", "café", ""])
def test_a_bad_model_id_is_refused(ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                   capsys: pytest.CaptureFixture[str], model: str) -> None:
    before = tree(tmp_path)
    code, _, err = run(monkeypatch, capsys, oai(model=model))
    assert code == 2 and err.startswith("error: setup: --model-id")
    assert tree(tmp_path) == before


@pytest.mark.parametrize("name", [
    *provider_setup.shipped_card_names(), "bad/name", "-x", ".hidden", "a" * 65, "", "a b",
    "x.yaml/..",
])
def test_names_masking_a_shipped_card_or_invalid_are_refused(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], name: str) -> None:
    before = tree(tmp_path)
    code, _, err = run(monkeypatch, capsys, oai(f"--card-name={name}"))
    assert code == 2 and err.startswith("error: setup: --card-name")
    assert tree(tmp_path) == before


def test_claude_sonnet_is_refused_by_name(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(monkeypatch, capsys, oai("--card-name", "claude-sonnet"))
    assert (code, err) == (2, "error: setup: --card-name: claude-sonnet is a shipped card; "
                              "choose another name\n")


REFUSED_ENDPOINTS = [
    ("ftp://h.example/v1", False), ("file:///etc/passwd", False), ("h.example/v1", False),
    ("http:///v1", False), ("https://", False), ("https://user:pw@h.example/v1", False),
    ("https://user@h.example/v1", False), ("https://h.example/v1?x=1", False),
    ("https://h.example/v1?", False), ("https://h.example/v1#frag", False),
    ("https://h.example/v1#", False), ("https://h.example/v1/chat/completions", False),
    ("https://h.example/v1/chat/completions/", False),
    ("https://h.example/v1/Chat/Completions", False), ("https://api.anthropic.com/v1", False),
    ("https://API.Anthropic.com", False), ("https://api.anthropic.com./v1", False),
    ("http://10.0.0.5/v1", True), ("http://192.168.1.10:8080/v1", True),
    ("http://llm.example.net/v1", True), ("http://localhost.example.net/v1", True),
    ("http://127.0.0.1.example.net/v1", True), ("https://h.example:99999/v1", False),
    ("https://h.example:0/v1", False), ("https://h.example:x/v1", False),
    ("https://h.example/v 1", False), ("https://h.example/\x01", False),
    ("https://h.example/v1\n", False), ("https://hé.example/v1", False),
    ("https://h.example\\@evil.example/v1", False), ("https://h.example/" + "a" * 2048, False),
    ("", False), ("https://[::1/v1", False),
]


@pytest.mark.parametrize(("url", "with_key"), REFUSED_ENDPOINTS)
def test_unsafe_endpoints_are_refused(url: str, with_key: bool) -> None:
    with pytest.raises(SetupError) as exc:
        validate_endpoint(url, with_key=with_key)
    assert exc.value.exit_code == 2


@pytest.mark.parametrize(("url", "with_key"), [r for r in REFUSED_ENDPOINTS if r[0]][:20])
def test_unsafe_endpoints_write_nothing(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], url: str, with_key: bool) -> None:
    before = tree(tmp_path)
    extra = ["--api-key-env", VAR, "--key-stdin"] if with_key else []
    code, out, err = run(monkeypatch, capsys, oai(*extra, endpoint=url), KEY.encode())
    assert code == 2 and out == "" and err.startswith("error: setup: --endpoint")
    assert tree(tmp_path) == before and KEY not in err


CHAR_AND_PORT_REFUSALS = [
    ("http://127.0.0.1:11434\\v1", "--endpoint: blank, control, backslash"),
    ("http://127.0.0.1\\@evil.example/v1", "--endpoint: blank, control, backslash"),
    ("https://h.example\\v1", "--endpoint: blank, control, backslash"),        # only the "\\"
    ("http://127.0.0.1:11434/v1\\chat", "--endpoint: blank, control, backslash"),
    ("https://h.example/v1\\", "--endpoint: blank, control, backslash"),
    ("https://h\u00e9.example/v1", "--endpoint: blank, control, backslash or non-ASCII"),
    ("http://\u0127.0.0.1:8080/v1", "--endpoint: blank, control, backslash or non-ASCII"),
    ("https://h.example:0/v1", "--endpoint: not a valid URL (host or port)"),
    ("http://127.0.0.1:0/v1", "--endpoint: not a valid URL (host or port)"),
]


@pytest.mark.parametrize(("url", "reason"), CHAR_AND_PORT_REFUSALS)
@pytest.mark.parametrize("with_key", [False, True])
def test_backslash_non_ascii_and_port_0_are_refused(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], url: str, reason: str, with_key: bool) -> None:
    with pytest.raises(SetupError) as exc:
        validate_endpoint(url, with_key=with_key)
    assert str(exc.value).startswith(reason)
    before = tree(tmp_path)
    extra = ["--api-key-env", VAR, "--key-stdin"] if with_key else []
    code, out, err = run(monkeypatch, capsys, oai(*extra, endpoint=url), KEY.encode())
    assert (code, out) == (2, "")
    assert err.startswith(f"error: setup: {reason}") and KEY not in err
    assert tree(tmp_path) == before


@pytest.mark.parametrize(("url", "with_key", "normalized"), [
    ("https://h.example/v1", True, "https://h.example/v1"),
    ("https://h.example:8443/api/v1/", True, "https://h.example:8443/api/v1"),
    ("http://192.168.1.10:8080/v1", False, "http://192.168.1.10:8080/v1"),
    ("http://llm.lan/v1", False, "http://llm.lan/v1"),
    ("http://127.0.0.1:11434/v1/", True, "http://127.0.0.1:11434/v1"),
    ("http://127.8.9.10/v1", True, "http://127.8.9.10/v1"),
    ("http://localhost:8080/v1", True, "http://localhost:8080/v1"),
    ("http://[::1]:8080/v1", True, "http://[::1]:8080/v1"),
    ("HTTP://127.0.0.1:8080/v1", True, "HTTP://127.0.0.1:8080/v1"),
    ("https://h.example", True, "https://h.example"),
    ("https://h.example/", True, "https://h.example"),
    ("https://h.example/chat/completions-proxy/v1", True,
     "https://h.example/chat/completions-proxy/v1"),
])
def test_safe_endpoints_are_accepted(url: str, with_key: bool, normalized: str) -> None:
    assert validate_endpoint(url, with_key=with_key) == normalized


def test_http_loopback_with_a_key_is_written(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(monkeypatch, capsys,
                         oai("--api-key-env", VAR, "--key-stdin",
                             endpoint="http://127.0.0.1:11434/v1/"), KEY.encode())
    assert (code, err) == (0, "")
    assert "endpoint: http://127.0.0.1:11434/v1/chat/completions\n" in out
    assert load_model_card(user_card("local")).endpoint == "http://127.0.0.1:11434/v1"


def test_a_different_card_needs_force_then_is_replaced(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    assert run(monkeypatch, capsys, oai(model="first"))[0] == 0
    path = user_card("local")
    first = path.read_bytes()
    before = tree(tmp_path)
    code, out, err = run(monkeypatch, capsys, oai(model="second"))
    assert (code, out) == (2, "")
    assert err == (f"error: setup: {path} exists and differs; rerun with --force to replace "
                   "it\n")
    assert tree(tmp_path) == before and path.read_bytes() == first
    code, out, _ = run(monkeypatch, capsys, oai("--force", model="second"))
    assert code == 0 and f"card: {path} (replaced)\n" in out
    assert load_model_card(path).model == "second"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert sorted(os.listdir(path.parent)) == ["local.yaml"]


def test_a_card_link_is_never_replaced(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    path = user_card("local")
    path.parent.mkdir(parents=True)
    target = tmp_path / "elsewhere.yaml"
    target.write_text("id: elsewhere\n")
    path.symlink_to(target)
    before = tree(tmp_path)
    for extra in ([], ["--force"]):
        code, _, err = run(monkeypatch, capsys, oai(*extra))
        assert code == 2 and err.startswith(f"error: setup: {path} is not a regular file")
        assert tree(tmp_path) == before


def test_a_racing_card_creator_wins(ws: Path, monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture[str]) -> None:
    path = user_card("local")
    real_link = os.link

    def racing(src: object, dst: object, **kw: object) -> None:
        if Path(str(dst)) == path:
            path.write_bytes(b"# theirs\n")
        real_link(src, dst, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "link", racing)
    code, out, err = run(monkeypatch, capsys, oai())
    assert (code, out) == (1, "")
    assert err == f"error: setup: {path} changed during setup; nothing written to it\n"
    assert path.read_bytes() == b"# theirs\n"
    assert not config.user_config_path().exists()       # config.toml is never written after


@pytest.mark.parametrize(("window", "derived"), [
    (4096, (512, 3584, 256)), (32768, (4096, 28672, 2048)), (65536, (8192, 57344, 4000)),
    (1_048_576, (8192, 1_040_384, 4000)), (100_000, (8192, 91_808, 4000)),
])
def test_derived_budgets(window: int, derived: tuple[int, int, int]) -> None:
    req = SetupRequest("openai-compatible", "x", LOCAL, "m", context_window=window)
    raw = yaml.safe_load(provider_setup.render_card(req))
    assert (raw["max_output_tokens"], raw["kv_cache_budget_tokens"],
            raw["tool_output_max_tokens"]) == derived
    assert raw["context_window"] == window


def test_the_card_template_is_ascii_data() -> None:
    text = CARD_TEMPLATE.read_bytes().decode("ascii")
    for key in ("id", "endpoint", "model", "context_window", "max_output_tokens",
                "kv_cache_budget_tokens", "tool_output_max_tokens"):
        assert f"{key}: ${{{key}}}" in text
    assert "\n${api_key_env_line}\n" in text
    for fixed in ("tokenizer: approx", "chat_template: generic", "tool_calling: prompted",
                  "reasoning: never", "temperature: 0.2", "top_p: 0.95", "stop: []",
                  "request_timeout_s: 600"):
        assert f"\n{fixed}" in text
    assert "provider:" not in text and "tariff" not in text
    assert CARD_TEMPLATE.name == provider_setup.CARD_TEMPLATE


def test_render_card_keyless_line_is_a_comment() -> None:
    keyless = provider_setup.render_card(SetupRequest("openai-compatible", "x", LOCAL, "m"))
    assert b"keyless endpoint" in keyless and b"\napi_key_env:" not in keyless
    keyed = provider_setup.render_card(
        SetupRequest("openai-compatible", "x", LOCAL, "m", api_key_env=VAR, key=KEY))
    assert f'\napi_key_env: "{VAR}"'.encode() in keyed and KEY.encode() not in keyed
