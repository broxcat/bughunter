"""S9-B.5 — the env User-Agent is validated when CONSULTED (PLAN §S9-B.5, S9-B.8; I226-I227).

I226: a non-empty env that fails ``is_valid_user_agent`` => :class:`UserAgentEnvError` (a
``ConfigFileError``) whose text, path and reason never carry the value; empty => ignored; 1 and
256 characters accepted; a scope / config UA => the env is not consulted, hence not validated.
I227: every existing handler applies unchanged (``main`` exit 2 at the exact line, stdout empty;
``write_scope_view`` False and the view intact; the doctor probe and ``burp doctor`` send
nothing; ``mcp serve`` exit 2 before any JSON-RPC, a loopback listener receives nothing).
"""

from __future__ import annotations

import inspect
import json
import socket
from pathlib import Path

import httpx
import pytest

from bughunter import config, doctor
from bughunter.cli import main
from bughunter.security.policy import FALLBACK_USER_AGENT, USER_AGENT_MAX
from test_s9_tooling_user_agent import _DoctorWorld
from test_s9_user_agent import (
    FILE_UA,
    SCOPE_UA,
    TARGET,
    UA_ENV,
    a_scope,
    scope_file,
    tree,
    write_config,
    write_scope,
)
from test_s9_user_agent import ws as ws  # noqa: F401 - the shared virgin-CWD fixture

LINE = ("error: invalid config file $BUGHUNTER_USER_AGENT: environment variable must be 1 to "
        "256 printable ASCII characters\n")
CANARY = "UACANARY7q"
# Each value carries CANARY so "absent from the message" is a real check.
INVALID = {
    "lf": f"{CANARY}\nX-Injected: 1",
    "crlf": f"{CANARY}\r\nX-Injected: 1",
    "tab": f"{CANARY}\tz",
    "us-0x1f": f"{CANARY}\x1fz",
    "del-0x7f": f"{CANARY}\x7fz",
    "non-ascii": f"{CANARY}é",
    "bidi": f"{CANARY}‮",
    "257": (CANARY * 26)[:USER_AGENT_MAX + 1],
}
VALID = {"1": "Z", "256": (CANARY * 26)[:USER_AGENT_MAX], "spaces": f" {CANARY} (x; y=z) "}


def test_i226_the_frozen_contract() -> None:
    assert Path("$BUGHUNTER_USER_AGENT") == config.UA_ENV_PATH
    assert config.UA_ENV_REASON == ("environment variable must be 1 to 256 printable ASCII "
                                    "characters")
    assert issubclass(config.UserAgentEnvError, config.ConfigFileError)
    assert list(inspect.signature(config.UserAgentEnvError).parameters) == []
    with pytest.raises(TypeError):
        config.UserAgentEnvError("value")  # type: ignore[call-arg]
    exc = config.UserAgentEnvError()
    assert (exc.path, exc.reason) == (config.UA_ENV_PATH, config.UA_ENV_REASON)
    assert f"error: {exc}\n" == LINE
    assert len(INVALID["257"]) == USER_AGENT_MAX + 1 and len(VALID["256"]) == USER_AGENT_MAX


@pytest.mark.parametrize("value", list(INVALID.values()), ids=list(INVALID))
def test_i226_an_invalid_consulted_env_is_refused_without_its_value(
        ws: Path, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(UA_ENV, value)
    for scope in (None, a_scope()):
        with pytest.raises(config.UserAgentEnvError) as info:
            config.resolve_user_agent(scope)
        exc = info.value
        assert isinstance(exc, config.ConfigFileError)
        for text in (str(exc), repr(exc), str(exc.path), exc.reason, *map(str, exc.args)):
            assert CANARY not in text and value not in text
        assert vars(exc) == {"path": config.UA_ENV_PATH, "reason": config.UA_ENV_REASON}
    for build in (config.required_user_agent, config.build_policy):
        with pytest.raises(config.UserAgentEnvError):
            build()


@pytest.mark.parametrize("value", list(VALID.values()), ids=list(VALID))
def test_i226_a_valid_env_is_taken_as_is(ws: Path, monkeypatch: pytest.MonkeyPatch,
                                         value: str) -> None:
    monkeypatch.setenv(UA_ENV, value)
    assert config.resolve_user_agent(None) == (value, "env")
    assert config.resolve_user_agent(a_scope()) == (value, "env")
    assert config.build_policy().required_user_agent == value


def test_i226_an_empty_env_is_ignored(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UA_ENV, "")
    assert config.resolve_user_agent(None) == (FALLBACK_USER_AGENT, "fallback")
    monkeypatch.delenv(UA_ENV)
    assert config.resolve_user_agent(None) == (FALLBACK_USER_AGENT, "fallback")


@pytest.mark.parametrize("value", list(INVALID.values()), ids=list(INVALID))
def test_i226_a_stronger_layer_means_the_env_is_never_validated(
        ws: Path, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(UA_ENV, value)
    assert config.resolve_user_agent(a_scope(SCOPE_UA)) == (SCOPE_UA, "scope")
    assert config.build_policy(a_scope(SCOPE_UA)).required_user_agent == SCOPE_UA
    write_config(f'user_agent = "{FILE_UA}"\n')
    assert config.resolve_user_agent(None) == (FILE_UA, "config")
    assert config.resolve_user_agent(a_scope()) == (FILE_UA, "config")
    assert config.required_user_agent() == FILE_UA


def test_i226_an_invalid_config_file_still_wins_over_an_invalid_env(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The file is read BEFORE the env is consulted: its own error, not the env's."""
    write_config("user_agent = 7\n")
    monkeypatch.setenv(UA_ENV, INVALID["crlf"])
    with pytest.raises(config.ConfigFileError) as info:
        config.resolve_user_agent(None)
    assert not isinstance(info.value, config.UserAgentEnvError)
    assert info.value.path == config.user_config_path()


# --- I227 the existing handlers ------------------------------------------------------------

def test_i227_main_user_agent_exits_2_at_the_exact_line(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    write_scope(ws)
    before = tree(ws)
    monkeypatch.setenv(UA_ENV, INVALID["crlf"])
    capsys.readouterr()
    assert main(["user-agent", TARGET]) == 2
    out = capsys.readouterr()
    assert (out.out, out.err) == ("", LINE)
    assert tree(ws) == before
    # a scope UA: the env is not consulted, the command shows the scope's
    write_scope(ws, {"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    assert main(["user-agent", TARGET]) == 0
    out = capsys.readouterr()
    assert (out.out, out.err) == (f"user_agent: {json.dumps(SCOPE_UA)}\nsource: scope\n", "")


def test_i227_write_scope_view_returns_false_and_keeps_the_view(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_scope(ws)
    assert config.write_scope_view(TARGET, a_scope()) is True
    view = scope_file(ws).with_name("scope.md")
    before = view.read_bytes()
    monkeypatch.setenv(UA_ENV, INVALID["lf"])
    assert config.write_scope_view(TARGET, a_scope()) is False
    assert view.read_bytes() == before
    assert CANARY.encode() not in view.read_bytes()


def test_i227_the_doctor_probe_sends_nothing(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UA_ENV, INVALID["crlf"])
    sent: list[str] = []

    def get(url: str, **_kwargs: object) -> httpx.Response:
        sent.append(url)
        return httpx.Response(200)

    monkeypatch.setattr(httpx, "get", get)
    assert doctor._default_burp_probe("http://127.0.0.1:9876/mcp") == (
        False, "config.toml invalid — fix it before probing Burp")
    assert sent == []


def test_i227_burp_doctor_exits_2_before_any_connection(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    world = _DoctorWorld(tmp_path, monkeypatch)
    monkeypatch.setenv(UA_ENV, INVALID["crlf"])
    code, out, err = world.run(capsys)
    assert (code, out, err) == (2, "", LINE)
    assert world.factory_uas == [] and world.endpoint.requests == []


def test_i227_mcp_serve_exits_2_before_any_json_rpc(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    try:
        port = srv.getsockname()[1]
        path = config.scope_path(TARGET)
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"assets": [TARGET, f"http://127.0.0.1:{port}/"],
                                    "exclusions": []}), encoding="utf-8")
        monkeypatch.setenv(UA_ENV, INVALID["crlf"])
        monkeypatch.setattr("sys.stdin", None)               # never read: no JSON-RPC at all
        capsys.readouterr()
        assert main(["mcp", "serve", TARGET]) == 2
        out = capsys.readouterr()
        assert (out.out, out.err) == ("", LINE)
        with pytest.raises(TimeoutError):
            srv.accept()                                     # zero connection received
    finally:
        srv.close()
