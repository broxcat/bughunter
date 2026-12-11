"""S9-C.3 — ``bughunter burp doctor [target]`` (PLAN §S9-C.3, I233).

With a target, the User-Agent comes from that workspace's EXISTING regular ``scope.json``,
read as is (no derivation, no ``scope.md`` view, no workspace, no ScopeGuard), and resolved
BEFORE the Burp client is built — the factory is called once, or never on an error. Absent /
non-regular ``scope.json`` => exit 2 with :data:`cli.BURP_DOCTOR_NO_SCOPE`, never the global
fallback. Without a target the global resolution is unchanged (§S9.7(2)). The whole tree is
byte-for-byte identical after every case. The real factory runs over ``httpx.MockTransport``
so the UA is checked on the wire too. No socket, no process.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from _fake_burp_mcp import HTTP_CONFIG, FakeBurpServer, FakeHttpEndpoint, no_network, write_config
from bughunter import cli, config
from bughunter.config import UA_ENV_PATH, UA_ENV_REASON
from bughunter.integrations.burp_mcp import BURP_CONFIG_ENV, BurpMcpConfig, transport_http
from bughunter.integrations.burp_mcp.client import BurpMcpClient
from bughunter.security import load_scope

assert no_network  # autouse anti-socket fixture (imported for pytest)

TARGET = "example.com"
UA_ENV = "BUGHUNTER_" + "USER_AGENT"
SCOPE_UA = "scope-ua/1.0 (s9c)"
GLOBAL_UA = "env-ua/9.9"


class World:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp = tmp_path
        monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.delenv(BURP_CONFIG_ENV, raising=False)
        monkeypatch.setenv(UA_ENV, GLOBAL_UA)
        monkeypatch.chdir(tmp_path)  # no .env of the checkout
        self.config = write_config(tmp_path, HTTP_CONFIG)
        self.endpoint = FakeHttpEndpoint(FakeBurpServer())
        self.factory_uas: list[str] = []
        real_client = httpx.Client
        real_factory = cli._burp_client_factory
        endpoint = self.endpoint

        def client(**kwargs: Any) -> httpx.Client:
            return real_client(transport=httpx.MockTransport(endpoint), **kwargs)

        def factory(cfg: BurpMcpConfig, *, user_agent: str) -> BurpMcpClient:
            self.factory_uas.append(user_agent)
            return real_factory(cfg, user_agent=user_agent)  # the REAL path, mock socket

        def forbidden(*_a: object, **_k: object) -> Any:
            raise AssertionError("burp doctor must not derive / view the scope")

        monkeypatch.setattr(transport_http.httpx, "Client", client)
        monkeypatch.setattr(cli, "_burp_client_factory", factory)
        monkeypatch.setattr(config, "resolve_scope", forbidden)
        monkeypatch.setattr(cli, "_resolve_scope", forbidden)

    def scope_path(self) -> Path:
        return config.scope_path(TARGET)

    def write_scope(self, data: Mapping[str, object] | None = None, *,
                    text: str | None = None) -> Path:
        path = self.scope_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        body = {"assets": [TARGET], "exclusions": []} if data is None else dict(data)
        path.write_text(json.dumps(body) if text is None else text, encoding="utf-8")
        return path

    def tree(self) -> dict[str, bytes | None]:
        return {p.relative_to(self.tmp).as_posix():
                (None if p.is_dir() or p.is_symlink() else p.read_bytes())
                for p in sorted(self.tmp.rglob("*"))}

    def run(self, capsys: pytest.CaptureFixture[str], *target: str,
            burp_config: str | None = None) -> tuple[int, str, str]:
        capsys.readouterr()
        before = self.tree()
        code = cli.main(["burp", "doctor", *target, "--burp-config",
                         burp_config or str(self.config)])
        out = capsys.readouterr()
        assert self.tree() == before  # nothing written, no scope.md, no workspace
        return code, out.out, out.err


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    return World(tmp_path, monkeypatch)


def _no_scope(target: str = TARGET) -> str:
    return f"error: burp doctor: no scope.json for '{target}'; create it first " \
           f"(e.g. bughunter recon {target})\n"


def test_i233_message_and_parser() -> None:
    assert cli.BURP_DOCTOR_NO_SCOPE == ("burp doctor: no scope.json for '{target}'; create it "
                                        "first (e.g. bughunter recon {target})")
    parser = cli.build_parser()
    assert parser.parse_args(["burp", "doctor"]).target is None
    assert parser.parse_args(["burp", "doctor", TARGET]).target == TARGET


def test_i233_the_scope_user_agent_reaches_the_factory_and_the_wire(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.write_scope({"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    assert config.required_user_agent() == GLOBAL_UA != SCOPE_UA
    code, out, err = world.run(capsys, TARGET)
    assert code == 0, err
    assert out.startswith("burp mcp: transport=http ")
    assert world.factory_uas == [SCOPE_UA]
    assert world.endpoint.requests
    assert {r.headers["user-agent"] for r in world.endpoint.requests} == {SCOPE_UA}


def test_i233_scope_without_user_agent_resolves_like_its_workspace(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.write_scope()
    code, _, err = world.run(capsys, TARGET)
    assert code == 0, err
    assert world.factory_uas == [GLOBAL_UA]


def test_i233_without_target_the_global_user_agent_is_unchanged(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.write_scope({"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    code, out, err = world.run(capsys)
    assert code == 0, err
    assert out.startswith("burp mcp: transport=http ")
    assert world.factory_uas == [GLOBAL_UA]
    assert {r.headers["user-agent"] for r in world.endpoint.requests} == {GLOBAL_UA}


def test_i233_absent_workspace_is_exit_2_without_global_fallback(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    assert not world.scope_path().parent.exists()
    code, out, err = world.run(capsys, TARGET)
    assert (code, out, err) == (2, "", _no_scope())
    assert world.factory_uas == [] and world.endpoint.requests == []
    assert not (world.tmp / "state").exists()


def test_i233_typo_target_is_exit_2(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.write_scope({"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    code, out, err = world.run(capsys, "exmaple.com")
    assert (code, out, err) == (2, "", _no_scope("exmaple.com"))
    assert world.factory_uas == []


def test_i233_workspace_without_scope_json_is_exit_2(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.scope_path().parent.mkdir(parents=True)
    code, out, err = world.run(capsys, TARGET)
    assert (code, out, err) == (2, "", _no_scope())
    assert world.factory_uas == [] and world.endpoint.requests == []


@pytest.mark.parametrize("kind", ["directory", "symlink"])
def test_i233_non_regular_scope_json_is_exit_2(
        kind: str, world: World, capsys: pytest.CaptureFixture[str]) -> None:
    path = world.scope_path()
    path.parent.mkdir(parents=True)
    if kind == "directory":
        path.mkdir()
    else:
        real = world.tmp / "elsewhere.json"
        real.write_text(json.dumps({"assets": [TARGET], "exclusions": [],
                                    "user_agent": SCOPE_UA}), encoding="utf-8")
        path.symlink_to(real)
    code, out, err = world.run(capsys, TARGET)
    assert (code, out, err) == (2, "", _no_scope())
    assert world.factory_uas == []


@pytest.mark.parametrize("text", [
    "{not json",
    json.dumps({"assets": [TARGET], "exclusions": [], "user_agent": "bad\x01SECRETCANARY"}),
    json.dumps({"assets": TARGET, "exclusions": []}),
    "[]",
])
def test_i233_invalid_scope_json_is_exit_2(
        text: str, world: World, capsys: pytest.CaptureFixture[str]) -> None:
    path = world.write_scope(text=text)
    with pytest.raises((ValueError, OSError)) as raised:
        load_scope(path)
    code, out, err = world.run(capsys, TARGET)
    assert (code, out) == (2, "")
    assert err == f"error: burp doctor: invalid scope.json: {raised.value}\n"
    assert "SECRETCANARY" not in err
    assert world.factory_uas == [] and world.endpoint.requests == []


def test_i233_invalid_env_user_agent_is_ignored_when_the_scope_has_one(
        world: World, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv(UA_ENV, "x" * 300)  # invalid (I226): consulted only without scope UA
    world.write_scope({"assets": [TARGET], "exclusions": [], "user_agent": SCOPE_UA})
    code, _, err = world.run(capsys, TARGET)
    assert code == 0, err
    assert world.factory_uas == [SCOPE_UA]
    assert {r.headers["user-agent"] for r in world.endpoint.requests} == {SCOPE_UA}


def test_i233_invalid_env_user_agent_without_scope_ua_is_exit_2_before_connecting(
        world: World, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv(UA_ENV, "x" * 300)
    world.write_scope()
    code, out, err = world.run(capsys, TARGET)
    assert (code, out) == (2, "")
    assert err == f"error: invalid config file {UA_ENV_PATH}: {UA_ENV_REASON}\n"
    assert "x" * 300 not in err
    assert world.factory_uas == []


def test_i233_invalid_config_toml_with_target_is_exit_2_before_connecting(
        world: World, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv(UA_ENV, raising=False)
    world.write_scope()  # no scope UA => config.toml is read
    path = config.user_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("user_agent = [[[ SECRETCANARY\n", encoding="utf-8")
    code, out, err = world.run(capsys, TARGET)
    assert (code, out) == (2, "")
    assert err.startswith(f"error: invalid config file {path}: ")
    assert "SECRETCANARY" not in err
    assert world.factory_uas == []


def test_i233_burp_config_is_checked_before_the_scope(
        world: World, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = world.run(capsys, TARGET, burp_config=str(world.tmp / "absent.yaml"))
    assert (code, out) == (2, "")
    assert err.startswith("error: Burp MCP config: ")
    assert "no scope.json" not in err
    assert world.factory_uas == []
