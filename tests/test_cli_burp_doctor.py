"""S3-1 — ``bughunter burp doctor [--burp-config <f>] [--item-shape]`` (PLAN §S3.7).

Exit 0 / 2, nothing written under ``state/``, resolved / unavailable / denied operations,
``--item-shape`` = key names and JSON types only (value canaries — secrets, injection text,
out-of-scope hosts — never on stdout/stderr), exactly one ``tools/call`` (``count=1``).
Every Burp client is built through ``cli._burp_client_factory`` (spied); the real factory
path is exercised over ``httpx.MockTransport``. No socket, no process."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from _fake_burp_mcp import (
    ALL_TOOLS,
    B6_ACTIVE_TOOLS,
    CANARIES,
    HTTP_CONFIG,
    READ_TOOL,
    FakeBurpServer,
    FakeHttpEndpoint,
    no_network,
    write_config,
)
from bughunter import cli
from bughunter.integrations.burp_mcp import BURP_CONFIG_ENV, BurpMcpConfig, BurpUnavailable
from bughunter.integrations.burp_mcp.client import BurpMcpClient
from bughunter.integrations.burp_mcp.transport import CallableTransport

assert no_network  # autouse anti-socket fixture (imported for pytest)
_REAL_FACTORY = cli._burp_client_factory  # captured before any test patches it


class World:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp = tmp_path
        self.state = tmp_path / "state"
        monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(self.state))
        monkeypatch.delenv(BURP_CONFIG_ENV, raising=False)
        monkeypatch.chdir(tmp_path)  # no .env of the checkout
        self.config = write_config(tmp_path, HTTP_CONFIG)
        self.server = FakeBurpServer()
        self.built: list[BurpMcpConfig] = []
        self.user_agents: list[str] = []  # S9: the UA each factory call received (kw-only)
        self.monkeypatch = monkeypatch
        self.spy(lambda cfg, _ua: BurpMcpClient(CallableTransport(self.server.handle), cfg))

    def spy(self, make: Callable[[BurpMcpConfig, str], BurpMcpClient]) -> None:
        def factory(cfg: BurpMcpConfig, *, user_agent: str) -> BurpMcpClient:
            self.built.append(cfg)
            self.user_agents.append(user_agent)
            return make(cfg, user_agent)

        self.monkeypatch.setattr(cli, "_burp_client_factory", factory)

    def files(self) -> list[Path]:
        return sorted(p for p in self.tmp.rglob("*") if p != self.config)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    return World(tmp_path, monkeypatch)


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def _doctor(world: World, *extra: str) -> list[str]:
    return ["burp", "doctor", "--burp-config", str(world.config), *extra]


def _no_canary(*texts: str) -> None:
    for text in texts:
        for canary in CANARIES:
            assert canary not in text, canary


# --------------------------------------------------------------------------- happy paths


def test_doctor_lists_resolved_unavailable_and_denied(world: World,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    before = world.files()
    code, out, err = _run(_doctor(world), capsys)
    assert code == 0, err
    assert err == ""
    lines = out.splitlines()
    assert lines[0] == ("burp mcp: transport=http protocol=2025-06-18 "
                        "server=Burp Suite MCP Server")
    assert lines[1].startswith(f"advertised tools ({len(ALL_TOOLS)}): ")
    assert lines[2] == f"resolved read operations: proxy_history -> {READ_TOOL}"
    assert lines[3] == "unavailable read operations: (none)"
    assert lines[4].startswith("advertised but denied (never callable): ")
    for name in B6_ACTIVE_TOOLS:
        assert name in lines[4]
    assert READ_TOOL not in lines[4]
    assert world.server.calls == []  # no tools/call without --item-shape
    assert len(world.built) == 1
    assert world.files() == before and not world.state.exists()  # nothing written
    _no_canary(out, err)


def test_doctor_reports_an_unavailable_operation(world: World,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    world.server.tools = [n for n in ALL_TOOLS if n != READ_TOOL]
    code, out, _ = _run(_doctor(world), capsys)
    assert code == 0
    assert "resolved read operations: (none)" in out
    assert "unavailable read operations: proxy_history" in out
    assert world.server.calls == []


def test_item_shape_prints_names_and_types_only(world: World,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    world.server.history = list(reversed(world.server.history))  # out-of-scope host first
    code, out, err = _run(_doctor(world, "--item-shape"), capsys)
    assert code == 0, err
    assert world.server.calls == [{"name": READ_TOOL, "arguments": {"count": 1, "offset": 0}}]
    assert "proxy_history item shape (key names and JSON types only):" in out
    for expected in ("item.url: string", "item.request: string", "item.response: string",
                     "item.notes: string", "item.meta.tags: array<string>"):
        assert expected in out
    _no_canary(out, err)
    assert not world.state.exists()


def test_env_var_is_used_and_flag_wins(world: World, capsys: pytest.CaptureFixture[str],
                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(BURP_CONFIG_ENV, str(world.config))
    assert _run(["burp", "doctor"], capsys)[0] == 0
    assert world.built[-1].source == world.config
    other = write_config(world.tmp, HTTP_CONFIG.replace("9876", "9999"), "other.yaml")
    assert _run(["burp", "doctor", "--burp-config", str(other)], capsys)[0] == 0
    assert world.built[-1].source == other


def test_real_factory_path_over_mock_http(world: World, capsys: pytest.CaptureFixture[str],
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    # The REAL cli._burp_client_factory -> open_burp_client -> StreamableHttpTransport,
    # only httpx.Client swapped for a MockTransport-backed one (no socket); counted.
    from bughunter.integrations.burp_mcp import transport_http

    world.spy(lambda cfg, ua: _REAL_FACTORY(cfg, user_agent=ua))
    endpoint = FakeHttpEndpoint(world.server, sse=True)
    made: list[dict[str, Any]] = []
    real_client = httpx.Client

    def client(**kwargs: Any) -> httpx.Client:
        made.append(kwargs)
        return real_client(transport=httpx.MockTransport(endpoint), **kwargs)

    monkeypatch.setattr(transport_http.httpx, "Client", client)
    code, out, err = _run(_doctor(world, "--item-shape"), capsys)
    assert code == 0, err
    assert len(world.built) == 1 and len(made) == 1
    assert made[0]["follow_redirects"] is False and made[0]["trust_env"] is False
    assert {(r.method, str(r.url)) for r in endpoint.requests} == {
        ("POST", "http://127.0.0.1:9876/mcp")}
    assert [c["name"] for c in world.server.calls] == [READ_TOOL]
    _no_canary(out, err)
    assert not world.state.exists()


# --------------------------------------------------------------------------- exit 2


def test_no_config_is_exit_2_and_builds_nothing(world: World,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _run(["burp", "doctor"], capsys)
    assert code == 2 and out == ""
    assert "no Burp MCP config" in err
    assert world.built == []


@pytest.mark.parametrize("body", [
    HTTP_CONFIG.replace("127.0.0.1", "localhost"),
    HTTP_CONFIG + "tools:\n  proxy_history: send_http1_request\n",
    HTTP_CONFIG + "tools:\n  scanner_issues: get_scanner_issues\n",
    HTTP_CONFIG + "token: CANARYTOKEN\n",
    "not: [valid",
])
def test_invalid_config_is_exit_2_and_builds_nothing(world: World, body: str,
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    world.config.write_text(body, encoding="utf-8")
    code, out, err = _run(_doctor(world), capsys)
    assert code == 2 and out == "" and err.startswith("error: Burp MCP config: ")
    assert world.built == []
    assert "CANARYTOKEN" not in err


def test_missing_config_file_is_exit_2(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(["burp", "doctor", "--burp-config", str(world.tmp / "nope.yaml")],
                        capsys)
    assert code == 2 and "cannot read" in err and world.built == []


def test_burp_unavailable_is_exit_2_never_a_crash(world: World,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    def down(_msg: dict[str, Any]) -> dict[str, Any] | None:
        raise BurpUnavailable("Burp MCP HTTP request failed (ConnectError)")

    world.spy(lambda cfg, _ua: BurpMcpClient(CallableTransport(down), cfg))
    code, out, err = _run(_doctor(world), capsys)
    assert (code, out) == (2, "")
    assert err == ("error: Burp MCP unavailable: BurpUnavailable: Burp MCP HTTP request "
                   "failed (ConnectError)\n")


def test_factory_raising_unavailable_is_exit_2(world: World,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    def boom(cfg: BurpMcpConfig, _ua: str) -> BurpMcpClient:
        raise BurpUnavailable("cannot start the Burp MCP stdio proxy (FileNotFoundError)")

    world.spy(boom)
    code, _, err = _run(_doctor(world), capsys)
    assert code == 2 and "FileNotFoundError" in err


@pytest.mark.parametrize("setup", ["version", "jsonrpc_error", "error_on_call"])
def test_protocol_failures_are_exit_2_without_server_text(
    world: World, setup: str, capsys: pytest.CaptureFixture[str]
) -> None:
    if setup == "version":
        world.server.protocol_version = "1999-01-01"
    elif setup == "jsonrpc_error":
        world.server.error_for = {"tools/list"}
    else:
        world.server.error_for = {"tools/call"}
    code, out, err = _run(_doctor(world, "--item-shape"), capsys)
    assert code == 2
    assert "BurpProtocolError" in err
    _no_canary(out, err)
    assert not world.state.exists()


def test_item_shape_when_read_op_unavailable(world: World,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    world.server.tools = list(B6_ACTIVE_TOOLS)
    code, out, err = _run(_doctor(world, "--item-shape"), capsys)
    assert code == 2
    assert "proxy_history is unavailable" in err
    assert world.server.calls == []
    assert "unavailable read operations: proxy_history" in out


def test_item_shape_when_burp_refuses_the_read(world: World,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    world.server.page_error = True
    code, out, err = _run(_doctor(world, "--item-shape"), capsys)
    assert code == 2
    assert "Burp refused the read" in err
    assert len(world.server.calls) == 1
    _no_canary(out, err)


def test_hostile_server_texts_never_printed(world: World,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    from _fake_burp_mcp import INJECTION

    world.server.server_name = INJECTION
    world.server.tools = [*ALL_TOOLS, INJECTION, "x\ny"]
    code, out, err = _run(_doctor(world, "--item-shape"), capsys)
    assert code == 0
    assert "server=?" in out
    _no_canary(out, err)


# --------------------------------------------------------------------------- argparse


@pytest.mark.parametrize("argv", [
    ["burp"],
    ["burp", "import", "x"],  # S3-3, not in this unit
    ["--burp-config", "f.yaml", "burp", "doctor"],  # never a global flag
    ["recon", "t.example", "--burp-config", "f.yaml"],
    ["hunt", "t.example", "--burp-config", "f.yaml"],
    ["bench", "--burp-config", "f.yaml"],
    ["mcp", "serve", "t.example", "--burp-config", "f.yaml"],
    ["mcp", "doctor", "t.example", "--burp-config", "f.yaml"],
    ["export-dataset", "--target", "t", "--format", "sft", "--burp-config", "f.yaml"],
    ["campaign", "run", "t.example", "--burp-config", "f.yaml"],
    ["burp", "doctor", "--item-shape=yes"],
])
def test_burp_flags_are_local_to_burp_doctor(world: World, argv: list[str],
                                             capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        cli.main(argv)
    assert info.value.code == 2
    assert world.built == []
