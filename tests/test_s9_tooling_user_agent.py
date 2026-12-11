"""S9 tooling — the RESOLVED User-Agent rides on every recon argv that reaches the target and
on every Burp loopback HTTP request (PLAN §S9.6, §S9.7; I216 recon / nmap, I220 Burp).

Hermetic: recon wrappers run against a fake runner (no binary is ever launched), Burp HTTP
goes through ``httpx.MockTransport`` and the doctor probe through a patched ``httpx.get``;
the anti-socket fixture of the Burp fakes is autouse here."""

from __future__ import annotations

import inspect
import string
from pathlib import Path
from typing import Any

import httpx
import pytest

from _fake_burp_mcp import (
    ALL_TOOLS,
    B6_ACTIVE_TOOLS,
    HTTP_CONFIG,
    STDIO_CONFIG,
    FakeBurpServer,
    FakeHttpEndpoint,
    mock_client,
    no_network,
    write_config,
)
from bughunter import cli, config, doctor
from bughunter.integrations.burp_mcp import (
    BURP_CONFIG_ENV,
    BurpLimits,
    BurpMcpConfig,
    BurpToolRefused,
    load_burp_config,
    transport_http,
)
from bughunter.integrations.burp_mcp import client as burp_client
from bughunter.integrations.burp_mcp.allowlist import (
    DEFAULT_TOOL_NAMES,
    ENABLED_OPS,
    READ_OPS,
    READ_SHAPES,
    deny_match,
    resolve_tools,
)
from bughunter.integrations.burp_mcp.client import BurpMcpClient, open_burp_client
from bughunter.integrations.burp_mcp.transport_http import StreamableHttpTransport
from bughunter.integrations.burp_mcp.transport_stdio import StdioSubprocessTransport
from bughunter.security import ExecutionPolicy, Scope, ScopeGuard, detect_scope_asset
from bughunter.tools.recon.external import (
    FFUF,
    GAU,
    HTTPX,
    KATANA,
    NMAP,
    NMAP_PINS,
    NUCLEI,
    SUBFINDER,
    ReconIdentity,
    nmap_useragent_arg,
    run_ffuf,
    run_gau,
    run_httpx,
    run_katana,
    run_nmap,
    run_nuclei,
    run_subfinder,
)
from test_recon_external import FakeRunner
from test_recon_nuclei_offline import _ctx, _tdir

assert no_network  # autouse anti-socket fixture (imported for pytest)

APEX = "example.com"
HOST = "app.example.com"
APP = f"https://{HOST}/app/"
IP = "10.0.0.10"
# A UA exercising every NSE-significant character: space, quote, backslash, comma, equals.
EXOTIC_UA = 'Mozilla/5.0 (X11; "q") a\\b, c=d'
UAS = ("bh/1.0", EXOTIC_UA)
EMITTING = (HTTPX, KATANA, NUCLEI, FFUF, NMAP)  # tools that send bytes TO the target
PASSIVE = (SUBFINDER, GAU)                     # third-party sources only (§S9.6(3))


def _assets() -> list[Any]:
    return [detect_scope_asset(f"*.{APEX}"), detect_scope_asset(f"http://{IP}/")]


def _guard(user_agent: str) -> ScopeGuard:
    return ScopeGuard(_assets(), ExecutionPolicy(required_user_agent=user_agent,
                                                 requests_per_second=7))


def _run_tool(tool: str, guard: ScopeGuard, tmp_path: Path) -> list[str]:
    """Run ONE wrapper through a fake runner; return its single argv."""
    runner = FakeRunner({t: "" for t in (*EMITTING, *PASSIVE)})
    ctx = _ctx(tmp_path)
    ident = ReconIdentity.from_guard(guard)
    if tool == HTTPX:
        run_httpx(runner, guard, ctx, [HOST], ident)
    elif tool == KATANA:
        run_katana(runner, guard, ctx, APP, ident)
    elif tool == NUCLEI:
        run_nuclei(runner, guard, ctx, [APP], ident, templates_dir=_tdir(tmp_path))
    elif tool == FFUF:
        run_ffuf(runner, guard, ctx, APP, ident, ["login"])
    elif tool == NMAP:
        run_nmap(runner, guard, ctx, [IP], ident)
    elif tool == SUBFINDER:
        run_subfinder(runner, guard, ctx, APEX)
    else:
        run_gau(runner, guard, ctx, APEX)
    (argv,) = runner.calls
    assert argv[0] == tool
    return argv


def _nse_decode(arg: str) -> str:
    """Minimal NSE ``--script-args`` reader for ``http.useragent="…"`` (backslash escapes
    the next character inside the quotes); the whole value must be consumed."""
    prefix = 'http.useragent="'
    assert arg.startswith(prefix)
    out: list[str] = []
    i = len(prefix)
    while True:
        ch = arg[i]
        if ch == "\\":
            out.append(arg[i + 1])
            i += 2
        elif ch == '"':
            assert i == len(arg) - 1, "characters after the closing quote"
            return "".join(out)
        else:
            out.append(ch)
            i += 1


# --------------------------------------------------------------------------- I216 recon


@pytest.mark.parametrize("ua", UAS)
@pytest.mark.parametrize("tool", (HTTPX, KATANA, NUCLEI, FFUF))
def test_header_tools_carry_the_guard_user_agent(tool: str, ua: str, tmp_path: Path) -> None:
    argv = _run_tool(tool, _guard(ua), tmp_path)
    pairs = list(zip(argv, argv[1:], strict=False))
    assert ("-H", f"User-Agent: {ua}") in pairs
    # ONE identity: no second User-Agent header anywhere on argv
    assert sum(1 for a in argv if a.lower().startswith("user-agent:")) == 1


@pytest.mark.parametrize("ua", UAS)
def test_nmap_carries_the_guard_user_agent_right_after_the_pins(ua: str,
                                                                tmp_path: Path) -> None:
    argv = _run_tool(NMAP, _guard(ua), tmp_path)
    n = 1 + len(NMAP_PINS)
    assert tuple(argv[1:n]) == NMAP_PINS
    assert argv[n:n + 2] == ["--script-args", nmap_useragent_arg(ua)]
    assert _nse_decode(argv[n + 1]) == ua
    # no NSE script, no version/OS probe: the UA is inert today (hyp. 464)
    assert not set(argv) & {"-sV", "-sC", "-A", "-O"}
    assert [a for a in argv if a.startswith("--script")] == ["--script-args"]


def test_nmap_pins_select_no_probe_nor_script() -> None:
    assert not set(NMAP_PINS) & {"-sV", "-sC", "-A"}
    assert not any(p.startswith("--script") for p in NMAP_PINS)


@pytest.mark.parametrize(("ua", "expected"), [
    ("a b", 'http.useragent="a b"'),
    ('x"y', 'http.useragent="x\\"y"'),
    ("a\\b", 'http.useragent="a\\\\b"'),
    ("a,b=c", 'http.useragent="a,b=c"'),
    ('\\"', 'http.useragent="\\\\\\""'),   # backslash escaped FIRST, then the quote
    ("t/1.0", 'http.useragent="t/1.0"'),
])
def test_nmap_useragent_arg_escapes_per_nse_grammar(ua: str, expected: str) -> None:
    assert nmap_useragent_arg(ua) == expected
    assert _nse_decode(expected) == ua


def test_nmap_useragent_arg_round_trips_every_printable_ascii() -> None:
    printable = "".join(chr(c) for c in range(0x20, 0x7F))
    for ua in (printable, printable[::-1], '"' * 3, "\\" * 3, string.punctuation):
        arg = nmap_useragent_arg(ua)
        assert _nse_decode(arg) == ua
        assert nmap_useragent_arg(ua) == arg  # pure: same input, same bytes


@pytest.mark.parametrize("tool", PASSIVE)
def test_passive_tools_carry_no_user_agent_and_no_target_url(tool: str,
                                                             tmp_path: Path) -> None:
    # Sans objet (§S9.6(3)): subfinder / gau only query THIRD-PARTY sources, never the
    # target; pinned so a future header flag is a deliberate decision.
    argv = _run_tool(tool, _guard(EXOTIC_UA), tmp_path)
    assert "-H" not in argv
    assert not any("user-agent" in a.lower() or EXOTIC_UA in a for a in argv)
    assert not any("://" in a for a in argv)
    assert APEX in argv


def test_build_guard_resolution_reaches_every_emitting_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # End to end: config.build_guard resolves the UA ONCE; every emitting wrapper uses it.
    ua = 'e2e/1.0 ("x", y=z)'
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", ua)
    assert not config.user_config_path().exists()  # isolated XDG: no config.toml
    guard = config.build_guard(Scope(_assets(), []), APEX)
    assert guard.policy.required_user_agent == ua == config.required_user_agent()
    for tool in EMITTING:
        (tmp_path / tool).mkdir()
        argv = _run_tool(tool, guard, tmp_path / tool)
        if tool == NMAP:
            assert nmap_useragent_arg(ua) in argv
        else:
            assert f"User-Agent: {ua}" in argv


# --------------------------------------------------------------------------- I220 Burp


def test_enabled_ops_are_read_ops_and_no_active_op_is_reachable(tmp_path: Path) -> None:
    assert set(READ_OPS) >= ENABLED_OPS
    for op in ENABLED_OPS:
        assert not deny_match(DEFAULT_TOOL_NAMES[op])
        assert not any(READ_SHAPES[op].fullmatch(name) for name in B6_ACTIVE_TOOLS)
    assert all(deny_match(name) for name in B6_ACTIVE_TOOLS)
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    resolved, _ = resolve_tools(cfg, ALL_TOOLS)
    assert set(resolved) <= ENABLED_OPS
    assert not set(resolved.values()) & set(B6_ACTIVE_TOOLS)
    # the ONLY tools/call path is read_page, gated on ENABLED_OPS
    client = BurpMcpClient(StreamableHttpTransport(
        cfg.http_url or "", limits=cfg.limits, user_agent="ua/1",
        client=mock_client(lambda r: httpx.Response(500))), cfg)
    for op in set(READ_OPS) - ENABLED_OPS:
        with pytest.raises(BurpToolRefused):
            client.read_page(op, offset=0, count=1)  # type: ignore[arg-type]
    public = {n for n, _ in inspect.getmembers(BurpMcpClient) if not n.startswith("_")}
    assert public == {"info", "connect", "read_page", "close"}
    client.close()


def test_transport_constant_user_agent_is_gone() -> None:
    assert not hasattr(transport_http, "_USER_AGENT")
    src = Path(transport_http.__file__).read_text(encoding="utf-8")
    assert "bughunter-burp-mcp-client" not in src


@pytest.mark.parametrize("ua", UAS)
@pytest.mark.parametrize("client_headers", [None, {"User-Agent": "injected/9"}])
def test_every_transport_request_carries_the_passed_user_agent(
    ua: str, client_headers: dict[str, str] | None, tmp_path: Path
) -> None:
    server = FakeBurpServer()
    endpoint = FakeHttpEndpoint(server)
    http = httpx.Client(transport=httpx.MockTransport(endpoint), follow_redirects=False,
                        trust_env=False, headers=client_headers)
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    transport = StreamableHttpTransport(cfg.http_url or "", limits=BurpLimits(),
                                        user_agent=ua, client=http)
    with BurpMcpClient(transport, cfg) as client:
        client.connect()  # initialize + notifications/initialized + tools/list
        client.read_page("proxy_history", offset=0, count=1)
    assert len(endpoint.requests) >= 4
    assert [r.headers.get_list("user-agent") for r in endpoint.requests] == (
        [[ua]] * len(endpoint.requests))


def test_open_burp_client_user_agent_is_keyword_required(tmp_path: Path) -> None:
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    with pytest.raises(TypeError):
        open_burp_client(cfg)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        open_burp_client(cfg, "ua/1")  # type: ignore[misc]
    with pytest.raises(TypeError):
        StreamableHttpTransport(cfg.http_url or "", limits=cfg.limits)  # type: ignore[call-arg]
    param = inspect.signature(open_burp_client).parameters["user_agent"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY and param.default is param.empty
    built = open_burp_client(cfg, user_agent="ua/1")
    assert isinstance(built._transport, StreamableHttpTransport)
    assert built._transport._user_agent == "ua/1"
    built.close()


def test_stdio_is_unchanged_by_the_user_agent(tmp_path: Path) -> None:
    cfg = load_burp_config(write_config(tmp_path, STDIO_CONFIG, "s.yaml"))
    built = open_burp_client(cfg, user_agent=EXOTIC_UA)
    assert isinstance(built._transport, StdioSubprocessTransport)
    assert built._transport._argv == cfg.stdio_argv
    assert built._transport._proc is None  # nothing spawned
    assert not any(EXOTIC_UA in a for a in built._transport._argv)
    built.close()


class _DoctorWorld:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.delenv(BURP_CONFIG_ENV, raising=False)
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

        monkeypatch.setattr(transport_http.httpx, "Client", client)
        monkeypatch.setattr(cli, "_burp_client_factory", factory)

    def run(self, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
        capsys.readouterr()
        code = cli.main(["burp", "doctor", "--burp-config", str(self.config), "--item-shape"])
        out = capsys.readouterr()
        return code, out.out, out.err


def _config_toml(body: str) -> Path:
    path = config.user_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


@pytest.mark.parametrize("source", ["env", "config"])
def test_burp_doctor_sends_the_resolved_user_agent(
    source: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    world = _DoctorWorld(tmp_path, monkeypatch)
    if source == "env":
        monkeypatch.setenv("BUGHUNTER_USER_AGENT", "env-ua/1.0")
        expected = "env-ua/1.0"
    else:
        monkeypatch.delenv("BUGHUNTER_USER_AGENT", raising=False)
        _config_toml('user_agent = "cfg-ua/2.0"\n')
        expected = "cfg-ua/2.0"
    assert config.required_user_agent() == expected
    code, _, err = world.run(capsys)
    assert code == 0, err
    assert world.factory_uas == [expected]
    assert world.endpoint.requests
    assert {r.headers["user-agent"] for r in world.endpoint.requests} == {expected}


def test_burp_doctor_invalid_config_toml_is_exit_2_before_any_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    world = _DoctorWorld(tmp_path, monkeypatch)
    monkeypatch.delenv("BUGHUNTER_USER_AGENT", raising=False)
    path = _config_toml("user_agent = [[[ SECRETCANARY\n")
    code, out, err = world.run(capsys)
    assert (code, out) == (2, "")
    assert err.startswith(f"error: invalid config file {path}: ")
    assert "SECRETCANARY" not in err
    assert world.factory_uas == [] and world.endpoint.requests == []


def test_doctor_probe_sends_the_resolved_user_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "probe-ua/3.0")
    sent: list[dict[str, Any]] = []

    def get(url: str, **kwargs: Any) -> httpx.Response:
        sent.append({"url": url, **kwargs})
        return httpx.Response(405)

    monkeypatch.setattr(httpx, "get", get)
    ok, detail = doctor._default_burp_probe("http://127.0.0.1:9876/mcp")
    assert (ok, detail) == (True, "reachable at http://127.0.0.1:9876/mcp (HTTP 405)")
    (call,) = sent
    assert call["headers"] == {"User-Agent": config.required_user_agent()}
    assert config.required_user_agent() == "probe-ua/3.0"


def test_doctor_probe_invalid_config_toml_sends_nothing(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BUGHUNTER_USER_AGENT", raising=False)
    _config_toml("user_agent = 5\n")
    sent: list[str] = []

    def get(url: str, **_kwargs: Any) -> httpx.Response:
        sent.append(url)
        return httpx.Response(200)

    monkeypatch.setattr(httpx, "get", get)
    assert doctor._default_burp_probe("http://127.0.0.1:9876/mcp") == (
        False, "config.toml invalid — fix it before probing Burp")
    assert sent == []


def test_cli_factory_forwards_the_user_agent(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[BurpMcpConfig, str]] = []

    def fake_open(cfg: BurpMcpConfig, *, user_agent: str) -> Any:
        seen.append((cfg, user_agent))
        return "client"

    monkeypatch.setattr(burp_client, "open_burp_client", fake_open)
    cfg = load_burp_config(write_config(tmp_path, HTTP_CONFIG))
    assert cli._burp_client_factory(cfg, user_agent="fwd/1") == "client"
    assert seen == [(cfg, "fwd/1")]
    param = inspect.signature(cli._burp_client_factory).parameters["user_agent"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY and param.default is param.empty
