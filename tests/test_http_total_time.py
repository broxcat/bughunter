"""BH72 part A gate: one request of the shared HTTP client lasts at most a set time in all,
connection and whole answer included (PLAN « Incrément BH72 », I1036–I1044).

Real servers on the loopback, real clients, real time. The limits are short (0.3 to 0.6 s), a slow
server gives up by itself after 8 s and every call under test runs in a thread joined for a bounded
time: without the limit a test is RED, it never hangs.
"""

from __future__ import annotations

import ast
import json
import os
import random
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpcore
import httpx
import pytest

import bughunter.mcp.runtime as mcp_runtime
import bughunter.orchestrator.recon_pipeline as rp
import bughunter.tools.http as http_mod
import test_campaign_recon_parity as parity
from bughunter import cli, config
from bughunter.campaign import CampaignStore
from bughunter.mcp import McpRuntime, McpServer
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient, HttpResponse
from test_recon_ffuf_accept import _show
from test_recon_katana_accept import _git, _names, _untracked
from test_recon_orchestration import Scripted, _guard, _hx, _scope
from test_scope_port_exclusion import _changed, _definitions, _imports

REPO = Path(__file__).resolve().parents[1]
BASE = "0401d52"  # the BH72 base (PLAN v1.110.1)
NEW_TEST = "tests/test_http_total_time.py"
VAR = "BUGHUNTER_HTTP_TIMEOUT_SECONDS"
CONFIG_PY, HTTP_PY = "src/bughunter/config.py", "src/bughunter/tools/http.py"
CATEGORY = "ACTIVE_SCANNING"

make, HOST, _apps = parity.make, parity.HOST, parity._apps  # make: the real commands' fixture

LIMIT = 0.5    # the limit of most tests
SOON = 4.0     # a cut request came back before this, however loaded the machine
GIVE_UP = 8.0  # a slow server stops by itself: without a limit the request ends, late
JOIN = 25.0    # past this the call under test hangs: red
FAR = 30.0     # a limit that is never reached here


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No ``BUGHUNTER_*`` variable, no proxy, nothing but the loopback."""
    for var in list(os.environ):
        if var.startswith("BUGHUNTER_") or var.lower().endswith("_proxy"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv(VAR, "")  # so that what a ``.env`` sets does not outlive the test
    monkeypatch.delenv(VAR)
    monkeypatch.chdir(tmp_path)
    connect = socket.socket.connect

    def local(sock: socket.socket, address: Any) -> None:
        assert str(address[0]).startswith("127."), "network access in a BH72 test"
        connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", local)


# === the servers ==============================================================================

FINE = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfine"
LONG = (b"HTTP/1.1 200 OK\r\nX-Long: " + b"h" * 2000 + b"\r\nContent-Length: 2000\r\n\r\n"
        + b"b" * 2000)
BODY_AT = LONG.index(b"\r\n\r\n") + 4
DRIPS = {"status": 4, "headers": 40, "body": BODY_AT + 7}  # sent at once; then one byte at a time
HELLO = b"\x16\x03\x03\x40\x00\x02"  # the start of a 16 KiB handshake record


def _whole(body: bytes, *headers: str, status: str = "200 OK") -> bytes:
    lines = [f"HTTP/1.1 {status}", f"Content-Length: {len(body)}", *headers]
    return "\r\n".join(lines).encode("ascii") + b"\r\n\r\n" + body


class Site:
    """A server on 127.0.0.1. ``route`` turns the target of a request into HOW it is answered: a
    whole answer (bytes), a key of :data:`DRIPS`, ``mute`` (half an answer, then nothing),
    ``flood`` (an endless body, always ready), ``slow`` (1.2 s, whole), ``late`` (nothing for
    1 s, then whole), ``beads`` (some ms, whole). ``hello``: a TLS server that drips."""

    def __init__(self, route: Callable[[str], str | bytes] | None = None, *,
                 hello: bool = False) -> None:
        self.route = route or (lambda target: target.rpartition("/")[2])
        self.hello = hello
        self.asked: list[str] = []      # the targets, in order
        self.received: list[bytes] = []  # the requests, whole
        self.connections = 0
        self.dripped = 0                 # bytes sent one at a time
        self.stop = threading.Event()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.sock.getsockname()[1]
        self.origin = f"http{'s' * hello}://127.0.0.1:{self.port}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        with suppress(OSError):
            while True:
                peer, _ = self.sock.accept()
                self.connections += 1
                threading.Thread(target=self._talk, args=(peer,), daemon=True).start()

    def _talk(self, peer: socket.socket) -> None:
        with suppress(OSError), peer:
            if self.hello:
                peer.recv(65536)
                self.asked.append("tls")
                peer.sendall(HELLO)
                self._drip(peer, b"\0" * 5000, 0.02)
                return
            while data := peer.recv(65536):
                while b"\r\n\r\n" not in data:
                    data += peer.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                size = next((int(ln.split(b":")[1]) for ln in head.split(b"\r\n")
                             if ln.lower().startswith(b"content-length:")), 0)
                while len(body) < size:
                    body += peer.recv(65536)
                self.received.append(head + b"\r\n\r\n" + body)
                target = head.split()[1].decode("ascii")
                how = self.route(target)
                self.asked.append(target)
                if not self._answer(peer, how):
                    return

    def _drip(self, peer: socket.socket, data: bytes, pause: float, size: int = 1) -> bool:
        """``data`` by pieces, for GIVE_UP seconds at most; whether all of it was sent."""
        end = time.monotonic() + GIVE_UP
        for at in range(0, len(data), size):
            if self.stop.wait(pause) or time.monotonic() > end:
                return False
            peer.sendall(data[at:at + size])
            self.dripped += size
        return True

    def _answer(self, peer: socket.socket, how: str | bytes) -> bool:
        """Whether the connection stays open."""
        if isinstance(how, bytes):
            peer.sendall(how)
        elif how in DRIPS:
            peer.sendall(LONG[:DRIPS[how]])
            return self._drip(peer, LONG[DRIPS[how]:], 0.02)
        elif how == "mute":
            peer.sendall(LONG[:BODY_AT + 7])
            self.stop.wait(GIVE_UP)
            return False
        elif how == "flood":
            peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            end = time.monotonic() + GIVE_UP
            while time.monotonic() < end and not self.stop.is_set():
                peer.sendall(b"f" * 512)
            return False
        elif how == "slow":
            return self._drip(peer, FINE, 0.12, size=len(FINE) // 10 + 1)
        elif how == "late":
            self.stop.wait(1.0)
            peer.sendall(FINE)
        elif how == "beads":
            return self._drip(peer, FINE, 0.001, size=len(FINE) // 4 + 1)
        else:
            peer.sendall(FINE)
        return True

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


@pytest.fixture
def serve() -> Iterator[Callable[..., Site]]:
    sites: list[Site] = []

    def start(*args: Any, **kw: Any) -> Site:
        sites.append(Site(*args, **kw))
        return sites[-1]

    yield start
    for site in sites:
        site.close()


class Done:
    """What a call gave: its value or its exception, and how long it took."""

    def __init__(self, act: Callable[[], Any]) -> None:
        self.value: Any = None
        self.error: BaseException | None = None
        self.took = -1.0
        self.act = act
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        started = time.monotonic()
        try:
            self.value = self.act()
        except BaseException as exc:
            self.error = exc
        self.took = time.monotonic() - started

    def wait(self) -> Done:
        self.thread.join(JOIN)
        assert not self.thread.is_alive(), "the call hangs"
        return self

    def cut(self, kind: type[httpx.TimeoutException], limit: float) -> None:
        """Cut by ``kind``, at ``limit``, not before."""
        self.wait()
        assert type(self.error) is kind, (self.error, self.value, self.took)
        assert limit - 0.01 <= self.took < SOON

    def result(self) -> Any:
        self.wait()
        if self.error is not None:
            raise self.error
        return self.value


def within(act: Callable[[], Any]) -> Done:
    """``act`` in its own thread, over in a bounded time."""
    return Done(act).wait()


Build = Callable[..., HttpClient]


@pytest.fixture
def build(monkeypatch: pytest.MonkeyPatch) -> Iterator[Build]:
    """``build(limit, …)``: a client under this limit, set as the operator does."""
    built: list[HttpClient] = []

    def start(limit: float | None = LIMIT, *, guard: ScopeGuard | None = None,
              **kw: Any) -> HttpClient:
        if limit is not None:
            monkeypatch.setenv(VAR, str(limit))
        built.append(HttpClient(guard or _local_guard(), **kw))
        return built[-1]

    yield start
    for http in built:
        http.close()


def _local_guard(rps: float = 1000) -> ScopeGuard:
    scope = _scope(["127.0.0.1", "many.test", "unknown.test", "a.test"])
    return _guard(scope) if rps == 1000 else ScopeGuard(scope.assets, ExecutionPolicy(
        required_user_agent="bh/1.0", requests_per_second=rps))


def _get(http: HttpClient, url: str) -> Done:
    return within(lambda: http.get(url, CATEGORY))


# === I1036 configuration ======================================================================

REFUSAL = (f"invalid config file ${VAR}: environment variable must be a finite number of seconds "
           "greater than 0")


@pytest.mark.parametrize(("raw", "want"), [
    (None, 120.0), ("", 120.0), ("300", 300.0), ("0.5", 0.5), ("1e3", 1000.0)])
def test_i1036_the_values_accepted(monkeypatch: pytest.MonkeyPatch, raw: str | None,
                                   want: float) -> None:
    if raw is not None:
        monkeypatch.setenv(VAR, raw)
    assert config.http_timeout_seconds() == want


@pytest.mark.parametrize("raw", ["0", "-1", "-0.5", "nan", "inf", "-inf", " ", "10s", "s3cr3t"])
def test_i1036_any_other_value_is_refused_and_never_shown(
        monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv(VAR, raw)
    with pytest.raises(config.HttpTimeoutSecondsEnvError) as info:
        config.http_timeout_seconds()
    assert isinstance(info.value, config.ConfigFileError) and str(info.value) == REFUSAL
    assert info.value.__context__ is None or info.value.__suppress_context__
    with pytest.raises(config.HttpTimeoutSecondsEnvError):  # by the client, whoever builds it
        HttpClient(_local_guard())


def test_i1036_recon_refuses_it_before_any_request(
        make: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    world = make(HOST, **_apps(f"https://{HOST}"))
    monkeypatch.setenv(VAR, "s3cr3t")
    out = world.main("cli", "recon", HOST)
    shown = capsys.readouterr()
    assert out.code == 2 and shown.err.count(REFUSAL) == 1
    assert "s3cr3t" not in shown.out + shown.err
    assert (out.seen, out.launches, world.calls) == ([], [], [])
    monkeypatch.setenv(VAR, "300")  # CONTROL
    out = world.main("cli", "recon", HOST)
    assert out.code == 0 and out.seen


def test_i1036_a_campaign_refuses_it_and_writes_none(
        make: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    world = make(HOST, **_apps(f"https://{HOST}"))
    monkeypatch.setenv(VAR, "s3cr3t")
    out = world.campaign()
    shown = capsys.readouterr()
    assert out.code == 2 and "s3cr3t" not in shown.out + shown.err
    assert f"${VAR}" in shown.err
    assert (out.seen, out.launches, world.calls) == ([], [], [])
    assert CampaignStore(out.tdir).load_meta() is None
    monkeypatch.setenv(VAR, "300")  # CONTROL
    out = world.campaign()
    assert out.seen and CampaignStore(out.tdir).load_meta() is not None


def test_i1036_the_mcp_tool_refuses_it_and_the_server_lives(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[HttpClient] = []

    def spy(**kw: Any) -> rp.ReconReport:
        calls.append(kw["http"])
        return rp.ReconReport(steps=[], endpoints=[], hosts=[])

    monkeypatch.setattr(mcp_runtime, "run_recon_pipeline", spy)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv(VAR, "s3cr3t")
    scope = _scope(["a.ex.com"])
    with McpRuntime(target="a.ex.com", scope=scope, guard=_guard(scope)) as runtime:
        server = McpServer(runtime)

        def ask(rank: int, method: str, **params: Any) -> dict[str, Any]:
            answer = server.handle({"jsonrpc": "2.0", "id": rank, "method": method,
                                    "params": params})
            assert answer is not None and answer["id"] == rank
            return answer

        refused = ask(1, "tools/call", name="recon", arguments={})
        assert "result" not in refused and calls == []
        assert refused["error"]["message"] == f"HttpTimeoutSecondsEnvError: {REFUSAL}"
        assert ask(2, "tools/list")["result"]["tools"]
        monkeypatch.setenv(VAR, "300")
        assert ask(3, "tools/call", name="recon", arguments={})["result"]["isError"] is False
        assert len(calls) == 1


def test_i1036_the_dotenv_is_read_and_the_environment_wins(
        make: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    world = make(HOST, **_apps(f"https://{HOST}"))
    (tmp_path / ".env").write_text(f"{VAR}=10s\n", "utf-8")
    monkeypatch.setenv(VAR, "300")
    assert world.main("cli", "recon", HOST).code == 0
    monkeypatch.delenv(VAR)
    capsys.readouterr()
    assert world.main("cli", "recon", HOST).code == 2
    assert REFUSAL in capsys.readouterr().err


# === I1037, I1038 an answer that never ends ===================================================

@pytest.mark.parametrize("injected", [False, True], ids=["owned", "injected"])
@pytest.mark.parametrize("warm", [False, True], ids=["new", "reused"])
@pytest.mark.parametrize("how", [*DRIPS, "mute"])
def test_i1037_a_dripping_answer_is_cut_at_the_limit(
        how: str, warm: bool, injected: bool, serve: Any, build: Build) -> None:
    site = serve()
    own = httpx.Client(timeout=FAR) if injected else None
    http = build(client=own)
    if warm:
        assert _get(http, f"{site.origin}/ok").result().body == b"fine"
    _get(http, f"{site.origin}/{how}").cut(httpx.ReadTimeout, LIMIT)
    assert site.asked[-1] == f"/{how}" and site.connections == 1  # CONTROL: reused when warm
    assert site.dripped > 0 or how == "mute"
    if own is not None:
        own.close()


def test_i1038_an_endless_answer_always_ready_is_cut(serve: Any, build: Build) -> None:
    site = serve()
    _get(build(), f"{site.origin}/flood").cut(httpx.ReadTimeout, LIMIT)


class Wire(httpcore.NetworkStream):
    """A connection that is always ready and remembers the time given to each wait."""

    def __init__(self) -> None:
        self.given: list[tuple[str, float | None]] = []
        self.over: Wire | None = None  # the TLS connection made of it
        self.tls: tuple[Any, str | None] | None = None  # the context and name it was made with
        self.closed = False

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        self.given.append(("read", timeout))
        return b"x"

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.given.append(("write", timeout))

    def start_tls(self, ssl_context: Any, server_hostname: str | None = None,
                  timeout: float | None = None) -> httpcore.NetworkStream:
        self.given.append(("start_tls", timeout))
        self.tls = (ssl_context, server_hostname)
        self.over = Wire()
        return self.over

    def close(self) -> None:
        self.closed = True

    def get_extra_info(self, info: str) -> Any:
        return f"own {info}"


@pytest.mark.parametrize("tls", [False, True], ids=["clear", "tls"])
def test_i1038_every_wait_of_a_connection_obeys_the_limit(
        tls: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """In clear as over TLS (no certificate here, PLAN hyp. 1326): the connection given back is
    bounded, a wait gets the time left, and past the limit nothing more is read or written."""
    wire = Wire()
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", lambda *_a, **_k: wire)

    def act() -> None:
        stream: Any = http_mod._BoundedBackend().connect_tcp("127.0.0.1", 9, timeout=9.0)
        own = wire
        if tls:
            context = object()  # the client's own verification settings, passed on AS THEY ARE
            stream = stream.start_tls(context, "h", 9.0)
            assert wire.over is not None and wire.tls is not None
            assert wire.tls[0] is context and wire.tls[1] == "h"
            own = wire.over
        assert stream.read(1, 9.0) == b"x"  # no request: as httpcore asked
        assert own.given == [("read", 9.0)]
        own.given.clear()
        http_mod._REQUEST.ends = time.monotonic() + 5.0
        stream.read(1, 9.0)
        stream.write(b"x", 9.0)
        stream.read(1)
        stream.read(1, 0.1)
        waits = [t for _, t in own.given]
        assert all(t is not None and 0 < t <= 5.0 for t in waits) and waits[-1] == 0.1
        own.given.clear()
        http_mod._REQUEST.ends = time.monotonic()
        with pytest.raises(httpcore.ReadTimeout):
            stream.read(1, 9.0)
        with pytest.raises(httpcore.WriteTimeout):
            stream.write(b"x", 9.0)
        assert own.given == []
        assert stream.get_extra_info("socket") == "own socket"
        stream.close()
        assert own.closed

    within(act).result()  # its own thread: the limit set by hand dies with it


# === I1039 the connection =====================================================================

def test_i1039_a_dripping_tls_negotiation_is_cut(serve: Any, build: Build) -> None:
    site = serve(hello=True)
    _get(build(), f"{site.origin}/").cut(httpx.ConnectTimeout, LIMIT)
    assert site.asked == ["tls"] and site.dripped > 0  # CONTROL


@contextmanager
def _mute(host: str, port: int) -> Iterator[None]:
    """``host:port`` accepts nothing and refuses nothing: its queue is full."""
    held: list[socket.socket] = []
    with socket.create_server((host, port), backlog=0):
        try:
            for _ in range(16):
                held.append(socket.socket())
                held[-1].settimeout(0.5)
                held[-1].connect((host, port))
            pytest.fail("the queue never fills up")
        except TimeoutError:
            yield
        finally:
            for sock in held:
                sock.close()


class Names:
    """Name resolution: ``many.test`` has these addresses, ``unknown.test`` has none. ``tried``:
    every address a connection was asked for."""

    def __init__(self, mp: pytest.MonkeyPatch, *many: str) -> None:
        self.tried: list[str] = []
        resolve, create = socket.getaddrinfo, socket.create_connection

        def getaddrinfo(host: Any, port: Any, *args: Any, **kw: Any) -> Any:
            if host == "unknown.test":
                raise socket.gaierror(-2, "Name or service not known")
            if host == "many.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in many]
            return resolve(host, port, *args, **kw)

        def create_connection(address: Any, *args: Any, **kw: Any) -> socket.socket:
            self.tried.append(address[0])
            return create(address, *args, **kw)

        mp.setattr(socket, "getaddrinfo", getaddrinfo)
        mp.setattr(socket, "create_connection", create_connection)


def test_i1039_many_silent_addresses_have_one_limit_in_all(
        serve: Any, build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    port = serve().port
    with _mute("127.0.0.2", port):
        names = Names(monkeypatch, *["127.0.0.2"] * 5)
        _get(build(), f"http://many.test:{port}/").cut(httpx.ConnectTimeout, LIMIT)
        assert names.tried == ["127.0.0.2"]
        names.tried.clear()
        # a limit far away: every address has the whole ``timeout``, as before
        done = _get(build(FAR, timeout=0.2), f"http://many.test:{port}/")
        done.cut(httpx.ConnectTimeout, 5 * 0.2)
        assert names.tried == ["127.0.0.2"] * 5


def test_i1039_past_the_limit_no_other_address_is_tried(
        serve: Any, build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    site = serve()
    with _mute("127.0.0.2", site.port):
        names = Names(monkeypatch, "127.0.0.2", "127.0.0.1")
        _get(build(), f"http://many.test:{site.port}/ok").cut(httpx.ConnectTimeout, LIMIT)
        assert names.tried == ["127.0.0.2"] and site.connections == 0
        # CONTROL: the time is there, the second address serves
        done = _get(build(FAR, timeout=0.3), f"http://many.test:{site.port}/ok")
        assert done.result().body == b"fine"


def test_i1039_a_refused_address_is_followed_by_the_next(
        serve: Any, build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    site = serve()
    names = Names(monkeypatch, "127.0.0.2", "127.0.0.1")
    done = _get(build(FAR), f"http://many.test:{site.port}/ok")
    assert done.result().body == b"fine" and names.tried == ["127.0.0.2", "127.0.0.1"]


@pytest.mark.parametrize("name", ["many.test", "unknown.test"])
def test_i1039_no_address_answers_as_with_a_bare_client(
        name: str, serve: Any, build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    Names(monkeypatch, "127.0.0.2", "127.0.0.3")
    url = f"http://{name}:{serve().port}/"
    ours = _get(build(FAR), url)
    with httpx.Client() as bare:
        theirs = within(lambda: bare.get(url))
    assert type(ours.error) is type(theirs.error) is httpx.ConnectError
    assert str(ours.error) == str(theirs.error) != ""


# === I1040 after a cut ========================================================================

class Journal:
    """A request journal that only remembers."""

    def __init__(self) -> None:
        self.sent = 0
        self.done: list[tuple[int, int | None, str | None]] = []

    def before_send(self, **_: Any) -> int:
        self.sent += 1
        return self.sent

    def after_send(self, seq: int, *, status: int | None, error: str | None,
                   elapsed_ms: int) -> None:
        self.done.append((seq, status, error))


@pytest.mark.parametrize("how", [*DRIPS, "mute", "flood"])
def test_i1040_the_client_goes_on_after_a_cut(how: str, serve: Any, build: Build) -> None:
    site, guard, journal = serve(), _local_guard(), Journal()
    guard.audit = journal  # type: ignore[assignment]
    http = build(guard=guard)
    _get(http, f"{site.origin}/{how}").cut(httpx.ReadTimeout, LIMIT)
    assert http.sent_count == 1 and journal.done == [(1, None, "ReadTimeout")]
    assert _get(http, f"{site.origin}/ok").result().body == b"fine"
    assert http.sent_count == 2 and journal.done[1:] == [(2, 200, None)]
    assert site.connections == 2  # the cut connection is not used again
    assert within(http.close).error is None


def test_i1040_a_cut_answer_is_not_observed(serve: Any, build: Build) -> None:
    """S18-D counts answers: 503 cut before their end are none."""
    head = b"HTTP/1.1 503 No\r\nContent-Length: 4\r\n\r\n"

    def route(target: str) -> bytes:
        return head + (b"" if target == "/cut" else b"busy")  # cut: the body never comes

    site = serve(route)
    http = build(0.3)
    for _ in range(http_mod.AVAIL_MIN_SAMPLES):
        _get(http, f"{site.origin}/cut").cut(httpx.ReadTimeout, 0.3)
    assert http.availability_signals == () and http._availability._windows == {}
    for _ in range(http_mod.AVAIL_MIN_SAMPLES):  # CONTROL
        assert _get(http, f"{site.origin}/whole").result().status == 503
    assert len(http.availability_signals) == 1


def test_i1040_cuts_at_random_instants_never_block_the_client(serve: Any, build: Build) -> None:
    site, http = serve(), build(FAR)

    def act() -> tuple[int, int]:
        rng, cuts, served = random.Random(72), 0, 0
        end = time.monotonic() + 2.0
        while time.monotonic() < end or cuts < 5:
            http._max_seconds = rng.uniform(0.0001, 0.008)
            try:
                http.get(f"{site.origin}/beads", CATEGORY)
            except httpx.TimeoutException:
                cuts += 1
            http._max_seconds = FAR
            assert http.get(f"{site.origin}/ok", CATEGORY).body == b"fine"
            served += 1
        http.close()
        return cuts, served

    cuts, served = within(act).result()
    assert served >= cuts >= 5


# === I1041 an ordinary target =================================================================

PAGES = {"/big": _whole(bytes(range(256)) * 4096),
         "/move": _whole(b"", "Location: /elsewhere", status="302 Found"),
         "/cookies": _whole(b"c", "Set-Cookie: a=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
                            "Set-Cookie: b=2; Path=/", "X-Two: 1", "X-Two: 2")}


@pytest.mark.parametrize("path", ["/slow", "/late", *PAGES])
def test_i1041_the_same_answer_and_the_same_bytes_as_a_bare_client(
        path: str, serve: Any, build: Build) -> None:
    site = serve(lambda target: PAGES.get(target, target[1:]))
    guard, url = _local_guard(), site.origin + path
    http = build(None, guard=guard)  # nothing set: the default
    bare = httpx.Client(follow_redirects=False, timeout=30.0)
    for method, content in (("GET", None), ("POST", b"k=v")):  # the POST carries the cookies
        got = within(lambda m=method, c=content: http.request(
            m, url, CATEGORY, content=c)).result()
        theirs = within(lambda m=method, c=content: bare.request(
            m, url, headers=guard.identify({}), content=c)).result()
        assert isinstance(got, HttpResponse)
        assert (got.status, got.reason, got.headers, got.body, got.url, got.location,
                got.set_cookies) == (
            theirs.status_code, theirs.reason_phrase, dict(theirs.headers), theirs.content, url,
            theirs.headers.get("location"), theirs.headers.get_list("set-cookie"))
        assert site.received[-2] == site.received[-1]
    bare.close()
    assert site.received[-1].endswith(b"\r\n\r\nk=v")
    assert (b"\r\nCookie: a=1; b=2\r\n" in site.received[-1]) is (path == "/cookies")
    assert site.asked == [path] * 4  # a 3xx is not followed
    assert len(got.set_cookies) == 2 * (path == "/cookies")


def test_i1041_timeout_still_bounds_each_wait_alone(serve: Any, build: Build) -> None:
    site, http = serve(), build(FAR, timeout=0.6)
    _get(http, f"{site.origin}/mute").cut(httpx.ReadTimeout, 0.6)
    done = _get(http, f"{site.origin}/slow")  # longer than ``timeout``, each wait shorter
    assert done.result().body == b"fine" and done.took > 0.6


def test_i1041_the_waits_for_the_rate_are_not_counted(serve: Any, build: Build) -> None:
    """One request per second, a limit of 0.4 s: neither the pacing nor the RATE_LIMITED wait
    takes from it."""
    site, guard, naps = serve(), _local_guard(1), list[float]()

    def sleep(seconds: float) -> None:
        naps.append(seconds)
        time.sleep(seconds)

    paced = build(0.4, guard=guard, sleep=sleep)
    other = build(0.4, guard=guard, sleep=sleep)  # it knows nothing of the first one's requests

    def act() -> None:
        for http in (paced, paced, other):
            with http.rate_limit_waiting(3):
                assert http.get(f"{site.origin}/ok", CATEGORY).body == b"fine"
            if http is paced and naps:
                assert naps[0] > 0.5  # CONTROL: the pacer waited longer than the limit
                naps.clear()

    within(act).result()
    assert other.rate_limit_waits >= 1 and naps[0] == 1.0  # CONTROL


def test_i1041_a_mock_transport_is_left_alone(build: Build) -> None:
    def answer(_: httpx.Request) -> httpx.Response:
        time.sleep(0.5)
        return httpx.Response(200, content=b"mock")

    transport = httpx.MockTransport(answer)
    before = dict(vars(transport))
    with httpx.Client(transport=transport) as own:
        http = build(0.3, client=own)
        assert http._client is own and own._transport is transport
        assert _get(http, "http://a.test/").result().body == b"mock"  # no network to wait for
    assert vars(transport) == before


# === I1042 threads, and the recon's own bound =================================================

@pytest.mark.parametrize("shared", [False, True], ids=["two-clients", "one-shared"])
@pytest.mark.parametrize("first", ["short", "long"])
def test_i1042_each_thread_has_its_own_limit(first: str, shared: bool, serve: Any,
                                             build: Build) -> None:
    site = serve()
    own = httpx.Client(timeout=FAR) if shared else None
    clients = {"short": build(LIMIT, client=own), "long": build(FAR, client=own)}
    paths = {"short": "body", "long": "slow"}
    done: dict[str, Done] = {}
    for rank, name in enumerate([first, *({"short", "long"} - {first})], 1):
        http, url = clients[name], f"{site.origin}/{paths[name]}"
        done[name] = Done(lambda http=http, url=url: http.get(url, CATEGORY))
        end = time.monotonic() + JOIN
        while len(site.asked) < rank and time.monotonic() < end:  # both at the same time
            time.sleep(0.005)
    done["short"].cut(httpx.ReadTimeout, LIMIT)
    assert done["long"].result().body == b"fine" and done["long"].took > LIMIT
    if own is not None:
        own.close()


@pytest.mark.parametrize(("limit", "cap"), [(0.4, FAR), (FAR, 0.4), (0.4, 0.8), (0.8, 0.4)])
def test_i1042_the_shorter_of_the_two_bounds_wins(limit: float, cap: float, serve: Any,
                                                  build: Build) -> None:
    """``cap``: the bound the recon time cap (BH38) puts around a request."""
    site, http = serve(), build(limit)

    def act() -> Any:
        with rp._ends_by(time.monotonic() + cap):
            return http.get(f"{site.origin}/body", CATEGORY)

    within(act).cut(httpx.ReadTimeout, 0.4)
    assert _get(http, f"{site.origin}/ok").result().body == b"fine"


@pytest.mark.parametrize("path", ["ok", "body"])
def test_i1042_an_injected_client_used_alone_is_not_bounded(path: str, serve: Any,
                                                            build: Build) -> None:
    site = serve()
    with httpx.Client(timeout=FAR) as own:
        http = build(LIMIT, client=own)

        def act() -> Any:
            with suppress(httpx.ReadTimeout):
                http.get(f"{site.origin}/{path}", CATEGORY)
            return own.get(f"{site.origin}/late")  # the same thread, 1 s

        assert within(act).result().content == b"fine"
    assert site.asked == [f"/{path}", "/late"]


# === I1043 end to end =========================================================================

TARGET = "127.0.0.1"


def _workspace(tmp_path: Path, mp: pytest.MonkeyPatch, *assets: str) -> Path:
    mp.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    mp.setenv("BUGHUNTER_RPS", "1000")
    folder = config.target_dir(TARGET)
    folder.mkdir(parents=True)
    (folder / "scope.json").write_text(
        json.dumps({"assets": list(assets), "exclusions": []}), "utf-8")
    return folder


@pytest.mark.parametrize("how", [*DRIPS, "mute", "flood"])
def test_i1043_a_recon_of_a_dripping_target_ends(
        how: str, tmp_path: Path, serve: Any, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    site = serve(lambda _target: how)
    url = f"{site.origin}/"
    folder = _workspace(tmp_path, monkeypatch, url)
    monkeypatch.setenv(VAR, "0.3")
    page = _hx(url, status_code=302, title="T", header={"location": "/hop1"}) + "\n"
    monkeypatch.setattr(rp, "SubprocessRunner", lambda: Scripted(
        httpx=[page], katana={url: f"{site.origin}/app.js\n"}))
    assert config.recon_max_seconds() is None  # no cap: only the limit of one request
    assert within(lambda: cli.main(["recon", TARGET])).result() == 0
    assert "endpoints recorded:" in capsys.readouterr().out
    assert {"/favicon.ico", "/hop1", "/openapi.json", "/app.js"} <= set(site.asked)  # CONTROL
    assert "truncated" not in json.loads((folder / "assets.json").read_text("utf-8"))


def _template(target: str) -> bytes:
    """A page that evaluates what it is given."""
    value = parse_qs(urlsplit(target).query).get("name", [""])[0]
    shown = "9801547" if "1337*7331" in value else value
    return _whole(f"<p>Hello {shown}</p>".encode(), "Content-Type: text/html")


def _findings(folder: Path) -> dict[str, dict[str, Any]]:
    """The last state of each finding."""
    rows = [json.loads(ln) for ln in (folder / "findings.jsonl").read_text("utf-8").splitlines()]
    return {row["id"]: row for row in rows}


def test_i1043_hunt_skips_a_dripping_lead_and_validate_confirms_nothing(
        tmp_path: Path, serve: Any, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    dripping = {"/drip"}
    site = serve(lambda t: "body" if urlsplit(t).path in dripping else _template(t))
    folder = _workspace(tmp_path, monkeypatch, f"{site.origin}/")
    monkeypatch.setenv(VAR, "0.4")
    (folder / "leads.json").write_text(json.dumps({"schema": "bughunter/leads@1", "leads": [
        {"target": {"host": TARGET, "path": path, "param": "name"}, "vuln_class": "ssti",
         "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
         "endpoint_ids": []} for path in ("/drip", "/page")]}), "utf-8")
    (folder / "endpoints.jsonl").write_text(json.dumps({
        "id": "ep_1", "ts": "", "method": "GET", "url": f"{site.origin}/", "host": TARGET,
        "path": "/", "source": "httpx"}) + "\n", "utf-8")

    assert within(lambda: cli.main(["hunt", TARGET])).result() == 0
    out, err = capsys.readouterr()
    skipped = (f"skipped unreachable lead: family=ssti origin=127.0.0.1:{site.port} "
               "(ReadTimeout)")
    assert err.count(f"auto-hunt: {skipped}") == 1
    assert "auto-hunt: probed=1 findings=1 " in out and "unreachable=1)" in out
    asked = [urlsplit(t).path for t in site.asked]
    assert asked.index("/drip") < asked.index("/page")  # the dripping one came first
    ((_, draft),) = _findings(folder).items()
    assert draft["status"] == "draft" and "/page" in draft["title"]

    dripping.add("/page")
    asked_before = len(site.asked)
    assert within(lambda: cli.main(["validate", TARGET])).result() == 0
    out, err = capsys.readouterr()
    assert f"auto-validate: {skipped}" in err and "CONFIRMED" not in out
    assert len(site.asked) > asked_before  # CONTROL: it did ask
    assert {f["status"] for f in _findings(folder).values()} == {"draft"}

    dripping.clear()  # CONTROL: the same draft, a target that answers
    assert within(lambda: cli.main(["validate", TARGET])).result() == 0
    assert {f["status"] for f in _findings(folder).values()} == {"validated"}


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_i1043_the_proxy_of_the_environment_is_used_and_bounded(
        scheme: str, serve: Any, build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = serve(lambda target: "body" if target.endswith("drip") else (
        "headers" if target == "a.test:443" else "ok"))
    monkeypatch.setenv(f"{scheme}_proxy", proxy.origin)
    http = build()
    if scheme == "http":
        assert _get(http, "http://a.test/ok").result().body == b"fine"
        _get(http, "http://a.test/drip").cut(httpx.ReadTimeout, LIMIT)
        assert proxy.asked == ["http://a.test/ok", "http://a.test/drip"]
    else:  # the proxy drips its answer to CONNECT
        _get(http, "https://a.test/").cut(httpx.ReadTimeout, LIMIT)
        assert proxy.received[0].startswith(b"CONNECT a.test:443 ")


@pytest.mark.parametrize(("cls", "name"), [
    (httpx.Client, "_transport"), (httpx.Client, "_mounts"), (httpx.HTTPTransport, "_pool"),
    (httpcore.ConnectionPool, "_network_backend")])
@pytest.mark.parametrize("injected", [False, True], ids=["owned", "injected"])
def test_i1043_a_private_name_gone_is_refused_at_construction(
        cls: Any, name: str, injected: bool, serve: Any,
        monkeypatch: pytest.MonkeyPatch) -> None:
    site, init = serve(), cls.__init__

    def without(self: Any, *args: Any, **kw: Any) -> None:
        init(self, *args, **kw)
        delattr(self, name)

    HttpClient(_local_guard()).close()  # CONTROL
    monkeypatch.setattr(cls, "__init__", without)
    own = httpx.Client() if injected else None
    with pytest.raises(AttributeError, match=name):
        HttpClient(_local_guard(), client=own)
    assert site.connections == 0


# === I1044 the perimeter ======================================================================

def _need() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BASE} is absent")


def _head() -> str | None:
    """The commit that ADDED this file; None before it (the working tree is then read)."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _now(rel: str) -> str:
    head = _head()
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


def _assert_touch(rel: str, amended: set[str], added: set[str],
                  imports: Sequence[str] = ()) -> None:
    old, new = ast.parse(_show(rel, BASE)), ast.parse(_now(rel))
    was, now = _definitions(old.body), _definitions(new.body)
    assert set(now) - set(was) == added, rel
    assert [k for k in now if k not in added] == list(was), rel  # none removed nor reordered
    assert _changed(was, now) == amended, rel
    assert _imports(new) == sorted([*_imports(old), *imports]), rel


# file -> (amended, added definitions, new imports): the PLAN §BH72.3, §BH72.4, §BH72.6 lists
TOUCHES: dict[str, tuple[set[str], set[str], list[str]]] = {
    CONFIG_PY: (set(), {"HTTP_TIMEOUT_SECONDS_ENV_PATH", "DEFAULT_HTTP_TIMEOUT_SECONDS",
                        "HttpTimeoutSecondsEnvError", "http_timeout_seconds"}, []),
    HTTP_PY: ({"HttpClient", "<Expr-0>"},  # the docstring of the module
              {"_REQUEST", "_left", "_check_time", "_BoundedStream", "_BoundedBackend", "_bounded"},
              ["socket", "ssl", "threading", "collections.abc.Iterable", "typing.Any", "httpcore",
               "bughunter.config"]),
    "tests/test_escalation_availability.py": (
        {"_stripped_http", "test_i629_d_http_py_is_the_base_plus_the_three_additions"},
        {"BH72_LIMIT", "BH72_START", "BH72_STOP", "BH72_HTTP_NAMES", "BH72_HTTP_IMPORTS"}, []),
    "tests/test_hunter_toolbelt.py": (
        {"test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}, set(), []),
}


def test_i1044_the_changed_files_are_the_declared_set() -> None:
    _need()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", BASE, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {*TOUCHES, "README.md", NEW_TEST}


@pytest.mark.parametrize("rel", list(TOUCHES))
def test_i1044_the_files_change_by_the_declared_definitions(rel: str) -> None:
    _need()
    _assert_touch(rel, *TOUCHES[rel])


def test_i1044_the_client_changes_by_two_methods() -> None:
    _need()
    was, now = (next(_definitions(n.body) for n in ast.parse(source).body
                     if isinstance(n, ast.ClassDef) and n.name == "HttpClient")
                for source in (_show(HTTP_PY, BASE), _now(HTTP_PY)))
    assert list(was) == list(now) and _changed(was, now) == {"__init__", "request"}


def test_i1044_the_readme_gains_its_bullet_alone() -> None:
    _need()
    now = _now("README.md")
    start = now.index("- One request of bughunter's own HTTP client")
    end = now.index("- **No captured raw evidence", start)
    assert "\n- " not in now[start:end].rstrip("\n")  # ONE bullet
    assert now[:start] + now[end:] == _show("README.md", BASE)


def test_i1044_no_guard_is_silenced() -> None:
    _need()
    head = _head()
    diff = _git("diff", "-U0", BASE, *([head] if head else []), "--", "tests")
    assert isinstance(diff, subprocess.CompletedProcess) and diff.returncode == 0
    lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
             if ln.startswith("+") and not ln.startswith("+++")]
    assert sum("BH72 (PLAN §BH72.6)" in ln for ln in lines) >= 2  # CONTROL
    assert not any(":(" + "exclude)" in ln for ln in lines)
