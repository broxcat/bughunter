"""BH72 part B (PLAN §BH72.10-§BH72.17): the TLS trust of ONE declared https origin.

Every server is on the loopback and gives up by itself; what could block runs in a daemon thread
joined for a bounded time: a regression is RED, it never hangs. The certificates are made here, for
one run, by the standard library alone: no key in the repository, no new dependency, no ``openssl``
program.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import http.server
import ipaddress
import json
import os
import secrets
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, urlsplit

import httpcore
import httpx
import pytest

from bughunter import cli, config
from bughunter.security import ScopeError, ScopeGuard, load_scope
from bughunter.security.scope import parse_scope
from bughunter.tools.http import HttpClient, _ByOrigin
from test_recon_ffuf_accept import _show
from test_recon_katana_accept import _git, _names, _untracked
from test_scope_port_exclusion import _changed, _definitions, _imports

REPO: Final = Path(__file__).resolve().parents[1]

# === throw-away P-256 certificates =============================================================

_P: Final = 2**256 - 2**224 + 2**192 + 2**96 - 1
_N: Final = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G: Final = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
             0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
Point = tuple[int, int] | None


def _add(a: Point, b: Point) -> Point:
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    slope = ((3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, _P) if a == b
             else (b[1] - a[1]) * pow(b[0] - a[0], -1, _P)) % _P
    x = (slope * slope - a[0] - b[0]) % _P
    return x, (slope * (a[0] - x) - a[1]) % _P


def _times(k: int) -> tuple[int, int]:
    total: Point = None
    step: Point = _G
    while k:
        total = _add(total, step) if k & 1 else total
        step, k = _add(step, step), k >> 1
    assert total is not None
    return total


def _der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body).to_bytes(2, "big").lstrip(b"\0") or b"\0"
    return (bytes([tag]) + (size if len(body) < 128 else bytes([128 + len(size)]) + size) + body)


def _int(value: int) -> bytes:
    return _der(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def _oid(text: str) -> bytes:
    return _der(6, bytes.fromhex(text))


def _name(cn: str) -> bytes:
    return _der(0x30, _der(0x31, _der(0x30, _oid("550403"), _der(12, cn.encode()))))


def _pem(kind: str, der: bytes) -> str:
    return f"-----BEGIN {kind}-----\n{base64.encodebytes(der).decode()}-----END {kind}-----\n"


class Cert:
    """A certificate and its key; self-signed unless ``by`` signs it."""

    def __init__(self, cn: str, *names: str, ca: bool = False, by: Cert | None = None,
                 until: str = "490101000000Z", secret: int = 0) -> None:
        self.cn, self.secret = cn, secret or secrets.randbelow(_N - 1) + 1
        signer = by or self
        x, y = _times(self.secret)
        point = b"\0\4" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        curve, algo = _oid("2a8648ce3d030107"), _der(0x30, _oid("2a8648ce3d040302"))
        more = [_der(0x30, _oid("551d13"), _der(4, _der(0x30, b"\1\1\xff")))] if ca else []
        if names:
            more.append(_der(0x30, _oid("551d11"), _der(4, _der(0x30, *(
                _der(0x87, ipaddress.ip_address(n).packed) if n[0].isdigit()
                else _der(0x82, n.encode()) for n in names)))))
        body = _der(0x30, _der(0xA0, _int(2)), _int(secrets.randbits(64) + 1), algo,
                    _name(signer.cn), _der(0x30, _der(23, b"200101000000Z"),
                                           _der(23, until.encode())), _name(cn),
                    _der(0x30, _der(0x30, _oid("2a8648ce3d0201"), curve), _der(3, point)),
                    *([_der(0xA3, _der(0x30, *more))] if more else []))
        k = secrets.randbelow(_N - 1) + 1
        r = _times(k)[0] % _N
        s = pow(k, -1, _N) * (int.from_bytes(hashlib.sha256(body).digest(), "big")
                              + r * signer.secret) % _N
        self.pem = _pem("CERTIFICATE", _der(
            0x30, body, algo, _der(3, b"\0", _der(0x30, _int(r), _int(s)))))
        self.key = _pem("EC PRIVATE KEY", _der(
            0x30, _int(1), _der(4, self.secret.to_bytes(32, "big")), _der(0xA0, curve)))


CA = Cert("lab ca", ca=True)
LAB = Cert("router", ca=True)  # as `openssl req -x509` writes it: no name of the host, CA:TRUE
CERTS: Final = {
    "lab": LAB, "other": Cert("other", ca=True), "changed": Cert("router", ca=True),
    "same_key": Cert("router", ca=True, secret=LAB.secret), "signed_by_lab": Cert("x", by=LAB),
    "expired": Cert("old", until="210101000000Z"),
    "of_ca": Cert("x", "127.0.0.1", by=CA), "of_ca_elsewhere": Cert("x", "10.9.9.9", by=CA),
    "of_ca_expired": Cert("x", "127.0.0.1", by=CA, until="210101000000Z"),
}


# === servers and clients ======================================================================

class Site:
    """An https server that keeps its connections open; ``asked``: the (path, Cookie) it was
    really asked, ``peers``: the client's side of the connection of each of these requests;
    ``posted``: the headers and the body of each POST."""

    def __init__(self, folder: Path, cert: str, host: str = "127.0.0.1") -> None:
        self.asked: list[tuple[str, str | None]] = []
        self.peers: list[Any] = []
        self.posted: list[tuple[dict[str, str], bytes]] = []
        asked, peers, posted = self.asked, self.peers, self.posted
        pair = folder / f"{cert}.pair"
        pair.write_text(CERTS[cert].key + CERTS[cert].pem, "ascii")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pair)
        pair.unlink()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                peers.append(self.client_address)
                asked.append((self.path, self.headers.get("Cookie")))
                query = parse_qs(urlsplit(self.path).query)
                name = query.get("name", ["fine"])[0]
                body = b"9801547" if "1337*7331" in name else name.encode()
                self.send_response(302 if "to" in query else 200)
                for to in query.get("to", []):
                    self.send_header("Location", to)
                self.send_header("Set-Cookie", "seen=yes")
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                posted.append(({k.lower(): v for k, v in self.headers.items()}, body))
                self.do_GET()

            def log_message(self, *_args: Any) -> None:
                pass

        class Server(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

            def get_request(self) -> tuple[Any, Any]:
                raw, peer = super().get_request()
                raw.settimeout(10)
                return context.wrap_socket(
                    raw, server_side=True, do_handshake_on_connect=False), peer

            def handle_error(self, *_args: Any) -> None:
                pass

        self.server = Server((host, 0), Handler)
        self.port: int = self.server.server_address[1]
        shown = f"[{host}]" if ":" in host else host
        self.origin = f"https://{shown}:{self.port}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def site(tmp_path: Path) -> Iterator[Callable[..., Site]]:
    opened: list[Site] = []

    def start(cert: str, *args: Any) -> Site:
        opened.append(Site(tmp_path, cert, *args))
        return opened[-1]

    yield start
    for one in opened:
        one.close()


@pytest.fixture(autouse=True)
def _plain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing of the machine's own settings or keys, nothing but the loopback."""
    for name in list(os.environ):
        if name.startswith(("BUGHUNTER_", "SSL_CERT_")) or name.lower().endswith(
                ("_proxy", "_api_key")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    connect = socket.socket.connect

    def local(sock: socket.socket, address: Any) -> None:
        assert str(address[0]).startswith("127.") or address[0] == "::1", "not the loopback"
        connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", local)


def declared(url: str, **tls: object) -> dict[str, object]:
    return {"asset": url, "type": "web", "tls": tls}


def scope_file(folder: Path, assets: Sequence[object]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, cert in {**CERTS, "ca": CA}.items():
        (folder / f"{name}.pem").write_text(cert.pem, "ascii")
    path = folder / "scope.json"
    path.write_text(json.dumps({"assets": list(assets), "exclusions": []}), "utf-8")
    return path


def client(folder: Path, *assets: object, own: httpx.Client | None = None) -> HttpClient:
    scope = load_scope(scope_file(folder, [*assets, "127.0.0.1", "localhost", "::1"]))
    return HttpClient(ScopeGuard(scope.assets, config.build_policy(scope)), client=own)


def ok(http: HttpClient, url: str) -> None:
    assert http.get(url, "ACTIVE_SCANNING").status == 200, url


def refused(http: HttpClient, site_: Site, url: str = "",
            why: str = "CERTIFICATE_VERIFY_FAILED") -> None:
    before = len(site_.asked)
    with pytest.raises(httpx.ConnectError, match=why):
        http.get(url or site_.origin + "/", "ACTIVE_SCANNING")
    assert len(site_.asked) == before  # not one byte of the request


NOT_THE_ONE = "not the one scope.json gives"
CHOICES: Final = [{"cert": "lab.pem"}, {"insecure": True}]


# === I1045 no opt-in ==========================================================================

@pytest.mark.parametrize("cert", ["lab", "expired", "of_ca"])
def test_i1045_without_an_opt_in_an_invalid_certificate_is_refused(
        cert: str, site: Any, tmp_path: Path) -> None:
    here = site(cert)
    with client(tmp_path, here.origin + "/") as http:
        refused(http, here)
        assert type(http._client) is httpx.Client  # nothing between the caller and httpx


# === I1046 / I1048 one origin, no other =======================================================

@pytest.mark.parametrize("tls", CHOICES, ids=lambda t: next(iter(t)))
def test_i1046_the_declared_origin_answers_and_no_other(
        tls: dict[str, object], site: Any, tmp_path: Path) -> None:
    here, twin, other = site("lab"), site("lab"), site("other")
    with client(tmp_path, declared(here.origin + "/app", **tls)) as http:
        for _ in range(2):  # before and after connections exist
            ok(http, here.origin + "/")
            ok(http, here.origin + "/")
            refused(http, twin)  # same host, same certificate, another port
            refused(http, other)
            refused(http, here, f"https://localhost:{here.port}/")  # same server, another name
        assert http.sent_count == 10 and len(here.asked) == 4
        assert len(set(here.peers)) < 4  # CONTROL: a connection was open, and used again


@pytest.mark.parametrize("tls", CHOICES, ids=lambda t: next(iter(t)))
def test_i1046_a_redirect_is_given_back_and_never_followed(
        tls: dict[str, object], site: Any, tmp_path: Path) -> None:
    """The other server is out of the scope, and shows the very certificate that is trusted."""
    here, there = site("lab"), site("lab")
    scope = load_scope(scope_file(tmp_path, [declared(here.origin + "/", **tls)]))
    with HttpClient(ScopeGuard(scope.assets, config.build_policy(scope))) as http:
        away = there.origin + "/stolen"
        answer = http.get(f"{here.origin}/go?to={away}", "ACTIVE_SCANNING")
        assert (answer.status, answer.location) == (302, away)
        assert answer.url == f"{here.origin}/go?to={away}"
    assert len(here.asked) == 1 and not there.peers and not there.asked


@pytest.mark.parametrize("tls", CHOICES, ids=lambda t: next(iter(t)))
def test_i1046_a_request_arrives_whole(
        tls: dict[str, object], site: Any, tmp_path: Path) -> None:
    here = site("lab")
    path = scope_file(tmp_path, [])
    path.write_text(json.dumps({
        "assets": [declared(here.origin + "/", **tls)], "exclusions": [], "user_agent": "ua test",
        "identity": {"headers": {"X-Bughunter-Researcher": "me"}}}), "utf-8")
    scope = load_scope(path)
    with HttpClient(ScopeGuard(scope.assets, config.build_policy(scope))) as http:
        assert http.request(
            "POST", here.origin + "/form", "ACTIVE_SCANNING", content=b'{"a": 1}',
            headers={"Content-Type": "application/json", "X-Mine": "yes"}).status == 200
    ((headers, body),) = here.posted
    assert body == b'{"a": 1}'
    assert {k: headers.get(k) for k in (
        "user-agent", "x-bughunter-researcher", "content-type", "x-mine")} == {
        "user-agent": "ua test", "x-bughunter-researcher": "me",
        "content-type": "application/json", "x-mine": "yes"}


def test_i1046_port_443_is_not_every_port(site: Any, tmp_path: Path) -> None:
    """httpx's own ``mounts`` read ``https://h:443`` as ``h`` on any port."""
    here = site("lab")
    with client(tmp_path, declared("https://127.0.0.1/", insecure=True)) as http:
        refused(http, here)


@pytest.mark.parametrize(("url", "mine"), [
    ("https://a.test/", True), ("https://a.test:443/x?y", True), ("https://A.TEST/", True),
    ("https://a.test:8443/", False), ("http://a.test/", False), ("http://a.test:443/", False),
    ("https://b.test/", False), ("https://x.a.test/", False), ("https://a.test.b.test/", False),
    ("https://a.test./", False), ("https://a.test@b.test/", False),
    ("https://b.test/a.test", False),
    ("https://[2001:db8::1]:8443/", True), ("https://[2001:DB8:0::1]:8443/", True),
    ("https://[2001:db8::1]/", False), ("https://[2001:db8::2]:8443/", False),
    ("https://xn--bcher-kva.test/", True), ("https://XN--BCHER-KVA.test/", True),
    ("https://xn--bcher-kva.test./", False)])
def test_i1046_which_client_serves_which_url(url: str, mine: bool) -> None:
    def answering(status: int) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(status)))

    chosen = _ByOrigin(answering(200), {
        ("a.test", 443): answering(201), ("2001:db8::1", 8443): answering(201),
        ("xn--bcher-kva.test", 443): answering(201)})
    assert (chosen.request("GET", url).status_code == 201) is mine
    chosen.close()
    assert all(c.is_closed for c in (chosen._own, *chosen._trusted.values()))


def test_i1046_every_spelling_of_the_origin_is_the_origin(site: Any, tmp_path: Path) -> None:
    six, name = site("lab", "::1"), site("lab")
    with client(tmp_path, declared(f"https://[0:0::1]:{six.port}/", cert="lab.pem"),
                declared(f"https://LocalHost:{name.port}/", insecure=True)) as http:
        ok(http, f"https://[::1]:{six.port}/")
        ok(http, f"https://[0:0:0:0::1]:{six.port}/")
        ok(http, f"https://LOCALHOST:{name.port}/")
        refused(http, name)


def test_i1046_an_international_name_is_declared_in_ascii(tmp_path: Path) -> None:
    """In Unicode it is refused as any such asset, with or without ``tls``; in punycode the
    declared origin is the one httpx connects to."""
    name = "https://b\u00fccher.test/"
    for asset in (name, declared(name, insecure=True)):
        with pytest.raises(ScopeError, match="punycode"):
            load_scope(scope_file(tmp_path, [asset]))
    url = "https://XN--Bcher-kva.test/"
    (asset_,) = load_scope(scope_file(tmp_path, [declared(url, insecure=True)])).assets
    assert asset_.tls is not None
    assert (asset_.tls.host.encode(), asset_.tls.port) == (httpx.URL(url).raw_host, 443)


def test_i1048_two_trusts_never_mix(site: Any, tmp_path: Path) -> None:
    """Each origin its own certificate; what one accepts the other refuses."""
    a, b = site("lab"), site("lab")
    with client(tmp_path, declared(a.origin + "/", cert="lab.pem"),
                declared(b.origin + "/", cert="other.pem")) as http:
        ok(http, a.origin + "/")
        refused(http, b)
    with client(tmp_path / "2", declared(a.origin + "/", insecure=True),
                declared(b.origin + "/", cert="other.pem")) as http:
        ok(http, a.origin + "/")
        refused(http, b)


def test_i1048_threads_and_cookies_stay_apart(site: Any, tmp_path: Path) -> None:
    here, there, other = site("lab"), site("lab"), site("other")
    with client(tmp_path, declared(here.origin + "/", insecure=True),
                declared(there.origin + "/", insecure=True)) as http:
        for one in (here, there, here):
            ok(http, one.origin + "/")
        assert here.asked == [("/", None), ("/", "seen=yes")] and there.asked == [("/", None)]
        answers: list[tuple[str, bool]] = []

        def many(one: Site, good: bool) -> None:
            for _ in range(25):
                try:
                    http.get(one.origin + "/", "ACTIVE_SCANNING")
                    answered = True
                except httpx.ConnectError:
                    answered = False
                answers.append((one.origin, answered is good))

        threads = [threading.Thread(target=many, args=a, daemon=True)
                   for a in ((here, True), (other, False)) * 2]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        assert sorted(answers) == sorted([(here.origin, True), (other.origin, True)] * 50)
        assert not other.asked and len(here.asked) == 52


# === I1047 what a pin accepts =================================================================

@pytest.mark.parametrize(("tls", "cert", "why"), [
    ({"cert": "lab.pem"}, "lab", None),
    ({"cert": "lab.pem"}, "changed", "CERTIFICATE_VERIFY_FAILED"),
    ({"cert": "lab.pem"}, "same_key", "CERTIFICATE_VERIFY_FAILED"),
    ({"cert": "lab.pem"}, "signed_by_lab", NOT_THE_ONE),
    ({"cert": "expired.pem"}, "expired", None),
    ({"cert": "of_ca_elsewhere.pem"}, "of_ca_elsewhere", None),
    ({"cert": "ca.pem"}, "of_ca", NOT_THE_ONE),
    ({"ca": "ca.pem"}, "of_ca", None),
    ({"ca": "ca.pem"}, "of_ca_elsewhere", "IP address mismatch"),
    ({"ca": "ca.pem"}, "of_ca_expired", "expired"),
    ({"ca": "ca.pem"}, "lab", "self.signed certificate"),
    ({"ca": "lab.pem"}, "lab", "IP address mismatch"),
])
def test_i1047_a_pin_is_that_certificate_and_a_ca_checks_the_name(
        tls: dict[str, object], cert: str, why: str | None, site: Any, tmp_path: Path) -> None:
    here = site(cert)
    with client(tmp_path, declared(here.origin + "/", **tls)) as http:
        ok(http, here.origin + "/") if why is None else refused(http, here, why=why)


@pytest.mark.parametrize("tls", [{"cert": "lab.pem"}, {"ca": "lab.pem"}], ids=["cert", "ca"])
def test_i1047_a_trust_adds_nothing_to_the_usual_authorities(
        tls: dict[str, object], site: Any, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """``SSL_CERT_FILE``, httpx's own global way, still serves the others and not this origin,
    whose certificate it would accept."""
    here, other = site("of_ca"), site("of_ca")
    folder = tmp_path / "t"
    scope_file(folder, [])
    monkeypatch.setenv("SSL_CERT_FILE", str(folder / "ca.pem"))
    with client(folder, declared(here.origin + "/", **tls)) as http:
        refused(http, here)
        ok(http, other.origin + "/")  # CONTROL: the variable works


# === I1049 no way to turn the verification off for all ========================================

@pytest.mark.parametrize("asset", [
    "*.lab.test", "lab.test", "10.0.0.0/8", "10.0.0.1", "http://lab.test:8443/", "*", "https://*/",
    "https://*.lab.test/", ""])
@pytest.mark.parametrize("tls", [*CHOICES, {"ca": "ca.pem"}], ids=lambda t: next(iter(t)))
def test_i1049_only_one_https_url_can_carry_a_trust(
        asset: str, tls: dict[str, object], tmp_path: Path) -> None:
    with pytest.raises(ScopeError):
        load_scope(scope_file(tmp_path, [declared(asset, **tls)]))


@pytest.mark.parametrize("url", ["https://a.test:0/", "https://[2001:db8::1]:0/x"])
@pytest.mark.parametrize("tls", [*CHOICES, {"ca": "ca.pem"}], ids=lambda t: next(iter(t)))
def test_i1049_port_0_carries_no_trust(
        url: str, tls: dict[str, object], tmp_path: Path) -> None:
    """httpcore would connect to 443, which is not the origin the operator wrote."""
    with pytest.raises(ScopeError, match="only for a 'web' or 'api'"):
        load_scope(scope_file(tmp_path, [declared(url, **tls)]))
    assert load_scope(scope_file(tmp_path, [url])).assets  # CONTROL: refused for its ``tls``


def test_i1049_an_api_can_carry_a_trust_too(site: Any, tmp_path: Path) -> None:
    here = site("lab")
    with client(tmp_path, {**declared(here.origin + "/", cert="lab.pem"), "type": "api"}) as http:
        ok(http, here.origin + "/")


def test_i1049_a_dropped_type_carries_none(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="only for a 'web' or 'api'"):
        load_scope(scope_file(tmp_path, [
            {"asset": "https://a.test/", "type": "mobile-ios", "tls": {"insecure": True}}]))


def test_i1049_the_choice_is_given_once_and_authorises_nothing(tmp_path: Path) -> None:
    for second in ("https://a.test:443/x", "https://A.test/"):
        with pytest.raises(ScopeError, match="twice for the same host and port"):
            load_scope(scope_file(tmp_path, [declared("https://a.test/", insecure=True),
                                             declared(second, cert="lab.pem")]))
    scope = load_scope(scope_file(tmp_path, [declared("https://a.test:8443/app", insecure=True)]))
    assert scope.allows_url("https://a.test:8443/app/x")
    for url in ("https://a.test:8443/", "https://a.test/app", "https://b.test:8443/app"):
        assert not scope.allows_url(url)


@pytest.mark.parametrize("kind", ["cert", "ca"])
def test_i1049_a_file_never_read_is_not_the_usual_trust(kind: str) -> None:
    """``parse_scope`` alone reads no file: such a scope gives no client, not a laxer one."""
    scope = parse_scope(json.dumps({"assets": [declared("https://a.test/", **{kind: "x.pem"})]}))
    with pytest.raises(ValueError):
        HttpClient(ScopeGuard(scope.assets, config.build_policy(scope)))


def test_i1049_an_injected_client_is_left_as_it_is(site: Any, tmp_path: Path) -> None:
    here, own = site("lab"), httpx.Client()
    http = client(tmp_path, declared(here.origin + "/", insecure=True), own=own)
    assert http._client is own
    refused(http, here)
    own.close()


# === I1050 a declaration that cannot be used ==================================================

@pytest.mark.parametrize("tls", [
    None, True, "insecure", [], {}, {"insecure": False}, {"insecure": 1}, {"insecure": "true"},
    {"insecure": None}, {"cert": ""}, {"cert": " "}, {"cert": True}, {"cert": ["lab.pem"]},
    {"cert": "a\nb"}, {"verify": False}, {"cert": "lab.pem", "insecure": True}], ids=repr)
def test_i1050_anything_but_one_explicit_choice_is_refused(tls: object, tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="'tls' must be an object with exactly one key"):
        load_scope(scope_file(tmp_path, [
            {"asset": "https://a.test/", "type": "web", "tls": tls}]))


JUNK: Final = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
FILES: Final[dict[str, tuple[bytes | None, str, str]]] = {
    "absent": (None, "cert", "absent"), "big": (b" " * 65537, "cert", "over 64 KiB"),
    "empty": (b"", "cert", "exactly one"), "empty_ca": (b"", "ca", "at least one"),
    "two": ((LAB.pem + CA.pem).encode(), "cert", "exactly one"),
    "key": ((LAB.pem + LAB.key).encode(), "cert", "private key"),
    "key_ca": ((LAB.key + LAB.pem).encode(), "ca", "private key"),
    "junk": (JUNK.encode(), "cert", "valid PEM"), "junk_ca": (JUNK.encode(), "ca", "valid PEM"),
    "der": (ssl.PEM_cert_to_DER_cert(LAB.pem), "cert", "valid PEM"),
}


@pytest.mark.parametrize("case", FILES)
def test_i1050_an_unusable_file_is_refused_and_never_shown(case: str, tmp_path: Path) -> None:
    data, kind, why = FILES[case]
    if data is not None:
        (tmp_path / "given.pem").write_bytes(data)
    with pytest.raises(ScopeError, match=why) as caught:
        load_scope(scope_file(tmp_path, [declared("https://a.test/", **{kind: "given.pem"})]))
    assert "given" not in str(caught.value) and str(tmp_path) not in str(caught.value)


@pytest.mark.parametrize("name", ["n" * 300, "lab.pem/x"], ids=["long", "through-a-file"])
def test_i1050_a_path_the_system_refuses_is_refused(name: str, tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="unreadable") as caught:
        load_scope(scope_file(tmp_path, [declared("https://a.test/", cert=name)]))
    assert name not in str(caught.value)


def test_i1050_a_file_that_cannot_be_read_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The file is there, reading it fails: the tests may run as root, whom no mode stops."""
    path = scope_file(tmp_path, [declared("https://a.test/", cert="lab.pem")])
    assert load_scope(path).assets  # CONTROL

    def denied(self: Path) -> bytes:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "read_bytes", denied)
    with pytest.raises(ScopeError, match="unreadable") as caught:
        load_scope(path)
    assert "lab.pem" not in str(caught.value)


def test_i1050_a_folder_and_a_pipe_are_refused_and_text_around_is_not(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    os.mkfifo(tmp_path / "pipe")
    said: list[str] = []

    def load(name: str) -> None:
        try:
            load_scope(scope_file(tmp_path, [declared("https://a.test/", cert=name)]))
        except ScopeError as exc:
            said.append(str(exc))

    for name in ("dir", "pipe"):  # reading a pipe nobody writes to would block for ever
        reader = threading.Thread(target=load, args=(name,), daemon=True)
        reader.start()
        reader.join(20)
    assert len(said) == 2 and all("not a regular file" in one for one in said)
    (tmp_path / "text").write_bytes("é : le routeur\r\n".encode()
                                    + LAB.pem.replace("\n", "\r\n").encode())
    two = tmp_path / "two"
    two.write_text(LAB.pem + CA.pem, "ascii")
    scope = load_scope(scope_file(tmp_path, [declared("https://a.test/", cert="text"),
                                             declared("https://b.test/", ca=str(two))]))
    assert [len(a.tls.certificates) for a in scope.assets if a.tls] == [1, 2]


# === I1051 proxies and the limit of part A ====================================================

class Proxy:
    """A CONNECT proxy, itself in TLS when ``cert`` is given."""

    def __init__(self, folder: Path, cert: str | None) -> None:
        self.asked: list[str] = []
        self.context: ssl.SSLContext | None = None
        if cert:
            pair = folder / "proxy.pair"
            pair.write_text(CERTS[cert].key + CERTS[cert].pem, "ascii")
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(pair)
            pair.unlink()
        self.listener = socket.create_server(("127.0.0.1", 0))
        scheme = "https" if cert else "http"
        self.url = f"{scheme}://127.0.0.1:{self.listener.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self) -> None:
        self.listener.shutdown(socket.SHUT_RDWR)  # wakes ``accept``
        self.listener.close()

    def _accept(self) -> None:
        while True:
            try:
                near, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(near,), daemon=True).start()

    def _serve(self, near: Any) -> None:
        try:
            near.settimeout(10)
            if self.context:
                near = self.context.wrap_socket(near, server_side=True)
            head = b""
            while b"\r\n\r\n" not in head:
                got = near.recv(4096)
                if not got:
                    return
                head += got
            target = head.split()[1].decode()
            self.asked.append(target)
            far = socket.create_connection(("127.0.0.1", int(target.rsplit(":", 1)[1])))
            near.sendall(b"HTTP/1.1 200 ok\r\n\r\n")
            while True:
                pending = self.context is not None and near.pending()
                for one in [near] if pending else select.select([near, far], [], [], 10)[0]:
                    data = one.recv(65536)
                    if not data:
                        far.close()
                        return
                    (far if one is near else near).sendall(data)
        except OSError:
            pass
        finally:
            near.close()


@pytest.mark.parametrize("tls", CHOICES, ids=lambda t: next(iter(t)))
@pytest.mark.parametrize("cert", [None, "of_ca"], ids=["http", "https"])
def test_i1051_the_proxy_of_the_environment_is_kept_and_verified(
        cert: str | None, tls: dict[str, object], site: Any, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    here, other, signed = site("lab"), site("other"), site("signed_by_lab")
    proxy = Proxy(tmp_path, cert)
    folder = tmp_path / "t"
    scope_file(folder, [])
    monkeypatch.setenv("HTTPS_PROXY", proxy.url)
    assets = (declared(here.origin + "/", **tls), declared(signed.origin + "/", cert="lab.pem"))
    if cert:  # the trust given to the target is not one given to the proxy
        with client(folder, *assets) as http:
            refused(http, here)
        assert not proxy.asked
        monkeypatch.setenv("SSL_CERT_FILE", str(folder / "ca.pem"))
    with client(folder, *assets) as http:
        ok(http, here.origin + "/")
        refused(http, other)
        refused(http, signed, why=NOT_THE_ONE)
    assert proxy.asked == [f"127.0.0.1:{s.port}" for s in (here, other, signed)]
    proxy.close()


@pytest.mark.parametrize("tls", [*CHOICES, {"ca": "ca.pem"}], ids=lambda t: next(iter(t)))
def test_i1051_the_total_time_bounds_a_trusted_origin_too(
        tls: dict[str, object], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_HTTP_TIMEOUT_SECONDS", "0.4")
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def drip() -> None:
            try:
                near, _ = listener.accept()
                near.settimeout(10)
                with near:
                    near.sendall(b"\x16\x03\x03\x40\x00")
                    until = time.monotonic() + 8  # without a limit: another error, late
                    while time.monotonic() < until:
                        near.sendall(b"\0")
                        time.sleep(0.02)
            except OSError:
                pass

        threading.Thread(target=drip, daemon=True).start()
        origin = f"https://127.0.0.1:{listener.getsockname()[1]}/"
        with client(tmp_path, declared(origin, **tls)) as http:
            started = time.monotonic()
            with pytest.raises(httpx.ConnectTimeout):
                http.get(origin, "ACTIVE_SCANNING")
            assert 0.35 < time.monotonic() - started < 5


@pytest.mark.parametrize("tls", [*CHOICES, {"ca": "ca.pem"}], ids=lambda t: next(iter(t)))
def test_i1051_the_wait_the_caller_chose_holds_for_a_trusted_origin_too(
        tls: dict[str, object], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``timeout=``, shorter than httpx's own 5 s and than the total time, which ends the test."""
    monkeypatch.setenv("BUGHUNTER_HTTP_TIMEOUT_SECONDS", "8")
    with socket.create_server(("127.0.0.1", 0)) as silent:  # connects, then never says a word
        origin = f"https://127.0.0.1:{silent.getsockname()[1]}/"
        scope = load_scope(scope_file(tmp_path, [declared(origin, **tls)]))
        with HttpClient(ScopeGuard(scope.assets, config.build_policy(scope)),
                        timeout=0.3) as http:
            started = time.monotonic()
            with pytest.raises(httpx.ConnectTimeout):
                http.get(origin, "ACTIVE_SCANNING")
            assert 0.25 < time.monotonic() - started < 4


def test_i1051_a_stream_without_a_certificate_to_read_is_refused() -> None:
    from bughunter.tools.http import _BoundedStream, _PinnedContext

    class Bare(httpcore.NetworkStream):
        closed = False

        def close(self) -> None:
            self.closed = True

        def start_tls(self, *_args: Any, **_kw: Any) -> httpcore.NetworkStream:
            return self

    bare = Bare()
    with pytest.raises(httpcore.ConnectError, match=NOT_THE_ONE):
        _BoundedStream(bare).start_tls(_PinnedContext(ssl.PROTOCOL_TLS_CLIENT), "h")
    assert bare.closed


# === I1052 the commands =======================================================================

TARGET: Final = "127.0.0.1"
NOTICE: Final = "TLS certificates are NOT verified for 1 origin(s), as scope.json asks"


def _workspace(tmp_path: Path, mp: pytest.MonkeyPatch, here: Site, other: Site,
               tls: dict[str, object] | None) -> Path:
    mp.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    mp.chdir(tmp_path)
    folder = config.target_dir(TARGET)
    mine: object = here.origin + "/" if tls is None else declared(here.origin + "/", **tls)
    scope_file(folder, [mine, other.origin + "/"])
    (folder / "leads.json").write_text(json.dumps({"schema": "bughunter/leads@1", "leads": [
        {"target": {"host": TARGET, "path": "/page", "param": "name"}, "vuln_class": "ssti",
         "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
         "endpoint_ids": []}]}), "utf-8")
    (folder / "endpoints.jsonl").write_text(json.dumps({
        "id": "ep_1", "ts": "", "method": "GET", "url": f"{here.origin}/", "host": TARGET,
        "path": "/", "source": "httpx"}) + "\n", "utf-8")
    return folder


@pytest.mark.parametrize("tls", [None, *CHOICES], ids=["none", "cert", "insecure"])
def test_i1052_hunt_and_validate_reach_the_declared_target_alone(
        tls: dict[str, object] | None, site: Any, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    here, other = site("lab"), site("other")
    folder = _workspace(tmp_path, monkeypatch, here, other, tls)
    said = []
    for command in ("hunt", "validate"):  # a process of its own: what the operator really reads
        done = subprocess.run([sys.executable, "-m", "bughunter", command, TARGET],
                              cwd=tmp_path, capture_output=True, text=True, timeout=120,
                              env={**os.environ, "PYTHONPATH": str(REPO / "src")})
        assert done.returncode == 0, done.stderr
        said.append(done.stderr.count(NOTICE))
        assert "NOT verified" not in done.stdout
    assert said == ([1, 1] if tls == {"insecure": True} else [0, 0])
    assert bool(here.asked) is (tls is not None) and not other.asked
    rows = [json.loads(ln) for ln in (folder / "findings.jsonl").read_text().splitlines()
            ] if tls else []
    assert [r["status"] for r in rows] == (["draft", "validated"] if tls else [])
    view = (folder / "scope.md").read_text("utf-8")
    line = f'URL "{here.origin}/"'
    assert line + {"None": "", "cert": ' tls=cert "lab.pem"',
                   "insecure": " tls=INSECURE (its certificate is not verified)"}[
        next(iter(tls)) if tls else "None"] + "\n" in view
    assert f'URL "{other.origin}/"\n' in view and view.count("tls=") == (tls is not None)


@pytest.mark.parametrize("command", [
    ["recon"], ["hunt"], ["validate"], ["--model", "claude-haiku", "campaign", "run"],
    ["mcp", "serve"]], ids=" ".join)
def test_i1052_an_unusable_file_stops_every_command_before_any_request(
        command: list[str], site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    here, other = site("lab"), site("other")
    folder = _workspace(tmp_path, monkeypatch, here, other, {"cert": "lab.pem"})
    (folder / "lab.pem").unlink()
    assert cli.main([*command, TARGET]) == 2
    assert "a certificate file of scope.json 'tls' is absent" in capsys.readouterr().err
    assert not here.asked and not other.asked


def test_i1052_one_target_never_stops_the_runner(
        site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace as Bag

    from bughunter.runner.supervisor import _Supervisor
    folder = _workspace(tmp_path, monkeypatch, site("lab"), site("other"), {"cert": "lab.pem"})
    (folder / "lab.pem").unlink()
    channels = Bag(endpoint_hosts=lambda _cfg: [("webhook endpoint", "hook.test")],
                   webhook_url="https://hook.test/")
    cli._runner_check_endpoints(
        Bag(targets=[Bag(target=TARGET, alias="a")]), channels)  # type: ignore[arg-type]
    assert _Supervisor._in_window(Bag(deps=Bag(clock=time.time)), TARGET)  # type: ignore[arg-type]


# === I1053 the perimeter ======================================================================

NEW_TEST: Final = "tests/test_http_tls_trust.py"
PART_A_TEST: Final = "tests/test_http_total_time.py"
SCOPE_PY: Final = "src/bughunter/security/scope.py"
CONFIG_PY: Final = "src/bughunter/config.py"
HTTP_PY: Final = "src/bughunter/tools/http.py"


def _added(rel: str) -> str | None:
    """The commit that ADDED ``rel``; None when no commit of this history did."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", rel)
    commits = out.stdout.decode("ascii").split() if out is not None else []
    return commits[-1] if commits else None


@pytest.fixture
def base() -> str:
    """The commit of part A, found and never written: it may still be amended. In a shallow
    clone the oldest commit seems to add every file: it has no parent."""
    found = _added(PART_A_TEST)
    parent = _git("cat-file", "-e", f"{found}^") if found else None
    if found is None or parent is None or parent.returncode != 0:
        pytest.skip("git history unavailable: the commit of BH72 part A is absent")
    return found


def _now(rel: str) -> str:
    """``rel`` in the commit that ADDED this file; before it, in the working tree."""
    head = _added(NEW_TEST)
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


# file -> (amended, added definitions, new imports): the PLAN §BH72.13 and §BH72.15 lists
TOUCHES: Final[dict[str, tuple[set[str], set[str], list[str]]]] = {
    SCOPE_PY: (
        {"ScopeAsset", "_ASSET_KEYS", "SCOPE_ASSET_OBJECT_ERROR", "load_scope", "parse_scope",
         "_load_asset_entry"},
        {"TlsTrust", "CERTIFICATE_FILE_MAX", "_PEM_CERTIFICATE_RE", "SCOPE_TLS_ERROR",
         "SCOPE_TLS_ASSET_ERROR", "SCOPE_TLS_DUPLICATE_ERROR", "SCOPE_TLS_FILE_ERROR",
         "SCOPE_TLS_KEY_ERROR", "SCOPE_TLS_PEM_ERROR", "_load_tls", "_read_certificates"},
        ["ssl"]),
    HTTP_PY: (
        {"<Expr-0>", "_BoundedStream", "HttpClient"},  # <Expr-0>: the docstring of the module
        {"_NO_CHECK_TIME", "_PinnedContext", "_trusting", "_ByOrigin", "_by_origin"},
        ["ipaddress", "bughunter.security.scope.TlsTrust"]),
    CONFIG_PY: ({"render_scope_md", "build_guard"}, {"_tls_shown"},
                ["logging", "bughunter.security.scope.ScopeAsset"]),
    "tests/test_escalation_availability.py": (
        {"_stripped_http", "test_i629_d_http_py_is_the_base_plus_the_three_additions"},
        {"BH72_TLS_NAMES", "BH72_TLS_IMPORTS", "BH72_TRUSTS"}, []),
    "tests/test_http_sent_count.py": ({"test_only_tools_http_reaches_httpx"}, set(), []),
    "tests/test_scope_asset_types.py": ({"OBJECT_MESSAGE", "test_i700_field_shape"}, set(), []),
    "tests/test_hunter_toolbelt.py": (
        {"test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}, set(), []),
}


def test_i1053_the_changed_files_are_the_declared_set(base: str) -> None:
    head = _added(NEW_TEST)
    changed = _names("diff", "--name-only", "--no-renames", base, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {*TOUCHES, "README.md", NEW_TEST}


@pytest.mark.parametrize("rel", list(TOUCHES))
def test_i1053_the_files_change_by_the_declared_definitions(rel: str, base: str) -> None:
    amended, added, imports = TOUCHES[rel]
    old, new = ast.parse(_show(rel, base)), ast.parse(_now(rel))
    was, now = _definitions(old.body), _definitions(new.body)
    assert set(now) - set(was) == added
    assert [k for k in now if k not in added] == list(was)  # none removed nor reordered
    assert _changed(was, now) == amended
    assert _imports(new) == sorted([*_imports(old), *imports])


@pytest.mark.parametrize(("name", "method"), [
    ("HttpClient", "__init__"), ("_BoundedStream", "start_tls")])
def test_i1053_a_class_of_http_py_changes_by_one_method(
        name: str, method: str, base: str) -> None:
    was, now = (next(_definitions(n.body) for n in ast.parse(source).body
                     if isinstance(n, ast.ClassDef) and n.name == name)
                for source in (_show(HTTP_PY, base), _now(HTTP_PY)))
    assert list(was) == list(now) and _changed(was, now) == {method}


def test_i1053_the_readme_gains_its_two_additions_alone(base: str) -> None:
    now = _now("README.md")
    for start, end in (("- `tls` (optional): ", "\nbughunter does not translate the labels"),
                       ("**Self-signed certificates.** ", "- **IP / CIDR assets** (")):
        assert now.count(start) == 1
        at = now.index(start)
        now = now[:at] + now[now.index(end, at):]
    assert now == _show("README.md", base)


def test_i1053_one_place_alone_can_turn_the_verification_off() -> None:
    source = _now(HTTP_PY)
    assert source.count("insecure") == source.count("verify=") == 1
    assert "CERT_NONE" not in source


def test_i1053_no_guard_is_silenced(base: str) -> None:
    head = _added(NEW_TEST)
    diff = _git("diff", "-U0", base, *([head] if head else []), "--", "tests")
    assert diff is not None and diff.returncode == 0
    lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
             if ln.startswith("+") and not ln.startswith("+++")]
    assert sum("BH72 (PLAN §BH72.15)" in ln for ln in lines) >= 5  # CONTROL
    assert not any(":(" + "exclude)" in ln for ln in lines)
