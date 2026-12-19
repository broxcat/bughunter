"""S10-C1 tooling: httpx response signals (PLAN §S10-C1.2-§S10-C1.4; I264-I266, I268).

httpx gains the PASSIVE ``-irh -ct -cname`` flags; only a FROZEN allow-list of 7 response
headers, scrubbed value by value, plus the bare media type and normalized CNAMEs leave the
parser. The raw JSONL stays complete on disk (``write_raw``, unchanged). Hermetic: a fake
runner captures argv, no tool is ever launched. Record shapes follow httpx v1.12.0 ``-json``:
``header`` = ``{lowercase_underscored_name: value}`` (repeated headers joined by ``", "``),
top-level ``content_type`` = bare media, ``cname`` = list (absent when none).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    HEADER_VALUE_MAX_CHARS,
    HTTPX_FINGERPRINT_FLAGS,
    HTTPX_SIGNAL_FLAGS,
    MAX_CNAMES,
    RESPONSE_HEADER_ALLOWLIST,
    CommandResult,
    ReconIdentity,
    _httpx_no_signals,
    _parse_httpx,
    canonical_header_name,
    normalize_cnames,
    normalize_media_type,
    run_httpx,
    scrub_header_value,
    select_response_headers,
)
from bughunter.tools.requestlog import TRUNCATED_SUFFIX

HEADERS = ["-H", "User-Agent: bh/1.0", "-H", "X-Program: p"]
SIGNAL_KEYS = ["headers", "content_type", "cname"]
FORBIDDEN_PREFIXES = ("-irr", "-irrb", "-sr", "-srd", "-fr", "-fhr", "-favicon", "-bp")
SECRET = "S10C1SECRET"
BASE = "https://app.example.com/a/b"
SEVEN = ["access-control-allow-credentials", "access-control-allow-origin",
         "content-security-policy", "content-type", "location", "server", "x-powered-by"]


class FakeRunner:
    def __init__(self, stdout: str = "") -> None:
        self.stdout = stdout
        self.calls: list[list[str]] = []
        self.stdins: list[str | None] = []

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        self.calls.append(list(argv))
        self.stdins.append(stdin)
        return CommandResult(present=True, returncode=0, stdout=self.stdout, stderr="")


def _guard() -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset("*.example.com")],
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7,
                        required_headers=[("X-Program", "p")]),
    )


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _one(line: str) -> dict[str, object]:
    endpoints, dropped = _parse_httpx(line + "\n", _guard())
    assert dropped == 0
    (ep,) = endpoints
    return ep


# --- I264 argv -------------------------------------------------------------------------------


def test_i264_httpx_argv_signal_flags_exact(tmp_path: Path) -> None:
    assert HTTPX_SIGNAL_FLAGS == ("-irh", "-ct", "-cname")
    runner = FakeRunner()
    hosts = ["api.example.com", "https://app.example.com/app/"]
    run_httpx(runner, _guard(), _ctx(tmp_path), hosts, ReconIdentity.from_guard(_guard()),
              env={})
    (argv,) = runner.calls  # pass 1 and pass 2 share this single run_httpx argv
    assert argv == ["httpx", "-duc", "-json", "-silent", "-rl", "7", "-nfs",
                    "-cdn", "-title", "-cl", "-td", "-irh", "-ct", "-cname", *HEADERS,
                    "-H", "Accept: */*"]  # HL1 (PLAN §HL1.6): last, after the identity
    # right after the fingerprint flags, right before the identity headers
    i = argv.index(HTTPX_FINGERPRINT_FLAGS[-1]) + 1
    assert argv[i:i + 3] == list(HTTPX_SIGNAL_FLAGS)
    assert argv[i + 3:] == [*HEADERS, "-H", "Accept: */*"]  # HL1 (PLAN §HL1.6)
    assert not [arg for arg in argv if arg.startswith(FORBIDDEN_PREFIXES)]
    assert runner.stdins == ["\n".join(hosts)] and not set(hosts) & set(argv)


def test_i264_raw_stays_complete_on_disk(tmp_path: Path) -> None:
    line = json.dumps({"url": "https://app.example.com/",
                       "header": {"set_cookie": f"sid={SECRET}; HttpOnly"}})
    step = run_httpx(FakeRunner(line + "\n"), _guard(), _ctx(tmp_path), ["app.example.com"],
                     ReconIdentity.from_guard(_guard()), env={})
    assert step.raw_ref is not None and SECRET in Path(step.raw_ref).read_text("utf-8")
    (ep,) = step.endpoints
    assert ep["headers"] == {} and SECRET not in json.dumps(step.endpoints)


# --- I265 allow-list -------------------------------------------------------------------------


def test_i265_allowlist_constant_is_frozen() -> None:
    assert RESPONSE_HEADER_ALLOWLIST == (
        "access-control-allow-credentials", "access-control-allow-origin",
        "content-security-policy", "content-type", "location", "server", "x-powered-by")
    assert list(RESPONSE_HEADER_ALLOWLIST) == sorted(RESPONSE_HEADER_ALLOWLIST)
    assert (HEADER_VALUE_MAX_CHARS, MAX_CNAMES) == (512, 10)


def test_i265_only_the_seven_allowlisted_headers_are_kept() -> None:
    allowed = {name.replace("-", "_"): "v" for name in SEVEN}
    allowed["location"] = "/next"
    bad = {name: f"{SECRET}=1" for name in (
        "set_cookie", "cookie", "authorization", "www_authenticate", "proxy_authenticate",
        "x_api_key", "x_auth_token", "x_csrf_token", "x_session_id", "x_secret")}
    got = select_response_headers({**bad, **allowed}, BASE)
    assert list(got) == SEVEN
    assert SECRET not in json.dumps(got)


@pytest.mark.parametrize(("raw", "expected"), [
    ("access_control_allow_origin", "access-control-allow-origin"),
    (" X_Powered_By ", "x-powered-by"),
    ("Content-Type", "content-type"),
    ("SERVER", "server"),
])
def test_canonical_header_name(raw: str, expected: str) -> None:
    assert canonical_header_name(raw) == expected


def test_select_response_headers_shapes_and_collisions() -> None:
    assert select_response_headers(None, BASE) == {}
    assert select_response_headers("server: nginx", BASE) == {}
    assert select_response_headers(["server", "nginx"], BASE) == {}
    # non-str keys ignored; non-str values / empty values => key absent (never null / "")
    assert select_response_headers({1: "x", "server": 5, "x_powered_by": ""}, BASE) == {}
    # canonical collision: the first SORTED raw key claims the name ("-" < "_" < lower case)
    hdr = {"server": "c", "Server": "a", "SERVER": "b"}
    assert select_response_headers(hdr, BASE) == {"server": "b"}
    assert select_response_headers({"content_type": "x", "content-type": "y"}, BASE) == {
        "content-type": "y"}
    # insertion order of the input never changes the output (sorted keys)
    a = {"x_powered_by": "Express", "server": "nginx", "content_type": "text/html"}
    b = dict(reversed(list(a.items())))
    assert select_response_headers(a, BASE) == select_response_headers(b, BASE)
    assert list(select_response_headers(a, BASE)) == ["content-type", "server", "x-powered-by"]


# --- I266 scrub table ------------------------------------------------------------------------

_CAP_IN = "A" * 600


@pytest.mark.parametrize(("name", "value", "expected"), [
    # CSP nonce masked (any case), the rest goes through redact_observation_text
    ("content-security-policy", f"script-src 'nonce-{SECRET}' 'self'",
     "script-src 'nonce-[REDACTED]' 'self'"),
    ("content-security-policy", f"script-src 'NONCE-{SECRET}'; default-src 'self'",
     "script-src 'nonce-[REDACTED]'; default-src 'self'"),
    ("content-security-policy", f"default-src 'self'; report-uri https://r.example/x?sentry_key={SECRET}",
     "default-src 'self'; report-uri https://r.example/x?sentry_key=[REDACTED]"),
    # every query VALUE, name-agnostic, relative report-uri included (not a URL to the net)
    ("content-security-policy",
     f"default-src 'self'; report-uri /csp?sentry_key={SECRET}&x={SECRET}Y",
     "default-src 'self'; report-uri /csp?sentry_key=[REDACTED]&x=[REDACTED]"),
    ("content-security-policy", f"report-uri https://r.example/csp?sentry_key={SECRET}&x={SECRET}Y",
     "report-uri https://r.example/csp?sentry_key=[REDACTED]&x=[REDACTED]"),
    ("content-security-policy", f"report-uri /r?a={SECRET};default-src 'self'",
     "report-uri /r?a=[REDACTED];default-src 'self'"),
    # location: resolved against the record URL, then scrub_request_url
    ("location", "/login", "https://app.example.com/login"),
    ("location", "next", "https://app.example.com/a/next"),
    ("location", "https://other.example/x", "https://other.example/x"),
    ("location", f"https://u:{SECRET}@app.example.com/cb", "https://app.example.com/cb"),
    ("location", f"/cb#access_token={SECRET}", "https://app.example.com/cb"),
    ("location", f"/cb?code={SECRET}&access_token={SECRET}",
     "https://app.example.com/cb?code=[REDACTED]&access_token=[REDACTED]"),
    ("location", f"/login?next=%2Fhome&code={SECRET}#access_token={SECRET}",
     "https://app.example.com/login?next=[REDACTED]&code=[REDACTED]"),
    ("location", "http://[::1", "[REDACTED URL]"),
    # control characters => one space each, then strip
    ("server", "nginx\r\nX-Injected: 1", "nginx  X-Injected: 1"),
    ("server", "\tnginx\x00", "nginx"),
    ("x-powered-by", "a\x7fb\x1fc", "a b c"),
    ("location", "/a\r\nb", "https://app.example.com/a  b"),
    # a list of str is joined; multi-valued httpx values are already joined: kept as is
    ("server", ["nginx", "envoy"], "nginx, envoy"),
    ("access-control-allow-origin", "https://a.example, https://b.example",
     "https://a.example, https://b.example"),
    # preserved BYTE FOR BYTE
    ("access-control-allow-origin", "*", "*"),
    ("access-control-allow-origin", "https://a.example", "https://a.example"),
    ("access-control-allow-origin", "null", "null"),
    ("access-control-allow-credentials", "true", "true"),
    ("server", "nginx/1.25.3", "nginx/1.25.3"),
    ("content-type", "text/html; charset=utf-8", "text/html; charset=utf-8"),
    # cap: exactly 512, ending with TRUNCATED_SUFFIX; 512 itself is untouched
    ("server", _CAP_IN, "A" * (512 - len(TRUNCATED_SUFFIX)) + TRUNCATED_SUFFIX),
    ("server", "B" * 512, "B" * 512),
])
def test_i266_scrub_table(name: str, value: object, expected: str) -> None:
    got = scrub_header_value(name, value, BASE)
    assert got == expected
    assert got is not None and SECRET not in got and len(got) <= HEADER_VALUE_MAX_CHARS
    assert not any(ord(c) < 0x20 or ord(c) == 0x7F for c in got)


@pytest.mark.parametrize("value", [
    "", "   ", "\r\n\t\x00", 5, 1.5, True, None, {"a": "b"}, ["a", 1], [], [""]])
@pytest.mark.parametrize("name", ["server", "location", "content-security-policy"])
def test_i266_non_str_and_empty_are_absent(name: str, value: object) -> None:
    assert scrub_header_value(name, value, BASE) is None


@pytest.mark.parametrize("csp", [
    "default-src 'self'; script-src 'self' https://cdn.example; object-src 'none'",
    "script-src 'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8=' 'sha384-ab+/c=='",
    "default-src 'self'; report-uri /csp-report; report-to csp-endpoint",
])
def test_i266_csp_without_query_is_byte_for_byte(csp: str) -> None:
    assert scrub_header_value("content-security-policy", csp, BASE) == csp


def test_i266_location_cap_is_exact() -> None:
    got = scrub_header_value("location", "/page" * 200, BASE)
    assert got is not None and len(got) == 512 and got.endswith(TRUNCATED_SUFFIX)


# --- I268 parser -----------------------------------------------------------------------------

# One httpx v1.12.0 record carrying every signal (shape verified against a live run).
FULL = {
    "url": "https://app.example.com/a/b", "input": "app.example.com", "port": "443",
    "status_code": 302, "title": "", "webserver": "nginx", "content_type": "application/json",
    "header": {
        "set_cookie": f"sid={SECRET}; HttpOnly, x={SECRET}",
        "authorization": f"Bearer {SECRET}", "x_api_key": SECRET,
        "www_authenticate": f'Basic realm="{SECRET}"',
        "access_control_allow_origin": "*", "access_control_allow_credentials": "true",
        "x_powered_by": "Express", "server": "nginx",
        "content_security_policy": f"default-src 'self'; script-src 'nonce-{SECRET}'",
        "content_type": "application/json; charset=utf-8",
        "location": f"https://u:{SECRET}@app.example.com/cb?code={SECRET}"
                    f"&access_token={SECRET}#id_token={SECRET}",
    },
    "cname": ["Edge.CDN.example.net.", "edge.cdn.example.net", "a.cdn.example.net"],
}
FULL_SIGNALS = {
    "headers": {
        "access-control-allow-credentials": "true",
        "access-control-allow-origin": "*",
        "content-security-policy": "default-src 'self'; script-src 'nonce-[REDACTED]'",
        "content-type": "application/json; charset=utf-8",
        "location": "https://app.example.com/cb?code=[REDACTED]&access_token=[REDACTED]",
        "server": "nginx",
        "x-powered-by": "Express",
    },
    "content_type": "application/json",
    "cname": ["a.cdn.example.net", "edge.cdn.example.net"],
}


def test_i268_json_record_gains_the_three_keys_last() -> None:
    ep = _one(json.dumps(FULL))
    assert list(ep)[-3:] == SIGNAL_KEYS and list(ep)[-4] == "ips"
    assert {k: ep[k] for k in SIGNAL_KEYS} == FULL_SIGNALS
    assert SECRET not in json.dumps(ep)


def test_i268_json_record_without_signals_gets_the_defaults() -> None:
    ep = _one(json.dumps({"url": "https://app.example.com/"}))
    assert {k: ep[k] for k in SIGNAL_KEYS} == {"headers": {}, "content_type": None, "cname": []}


def test_i268_plain_line_defaults_are_fresh() -> None:
    endpoints, dropped = _parse_httpx("https://a.example.com/\nhttps://b.example.com/\n",
                                      _guard())
    first, second = endpoints
    assert dropped == 0
    for ep in endpoints:
        assert list(ep)[-3:] == SIGNAL_KEYS
        assert {k: ep[k] for k in SIGNAL_KEYS} == _httpx_no_signals()
    assert first["headers"] is not second["headers"] and first["cname"] is not second["cname"]
    assert _httpx_no_signals()["headers"] is not _httpx_no_signals()["headers"]


def test_i268_parser_is_deterministic() -> None:
    out = "\n".join([json.dumps(FULL), "https://b.example.com/",
                     json.dumps({**FULL, "url": "https://c.example.com/"}), ""])
    assert _parse_httpx(out, _guard()) == _parse_httpx(out, _guard())


def test_i268_out_of_scope_records_never_reach_the_signal_reader(
        monkeypatch: pytest.MonkeyPatch) -> None:
    real = external._httpx_signals
    seen: list[str] = []

    def spy(obj: Mapping[str, object], url: str) -> dict[str, object]:
        seen.append(url)
        return real(obj, url)

    monkeypatch.setattr(external, "_httpx_signals", spy)
    out = "\n".join([
        json.dumps({**FULL, "url": "https://evil.test/"}),
        "https://other.test/",
        json.dumps(FULL),
        json.dumps({**FULL, "url": "https://b.example.com/x"}),
        "https://c.example.com/",
        json.dumps({**FULL, "url": "https://attacker.test/x"}),
    ])
    endpoints, dropped = _parse_httpx(out, _guard())
    assert dropped == 3
    # one call per IN-SCOPE JSON line; the plain line never calls it either
    assert seen == ["https://app.example.com/a/b", "https://b.example.com/x"]
    assert [e["url"] for e in endpoints] == [
        "https://app.example.com/a/b", "https://b.example.com/x", "https://c.example.com/"]


def test_i268_untrusted_shapes_are_tolerated() -> None:
    for junk in ("x", ["server", "nginx"], 7, None, True, {"edge.example.net": 1}):
        cname = junk if not isinstance(junk, list) else [7, None, ["a.example.net"]]
        ep = _one(json.dumps({"url": "https://a.example.com/", "header": junk,
                              "content_type": junk, "cname": cname}))
        assert {k: ep[k] for k in SIGNAL_KEYS} == {"headers": {}, "content_type": None,
                                                   "cname": []}


@pytest.mark.parametrize(("value", "expected"), [
    ("Application/JSON; charset=utf-8", "application/json"),
    ("text/html", "text/html"),
    (" TEXT/HTML ;charset=x", "text/html"),
    ("application/vnd.api+json", "application/vnd.api+json"),
    ("image/svg+xml", "image/svg+xml"),
    ("", None), ("text", None), ("text/", None), ("/html", None), ("text/html/x", None),
    ("text/ html", None), ("-text/html", None), ("text/hé", None),
    ("a/" + "b" * 65, None), ("a/" + "b" * 64, "a/" + "b" * 64),  # 1 + 63 max per side
    ("a" * 65 + "/b", None),
    (None, None), (5, None), (["text/html"], None),
])
def test_i268_media_type_normalization(value: object, expected: str | None) -> None:
    assert normalize_media_type(value) == expected


@pytest.mark.parametrize(("top", "header", "expected"), [
    ("Application/JSON", "text/html; charset=utf-8", "application/json"),  # top-level wins
    ("not a media", "text/html; charset=utf-8", "text/html"),             # header fallback
    (None, "Text/Plain;q=1", "text/plain"),
    ("bad", "also bad", None),
    (None, None, None),
])
def test_i268_content_type_falls_back_to_the_header(
        top: str | None, header: str | None, expected: str | None) -> None:
    obj: dict[str, object] = {"url": "https://a.example.com/"}
    if top is not None:
        obj["content_type"] = top
    if header is not None:
        obj["header"] = {"content_type": header}
    assert _one(json.dumps(obj))["content_type"] == expected


@pytest.mark.parametrize(("value", "expected"), [
    (["Edge.Example.NET."], ["edge.example.net"]),                       # case + final dot
    (["b.example.net", "a.example.net", "B.example.net."],
     ["a.example.net", "b.example.net"]),                                # dedupe + sort
    ([" x.example.net "], ["x.example.net"]),
    (["_dmarc.example.net"], ["_dmarc.example.net"]),
    (["", ".", "-a.example.net", "a-.example.net", "a..example.net", "bad name",
      "a/b", "http://a.example.net", "é.example.net", "a" * 64 + ".net",
      ("a" * 63 + ".") * 4 + "net", 5, None, ["a.example.net"]], []),    # invalid
    ([f"h{i:02d}.example.net" for i in range(15, -1, -1)],
     [f"h{i:02d}.example.net" for i in range(MAX_CNAMES)]),              # cap 10 AFTER sort
    ("a.example.net", []), ({"a.example.net": 1}, []), (None, []),
])
def test_i268_cname_normalization(value: object, expected: list[str]) -> None:
    assert normalize_cnames(value) == expected
