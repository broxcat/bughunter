"""S10-C1 end to end: response signals through ``run_recon_pipeline`` (PLAN §S10-C1.5–.9).

A FakeRunner httpx emits allow-listed AND secret-bearing response headers, a media type and
CNAMEs; the derived artefacts read by the harness LLM (``assets.json``, ``recon.md``,
``endpoints.jsonl``) carry the scrubbed allow-list only, while the local raw keeps everything
(I267, I269, I272, I274, I275).
"""

from __future__ import annotations

import itertools
import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from bughunter.memory import Memory, surface_candidates
from bughunter.orchestrator.recon_pipeline import OOS_KEYS, ReconReport, run_recon_pipeline
from bughunter.tools.recon.external import NUCLEI_TEMPLATES_ENV, RESPONSE_HEADER_ALLOWLIST
from test_recon_nuclei_offline import _tdir
from test_recon_orchestration import (
    ASSET_KEYS_V1,
    Icons,
    Scripted,
    _ctx,
    _ffuf_report,
    _guard,
    _hx,
    _nmap_xml,
    _scope,
)

SECRET = "S10C1SECRET"
SCAN_IP = "203.0.113.20"           # a URL asset: in scope, resolved by api.example, scanned
OOS = "evil.attacker.test"         # an out-of-scope record carrying its own signals
SCOPE = ["app.example", "api.example", "plain.example", f"https://{SCAN_IP}/"]
CNAMES = ("app.herokudns.com", "api.cdn.test", "edge.cdn.test")
SSO = "sso.redirect.test"          # an off-host Location: text only, never a target
CLOCK = 1_700_000_000.0

APP_HEADER: dict[str, object] = {
    "set_cookie": [f"sid={SECRET}-c1; HttpOnly", f"remember={SECRET}-c2; Secure"],
    "authorization": f"Bearer {SECRET}-bearer",
    "x_api_key": f"{SECRET}-apikey",
    "www_authenticate": f'Bearer realm="api", error="{SECRET}-www"',
    "location": (f"https://u:{SECRET}-pw@app.example/cb?code={SECRET}-code"
                 f"&access_token={SECRET}-at#id_token={SECRET}-idt"),
    # a RELATIVE report-uri first (within the 120-char recon.md cut), then an absolute one
    "content_security_policy": (f"script-src 'self' 'nonce-{SECRET}-nonce'; report-uri "
                                f"/csp-report?sentry_key={SECRET}-rel&env={SECRET}-env "
                                f"https://o1.ingest.sentry.io/api/1/security/"
                                f"?sentry_key={SECRET}-sentry"),
    "access_control_allow_origin": "*",
    "access_control_allow_credentials": "true",
    "x_powered_by": "Express",
    "content_type": "text/html; charset=utf-8",
    "server": "nginx/1.25.3",
}
APP_HEADERS_EXPECTED = {
    "access-control-allow-credentials": "true",
    "access-control-allow-origin": "*",
    "content-security-policy": ("script-src 'self' 'nonce-[REDACTED]'; report-uri "
                                "/csp-report?sentry_key=[REDACTED]&env=[REDACTED] "
                                "https://o1.ingest.sentry.io/api/1/security/"
                                "?sentry_key=[REDACTED]"),
    "content-type": "text/html; charset=utf-8",
    "location": "https://app.example/cb?code=[REDACTED]&access_token=[REDACTED]",
    "server": "nginx/1.25.3",
    "x-powered-by": "Express",
}
API_HEADERS_EXPECTED = {
    "content-type": "text/plain",
    "location": f"https://{SSO}/login?next=[REDACTED]",
    "server": "envoy",
}


def _pass1(signals: bool) -> str:
    def sig(**kw: object) -> dict[str, object]:
        return kw if signals else {}
    return "\n".join([
        _hx("https://app.example/", status_code=302, title="App", content_length=11,
            **sig(header=APP_HEADER, content_type="text/html; charset=utf-8",
                  cname=["App.HerokuDNS.com.", "app.herokudns.com"])),
        # no header object: the media type comes from the -ct field, normalised
        _hx("https://api.example/", status_code=200, title="Api", content_length=22,
            a=[SCAN_IP], **sig(content_type="Application/JSON; charset=utf-8",
                               cname=["api.cdn.test"])),
        "https://plain.example/",                            # bare URL line: no signals
        _hx(f"https://{OOS}/", status_code=200,             # out of scope: never read
            **sig(header={"server": f"{SECRET}-oos"}, cname=[f"{SECRET}.oos.test"])),
    ]) + "\n"


def _pass2(signals: bool) -> str:
    extra: dict[str, object] = {}
    if signals:
        extra = {"header": {"server": "envoy", "content_type": "text/plain",
                            "location": f"https://{SSO}/login?next=%2F"},
                 "content_type": "text/plain", "cname": ["edge.cdn.test", "api.cdn.test"]}
    return _hx("http://api.example:8080/", status_code=200, title="Api admin", port=8080,
               a=[SCAN_IP], **extra) + "\n"


def _runner(signals: bool = True) -> Scripted:
    return Scripted(
        httpx=[_pass1(signals), _pass2(signals)],
        nmap=_nmap_xml({SCAN_IP: [(22, "ssh"), (8080, "http-proxy")]}),
        katana={"https://app.example/": "https://app.example/users/42\n"},
        # a later record for a known URL WITHOUT a media type (ffuf): it keeps the known one
        ffuf={"https://app.example/FUZZ": _ffuf_report(
            {"url": "https://app.example/", "status": 200, "length": 1, "words": 1,
             "lines": 1})},
        nuclei=json.dumps({"template-id": "tech-detect", "info": {"severity": "info"},
                           "matched-at": "https://api.example/"}) + "\n",
    )


class Run:
    def __init__(self, root: Path, runner: Scripted, icons: Icons, report: ReconReport,
                 memory: Memory) -> None:
        self.root, self.runner, self.icons = root, runner, icons
        self.report, self.memory = report, memory

    @property
    def assets_bytes(self) -> bytes:
        return (self.root / "ws" / "assets.json").read_bytes()

    @property
    def recon_md_bytes(self) -> bytes:
        return (self.root / "ws" / "recon.md").read_bytes()

    @property
    def endpoints_bytes(self) -> bytes:
        return self.memory.endpoints_path.read_bytes()

    def derived(self) -> dict[str, bytes]:
        return {"assets.json": self.assets_bytes, "recon.md": self.recon_md_bytes,
                "endpoints.jsonl": self.endpoints_bytes}

    def inventory(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.assets_bytes.decode("ascii"))
        return data

    def asset(self, host: str) -> dict[str, Any]:
        return next(a for a in self.inventory()["assets"] if a["host"] == host)

    def endpoints(self) -> dict[str, dict[str, Any]]:
        lines = self.endpoints_bytes.decode("utf-8").splitlines()
        return {r["url"]: r for r in map(json.loads, lines)}

    def raw_httpx(self) -> bytes:
        return b"".join(p.read_bytes() for p in sorted((self.root / "raw" / "httpx").iterdir()))


def _run(root: Path, monkeypatch: pytest.MonkeyPatch, *, signals: bool = True) -> Run:
    """One pipeline run with a fixed clock and fixed uuids: the ledger bytes are stable."""
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv(NUCLEI_TEMPLATES_ENV, _tdir(root))
    counter = itertools.count(1)
    # the ledger id keeps the first 8 hex digits of the uuid: vary the TOP 32 bits
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(int=next(counter) << 96))
    scope = _scope(SCOPE)
    guard = _guard(scope)
    runner = _runner(signals)
    icons = Icons()
    memory = Memory(root / "state", clock=lambda: CLOCK)
    report = run_recon_pipeline(
        scope=scope, guard=guard, ctx=_ctx(root), memory=memory, runner=runner,
        light_nuclei=True, http=icons.client(guard), views_dir=root / "ws")
    return Run(root, runner, icons, report, memory)


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    return _run(tmp_path / "r1", monkeypatch)


# --- I267 the scrub, end to end --------------------------------------------------------------

def test_i267_no_secret_reaches_assets_recon_md_or_endpoints(run: Run) -> None:
    for name, data in run.derived().items():
        assert SECRET.encode() not in data, name
        assert b"nonce-S10C1" not in data and b"Bearer" not in data, name
    assert SECRET.encode() in run.raw_httpx()  # anti-vacuity: the secrets were injected
    assert f"?sentry_key={SECRET}-rel&env={SECRET}-env".encode() in run.raw_httpx()
    assert run.raw_httpx().count(SECRET.encode()) >= 10
    app = run.asset("app.example")
    assert app["headers"] == APP_HEADERS_EXPECTED
    assert app["content_type"] == "text/html" and app["cname"] == ["app.herokudns.com"]
    recon_md = run.recon_md_bytes.decode("utf-8")
    for value in ("access-control-allow-origin=*", "access-control-allow-credentials=true",
                  "x-powered-by=Express", "content-type=text/html; charset=utf-8",
                  "cname=app.herokudns.com", "type=text/html"):
        assert value in recon_md, value
    assert run.endpoints()["https://app.example/"]["content_type"] == "text/html"


# --- I269 assets@2 ---------------------------------------------------------------------------

def test_i269_assets_v2_is_a_strict_superset_of_v1(run: Run) -> None:
    inv = run.inventory()
    assert inv["schema"] == "bughunter/assets@2"
    new = {"headers", "content_type", "cname", "evidence"}  # BH65: + evidence
    assert not new & ASSET_KEYS_V1
    hosts = [a["host"] for a in inv["assets"]]
    assert hosts == sorted(hosts) == [SCAN_IP, "api.example", "app.example", "plain.example"]
    for a in inv["assets"]:
        assert set(a) == ASSET_KEYS_V1 | new
        assert isinstance(a["headers"], dict) and list(a["headers"]) == sorted(a["headers"])
        assert set(a["headers"]) <= set(RESPONSE_HEADER_ALLOWLIST)
        assert all(isinstance(v, str) and v for v in a["headers"].values())
        assert a["content_type"] is None or isinstance(a["content_type"], str)
        assert a["cname"] == sorted(set(a["cname"]))
    # base record wins; pass 2 fills only what the base lacks (mirror of the status rule)
    api = run.asset("api.example")
    assert api["headers"] == API_HEADERS_EXPECTED                      # filled by pass 2
    assert api["content_type"] == "application/json"                   # kept from the base
    assert api["cname"] == ["api.cdn.test", "edge.cdn.test"]           # union, sorted, no dup
    assert api["status"] == 200
    # no httpx record (the nmap-only IP) / bare URL line => the three defaults
    for host in (SCAN_IP, "plain.example"):
        a = run.asset(host)
        assert (a["headers"], a["content_type"], a["cname"]) == ({}, None, [])
    assert inv["assets"] == run.report.assets


def test_i269_asset_headers_reapplies_the_allow_list() -> None:
    from bughunter.orchestrator.recon_pipeline import _asset_headers, _asset_media

    rec: dict[str, object] = {"headers": {"set-cookie": f"sid={SECRET}", "server": "nginx",
                                          "location": "", "x-powered-by": 7,
                                          "authorization": f"Bearer {SECRET}"},
                              "content_type": ""}
    assert _asset_headers(rec) == {"server": "nginx"}
    assert _asset_headers(None) == {} and _asset_headers({"headers": ["server"]}) == {}
    assert _asset_media(rec) is None and _asset_media(None) is None
    assert _asset_media({"content_type": "application/json"}) == "application/json"


# --- I271 recon.md on a real run -------------------------------------------------------------

def test_recon_md_response_signals_on_the_run(run: Run) -> None:
    lines = run.recon_md_bytes.decode("utf-8").split("\n")
    start = lines.index("## Response signals")
    assert lines.index("## Open ports") < start < lines.index("## Candidates")
    block = lines[start + 1:lines.index("", start)]
    assert block == [
        "- api.example: type=application/json; cname=api.cdn.test, edge.cdn.test; "
        f"content-type=text/plain; location=https://{SSO}/login?next=[REDACTED]; server=envoy",
        "- app.example: type=text/html; cname=app.herokudns.com; "
        "access-control-allow-credentials=true; access-control-allow-origin=*; "
        "content-security-policy=script-src 'self' 'nonce-[REDACTED]'; report-uri "
        "/csp-report?sentry_key=[REDACTED]&env=[REDACTED] https://o1.ingest.sent; "  # 120 cut
        "content-type=text/html; charset=utf-8; "
        "location=https://app.example/cb?code=[REDACTED]&access_token=[REDACTED]; "
        "server=nginx/1.25.3; x-powered-by=Express",
    ]


# --- I272 endpoints.jsonl content_type -------------------------------------------------------

def test_i272_endpoint_content_type_is_the_httpx_media_only(run: Run) -> None:
    eps = run.endpoints()
    assert eps["https://app.example/"]["content_type"] == "text/html"  # kept over ffuf's ""
    assert eps["https://app.example/"]["status"] == 200                # ffuf replaced it
    assert eps["https://api.example/"]["content_type"] == "application/json"
    assert "nuclei:tech-detect(info)" in eps["https://api.example/"]["notes"]
    assert eps["http://api.example:8080/"]["content_type"] == "text/plain"
    for url in ("https://app.example/users/42", "https://plain.example/"):
        assert eps[url]["content_type"] == "", url                       # katana / seed
    assert {e.url: e.content_type for e in run.memory.endpoints()} == {
        url: rec["content_type"] for url, rec in eps.items()}
    surface = surface_candidates(run.memory, limit=50)
    assert surface and all(set(row) == {"id", "method", "path", "host", "auth", "has_id",
                                        "status", "notes"} for row in surface)


def test_i272_without_signals_every_content_type_is_empty(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    quiet = _run(tmp_path / "q", monkeypatch, signals=False)
    assert {r["content_type"] for r in quiet.endpoints().values()} == {""}
    for a in quiet.inventory()["assets"]:
        assert (a["headers"], a["content_type"], a["cname"]) == ({}, None, [])
    lines = quiet.recon_md_bytes.decode("utf-8").split("\n")
    assert lines[lines.index("## Response signals") + 1] == "- none"


# --- I274 determinism ------------------------------------------------------------------------

def test_i274_two_runs_on_the_same_output_are_byte_identical(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    one = _run(tmp_path / "a", monkeypatch)
    two = _run(tmp_path / "b", monkeypatch)
    assert one.derived() == two.derived()


# --- I275 no new action surface --------------------------------------------------------------

def _actions(r: Run) -> list[tuple[list[str], str | None]]:
    """argv + stdin of every launch, the per-run root (nuclei templates dir) normalised."""
    root = str(r.root)
    return [([a.replace(root, "<ROOT>") for a in c.argv], c.stdin) for c in r.runner.calls]


def test_i275_signals_open_no_new_action_surface(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    # RF1 (PLAN §RF1.8): T-3, hyp. 916 - the same-origin, in-scope, safe Location of
    # app.example/ is now FOLLOWED: the delta vs quiet is pinned EXACT, compensated by I729
    cb = "https://app.example/cb"
    loud = _run(tmp_path / "loud", monkeypatch)
    quiet = _run(tmp_path / "quiet", monkeypatch, signals=False)
    assert OOS_KEYS == ("phase0", "subfinder", "httpx", "nmap", "httpx_ports", "katana",
                        "gau", "ffuf", "openapi", "nuclei")
    lt = [s.tool for s in loud.report.steps]
    qt = [s.tool for s in quiet.report.steps]
    k = 1 + max(i for i, tool in enumerate(qt) if tool == "katana")
    assert lt == qt[:k] + ["katana"] + qt[k:]
    assert "redirects" in qt and lt.index("redirects") == qt.index("redirects")
    assert [s.note for s in loud.report.steps if s.tool == "redirects"] == [
        "1 followed, 0 ignored (out-of-scope: 0, cross-origin: 0, loop: 0, cap: 0, known: 0, "
        "unsafe: 0, unusable: 0); 1 hop request(s)"]
    assert [s.note for s in quiet.report.steps if s.tool == "redirects"] == [
        "0 followed, 1 ignored (out-of-scope: 0, cross-origin: 0, loop: 0, cap: 0, known: 0, "
        "unsafe: 0, unusable: 1); 0 hop request(s)"]
    qa = _actions(quiet)
    j = 1 + max(i for i, (argv, _) in enumerate(qa) if argv[0] == "katana")
    app_argv, app_stdin = next((argv, stdin) for argv, stdin in qa
                               if argv[0] == "katana" and "https://app.example/" in argv)
    cb_launch = ([cb if a == "https://app.example/" else a for a in app_argv], app_stdin)
    assert cb_launch[1] is None and "-dr" in cb_launch[0]
    expected = qa[:j] + [cb_launch] + qa[j:]
    la = _actions(loud)
    n = next(i for i, (argv, _) in enumerate(expected) if argv[0] == "nuclei")
    assert la[:n] + la[n + 1:] == expected[:n] + expected[n + 1:]
    # the followed seed is a recorded endpoint: the light sweep's stdin gains EXACTLY it
    assert la[n][0] == expected[n][0]
    assert sorted((la[n][1] or "").split("\n")) == sorted([*(expected[n][1] or "").split("\n"),
                                                           cb])
    assert loud.runner.tools().count("httpx") == 2
    assert loud.report.hosts == quiet.report.hosts
    assert [u for u in loud.icons.seen if u != cb] == quiet.icons.seen
    assert loud.icons.seen.count(cb) == 1
    assert loud.report.oos_drops == quiet.report.oos_drops
    assert sorted(loud.endpoints()) == sorted([*quiet.endpoints(), cb])
    forbidden = (*CNAMES, SSO, SECRET.lower(), "herokudns", "cdn.test")
    surfaces: list[str] = [*loud.report.hosts, *loud.icons.seen]
    surfaces += [str(v) for e in loud.report.endpoints for v in (e.url, e.host)]
    surfaces += [a["host"] for a in loud.inventory()["assets"]]
    surfaces += [u for a in loud.inventory()["assets"] for u in a["urls"]]
    for argv, stdin in _actions(loud):
        surfaces += [*argv, stdin or ""]
    for value in surfaces:
        assert not any(f in value.lower() for f in forbidden), value
