"""End-to-end auto-hunt confirmation loop, ZERO model (PLAN §S10-C3, I308).

Drives the real ``bughunter.cli.main(["hunt", TARGET])`` then ``main(["validate", TARGET])``
with NO ``--model`` flag, a ``leads.json`` on disk and NO ``accounts.json``. The deterministic
auto path must: (1) create >= 1 draft from the true-positive lead, (2) independently CONFIRM it
on validate, (3) capture real evidence — and (4) NEVER construct a model Provider.

Mirrors ``tests/test_cli_ssti.py`` for the transport/guard/seams; there is no ``_Brain`` because
no model is ever consulted — the probe is driven directly by ``run_autohunt``/``run_autovalidate``.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from bughunter import cli, config
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.autohunt import AUTO_RATE_LIMIT_MAX_WAITS, AutoResult
from bughunter.security import ScopeGuard
from bughunter.security.policy import DEFAULT_REQUESTS_PER_SECOND, ExecutionPolicy
from bughunter.security.scope_guard import Decision
from bughunter.tools.base import RunCtx, ScopeViolation
from bughunter.tools.http import HttpClient

TARGET = "http://host-a.test"
HOST = "host-a.test"
PATH = "/page"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def _mock_ssti_vuln() -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        value = request.url.params.get("name", "")
        # A real template engine evaluates the injected arithmetic to its product.
        rendered = "9801547" if "1337*7331" in value else value
        body = f"<html><body><p>Hello {rendered}</p></body></html>"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


class _ProviderSpy:
    calls = 0

    def __call__(self, card: object) -> object:  # pragma: no cover - must never run
        _ProviderSpy.calls += 1
        raise AssertionError("auto-hunt/validate must construct NO model Provider (I300/I308)")


def _wire(monkeypatch: pytest.MonkeyPatch, transport: httpx.MockTransport) -> _ProviderSpy:
    def _fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))

    def _fast_guard(scope: object, target: str) -> ScopeGuard:
        return ScopeGuard(
            scope.assets,  # type: ignore[attr-defined]
            ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000),
        )

    spy = _ProviderSpy()
    _ProviderSpy.calls = 0
    monkeypatch.setattr(cli, "make_provider", spy)
    monkeypatch.setattr(cli, "HttpClient", _fake_http)
    monkeypatch.setattr(config, "build_guard", _fast_guard)
    return spy


def _write_scope_and_leads() -> None:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [HOST], "exclusions": []}), encoding="utf-8")
    leads = {
        "schema": "bughunter/leads@1",
        "leads": [
            {"target": {"host": HOST, "path": PATH, "param": "name"}, "vuln_class": "ssti",
             "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
             "endpoint_ids": []},
        ],
    }
    (config.target_dir(TARGET) / "leads.json").write_text(json.dumps(leads), encoding="utf-8")
    # NO accounts.json is written on purpose: the auto path owns this run.
    assert not (config.target_dir(TARGET) / "accounts.json").exists()


def _rate_lines(out: str) -> list[str]:
    """The S16 second summary line(s) (``{mode}: rate_limit waits=W skipped_rate_limited=S``)."""
    return [ln for ln in out.splitlines() if "rate_limit" in ln]


def _findings() -> list[dict[str, object]]:
    path = config.target_dir(TARGET) / "findings.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_autohunt_e2e_hunt_then_validate_zero_model(monkeypatch: pytest.MonkeyPatch) -> None:
    spy = _wire(monkeypatch, _mock_ssti_vuln())
    _write_scope_and_leads()

    # HUNT (auto, no --model) -> at least one draft, evidence captured.
    assert main(["hunt", TARGET]) == 0
    drafts = _findings()
    assert len(drafts) >= 1, "auto-hunt produced no draft from the true-positive lead"
    d = next(r for r in drafts if r["status"] == "draft")
    assert d["title"] == f"Server-side template injection on {PATH} [name]"
    assert d["cwe"] == ["CWE-1336", "CWE-94"] and d["wstg"] == ["WSTG-INPV-18"]
    assert d["evidence"]["captured"] is True
    assert d["evidence"]["request_ref"] and d["evidence"]["response_ref"]

    # VALIDATE (auto, no --model) -> the draft is independently CONFIRMED.
    assert main(["validate", TARGET]) == 0
    folded = {r["id"]: r for r in _findings()}
    validated = [r for r in folded.values() if r["status"] == "validated"]
    assert len(validated) == 1
    v = validated[0]
    assert v["validator"]["verdict"] == "CONFIRMED"
    assert v["validator"]["independent"] is True
    assert v["validator"]["model_id"] == "deterministic/auto-hunt"
    assert v["evidence"]["captured"] is True
    evidence = Path(v["evidence"]["response_ref"]).read_text(encoding="utf-8")
    assert "9801547" in evidence  # the computed product was captured on re-test

    # ZERO model: the Provider factory was NEVER called across hunt AND validate.
    assert spy.calls == 0


# --- S15-AUTOHUNT-CONNECT (I550/I551/I554/I555) ---------------------------------------------

CARD = str(Path(__file__).parent / "fixtures" / "offline-card.yaml")
HOST_B = "host-b.test"


def _write(scope_assets: list[str], leads: list[dict[str, object]]) -> Memory:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": scope_assets, "exclusions": []}),
                          encoding="utf-8")
    doc = {"schema": "bughunter/leads@1", "leads": leads}
    (config.target_dir(TARGET) / "leads.json").write_text(json.dumps(doc), encoding="utf-8")
    return Memory(config.target_dir(TARGET))


def _lead(vuln_class: str, host: str, path: str, param: str) -> dict[str, object]:
    return {"target": {"host": host, "path": path, "param": param}, "vuln_class": vuln_class,
            "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
            "endpoint_ids": []}


def _recon(memory: Memory, url: str) -> None:
    """A synthetic recon endpoint: the origin (scheme+host+PORT) recon actually reached."""
    u = httpx.URL(url)
    memory.add_endpoint(Endpoint(id=memory.new_id("ep"), ts="", method="GET", url=url,
                                 host=u.host, path=u.path or "/", source="httpx"))


def _autos(memory: Memory) -> list[Endpoint]:
    return [ep for ep in memory.endpoints() if ep.source.endswith("_autohunt")]


def _origin(request: httpx.Request) -> str:
    return f"{request.url.host}:{request.url.port}"


def _ssti_page(request: httpx.Request) -> httpx.Response:
    value = request.url.params.get("name", "")
    rendered = "9801547" if "1337*7331" in value else value
    return httpx.Response(200, text=f"<html><body><p>Hello {rendered}</p></body></html>",
                          headers={"content-type": "text/html"})


def test_s15_unreachable_origin_is_skipped_hunt_and_validate_continue(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    # host-a's recon origin (:8080) is DOWN; host-b lives on http://host-b.test:8081 (only
    # known from the ledger: the old https://host-b.test:443 guess would never connect).
    down = {"host-a.test:8080"}

    def handle(request: httpx.Request) -> httpx.Response:
        if _origin(request) in down:
            raise httpx.ConnectError(f"[Errno 111] refused {request.url}&tok=s3cr3t",
                                     request=request)
        if _origin(request) != f"{HOST_B}:8081" or request.url.path != PATH:
            raise httpx.ConnectError("wrong origin", request=request)
        return _ssti_page(request)

    spy = _wire(monkeypatch, httpx.MockTransport(handle))
    memory = _write([HOST, HOST_B], [_lead("ssti", HOST, PATH, "name"),
                                     _lead("ssti", HOST_B, PATH, "name")])
    _recon(memory, f"http://{HOST}:8080/")
    _recon(memory, f"http://{HOST_B}:8081/")

    # HUNT: host-a is skipped (no abort), host-b is probed on its KNOWN origin -> one draft.
    assert main(["hunt", TARGET]) == 0
    out, err = capsys.readouterr()
    assert ("auto-hunt: probed=1 findings=1 skipped(non_pilotable=0 out_of_scope=0 "
            "no_config_room=0 unreachable=1)") in out.splitlines()
    assert [ln for ln in err.splitlines() if "unreachable" in ln] == [
        "auto-hunt: skipped unreachable lead: family=ssti origin=host-a.test:8080 (ConnectError)"
    ]
    assert "s3cr3t" not in err and PATH not in err and "Errno" not in err and "aborted" not in err
    assert _rate_lines(out) == []  # S16 (I567): no contention => no second line
    drafts = _findings()
    assert len(drafts) == 1 and drafts[0]["status"] == "draft"
    assert drafts[0]["evidence"]["captured"] is True
    assert "9801547" in Path(drafts[0]["evidence"]["response_ref"]).read_text(encoding="utf-8")
    # I553: the unreachable lead seeded NOTHING; the probed one sits on its recon origin.
    assert [ep.url for ep in _autos(memory)] == [f"http://{HOST_B}:8081{PATH}"]

    # VALIDATE: host-b is now down too -> skipped, not aborted; validate never seeds.
    down.add(f"{HOST_B}:8081")
    n_endpoints = len(memory.endpoints())
    assert main(["validate", TARGET]) == 0
    out, err = capsys.readouterr()
    assert ("auto-validate: probed=0 findings=0 skipped(non_pilotable=0 out_of_scope=0 "
            "no_config_room=0 unreachable=1)") in out.splitlines()
    assert [ln for ln in err.splitlines() if "unreachable" in ln] == [
        "auto-validate: skipped unreachable lead: family=ssti origin=host-b.test:8081 "
        "(ConnectError)"
    ]
    assert "s3cr3t" not in err and len(memory.endpoints()) == n_endpoints
    assert _rate_lines(out) == []  # S16 (I567)
    assert spy.calls == 0  # pure path: still NO Provider (I300/I308)


def test_s15_scope_violation_in_a_probe_still_aborts_the_pass(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    hit: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        hit.append(_origin(request))
        raise ScopeViolation(Decision(allow=False, reason="OUT_OF_SCOPE"))

    _wire(monkeypatch, httpx.MockTransport(handle))
    memory = _write([HOST, HOST_B], [_lead("ssti", HOST, PATH, "name"),
                                     _lead("ssti", HOST_B, PATH, "name")])
    _recon(memory, f"http://{HOST}:8080/")
    _recon(memory, f"http://{HOST_B}:8081/")
    assert main(["hunt", TARGET]) == 1  # I551: fail-closed, the CLI boundary reports it
    out, err = capsys.readouterr()
    assert "hunt aborted: ScopeViolation" in err
    assert "skipped unreachable" not in err and "auto-hunt: probed=" not in out
    assert set(hit) == {"host-a.test:8080"}  # the pass STOPPED: host-b was never contacted
    assert _autos(memory) == [] and _findings() == []


class _PhaseSpy:
    """Records, for each card-counter / provider call, whether the auto pass was running."""

    def __init__(self) -> None:
        self.in_auto = False
        self.counts: list[bool] = []
        self.completions: list[bool] = []
        self.ctxs: list[RunCtx] = []


def test_s15_mixed_path_autohunt_never_touches_card_counter_or_provider(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    # I554: accounts.json configures ssti (a MODEL vertical) and leads.json carries an
    # auto-eligible xss lead => the MIXED path. The vertical legitimately uses the card's
    # counter/provider; the deterministic auto pass must use NEITHER.
    phase = _PhaseSpy()
    sent: list[str] = []

    made: list[HttpClient] = []  # S16 (I564): the ONE shared client of the mixed path
    auto_budgets: list[int] = []
    vertical_budgets: list[int] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(f"{_origin(request)}{request.url.path}")
        auto_budgets.append(made[-1]._rl_max_waits)
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    class _Counter:
        source = "server"

        def count(self, text: str) -> int:
            phase.counts.append(phase.in_auto)
            return len(text.split())

    class _FinalBrain:
        def complete(self, req: CompletionRequest) -> CompletionResult:
            phase.completions.append(phase.in_auto)
            vertical_budgets.append(made[-1]._rl_max_waits)
            return CompletionResult(
                text=json.dumps({"thought": "t", "action": {"tool": "final", "args": {}}}),
                prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
            )

    real_autohunt = cli.run_autohunt

    def autohunt_spy(**kw: object) -> AutoResult:
        ctx = kw["ctx"]
        assert isinstance(ctx, RunCtx)
        phase.ctxs.append(ctx)
        phase.in_auto = True
        try:
            return real_autohunt(**kw)  # type: ignore[arg-type]
        finally:
            phase.in_auto = False

    _wire(monkeypatch, httpx.MockTransport(handle))
    wired_http = cli.HttpClient

    def _capture(guard: ScopeGuard, **kw: object) -> HttpClient:
        made.append(wired_http(guard, **kw))
        return made[-1]

    monkeypatch.setattr(cli, "HttpClient", _capture)
    monkeypatch.setattr(cli, "make_provider", lambda card: _FinalBrain())
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "run_autohunt", autohunt_spy)
    memory = _write([HOST], [_lead("xss", HOST, "/search", "q")])
    _recon(memory, f"http://{HOST}:8080/")
    accounts = {
        "identities": {"alice": {"Cookie": "PHPSESSID=TOK-alice"}},
        "ssti": {"identity": "alice",
                 "points": [{"endpoint": PATH, "param": "name", "method": "GET"}]},
    }
    (config.target_dir(TARGET) / "accounts.json").write_text(json.dumps(accounts),
                                                              encoding="utf-8")

    assert main(["--model", CARD, "hunt", TARGET]) == 0
    out, _err = capsys.readouterr()
    assert "mode=ssti" in out and "mode=auto-hunt" in out
    # the vertical DID use the card counter + provider (the spies are live) ...
    assert False in phase.counts and False in phase.completions
    # ... but the auto pass made ZERO counter and ZERO provider calls (S15.4).
    assert True not in phase.counts and True not in phase.completions
    assert len(phase.ctxs) == 1 and phase.ctxs[0].tool_output_max_tokens == 10_000
    n_counts = len(phase.counts)
    assert phase.ctxs[0].count_tokens("a b c") == 3
    assert len(phase.counts) == n_counts  # the auto ctx's counter is NOT the card's
    # the xss lead really ran, on its KNOWN recon origin, and the summary line is printed.
    assert sent and all(s == "host-a.test:8080/search" for s in sent)
    assert ("auto-hunt: probed=1 findings=0 skipped(non_pilotable=0 out_of_scope=0 "
            "no_config_room=0 unreachable=0)") in out.splitlines()
    # S16 (I564): the model vertical ran OUTSIDE the wait mode, the auto pass INSIDE it, on the
    # SAME client; the budget is OFF again afterwards. (I567): no contention => no second line.
    assert len(made) == 1 and vertical_budgets and set(vertical_budgets) == {0}
    assert auto_budgets and set(auto_budgets) == {AUTO_RATE_LIMIT_MAX_WAITS}
    assert made[0]._rl_max_waits == 0
    assert _rate_lines(out) == []


# --- S16-AUTOHUNT-THROTTLE (I567): RATE_LIMITED contention no longer aborts a pure hunt ------


class _Clocks:
    """SEPARATE fake guard (wall) / client (monotonic) clocks; ``sleep`` advances both and
    records the call (nothing really sleeps)."""

    def __init__(self) -> None:
        self.g, self.c = 1_700_000_000.0, 50.0
        self.sleeps: list[float] = []

    def guard_now(self) -> float:
        return self.g

    def client_now(self) -> float:
        return self.c

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.g += max(0.0, dt)
        self.c += max(0.0, dt)


def test_s16_pure_hunt_default_rps_contention_waits_and_completes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    clocks = _Clocks()
    spy = _wire(monkeypatch, _mock_ssti_vuln())

    def _contended_guard(scope: object, target: str) -> ScopeGuard:
        guard = ScopeGuard(scope.assets,  # type: ignore[attr-defined]
                           ExecutionPolicy(required_user_agent="t/1.0"),  # DEFAULT rps
                           clock=clocks.guard_now)
        assert guard.policy.requests_per_second == DEFAULT_REQUESTS_PER_SECOND == 5.0
        for _ in range(guard.limiter.max_events):  # a previous command filled the window
            assert guard.limiter.allow(clocks.guard_now())
        return guard

    def _paced_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=_mock_ssti_vuln(),
                                                     follow_redirects=False),
                          clock=clocks.client_now, sleep=clocks.sleep)

    monkeypatch.setattr(config, "build_guard", _contended_guard)
    monkeypatch.setattr(cli, "HttpClient", _paced_http)
    _write_scope_and_leads()

    assert main(["hunt", TARGET]) == 0  # before S16: "hunt aborted: ScopeViolation [RATE_LIMITED]"
    out, err = capsys.readouterr()
    assert "aborted" not in err and "RATE_LIMITED" not in err
    lines = out.splitlines()
    s15 = ("auto-hunt: probed=1 findings=1 skipped(non_pilotable=0 out_of_scope=0 "
           "no_config_room=0 unreachable=0)")
    assert s15 in lines  # the S15 line, byte-identical
    assert lines[lines.index(s15) + 1] == "auto-hunt: rate_limit waits=1 skipped_rate_limited=0"
    assert _rate_lines(out) == ["auto-hunt: rate_limit waits=1 skipped_rate_limited=0"]
    assert clocks.sleeps[0] == 1.0  # ONE limiter window absorbed the pre-filled window
    drafts = _findings()
    assert len(drafts) == 1 and drafts[0]["evidence"]["captured"] is True
    assert spy.calls == 0


# --- S11-B-PARAM-METHOD (I573/I575/I578): an `in:body` lead forces the JSON POST path --------


def _mock_ssti_any_encoding(sent: list[tuple[str, str | None, bytes]]) -> httpx.MockTransport:
    """An SSTI sink reading 'name' from query, urlencoded body OR JSON body (records each req)."""

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path != PATH:
            return httpx.Response(404)
        sent.append((request.method, request.headers.get("content-type"), request.content))
        if request.method == "GET":
            value = request.url.params.get("name", "")
        elif (request.headers.get("content-type") or "").startswith("application/json"):
            value = json.loads(request.content or b"{}").get("name", "")
        else:
            from urllib.parse import parse_qs

            value = parse_qs(request.content.decode()).get("name", [""])[0]
        rendered = "9801547" if "1337*7331" in value else value
        return httpx.Response(200, text=f"<html><body><p>Hello {rendered}</p></body></html>",
                              headers={"content-type": "text/html"})

    return httpx.MockTransport(handle)


def test_s11b_body_lead_forces_json_post_and_still_confirms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, str | None, bytes]] = []
    spy = _wire(monkeypatch, _mock_ssti_any_encoding(sent))

    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": [HOST], "exclusions": []}), encoding="utf-8")
    leads = {
        "schema": "bughunter/leads@1",
        "leads": [
            {"target": {"host": HOST, "path": PATH, "param": "name"}, "vuln_class": "ssti",
             "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
             "endpoint_ids": ["ep-body"]},
        ],
    }
    (config.target_dir(TARGET) / "leads.json").write_text(json.dumps(leads), encoding="utf-8")
    # The ledger endpoint declares 'name' as a BODY param (plus a benign body sibling).
    memory = Memory(config.target_dir(TARGET))
    memory.add_endpoint(Endpoint(
        id="ep-body", ts="", method="POST", url=f"https://{HOST}{PATH}", host=HOST, path=PATH,
        params=[{"name": "name", "in": "body"}, {"name": "csrf", "in": "body"}], source="httpx",
    ))

    assert main(["hunt", TARGET]) == 0
    # the lead still CONFIRMS, and every probe request was POST application/json (the new path).
    drafts = _findings()
    assert len(drafts) == 1 and drafts[0]["status"] == "draft"
    assert drafts[0]["title"] == f"Server-side template injection on {PATH} [name]"
    assert sent and all(m == "POST" and ct == "application/json" for m, ct, _ in sent)
    for _m, _ct, body in sent:
        data = json.loads(body)
        assert data["csrf"] == "test" and "name" in data  # sibling placeholder + injected param
    # the seeded auto endpoint records the RESOLVED `in` (body), not a GET/query guess (I578).
    autos = _autos(Memory(config.target_dir(TARGET)))
    assert len(autos) == 1 and autos[0].method == "POST"
    assert autos[0].params == [{"name": "name", "in": "body"}]
    assert spy.calls == 0
