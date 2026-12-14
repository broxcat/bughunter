"""Unit tests for the deterministic, ZERO-model auto-hunt runner (PLAN §S10-C3, I300-I307).

``run_autohunt`` is driven DIRECTLY (not through the CLI) over an in-memory ``leads.json`` with
a real :class:`ScopeGuard` (fast rate limit) and an ``httpx.MockTransport`` — the same live-infra
seams the ``test_cli_<family>`` suites stub. The probes run for real; only the network transport
and the clock-paced rate limit are faked. No model is ever constructed (I300).
"""

from __future__ import annotations

import ast
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

from bughunter import config
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator import autohunt
from bughunter.orchestrator.autohunt import (
    AUTO_KNOWN_FILE,
    AUTO_SIBLING_VALUE,
    UnreachableSkip,
    eligible_leads,
    known_origins,
    probe_args,
    reconstruct_url,
    resolve_request,
    run_autohunt,
    run_autovalidate,
    seed_endpoint,
    synth_point,
)
from bughunter.security import ScopeGuard
from bughunter.security.halt import Halt, HaltSource, KillSwitch
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope import parse_scope
from bughunter.security.scope_guard import Decision
from bughunter.tools.base import RunCtx, ScopeViolation, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.xss_probe import XssProbe

TARGET = "http://host-a.test"
ASSETS = ["host-a.test", "host-b.test", "host-c.test"]  # host-c.test is guard-excluded below


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def _lead(
    vuln_class: str, host: str, path: str | None, param: str | None, conf: str = "medium"
) -> dict[str, object]:
    return {
        "target": {"host": host, "path": path, "param": param},
        "vuln_class": vuln_class, "signal": "sig", "source": "endpoints.jsonl",
        "confidence": conf, "endpoint_ids": [],
    }


def _ctx() -> RunCtx:
    return RunCtx(target=TARGET, raw_dir=config.raw_dir(TARGET), tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


class _Clocks:
    """S16: SEPARATE fake guard (wall) and client (monotonic) clocks. ``sleep`` records ``dt``,
    advances the client clock by it and the guard clock by ``guard_rate * dt`` (drift), then
    runs ``on_sleep``; ``sends`` = the guard time of every request that reached the transport."""

    def __init__(self, *, guard_rate: float = 1.0) -> None:
        self.g, self.c, self.guard_rate = 1_700_000_000.0, 50.0, guard_rate
        self.sleeps: list[float] = []
        self.sends: list[float] = []
        self.on_sleep: Callable[[], None] | None = None

    def guard_now(self) -> float:
        return self.g

    def client_now(self) -> float:
        return self.c

    def sleep(self, dt: float) -> None:
        self.sleeps.append(dt)
        self.c += max(0.0, dt)
        self.g += max(0.0, dt) * self.guard_rate
        if self.on_sleep is not None:
            self.on_sleep()


class _Rig:
    def __init__(self, guard: ScopeGuard, http: HttpClient, memory: Memory, seen: list[str],
                 checks: list[tuple[str, bool]], covers: list[str]) -> None:
        self.guard, self.http, self.memory, self.seen, self.checks, self.covers = (
            guard, http, memory, seen, checks, covers
        )


def _rig(
    monkeypatch: pytest.MonkeyPatch, leads: list[dict[str, object]], *, rps: float = 1000.0,
    fail_hosts: frozenset[str] = frozenset(), clocks: _Clocks | None = None,
    page: Callable[[httpx.Request], httpx.Response] | None = None,
) -> _Rig:
    scope_assets = parse_scope(json.dumps({"assets": ASSETS, "exclusions": []})).assets
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "leads.json").write_text(
        json.dumps({"schema": "bughunter/leads@1", "leads": leads}), encoding="utf-8"
    )
    guard = ScopeGuard(
        scope_assets,
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rps,
                        host_exclusions=["host-c.test"]),
        clock=None if clocks is None else clocks.guard_now,  # S16: a SEPARATE guard clock
    )
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        if request.url.host in fail_hosts:  # S15: the origin is down (ECONNREFUSED)
            raise httpx.ConnectError(f"refused {request.url}?tok=s3cr3t", request=request)
        if clocks is not None:
            clocks.sends.append(clocks.g)  # S16: guard time of every real send
        if page is not None:
            return page(request)
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    # S16: with ``clocks`` the client paces/waits on fake time (nothing ever really sleeps).
    pace: dict[str, Any] = ({} if clocks is None
                            else {"clock": clocks.client_now, "sleep": clocks.sleep})
    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(handle),
                                                 follow_redirects=False), **pace)
    # check_url is the RATE-LIMIT-CONSUMING authoritative gate (called only by HttpClient at send
    # time); covers_url is the runner's NON-consuming pre-probe membership check (S10-C3.3).
    checks: list[tuple[str, bool]] = []
    orig_check = guard.check_url

    def check_spy(url: str, category: object, *, mutating: bool = False) -> object:
        dec = orig_check(url, category, mutating=mutating)  # type: ignore[arg-type]
        checks.append((url, mutating))
        return dec

    covers: list[str] = []
    orig_covers = guard.covers_url

    def covers_spy(url: str) -> bool:
        covers.append(url)
        return orig_covers(url)

    monkeypatch.setattr(guard, "check_url", check_spy)
    monkeypatch.setattr(guard, "covers_url", covers_spy)
    return _Rig(guard, http, Memory(tdir), seen, checks, covers)


def _scope() -> object:
    return parse_scope(json.dumps({"assets": ASSETS, "exclusions": []}))


def _run(rig: _Rig, *, configured: frozenset[str] = frozenset(), max_leads: int = 50,
         max_per_class: int = 10,
         on_unreachable: list[UnreachableSkip] | None = None) -> autohunt.AutoResult:
    with rig.http:
        return run_autohunt(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=configured,  # type: ignore[arg-type]
            max_leads=max_leads, max_per_class=max_per_class,
            on_unreachable=None if on_unreachable is None else on_unreachable.append,
        )


def _recon_ep(memory: Memory, url: str, *, source: str = "httpx") -> None:
    """Append a synthetic ledger endpoint (recon by default; ``*_autohunt`` = a poison seed)."""
    parts = httpx.URL(url)
    memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=url, host=parts.host,
        path=parts.path or "/", source=source,
    ))


# --- I300: zero model ------------------------------------------------------------------------

def test_i300_autohunt_module_imports_no_model_layer() -> None:
    src = Path(autohunt.__file__).read_text(encoding="utf-8")
    mods: set[str] = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module)
        elif isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
    forbidden = {m for m in mods
                 if m.startswith(("bughunter.llm", "bughunter.agents", "bughunter.provider"))}
    assert forbidden == set(), f"auto-hunt must not import the model layer: {forbidden}"


def test_i300_run_autohunt_builds_no_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    import bughunter.cli as cli

    def _boom(card: object) -> object:
        raise AssertionError("auto-hunt must not construct a Provider")

    monkeypatch.setattr(cli, "make_provider", _boom, raising=False)
    rig = _rig(monkeypatch, [_lead("ssti", "host-a.test", "/t", "name")])
    result = _run(rig)
    assert result.probed == 1


# --- I301 / I302: scope re-check + lead host -------------------------------------------------

def test_i301_out_of_scope_lead_skips_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    # host-c.test reconstructs (it is in the asset list) but the guard EXCLUDES it: the runner's
    # single NON-consuming covers_url must deny it, so NO probe runs and NO endpoint is seeded.
    # host-oos.test is not an asset at all (reconstruct returns None). Both count
    # skipped_out_of_scope.
    leads = [
        _lead("ssti", "host-a.test", "/ok", "name"),
        _lead("ssti", "host-c.test", "/x", "p"),
        _lead("ssti", "host-oos.test", "/y", "p"),
    ]
    rig = _rig(monkeypatch, leads)
    result = _run(rig)
    assert result.probed == 1
    assert result.skipped_out_of_scope == 2
    hosts = {ep.host for ep in rig.memory.endpoints()}
    assert "host-c.test" not in hosts and "host-oos.test" not in hosts
    assert "host-c.test" not in rig.seen and "host-oos.test" not in rig.seen
    # The runner gates each reconstructed lead through EXACTLY one covers_url: the probed lead and
    # the guard-excluded host-c lead (host-oos reconstructs to None, so it never reaches covers).
    assert rig.covers == ["https://host-a.test/ok", "https://host-c.test/x"]
    # covers_url is NON-consuming: the denied host-c re-check triggered NO rate-limited check_url
    # for that URL (only the probed lead's actual sends consume the limiter).
    assert all(url != "https://host-c.test/x" for url, _m in rig.checks)
    assert not any(c[0].startswith("https://host-c.test") for c in rig.checks)


def test_i302_endpoint_carries_lead_host_not_first_seed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The lead lives on host-b.test, a different in-scope host than seed_urls()[0] (host-a.test).
    rig = _rig(monkeypatch, [_lead("ssti", "host-b.test", "/tmpl", "name")])
    result = _run(rig)
    assert result.probed == 1
    eps = [ep for ep in rig.memory.endpoints() if ep.source == "ssti_autohunt"]
    assert len(eps) == 1
    assert eps[0].host == "host-b.test"
    assert eps[0].url.startswith("https://host-b.test/tmpl")
    assert "host-b.test" in rig.seen


# --- I303: accounts.json families are never auto-probed --------------------------------------

def test_i303_configured_family_is_untouched(monkeypatch: pytest.MonkeyPatch) -> None:
    leads = [
        _lead("ssti", "host-b.test", "/tmpl", "name"),   # configured -> skipped silently
        _lead("xss", "host-a.test", "/search", "q"),     # auto -> probed
    ]
    rig = _rig(monkeypatch, leads)
    result = _run(rig, configured=frozenset({"ssti"}))
    assert result.by_family.get("ssti", 0) == 0
    assert result.by_family.get("xss", 0) == 1
    sources = {ep.source for ep in rig.memory.endpoints()}
    assert "ssti_autohunt" not in sources
    # a configured family is NOT counted as non-pilotable (accounts.json owns it)
    assert result.skipped_non_pilotable == 0


# --- I304 / I305: non-pilotable classes & missing inputs -------------------------------------

def test_i304_i305_non_pilotable_and_missing_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    leads = [
        _lead("xss", "host-a.test", "/search", "q"),         # probed
        _lead("idor", "host-a.test", "/basket", "id"),       # I304 unmapped
        _lead("jwt", "host-a.test", "/me", None),            # I304 unmapped
        _lead("csrf", "host-a.test", "/pw", None),           # I304 unmapped
        _lead("open-redirect", "host-a.test", "/r", None),   # I305 param-family w/o param
        _lead("cors", "host-a.test", None, None),            # I305 cors w/o path
    ]
    rig = _rig(monkeypatch, leads)
    result = _run(rig)
    assert result.probed == 1
    assert result.skipped_non_pilotable == 5
    sources = {ep.source for ep in rig.memory.endpoints()}
    assert sources == {"xss_autohunt"}


def test_i305_pt_known_file_and_sqli_simple() -> None:
    pt = synth_point("path_traversal", path="/dl", param="file")
    assert pt.known_file == AUTO_KNOWN_FILE == "/robots.txt"  # type: ignore[union-attr]
    pt_args = probe_args("path_traversal", url="https://host-a.test/dl", point=pt)
    assert pt_args["known_file"] == "/robots.txt"
    sq = synth_point("sqli", path="/q", param="id")
    assert sq.setter is None  # type: ignore[union-attr]
    sq_args = probe_args("sqli", url="https://host-a.test/q", point=sq)
    assert "setter" not in sq_args and "enable_timing" not in sq_args


# --- I306: budget caps -----------------------------------------------------------------------

def test_i306_budget_caps_bound_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    leads = (
        [_lead("ssti", "host-a.test", f"/s{i}", "name") for i in range(10)]
        + [_lead("xss", "host-a.test", f"/x{i}", "q") for i in range(10)]
    )
    rig = _rig(monkeypatch, leads)
    result = _run(rig, max_leads=5, max_per_class=3)
    assert result.probed <= 5
    assert all(v <= 3 for v in result.by_family.values())
    # every eligible lead is either probed or deferred for lack of config room (20 eligible).
    assert result.probed + result.skipped_no_config_room == 20
    assert result.skipped_out_of_scope == 0


# --- S14 (I541): an ADVISORY class is never auto-probed -------------------------------------

def test_s14_business_logic_lead_is_never_auto_probed(monkeypatch: pytest.MonkeyPatch) -> None:
    # business-logic is an ADVISORY class (PLAN §S14.5): it is not (and will not be in S14) a
    # LEAD_FAMILY_MAP key, so its leads are dropped as non-pilotable BEFORE any scope check,
    # probe or request: no covers_url, no check_url, no send, no seeded *_autohunt endpoint.
    leads = [
        _lead("business-logic", "host-a.test", "/cart", "price"),
        _lead("business-logic", "host-a.test", "/checkout", None),
    ]
    assert "business-logic" not in autohunt.LEAD_FAMILY_MAP
    assert autohunt.eligible_leads(leads, configured_families=frozenset()) == []
    assert autohunt._count_non_pilotable(leads, frozenset()) == 2
    rig = _rig(monkeypatch, leads)
    result = _run(rig)
    assert result.probed == 0
    assert result.by_family == {}
    assert result.skipped_non_pilotable == 2
    assert rig.seen == rig.checks == rig.covers == []
    assert not [ep for ep in rig.memory.endpoints() if ep.source.endswith("_autohunt")]


# --- I307: sequential / paced ---------------------------------------------------------------

def test_i307_sequential_pre_check_is_non_consuming(monkeypatch: pytest.MonkeyPatch) -> None:
    # The runner is strictly sequential and drives every probe through ONE shared, self-pacing
    # HttpClient (S-RATE-1). The pre-probe membership check is covers_url (NON-consuming), so the
    # guard's RateLimiter is advanced ONLY by actual probe sends: the S-RATE-1 pacer stays the
    # sole rate authority and never sees a phantom event it did not pace. Every in-scope lead is
    # probed, none skipped out-of-scope.
    leads = [_lead("xss", "host-a.test", f"/x{i}", "q") for i in range(6)]
    rig = _rig(monkeypatch, leads, rps=100.0)
    result = _run(rig)
    assert result.probed == 6
    assert result.skipped_out_of_scope == 0
    assert result.by_family.get("xss") == 6
    # one NON-consuming membership check per probed lead ...
    assert len(rig.covers) == 6
    # ... and every rate-limited check_url (the limiter's only consumer) maps 1:1 to a real send:
    # the pre-check injected ZERO phantom events into the limiter.
    assert len(rig.checks) == len(rig.seen)
    assert len(rig.seen) >= 6  # each xss probe sends a baseline + variants through the one client


# --- S15 (I547/I548/I549): origin resolution reuses a KNOWN recon origin ---------------------

def test_i547_known_origin_keeps_recon_port_else_fallback_unchanged(tmp_path: Path) -> None:
    scope = parse_scope(json.dumps({"assets": ASSETS, "exclusions": []}))  # host/IP assets
    memory = Memory(tmp_path / "ledger")
    # Empty ledger => no known origin => today's https->http fallback, byte-for-byte.
    assert known_origins(memory) == ()
    legacy = reconstruct_url(scope, "host-a.test", "/t")
    assert legacy == "https://host-a.test/t"
    assert reconstruct_url(scope, "host-a.test", "/t", known=()) == legacy
    assert reconstruct_url(scope, "host-a.test", "/t", known=known_origins(memory)) == legacy
    # Recon reached the target on http://host-a.test:8080 => that origin (port kept) wins.
    _recon_ep(memory, "http://host-a.test:8080/x")
    _recon_ep(memory, "http://host-a.test:8080/y")      # same origin: deduplicated
    _recon_ep(memory, "https://host-b.test:443/z", source="recon")  # default port omitted
    known = known_origins(memory)
    assert known == ("http://host-a.test:8080", "https://host-b.test")
    assert reconstruct_url(scope, "host-a.test", "/t", known=known) == "http://host-a.test:8080/t"
    assert reconstruct_url(scope, "HOST-A.test", "t", known=known) == "http://host-a.test:8080/t"
    assert reconstruct_url(scope, "host-a.test", None, known=known) == "http://host-a.test:8080/"
    # I302: a known origin is only ever used for ITS host, never for another lead host.
    assert reconstruct_url(scope, "host-c.test", "/t", known=known) == "https://host-c.test/t"


def test_i547_first_in_scope_known_origin_wins() -> None:
    # URL asset pins the port: the first KNOWN origin of the host that is IN SCOPE wins (an
    # earlier out-of-scope origin is passed over), and with no known origin nothing binds.
    scope = parse_scope(json.dumps({"assets": ["http://host-a.test:8080"], "exclusions": []}))
    known = ("http://host-a.test:9999", "http://host-b.test:8080", "http://host-a.test:8080")
    assert reconstruct_url(scope, "host-a.test", "/t", known=known) == "http://host-a.test:8080/t"
    assert reconstruct_url(scope, "host-a.test", "/t") is None


def test_i548_poisoned_autohunt_seed_never_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = _rig(monkeypatch, [_lead("ssti", "host-a.test", "/t", "name")])
    # An aborted pre-S15 run left a WRONG-origin auto seed BEFORE the recon origin.
    _recon_ep(rig.memory, "https://host-a.test/t", source="ssti_autohunt")
    _recon_ep(rig.memory, "http://host-a.test:8080/", source="recon")
    assert known_origins(rig.memory) == ("http://host-a.test:8080",)
    result = _run(rig)
    assert result.probed == 1
    # I549: EXACTLY one non-consuming covers_url, on the recon origin; every send hits it.
    assert rig.covers == ["http://host-a.test:8080/t"]
    assert rig.checks and all(u.startswith("http://host-a.test:8080/t") for u, _m in rig.checks)
    seeded = [ep for ep in rig.memory.endpoints()
              if ep.source == "ssti_autohunt" and ep.url.startswith("http://host-a.test:8080")]
    assert len(seeded) == 1


# --- S15 (I550/I552/I553): transport-only per-lead degradation -------------------------------

def test_i550_i552_i553_unreachable_lead_is_skipped_not_counted_not_seeded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    leads = [
        _lead("xss", "host-b.test", "/y", "q", conf="high"),   # first; its origin is DOWN
        _lead("xss", "host-a.test", "/x", "q"),
        _lead("ssti", "host-a.test", "/s", "name", conf="low"),
    ]
    rig = _rig(monkeypatch, leads, fail_hosts=frozenset({"host-b.test"}))
    _recon_ep(rig.memory, "http://host-b.test:8081/", source="recon")
    got: list[UnreachableSkip] = []
    # max_per_class=1 / max_leads=2: the unreachable xss lead must NOT consume the xss slot
    # nor a max_leads slot (I552), so both host-a leads still run.
    result = _run(rig, max_leads=2, max_per_class=1, on_unreachable=got)
    skip = UnreachableSkip(family="xss", origin="host-b.test:8081", error="ConnectError")
    assert result.skipped_unreachable == 1
    assert result.unreachable == [skip] and got == [skip]   # I550 (+ the callback)
    assert "s3cr3t" not in repr(result.unreachable)         # never str(exc)
    assert result.probed == 2 and result.by_family == {"xss": 1, "ssti": 1}
    assert result.skipped_no_config_room == 0 and result.skipped_out_of_scope == 0
    # I553: the failed probe seeded NOTHING; the successful ones seeded exactly as before.
    autos = [ep for ep in rig.memory.endpoints() if ep.source.endswith("_autohunt")]
    assert sorted((ep.host, ep.path, ep.source) for ep in autos) == [
        ("host-a.test", "/s", "ssti_autohunt"), ("host-a.test", "/x", "xss_autohunt"),
    ]
    assert all(ep.params and ep.auth is False and ep.method == "GET" for ep in autos)


@pytest.mark.parametrize("exc", [
    ScopeViolation(Decision(allow=False, reason="OUT_OF_SCOPE")),
    Halt("KILL_SWITCH"),
    RuntimeError("probe bug"),
], ids=["scope_violation", "halt", "other"])
def test_i551_non_transport_errors_propagate_fail_closed(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException,
) -> None:
    calls: list[str] = []

    def boom(self: XssProbe, args: dict[str, object], guard: object, ctx: object) -> object:
        calls.append(str(args["url"]))
        raise exc

    monkeypatch.setattr(XssProbe, "run", boom)
    leads = [_lead("xss", "host-a.test", "/x", "q"), _lead("xss", "host-b.test", "/y", "q")]
    rig = _rig(monkeypatch, leads)
    got: list[UnreachableSkip] = []
    with pytest.raises(type(exc)) as raised:
        _run(rig, on_unreachable=got)
    assert raised.value is exc                 # propagated UNCHANGED
    assert calls == ["https://host-a.test/x"]  # the pass STOPPED at the first lead
    assert got == []                           # not counted as unreachable
    assert not [ep for ep in rig.memory.endpoints() if ep.source.endswith("_autohunt")]


# --- S15 (I556): advisory / *-path / off-map leads are still never auto-probed ---------------

def test_i556_advisory_path_rules_and_off_map_never_probed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _sig(lead: dict[str, object], signal: str) -> dict[str, object]:
        return {**lead, "signal": signal}

    leads = [
        _sig(_lead("business-logic", "host-a.test", "/cart", "price"), "business-logic-flow"),
        _sig(_lead("jwt", "host-a.test", "/api/session", None), "jwt-authpath"),
        _sig(_lead("csrf", "host-a.test", "/account/update", None), "csrf-statepath"),
        _lead("idor", "host-a.test", "/basket/1", "id"),
        _lead("ssrf", "host-a.test", "/fetch", "url"),
        _lead("cmdi-cmdpath", "host-a.test", "/ping", "ip"),  # a rule id is NOT a class
    ]
    assert set(autohunt.LEAD_FAMILY_MAP) == {
        "cmdi", "xss", "sqli", "ssti", "open-redirect", "cors", "path-traversal", "nosqli",
    }
    assert autohunt.AUTO_FAMILIES == (
        "ssti", "open_redirect", "cors", "path_traversal", "nosqli", "sqli", "xss", "cmdi",
    )
    assert autohunt.eligible_leads(leads, configured_families=frozenset()) == []
    rig = _rig(monkeypatch, leads)
    # a known recon origin changes nothing: these leads never reach reconstruct_url
    _recon_ep(rig.memory, "http://host-a.test:8080/", source="recon")
    result = _run(rig)
    assert result.probed == 0 and result.by_family == {} and result.skipped_unreachable == 0
    assert result.skipped_non_pilotable == len(leads)
    assert rig.seen == rig.checks == rig.covers == []
    assert not [ep for ep in rig.memory.endpoints() if ep.source.endswith("_autohunt")]


# --- S16-AUTOHUNT-THROTTLE (I562/I563/I566/I568): bounded RATE_LIMITED wait in the pass -------
#
# REAL HttpClient + MockTransport, SEPARATE fake guard/client clocks (``_Clocks``): every wait is
# a recorded fake sleep, nothing really sleeps, no real host is contacted.


def _preload(rig: _Rig, clocks: _Clocks) -> None:
    """Another process filled the shared window at the guard's "now" (S16.1)."""
    for _ in range(rig.guard.limiter.max_events):
        assert rig.guard.limiter.allow(clocks.guard_now())


def _contend(monkeypatch: pytest.MonkeyPatch, rig: _Rig, path: str) -> None:
    """PERSISTENT contention on ONE lead: while a URL on ``path`` is checked, the guard's REAL
    limiter has no free slot (another writer holds them all); every other send is unchanged."""
    current = [""]
    real_allow = rig.guard.limiter.allow
    inner = rig.guard.check_url  # the rig's spy

    def allow(now: float | None = None) -> bool:
        return False if urlsplit(current[0]).path == path else real_allow(now)

    def check(url: str, category: object, *, mutating: bool = False) -> object:
        current[0] = url
        return inner(url, category, mutating=mutating)  # type: ignore[arg-type]

    monkeypatch.setattr(rig.guard.limiter, "allow", allow)
    monkeypatch.setattr(rig.guard, "check_url", check)


def _decided(monkeypatch: pytest.MonkeyPatch, table: dict[Any, Any]) -> list[str]:
    """Spy every ``decide_*`` of ``table``: the endpoint path of each call, in order."""
    paths: list[str] = []
    for family, fn in list(table.items()):
        def spy(*args: Any, _fn: Any = fn, **kw: Any) -> Any:
            paths.append(next(a for a in args if isinstance(a, Endpoint)).path)
            return _fn(*args, **kw)
        monkeypatch.setitem(table, family, spy)
    return paths


def _autos(memory: Memory) -> list[Endpoint]:
    return [ep for ep in memory.endpoints() if ep.source.endswith("_autohunt")]


def _ssti_page(request: httpx.Request) -> httpx.Response:
    value = request.url.params.get("name", "")
    rendered = "9801547" if "1337*7331" in value else value
    return httpx.Response(200, text=f"<html><body><p>Hello {rendered}</p></body></html>",
                          headers={"content-type": "text/html"})


def test_i566_desync_over_budget_every_lead_probed_rate_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # rps 5 (the default), a window pre-filled by another process AND a guard clock that sees
    # only half of every client sleep: the guard keeps answering RATE_LIMITED under the pacer.
    clocks = _Clocks(guard_rate=0.5)
    leads = [_lead("xss", "host-a.test", f"/x{i}", "q") for i in range(8)]
    rig = _rig(monkeypatch, leads, rps=5.0, clocks=clocks)
    _preload(rig, clocks)
    result = _run(rig)  # completes: no ScopeViolation escapes
    assert result.probed == 8 and result.by_family == {"xss": 8}
    assert result.skipped_rate_limited == 0 and result.skipped_unreachable == 0
    assert result.rate_limit_waits == rig.http.rate_limit_waits > 0  # delta of a fresh client
    assert len(clocks.sends) == len(rig.seen) >= 8 > rig.guard.limiter.max_events
    window = rig.guard.limiter.window_s
    assert max(sum(1 for u in clocks.sends if t - window < u <= t)
               for t in clocks.sends) <= rig.guard.limiter.max_events  # rate <= RPS


def test_i566_persistent_contention_skips_only_that_lead_uncounted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clocks = _Clocks()
    paths: list[str] = []

    def page(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    leads = [
        _lead("xss", "host-a.test", "/slow", "q", conf="high"),  # waits exhausted => skipped
        _lead("xss", "host-b.test", "/y", "q", conf="high"),     # S15: its origin is down
        _lead("xss", "host-a.test", "/x", "q"),
        _lead("ssti", "host-a.test", "/s", "name", conf="low"),
    ]
    rig = _rig(monkeypatch, leads, clocks=clocks, page=page,
               fail_hosts=frozenset({"host-b.test"}))
    _contend(monkeypatch, rig, "/slow")
    decided = _decided(monkeypatch, autohunt._DECIDE_HUNT)
    got: list[UnreachableSkip] = []
    # max_per_class=1 / max_leads=2: neither skipped xss lead may take the xss or a lead slot.
    result = _run(rig, max_leads=2, max_per_class=1, on_unreachable=got)
    assert result.skipped_rate_limited == 1
    max_waits = autohunt.AUTO_RATE_LIMIT_MAX_WAITS
    assert result.rate_limit_waits == rig.http.rate_limit_waits == max_waits == 3
    assert clocks.sleeps == [rig.guard.limiter.window_s] * max_waits
    assert result.probed == 2 and result.by_family == {"xss": 1, "ssti": 1}
    assert result.skipped_no_config_room == 0 and result.skipped_out_of_scope == 0
    # S15 transport skip unchanged and DISJOINT: only the down origin reached on_unreachable
    assert result.skipped_unreachable == 1 and result.unreachable == got
    assert [(u.family, u.error) for u in got] == [("xss", "ConnectError")]
    # the contended lead: never sent, never seeded, never decided
    assert "/slow" not in paths and "/slow" not in decided
    assert sorted(set(decided)) == ["/s", "/x"]
    assert sorted(ep.path for ep in _autos(rig.memory)) == ["/s", "/x"]


def test_i566_autovalidate_contention_skips_the_draft_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clocks = _Clocks()
    rig = _rig(monkeypatch, [_lead("ssti", "host-a.test", "/page", "name", conf="high")],
               clocks=clocks, page=_ssti_page)
    hunt = _run(rig)
    assert hunt.probed == 1 and len(hunt.findings) == 1 and hunt.rate_limit_waits == 0
    draft_ledger = rig.memory.findings_path.read_bytes()
    n_endpoints = len(rig.memory.endpoints())
    _contend(monkeypatch, rig, "/page")
    decided = _decided(monkeypatch, autohunt._DECIDE_VALIDATE)
    got: list[UnreachableSkip] = []
    with rig.http:
        result = run_autovalidate(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=frozenset(), max_leads=50, max_per_class=10,
            on_unreachable=got.append,
        )
    assert result.skipped_rate_limited == 1
    assert result.rate_limit_waits == autohunt.AUTO_RATE_LIMIT_MAX_WAITS
    assert result.probed == 0 and result.by_family == {} and result.findings == []
    assert result.skipped_unreachable == 0 and got == [] and decided == []
    assert rig.memory.findings_path.read_bytes() == draft_ledger  # the draft is untouched
    assert len(rig.memory.endpoints()) == n_endpoints              # validate never seeds


def test_i562_non_rate_refusal_at_send_still_aborts_the_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clocks = _Clocks()
    leads = [_lead("xss", "host-a.test", "/oos", "q", conf="high"),
             _lead("xss", "host-b.test", "/y", "q")]
    rig = _rig(monkeypatch, leads, clocks=clocks)
    inner = rig.guard.check_url

    def check(url: str, category: object, *, mutating: bool = False) -> object:
        if urlsplit(url).path == "/oos":
            return Decision(allow=False, reason="OUT_OF_SCOPE", detail=f"no asset covers {url}")
        return inner(url, category, mutating=mutating)  # type: ignore[arg-type]

    monkeypatch.setattr(rig.guard, "check_url", check)
    with pytest.raises(ScopeViolation) as raised:
        _run(rig)
    assert raised.value.decision.reason == "OUT_OF_SCOPE"  # never waited, never skipped
    assert clocks.sleeps == [] and rig.http.rate_limit_waits == 0
    assert rig.seen == []  # nothing sent; the pass stopped before host-b
    assert _autos(rig.memory) == []


def test_i562_validate_non_rate_refusal_at_send_still_aborts_the_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clocks = _Clocks()
    rig = _rig(monkeypatch, [_lead("ssti", "host-a.test", "/page", "name", conf="high")],
               clocks=clocks, page=_ssti_page)
    hunt = _run(rig)
    assert hunt.probed == 1 and len(hunt.findings) == 1 and hunt.rate_limit_waits == 0
    assert clocks.sleeps == []
    draft_ledger = rig.memory.findings_path.read_bytes()
    waits_before = rig.http.rate_limit_waits
    inner = rig.guard.check_url

    def check(url: str, category: object, *, mutating: bool = False) -> object:
        if urlsplit(url).path == "/page":
            return Decision(allow=False, reason="OUT_OF_SCOPE", detail=f"no asset covers {url}")
        return inner(url, category, mutating=mutating)  # type: ignore[arg-type]

    monkeypatch.setattr(rig.guard, "check_url", check)
    with pytest.raises(ScopeViolation) as raised, rig.http:
        run_autovalidate(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=frozenset(), max_leads=50, max_per_class=10,
        )
    assert raised.value.decision.reason == "OUT_OF_SCOPE"  # never waited, never skipped
    assert clocks.sleeps == [] and rig.http.rate_limit_waits == waits_before
    assert rig.memory.findings_path.read_bytes() == draft_ledger  # the draft is untouched


def test_i563_kill_switch_during_a_wait_aborts_the_pass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    clocks = _Clocks()
    leads = [_lead("xss", "host-a.test", "/slow", "q", conf="high"),
             _lead("xss", "host-b.test", "/y", "q")]
    rig = _rig(monkeypatch, leads, clocks=clocks)
    _contend(monkeypatch, rig, "/slow")
    kill = tmp_path / "KILL"
    rig.guard.halts = HaltSource(kill=KillSwitch((kill,)))
    clocks.on_sleep = kill.touch  # the kill flag appears WHILE the client waits
    with pytest.raises(Halt) as raised:
        _run(rig)
    assert raised.value.kind == "KILL_SWITCH"  # never caught by the pass
    assert clocks.sleeps == [rig.guard.limiter.window_s]  # halted at the first re-check
    assert rig.seen == [] and _autos(rig.memory) == []


def test_i568_advisory_and_off_map_never_probed_even_under_contention(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    leads = [
        _lead("business-logic", "host-a.test", "/cart", "price"),
        {**_lead("jwt", "host-a.test", "/api/session", None), "signal": "jwt-authpath"},
        {**_lead("csrf", "host-a.test", "/account/update", None), "signal": "csrf-statepath"},
        _lead("idor", "host-a.test", "/basket/1", "id"),
        _lead("ssrf", "host-a.test", "/fetch", "url"),
    ]
    clocks = _Clocks()
    rig = _rig(monkeypatch, leads, rps=5.0, clocks=clocks)
    _preload(rig, clocks)  # contention present: still nothing is sent, waited or skipped
    result = _run(rig)
    assert result.probed == 0 and result.by_family == {}
    assert result.skipped_non_pilotable == len(leads)
    assert result.skipped_rate_limited == 0 and result.rate_limit_waits == 0
    assert clocks.sleeps == [] and rig.seen == rig.checks == rig.covers == []
    assert _autos(rig.memory) == []


# --- S11-B-PARAM-METHOD (I570-I582): the auto request is built for the target param's `in` ----


def _ep(ep_id: str, params: list[dict[str, Any]], *, host: str = "host-a.test") -> Endpoint:
    """An in-memory ledger endpoint carrying ``params`` (with their ``in``) for resolution."""
    return Endpoint(
        id=ep_id, ts="", method="GET", url=f"https://{host}/x", host=host, path="/x",
        params=params, source="recon",
    )


def _by(*eps: Endpoint) -> dict[str, Endpoint]:
    return {e.id: e for e in eps}


def _mem_ep(
    memory: Memory, ep_id: str, url: str, params: list[dict[str, Any]], *, source: str = "recon"
) -> None:
    """Seed a resolution endpoint in the ledger (explicit id, params with ``in``)."""
    parts = httpx.URL(url)
    memory.add_endpoint(Endpoint(
        id=ep_id, ts="", method="GET", url=url, host=parts.host, path=parts.path or "/",
        params=params, source=source,
    ))


def test_i570_endpoint_ids_populated_set_and_order_unchanged() -> None:
    leads = [
        {**_lead("xss", "host-a.test", "/x", "q"), "endpoint_ids": ["ep2", "ep1"]},
        {**_lead("ssti", "host-a.test", "/s", "n"), "endpoint_ids": "nope"},     # non-list
        {**_lead("cmdi", "host-a.test", "/c", "p"), "endpoint_ids": ["ep1", 7]}, # non-str elem
        {**_lead("sqli", "host-a.test", "/q", "id"), "endpoint_ids": ["", "ep9"]},  # empty elem
        _lead("open-redirect", "host-a.test", "/r", "next"),                     # absent (=> [])
    ]
    el = eligible_leads(leads, configured_families=frozenset())
    by_param = {ld.param: ld.endpoint_ids for ld in el}
    assert by_param["q"] == ("ep2", "ep1")   # order PRESERVED (writer already sorted)
    assert by_param["n"] == ()               # non-list => ()
    assert by_param["p"] == ()               # a non-str element => ()
    assert by_param["id"] == ()              # an empty-string element => ()
    assert by_param["next"] == ()            # absent => ()
    # the eligible set / drops / sort order are IDENTICAL to a run with endpoint_ids stripped.
    stripped = [{k: v for k, v in ld.items() if k != "endpoint_ids"} for ld in leads]
    base = eligible_leads(stripped, configured_families=frozenset())
    assert [(ld.host, ld.path, ld.param, ld.family) for ld in el] == \
           [(ld.host, ld.path, ld.param, ld.family) for ld in base]


def test_i571_resolve_in_priority_is_deterministic() -> None:
    # query ANYWHERE wins (even against a body hit elsewhere).
    assert resolve_request(
        "xss", "q", ("ep1", "ep2"),
        _by(_ep("ep1", [{"name": "q", "in": "body"}]), _ep("ep2", [{"name": "q", "in": "query"}])),
    )[0] == "query"
    # only form present => FORM; only body present => BODY.
    assert resolve_request(
        "xss", "q", ("ep1", "ep2"),
        _by(_ep("ep1", [{"name": "q", "in": "form"}]), _ep("ep2", [{"name": "q", "in": "body"}])),
    )[0] == "form"
    assert resolve_request(
        "xss", "q", ("ep1",), _by(_ep("ep1", [{"name": "q", "in": "body"}])),
    )[0] == "body"
    # not found anywhere / endpoint absent from the map => QUERY.
    by_body = _by(_ep("ep1", [{"name": "q", "in": "body"}]))
    assert resolve_request("xss", "zzz", ("ep1",), by_body)[0] == "query"
    assert resolve_request("xss", "q", ("missing",), by_body)[0] == "query"
    # path / unknown `in` => QUERY (I581, fail-to-GET).
    assert resolve_request(
        "xss", "q", ("ep1",), _by(_ep("ep1", [{"name": "q", "in": "path"}])),
    )[0] == "query"
    assert resolve_request(
        "xss", "q", ("ep1",), _by(_ep("ep1", [{"name": "q", "in": "whatever"}])),
    )[0] == "query"
    # the `in` comes from the FULL ep.params — a lead carrying no endpoint_ids => QUERY.
    assert resolve_request("xss", "q", (), {})[0] == "query"


def test_i572_siblings_from_first_sorted_endpoint_same_in() -> None:
    by = _by(
        _ep("ep2", [{"name": "q", "in": "form"}, {"name": "zz", "in": "form"}]),
        _ep("ep1", [
            {"name": "q", "in": "form"},     # target
            {"name": "s", "in": "form"},     # sibling (same in)
            {"name": "s", "in": "form"},     # duplicate name -> de-duped
            {"name": "b", "in": "body"},     # different in -> excluded
            {"name": "", "in": "form"},      # invalid name -> excluded
        ]),
    )
    # sorted(endpoint_ids) => ep1 first; its OTHER same-`in` params, in order, de-duped.
    resolved, siblings = resolve_request("cmdi", "q", ("ep2", "ep1"), by)
    assert resolved == "form"
    assert siblings == ("s",)


def test_i573_query_point_is_byte_identical_to_pre_s11b() -> None:
    by = _by(_ep("ep1", [{"name": "q", "in": "query"}, {"name": "s", "in": "query"}]))
    resolved, siblings = resolve_request("xss", "q", ("ep1",), by)
    assert resolved == "query" and siblings == ()  # query injects ZERO siblings
    point = synth_point("xss", path="/x", param="q", resolved_in=resolved, siblings=siblings)
    assert point == synth_point("xss", path="/x", param="q")  # identical to the default call
    assert point.method == "GET" and point.extra_params == {}  # type: ignore[union-attr]
    args = probe_args("xss", url="https://host-a.test/x", point=point, json_body=False)
    assert args == probe_args("xss", url="https://host-a.test/x", point=point)
    assert args["method"] == "GET" and args["extra_params"] == {} and "json_body" not in args


def test_i574_form_point_is_post_urlencoded_with_siblings() -> None:
    by = _by(_ep("ep1", [{"name": "q", "in": "form"}, {"name": "s", "in": "form"}]))
    resolved, siblings = resolve_request("cmdi", "q", ("ep1",), by)
    assert resolved == "form" and siblings == ("s",)
    point = synth_point("cmdi", path="/c", param="q", resolved_in=resolved, siblings=siblings)
    assert point.method == "POST"  # type: ignore[union-attr]
    assert point.extra_params == {"s": AUTO_SIBLING_VALUE} == {"s": "test"}  # type: ignore[union-attr]
    args = probe_args("cmdi", url="https://host-a.test/c", point=point, json_body=False)
    assert args["extra_params"] == {"s": "test"} and "json_body" not in args  # urlencoded, no flag


def test_i575_body_point_json_for_the_six_and_template_for_nosqli() -> None:
    by = _by(_ep("ep1", [{"name": "q", "in": "body"}, {"name": "s", "in": "body"}]))
    for family in ("ssti", "open_redirect", "xss", "cmdi", "sqli", "path_traversal"):
        resolved, siblings = resolve_request(family, "q", ("ep1",), by)  # type: ignore[arg-type]
        assert resolved == "body" and siblings == ("s",)
        point = synth_point(
            family, path="/t", param="q", resolved_in=resolved, siblings=siblings,  # type: ignore[arg-type]
        )
        assert point.method == "POST"  # type: ignore[union-attr]
        assert point.extra_params == {"s": "test"}  # type: ignore[union-attr]
        json_body = resolved == "body" and family != "nosqli"
        args = probe_args(family, url="https://host-a.test/t", point=point, json_body=json_body)  # type: ignore[arg-type]
        assert args["json_body"] is True  # the six emit application/json via this flag
    # nosqli `in:body` uses its EXISTING body-template path; no json_body flag.
    byn = _by(_ep("ep1", [{"name": "filter", "in": "body"}, {"name": "s", "in": "body"}]))
    resolved, siblings = resolve_request("nosqli", "filter", ("ep1",), byn)
    assert resolved == "body"
    point = synth_point(
        "nosqli", path="/n", param="filter", resolved_in=resolved, siblings=siblings,
    )
    assert point.method == "POST"  # type: ignore[union-attr]
    assert point.extra_params == {}  # type: ignore[union-attr]
    assert json.loads(point.body) == {"filter": "test", "s": "test"}  # type: ignore[union-attr]
    args = probe_args("nosqli", url="https://host-a.test/n", point=point, json_body=False)
    assert args["body"] == point.body and "json_body" not in args  # type: ignore[union-attr]


def test_i580_nosqli_form_degrades_to_query_get_bracket() -> None:
    by = _by(_ep("ep1", [{"name": "filter", "in": "form"}, {"name": "s", "in": "form"}]))
    resolved, siblings = resolve_request("nosqli", "filter", ("ep1",), by)
    assert resolved == "query" and siblings == ()  # no urlencoded body-operator mode (I580)
    point = synth_point(
        "nosqli", path="/n", param="filter", resolved_in=resolved, siblings=siblings,
    )
    assert point.method == "GET" and point.body is None  # type: ignore[union-attr]
    assert point.extra_params == {}  # type: ignore[union-attr]


def test_i578_seed_endpoint_records_resolved_in(tmp_path: Path) -> None:
    memory = Memory(tmp_path / "ledger")
    for resolved_in, method in (("query", "GET"), ("form", "POST"), ("body", "POST")):
        ep = seed_endpoint(
            memory, url="https://host-b.test/x", path="/x", param="q", method=method,
            resolved_in=resolved_in, family="xss",
        )
        assert ep.params == [{"name": "q", "in": resolved_in}]  # the RESOLVED `in`, not a guess
        assert ep.method == method and ep.source == "xss_autohunt" and ep.host == "host-b.test"
        assert ep.auth is False


def test_i573_query_lead_end_to_end_stays_get(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, str | None]] = []

    def page(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.headers.get("content-type")))
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    lead = {**_lead("xss", "host-a.test", "/x", "q"), "endpoint_ids": ["ep1"]}
    rig = _rig(monkeypatch, [lead], page=page)
    _mem_ep(rig.memory, "ep1", "https://host-a.test/x",
            [{"name": "q", "in": "query"}, {"name": "s", "in": "query"}])
    result = _run(rig)
    assert result.probed == 1
    assert sent and all(method == "GET" and ct is None for method, ct in sent)  # GET, no body
    autos = [ep for ep in rig.memory.endpoints() if ep.source == "xss_autohunt"]
    assert len(autos) == 1 and autos[0].method == "GET"
    assert autos[0].params == [{"name": "q", "in": "query"}]


def test_i574_form_lead_end_to_end_posts_urlencoded(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, str | None, bytes]] = []

    def page(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.headers.get("content-type"), request.content))
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    lead = {**_lead("xss", "host-a.test", "/x", "q"), "endpoint_ids": ["ep1"]}
    rig = _rig(monkeypatch, [lead], page=page)
    _mem_ep(rig.memory, "ep1", "https://host-a.test/x",
            [{"name": "q", "in": "form"}, {"name": "s", "in": "form"}])
    result = _run(rig)
    assert result.probed == 1
    assert sent
    for method, ct, body in sent:
        assert method == "POST" and ct == "application/x-www-form-urlencoded"
        assert b"s=test" in body  # the benign sibling placeholder travels as a co-field
    autos = [ep for ep in rig.memory.endpoints() if ep.source == "xss_autohunt"]
    assert autos[0].params == [{"name": "q", "in": "form"}] and autos[0].method == "POST"


def test_i575_body_lead_end_to_end_posts_json(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, str | None, bytes]] = []

    def page(request: httpx.Request) -> httpx.Response:
        sent.append((request.method, request.headers.get("content-type"), request.content))
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    lead = {**_lead("xss", "host-a.test", "/x", "q"), "endpoint_ids": ["ep1"]}
    rig = _rig(monkeypatch, [lead], page=page)
    _mem_ep(rig.memory, "ep1", "https://host-a.test/x",
            [{"name": "q", "in": "body"}, {"name": "s", "in": "body"}])
    result = _run(rig)
    assert result.probed == 1
    assert sent
    for method, ct, body in sent:
        assert method == "POST" and ct == "application/json"
        data = json.loads(body)
        assert data["s"] == "test" and "q" in data  # siblings + injected param as JSON fields
    autos = [ep for ep in rig.memory.endpoints() if ep.source == "xss_autohunt"]
    assert autos[0].params == [{"name": "q", "in": "body"}] and autos[0].method == "POST"
