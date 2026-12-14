"""Unit tests for the deterministic, ZERO-model auto-hunt runner (PLAN §S10-C3, I300-I307).

``run_autohunt`` is driven DIRECTLY (not through the CLI) over an in-memory ``leads.json`` with
a real :class:`ScopeGuard` (fast rate limit) and an ``httpx.MockTransport`` — the same live-infra
seams the ``test_cli_<family>`` suites stub. The probes run for real; only the network transport
and the clock-paced rate limit are faked. No model is ever constructed (I300).
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import httpx
import pytest

from bughunter import config
from bughunter.memory import Memory
from bughunter.orchestrator import autohunt
from bughunter.orchestrator.autohunt import (
    AUTO_KNOWN_FILE,
    probe_args,
    run_autohunt,
    synth_point,
)
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope import parse_scope
from bughunter.tools.base import RunCtx, SessionStore
from bughunter.tools.http import HttpClient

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


class _Rig:
    def __init__(self, guard: ScopeGuard, http: HttpClient, memory: Memory, seen: list[str],
                 checks: list[tuple[str, bool]], covers: list[str]) -> None:
        self.guard, self.http, self.memory, self.seen, self.checks, self.covers = (
            guard, http, memory, seen, checks, covers
        )


def _rig(
    monkeypatch: pytest.MonkeyPatch, leads: list[dict[str, object]], *, rps: float = 1000.0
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
    )
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(handle),
                                                 follow_redirects=False))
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
         max_per_class: int = 10) -> autohunt.AutoResult:
    with rig.http:
        return run_autohunt(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=configured,  # type: ignore[arg-type]
            max_leads=max_leads, max_per_class=max_per_class,
        )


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
