"""BH61 (PLAN §BH61, I846–I850): the auto-hunt JSON-body variant.

For a POST endpoint judged "JSON API" by a GENERAL, endpoint-only heuristic
(``is_json_api_endpoint``), the deterministic auto pass probes ONE ADDITIONAL ``in:body``
(JSON) variant of each candidate param — WITHOUT removing the query/form variant — so the
body-aware probes (NoSQLi first) fire without a pre-tag. The variant is additive and bounded
(+1 probe max per lead, counted in the caps, re-checked before send), benign (reuses
``synth_point(resolved_in="body")`` + ``probe_args(json_body=…)`` — no new probe or payload),
general (no param name/value inspection, no box-tuning), and never over-probes a non-JSON lead.
Dedup garde-fou: the BH25 instance key gains a LOCATION component so a form (POST urlencoded)
and a body (POST JSON) probe of the SAME param no longer collide.

The anti-FP mutants each test names make this file rouge: always-True heuristic
(``test_i848_*``), removed ``auto:`` fallback / removed ``_autohunt`` gate (``test_i849_*``),
primary replaced / caps not re-checked (``test_i847_*``), validate re-resolving a body draft
(``test_i850_*``).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from bughunter import config
from bughunter.memory import Endpoint, Memory
from bughunter.memory.ledger import dedup_key_of
from bughunter.memory.replay import InjectedParam, ReplayProof
from bughunter.orchestrator import autohunt
from bughunter.orchestrator.autohunt import (
    is_json_api_endpoint,
    run_autohunt,
    run_autovalidate,
)
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope import parse_scope
from bughunter.tools.base import RunCtx, SessionStore
from bughunter.tools.http import HttpClient

TARGET = "http://host-a.test"
HOST = "host-a.test"
ASSETS = ["host-a.test", "host-b.test"]


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


# === I846: is_json_api_endpoint is pure, total and endpoint-only ==============================

def _ep(
    ep_id: str, path: str, *, content_type: str = "",
    params: list[dict[str, Any]] | None = None, source: str = "httpx",
) -> Endpoint:
    return Endpoint(
        id=ep_id, ts="", method="GET", url=f"http://{HOST}{path}", host=HOST, path=path,
        params=params or [], source=source, content_type=content_type,
    )


def test_i846_signal_a_request_path_under_api() -> None:
    # (a) the REQUEST path alone suffices, even with no referenced endpoint at all.
    assert is_json_api_endpoint("/api", (), {}) is True
    assert is_json_api_endpoint("/api/auth/login", (), {}) is True
    assert is_json_api_endpoint("/API/Auth", (), {}) is True  # case-insensitive
    # conservative prefix: "api" anywhere else is NOT a signal.
    assert is_json_api_endpoint("/search", (), {}) is False
    assert is_json_api_endpoint("/apidocs", (), {}) is False
    assert is_json_api_endpoint("/v1/api/x", (), {}) is False
    assert is_json_api_endpoint("/", (), {}) is False


def test_i846_signal_b_observed_json_content_type() -> None:
    by_id = {
        "e1": _ep("e1", "/login", content_type="application/json"),
        "e2": _ep("e2", "/login", content_type="application/json; charset=utf-8"),
        "e3": _ep("e3", "/login", content_type="APPLICATION/JSON"),
        "e4": _ep("e4", "/login", content_type="text/html; charset=utf-8"),
    }
    assert is_json_api_endpoint("/login", ("e1",), by_id) is True
    assert is_json_api_endpoint("/login", ("e2",), by_id) is True  # media type before ';'
    assert is_json_api_endpoint("/login", ("e3",), by_id) is True  # case ignored
    assert is_json_api_endpoint("/login", ("e4",), by_id) is False  # html serves, not json


def test_i846_signal_c_referenced_endpoint_under_api() -> None:
    # (c) a form action="/api/…" is recorded as an endpoint whose OWN path is under /api/.
    by_id = {"form": _ep("form", "/api/do-login", content_type="text/html")}
    assert is_json_api_endpoint("/login", ("form",), by_id) is True
    # a referenced endpoint NOT under /api/ and NOT json => no signal.
    by_id2 = {"plain": _ep("plain", "/submit", content_type="text/html")}
    assert is_json_api_endpoint("/login", ("plain",), by_id2) is False


def test_i846_negatives_empty_and_missing_refs() -> None:
    assert is_json_api_endpoint("/login", (), {}) is False  # nothing to go on
    # endpoint_ids referencing ids absent from by_id are simply skipped (no crash).
    assert is_json_api_endpoint("/login", ("ghost",), {}) is False
    assert is_json_api_endpoint("/login", ("ghost",), {"other": _ep("other", "/x")}) is False


def test_i846_never_inspects_param_names_or_values() -> None:
    # MUTANT GUARD (garde-fou 3, no box-tuning): an endpoint carrying params named exactly
    # login/username/password, with a NON-api path and a NON-json content type, must STILL be
    # False. Any code that peeked at param names/values would flip this to True.
    tempting = _ep(
        "e", "/signin", content_type="text/html",
        params=[{"name": "login", "in": "form"}, {"name": "username", "in": "form"},
                {"name": "password", "in": "form"}],
    )
    assert is_json_api_endpoint("/signin", ("e",), {"e": tempting}) is False


# === integration harness (mirrors tests/test_autohunt.py _rig/_run) ===========================

class _Rig:
    def __init__(self, guard: ScopeGuard, http: HttpClient, memory: Memory,
                 methods: list[str]) -> None:
        self.guard, self.http, self.memory, self.methods = guard, http, memory, methods


def _rig(
    monkeypatch: pytest.MonkeyPatch, leads: list[dict[str, object]],
    *, page: Callable[[httpx.Request], httpx.Response] | None = None,
    recon: list[Endpoint] | None = None,
) -> _Rig:
    scope_assets = parse_scope(json.dumps({"assets": ASSETS, "exclusions": []})).assets
    tdir = config.target_dir(TARGET)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "leads.json").write_text(
        json.dumps({"schema": "bughunter/leads@1", "leads": leads}), encoding="utf-8")
    guard = ScopeGuard(
        scope_assets,
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000.0),
    )
    methods: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if page is not None:
            return page(request)
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"content-type": "text/html"})

    http = HttpClient(guard, client=httpx.Client(
        transport=httpx.MockTransport(handle), follow_redirects=False))
    memory = Memory(tdir)
    for ep in recon or []:
        memory.add_endpoint(ep)
    return _Rig(guard, http, memory, methods)


def _scope() -> object:
    return parse_scope(json.dumps({"assets": ASSETS, "exclusions": []}))


def _ctx() -> RunCtx:
    return RunCtx(target=TARGET, raw_dir=config.raw_dir(TARGET), tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _lead(vuln_class: str, path: str, param: str | None,
          endpoint_ids: list[str] | None = None) -> dict[str, object]:
    return {
        "target": {"host": HOST, "path": path, "param": param},
        "vuln_class": vuln_class, "signal": "sig", "source": "endpoints.jsonl",
        "confidence": "high", "endpoint_ids": endpoint_ids or [],
    }


def _hunt(rig: _Rig, *, max_leads: int = 50, max_per_class: int = 10) -> autohunt.AutoResult:
    with rig.http:
        return run_autohunt(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=frozenset(),
            max_leads=max_leads, max_per_class=max_per_class,
        )


def _validate(rig: _Rig) -> autohunt.AutoResult:
    with rig.http:
        return run_autovalidate(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=frozenset(),
            max_leads=50, max_per_class=10,
        )


def _autos(memory: Memory) -> list[Endpoint]:
    return [ep for ep in memory.endpoints() if ep.source.endswith("_autohunt")]


# === I847: additive and bounded ==============================================================

def test_i847_json_api_lead_probes_primary_plus_one_body_variant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = _rig(monkeypatch, [_lead("ssti", "/api/x", "name")])
    result = _hunt(rig)
    # +1: the query primary AND the body variant both ran (probed and by_family bumped twice).
    assert result.probed == 2
    assert result.by_family == {"ssti": 2}
    autos = _autos(rig.memory)
    assert len(autos) == 2  # a 2nd endpoint seeded for the body variant
    by_in = sorted((e.method, e.params[0]["in"]) for e in autos)
    assert by_in == [("GET", "query"), ("POST", "body")]  # primary query, variant body
    # the body variant was a POST (JSON) request on top of the query GET primary.
    assert "POST" in rig.methods and "GET" in rig.methods


def test_i847_cap_per_class_is_rechecked_and_cuts_the_body_variant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # MUTANT GUARD: after the primary bumped by_family to 1, max_per_class=1 is already reached,
    # so the body variant must NOT be sent (the re-check cuts it). Omitting the re-check => 2.
    rig = _rig(monkeypatch, [_lead("ssti", "/api/x", "name")])
    result = _hunt(rig, max_per_class=1)
    assert result.probed == 1
    assert result.by_family == {"ssti": 1}
    assert len(_autos(rig.memory)) == 1  # only the primary endpoint


def test_i847_cap_max_leads_is_rechecked_and_cuts_the_body_variant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = _rig(monkeypatch, [_lead("ssti", "/api/x", "name")])
    result = _hunt(rig, max_leads=1)
    assert result.probed == 1
    assert len(_autos(rig.memory)) == 1


def test_i847_nosqli_body_variant_uses_operator_body_not_json_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # nosqli's body variant is the operator template in the body, json_body=False (unlike the
    # 6 json_body=True families) — benign reuse of the EXISTING operator_differential body mode.
    rig = _rig(monkeypatch, [_lead("nosqli", "/api/login", "q")])
    result = _hunt(rig)
    assert result.probed == 2 and result.by_family == {"nosqli": 2}
    autos = _autos(rig.memory)
    assert sorted((e.method, e.params[0]["in"]) for e in autos) == [
        ("GET", "query"), ("POST", "body")]


# === I848: no over-probing of a non-JSON lead; query/form synthesis unchanged ================

def test_i848_non_json_get_lead_probes_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # MUTANT GUARD: a plain GET /search lead has no JSON signal => EXACTLY one probe, no body
    # variant. An always-True heuristic would make this 2.
    rig = _rig(monkeypatch, [_lead("ssti", "/search", "q")])
    result = _hunt(rig)
    assert result.probed == 1
    assert result.by_family == {"ssti": 1}
    (auto,) = _autos(rig.memory)
    assert auto.method == "GET" and auto.params[0]["in"] == "query"


def test_i848_pure_urlencoded_form_lead_without_json_hint_probes_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A form-urlencoded /login (param discovered in:form), NO /api path, NO json content type:
    # the form (POST urlencoded) synthesis is byte-identical to 1dbd9d8 and NO body variant.
    form_ep = _ep("f1", "/login", content_type="text/html",
                  params=[{"name": "q", "in": "form"}, {"name": "Submit", "in": "form"}])
    rig = _rig(monkeypatch, [_lead("ssti", "/login", "q", endpoint_ids=["f1"])],
               recon=[form_ep])
    result = _hunt(rig)
    assert result.probed == 1
    (auto,) = _autos(rig.memory)
    assert auto.method == "POST" and auto.params[0]["in"] == "form"
    # the single probe was a urlencoded POST (no JSON body variant appended).
    assert rig.methods and all(m == "POST" for m in rig.methods)


# === I849: the BH25 instance key carries a LOCATION (form vs body no longer collide) =========

def _rec(source: str, params: list[dict[str, Any]], *, method: str = "POST",
         path: str = "/api/login") -> dict[str, Any]:
    return {"id": "ep", "endpoint_id": "ep", "method": method,
            "url": f"http://{HOST}{path}", "path": path, "params": params, "source": source}


def _inst(ep_record: dict[str, Any], *, title: str = "NoSQL injection on /api/login [q]",
          replay: ReplayProof | None = None) -> tuple[str, ...] | None:
    hyps = {"hy": {"id": "hy", "endpoint_id": "ep"}}
    eps = {"ep": ep_record}
    return Memory._instance_of("hy", title, replay, hyps, eps)


_FORM = [{"name": "q", "in": "form"}]
_BODY = [{"name": "q", "in": "body"}]


def test_i849_auto_form_and_auto_body_are_distinct_instances() -> None:
    # MUTANT GUARD (remove the auto: fallback): a POST probe form and a POST probe body of the
    # SAME param on the SAME path would both key to (path, POST, q, "") and COLLIDE. With the
    # fallback they are auto:form vs auto:body => DISTINCT => both findings survive.
    form = _inst(_rec("nosqli_autohunt", _FORM))
    body = _inst(_rec("nosqli_autohunt", _BODY))
    assert form == ("/api/login", "POST", "q", "auto:form")
    assert body == ("/api/login", "POST", "q", "auto:body")
    assert form != body


def test_i849_two_body_probes_of_the_same_param_still_merge() -> None:
    # Idempotence preserved: two body probes of the same param share auto:body => ONE instance.
    assert _inst(_rec("nosqli_autohunt", _BODY)) == _inst(_rec("nosqli_autohunt", _BODY))


def test_i849_non_auto_source_never_gets_the_auto_prefix() -> None:
    # MUTANT GUARD (drop the `_autohunt` gate): a NON-auto (model/recon) POST endpoint with an
    # empty proven_location keeps location "" — the auto: fallback must NOT touch a model key.
    assert _inst(_rec("httpx", _FORM)) == ("/api/login", "POST", "q", "")
    assert _inst(_rec("emit_finding", _FORM, path="/x")) == ("/x", "POST", "q", "")


def test_i849_model_proven_location_short_circuits_the_fallback() -> None:
    # A model finding has a non-empty proven_location, so the auto: fallback is never consulted
    # (key unchanged vs 1dbd9d8), even on an auto-seeded endpoint.
    replay = ReplayProof(
        kind="marker_raw_reflection",
        param=InjectedParam("q", "form", "mark"),
    )
    assert _inst(_rec("nosqli_autohunt", _BODY), replay=replay) == (
        "/api/login", "POST", "q", "form")


def test_i849_get_short_circuits_to_empty_location() -> None:
    # A query GET probe and a body POST probe already differ by METHOD; GET keeps "".
    assert _inst(_rec("nosqli_autohunt", [{"name": "q", "in": "query"}], method="GET")) == (
        "/api/login", "GET", "q", "")


def test_i849_param_absent_from_endpoint_params_yields_empty_location() -> None:
    # hyp. 1069: proven_location empty + auto source but the named param is NOT in ep.params
    # => loc "" => location "" (never a spurious auto: without an `in`).
    assert _inst(_rec("nosqli_autohunt", [{"name": "other", "in": "body"}])) == (
        "/api/login", "POST", "q", "")


def test_i849_form_and_body_probe_findings_both_survive_in_the_ledger(
    tmp_path: Path,
) -> None:
    # End-to-end dedup proof: emit a form probe finding and a body probe finding for the SAME
    # param (same origin, same BH24 dedup_key) and show BOTH survive (no overwrite, no
    # double-count), whereas two body probes fold to one.
    from bughunter.memory import Evidence, Finding, Hypothesis

    memory = Memory(tmp_path / "led")
    origin = "https://host-a.test"
    key = dedup_key_of("nosqli", "/api/login", "q", "")
    title = "NoSQL injection on /api/login [q]"

    def _emit(fid: str, ep_id: str, param_in: str) -> Finding:
        memory.add_endpoint(Endpoint(
            id=ep_id, ts="", method="POST", url=f"http://{HOST}/api/login", host=HOST,
            path="/api/login", params=[{"name": "q", "in": param_in}],
            source="nosqli_autohunt"))
        memory.add_hypothesis(Hypothesis(
            id=f"hy_{fid}", ts="", endpoint_id=ep_id, family="nosqli"))
        return memory.add_finding(Finding(
            id=fid, ts="", hypothesis_id=f"hy_{fid}", title=title, severity="MEDIUM",
            cwe=["CWE-943"], wstg=["WSTG-INPV-05"], repro_steps=[f"replay {fid}"],
            evidence=Evidence(f"raw/req_{fid}", f"raw/{fid}", diff="", captured=True),
            validator=None, status="draft", origin=origin, dedup_key=key))

    _emit("fd_form", "ep_form", "form")
    _emit("fd_body", "ep_body", "body")
    ids = {r.id for r in memory.findings()}
    assert ids == {"fd_form", "fd_body"}  # BOTH survive — no collision

    # a SECOND body probe of the same param folds onto the body record (idempotent).
    _emit("fd_body2", "ep_body2", "body")
    folded = {r.id: r for r in memory.findings()}
    assert set(folded) == {"fd_form", "fd_body"}  # still two ids; the 2nd body folded in


# === I850: validate symmetry (a body draft is re-tested in body) =============================

def _ssti_body_only(request: httpx.Request) -> httpx.Response:
    # Evaluates the SSTI arithmetic ONLY on a POST (JSON body) injection; a GET (query)
    # injection reflects raw (never the product). So a finding exists ONLY in body mode.
    if request.method == "POST":
        rendered = "9801547" if "1337*7331" in request.content.decode("utf-8") else "x"
    else:
        rendered = request.url.params.get("name", "")
    return httpx.Response(200, text=f"<html><body><p>{rendered}</p></body></html>",
                          headers={"content-type": "text/html"})


def test_i850_body_draft_is_re_tested_in_body_and_confirmed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # MUTANT GUARD: if validate re-resolved the body draft through resolve_request it would
    # send a GET (query), the server would not evaluate, and the draft would be RETRACTED. The
    # BH61 symmetry reads the location off the auto-seeded endpoint => POST body => CONFIRMED.
    rig = _rig(monkeypatch, [_lead("ssti", "/api/page", "name")], page=_ssti_body_only)
    hunt = _hunt(rig)
    # the query primary found nothing (raw reflect); the body variant produced the sole draft.
    assert hunt.probed == 2
    drafts = [r for r in rig.memory.findings() if r.status == "draft"]
    assert len(drafts) == 1
    draft_id = drafts[0].id
    body_ep = next(e for e in _autos(rig.memory) if e.params[0]["in"] == "body")
    assert draft_id and body_ep

    rig.methods.clear()
    result = _validate(rig)
    assert result.probed == 1
    folded = {r.id: r for r in rig.memory.findings()}
    v = folded[draft_id]
    assert v.status == "validated"  # re-tested in body, confirmed on the SAME id (idempotent)
    assert v.validator is not None and v.validator.verdict == "CONFIRMED"
    assert "POST" in rig.methods  # the re-test was a body POST, not a query GET


def test_i850_query_draft_is_re_tested_byte_identically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Retrocompat: a NON-body draft takes resolve_request unchanged. A plain /search GET lead
    # never reaches the body branch in validate (the auto endpoint is in:query).
    def ssti_query(request: httpx.Request) -> httpx.Response:
        name = request.url.params.get("name", "")
        rendered = "9801547" if "1337*7331" in name else name
        return httpx.Response(200, text=f"<p>{rendered}</p>",
                              headers={"content-type": "text/html"})

    rig = _rig(monkeypatch, [_lead("ssti", "/search", "name")], page=ssti_query)
    hunt = _hunt(rig)
    assert hunt.probed == 1  # non-JSON: no body variant
    drafts = [r for r in rig.memory.findings() if r.status == "draft"]
    assert len(drafts) == 1
    rig.methods.clear()
    result = _validate(rig)
    assert result.probed == 1
    assert all(m == "GET" for m in rig.methods)  # re-tested as a query GET, byte-identical
    folded = {r.id: r for r in rig.memory.findings()}
    assert folded[drafts[0].id].status == "validated"
