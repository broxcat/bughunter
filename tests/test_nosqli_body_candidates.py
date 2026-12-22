"""BH63 (PLAN §BH63, I866-I873): a SINGLE « body candidate params » set, consumed by the GROUP.

BH62 counted/wrapped the NoSQLi GROUP variant on the params declared ``in:body`` ONLY, so a
JSON-API POST endpoint whose params were discovered in ``query``/``form`` NEVER fired the group.
BH63 adds one pure, total accessor ``body_candidate_params`` — THE single definition of « body
candidate params »: for a JSON-API endpoint (the existing ``is_json_api_endpoint``) it returns
EVERY OTHER discovered param, ANY declared location (query/form/body), deduped by name, in a
deterministic order (``sorted(endpoint_ids)`` then ``ep.params``). The GROUP path (both the hunt
synth and the validate re-test) switches its eligibility AND members onto this accessor, so the
group now fires on query/form-declared params too. BH61's mono body variant is UNCHANGED (keeps
``_resolve_siblings(…, "body", …)``) — byte-identical per the frozen ruling §BH63.3(3)/I868.

Anti-FP mutants each test names make this file rouge:
- omit the ``is_json_api_endpoint`` auto-gate => a non-API endpoint promotes candidates
  (``test_i866_*``, ``test_i871_*``);
- read a param NAME/VALUE to decide the set => box-tuning (``test_i871_*``);
- count/member the group via ``_resolve_siblings(…, "body", …)`` => a query/form endpoint sees
  n=1 => NO group => the multi-field bypass is missed (``test_i867_*``);
- an always-True threshold / caps not re-checked (``test_i869_*``);
- feed the candidate set to the MONO body path => its co-fields/bytes change (``test_i868_*``);
- derive a body-group DRAFT via ``_resolve_siblings`` => divergent members => retracted
  (``test_i872_*``);
- seed the group in ``body`` => collision with the BH61 body finding (``test_i873_*``).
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
from bughunter.memory.replay import ReplayProof
from bughunter.orchestrator import autohunt
from bughunter.orchestrator.autohunt import (
    NOSQLI_GROUP_MAX_PARAMS,
    NOSQLI_GROUP_MIN_PARAMS,
    _resolve_siblings,
    body_candidate_params,
    run_autohunt,
    run_autovalidate,
)
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope import parse_scope
from bughunter.tools.base import RunCtx, SessionStore
from bughunter.tools.http import HttpClient

# --- fixtures mirror tests/test_nosqli_group.py ----------------------------------------------

TARGET = "http://host-a.test"
HOST = "host-a.test"
ASSETS = ["host-a.test"]
_ROWS = b'[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5}]'  # a WIDE result set
_EMPTY = b"[]"


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def _ep(
    ep_id: str, path: str, params: list[dict[str, Any]], *, method: str = "POST",
    content_type: str = "",
) -> Endpoint:
    return Endpoint(
        id=ep_id, ts="", method=method, url=f"http://{HOST}{path}", host=HOST, path=path,
        params=params, source="httpx", content_type=content_type,
    )


def _by_id(*eps: Endpoint) -> dict[str, Endpoint]:
    return {ep.id: ep for ep in eps}


def _op(value: object) -> str | None:
    if isinstance(value, dict):
        if "$ne" in value:
            return "ne"
        if "$eq" in value:
            return "eq"
    return None


class _Rig:
    def __init__(self, guard: ScopeGuard, http: HttpClient, memory: Memory) -> None:
        self.guard, self.http, self.memory = guard, http, memory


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

    def handle(request: httpx.Request) -> httpx.Response:
        if page is not None:
            return page(request)
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})

    http = HttpClient(guard, client=httpx.Client(
        transport=httpx.MockTransport(handle), follow_redirects=False))
    memory = Memory(tdir)
    for ep in recon or []:
        memory.add_endpoint(ep)
    return _Rig(guard, http, memory)


def _scope() -> object:
    return parse_scope(json.dumps({"assets": ASSETS, "exclusions": []}))


def _ctx() -> RunCtx:
    return RunCtx(target=TARGET, raw_dir=config.raw_dir(TARGET), tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _lead(path: str, param: str | None,
          endpoint_ids: list[str] | None = None) -> dict[str, object]:
    return {
        "target": {"host": HOST, "path": path, "param": param},
        "vuln_class": "nosqli", "signal": "sig", "source": "endpoints.jsonl",
        "confidence": "high", "endpoint_ids": endpoint_ids or [],
    }


def _hunt(rig: _Rig, *, max_leads: int = 50, max_per_class: int = 10) -> autohunt.AutoResult:
    with rig.http:
        return run_autohunt(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=frozenset(), max_leads=max_leads, max_per_class=max_per_class,
        )


def _validate(rig: _Rig) -> autohunt.AutoResult:
    with rig.http:
        return run_autovalidate(
            target=TARGET, scope=_scope(), memory=rig.memory, http=rig.http,  # type: ignore[arg-type]
            guard=rig.guard, sessions=SessionStore(), ctx=_ctx(),
            configured_families=frozenset(), max_leads=50, max_per_class=10,
        )


def _autos(memory: Memory) -> list[Endpoint]:
    return [ep for ep in memory.endpoints() if ep.source.endswith("_autohunt")]


def _group_page(request: httpx.Request) -> httpx.Response:
    # Login that widens ONLY when BOTH username AND password carry $ne (multi-field bypass);
    # any non-JSON-body request returns a constant page => no mono/query differential.
    if request.method == "POST" and request.headers.get("content-type") == "application/json":
        data = json.loads(request.content.decode())
        if all(_op(data.get(m)) == "ne" for m in ("username", "password")):
            return httpx.Response(200, content=_ROWS, headers={"content-type": "application/json"})
        return httpx.Response(200, content=_EMPTY, headers={"content-type": "application/json"})
    return httpx.Response(200, text="ok", headers={"content-type": "text/html"})


# === I866: the accessor — pure, total, ordered, deduped, structural ==========================

def test_i866_returns_every_other_param_any_location_on_a_json_api() -> None:
    # username(query) + password(form) + token(body) on /api => ALL three are candidates;
    # the representative (username) is EXCLUDED. ``_resolve_siblings(…, "body", …)`` would
    # return only ``token`` (the single body-declared sibling) — the whole point of BH63.
    ep = _ep("e1", "/api/login", [
        {"name": "username", "in": "query"},
        {"name": "password", "in": "form"},
        {"name": "token", "in": "body"},
    ])
    by_id = _by_id(ep)
    assert body_candidate_params("/api/login", "username", ("e1",), by_id) == ("password", "token")
    # contrast: the mono (BH61) accessor needs ``username`` declared in:body (it is query here),
    # so it finds no body-group anchor at all => () — the very gap BH63 closes.
    assert _resolve_siblings("username", "body", ("e1",), by_id) == ()


def test_i866_non_json_api_endpoint_returns_empty() -> None:
    # auto-gate: a non-/api, non-JSON endpoint promotes NO candidate (anti over-probing).
    ep = _ep("e1", "/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}])
    assert body_candidate_params("/login", "username", ("e1",), _by_id(ep)) == ()


def test_i866_json_content_type_endpoint_is_json_api() -> None:
    # (b) branch of is_json_api_endpoint: an observed application/json response => JSON-API,
    # even off /api => candidates ARE promoted.
    ep = _ep("e1", "/login", [
        {"name": "u", "in": "query"}, {"name": "p", "in": "form"}],
        content_type="application/json; charset=utf-8")
    assert body_candidate_params("/login", "u", ("e1",), _by_id(ep)) == ("p",)


def test_i866_no_other_param_returns_empty() -> None:
    ep = _ep("e1", "/api/x", [{"name": "only", "in": "query"}])
    assert body_candidate_params("/api/x", "only", ("e1",), _by_id(ep)) == ()


def test_i866_deterministic_order_sorted_ids_then_params_first_wins() -> None:
    # endpoints visited in SORTED id order (not insertion), each in ep.params order, first
    # occurrence of a name wins, deduped globally.
    e_b = _ep("b", "/api/x", [{"name": "p2", "in": "query"}, {"name": "p3", "in": "form"}])
    e_a = _ep("a", "/api/x", [{"name": "p1", "in": "query"}, {"name": "p2", "in": "body"}])
    by_id = _by_id(e_b, e_a)
    # sorted ids => a then b: a gives p1, p2; b's p2 is a dup, b adds p3.
    assert body_candidate_params("/api/x", "k", ("b", "a"), by_id) == ("p1", "p2", "p3")
    # order of endpoint_ids in the call does not matter (sorted internally)
    assert body_candidate_params("/api/x", "k", ("a", "b"), by_id) == ("p1", "p2", "p3")


def test_i866_representative_param_excluded_even_if_declared() -> None:
    ep = _ep("e1", "/api/x", [
        {"name": "k", "in": "query"}, {"name": "k", "in": "body"}, {"name": "o", "in": "form"}])
    # k appears twice but is the representative => never in the tuple; o once.
    assert body_candidate_params("/api/x", "k", ("e1",), _by_id(ep)) == ("o",)


def test_i866_missing_or_nameless_items_are_skipped() -> None:
    ep = _ep("e1", "/api/x", [
        {"name": "a", "in": "query"}, {"in": "body"}, {"name": "", "in": "form"},
        {"name": 3, "in": "query"}, {"name": "b", "in": "form"}])
    assert body_candidate_params("/api/x", "k", ("e1", "missing"), _by_id(ep)) == ("a", "b")


# === I867: the GROUP fires on query/form-declared candidates (BH63 novelty) ==================

def test_i867_group_on_two_query_params_confirms_multifield_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The acceptance scenario: a JSON-API POST endpoint with 2 params declared QUERY, zero
    # in:body. Under BH62 the group never fired (n=1); under BH63 the candidates are
    # (username, password) => n=2 => group fires and CONFIRMS the multi-field bypass.
    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}],
        method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    result = _hunt(rig)
    # primary (query GET) + BH61 body mono (username only) + group (username+password body)
    assert result.probed == 3
    assert result.by_family == {"nosqli": 3}
    ins = sorted(e.params[0]["in"] for e in _autos(rig.memory))
    assert ins == ["body", "body-group", "query"]
    # ONLY the group confirmed (primary query & BH61 body mono see no differential).
    assert len(result.findings) == 1
    fd = result.findings[0]
    assert fd.title == "NoSQL injection on /api/login [username]"
    # the group (operator_differential) point names ALL members and the multi-field nature.
    draft = next(r for r in rig.memory.findings() if r.status == "draft")
    joined = " ".join(draft.repro_steps)
    assert "username" in joined and "password" in joined
    assert "no single member alone" in joined
    # re-validation independently CONFIRMS the multi-field NoSQLi (operator_differential).
    vresult = _validate(rig)
    assert vresult.probed >= 1
    v = next(r for r in rig.memory.findings() if r.id == draft.id)
    assert v.status == "validated"
    assert v.validator is not None and v.validator.verdict == "CONFIRMED"


def test_i867_group_members_are_all_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    # Record every JSON body the auto pass sends; the group request must carry BOTH candidates
    # (username AND password) as operators — proving members = (param, *candidate_siblings).
    sent: list[dict[str, Any]] = []

    def page(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.headers.get("content-type") == "application/json":
            body = json.loads(request.content.decode())
            sent.append(body)
            if all(_op(body.get(m)) == "ne" for m in ("username", "password")):
                return httpx.Response(
                    200, content=_ROWS, headers={"content-type": "application/json"})
            return httpx.Response(200, content=_EMPTY, headers={"content-type": "application/json"})
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})

    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}],
        method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=page, recon=recon)
    _hunt(rig)
    # a group request carries an operator on BOTH fields at once; a mono one never does.
    group_bodies = [b for b in sent if set(b) == {"username", "password"} and _op(b["password"])]
    assert group_bodies, "the group probe must inject operators on all candidates together"
    mono_bodies = [b for b in sent if set(b) == {"username"}]
    assert mono_bodies, "the BH61 body mono probe carries ONLY the representative"


def test_i867_group_on_query_and_form_mix(monkeypatch: pytest.MonkeyPatch) -> None:
    # username(query) + password(form) across two endpoints => candidates (password,) => group.
    recon = [
        _ep("q1", "/api/login", [{"name": "username", "in": "query"}], method="GET"),
        _ep("f1", "/api/login", [{"name": "password", "in": "form"}]),
    ]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["q1", "f1"])],
               page=_group_page, recon=recon)
    result = _hunt(rig)
    ins = sorted(e.params[0]["in"] for e in _autos(rig.memory))
    assert "body-group" in ins
    assert len(result.findings) == 1  # the group confirms the multi-field bypass


def test_i867_mutant_resolve_siblings_would_miss_the_group() -> None:
    # The decisive mutant: counting/membering via _resolve_siblings(…, "body", …) on a
    # query-declared endpoint yields () => n=1 => NO group => BH62 regression. The accessor
    # yields the candidates => n>=2 => group.
    ep = _ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}], method="GET")
    by_id = _by_id(ep)
    assert _resolve_siblings("username", "body", ("e1",), by_id) == ()        # mutant => no group
    assert body_candidate_params("/api/login", "username", ("e1",), by_id) == ("password",)


# === I868: BH61 mono body stays byte-identical (keeps _resolve_siblings) =====================

def test_i868_mono_body_primary_carries_only_body_declared_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # username(body) + password(query) on /api. The PRIMARY resolves body (username is body) =>
    # it is a body MONO probe; it must carry ONLY username (its body sibling set via
    # _resolve_siblings is () because password is query, NOT body). Were the mono fed the
    # candidate set it would carry password too — forbidden by §BH63.3(3).
    sent: list[dict[str, Any]] = []

    def page(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.headers.get("content-type") == "application/json":
            sent.append(json.loads(request.content.decode()))
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})

    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "body"}, {"name": "password", "in": "query"}])]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=page, recon=recon)
    _hunt(rig)
    # the mono body probe (primary) NEVER mentions password; the group one does.
    mono_bodies = [b for b in sent if set(b) == {"username"}]
    group_bodies = [b for b in sent if set(b) == {"username", "password"}]
    assert mono_bodies, "mono body probe must carry ONLY the body-declared representative"
    assert group_bodies, "the group probe widens to the candidate set"


def test_i868_resolve_siblings_body_is_body_only() -> None:
    # The invariant the mono relies on: _resolve_siblings(…, "body", …) is body-ONLY and never
    # pulls a query/form sibling — unchanged from 5a91346.
    ep = _ep("e1", "/api/login", [
        {"name": "username", "in": "body"}, {"name": "password", "in": "query"},
        {"name": "token", "in": "body"}])
    assert _resolve_siblings("username", "body", ("e1",), _by_id(ep)) == ("token",)


# === I869: additive, bounded, anti over-probing ==============================================

def test_i869_too_many_candidates_above_threshold_no_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # n = 5 (username + 4 query siblings) > MAX => NO group (anti-explosion), now counted on the
    # CANDIDATE set (all query-declared).
    params = [{"name": n, "in": "query"} for n in ("username", "a", "b", "c", "d")]
    recon = [_ep("e1", "/api/login", params, method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])], recon=recon)
    _hunt(rig)
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]


def test_i869_single_param_below_threshold_no_group(monkeypatch: pytest.MonkeyPatch) -> None:
    # pure GET lead, endpoint has ONLY that param => () candidates => n=1 < MIN => no group.
    recon = [_ep("e1", "/api/search", [{"name": "q", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/search", "q", endpoint_ids=["e1"])], recon=recon)
    _hunt(rig)
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]


def test_i869_non_api_endpoint_no_group(monkeypatch: pytest.MonkeyPatch) -> None:
    recon = [_ep("e1", "/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/login", "username", endpoint_ids=["e1"])], recon=recon)
    result = _hunt(rig)
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]
    assert result.by_family == {"nosqli": 1}  # primary query only (not a JSON API)


def test_i869_cap_per_class_cuts_the_group(monkeypatch: pytest.MonkeyPatch) -> None:
    # MUTANT GUARD: caps RE-checked before the group send. With max_per_class=1 the primary
    # already exhausts the class => the group must NOT send even though candidates qualify.
    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    result = _hunt(rig, max_per_class=1)
    assert result.probed == 1
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]


def test_i869_boundaries_unchanged() -> None:
    assert NOSQLI_GROUP_MIN_PARAMS == 2 and NOSQLI_GROUP_MAX_PARAMS == 4


# === I870: benign, detection-only — the TRUE response is never replayed ======================

def test_i870_true_response_secret_is_never_reused_in_a_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The widened (TRUE) response hands back a Set-Cookie session grant. Detection-only: the
    # probe NEVER lifts that secret into a later request BODY (no authenticated action, no
    # extraction, no second widened pass) and it never leaks into the emitted finding. The
    # group body carries ONLY inert operators/markers on the candidate fields.
    sent_bodies: list[str] = []

    def page(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.headers.get("content-type") == "application/json":
            sent_bodies.append(request.content.decode())
            data = json.loads(request.content.decode())
            if all(_op(data.get(m)) == "ne" for m in ("username", "password")):
                return httpx.Response(
                    200, content=_ROWS,
                    headers={"content-type": "application/json",
                             "set-cookie": "session=SUPER-SECRET-GRANTED; Path=/"})
            return httpx.Response(200, content=_EMPTY, headers={"content-type": "application/json"})
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})

    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=page, recon=recon)
    result = _hunt(rig)
    # no request body ever reuses the granted secret
    assert not any("SUPER-SECRET-GRANTED" in b for b in sent_bodies)
    # and the group payloads carry ONLY the inert markers/operators on the candidates
    parsed = [json.loads(b) for b in sent_bodies]
    group_bodies = [b for b in parsed if set(b) == {"username", "password"}]
    assert group_bodies
    for body in group_bodies:
        for field in ("username", "password"):
            assert body[field] in ("bhx", {"$ne": "bhx-nomatch"}, {"$eq": "bhx-nomatch"})
    # nor does the secret leak into any emitted finding text
    for fd in result.findings:
        assert "SUPER-SECRET-GRANTED" not in (fd.title + " " + " ".join(fd.repro_steps))


# === I871: general, never box-tuned ==========================================================

def test_i871_accessor_ignores_param_names(monkeypatch: pytest.MonkeyPatch) -> None:
    # Params named exactly username/password but on a NON-API, non-JSON endpoint => the accessor
    # returns () (auto-gate), so NO group. Code peeking at the NAMES to force a group flips this.
    ep = _ep("e1", "/signin", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "form"}], method="GET")
    assert body_candidate_params("/signin", "username", ("e1",), _by_id(ep)) == ()
    recon = [ep]
    rig = _rig(monkeypatch, [_lead("/signin", "username", endpoint_ids=["e1"])], recon=recon)
    _hunt(rig)
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]


# === I872: validate symmetry / idempotence ===================================================

def test_i872_body_group_draft_on_query_params_revalidates_on_same_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # MUTANT GUARD: if validate re-derived the body-group draft via _resolve_siblings(…, "body",
    # …) it would get () members => a lone-param group => no differential => RETRACTED on a
    # different/empty member set. body_candidate_params rebuilds (username, password) => CONFIRMED
    # on the SAME id (idempotent re-emission). This exercises the query-declared BH63 novelty.
    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    _hunt(rig)
    # only the group confirms on a query-declared endpoint => exactly one draft.
    drafts = [r for r in rig.memory.findings() if r.status == "draft"]
    assert len(drafts) == 1
    draft_id = drafts[0].id
    assert "no single member alone" in " ".join(drafts[0].repro_steps)

    result = _validate(rig)
    assert result.probed >= 1
    folded = {r.id: r for r in rig.memory.findings()}
    v = folded[draft_id]  # same id => idempotent, no spurious new finding
    assert v.status == "validated"
    assert v.validator is not None and v.validator.verdict == "CONFIRMED"


# === I873: dedup — group / mono / form / query are DISJOINT instances ========================

def _rec(params: list[dict[str, Any]], *, method: str = "POST",
         path: str = "/api/login") -> dict[str, Any]:
    return {"id": "ep", "endpoint_id": "ep", "method": method, "url": f"http://{HOST}{path}",
            "path": path, "params": params, "source": "nosqli_autohunt"}


def _inst(
    ep_record: dict[str, Any], *, replay: ReplayProof | None = None
) -> tuple[str, ...] | None:
    hyps = {"hy": {"id": "hy", "endpoint_id": "ep"}}
    eps = {"ep": ep_record}
    return Memory._instance_of("hy", "NoSQL injection on /api/login [username]", replay, hyps, eps)


def test_i873_group_query_form_body_keys_all_disjoint() -> None:
    # The four locations a param can be probed on yield FOUR disjoint instance keys => a group on
    # a query-declared param never collides with the query primary, the form or the body mono.
    query = _inst(_rec([{"name": "username", "in": "query"}], method="GET"))
    form = _inst(_rec([{"name": "username", "in": "form"}]))
    body = _inst(_rec([{"name": "username", "in": "body"}]))
    group = _inst(_rec([{"name": "username", "in": "body-group"}]))
    assert query == ("/api/login", "GET", "username", "")  # GET short-circuits the location
    assert form == ("/api/login", "POST", "username", "auto:form")
    assert body == ("/api/login", "POST", "username", "auto:body")
    assert group == ("/api/login", "POST", "username", "auto:body-group")
    assert len({query, form, body, group}) == 4


def test_i873_two_group_probes_of_the_same_param_merge() -> None:
    a = _inst(_rec([{"name": "username", "in": "body-group"}]))
    b = _inst(_rec([{"name": "username", "in": "body-group"}]))
    assert a == b


def test_i873_mono_and_group_coexist_on_a_query_lead(monkeypatch: pytest.MonkeyPatch) -> None:
    # On a query/form JSON-API lead, the BH61 body mono (auto:body) and the group (auto:body-
    # group) of the SAME param are TWO distinct auto endpoints — no overwrite, no double-count.
    recon = [_ep("e1", "/api/login", [
        {"name": "username", "in": "query"}, {"name": "password", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    _hunt(rig)
    ins = sorted(e.params[0]["in"] for e in _autos(rig.memory))
    assert ins == ["body", "body-group", "query"]  # three disjoint seeds, same param
