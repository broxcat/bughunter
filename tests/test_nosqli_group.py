"""BH62 (PLAN §BH62, I856–I864): the NoSQLi GROUP (multi-field) mode.

The NoSQLi probe gains a body-only "group" mode: the operator (``$ne``/``$eq``) hits ALL named
params TOGETHER, to catch a multi-field bypass (typically auth) that is structurally invisible
to the mono-param mode (where each field is tested alone). The deterministic auto pass
synthesises ONE additional group variant per eligible endpoint — a POST "JSON API" endpoint
(``is_json_api_endpoint``, BH61) with a SMALL number of body params (``2 <= n <= 4``). Additive,
bounded (+1 probe, counted in the caps, re-checked before send), benign (inert ``$ne``/``$eq`` +
reserved marker only — no response reuse, no auth action, no extraction), general (endpoint
heuristic + param count only, zero param-name inspection).

Anti-FP mutants each test names make this file rouge:
- a server that needs the operator on ALL fields: a MONO probe on one field alone does NOT
  confirm, only the GROUP does (``test_i856_*``);
- leaving a member literal (not a group) => no confirmation;
- an always-True/count-less synth => group fires below/above the threshold (``test_i859_*``);
- forcing ``resolve_request`` on a body-group draft => the group is retracted (``test_i860_*``);
- seeding the group in ``body`` => collision with the BH61 body finding (``test_i861_*``);
- a group config without a body => accepted (``test_i862_*``);
- inspecting a param name to decide the group => a tempting non-API endpoint fires
  (``test_i864_*``).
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
from bughunter.memory.replay import InjectedParam, ReplayProof
from bughunter.orchestrator import autohunt
from bughunter.orchestrator.autohunt import (
    NOSQLI_GROUP_MAX_PARAMS,
    NOSQLI_GROUP_MIN_PARAMS,
    probe_args,
    run_autohunt,
    run_autovalidate,
    synth_point,
)
from bughunter.orchestrator.pipeline import NosqliPoint
from bughunter.orchestrator.verticals import _nosqli_config
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.security.scope import parse_scope
from bughunter.tools.base import Identity, RunCtx, SessionStore
from bughunter.tools.http import HttpClient
from bughunter.tools.vuln.nosqli_probe import NosqliProbe

# --- unit harness for the probe (mirrors tests/test_nosqli_probe.py) -------------------------

_URL = "https://api.test/login"
_ROWS = b'[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5}]'  # a WIDE result set
_EMPTY = b"[]"


def _op(value: object) -> str | None:
    if isinstance(value, dict):
        if "$ne" in value:
            return "ne"
        if "$eq" in value:
            return "eq"
    return None


def _group_vuln(members: tuple[str, ...]) -> httpx.MockTransport:
    """A login whose set widens ONLY when EVERY member carries ``$ne`` (a multi-field bypass).

    A single field in ``$ne`` with the rest literal/``$eq`` returns the EMPTY set, exactly like a
    non-matching baseline — so the mono-param probe sees no differential and the bypass is
    invisible to it; only the group (all fields ``$ne``) widens.
    """

    def handle(request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content.decode())
        if all(_op(data.get(m)) == "ne" for m in members):
            return httpx.Response(200, content=_ROWS)
        return httpx.Response(200, content=_EMPTY)

    return httpx.MockTransport(handle)


def _recording() -> tuple[httpx.MockTransport, list[dict[str, Any]]]:
    """A transport that records every JSON body it is sent (to prove what the probe emits)."""
    sent: list[dict[str, Any]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content.decode()))
        return httpx.Response(200, content=_ROWS)

    return httpx.MockTransport(handle), sent


def _env(transport: httpx.MockTransport, tmp_path: Path) -> tuple[NosqliProbe, ScopeGuard, RunCtx]:
    guard = ScopeGuard(
        [detect_scope_asset("api.test")],
        ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100),
    )
    http = HttpClient(guard, client=httpx.Client(transport=transport, follow_redirects=False))
    sessions = SessionStore()
    sessions.set(Identity("A", {"Cookie": "session=SECRET-TOKEN"}))
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500, count_tokens=len)
    return NosqliProbe(http, sessions), guard, ctx


def _group_args(members: tuple[str, ...]) -> dict[str, object]:
    return {
        "url": _URL, "param": members[0], "method": "POST", "identity": "A",
        "body": json.dumps({m: "x" for m in members}),
        "group_params": list(members),
    }


# === I856: the probe group mode ==============================================================

def test_i856_group_confirms_when_all_fields_carry_the_operator(tmp_path: Path) -> None:
    members = ("username", "password")
    probe, guard, ctx = _env(_group_vuln(members), tmp_path)
    facts = probe.run(_group_args(members), guard, ctx).facts
    assert facts["confirmed"] is True
    assert facts["operator_used"] == "ne"
    assert facts["location"] == "body"
    assert facts["group"] is True
    assert facts["params"] == ["username", "password"]
    assert facts["captured"] is True


def test_i856_mono_probe_on_one_field_alone_does_not_confirm(tmp_path: Path) -> None:
    # The decisive anti-FP: the SAME vulnerable server, probed in MONO mode on ONE field, sees
    # no differential (the other field stays literal => never all-$ne => empty both ways). This
    # is precisely the multi-field bypass the mono mode cannot catch.
    members = ("username", "password")
    probe, guard, ctx = _env(_group_vuln(members), tmp_path)
    mono = {"url": _URL, "param": "username", "method": "POST", "identity": "A",
            "body": json.dumps({"username": "x", "password": "y"})}
    facts = probe.run(mono, guard, ctx).facts
    assert facts["confirmed"] is False
    assert "group" not in facts  # mono adds NEITHER key


def test_i856_group_sends_only_operators_and_markers(tmp_path: Path) -> None:
    members = ("username", "password")
    transport, sent = _recording()
    probe, guard, ctx = _env(transport, tmp_path)
    probe.run(_group_args(members), guard, ctx)
    # baseline + _TRIALS * (true, false) == 1 + 2*2 == 5 requests, nothing more (no reuse of a
    # "true" response, no second authenticated call, no extraction).
    assert len(sent) == 5
    for body in sent:
        for m in members:
            v = body[m]
            assert v in ("bhx", {"$ne": "bhx-nomatch"}, {"$eq": "bhx-nomatch"})


def test_i856_missing_body_in_group_mode_is_a_programming_error(tmp_path: Path) -> None:
    probe, guard, ctx = _env(_group_vuln(("a", "b")), tmp_path)
    with pytest.raises(ValueError, match="group mode"):
        probe.run({"url": _URL, "param": "a", "method": "GET", "group_params": ["a", "b"]},
                  guard, ctx)


# === I857: mono retrocompat ===================================================================

def test_i857_mono_point_probe_args_omit_group_params() -> None:
    point = NosqliPoint(endpoint="/x", param="q", method="POST", body='{"q":"v"}')
    args = probe_args("nosqli", url="http://h.test/x", point=point)
    assert "group_params" not in args  # mono args byte-identical


def test_i857_default_point_has_empty_params() -> None:
    assert NosqliPoint(endpoint="/x", param="q").params == ()


# === I858: synth_point body-group =============================================================

def test_i858_synth_point_body_group_builds_a_group_point() -> None:
    point = synth_point(
        "nosqli", path="/api/login", param="username",
        resolved_in="body-group", siblings=("password",),
    )
    assert isinstance(point, NosqliPoint)
    assert point.method == "POST"
    assert point.params == ("username", "password")  # representative FIRST, no duplicate
    assert point.params[0] == "username"
    assert point.extra_params == {}
    assert json.loads(point.body or "") == {"username": "test", "password": "test"}
    args = probe_args("nosqli", url="http://h.test/api/login", point=point)
    assert args["group_params"] == ["username", "password"]
    assert "json_body" not in args  # nosqli body travels via ``body``, not json_body


# === auto-hunt integration harness (mirrors tests/test_autohunt_json_body_variant.py) ========

TARGET = "http://host-a.test"
HOST = "host-a.test"
ASSETS = ["host-a.test"]


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def _ep(ep_id: str, path: str, params: list[dict[str, Any]], *, method: str = "POST") -> Endpoint:
    return Endpoint(
        id=ep_id, ts="", method=method, url=f"http://{HOST}{path}", host=HOST, path=path,
        params=params, source="httpx", content_type="",
    )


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
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})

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
    # GET/non-body requests return a constant page (no mono differential).
    if request.method == "POST" and request.headers.get("content-type") == "application/json":
        data = json.loads(request.content.decode())
        if all(_op(data.get(m)) == "ne" for m in ("username", "password")):
            return httpx.Response(200, content=_ROWS, headers={"content-type": "application/json"})
        return httpx.Response(200, content=_EMPTY, headers={"content-type": "application/json"})
    return httpx.Response(200, text="ok", headers={"content-type": "text/html"})


# === I859: additive and bounded ==============================================================

def test_i859_body_lead_probes_primary_plus_group(monkeypatch: pytest.MonkeyPatch) -> None:
    # param + 1 body sibling on an /api endpoint => primary (body mono) + group. The mono
    # primary cannot confirm (needs both fields); the group confirms the multi-field bypass.
    recon = [_ep("e1", "/api/login",
                 [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}])]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    result = _hunt(rig)
    assert result.probed == 2  # primary (body) + group; NO BH61 body (primary already body)
    assert result.by_family == {"nosqli": 2}
    autos = _autos(rig.memory)
    ins = sorted(e.params[0]["in"] for e in autos)
    assert ins == ["body", "body-group"]
    # only the GROUP produced a finding (the mono primary saw no differential).
    assert len(result.findings) == 1
    fd = result.findings[0]
    assert fd.title == "NoSQL injection on /api/login [username]"  # representative title


def test_i859_query_lead_probes_primary_body_and_group(monkeypatch: pytest.MonkeyPatch) -> None:
    # param in BOTH query and body => primary(query) + BH61 body + group — all THREE fire.
    recon = [
        _ep("q1", "/api/login", [{"name": "username", "in": "query"}], method="GET"),
        _ep("b1", "/api/login",
            [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}]),
    ]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["q1", "b1"])],
               recon=recon)
    result = _hunt(rig)
    assert result.probed == 3
    assert result.by_family == {"nosqli": 3}
    ins = sorted(e.params[0]["in"] for e in _autos(rig.memory))
    assert ins == ["body", "body-group", "query"]


def test_i859_single_body_param_below_threshold_no_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # n = 1 (no body sibling) < MIN => NO group. The BH61 body variant still fires (/api).
    recon = [_ep("e1", "/api/login", [{"name": "q", "in": "query"}], method="GET")]
    rig = _rig(monkeypatch, [_lead("/api/login", "q", endpoint_ids=["e1"])], recon=recon)
    result = _hunt(rig)
    assert result.probed == 2  # primary (query) + BH61 body; NO group
    ins = sorted(e.params[0]["in"] for e in _autos(rig.memory))
    assert "body-group" not in ins
    assert ins == ["body", "query"]


def test_i859_too_many_body_params_above_threshold_no_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # n = 5 (param + 4 body siblings) > MAX => NO group (anti-explosion).
    params = [{"name": n, "in": "body"} for n in ("username", "a", "b", "c", "d")]
    recon = [_ep("e1", "/api/login", params)]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])], recon=recon)
    result = _hunt(rig)
    ins = sorted(e.params[0]["in"] for e in _autos(rig.memory))
    assert "body-group" not in ins
    assert result.by_family == {"nosqli": 1}  # primary body only (gate False, no BH61 body)


def test_i859_boundaries_are_inclusive() -> None:
    assert NOSQLI_GROUP_MIN_PARAMS == 2 and NOSQLI_GROUP_MAX_PARAMS == 4


def test_i859_cap_per_class_cuts_the_group(monkeypatch: pytest.MonkeyPatch) -> None:
    # MUTANT GUARD: max_per_class=1 is already reached after the primary => the group must NOT
    # send (caps RE-checked). Omitting the re-check would let it through.
    recon = [_ep("e1", "/api/login",
                 [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}])]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    result = _hunt(rig, max_per_class=1)
    assert result.probed == 1
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]


def test_i859_non_api_body_lead_has_no_group(monkeypatch: pytest.MonkeyPatch) -> None:
    # MUTANT GUARD (always-True heuristic): a NON-/api, non-JSON endpoint is NOT a JSON API =>
    # no group, even with 2 body params.
    recon = [_ep("e1", "/login",
                 [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}])]
    rig = _rig(monkeypatch, [_lead("/login", "username", endpoint_ids=["e1"])], recon=recon)
    result = _hunt(rig)
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]
    assert result.by_family == {"nosqli": 1}


# === I860: validate symmetry ==================================================================

def test_i860_body_group_draft_is_re_tested_as_group_and_validated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # MUTANT GUARD: if validate re-resolved the group draft through resolve_request it would
    # send a body MONO probe (username only) which never confirms (needs both) => RETRACTED.
    # The body-group branch rebuilds the group => CONFIRMED on the SAME id (idempotent).
    recon = [_ep("e1", "/api/login",
                 [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}])]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    hunt = _hunt(rig)
    drafts = [r for r in rig.memory.findings() if r.status == "draft"]
    assert len(drafts) == 1 and hunt.probed == 2
    draft_id = drafts[0].id
    group_ep = next(e for e in _autos(rig.memory) if e.params[0]["in"] == "body-group")
    assert group_ep

    result = _validate(rig)
    assert result.probed == 1
    folded = {r.id: r for r in rig.memory.findings()}
    v = folded[draft_id]  # same id => idempotent merge, no spurious new finding
    assert v.status == "validated"
    assert v.validator is not None and v.validator.verdict == "CONFIRMED"


def test_i860_group_repro_mentions_all_members(monkeypatch: pytest.MonkeyPatch) -> None:
    recon = [_ep("e1", "/api/login",
                 [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}])]
    rig = _rig(monkeypatch, [_lead("/api/login", "username", endpoint_ids=["e1"])],
               page=_group_page, recon=recon)
    _hunt(rig)
    draft = next(r for r in rig.memory.findings() if r.status == "draft")
    joined = " ".join(draft.repro_steps)
    assert "username" in joined and "password" in joined  # all members named
    assert "no single member alone" in joined  # the multi-field point is stated


# === I861: dedup (auto:body vs auto:body-group) ==============================================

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


def test_i861_group_and_body_mono_are_distinct_instances() -> None:
    # MUTANT GUARD (seed the group in "body"): a body mono and a group probe of the SAME param
    # would both key to (path, POST, username, "auto:body") and COLLIDE. The body-group seed
    # gives auto:body-group => DISTINCT.
    body = _inst(_rec([{"name": "username", "in": "body"}]))
    group = _inst(_rec([{"name": "username", "in": "body-group"}]))
    assert body == ("/api/login", "POST", "username", "auto:body")
    assert group == ("/api/login", "POST", "username", "auto:body-group")
    assert body != group


def test_i861_two_group_probes_of_the_same_param_merge() -> None:
    a = _inst(_rec([{"name": "username", "in": "body-group"}]))
    b = _inst(_rec([{"name": "username", "in": "body-group"}]))
    assert a == b  # idempotent


def test_i861_model_proven_location_short_circuits_the_fallback() -> None:
    # A MODEL proof carries a proven_location, so the auto: fallback is never consulted even on a
    # body-group-seeded endpoint (model key unchanged, never auto:body-group).
    replay = ReplayProof(kind="boolean_differential",
                         param=InjectedParam("username", "json", "mark"))
    assert _inst(_rec([{"name": "username", "in": "body-group"}]), replay=replay) == (
        "/api/login", "POST", "username", "json")


# === I862: parser config ======================================================================

def _cfg(point: dict[str, Any]) -> list[NosqliPoint] | None:
    out = _nosqli_config({"nosqli": {"identity": "A", "points": [point]}})
    return None if out is None else out[1]


_VALID_GROUP = {"endpoint": "/api/login", "param": "username", "method": "POST",
                "body": '{"username":"x","password":"y"}', "params": ["username", "password"]}


def test_i862_valid_group_config_yields_a_group_point() -> None:
    points = _cfg(_VALID_GROUP)
    assert points is not None and len(points) == 1
    assert points[0].params == ("username", "password")


def test_i862_absent_params_is_mono() -> None:
    points = _cfg({"endpoint": "/search", "param": "q", "method": "GET"})
    assert points is not None and points[0].params == ()


def test_i862_group_without_post_is_rejected() -> None:
    assert _cfg({**_VALID_GROUP, "method": "GET"}) is None


def test_i862_group_without_body_is_rejected() -> None:
    # MUTANT GUARD: a group MUST have a body (it is body-only).
    bad = dict(_VALID_GROUP)
    del bad["body"]
    assert _cfg(bad) is None


def test_i862_param_not_in_members_is_rejected() -> None:
    assert _cfg({**_VALID_GROUP, "param": "email"}) is None


def test_i862_empty_or_non_string_member_is_rejected() -> None:
    assert _cfg({**_VALID_GROUP, "params": ["username", ""]}) is None
    assert _cfg({**_VALID_GROUP, "params": ["username", 3]}) is None
    assert _cfg({**_VALID_GROUP, "params": []}) is None


# === I864: general, never box-tuned ==========================================================

def test_i864_tempting_param_names_do_not_trigger_the_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # MUTANT GUARD (no box-tuning): an endpoint with params named exactly username/password but
    # a NON-/api path and NO json content type is NOT a JSON API => NO group. Any code that
    # peeked at the param NAMES to force the group would flip this.
    recon = [_ep("e1", "/signin",
                 [{"name": "username", "in": "body"}, {"name": "password", "in": "body"}])]
    rig = _rig(monkeypatch, [_lead("/signin", "username", endpoint_ids=["e1"])], recon=recon)
    _hunt(rig)
    assert "body-group" not in [e.params[0]["in"] for e in _autos(rig.memory)]
