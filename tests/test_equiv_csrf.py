"""S1.5-4d — csrf routing equivalence (PLAN §S1.5.4, I28).

Pins the ROUTING logic of ``run_hunt_csrf`` / ``run_validate_csrf``, of ``_CsrfVertical`` and
of the csrf branch of ``build_verticals``: which endpoints/drafts reach a probe, with which
point and which keyword arguments, and what is returned. A mutant of that logic turns a test
red.

Technique (imposed by the PLAN): ``hunt_csrf_one`` / ``validate_csrf_one`` are replaced by
SPIES (in ``orchestrator.pipeline`` for ``run_*`` and in ``orchestrator.verticals`` for the
vertical) that record the explicitly passed arguments and return a hand-built outcome.
Nothing reaches a provider or the network: the deps object carries ONLY a tmp ``Memory`` (a
missing spy would crash on ``deps.provider``) and an autouse fixture refuses any socket
connection (I9). Inert placeholders only: paths ``/action``, ``/other``; field ``f``; value
``v``. No probe input of any kind.

Pinned points (PLAN §S1.5.4, csrf): (1) ``tested_for`` filter; (2) matching on the endpoint
PATH ONLY (the current csrf rule: ``{p.endpoint: p}`` looked up with ``ep.path``), so the
recorded param plays no part; (3) endpoint without a point: no call; (4) last-wins in
``run_hunt_csrf``, ``run_validate_csrf`` AND ``Vertical._point``; (5) validate routing
(family, endpoint present, point matched); (6) ``persist_unprobed`` never passed (default
``True``), ``identity`` verbatim; (7) return value = non-null ``outcome.finding`` in ledger
order (an empty list when no outcome carries one); (9) no ``max_steps`` and no ``feedback``
from ``run_*``. Plus ``build_verticals``: csrf absent without ``enable_mutation``, present and
``mutating`` with it. Point (8) is sqli-only.
"""

from __future__ import annotations

import inspect
import socket
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory
from bughunter.orchestrator import pipeline, verticals
from bughunter.orchestrator.pipeline import (
    CsrfPoint,
    FactsDigest,
    HuntOutcome,
    RuntimeDeps,
    ValidateOutcome,
    run_hunt_csrf,
    run_validate_csrf,
)
from bughunter.orchestrator.verticals import Lead, _CsrfVertical, build_verticals

_REAL_HUNT = pipeline.hunt_csrf_one
_REAL_VALIDATE = pipeline.validate_csrf_one
_DIGEST = FactsDigest(family="csrf", probed=True, signal=True, fields=())
_UNPROBED = FactsDigest(family="csrf", probed=False, signal=False, fields=())


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        pytest.fail("network access in a csrf equivalence test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


# == fixtures: placeholder ledger records and points ========================================

def _pt(path: str = "/action", tag: str = "v", method: str = "GET") -> CsrfPoint:
    """An inert point; ``tag`` only makes two points on the same path distinguishable."""
    return CsrfPoint(endpoint=path, method=method, fields={"f": tag}, success="v",
                     restore={"f": "v"})


def _ep(eid: str, path: str, param: str | None = None, *, tested_for: Sequence[str] = (),
        host: str = "example.test", auth: bool = True) -> Endpoint:
    params: list[dict[str, Any]] = [] if param is None else [{"name": param, "in": "form"}]
    return Endpoint(
        id=eid, ts="", method="GET", url=f"https://{host}{path}", host=host, path=path,
        params=params, auth=auth, source="test", tested_for=list(tested_for),
    )


def _hyp(hid: str, endpoint_id: str, family: str = "csrf") -> Hypothesis:
    return Hypothesis(id=hid, ts="", endpoint_id=endpoint_id, family=family, state="confirmed")


def _draft(fid: str, hypothesis_id: str, *, status: str = "draft") -> Finding:
    # BH25 (PLAN §BH25.9): a distinct title per fixture draft = its own class (never merged).
    return Finding(
        id=fid, ts="", hypothesis_id=hypothesis_id, title=f"t [{fid}]", severity="LOW", cwe=[],
        wstg=[], repro_steps=[], evidence=Evidence(request_ref="r1", response_ref="r2",
                                                   captured=True),
        validator=None, status=status,
    )


def _deps(memory: Memory) -> RuntimeDeps:
    # ONLY a ledger: any attempt to reach a provider/tool/guard fails on a missing attribute.
    return cast(RuntimeDeps, SimpleNamespace(memory=memory))


def _bound(real: Callable[..., Any], args: tuple[Any, ...],
           kwargs: dict[str, Any]) -> dict[str, Any]:
    """The arguments EXPLICITLY passed, by parameter name (defaults NOT applied)."""
    return dict(inspect.signature(real).bind(*args, **kwargs).arguments)


@dataclass
class _HuntSpy:
    """Stands in for ``hunt_csrf_one``: records each call, returns a hand-built outcome."""

    results: dict[str, Finding | None] = field(default_factory=dict)  # by endpoint id
    calls: list[dict[str, Any]] = field(default_factory=list)

    def __call__(self, *args: Any, **kwargs: Any) -> HuntOutcome:
        bound = _bound(_REAL_HUNT, args, kwargs)
        self.calls.append(bound)
        ep = bound["ep"]
        assert isinstance(ep, Endpoint)
        # Realistic: probed means a hypothesis was written; positive iff a draft came out.
        finding = self.results.get(ep.id)
        return HuntOutcome(ep.id, "csrf", probed=True, positive=finding is not None,
                           hypothesis=_hyp(f"hy_{ep.id}", ep.id), finding=finding,
                           digest=_DIGEST)

    @property
    def endpoint_ids(self) -> list[str]:
        return [c["ep"].id for c in self.calls]

    @property
    def points(self) -> list[CsrfPoint]:
        return [c["point"] for c in self.calls]


@dataclass
class _ValidateSpy:
    """Stands in for ``validate_csrf_one``: records each call, returns a hand-built outcome."""

    results: dict[str, Finding | None] = field(default_factory=dict)  # by draft id
    calls: list[dict[str, Any]] = field(default_factory=list)

    def __call__(self, *args: Any, **kwargs: Any) -> ValidateOutcome:
        bound = _bound(_REAL_VALIDATE, args, kwargs)
        self.calls.append(bound)
        finding = bound["finding"]
        assert isinstance(finding, Finding)
        # Realistic: a None finding means unprobed and not persisted.
        written = self.results.get(finding.id)
        probed = written is not None
        return ValidateOutcome(finding.id, "csrf", probed=probed, confirmed=probed,
                               finding=written,
                               digest=_DIGEST if probed else _UNPROBED)

    @property
    def finding_ids(self) -> list[str]:
        return [c["finding"].id for c in self.calls]

    @property
    def endpoint_ids(self) -> list[str]:
        return [c["ep"].id for c in self.calls]

    @property
    def points(self) -> list[CsrfPoint]:
        return [c["point"] for c in self.calls]


@pytest.fixture
def hunt_spy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_HuntSpy]:
    spy = _HuntSpy()
    monkeypatch.setattr(pipeline, "hunt_csrf_one", spy)
    yield spy


@pytest.fixture
def validate_spy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_ValidateSpy]:
    spy = _ValidateSpy()
    monkeypatch.setattr(pipeline, "validate_csrf_one", spy)
    yield spy


@pytest.fixture
def memory(tmp_path: Path) -> Memory:
    return Memory(tmp_path / "state")


# == run_hunt_csrf ==========================================================================

def test_hunt_tested_for_filter(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (1) already tested for csrf: skipped; tested for OTHER families only: hunted.
    memory.add_endpoint(_ep("ep_3", "/action", tested_for=["cmdi", "xss", "sqli"]))
    memory.add_endpoint(_ep("ep_1", "/action", tested_for=["csrf"]))
    memory.add_endpoint(_ep("ep_2", "/action", tested_for=["idor", "csrf"]))
    memory.add_endpoint(_ep("ep_4", "/action"))
    memory.add_endpoint(_ep("ep_5", "/action", auth=False))
    run_hunt_csrf(_deps(memory), identity="A", points=[_pt()])
    assert hunt_spy.endpoint_ids == ["ep_3", "ep_4", "ep_5"]  # auth plays no part


def test_hunt_tested_for_folds_last_wins(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # The CURRENT (folded) record decides.
    memory.add_endpoint(_ep("ep_1", "/action"))
    memory.add_endpoint(_ep("ep_1", "/action", tested_for=["csrf"]))
    memory.add_endpoint(_ep("ep_2", "/action", tested_for=["csrf"]))
    memory.add_endpoint(_ep("ep_2", "/action", tested_for=["xss"]))
    run_hunt_csrf(_deps(memory), identity="A", points=[_pt()])
    assert hunt_spy.endpoint_ids == ["ep_2"]


def test_hunt_matches_on_path_only(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (2) csrf matches on the PATH alone: whatever param the endpoint records (or none), every
    # endpoint on a configured path is hunted with THAT path's point; (3) other paths: no call.
    action, other = _pt("/action", "a"), _pt("/other", "o")
    memory.add_endpoint(_ep("ep_1", "/action", "f"))
    memory.add_endpoint(_ep("ep_2", "/action", "z"))
    memory.add_endpoint(_ep("ep_3", "/action", None))
    memory.add_endpoint(_ep("ep_4", "/other", "f"))
    memory.add_endpoint(_ep("ep_5", "/third", "f"))   # nothing configured: no call
    memory.add_endpoint(_ep("ep_6", "/action/x"))     # prefix is not a match: no call
    memory.add_endpoint(_ep("ep_7", "/action/"))      # no trailing-slash folding: no call
    run_hunt_csrf(_deps(memory), identity="A", points=[action, other])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2", "ep_3", "ep_4"]
    assert hunt_spy.points == [action, action, action, other]


def test_hunt_matches_path_not_url(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # The ledger PATH is the key, not the absolute URL (two hosts, same path: two calls).
    memory.add_endpoint(_ep("ep_2", "/action", host="b.example.test"))
    memory.add_endpoint(_ep("ep_1", "/action", host="a.example.test"))
    point = _pt()
    run_hunt_csrf(_deps(memory), identity="A", points=[point])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2"]
    assert hunt_spy.points == [point, point]


def test_hunt_no_points_no_call(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/action"))
    assert run_hunt_csrf(_deps(memory), identity="A", points=[]) == []
    assert hunt_spy.calls == []


def test_hunt_last_wins(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (4) duplicate endpoint path: the LAST configured point is the one passed.
    memory.add_endpoint(_ep("ep_1", "/action", "f"))
    first, last = _pt(tag="first"), _pt(tag="last", method="POST")
    run_hunt_csrf(_deps(memory), identity="A", points=[first, _pt("/other"), last])
    assert hunt_spy.points == [last]


@pytest.mark.parametrize("identity", [None, "A", "B"])
def test_hunt_forwarded_arguments(memory: Memory, hunt_spy: _HuntSpy,
                                  identity: str | None) -> None:
    # (6)/(9) deps + the LEDGER endpoint + the point; identity verbatim; NOTHING else
    # (no feedback, no max_steps: every other parameter keeps its default).
    memory.add_endpoint(_ep("ep_1", "/action"))
    point = _pt()
    deps = _deps(memory)
    run_hunt_csrf(deps, identity=identity, points=[point])
    assert len(hunt_spy.calls) == 1
    call = hunt_spy.calls[0]
    assert set(call) == {"deps", "ep", "point", "identity"}
    assert call["deps"] is deps
    assert call["ep"] == memory.endpoints()[0]
    assert call["point"] == point
    assert call["identity"] == identity


def test_hunt_returns_non_null_findings_in_ledger_order(memory: Memory,
                                                        hunt_spy: _HuntSpy) -> None:
    # (7) exactly the non-null outcome.finding objects, in endpoint id order.
    for eid in ("ep_4", "ep_2", "ep_1", "ep_3"):
        memory.add_endpoint(_ep(eid, "/action"))
    # f1 and f3 share a hypothesis: both are returned (no dedupe by hypothesis).
    f1, f3, f4 = _draft("fd_x", "hy_1"), _draft("fd_y", "hy_1"), _draft("fd_a", "hy_4")
    hunt_spy.results = {"ep_1": f1, "ep_2": None, "ep_3": f3, "ep_4": f4}
    out = run_hunt_csrf(_deps(memory), identity="A", points=[_pt()])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2", "ep_3", "ep_4"]
    assert len(out) == 3
    assert all(got is want for got, want in zip(out, [f1, f3, f4], strict=True))


def test_hunt_all_unprobed_returns_empty(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # S1a-2 survivor: a run where no outcome carries a finding returns an EMPTY list.
    memory.add_endpoint(_ep("ep_1", "/action"))
    memory.add_endpoint(_ep("ep_2", "/action"))
    out = run_hunt_csrf(_deps(memory), identity="A", points=[_pt()])
    assert out == []
    assert isinstance(out, list)
    assert len(hunt_spy.calls) == 2


# == run_validate_csrf ======================================================================

def _seed_draft(memory: Memory, n: str, path: str, param: str | None = None, *,
                family: str = "csrf", tested_for: Sequence[str] = ("csrf",),
                status: str = "draft") -> Finding:
    memory.add_endpoint(_ep(f"ep_{n}", path, param, tested_for=tested_for))
    memory.add_hypothesis(_hyp(f"hy_{n}", f"ep_{n}", family))
    return memory.add_finding(_draft(f"fd_{n}", f"hy_{n}", status=status))


_REMAP = {"fd_1": "fd_z", "fd_2": "fd_q", "fd_3": "fd_m", "fd_4": "fd_a"}


def _validated(draft: Finding) -> Finding:
    """A DISTINCT object standing for the finding written by the validator. Its id is
    remapped so that sorting the result by id would visibly reorder it."""
    return replace(draft, id=_REMAP[draft.id], status="validated")


def test_validate_family_filter(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # (5) only drafts whose hypothesis is csrf; same path for every family here.
    for n, fam in (("1", "cmdi"), ("2", "csrf"), ("3", "xss"), ("4", "idor"), ("5", "csrf"),
                   ("6", "sqli")):
        _seed_draft(memory, n, "/action", family=fam)
    run_validate_csrf(_deps(memory), identity="A", points=[_pt()])
    assert validate_spy.finding_ids == ["fd_2", "fd_5"]
    assert validate_spy.endpoint_ids == ["ep_2", "ep_5"]


def test_validate_only_drafts(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/action", status="validated")
    _seed_draft(memory, "2", "/action", status="retracted")
    _seed_draft(memory, "3", "/action")
    run_validate_csrf(_deps(memory), identity="A", points=[_pt()])
    assert validate_spy.finding_ids == ["fd_3"]


def test_validate_missing_hypothesis_or_endpoint(memory: Memory,
                                                 validate_spy: _ValidateSpy) -> None:
    memory.add_finding(_draft("fd_1", "hy_missing"))              # no hypothesis
    memory.add_hypothesis(_hyp("hy_2", "ep_missing"))
    memory.add_finding(_draft("fd_2", "hy_2"))                    # hypothesis, no endpoint
    _seed_draft(memory, "3", "/action")
    run_validate_csrf(_deps(memory), identity="A", points=[_pt()])
    assert validate_spy.finding_ids == ["fd_3"]


def test_validate_matches_on_path_only(memory: Memory, validate_spy: _ValidateSpy) -> None:
    action, other = _pt("/action", "a"), _pt("/other", "o")
    _seed_draft(memory, "1", "/action", "f")
    _seed_draft(memory, "2", "/action", "z")
    _seed_draft(memory, "3", "/action", None)
    _seed_draft(memory, "4", "/other", "f")
    _seed_draft(memory, "5", "/third", "f")
    _seed_draft(memory, "6", "/action/x", "f")   # exact path only: no prefix match
    _seed_draft(memory, "7", "/action/", "f")    # no trailing-slash folding
    run_validate_csrf(_deps(memory), identity="A", points=[action, other])
    assert validate_spy.finding_ids == ["fd_1", "fd_2", "fd_3", "fd_4"]
    assert validate_spy.points == [action, action, action, other]


def test_validate_unconfigured_path_no_call(memory: Memory,
                                            validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/other", "f")
    assert run_validate_csrf(_deps(memory), identity="A", points=[_pt()]) == []
    assert validate_spy.calls == []


def test_validate_ignores_tested_for(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # The endpoint of a draft is normally tested_for csrf (the hunt froze it): still validated.
    _seed_draft(memory, "1", "/action", tested_for=["csrf"])
    _seed_draft(memory, "2", "/action", tested_for=[])
    run_validate_csrf(_deps(memory), identity="A", points=[_pt()])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]


def test_validate_last_wins(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/action", "f")
    first, last = _pt(tag="first"), _pt(tag="last", method="POST")
    run_validate_csrf(_deps(memory), identity="A", points=[first, _pt("/other"), last])
    assert validate_spy.points == [last]


@pytest.mark.parametrize("identity", [None, "A", "B"])
def test_validate_forwarded_arguments(memory: Memory, validate_spy: _ValidateSpy,
                                      identity: str | None) -> None:
    # (6)/(9) persist_unprobed NEVER passed (default True), no max_steps; identity verbatim.
    draft = _seed_draft(memory, "1", "/action")
    point = _pt()
    deps = _deps(memory)
    run_validate_csrf(deps, identity=identity, points=[point])
    assert len(validate_spy.calls) == 1
    call = validate_spy.calls[0]
    assert set(call) == {"deps", "finding", "ep", "point", "identity"}
    assert call["deps"] is deps
    assert call["finding"] == draft
    assert call["ep"] == memory.endpoints()[0]
    assert call["point"] == point
    assert call["identity"] == identity
    default = inspect.signature(_REAL_VALIDATE).parameters["persist_unprobed"].default
    assert default is True


def test_validate_returns_outcome_findings_in_ledger_order(
    memory: Memory, validate_spy: _ValidateSpy,
) -> None:
    # (7) the finding of the outcome (NOT the draft), non-null only, in draft-id order.
    drafts = {n: _seed_draft(memory, n, "/action") for n in ("4", "2", "1", "3")}
    written = {n: _validated(d) for n, d in drafts.items()}
    validate_spy.results = {"fd_1": written["1"], "fd_2": None,
                            "fd_3": written["3"], "fd_4": written["4"]}
    out = run_validate_csrf(_deps(memory), identity="A", points=[_pt()])
    assert validate_spy.finding_ids == ["fd_1", "fd_2", "fd_3", "fd_4"]
    assert len(out) == 3
    assert all(got is want for got, want in
               zip(out, [written["1"], written["3"], written["4"]], strict=True))
    assert all(f.status == "validated" for f in out)
    assert [f.id for f in out] == ["fd_z", "fd_m", "fd_a"]  # NOT re-sorted by id


def test_validate_all_unprobed_returns_empty(memory: Memory,
                                             validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/action")
    _seed_draft(memory, "2", "/action")
    assert run_validate_csrf(_deps(memory), identity="A", points=[_pt()]) == []
    assert len(validate_spy.calls) == 2


def test_validate_two_drafts_on_one_hypothesis(memory: Memory,
                                               validate_spy: _ValidateSpy) -> None:
    # Each draft is re-tested and returned, even when both hang off the same hypothesis.
    first = _seed_draft(memory, "1", "/action")
    second = memory.add_finding(_draft("fd_2", "hy_1"))
    written = {"fd_1": _validated(first), "fd_2": _validated(second)}
    validate_spy.results = dict(written)
    out = run_validate_csrf(_deps(memory), identity="A", points=[_pt()])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]
    assert validate_spy.endpoint_ids == ["ep_1", "ep_1"]
    assert len(out) == 2
    assert out[0] is written["fd_1"]
    assert out[1] is written["fd_2"]


# == _CsrfVertical and build_verticals ======================================================

_CFG: dict[str, object] = {"csrf": {"identity": "A", "points": [
    {"endpoint": "/action", "fields": {"f": "v"}, "success": "v", "restore": {"f": "v"}},
]}}


@pytest.mark.parametrize(("timing", "second_order"), [(False, False), (True, True)])
def test_build_verticals_csrf_needs_enable_mutation(timing: bool, second_order: bool) -> None:
    assert build_verticals(_CFG, enable_mutation=False, enable_timing=timing,
                           enable_second_order=second_order) == []
    verts = build_verticals(_CFG, enable_mutation=True, enable_timing=timing,
                            enable_second_order=second_order)
    assert [v.family for v in verts] == ["csrf"]
    vert = verts[0]
    assert isinstance(vert, _CsrfVertical)
    assert vert.mutating is True
    assert vert.identity == "A"
    assert vert.points == [_pt()]


def test_vertical_point_last_wins_and_path_matching() -> None:
    first, last, other = _pt(tag="first"), _pt(tag="last", method="POST"), _pt("/other")
    vert = _CsrfVertical("A", [first, other, last])
    assert vert._point(_ep("ep_1", "/action", "f")) == last
    assert vert._point(_ep("ep_2", "/action", "z")) == last     # param plays no part
    assert vert._point(_ep("ep_3", "/action", None)) == last
    assert vert._point(_ep("ep_4", "/other")) == other
    assert vert._point(_ep("ep_5", "/third", "f")) is None
    assert vert._point(_ep("ep_6", "/action/x", "f")) is None   # no prefix match
    assert vert._point(_ep("ep_7", "/action/", "f")) is None    # no trailing-slash folding


def test_vertical_leads_keep_matched_endpoints(memory: Memory) -> None:
    for eid, path, param in (("ep_3", "/other", "f"), ("ep_1", "/action", "f"),
                             ("ep_2", "/third", "f"), ("ep_4", "/action", None)):
        memory.add_endpoint(_ep(eid, path, param))
    # leads() ignores tested_for:
    memory.add_endpoint(_ep("ep_3", "/other", "f", tested_for=["csrf"]))
    vert = _CsrfVertical("A", [_pt("/action"), _pt("/other")])
    leads = vert.leads(memory)
    assert "csrf" in leads[1].endpoint.tested_for
    assert [lead.endpoint.id for lead in leads] == ["ep_1", "ep_3", "ep_4"]
    assert [lead.key for lead in leads] == ["csrf:GET:/action:f", "csrf:GET:/other:f",
                                            "csrf:GET:/action:"]
    assert leads[0].targets == ("https://example.test/action",)


@pytest.mark.parametrize(("feedback", "max_steps"), [((), None), (("v",), 2)])
def test_vertical_hunt_forwards_last_point(
    monkeypatch: pytest.MonkeyPatch, memory: Memory, feedback: tuple[str, ...],
    max_steps: int | None,
) -> None:
    spy = _HuntSpy()
    monkeypatch.setattr(verticals, "hunt_csrf_one", spy)
    vert = _CsrfVertical("B", [_pt(tag="first"), _pt(tag="last")])
    ep = _ep("ep_1", "/action", "f")
    deps = _deps(memory)
    vert.hunt(deps, Lead("csrf", ep, "k", (ep.url,)), feedback, max_steps=max_steps)
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["deps"] is deps
    assert call["ep"] == ep
    assert call["point"] == _pt(tag="last")
    assert call["identity"] == "B"
    assert tuple(call["feedback"]) == feedback
    assert call["max_steps"] == max_steps


@pytest.mark.parametrize(("persist", "max_steps"), [(True, None), (False, 3)])
def test_vertical_validate_forwards_last_point(
    monkeypatch: pytest.MonkeyPatch, memory: Memory, persist: bool, max_steps: int | None,
) -> None:
    spy = _ValidateSpy()
    monkeypatch.setattr(verticals, "validate_csrf_one", spy)
    vert = _CsrfVertical(None, [_pt(tag="first"), _pt(tag="last")])
    ep = _ep("ep_1", "/action", "f")
    draft = _draft("fd_1", "hy_1")
    deps = _deps(memory)
    vert.validate(deps, Lead("csrf", ep, "k", (ep.url,)), draft,
                  persist_unprobed=persist, max_steps=max_steps)
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["deps"] is deps
    assert call["finding"] == draft
    assert call["ep"] == ep
    assert call["point"] == _pt(tag="last")
    assert call["identity"] is None
    assert call["persist_unprobed"] is persist
    assert call["max_steps"] == max_steps
