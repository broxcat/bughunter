"""S1.5-4a — cmdi selection equivalence (PLAN §S1.5.4, I28).

Pins the SELECTION logic of ``run_hunt_cmdi`` / ``run_validate_cmdi`` and of
``_CmdiVertical._point`` (which endpoints/drafts reach a probe, with which point and which
keyword arguments, and what is returned), so a mutant of that logic turns a test red.

Technique (imposed by the PLAN): ``hunt_cmdi_one`` / ``validate_cmdi_one`` are replaced by
SPIES that record ``(deps, ep or finding, point, explicit kwargs)`` and return a hand-built
outcome. Nothing reaches a provider or the network: the deps object carries ONLY a tmp
``Memory`` (a missing spy would crash on ``deps.provider``) and an autouse fixture refuses any
socket connection (I9). Inert placeholders only (paths ``/c``, ``/d``; params ``p``, ``q``;
values ``v``) — no probe input of any kind.

Pinned points (PLAN §S1.5.4, cmdi): (1) ``tested_for`` filter; (2) ``(path, param)`` matching,
path alone insufficient; (3) endpoint without a point => no call; (4) last-wins in
``run_hunt_cmdi``, ``run_validate_cmdi`` AND ``Vertical._point``; (5) validate selection
(family, endpoint present, point matched); (6) ``persist_unprobed`` never passed, ``identity``
verbatim; (7) return value = non-null ``outcome.finding`` in selection order; (9) no
``max_steps``. Point (8) is sqli-only (no cmdi equivalent).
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
    CmdiPoint,
    FactsDigest,
    HuntOutcome,
    RuntimeDeps,
    ValidateOutcome,
    run_hunt_cmdi,
    run_validate_cmdi,
)
from bughunter.orchestrator.verticals import Lead, _CmdiVertical

_REAL_HUNT = pipeline.hunt_cmdi_one
_REAL_VALIDATE = pipeline.validate_cmdi_one
_DIGEST = FactsDigest(family="cmdi", probed=True, signal=True, fields=())
_UNPROBED = FactsDigest(family="cmdi", probed=False, signal=False, fields=())


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        pytest.fail("network access in a cmdi equivalence test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


# --- fixtures: placeholder ledger records --------------------------------------------------

def _ep(eid: str, path: str, param: str | None, *, tested_for: Sequence[str] = (),
        host: str = "example.test", auth: bool = True) -> Endpoint:
    params: list[dict[str, Any]] = [] if param is None else [{"name": param, "in": "query"}]
    return Endpoint(
        id=eid, ts="", method="GET", url=f"https://{host}{path}", host=host, path=path,
        params=params, auth=auth, source="test", tested_for=list(tested_for),
    )


def _hyp(hid: str, endpoint_id: str, family: str = "cmdi") -> Hypothesis:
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
    # ONLY a ledger: any attempt to reach a provider/tool/guard raises AttributeError.
    return cast(RuntimeDeps, SimpleNamespace(memory=memory))


def _bound(real: Callable[..., Any], args: tuple[Any, ...],
           kwargs: dict[str, Any]) -> dict[str, Any]:
    """The arguments EXPLICITLY passed, by parameter name (defaults NOT applied)."""
    return dict(inspect.signature(real).bind(*args, **kwargs).arguments)


@dataclass
class _HuntSpy:
    """Stands in for ``hunt_cmdi_one``: records each call, returns a hand-built outcome."""

    results: dict[str, Finding | None] = field(default_factory=dict)  # by endpoint id
    calls: list[dict[str, Any]] = field(default_factory=list)

    def __call__(self, *args: Any, **kwargs: Any) -> HuntOutcome:
        bound = _bound(_REAL_HUNT, args, kwargs)
        self.calls.append(bound)
        ep = bound["ep"]
        assert isinstance(ep, Endpoint)
        # Realistic: probed means a hypothesis was written; positive iff a draft came out.
        finding = self.results.get(ep.id)
        return HuntOutcome(ep.id, "cmdi", probed=True, positive=finding is not None,
                           hypothesis=_hyp(f"hy_{ep.id}", ep.id), finding=finding,
                           digest=_DIGEST)

    @property
    def endpoint_ids(self) -> list[str]:
        return [c["ep"].id for c in self.calls]

    @property
    def points(self) -> list[CmdiPoint]:
        return [c["point"] for c in self.calls]


@dataclass
class _ValidateSpy:
    """Stands in for ``validate_cmdi_one``: records each call, returns a hand-built outcome."""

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
        return ValidateOutcome(finding.id, "cmdi", probed=probed, confirmed=probed,
                               finding=written,
                               digest=_DIGEST if probed else _UNPROBED)

    @property
    def finding_ids(self) -> list[str]:
        return [c["finding"].id for c in self.calls]

    @property
    def endpoint_ids(self) -> list[str]:
        return [c["ep"].id for c in self.calls]

    @property
    def points(self) -> list[CmdiPoint]:
        return [c["point"] for c in self.calls]


@pytest.fixture
def hunt_spy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_HuntSpy]:
    spy = _HuntSpy()
    monkeypatch.setattr(pipeline, "hunt_cmdi_one", spy)
    yield spy


@pytest.fixture
def validate_spy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_ValidateSpy]:
    spy = _ValidateSpy()
    monkeypatch.setattr(pipeline, "validate_cmdi_one", spy)
    yield spy


@pytest.fixture
def memory(tmp_path: Path) -> Memory:
    return Memory(tmp_path / "state")


_REMAP = {"fd_1": "fd_z", "fd_2": "fd_q", "fd_3": "fd_m", "fd_4": "fd_a"}


def _validated(draft: Finding) -> Finding:
    """A DISTINCT object standing for the finding written by the validator. Its id is
    remapped so that sorting the result by id would visibly reorder it."""
    return replace(draft, id=_REMAP[draft.id], status="validated")


# --- run_hunt_cmdi -------------------------------------------------------------------------

def test_hunt_tested_for_filter(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (1) already tested for cmdi => skipped; tested for OTHER families => hunted.
    memory.add_endpoint(_ep("ep_3", "/c", "p", tested_for=["xss", "sqli"]))
    memory.add_endpoint(_ep("ep_1", "/c", "p", tested_for=["cmdi"]))
    memory.add_endpoint(_ep("ep_2", "/c", "p", tested_for=["idor", "cmdi", "csrf"]))
    memory.add_endpoint(_ep("ep_4", "/c", "p"))
    memory.add_endpoint(_ep("ep_5", "/c", "p", auth=False))
    run_hunt_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert hunt_spy.endpoint_ids == ["ep_3", "ep_4", "ep_5"]  # auth plays no part


def test_hunt_tested_for_folds_last_wins(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # The CURRENT (folded) record decides: a later tested_for=["cmdi"] freezes the endpoint.
    memory.add_endpoint(_ep("ep_1", "/c", "p"))
    memory.add_endpoint(_ep("ep_1", "/c", "p", tested_for=["cmdi"]))
    memory.add_endpoint(_ep("ep_2", "/c", "p", tested_for=["cmdi"]))
    memory.add_endpoint(_ep("ep_2", "/c", "p", tested_for=["xss"]))
    run_hunt_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert hunt_spy.endpoint_ids == ["ep_2"]


def test_hunt_matches_path_and_param(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (2) two params on the same path = two calls, each with ITS point; (3) no point => no call.
    p_point = CmdiPoint("/c", "p", extra_params={"k": "for-p"})
    q_point = CmdiPoint("/c", "q", extra_params={"k": "for-q"})
    memory.add_endpoint(_ep("ep_1", "/c", "q"))
    memory.add_endpoint(_ep("ep_2", "/c", "p"))
    memory.add_endpoint(_ep("ep_3", "/c", "z"))   # path configured, param not => no call
    memory.add_endpoint(_ep("ep_4", "/d", "p"))   # param configured, path not => no call
    memory.add_endpoint(_ep("ep_5", "/c", None))  # no recorded param => no call
    memory.add_endpoint(_ep("ep_7", "/c/x", "p"))  # exact path only: no prefix match
    memory.add_endpoint(_ep("ep_8", "/c/", "p"))   # no trailing-slash folding
    memory.add_endpoint(_ep("ep_9", "/c", "P"))    # param is case-sensitive
    memory.add_endpoint(_ep("ep_6", "/e", "p"))   # nothing configured => no call
    run_hunt_cmdi(_deps(memory), identity="A", points=[p_point, q_point])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2"]
    assert hunt_spy.points == [q_point, p_point]


def test_hunt_path_alone_is_not_enough(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/c", "q"))
    run_hunt_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert hunt_spy.calls == []


def test_hunt_param_is_the_first_recorded_one(memory: Memory, hunt_spy: _HuntSpy) -> None:
    ep = replace(_ep("ep_1", "/c", "q"), params=[{"name": "q"}, {"name": "p"}])
    memory.add_endpoint(ep)
    run_hunt_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert hunt_spy.calls == []


def test_hunt_same_point_on_two_hosts_is_hunted_twice(memory: Memory,
                                                      hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_2", "/c", "p", host="b.example.test"))
    memory.add_endpoint(_ep("ep_1", "/c", "p", host="a.example.test"))
    point = CmdiPoint("/c", "p")
    run_hunt_cmdi(_deps(memory), identity="A", points=[point])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2"]
    assert hunt_spy.points == [point, point]


def test_hunt_no_points_no_call(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/c", "p"))
    assert run_hunt_cmdi(_deps(memory), identity="A", points=[]) == []
    assert hunt_spy.calls == []


def test_hunt_last_wins(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (4) duplicate (endpoint, param): the LAST configured point is the one passed.
    memory.add_endpoint(_ep("ep_1", "/c", "p"))
    first = CmdiPoint("/c", "p", extra_params={"k": "first"})
    last = CmdiPoint("/c", "p", method="POST", extra_params={"k": "last"})
    run_hunt_cmdi(_deps(memory), identity="A", points=[first, CmdiPoint("/c", "q"), last])
    assert hunt_spy.points == [last]


@pytest.mark.parametrize("identity", [None, "A", "B"])
def test_hunt_forwarded_arguments(memory: Memory, hunt_spy: _HuntSpy,
                                  identity: str | None) -> None:
    # (6)/(9) deps + the LEDGER endpoint + the point; identity verbatim; NOTHING else
    # (no feedback, no max_steps — every other parameter keeps its default).
    memory.add_endpoint(_ep("ep_1", "/c", "p"))
    point = CmdiPoint("/c", "p")
    deps = _deps(memory)
    run_hunt_cmdi(deps, identity=identity, points=[point])
    assert len(hunt_spy.calls) == 1
    call = hunt_spy.calls[0]
    assert set(call) == {"deps", "ep", "point", "identity"}
    assert call["deps"] is deps
    assert call["ep"] == memory.endpoints()[0]
    assert call["point"] == point
    assert call["identity"] == identity


def test_hunt_returns_non_null_findings_in_selection_order(memory: Memory,
                                                           hunt_spy: _HuntSpy) -> None:
    # (7) exactly the non-null outcome.finding objects, in selection (endpoint id) order.
    for eid in ("ep_4", "ep_2", "ep_1", "ep_3"):
        memory.add_endpoint(_ep(eid, "/c", "p"))
    # f1 and f3 share a hypothesis: both are returned (no dedupe by hypothesis).
    f1, f3, f4 = _draft("fd_x", "hy_1"), _draft("fd_y", "hy_1"), _draft("fd_a", "hy_4")
    hunt_spy.results.update({"ep_1": f1, "ep_2": None, "ep_3": f3, "ep_4": f4})
    out = run_hunt_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2", "ep_3", "ep_4"]
    assert len(out) == 3
    assert all(got is want for got, want in zip(out, [f1, f3, f4], strict=True))


def test_hunt_all_unprobed_returns_empty(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/c", "p"))
    memory.add_endpoint(_ep("ep_2", "/c", "p"))
    assert run_hunt_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")]) == []
    assert len(hunt_spy.calls) == 2


# --- run_validate_cmdi ---------------------------------------------------------------------

def _seed_draft(memory: Memory, n: str, path: str, param: str | None, *,
                family: str = "cmdi", tested_for: Sequence[str] = ("cmdi",),
                status: str = "draft") -> Finding:
    memory.add_endpoint(_ep(f"ep_{n}", path, param, tested_for=tested_for))
    memory.add_hypothesis(_hyp(f"hy_{n}", f"ep_{n}", family))
    return memory.add_finding(_draft(f"fd_{n}", f"hy_{n}", status=status))


def test_validate_family_filter(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # (5) only drafts whose hypothesis is cmdi — same (path, param) for every family here.
    for n, fam in (("1", "xss"), ("2", "cmdi"), ("3", "sqli"), ("4", "idor"), ("5", "cmdi"),
                   ("6", "csrf")):
        _seed_draft(memory, n, "/c", "p", family=fam)
    run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert validate_spy.finding_ids == ["fd_2", "fd_5"]
    assert validate_spy.endpoint_ids == ["ep_2", "ep_5"]


def test_validate_only_drafts(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/c", "p", status="validated")
    _seed_draft(memory, "2", "/c", "p", status="retracted")
    _seed_draft(memory, "3", "/c", "p")
    run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert validate_spy.finding_ids == ["fd_3"]


def test_validate_missing_hypothesis_or_endpoint(memory: Memory,
                                                 validate_spy: _ValidateSpy) -> None:
    memory.add_finding(_draft("fd_1", "hy_missing"))              # no hypothesis
    memory.add_hypothesis(_hyp("hy_2", "ep_missing"))
    memory.add_finding(_draft("fd_2", "hy_2"))                    # hypothesis, no endpoint
    _seed_draft(memory, "3", "/c", "p")
    run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert validate_spy.finding_ids == ["fd_3"]


def test_validate_matches_path_and_param(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # (2) NOT path-only: a draft on (/c, z) is skipped although /c is configured.
    p_point = CmdiPoint("/c", "p", extra_params={"k": "for-p"})
    q_point = CmdiPoint("/c", "q", extra_params={"k": "for-q"})
    _seed_draft(memory, "1", "/c", "q")
    _seed_draft(memory, "2", "/c", "p")
    _seed_draft(memory, "3", "/c", "z")
    _seed_draft(memory, "4", "/d", "p")
    _seed_draft(memory, "5", "/c", None)
    _seed_draft(memory, "6", "/c/x", "p")   # exact path only: no prefix match
    _seed_draft(memory, "7", "/c/", "p")    # no trailing-slash folding
    _seed_draft(memory, "8", "/c", "P")     # param is case-sensitive
    run_validate_cmdi(_deps(memory), identity="A", points=[p_point, q_point])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]
    assert validate_spy.points == [q_point, p_point]


def test_validate_path_alone_is_not_enough(memory: Memory,
                                           validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/c", "q")
    assert run_validate_cmdi(_deps(memory), identity="A",
                             points=[CmdiPoint("/c", "p")]) == []
    assert validate_spy.calls == []


def test_validate_ignores_tested_for(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # A draft's endpoint is normally tested_for cmdi (the hunt froze it): still validated.
    _seed_draft(memory, "1", "/c", "p", tested_for=["cmdi"])
    _seed_draft(memory, "2", "/c", "p", tested_for=[])
    run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]


def test_validate_last_wins(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/c", "p")
    first = CmdiPoint("/c", "p", extra_params={"k": "first"})
    last = CmdiPoint("/c", "p", method="POST", extra_params={"k": "last"})
    run_validate_cmdi(_deps(memory), identity="A", points=[first, CmdiPoint("/c", "q"), last])
    assert validate_spy.points == [last]


@pytest.mark.parametrize("identity", [None, "A", "B"])
def test_validate_forwarded_arguments(memory: Memory, validate_spy: _ValidateSpy,
                                      identity: str | None) -> None:
    # (6)/(9) persist_unprobed NEVER passed (default True), no max_steps; identity verbatim.
    draft = _seed_draft(memory, "1", "/c", "p")
    point = CmdiPoint("/c", "p")
    deps = _deps(memory)
    run_validate_cmdi(deps, identity=identity, points=[point])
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


def test_validate_returns_outcome_findings_in_selection_order(
    memory: Memory, validate_spy: _ValidateSpy,
) -> None:
    # (7) the outcome's finding (NOT the draft), non-null only, in draft-id order.
    drafts = {n: _seed_draft(memory, n, "/c", "p") for n in ("4", "2", "1", "3")}
    written = {n: _validated(d) for n, d in drafts.items()}
    validate_spy.results.update({"fd_1": written["1"], "fd_2": None,
                                 "fd_3": written["3"], "fd_4": written["4"]})
    out = run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert validate_spy.finding_ids == ["fd_1", "fd_2", "fd_3", "fd_4"]
    assert len(out) == 3
    assert all(got is want for got, want in
               zip(out, [written["1"], written["3"], written["4"]], strict=True))
    assert all(f.status == "validated" for f in out)
    assert [f.id for f in out] == ["fd_z", "fd_m", "fd_a"]  # NOT re-sorted by id


def test_validate_all_dropped_returns_empty(memory: Memory,
                                            validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/c", "p")
    _seed_draft(memory, "2", "/c", "p")
    assert run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")]) == []
    assert len(validate_spy.calls) == 2


def test_validate_two_drafts_on_one_hypothesis(memory: Memory,
                                               validate_spy: _ValidateSpy) -> None:
    # Each draft is re-tested and returned, even when both hang off the same hypothesis.
    first = _seed_draft(memory, "1", "/c", "p")
    second = memory.add_finding(_draft("fd_2", "hy_1"))
    written = {"fd_1": _validated(first), "fd_2": _validated(second)}
    validate_spy.results = dict(written)
    out = run_validate_cmdi(_deps(memory), identity="A", points=[CmdiPoint("/c", "p")])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]
    assert validate_spy.endpoint_ids == ["ep_1", "ep_1"]
    assert len(out) == 2
    assert out[0] is written["fd_1"]
    assert out[1] is written["fd_2"]


# --- Vertical._point (and its hunt/validate forwarding) ------------------------------------

def test_vertical_point_last_wins_and_pair_matching() -> None:
    first = CmdiPoint("/c", "p", extra_params={"k": "first"})
    q_point = CmdiPoint("/c", "q")
    last = CmdiPoint("/c", "p", method="POST", extra_params={"k": "last"})
    vert = _CmdiVertical("A", [first, q_point, last])
    assert vert._point(_ep("ep_1", "/c", "p")) == last
    assert vert._point(_ep("ep_2", "/c", "q")) == q_point
    assert vert._point(_ep("ep_3", "/c", "z")) is None   # path alone is not enough
    assert vert._point(_ep("ep_4", "/d", "p")) is None
    assert vert._point(_ep("ep_5", "/c", None)) is None
    assert vert._point(_ep("ep_6", "/c/x", "p")) is None   # no prefix match
    assert vert._point(_ep("ep_7", "/c/", "p")) is None    # no trailing-slash folding
    assert vert._point(_ep("ep_8", "/c", "P")) is None     # param is case-sensitive


def test_vertical_leads_select_matched_endpoints(memory: Memory) -> None:
    for eid, path, param in (("ep_3", "/c", "q"), ("ep_1", "/c", "p"), ("ep_2", "/c", "z"),
                             ("ep_4", "/d", "p")):
        memory.add_endpoint(_ep(eid, path, param))
    memory.add_endpoint(_ep("ep_3", "/c", "q", tested_for=["cmdi"]))  # leads() ignores tested_for
    vert = _CmdiVertical("A", [CmdiPoint("/c", "p"), CmdiPoint("/c", "q")])
    leads = vert.leads(memory)
    assert "cmdi" in leads[1].endpoint.tested_for
    assert [lead.endpoint.id for lead in leads] == ["ep_1", "ep_3"]
    assert [lead.key for lead in leads] == ["cmdi:GET:/c:p", "cmdi:GET:/c:q"]
    assert [lead.targets for lead in leads] == [(lead.endpoint.url,) for lead in leads]
    assert leads[0].targets == ("https://example.test/c",)


@pytest.mark.parametrize(("feedback", "max_steps"), [((), None), (("v",), 2)])
def test_vertical_hunt_forwards_last_point(
    monkeypatch: pytest.MonkeyPatch, memory: Memory, feedback: tuple[str, ...],
    max_steps: int | None,
) -> None:
    spy = _HuntSpy()
    monkeypatch.setattr(verticals, "hunt_cmdi_one", spy)
    first = CmdiPoint("/c", "p", extra_params={"k": "first"})
    last = CmdiPoint("/c", "p", extra_params={"k": "last"})
    vert = _CmdiVertical("B", [first, last])
    ep = _ep("ep_1", "/c", "p")
    deps = _deps(memory)
    vert.hunt(deps, Lead("cmdi", ep, "k", (ep.url,)), feedback, max_steps=max_steps)
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["deps"] is deps
    assert call["ep"] == ep
    assert call["point"] == last
    assert call["identity"] == "B"
    assert tuple(call["feedback"]) == feedback
    assert call["max_steps"] == max_steps


@pytest.mark.parametrize(("persist", "max_steps"), [(True, None), (False, 3)])
def test_vertical_validate_forwards_last_point(
    monkeypatch: pytest.MonkeyPatch, memory: Memory, persist: bool, max_steps: int | None,
) -> None:
    spy = _ValidateSpy()
    monkeypatch.setattr(verticals, "validate_cmdi_one", spy)
    first = CmdiPoint("/c", "p", extra_params={"k": "first"})
    last = CmdiPoint("/c", "p", extra_params={"k": "last"})
    vert = _CmdiVertical(None, [first, last])
    ep = _ep("ep_1", "/c", "p")
    draft = _draft("fd_1", "hy_1")
    deps = _deps(memory)
    vert.validate(deps, Lead("cmdi", ep, "k", (ep.url,)), draft,
                  persist_unprobed=persist, max_steps=max_steps)
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["deps"] is deps
    assert call["finding"] == draft
    assert call["ep"] == ep
    assert call["point"] == last
    assert call["identity"] is None
    assert call["persist_unprobed"] is persist
    assert call["max_steps"] == max_steps
