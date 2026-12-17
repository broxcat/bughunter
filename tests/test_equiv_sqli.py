"""S1.5-4c — sqli routing equivalence (PLAN §S1.5.4, I28).

Pins the ROUTING logic of ``run_hunt_sqli`` / ``run_validate_sqli``, of ``_SqliVertical`` and
of the sqli branch of ``build_verticals``: which endpoints/drafts reach a probe, with which
point and which keyword arguments, and what is returned. A mutant of that logic turns a test
red.

Technique (imposed by the PLAN): ``hunt_sqli_one`` / ``validate_sqli_one`` are replaced by
SPIES (in ``orchestrator.pipeline`` for ``run_*`` and in ``orchestrator.verticals`` for the
vertical) that record the explicitly passed arguments and return a hand-built outcome.
Nothing reaches a provider or the network: the deps object carries ONLY a tmp ``Memory`` (a
missing spy would crash on ``deps.provider``) and an autouse fixture refuses any socket
connection (I9). Inert placeholders only: reader path ``/r``, setter path ``/w``, params
``p``/``q``/``z``, value ``v``. No probe input of any kind.

Pinned points (PLAN §S1.5.4, sqli): (1) ``tested_for`` filter; (2) ``(path, param)``
matching, path alone insufficient; (3) endpoint without a point: no call; (4) last-wins in
``run_hunt_sqli``, ``run_validate_sqli`` AND ``Vertical._point``; (5) validate routing
(family, endpoint present, point matched); (6) ``persist_unprobed`` never passed,
``identity`` verbatim; (7) return value = non-null ``outcome.finding`` in ledger order;
(8) second-order gate in BOTH ``run_*`` (setter point skipped, endpoint not frozen, draft left
as is, unless ``enable_second_order``), ``enable_timing``/``enable_second_order`` forwarded
verbatim, last-wins taken over the UNFILTERED point list in ``run_*`` versus the setter points
filtered out up front by ``build_verticals`` (current behaviour, pinned as is), ``mutating``
iff at least one live setter; (9) no ``max_steps`` and no ``feedback`` from ``run_*``.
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
    FactsDigest,
    HuntOutcome,
    RuntimeDeps,
    SqliPoint,
    SqliSetter,
    ValidateOutcome,
    run_hunt_sqli,
    run_validate_sqli,
)
from bughunter.orchestrator.verticals import Lead, _SqliVertical, build_verticals

_REAL_HUNT = pipeline.hunt_sqli_one
_REAL_VALIDATE = pipeline.validate_sqli_one
_DIGEST = FactsDigest(family="sqli", probed=True, signal=True, fields=())
_UNPROBED = FactsDigest(family="sqli", probed=False, signal=False, fields=())
_SETTER = SqliSetter("/w", "p", extra_params={"k": "v"})
_FLAGS = [(False, False), (True, False), (False, True), (True, True)]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        pytest.fail("network access in an sqli equivalence test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


# == fixtures: placeholder ledger records ===================================================

def _ep(eid: str, path: str, param: str | None, *, tested_for: Sequence[str] = (),
        host: str = "example.test", auth: bool = True) -> Endpoint:
    params: list[dict[str, Any]] = [] if param is None else [{"name": param, "in": "query"}]
    return Endpoint(
        id=eid, ts="", method="GET", url=f"https://{host}{path}", host=host, path=path,
        params=params, auth=auth, source="test", tested_for=list(tested_for),
    )


def _hyp(hid: str, endpoint_id: str, family: str = "sqli") -> Hypothesis:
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
    """Stands in for ``hunt_sqli_one``: records each call, returns a hand-built outcome."""

    results: dict[str, Finding | None] = field(default_factory=dict)  # by endpoint id
    calls: list[dict[str, Any]] = field(default_factory=list)

    def __call__(self, *args: Any, **kwargs: Any) -> HuntOutcome:
        bound = _bound(_REAL_HUNT, args, kwargs)
        self.calls.append(bound)
        ep = bound["ep"]
        assert isinstance(ep, Endpoint)
        # Realistic: probed means a hypothesis was written; positive iff a draft came out.
        finding = self.results.get(ep.id)
        return HuntOutcome(ep.id, "sqli", probed=True, positive=finding is not None,
                           hypothesis=_hyp(f"hy_{ep.id}", ep.id), finding=finding,
                           digest=_DIGEST)

    @property
    def endpoint_ids(self) -> list[str]:
        return [c["ep"].id for c in self.calls]

    @property
    def points(self) -> list[SqliPoint]:
        return [c["point"] for c in self.calls]


@dataclass
class _ValidateSpy:
    """Stands in for ``validate_sqli_one``: records each call, returns a hand-built outcome."""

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
        return ValidateOutcome(finding.id, "sqli", probed=probed, confirmed=probed,
                               finding=written,
                               digest=_DIGEST if probed else _UNPROBED)

    @property
    def finding_ids(self) -> list[str]:
        return [c["finding"].id for c in self.calls]

    @property
    def endpoint_ids(self) -> list[str]:
        return [c["ep"].id for c in self.calls]

    @property
    def points(self) -> list[SqliPoint]:
        return [c["point"] for c in self.calls]


@pytest.fixture
def hunt_spy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_HuntSpy]:
    spy = _HuntSpy()
    monkeypatch.setattr(pipeline, "hunt_sqli_one", spy)
    yield spy


@pytest.fixture
def validate_spy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_ValidateSpy]:
    spy = _ValidateSpy()
    monkeypatch.setattr(pipeline, "validate_sqli_one", spy)
    yield spy


@pytest.fixture
def memory(tmp_path: Path) -> Memory:
    return Memory(tmp_path / "state")


def _ledger_bytes(memory: Memory) -> tuple[bytes, bytes, bytes]:
    def read(path: Path) -> bytes:
        return path.read_bytes() if path.exists() else b""

    return (read(memory.endpoints_path), read(memory.hypotheses_path),
            read(memory.findings_path))


# == run_hunt_sqli ==========================================================================

def test_hunt_tested_for_filter(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (1) already tested for sqli: skipped; tested for OTHER families only: hunted.
    memory.add_endpoint(_ep("ep_3", "/r", "p", tested_for=["cmdi", "xss"]))
    memory.add_endpoint(_ep("ep_1", "/r", "p", tested_for=["sqli"]))
    memory.add_endpoint(_ep("ep_2", "/r", "p", tested_for=["idor", "sqli", "csrf"]))
    memory.add_endpoint(_ep("ep_4", "/r", "p"))
    memory.add_endpoint(_ep("ep_5", "/r", "p", auth=False))
    run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert hunt_spy.endpoint_ids == ["ep_3", "ep_4", "ep_5"]  # auth plays no part


def test_hunt_tested_for_folds_last_wins(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # The CURRENT (folded) record decides.
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    memory.add_endpoint(_ep("ep_1", "/r", "p", tested_for=["sqli"]))
    memory.add_endpoint(_ep("ep_2", "/r", "p", tested_for=["sqli"]))
    memory.add_endpoint(_ep("ep_2", "/r", "p", tested_for=["xss"]))
    run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert hunt_spy.endpoint_ids == ["ep_2"]


def test_hunt_matches_path_and_param(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (2) two params on the same path = two calls, each with ITS point; (3) no point, no call.
    p_point = SqliPoint("/r", "p", extra_params={"k": "for-p"})
    q_point = SqliPoint("/r", "q", extra_params={"k": "for-q"})
    memory.add_endpoint(_ep("ep_1", "/r", "q"))
    memory.add_endpoint(_ep("ep_2", "/r", "p"))
    memory.add_endpoint(_ep("ep_3", "/r", "z"))   # path configured, param not: no call
    memory.add_endpoint(_ep("ep_4", "/d", "p"))   # param configured, path not: no call
    memory.add_endpoint(_ep("ep_5", "/r", None))  # no recorded param: no call
    memory.add_endpoint(_ep("ep_7", "/r/x", "p"))  # exact path only: no prefix match
    memory.add_endpoint(_ep("ep_8", "/r/", "p"))   # no trailing-slash folding
    memory.add_endpoint(_ep("ep_9", "/r", "P"))    # param is case-sensitive
    memory.add_endpoint(_ep("ep_6", "/e", "p"))   # nothing configured: no call
    run_hunt_sqli(_deps(memory), identity="A", points=[p_point, q_point])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2"]
    assert hunt_spy.points == [q_point, p_point]


def test_hunt_path_alone_is_not_enough(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/r", "q"))
    run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert hunt_spy.calls == []


def test_hunt_param_is_the_first_recorded_one(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(replace(_ep("ep_1", "/r", "q"), params=[{"name": "q"}, {"name": "p"}]))
    run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert hunt_spy.calls == []


def test_hunt_same_point_on_two_hosts_is_hunted_twice(memory: Memory,
                                                      hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_2", "/r", "p", host="b.example.test"))
    memory.add_endpoint(_ep("ep_1", "/r", "p", host="a.example.test"))
    point = SqliPoint("/r", "p")
    run_hunt_sqli(_deps(memory), identity="A", points=[point])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2"]
    assert hunt_spy.points == [point, point]


def test_hunt_no_points_no_call(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    assert run_hunt_sqli(_deps(memory), identity="A", points=[]) == []
    assert hunt_spy.calls == []


def test_hunt_last_wins(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (4) duplicate (endpoint, param): the LAST configured point is the one passed.
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    first = SqliPoint("/r", "p", extra_params={"k": "first"})
    last = SqliPoint("/r", "p", method="POST", extra_params={"k": "last"})
    run_hunt_sqli(_deps(memory), identity="A", points=[first, SqliPoint("/r", "q"), last])
    assert hunt_spy.points == [last]


@pytest.mark.parametrize("identity", [None, "A"])
@pytest.mark.parametrize(("timing", "second_order"), _FLAGS)
def test_hunt_forwarded_arguments(memory: Memory, hunt_spy: _HuntSpy, identity: str | None,
                                  timing: bool, second_order: bool) -> None:
    # (6)/(8)/(9) deps + LEDGER endpoint + point; identity and BOTH flags verbatim; nothing
    # else (no feedback, no max_steps). A plain point is hunted whatever the flags.
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    point = SqliPoint("/r", "p")
    deps = _deps(memory)
    run_hunt_sqli(deps, identity=identity, points=[point], enable_timing=timing,
                  enable_second_order=second_order)
    assert len(hunt_spy.calls) == 1
    call = hunt_spy.calls[0]
    assert set(call) == {"deps", "ep", "point", "identity", "enable_timing",
                         "enable_second_order"}
    assert call["deps"] is deps
    assert call["ep"] == memory.endpoints()[0]
    assert call["point"] == point
    assert call["identity"] == identity
    assert call["enable_timing"] is timing
    assert call["enable_second_order"] is second_order


def test_hunt_flag_defaults_are_off(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert hunt_spy.calls[0]["enable_timing"] is False
    assert hunt_spy.calls[0]["enable_second_order"] is False


@pytest.mark.parametrize("timing", [False, True])
def test_hunt_second_order_gate_off(memory: Memory, hunt_spy: _HuntSpy, timing: bool) -> None:
    # (8) a setter point is skipped (no call) without enable_second_order, the endpoint is NOT
    # frozen (ledger untouched by run_hunt_sqli); a plain point in the same run is still hunted.
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    memory.add_endpoint(_ep("ep_2", "/r", "q"))
    before = _ledger_bytes(memory)
    plain = SqliPoint("/r", "q")
    run_hunt_sqli(_deps(memory), identity="A", enable_timing=timing,
                  points=[SqliPoint("/r", "p", setter=_SETTER), plain])
    assert hunt_spy.endpoint_ids == ["ep_2"]
    assert hunt_spy.points == [plain]
    assert _ledger_bytes(memory) == before
    assert all("sqli" not in ep.tested_for for ep in memory.endpoints())


@pytest.mark.parametrize("timing", [False, True])
def test_hunt_second_order_gate_on(memory: Memory, hunt_spy: _HuntSpy, timing: bool) -> None:
    # (8) with the flag the setter point is hunted; reader endpoint + setter passed through.
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    point = SqliPoint("/r", "p", method="GET", extra_params={"k": "v"}, setter=_SETTER)
    run_hunt_sqli(_deps(memory), identity="A", points=[point], enable_timing=timing,
                  enable_second_order=True)
    assert hunt_spy.endpoint_ids == ["ep_1"]
    call = hunt_spy.calls[0]
    assert call["point"] == point
    assert call["point"].setter == SqliSetter("/w", "p", "POST", {"k": "v"})
    assert call["ep"].path == "/r"
    assert call["enable_second_order"] is True
    assert call["enable_timing"] is timing


def test_hunt_last_wins_over_unfiltered_points(memory: Memory, hunt_spy: _HuntSpy) -> None:
    # (4)+(8) run_hunt_sqli resolves last-wins BEFORE the gate: a later setter point for the
    # same key shadows an earlier plain one, so with the flag off NOTHING is hunted.
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    plain = SqliPoint("/r", "p", extra_params={"k": "plain"})
    second = SqliPoint("/r", "p", extra_params={"k": "second"}, setter=_SETTER)
    run_hunt_sqli(_deps(memory), identity="A", points=[plain, second])
    assert hunt_spy.calls == []
    run_hunt_sqli(_deps(memory), identity="A", points=[second, plain])
    assert hunt_spy.points == [plain]
    run_hunt_sqli(_deps(memory), identity="A", points=[plain, second],
                  enable_second_order=True)
    assert hunt_spy.points == [plain, second]


def test_hunt_returns_non_null_findings_in_ledger_order(memory: Memory,
                                                        hunt_spy: _HuntSpy) -> None:
    # (7) exactly the non-null outcome.finding objects, in endpoint id order.
    for eid in ("ep_4", "ep_2", "ep_1", "ep_3"):
        memory.add_endpoint(_ep(eid, "/r", "p"))
    # f1 and f3 share a hypothesis: both are returned (no dedupe by hypothesis).
    f1, f3, f4 = _draft("fd_x", "hy_1"), _draft("fd_y", "hy_1"), _draft("fd_a", "hy_4")
    hunt_spy.results = {"ep_1": f1, "ep_2": None, "ep_3": f3, "ep_4": f4}
    out = run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert hunt_spy.endpoint_ids == ["ep_1", "ep_2", "ep_3", "ep_4"]
    assert len(out) == 3
    assert all(got is want for got, want in zip(out, [f1, f3, f4], strict=True))


def test_hunt_all_unprobed_returns_empty(memory: Memory, hunt_spy: _HuntSpy) -> None:
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    memory.add_endpoint(_ep("ep_2", "/r", "p"))
    assert run_hunt_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")]) == []
    assert len(hunt_spy.calls) == 2


# == run_validate_sqli ======================================================================

def _seed_draft(memory: Memory, n: str, path: str, param: str | None, *,
                family: str = "sqli", tested_for: Sequence[str] = ("sqli",),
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
    # (5) only drafts whose hypothesis is sqli; same (path, param) for every family here.
    for n, fam in (("1", "cmdi"), ("2", "sqli"), ("3", "xss"), ("4", "idor"), ("5", "sqli"),
                   ("6", "csrf")):
        _seed_draft(memory, n, "/r", "p", family=fam)
    run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.finding_ids == ["fd_2", "fd_5"]
    assert validate_spy.endpoint_ids == ["ep_2", "ep_5"]


def test_validate_only_drafts(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/r", "p", status="validated")
    _seed_draft(memory, "2", "/r", "p", status="retracted")
    _seed_draft(memory, "3", "/r", "p")
    run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.finding_ids == ["fd_3"]


def test_validate_missing_hypothesis_or_endpoint(memory: Memory,
                                                 validate_spy: _ValidateSpy) -> None:
    memory.add_finding(_draft("fd_1", "hy_missing"))              # no hypothesis
    memory.add_hypothesis(_hyp("hy_2", "ep_missing"))
    memory.add_finding(_draft("fd_2", "hy_2"))                    # hypothesis, no endpoint
    _seed_draft(memory, "3", "/r", "p")
    run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.finding_ids == ["fd_3"]


def test_validate_matches_path_and_param(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # (2) NOT path-only: a draft on (/r, z) is skipped although /r is configured.
    p_point = SqliPoint("/r", "p", extra_params={"k": "for-p"})
    q_point = SqliPoint("/r", "q", extra_params={"k": "for-q"})
    _seed_draft(memory, "1", "/r", "q")
    _seed_draft(memory, "2", "/r", "p")
    _seed_draft(memory, "3", "/r", "z")
    _seed_draft(memory, "4", "/d", "p")
    _seed_draft(memory, "5", "/r", None)
    _seed_draft(memory, "6", "/r/x", "p")   # exact path only: no prefix match
    _seed_draft(memory, "7", "/r/", "p")    # no trailing-slash folding
    _seed_draft(memory, "8", "/r", "P")     # param is case-sensitive
    run_validate_sqli(_deps(memory), identity="A", points=[p_point, q_point])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]
    assert validate_spy.points == [q_point, p_point]


def test_validate_path_alone_is_not_enough(memory: Memory,
                                           validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/r", "q")
    assert run_validate_sqli(_deps(memory), identity="A",
                             points=[SqliPoint("/r", "p")]) == []
    assert validate_spy.calls == []


def test_validate_ignores_tested_for(memory: Memory, validate_spy: _ValidateSpy) -> None:
    # The endpoint of a draft is normally tested_for sqli (the hunt froze it): still validated.
    _seed_draft(memory, "1", "/r", "p", tested_for=["sqli"])
    _seed_draft(memory, "2", "/r", "p", tested_for=[])
    run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]


def test_validate_last_wins(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/r", "p")
    first = SqliPoint("/r", "p", extra_params={"k": "first"})
    last = SqliPoint("/r", "p", method="POST", extra_params={"k": "last"})
    run_validate_sqli(_deps(memory), identity="A", points=[first, SqliPoint("/r", "q"), last])
    assert validate_spy.points == [last]


@pytest.mark.parametrize("identity", [None, "A"])
@pytest.mark.parametrize(("timing", "second_order"), _FLAGS)
def test_validate_forwarded_arguments(memory: Memory, validate_spy: _ValidateSpy,
                                      identity: str | None, timing: bool,
                                      second_order: bool) -> None:
    # (6)/(8)/(9) persist_unprobed NEVER passed (default True), no max_steps; identity and
    # BOTH flags verbatim.
    draft = _seed_draft(memory, "1", "/r", "p")
    point = SqliPoint("/r", "p")
    deps = _deps(memory)
    run_validate_sqli(deps, identity=identity, points=[point], enable_timing=timing,
                      enable_second_order=second_order)
    assert len(validate_spy.calls) == 1
    call = validate_spy.calls[0]
    assert set(call) == {"deps", "finding", "ep", "point", "identity", "enable_timing",
                         "enable_second_order"}
    assert call["deps"] is deps
    assert call["finding"] == draft
    assert call["ep"] == memory.endpoints()[0]
    assert call["point"] == point
    assert call["identity"] == identity
    assert call["enable_timing"] is timing
    assert call["enable_second_order"] is second_order
    default = inspect.signature(_REAL_VALIDATE).parameters["persist_unprobed"].default
    assert default is True


def test_validate_flag_defaults_are_off(memory: Memory, validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/r", "p")
    run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.calls[0]["enable_timing"] is False
    assert validate_spy.calls[0]["enable_second_order"] is False


@pytest.mark.parametrize("timing", [False, True])
def test_validate_second_order_gate_off(memory: Memory, validate_spy: _ValidateSpy,
                                        timing: bool) -> None:
    # (8) a draft whose point has a setter is NOT re-tested without the flag (left as a draft,
    # ledgers untouched); a plain-point draft in the same run is.
    _seed_draft(memory, "1", "/r", "p")
    _seed_draft(memory, "2", "/r", "q")
    before = _ledger_bytes(memory)
    plain = SqliPoint("/r", "q")
    run_validate_sqli(_deps(memory), identity="A", enable_timing=timing,
                      points=[SqliPoint("/r", "p", setter=_SETTER), plain])
    assert validate_spy.finding_ids == ["fd_2"]
    assert validate_spy.points == [plain]
    assert _ledger_bytes(memory) == before
    assert all(f.status == "draft" for f in memory.findings())


@pytest.mark.parametrize("timing", [False, True])
def test_validate_second_order_gate_on(memory: Memory, validate_spy: _ValidateSpy,
                                       timing: bool) -> None:
    _seed_draft(memory, "1", "/r", "p")
    point = SqliPoint("/r", "p", extra_params={"k": "v"}, setter=_SETTER)
    run_validate_sqli(_deps(memory), identity="A", points=[point], enable_timing=timing,
                      enable_second_order=True)
    assert validate_spy.finding_ids == ["fd_1"]
    call = validate_spy.calls[0]
    assert call["point"] == point
    assert call["point"].setter == SqliSetter("/w", "p", "POST", {"k": "v"})
    assert call["ep"].path == "/r"
    assert call["enable_second_order"] is True
    assert call["enable_timing"] is timing


def test_validate_last_wins_over_unfiltered_points(memory: Memory,
                                                   validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/r", "p")
    plain = SqliPoint("/r", "p", extra_params={"k": "plain"})
    second = SqliPoint("/r", "p", extra_params={"k": "second"}, setter=_SETTER)
    run_validate_sqli(_deps(memory), identity="A", points=[plain, second])
    assert validate_spy.calls == []
    run_validate_sqli(_deps(memory), identity="A", points=[second, plain])
    assert validate_spy.points == [plain]
    run_validate_sqli(_deps(memory), identity="A", points=[plain, second],
                      enable_second_order=True)
    assert validate_spy.points == [plain, second]


def test_validate_returns_outcome_findings_in_ledger_order(
    memory: Memory, validate_spy: _ValidateSpy,
) -> None:
    # (7) the finding of the outcome (NOT the draft), non-null only, in draft-id order.
    drafts = {n: _seed_draft(memory, n, "/r", "p") for n in ("4", "2", "1", "3")}
    written = {n: _validated(d) for n, d in drafts.items()}
    validate_spy.results = {"fd_1": written["1"], "fd_2": None,
                            "fd_3": written["3"], "fd_4": written["4"]}
    out = run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.finding_ids == ["fd_1", "fd_2", "fd_3", "fd_4"]
    assert len(out) == 3
    assert all(got is want for got, want in
               zip(out, [written["1"], written["3"], written["4"]], strict=True))
    assert all(f.status == "validated" for f in out)
    assert [f.id for f in out] == ["fd_z", "fd_m", "fd_a"]  # NOT re-sorted by id


def test_validate_all_unprobed_returns_empty(memory: Memory,
                                             validate_spy: _ValidateSpy) -> None:
    _seed_draft(memory, "1", "/r", "p")
    _seed_draft(memory, "2", "/r", "p")
    assert run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")]) == []
    assert len(validate_spy.calls) == 2


def test_validate_two_drafts_on_one_hypothesis(memory: Memory,
                                               validate_spy: _ValidateSpy) -> None:
    # Each draft is re-tested and returned, even when both hang off the same hypothesis.
    first = _seed_draft(memory, "1", "/r", "p")
    second = memory.add_finding(_draft("fd_2", "hy_1"))
    written = {"fd_1": _validated(first), "fd_2": _validated(second)}
    validate_spy.results = dict(written)
    out = run_validate_sqli(_deps(memory), identity="A", points=[SqliPoint("/r", "p")])
    assert validate_spy.finding_ids == ["fd_1", "fd_2"]
    assert validate_spy.endpoint_ids == ["ep_1", "ep_1"]
    assert len(out) == 2
    assert out[0] is written["fd_1"]
    assert out[1] is written["fd_2"]


# == _SqliVertical and build_verticals ======================================================

def _accounts(points: list[dict[str, object]]) -> dict[str, object]:
    return {"sqli": {"identity": "A", "points": points}}


_PLAIN_CFG: dict[str, object] = {"endpoint": "/r", "param": "p", "extra_params": {"k": "plain"}}
_SECOND_CFG: dict[str, object] = {"endpoint": "/r", "param": "p",
                                  "extra_params": {"k": "second"},
                                  "setter": {"endpoint": "/w", "param": "p",
                                             "extra_params": {"k": "v"}}}
_PLAIN = SqliPoint("/r", "p", extra_params={"k": "plain"})
_SECOND = SqliPoint("/r", "p", extra_params={"k": "second"}, setter=_SETTER)


def _sqli_vertical(points: list[dict[str, object]], *, timing: bool,
                   second_order: bool) -> _SqliVertical:
    verts = build_verticals(_accounts(points), enable_mutation=False, enable_timing=timing,
                            enable_second_order=second_order)
    assert [v.family for v in verts] == ["sqli"]
    vert = verts[0]
    assert isinstance(vert, _SqliVertical)
    return vert


@pytest.mark.parametrize("timing", [False, True])
def test_build_verticals_filters_setters_without_flag(timing: bool) -> None:
    # (8) setter points filtered out up front without the flag; mutating iff a live setter.
    off = _sqli_vertical([_PLAIN_CFG, _SECOND_CFG], timing=timing, second_order=False)
    assert off.points == [_PLAIN]
    assert off.mutating is False
    assert (off.enable_timing, off.enable_second_order) == (timing, False)
    on = _sqli_vertical([_PLAIN_CFG, _SECOND_CFG], timing=timing, second_order=True)
    assert on.points == [_PLAIN, _SECOND]
    assert on.mutating is True
    assert (on.enable_timing, on.enable_second_order) == (timing, True)
    plain_on = _sqli_vertical([_PLAIN_CFG], timing=timing, second_order=True)
    assert plain_on.mutating is False


def test_build_verticals_omits_sqli_without_live_point() -> None:
    assert build_verticals(_accounts([_SECOND_CFG]), enable_mutation=False,
                           enable_timing=True, enable_second_order=False) == []


def test_vertical_vs_run_hunt_on_shadowed_plain_point(memory: Memory,
                                                      hunt_spy: _HuntSpy) -> None:
    # Current behaviour, pinned as is: [plain, setter] on the same key with the flag OFF.
    # build_verticals filters BEFORE last-wins (the plain point survives and is a lead) while
    # run_hunt_sqli resolves last-wins on the unfiltered list (the setter wins, then is gated).
    memory.add_endpoint(_ep("ep_1", "/r", "p"))
    vert = _sqli_vertical([_PLAIN_CFG, _SECOND_CFG], timing=False, second_order=False)
    leads = vert.leads(memory)
    assert [lead.endpoint.id for lead in leads] == ["ep_1"]
    assert vert._point(leads[0].endpoint) == _PLAIN
    run_hunt_sqli(_deps(memory), identity="A", points=[_PLAIN, _SECOND])
    assert hunt_spy.calls == []


def test_vertical_point_last_wins_and_pair_matching() -> None:
    first = SqliPoint("/r", "p", extra_params={"k": "first"})
    q_point = SqliPoint("/r", "q")
    last = SqliPoint("/r", "p", method="POST", extra_params={"k": "last"})
    vert = _SqliVertical("A", [first, q_point, last], False, False)
    assert vert._point(_ep("ep_1", "/r", "p")) == last
    assert vert._point(_ep("ep_2", "/r", "q")) == q_point
    assert vert._point(_ep("ep_3", "/r", "z")) is None   # path alone is not enough
    assert vert._point(_ep("ep_4", "/d", "p")) is None
    assert vert._point(_ep("ep_5", "/r", None)) is None
    assert vert._point(_ep("ep_6", "/r/x", "p")) is None   # no prefix match
    assert vert._point(_ep("ep_7", "/r/", "p")) is None    # no trailing-slash folding
    assert vert._point(_ep("ep_8", "/r", "P")) is None     # param is case-sensitive


def test_vertical_leads_keep_matched_endpoints(memory: Memory) -> None:
    for eid, path, param in (("ep_3", "/r", "q"), ("ep_1", "/r", "p"), ("ep_2", "/r", "z"),
                             ("ep_4", "/d", "p")):
        memory.add_endpoint(_ep(eid, path, param))
    memory.add_endpoint(_ep("ep_3", "/r", "q", tested_for=["sqli"]))  # leads() ignores tested_for
    vert = _SqliVertical("A", [SqliPoint("/r", "p"), SqliPoint("/r", "q")], False, False)
    leads = vert.leads(memory)
    assert "sqli" in leads[1].endpoint.tested_for
    assert [lead.endpoint.id for lead in leads] == ["ep_1", "ep_3"]
    assert [lead.key for lead in leads] == ["sqli:GET:/r:p", "sqli:GET:/r:q"]
    assert [lead.targets for lead in leads] == [("https://example.test/r",)] * 2


@pytest.mark.parametrize("second_order", [False, True])
def test_vertical_leads_setter_target_needs_flag(memory: Memory, second_order: bool) -> None:
    # The setter URL (resolved against the READER origin) is a target only with the flag.
    memory.add_endpoint(_ep("ep_1", "/r", "p", host="a.example.test"))
    vert = _SqliVertical("A", [_SECOND], False, second_order)
    (lead,) = vert.leads(memory)
    want = (("https://a.example.test/r", "https://a.example.test/w") if second_order
            else ("https://a.example.test/r",))
    assert lead.targets == want


@pytest.mark.parametrize(("timing", "second_order"), _FLAGS)
@pytest.mark.parametrize(("feedback", "max_steps"), [((), None), (("v",), 2)])
def test_vertical_hunt_forwards(
    monkeypatch: pytest.MonkeyPatch, memory: Memory, timing: bool, second_order: bool,
    feedback: tuple[str, ...], max_steps: int | None,
) -> None:
    spy = _HuntSpy()
    monkeypatch.setattr(verticals, "hunt_sqli_one", spy)
    first = SqliPoint("/r", "p", extra_params={"k": "first"})
    last = SqliPoint("/r", "p", extra_params={"k": "last"}, setter=_SETTER)
    vert = _SqliVertical("B", [first, last], timing, second_order)
    ep = _ep("ep_1", "/r", "p")
    deps = _deps(memory)
    vert.hunt(deps, Lead("sqli", ep, "k", (ep.url,)), feedback, max_steps=max_steps)
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["deps"] is deps
    assert call["ep"] == ep
    assert call["point"] == last
    assert call["identity"] == "B"
    assert call["enable_timing"] is timing
    assert call["enable_second_order"] is second_order
    assert tuple(call["feedback"]) == feedback
    assert call["max_steps"] == max_steps


@pytest.mark.parametrize(("timing", "second_order"), _FLAGS)
@pytest.mark.parametrize(("persist", "max_steps"), [(True, None), (False, 3)])
def test_vertical_validate_forwards(
    monkeypatch: pytest.MonkeyPatch, memory: Memory, timing: bool, second_order: bool,
    persist: bool, max_steps: int | None,
) -> None:
    spy = _ValidateSpy()
    monkeypatch.setattr(verticals, "validate_sqli_one", spy)
    first = SqliPoint("/r", "p", extra_params={"k": "first"})
    last = SqliPoint("/r", "p", extra_params={"k": "last"}, setter=_SETTER)
    vert = _SqliVertical(None, [first, last], timing, second_order)
    ep = _ep("ep_1", "/r", "p")
    draft = _draft("fd_1", "hy_1")
    deps = _deps(memory)
    vert.validate(deps, Lead("sqli", ep, "k", (ep.url,)), draft,
                  persist_unprobed=persist, max_steps=max_steps)
    assert len(spy.calls) == 1
    call = spy.calls[0]
    assert call["deps"] is deps
    assert call["finding"] == draft
    assert call["ep"] == ep
    assert call["point"] == last
    assert call["identity"] is None
    assert call["enable_timing"] is timing
    assert call["enable_second_order"] is second_order
    assert call["persist_unprobed"] is persist
    assert call["max_steps"] == max_steps
