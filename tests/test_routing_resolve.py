"""S2-1 — ``resolve_routing``, ``ResolvedRouting``, ``phase_resolver`` and I34 (PLAN §S2.2,
§S2.3, §S2.8).

* precedence, exhaustively: ``--model-<phase>`` > routing ``phases`` > routing ``default`` >
  ``--model``, every one of the 16 presence combinations; none => ``RoutingError``;
* totality on the required phases only, ``ROUTABLE_PHASES`` order, ids/distinct/single;
* "same id => same card" re-checked over the RESOLVED set (``--model`` vs routing included);
* ``phase_resolver``: ``make`` called EXACTLY once per distinct card, eagerly, in
  ``distinct()`` order; same object for two phases on one card; recon/report/non-required
  => ``RoutingError``;
* I34: arbitrary tier names and card ids work; no card id/model nor example tier name is a
  string literal in ``src/bughunter``; ``llm/routing.py`` imports neither orchestrator nor
  campaign.

Hermetic: cards under ``tmp_path`` (``*.invalid`` endpoints), sockets refused.
"""

from __future__ import annotations

import ast
import itertools
import re
import socket
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import cast

import pytest
import yaml

from _routing_cards import write_card, write_routing
from bughunter.llm.model_card import ModelCard, load_model_card
from bughunter.llm.routing import (
    ROUTABLE_PHASES,
    Phase,
    PhaseRouting,
    ResolvedRouting,
    RoutablePhase,
    RouteOrigin,
    RoutingError,
    load_phase_routing,
    phase_resolver,
    resolve_routing,
)

_REPO = Path(__file__).resolve().parents[1]
_SRC = _REPO / "src" / "bughunter"
_ROUTING_MODULE = _SRC / "llm" / "routing.py"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a routing unit test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def base(tmp_path: Path) -> ModelCard:
    return load_model_card(write_card(tmp_path / "base.yaml", "base"))


def _card(base: ModelCard, card_id: str, **fields: object) -> ModelCard:
    return replace(base, id=card_id, endpoint=f"http://{card_id}.invalid/v1", **fields)  # type: ignore[arg-type]


def _routing(
    *, phases: dict[RoutablePhase, ModelCard] | None = None, default: ModelCard | None = None
) -> PhaseRouting:
    return PhaseRouting(source=Path("/r.yaml"), tiers={}, default=default, phases=phases or {})


# --------------------------------------------------------------------------- precedence

_SOURCES = ("flag", "routing", "routing-default", "model")


@pytest.mark.parametrize(
    "present",
    [c for n in range(len(_SOURCES) + 1) for c in itertools.combinations(_SOURCES, n)],
    ids=lambda c: "+".join(c) or "none",
)
def test_precedence_flag_then_routing_phase_then_default_then_model(
    base: ModelCard, present: tuple[str, ...]
) -> None:
    by_source = {s: _card(base, f"id-{s}") for s in _SOURCES}
    routing = None
    if "routing" in present or "routing-default" in present:
        routing = _routing(
            phases={"hunt": by_source["routing"]} if "routing" in present else None,
            default=by_source["routing-default"] if "routing-default" in present else None,
        )
    kwargs = {
        "required": ("hunt",),
        "global_card": by_source["model"] if "model" in present else None,
        "routing": routing,
        "overrides": {"hunt": by_source["flag"]} if "flag" in present else None,
    }
    if not present:
        with pytest.raises(RoutingError, match="no model card for phase hunt"):
            resolve_routing(**kwargs)  # type: ignore[arg-type]
        return
    winner = next(s for s in _SOURCES if s in present)
    resolved = resolve_routing(**kwargs)  # type: ignore[arg-type]
    assert resolved.card_for("hunt") is by_source[winner]
    assert dict(resolved.origin) == {"hunt": winner}


def test_each_phase_resolves_independently(base: ModelCard) -> None:
    flag, ph, dflt, glob = (_card(base, i) for i in ("f", "p", "d", "g"))
    resolved = resolve_routing(
        required=ROUTABLE_PHASES,
        global_card=glob,
        routing=_routing(phases={"hunt": ph}, default=dflt),
        overrides={"validate": flag},
    )
    assert resolved.ids() == {"surface": "d", "hunt": "p", "validate": "f"}
    assert dict(resolved.origin) == {
        "surface": "routing-default", "hunt": "routing", "validate": "flag"
    }
    no_default = resolve_routing(
        required=ROUTABLE_PHASES, global_card=glob, routing=_routing(phases={"hunt": ph})
    )
    assert no_default.ids() == {"surface": "g", "hunt": "p", "validate": "g"}


def test_missing_card_names_the_first_uncovered_phase(base: ModelCard) -> None:
    with pytest.raises(RoutingError, match="no model card for phase validate"):
        resolve_routing(
            required=ROUTABLE_PHASES,
            global_card=None,
            routing=_routing(phases={"surface": base, "hunt": base}),
        )


# --------------------------------------------------------------------------- totality


def test_only_required_phases_are_resolved_in_routable_order(base: ModelCard) -> None:
    a, b = _card(base, "a"), _card(base, "b")
    resolved = resolve_routing(
        required=("validate", "surface", "validate"),
        global_card=a,
        routing=_routing(phases={"hunt": b}),
        overrides={"hunt": b},  # not required: ignored
    )
    assert list(resolved.cards) == ["surface", "validate"]
    assert list(resolved.origin) == ["surface", "validate"]
    assert resolved.ids() == {"surface": "a", "validate": "a"}
    assert list(resolved.ids()) == ["surface", "validate"]
    assert resolved.distinct() == (a,)
    with pytest.raises(RoutingError, match="not routed"):
        resolved.card_for("hunt")


@pytest.mark.parametrize("bad", ["recon", "report", "triage", "Hunt", ""])
def test_non_routable_required_or_override_phase_is_rejected(base: ModelCard, bad: str) -> None:
    with pytest.raises(RoutingError, match="not a routable phase"):
        resolve_routing(required=cast(tuple[RoutablePhase, ...], (bad,)), global_card=base)
    with pytest.raises(RoutingError, match="not a routable phase"):
        resolve_routing(
            required=("hunt",), global_card=base,
            overrides=cast(dict[RoutablePhase, ModelCard], {bad: base}),
        )


def test_nothing_required_is_rejected(base: ModelCard) -> None:
    with pytest.raises(RoutingError, match="no phase to route"):
        resolve_routing(required=(), global_card=base)


def test_resolved_mappings_are_read_only(base: ModelCard) -> None:
    resolved = resolve_routing(required=("hunt",), global_card=base)
    with pytest.raises(TypeError):
        resolved.cards["surface"] = base  # type: ignore[index]
    with pytest.raises(TypeError):
        resolved.origin["surface"] = "model"  # type: ignore[index]


# --------------------------------------------------------------------------- distinct / ids


def test_distinct_is_first_appearance_order_and_single_flag(base: ModelCard) -> None:
    a, b = _card(base, "a"), _card(base, "b")
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=None,
        routing=_routing(phases={"surface": b, "hunt": a, "validate": b}),
    )
    assert resolved.distinct() == (b, a)
    assert resolved.distinct()[0] is b and resolved.distinct()[1] is a
    assert resolved.ids() == {"surface": "b", "hunt": "a", "validate": "b"}
    assert resolved.single is False
    alone = resolve_routing(required=ROUTABLE_PHASES, global_card=a)
    assert alone.single is True and alone.distinct() == (a,)


def test_equal_cards_from_different_objects_are_one_card(tmp_path: Path) -> None:
    one = load_model_card(write_card(tmp_path / "x1.yaml", "same"))
    two = load_model_card(write_card(tmp_path / "x2.yaml", "same"))
    assert one == two and one is not two
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=one, overrides={"validate": two}
    )
    assert resolved.single is True
    assert len(resolved.distinct()) == 1 and resolved.distinct()[0] is one


# --------------------------------------------------------------------------- id collisions


@pytest.mark.parametrize(
    "where", ["model-vs-routing", "model-vs-default", "flag-vs-routing", "flag-vs-model"]
)
def test_two_different_cards_with_one_id_in_the_resolved_set(base: ModelCard, where: str) -> None:
    x1 = _card(base, "x")
    x2 = _card(base, "x", temperature=0.9)
    assert x1 != x2
    kwargs: dict[str, object] = {"required": ROUTABLE_PHASES, "global_card": None}
    if where == "model-vs-routing":
        kwargs |= {"global_card": x1, "routing": _routing(phases={"hunt": x2})}
    elif where == "model-vs-default":
        kwargs |= {"global_card": x1, "routing": _routing(phases={"surface": base}, default=x2),
                   "overrides": {"hunt": x1, "validate": x1}}
        # surface: routing card ``base``; hunt/validate: flags x1; nothing uses the default x2
        assert resolve_routing(**kwargs).ids()["hunt"] == "x"  # type: ignore[arg-type]
        kwargs["overrides"] = {"hunt": x1}  # now validate falls to the default x2
    elif where == "flag-vs-routing":
        kwargs |= {"routing": _routing(phases={"surface": x1, "hunt": x1, "validate": x1}),
                   "overrides": {"validate": x2}}
    else:
        kwargs |= {"global_card": x1, "overrides": {"surface": x2}}
    with pytest.raises(RoutingError, match="share the id 'x'"):
        resolve_routing(**kwargs)  # type: ignore[arg-type]


def test_an_unused_card_with_a_colliding_id_is_not_an_error(base: ModelCard) -> None:
    x1, x2 = _card(base, "x"), _card(base, "x", temperature=0.9)
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=x2, routing=_routing(default=x1)
    )
    assert resolved.distinct() == (x1,)


@dataclass
class _Bad:
    cards: dict[str, ModelCard]
    origin: dict[str, str]
    fragment: str


def _bad_cases(base: ModelCard) -> Iterator[tuple[str, _Bad]]:
    x2 = _card(base, base.id, temperature=0.9)
    yield "empty", _Bad({}, {}, "at least one phase")
    yield "non-routable", _Bad({"recon": base}, {"recon": "model"}, "not a routable phase")
    yield "origin-missing", _Bad({"hunt": base}, {}, "origin must cover")
    yield "origin-extra", _Bad({"hunt": base}, {"hunt": "model", "surface": "model"},
                               "origin must cover")
    yield "origin-unknown", _Bad({"hunt": base}, {"hunt": "cli"}, "unknown route origin")
    yield "id-collision", _Bad({"hunt": base, "validate": x2},
                               {"hunt": "model", "validate": "flag"}, "share the id")


def test_resolved_routing_validates_itself(base: ModelCard) -> None:
    for _name, bad in _bad_cases(base):
        with pytest.raises(RoutingError, match=bad.fragment):
            ResolvedRouting(
                cards=cast(dict[RoutablePhase, ModelCard], bad.cards),
                origin=cast(dict[RoutablePhase, RouteOrigin], bad.origin),
            )


# --------------------------------------------------------------------------- phase_resolver


@dataclass(frozen=True)
class _Deps:
    card: ModelCard
    serial: int


class _CountingMake:
    def __init__(self) -> None:
        self.calls: list[ModelCard] = []

    def __call__(self, card: ModelCard) -> _Deps:
        self.calls.append(card)
        return _Deps(card, len(self.calls))


def test_phase_resolver_builds_once_per_distinct_card_eagerly_in_order(base: ModelCard) -> None:
    a, b = _card(base, "a"), _card(base, "b")
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=None,
        routing=_routing(phases={"surface": b, "hunt": a, "validate": a}),
    )
    make = _CountingMake()
    deps_for = phase_resolver(resolved, make)
    assert make.calls == [b, a] and make.calls[0] is b and make.calls[1] is a  # eager
    assert deps_for("surface").card is b and deps_for("surface").serial == 1
    assert deps_for("hunt").card is a and deps_for("hunt").serial == 2
    assert deps_for("hunt") is deps_for("validate")
    assert deps_for("surface") is not deps_for("hunt")
    for _ in range(3):
        deps_for("surface"), deps_for("hunt"), deps_for("validate")
    assert len(make.calls) == 2  # never rebuilt


def test_phase_resolver_single_card_is_one_object(tmp_path: Path) -> None:
    one = load_model_card(write_card(tmp_path / "x1.yaml", "same"))
    two = load_model_card(write_card(tmp_path / "x2.yaml", "same"))
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=one, overrides={"hunt": two}
    )
    make = _CountingMake()
    deps_for = phase_resolver(resolved, make)
    assert len(make.calls) == 1 and make.calls[0] is one
    assert deps_for("surface") is deps_for("hunt") is deps_for("validate")


@pytest.mark.parametrize("phase", ["recon", "report", "hunt", "validate"])
def test_phase_resolver_refuses_non_routable_or_non_required(
    base: ModelCard, phase: str
) -> None:
    resolved = resolve_routing(required=("surface",), global_card=base)
    make = _CountingMake()
    deps_for = phase_resolver(resolved, make)
    assert deps_for("surface").card is base
    with pytest.raises(RoutingError):
        deps_for(cast(Phase, phase))
    assert len(make.calls) == 1


def test_make_failure_propagates_before_any_resolver_exists(base: ModelCard) -> None:
    a, b = _card(base, "a"), _card(base, "b")
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=a, overrides={"validate": b}
    )
    seen: list[str] = []

    def make(card: ModelCard) -> str:
        seen.append(card.id)
        if card.id == "b":
            raise RuntimeError("boom")
        return card.id

    with pytest.raises(RuntimeError, match="boom"):
        phase_resolver(resolved, make)
    assert seen == ["a", "b"]


# --------------------------------------------------------------------------- I34


def test_arbitrary_tier_names_and_card_ids_route_end_to_end(tmp_path: Path) -> None:
    write_card(tmp_path / "c" / "one.yaml", "q-0001", model="m-one", temperature=0.3)
    write_card(tmp_path / "c" / "two.yml", "zz.9/x", model="m-two", stop=["##"])
    path = write_routing(
        tmp_path / "r" / "any-name.yml",
        "kind: routing\nversion: 1\ntiers:\n  t1: ../c/one.yaml\n  zz: ../c/two.yml\n"
        "default: t1\nphases:\n  hunt: zz\n",
    )
    resolved = resolve_routing(
        required=ROUTABLE_PHASES, global_card=None, routing=load_phase_routing(path)
    )
    assert resolved.ids() == {"surface": "q-0001", "hunt": "zz.9/x", "validate": "q-0001"}
    make = _CountingMake()
    deps_for = phase_resolver(resolved, make)
    assert [c.id for c in make.calls] == ["q-0001", "zz.9/x"]
    assert deps_for("hunt").card.model == "m-two"
    assert deps_for("validate").card.model == "m-one"


def _docstring_nodes(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def _string_literals(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    skip = _docstring_nodes(tree)
    return [
        (node.lineno, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip
    ]


# Tier labels a maintainer would be tempted to hard-code: the example's own tiers plus the
# fixed pair the user explicitly REJECTED for S2 (Q1: free named tiers, no cheap/strong).
_EXTRA_TIER_NAMES = frozenset({"cheap", "strong", "light", "heavy"})
# Ordinary English words that legitimately occur in src prose (e.g. "add a light nuclei signal
# sweep", the nuclei help texts of cli.py / mcp/tools.py): whole-word matching would flag that
# prose, so for THESE words only a string literal that IS the word counts as a hard-coded tier.
_PROSE_WORDS = frozenset({"light"})


def _forbidden_names() -> tuple[set[str], set[str]]:
    """(card ids + served model names of models/*.yaml, tier names of models/routing/* plus
    ``_EXTRA_TIER_NAMES``)."""
    card_names: set[str] = set()
    for path in sorted((_REPO / "models").glob("*.yaml")):
        card = load_model_card(path)
        card_names |= {card.id} | ({card.model} if card.model else set())
    tier_names: set[str] = set(_EXTRA_TIER_NAMES)
    for path in sorted((_REPO / "models" / "routing").glob("*.y*ml")):
        tier_names |= set((yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("tiers")
                          or {})
    return card_names, tier_names


def _tier_hits(value: str, tier_names: set[str]) -> list[str]:
    """Tier names hard-coded in one string literal: whole word (``tier=heavy`` is caught,
    ``heavyweight`` is not), except ``_PROSE_WORDS`` which must be the whole literal."""
    return sorted(
        name for name in tier_names
        if (value.strip() == name if name in _PROSE_WORDS
            else re.search(rf"\b{re.escape(name)}\b", value) is not None)
    )


def test_scan_helpers_see_literals_and_skip_docstrings(tmp_path: Path) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text('"""doc light"""\nX = "heavy"\nY = f"a {X} light-ish"\n', encoding="utf-8")
    assert [v for _, v in _string_literals(probe)] == ["heavy", "a ", " light-ish"]
    names = {"light", "heavy", "cheap", "strong"}
    assert _tier_hits("tier=heavy", names) == ["heavy"]
    assert _tier_hits("use the cheap card, then strong", names) == ["cheap", "strong"]
    assert _tier_hits(" light ", names) == ["light"]
    assert _tier_hits("heavyweight strongly cheaper", names) == []
    assert _tier_hits("add a light nuclei sweep", names) == []  # prose word, not a literal


def test_no_card_model_or_tier_name_is_hard_coded_in_src() -> None:
    card_names, tier_names = _forbidden_names()
    assert card_names and {"light", "heavy", "cheap", "strong", "frontier"} <= tier_names
    hits: list[str] = []
    for path in sorted(_SRC.rglob("*.py")):
        for line, value in _string_literals(path):
            rel = f"{path.relative_to(_REPO)}:{line}"
            hits += [f"{rel}: card/model {n!r} in {value!r}" for n in card_names if n in value]
            hits += [f"{rel}: tier {n!r} in {value!r}" for n in _tier_hits(value, tier_names)]
    assert hits == []


def test_routing_module_imports_neither_orchestrator_nor_campaign() -> None:
    tree = ast.parse(_ROUTING_MODULE.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            prefix = "bughunter.llm." if node.level == 1 else "bughunter." if node.level else ""
            imported.append(prefix + (node.module or ""))
    assert imported, "the import scan found nothing"
    assert [m for m in imported if "orchestrator" in m or "campaign" in m] == []
    out = subprocess.run(
        [sys.executable, "-c",
         "import sys, bughunter.llm.routing; "
         "print(sorted(m for m in sys.modules if m.startswith('bughunter.')))"],
        capture_output=True, text=True, check=True, cwd=_REPO,
        env={"PYTHONPATH": str(_REPO / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    loaded = out.stdout
    assert "bughunter.llm.routing" in loaded
    assert "bughunter.orchestrator" not in loaded and "bughunter.campaign" not in loaded
