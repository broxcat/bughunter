"""S2-1 — routing file schema & loading (PLAN §S2.1–§S2.2, invariant I32 at module level).

``load_phase_routing`` validates EVERYTHING at load time: header, top-level keys, phase keys
(recon/report/triage explicit errors), tier references, value syntax (tier vs ``.yaml``
path), every referenced card (unused tiers included) and card-id collisions. Card paths are
relative to the routing file's folder, never to the cwd, with no ``~``/``$VAR`` expansion.
Also pins the ``Phase`` move (``campaign.model.Phase`` is the SAME object) and that the
doctor's non-recursive card scan never sees ``models/routing/``.

Hermetic: cards written under ``tmp_path`` (``*.invalid`` endpoints), sockets refused, and the
provider class booby-trapped — loading a routing never builds a provider.
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import get_args

import pytest
import yaml

from _routing_cards import write_card, write_routing
from bughunter import doctor
from bughunter.llm import provider as provider_mod
from bughunter.llm.model_card import ModelCardError, load_model_card
from bughunter.llm.routing import (
    ROUTABLE_PHASES,
    ROUTING_KIND,
    ROUTING_VERSION,
    Phase,
    PhaseRouting,
    RoutablePhase,
    RoutingError,
    _UniqueKeyLoader,
    load_phase_routing,
)

_REPO = Path(__file__).resolve().parents[1]
_EXAMPLE = _REPO / "models" / "routing" / "example.yaml"
_HEAD = "kind: routing\nversion: 1\n"


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a routing unit test")

    def no_provider(*_a: object, **_k: object) -> None:
        raise AssertionError("a provider was built while loading a routing")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(provider_mod.OpenAICompatibleProvider, "__init__", no_provider)


@pytest.fixture
def cards(tmp_path: Path) -> Path:
    """tmp/cards/{a,b,c}.yaml with ids card-a/card-b/card-c (+ a.yml twin of a)."""
    d = tmp_path / "cards"
    write_card(d / "a.yaml", "card-a", temperature=0.0)
    write_card(d / "b.yaml", "card-b", temperature=0.5, stop=["<stop-b>"])
    write_card(d / "c.yaml", "card-c", disable_thinking=True)
    write_card(d / "a.yml", "card-a", temperature=0.0)
    return d


def _load(tmp_path: Path, body: str, name: str = "routing/r.yaml") -> PhaseRouting:
    return load_phase_routing(write_routing(tmp_path / name, body))


# --------------------------------------------------------------------------- vocabulary


def test_phase_moved_and_reexported_as_the_same_object() -> None:
    import bughunter.campaign as campaign_pkg
    import bughunter.campaign.model as campaign_model

    assert campaign_model.Phase is Phase
    assert campaign_pkg.Phase is Phase
    assert get_args(Phase) == ("recon", "surface", "hunt", "validate", "report")


def test_routable_phases_are_the_llm_phases_in_order() -> None:
    assert ROUTABLE_PHASES == ("surface", "hunt", "validate")
    assert get_args(RoutablePhase) == ROUTABLE_PHASES
    assert set(ROUTABLE_PHASES) < set(get_args(Phase))
    assert (ROUTING_KIND, ROUTING_VERSION) == ("routing", 1)
    assert issubclass(RoutingError, ValueError)


# --------------------------------------------------------------------------- accepted files


def test_example_file_loads_with_tiers_default_and_phases() -> None:
    routing = load_phase_routing(_EXAMPLE)
    models = _REPO / "models"
    cheap = load_model_card(models / "or-deepseek.yaml")
    frontier = load_model_card(models / "or-claude-opus.yaml")
    assert routing.source == _EXAMPLE.resolve()
    assert dict(routing.tiers) == {"cheap": cheap, "frontier": frontier}
    assert routing.default is routing.tiers["frontier"]
    assert routing.phases["surface"] is routing.tiers["cheap"]
    assert routing.phases["hunt"] is routing.tiers["frontier"]
    assert routing.phases["validate"] is routing.tiers["frontier"]
    assert list(routing.phases) == list(ROUTABLE_PHASES)


def test_paths_are_relative_to_the_routing_folder_not_the_cwd(
    tmp_path: Path, cards: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    write_card(elsewhere / "cards" / "a.yaml", "card-cwd")  # a decoy under the cwd
    monkeypatch.chdir(elsewhere)
    routing = _load(tmp_path, _HEAD + "phases:\n  surface: ../cards/a.yaml\n")
    assert routing.phases["surface"].id == "card-a"
    absolute = _load(tmp_path, _HEAD + f"default: {cards / 'b.yaml'}\n", "abs.yaml")
    assert absolute.default is not None and absolute.default.id == "card-b"


@pytest.mark.parametrize("prefix", ["~/", "$HOME/", "${HOME}/"])
def test_no_home_or_environment_expansion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    home = tmp_path / "home"
    write_card(home / "h.yaml", "card-home")
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(RoutingError, match="invalid model card"):
        _load(tmp_path, _HEAD + f"default: '{prefix}h.yaml'\n")
    # the literal prefix is a plain folder name under the routing file's folder
    literal = tmp_path / "routing" / prefix.rstrip("/") / "h.yaml"
    write_card(literal, "card-literal")
    routing = _load(tmp_path, _HEAD + f"default: '{prefix}h.yaml'\n")
    assert routing.default is not None and routing.default.id == "card-literal"


def test_yml_suffix_and_path_values_without_tiers(tmp_path: Path, cards: Path) -> None:
    body = "phases:\n  hunt: ../cards/a.yml\n  validate: ../cards/b.yaml\n"
    routing = _load(tmp_path, _HEAD + body)
    assert dict(routing.tiers) == {}
    assert routing.default is None
    assert {p: c.id for p, c in routing.phases.items()} == {"hunt": "card-a", "validate": "card-b"}


def test_tier_names_are_free_labels_up_to_32_chars(tmp_path: Path, cards: Path) -> None:
    names = ["t", "zz", "a_b-9", "x" * 32]
    body = "tiers:\n" + "".join(f"  {n}: ../cards/a.yaml\n" for n in names)
    routing = _load(tmp_path, _HEAD + body + f"default: {names[-1]}\n")
    assert list(routing.tiers) == names
    assert routing.default is routing.tiers["t"]


def test_header_only_file_is_valid_and_empty(tmp_path: Path) -> None:
    routing = _load(tmp_path, _HEAD + "tiers:\ndefault:\nphases:\n")
    assert (dict(routing.tiers), routing.default, dict(routing.phases)) == ({}, None, {})


def test_equal_cards_reached_by_several_paths_or_tiers_are_one_object(
    tmp_path: Path, cards: Path
) -> None:
    routing = _load(
        tmp_path,
        _HEAD
        + "tiers:\n  t1: ../cards/a.yaml\n  t2: ../cards/a.yml\n  t3: ../cards/../cards/a.yaml\n"
        + "default: ../cards/a.yaml\nphases:\n  surface: t2\n  hunt: ../cards/a.yml\n",
    )
    first = routing.tiers["t1"]
    assert routing.tiers["t2"] is first and routing.tiers["t3"] is first
    assert routing.default is first
    assert routing.phases["surface"] is first and routing.phases["hunt"] is first


def test_loaded_mappings_are_read_only(tmp_path: Path, cards: Path) -> None:
    routing = _load(tmp_path, _HEAD + "tiers:\n  t1: ../cards/a.yaml\nphases:\n  hunt: t1\n")
    with pytest.raises(TypeError):
        routing.tiers["t9"] = routing.tiers["t1"]  # type: ignore[index]
    with pytest.raises(TypeError):
        routing.phases["surface"] = routing.tiers["t1"]  # type: ignore[index]


# --------------------------------------------------------------------------- I32: rejected

_REJECTED: list[tuple[str, str, str]] = [
    # (case id, body after the header, message fragment)
    ("phase-recon", "phases:\n  recon: ../cards/a.yaml\n", "phase without any LLM call"),
    ("phase-report", "phases:\n  report: ../cards/a.yaml\n", "phase without any LLM call"),
    ("phase-triage", "phases:\n  triage: ../cards/a.yaml\n",
     "triage is the surface phase: use `surface`"),
    ("phase-unknown", "phases:\n  scan: ../cards/a.yaml\n", "unknown phase"),
    ("phase-case", "phases:\n  Surface: ../cards/a.yaml\n", "unknown phase"),
    ("phase-int-key", "phases:\n  1: ../cards/a.yaml\n", "unknown phase"),
    ("tier-undefined", "phases:\n  hunt: big\n", "undefined tier 'big'"),
    ("default-tier-undefined", "default: big\n", "undefined tier 'big'"),
    ("value-not-tier-nor-yaml", "phases:\n  hunt: ../cards/a.json\n",
     "neither a tier name nor a card path"),
    ("value-uppercase", "tiers:\n  t1: ../cards/a.yaml\nphases:\n  hunt: T1\n",
     "neither a tier name nor a card path"),
    ("value-uppercase-suffix", "phases:\n  hunt: ../cards/a.YAML\n",
     "neither a tier name nor a card path"),
    ("value-int", "phases:\n  hunt: 3\n", "expected a tier name or a card path"),
    ("value-null", "phases:\n  hunt:\n", "expected a tier name or a card path"),
    ("value-empty", "phases:\n  hunt: ''\n", "expected a tier name or a card path"),
    ("value-list", "phases:\n  hunt: [../cards/a.yaml]\n", "expected a tier name or a card path"),
    ("default-bad", "default: no.json\n", "neither a tier name nor a card path"),
    ("tier-points-to-tier", "tiers:\n  t1: ../cards/a.yaml\n  t2: t1\n", "is not a card path"),
    ("tier-name-upper", "tiers:\n  Big: ../cards/a.yaml\n", "invalid tier name"),
    ("tier-name-digit", "tiers:\n  1x: ../cards/a.yaml\n", "invalid tier name"),
    ("tier-name-yaml", "tiers:\n  t.yaml: ../cards/a.yaml\n", "invalid tier name"),
    ("tier-name-newline", "tiers:\n  \"t1\\n\": ../cards/a.yaml\n", "invalid tier name"),
    ("tier-name-too-long", "tiers:\n  " + "t" * 33 + ": ../cards/a.yaml\n", "invalid tier name"),
    ("tiers-not-mapping", "tiers: [../cards/a.yaml]\n", "'tiers' must be a mapping"),
    ("phases-not-mapping", "phases: ../cards/a.yaml\n", "'phases' must be a mapping"),
    ("top-level-unknown", "model: ../cards/a.yaml\n", "unknown top-level key"),
    ("top-level-endpoint", "endpoint: http://x.invalid\n", "unknown top-level key"),
    ("duplicate-phase", "phases:\n  hunt: ../cards/a.yaml\n  hunt: ../cards/b.yaml\n",
     "duplicate key"),
    ("duplicate-tier", "tiers:\n  t1: ../cards/a.yaml\n  t1: ../cards/b.yaml\n",
     "duplicate key"),
    ("card-missing", "phases:\n  hunt: ../cards/nope.yaml\n", "invalid model card"),
    ("unused-tier-missing", "tiers:\n  spare: ../cards/nope.yaml\n", "invalid model card"),
    ("unused-tier-invalid", "tiers:\n  spare: ../cards/broken.yaml\n", "invalid model card"),
    ("card-not-yaml", "default: ../cards/garbage.yaml\n", "invalid model card"),
    ("card-is-dir", "default: ../cards/dir.yaml\n", "invalid model card"),
    ("card-null-byte", "default: \"../cards/a\\0.yaml\"\n", "invalid card path"),
    ("same-id-tier-vs-path", "tiers:\n  t1: ../cards/a.yaml\nphases:\n  hunt: ../cards/a2.yaml\n",
     "two different model cards share the id 'card-a'"),
    ("same-id-two-tiers", "tiers:\n  t1: ../cards/a2.yaml\n  t2: ../cards/a.yaml\n",
     "two different model cards share the id 'card-a'"),
    ("same-id-default", "default: ../cards/a.yaml\nphases:\n  surface: ../cards/a2.yaml\n",
     "two different model cards share the id 'card-a'"),
]


@pytest.mark.parametrize(("body", "fragment"), [c[1:] for c in _REJECTED],
                         ids=[c[0] for c in _REJECTED])
def test_invalid_routing_is_rejected_at_load(
    tmp_path: Path, cards: Path, body: str, fragment: str
) -> None:
    (cards / "broken.yaml").write_text("id: half-a-card\n", encoding="utf-8")
    (cards / "garbage.yaml").write_text("id: [unclosed\n", encoding="utf-8")
    (cards / "dir.yaml").mkdir()
    write_card(cards / "a2.yaml", "card-a", temperature=0.7)  # same id, different card
    with pytest.raises(RoutingError) as info:
        _load(tmp_path, _HEAD + body)
    assert fragment in str(info.value)


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("", "must be a YAML mapping"),
        ("- kind: routing\n", "must be a YAML mapping"),
        ("kind: routing\nversion: 1\nphases: {hunt: [\n", "not valid YAML"),
        ("version: 1\n", "'kind' must be 'routing'"),
        ("kind: card\nversion: 1\n", "'kind' must be 'routing'"),
        ("kind: Routing\nversion: 1\n", "'kind' must be 'routing'"),
        ("kind: routing\n", "'version' must be the integer 1"),
        ("kind: routing\nversion: 2\n", "'version' must be the integer 1"),
        ("kind: routing\nversion: true\n", "'version' must be the integer 1"),
        ("kind: routing\nversion: '1'\n", "'version' must be the integer 1"),
        ("kind: routing\nversion: 1.0\n", "'version' must be the integer 1"),
        ("kind: routing\nkind: routing\nversion: 1\n", "duplicate key"),
        ("kind: routing\nversion: 1\n1: x\n", "unknown top-level key"),
    ],
)
def test_invalid_header_or_document_is_rejected(tmp_path: Path, text: str, fragment: str) -> None:
    with pytest.raises(RoutingError) as info:
        _load(tmp_path, text)
    assert fragment in str(info.value)


def test_routing_yaml_is_loaded_safely(tmp_path: Path) -> None:
    assert issubclass(_UniqueKeyLoader, yaml.SafeLoader)
    # an object-constructing tag is refused by the safe loader (nothing is called; the command
    # string is inert anyway)
    with pytest.raises(RoutingError, match="not valid YAML"):
        _load(tmp_path, _HEAD + 'default: !!python/object/apply:os.system ["true"]\n')
    with pytest.raises(RoutingError, match="not valid YAML"):
        _load(tmp_path, _HEAD + "default: !!python/name:os.system ''\n")


def test_merge_keys_are_resolved_like_safe_load(tmp_path: Path, cards: Path) -> None:
    routing = _load(
        tmp_path,
        _HEAD + "tiers:\n  t1: ../cards/a.yaml\n  t2: ../cards/b.yaml\n"
        "phases:\n  <<: {surface: t1, hunt: t2}\n  validate: t2\n",
    )
    assert {p: c.id for p, c in routing.phases.items()} == {
        "surface": "card-a", "hunt": "card-b", "validate": "card-b"
    }
    assert routing.phases["validate"] is routing.tiers["t2"]


def test_a_model_card_is_not_a_routing_file(tmp_path: Path, cards: Path) -> None:
    with pytest.raises(RoutingError, match="'kind' must be 'routing'"):
        load_phase_routing(cards / "a.yaml")
    with pytest.raises(ModelCardError):  # and the converse: the example is not a card
        load_model_card(_EXAMPLE)


def test_errors_are_chained_to_their_cause(tmp_path: Path, cards: Path) -> None:
    with pytest.raises(RoutingError, match="invalid routing file path"):
        load_phase_routing("r\0.yaml")
    with pytest.raises(RoutingError) as missing_file:
        load_phase_routing(tmp_path / "absent.yaml")
    assert isinstance(missing_file.value.__cause__, OSError)
    (cards / "broken.yaml").write_text("id: half-a-card\n", encoding="utf-8")
    with pytest.raises(RoutingError) as bad_card:
        _load(tmp_path, _HEAD + "default: ../cards/broken.yaml\n")
    assert isinstance(bad_card.value.__cause__, ModelCardError)
    with pytest.raises(RoutingError) as absent_card:
        _load(tmp_path, _HEAD + "default: ../cards/absent.yaml\n")
    assert isinstance(absent_card.value.__cause__, OSError)


# --------------------------------------------------------------------------- doctor (fact 8)


def test_doctor_never_scans_the_routing_subfolder(tmp_path: Path, cards: Path) -> None:
    real = doctor.scan_model_cards(_REPO / "models")
    assert real and all("routing" not in Path(info.path).parts for info in real)
    models = tmp_path / "models"
    write_card(models / "only.yaml", "card-only")
    write_routing(models / "routing" / "r.yaml", _EXAMPLE.read_text(encoding="utf-8"))
    scanned = doctor.scan_model_cards(models)
    assert [(Path(i.path).name, i.ok) for i in scanned] == [("only.yaml", True)]
