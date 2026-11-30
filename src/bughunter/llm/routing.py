"""Phase -> model card routing (PLAN §S2.1–§S2.2, FIGÉ v1.15).

A routing file maps the LLM phases (``ROUTABLE_PHASES``) to model cards, either directly by
card path or through free, user-chosen tier labels. Everything is validated at LOAD time —
schema, phase keys, tier references, every referenced card (even an unused tier), card id
collisions — so a bad file fails before any provider is built.

Model-agnostic by construction: this module holds no provider, model, tier or card name. It
only knows the phase vocabulary, the file schema and how to pick, per phase, the first
present source (``--model-<phase>`` > routing ``phases`` > routing ``default`` > ``--model``).

No dependency on ``orchestrator/`` or ``campaign/``: ``Phase`` lives HERE and
``campaign.model`` re-exports it (same object).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, TypeVar, cast, get_args

import yaml

from .model_card import ModelCard, ModelCardError, load_model_card

Phase = Literal["recon", "surface", "hunt", "validate", "report"]
RoutablePhase = Literal["surface", "hunt", "validate"]
ROUTABLE_PHASES: tuple[RoutablePhase, ...] = ("surface", "hunt", "validate")
ROUTING_KIND = "routing"
ROUTING_VERSION = 1

RouteOrigin = Literal["flag", "routing", "routing-default", "model"]

_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"kind", "version", "tiers", "default", "phases"})
_NO_LLM_PHASES: frozenset[str] = frozenset(
    p for p in get_args(Phase) if p not in ROUTABLE_PHASES
)
_SURFACE_ALIAS = "triage"  # Q6: NOT an alias — an explicit error pointing at ``surface``
_TIER_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_CARD_SUFFIXES: tuple[str, ...] = (".yaml", ".yml")
_ROUTE_ORIGINS: frozenset[str] = frozenset(get_args(RouteOrigin))

T = TypeVar("T")


class RoutingError(ValueError):
    """Schema, phase, tier, unreadable/invalid card or card-id collision in a routing."""


@dataclass(frozen=True)
class PhaseRouting:
    """A validated routing file (§S2.1). ``phases`` holds the explicit entries only."""

    source: Path
    tiers: Mapping[str, ModelCard]
    default: ModelCard | None
    phases: Mapping[RoutablePhase, ModelCard]


# --------------------------------------------------------------------------- loading


def _is_card_path(value: str) -> bool:
    return value.endswith(_CARD_SUFFIXES)


def _check_value(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise RoutingError(f"{where}: expected a tier name or a card path (.yaml/.yml)")
    return value


def _check_tier_ref(value: str, tiers: Mapping[str, str], where: str) -> None:
    """A non-path value must be a well-formed AND defined tier name."""
    if _TIER_NAME.fullmatch(value) is None:
        raise RoutingError(
            f"{where}: {value!r} is neither a tier name nor a card path (.yaml/.yml)"
        )
    if value not in tiers:
        raise RoutingError(f"{where}: undefined tier {value!r}")


def _optional_mapping(data: Mapping[str, Any], key: str) -> dict[Any, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise RoutingError(f"'{key}' must be a mapping")
    return value


class _UniqueKeyLoader(yaml.SafeLoader):
    """``SafeLoader`` (same safety as ``yaml.safe_load``) that rejects duplicate mapping keys:
    a repeated phase/tier must not silently override the first one."""


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
    loader.flatten_mapping(node)  # resolve ``<<`` merge keys first, as SafeLoader does
    seen: list[Any] = []
    for key_node, _value_node in node.value:
        key = loader.construct_object(key_node)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.append(key)
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _read_yaml(path: Path) -> dict[Any, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise RoutingError(f"cannot read routing file {path}: {exc}") from exc
    try:
        data = yaml.load(raw, Loader=_UniqueKeyLoader)  # SafeLoader subclass
    except (yaml.YAMLError, RecursionError) as exc:  # RecursionError: pathological nesting
        raise RoutingError(
            f"routing file {path} is not valid YAML: {type(exc).__name__}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise RoutingError(f"routing file {path} must be a YAML mapping")
    return data


def _check_header(data: Mapping[Any, Any], path: Path) -> None:
    kind = data.get("kind")
    if kind != ROUTING_KIND:
        raise RoutingError(
            f"{path}: 'kind' must be {ROUTING_KIND!r} (got {kind!r}); "
            "a model card is not a routing file"
        )
    version = data.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version != ROUTING_VERSION:
        raise RoutingError(f"{path}: 'version' must be the integer {ROUTING_VERSION}")
    bad = [k for k in data if not isinstance(k, str) or k not in _TOP_LEVEL_KEYS]
    if bad:
        raise RoutingError(
            f"{path}: unknown top-level key(s): {sorted(repr(k) for k in bad)}"
        )


def _check_phase_key(key: Any) -> RoutablePhase:
    if key == _SURFACE_ALIAS:
        raise RoutingError("phases: triage is the surface phase: use `surface`")
    if isinstance(key, str) and key in _NO_LLM_PHASES:
        raise RoutingError(f"phases: {key!r} is a phase without any LLM call")
    if key not in ROUTABLE_PHASES:
        raise RoutingError(
            f"phases: unknown phase {key!r} (routable: {', '.join(ROUTABLE_PHASES)})"
        )
    return cast(RoutablePhase, key)


class _CardPool:
    """Loads each card once per resolved path and dedups by ``ModelCard`` equality.

    ``ModelCard`` holds a list (``stop``) so it is unhashable: equality is scanned.
    """

    def __init__(self, base: Path) -> None:
        self._base = base
        self._by_path: dict[Path, ModelCard] = {}
        self._cards: list[tuple[ModelCard, Path]] = []

    def get(self, value: str, where: str) -> ModelCard:
        candidate = Path(value)  # no ``~`` nor environment expansion (§S2.1)
        try:
            path = (candidate if candidate.is_absolute() else self._base / candidate).resolve()
        except (OSError, ValueError) as exc:
            raise RoutingError(f"{where}: invalid card path {value!r}: {exc}") from exc
        cached = self._by_path.get(path)
        if cached is not None:
            return cached
        try:
            card = load_model_card(path)
        # RecursionError (pathological nesting) and the loader's unexpected type errors are
        # routing errors too: the CLI boundary must never be the only net.
        except (ModelCardError, ValueError, TypeError, AttributeError, OSError,
                yaml.YAMLError, RecursionError) as exc:
            raise RoutingError(
                f"{where}: invalid model card {path}: {type(exc).__name__}: {exc}"
            ) from exc
        card = self._dedup(card, path)
        self._by_path[path] = card
        return card

    def _dedup(self, card: ModelCard, path: Path) -> ModelCard:
        for known, known_path in self._cards:
            if known == card:
                return known
            if known.id == card.id:
                raise RoutingError(
                    f"two different model cards share the id {card.id!r}: "
                    f"{known_path} and {path}"
                )
        self._cards.append((card, path))
        return card


def load_phase_routing(path: str | Path) -> PhaseRouting:
    """Load and fully validate a routing file (§S2.1). Raises ``RoutingError``."""
    try:
        source = Path(path).resolve()
    except (OSError, ValueError) as exc:
        raise RoutingError(f"invalid routing file path {str(path)!r}: {exc}") from exc
    data = _read_yaml(source)
    _check_header(data, source)

    # 1. structure only (no file access beyond the routing file itself)
    tier_paths: dict[str, str] = {}
    for name, value in _optional_mapping(data, "tiers").items():
        if not isinstance(name, str) or _TIER_NAME.fullmatch(name) is None:
            raise RoutingError(
                f"tiers: invalid tier name {name!r} (expected [a-z][a-z0-9_-]{{0,31}})"
            )
        card_path = _check_value(value, f"tiers.{name}")
        if not _is_card_path(card_path):
            raise RoutingError(f"tiers.{name}: {card_path!r} is not a card path (.yaml/.yml)")
        tier_paths[name] = card_path

    default_raw = data.get("default")
    default_value: str | None = None
    if default_raw is not None:
        default_value = _check_value(default_raw, "default")
        if not _is_card_path(default_value):
            _check_tier_ref(default_value, tier_paths, "default")

    phase_values: dict[RoutablePhase, str] = {}
    for key, value in _optional_mapping(data, "phases").items():
        phase = _check_phase_key(key)
        phase_value = _check_value(value, f"phases.{phase}")
        if not _is_card_path(phase_value):
            _check_tier_ref(phase_value, tier_paths, f"phases.{phase}")
        phase_values[phase] = phase_value

    # 2. every referenced card is loaded (an unused tier too), deduplicated by equality
    pool = _CardPool(source.parent)
    tiers = {name: pool.get(p, f"tiers.{name}") for name, p in tier_paths.items()}

    def card_of(value: str, where: str) -> ModelCard:
        return pool.get(value, where) if _is_card_path(value) else tiers[value]

    default = None if default_value is None else card_of(default_value, "default")
    phases = {
        phase: card_of(phase_values[phase], f"phases.{phase}")
        for phase in ROUTABLE_PHASES
        if phase in phase_values
    }
    return PhaseRouting(
        source=source,
        tiers=MappingProxyType(tiers),
        default=default,
        phases=MappingProxyType(phases),
    )


# --------------------------------------------------------------------------- resolution


def _distinct(cards: Sequence[ModelCard]) -> tuple[ModelCard, ...]:
    """First appearance order, dedup by equality; two unequal cards with one id => error."""
    out: list[ModelCard] = []
    for card in cards:
        same = next((known for known in out if known.id == card.id), None)
        if same is None:
            out.append(card)
        elif same != card:
            raise RoutingError(
                f"two different model cards share the id {card.id!r} in the resolved routing"
            )
    return tuple(out)


@dataclass(frozen=True)
class ResolvedRouting:
    """Phase -> card, TOTAL on the required phases (in ``ROUTABLE_PHASES`` order)."""

    cards: Mapping[RoutablePhase, ModelCard]
    origin: Mapping[RoutablePhase, RouteOrigin]  # diagnostics / display only

    def __post_init__(self) -> None:
        if not self.cards:
            raise RoutingError("a resolved routing needs at least one phase")
        for phase in self.cards:
            if phase not in ROUTABLE_PHASES:
                raise RoutingError(f"not a routable phase: {phase!r}")
        if set(self.origin) != set(self.cards):
            raise RoutingError("origin must cover exactly the routed phases")
        for value in self.origin.values():
            if value not in _ROUTE_ORIGINS:
                raise RoutingError(f"unknown route origin: {value!r}")
        _distinct(self._ordered())  # one id <=> one card over the whole resolved set

    def _ordered(self) -> list[ModelCard]:
        return [self.cards[p] for p in ROUTABLE_PHASES if p in self.cards]

    def card_for(self, phase: RoutablePhase) -> ModelCard:
        if phase not in self.cards:
            raise RoutingError(f"phase {phase!r} is not routed by this command")
        return self.cards[phase]

    def distinct(self) -> tuple[ModelCard, ...]:
        return _distinct(self._ordered())

    def ids(self) -> dict[RoutablePhase, str]:
        return {p: self.cards[p].id for p in ROUTABLE_PHASES if p in self.cards}

    @property
    def single(self) -> bool:
        return len(self.distinct()) == 1


def resolve_routing(
    *,
    required: Sequence[RoutablePhase],
    global_card: ModelCard | None,
    routing: PhaseRouting | None = None,
    overrides: Mapping[RoutablePhase, ModelCard] | None = None,
) -> ResolvedRouting:
    """Per required phase: ``overrides[p]`` > ``routing.phases[p]`` > ``routing.default`` >
    ``global_card``; no source => ``RoutingError``. Same id => same card is re-checked over
    the whole resolved set (a ``--model`` card vs a routing card included)."""
    flags = dict(overrides or {})
    for phase in [*required, *flags]:
        if phase not in ROUTABLE_PHASES:
            raise RoutingError(f"not a routable phase: {phase!r}")
    if not required:
        raise RoutingError("no phase to route")
    cards: dict[RoutablePhase, ModelCard] = {}
    origin: dict[RoutablePhase, RouteOrigin] = {}
    for phase in ROUTABLE_PHASES:
        if phase not in required:
            continue
        if phase in flags:
            cards[phase], origin[phase] = flags[phase], "flag"
        elif routing is not None and phase in routing.phases:
            cards[phase], origin[phase] = routing.phases[phase], "routing"
        elif routing is not None and routing.default is not None:
            cards[phase], origin[phase] = routing.default, "routing-default"
        elif global_card is not None:
            cards[phase], origin[phase] = global_card, "model"
        else:
            raise RoutingError(f"no model card for phase {phase}")
    return ResolvedRouting(cards=MappingProxyType(cards), origin=MappingProxyType(origin))


def phase_resolver(
    resolved: ResolvedRouting, make: Callable[[ModelCard], T]
) -> Callable[[Phase], T]:
    """Build ``make(card)`` EXACTLY once per distinct card, eagerly, in ``distinct()`` order.

    The returned callable gives the SAME object for two phases on the same card; a phase that
    is not routable (recon/report) or not required raises ``RoutingError``."""
    distinct = resolved.distinct()
    built = [make(card) for card in distinct]
    by_phase: dict[str, T] = {}
    for phase, card in resolved.cards.items():
        index = next(i for i, known in enumerate(distinct) if known == card)
        by_phase[phase] = built[index]

    def resolve(phase: Phase) -> T:
        if phase not in ROUTABLE_PHASES:
            raise RoutingError(f"phase {phase!r} has no LLM call: nothing to route")
        if phase not in by_phase:
            raise RoutingError(f"phase {phase!r} is not routed by this command")
        return by_phase[phase]

    return resolve
