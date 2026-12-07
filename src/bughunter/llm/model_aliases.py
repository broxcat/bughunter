"""Model slug aliases — retired provider slugs mapped to a live successor.

The table is DATA, never code (no model name may be hard-coded in ``src``): it lives in
``<models dir>/aliases/model-aliases.yaml`` beside the cards, in a sub-folder so it is
never scanned as a card. ``load_model_card`` applies it to ``card.model`` when the file
sits at ``<card dir>/ALIASES_RELPATH``; absent -> no aliasing; malformed -> error (never
silently ignored). Resolution is ONE hop (no chains); an unknown slug is unchanged.

File format::

    kind: model-aliases     # required discriminant
    version: 1              # required, only value
    aliases: {old: new}     # str -> str, non-empty; no self-map; no value is also a key
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml

ALIASES_RELPATH = Path("aliases") / "model-aliases.yaml"
ALIASES_KIND = "model-aliases"
ALIASES_VERSION = 1
_TOP_KEYS = ("kind", "version", "aliases")


class ModelAliasError(ValueError):
    """A malformed aliases file. Messages name a key, never dump values."""


def _hint(key: object) -> str:
    """A key, for an error message: only a short slug-shaped key is echoed."""
    if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_./:-]{1,80}", key):
        return repr(key)
    return "<key>"


class _UniqueKeyLoader(yaml.SafeLoader):
    """``SafeLoader`` refusing duplicate mapping keys."""


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
    loader.flatten_mapping(node)
    seen: list[Any] = []
    for key_node, _value in node.value:
        key = loader.construct_object(key_node)
        if key in seen:
            raise ModelAliasError(f"aliases file: duplicate key {_hint(key)}")
        seen.append(key)
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def load_model_aliases(path: str | Path) -> Mapping[str, str]:
    """Load and strictly validate an aliases file; an immutable ``old -> new`` mapping."""
    raw = Path(path).read_text(encoding="utf-8")
    try:
        data = yaml.load(raw, Loader=_UniqueKeyLoader)  # SafeLoader subclass
    except (yaml.YAMLError, RecursionError) as exc:
        raise ModelAliasError(f"aliases file is not valid YAML ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ModelAliasError("aliases file must be a YAML mapping")
    for key in data:
        if key not in _TOP_KEYS:
            raise ModelAliasError(f"aliases file: unknown key {_hint(key)}")
    for key in _TOP_KEYS:
        if key not in data:
            raise ModelAliasError(f"aliases file: '{key}' is required")
    if data["kind"] != ALIASES_KIND:
        raise ModelAliasError(f"aliases file: 'kind' must be {ALIASES_KIND!r}")
    version = data["version"]
    if isinstance(version, bool) or version != ALIASES_VERSION:
        raise ModelAliasError(f"aliases file: 'version' must be {ALIASES_VERSION}")
    table = data["aliases"]
    if not isinstance(table, dict):
        raise ModelAliasError("aliases file: 'aliases' must be a mapping")
    out: dict[str, str] = {}
    for old, new in table.items():
        if not isinstance(old, str) or not old.strip():
            raise ModelAliasError("aliases file: every alias key must be a non-empty string")
        if not isinstance(new, str) or not new.strip():
            raise ModelAliasError(
                f"aliases file: alias {_hint(old)} must map to a non-empty string")
        if old == new:
            raise ModelAliasError(f"aliases file: alias {_hint(old)} maps to itself")
        out[old] = new
    for old, new in out.items():
        if new in out:
            raise ModelAliasError(
                f"aliases file: alias {_hint(old)} chains (its target is also a key)")
    return MappingProxyType(out)


def resolve_model_alias(slug: str | None, aliases: Mapping[str, str]) -> str | None:
    """The live successor of a retired ``slug`` (single hop); anything else unchanged."""
    if slug is None:
        return None
    return aliases.get(slug, slug)
