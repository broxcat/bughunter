"""Asset resolver (S5-B, PLAN §S5.10.1): model cards and routing files BY NAME, the skills
tree and (S6-2) the ffuf wordlists, found in FIXED folders — never the CWD.

Search order for a kind (only the folders that exist; the first holding a name wins):
(a) ``--models-dir`` (models only, as typed), (b) ``user_config_dir()/<kind>``, (c) the
checkout's ``models/`` (:func:`bughunter.config.checkout_models_dir`: models only, and ONLY
when a checkout is detected — an installed wheel has none), (d) the copy embedded in the
package. A NAME has neither ``/`` nor ``\\`` nor a ``.yaml``/``.yml`` suffix;
anything else is a PATH, used as typed (no I/O here). Nothing is cached nor created.
"""

from __future__ import annotations

import importlib.resources
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from bughunter import config

# CLOSED: a new kind is a PLAN delta. "wordlists" (S6-2.1(5)): user > embedded, resolved PER
# FILE by ``tools.recon.wordlists``; like "skills", no checkout tier.
AssetKind = Literal["models", "skills", "wordlists"]
AssetOrigin = Literal["explicit", "user", "checkout", "embedded"]
CARD_NAME_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")  # fullmatch
SKILLS_MANIFEST: Final = "_manifest.json"
ROUTING_SUBDIR: Final = "routing"
_CARD_SUFFIXES: Final = (".yaml", ".yml")  # case as ``llm.routing._is_card_path``


@dataclass(frozen=True)
class AssetDir:
    origin: AssetOrigin
    path: Path


class CardRefError(ValueError):
    """A card/routing NAME that cannot be resolved. The message is complete (it names the
    source, the folders searched and the known names, never the value); the CLI prefixes
    ``error: `` and exits 2."""


def embedded_dir(kind: AssetKind) -> Path:
    """The copy shipped inside the package. File system only (installed wheel or editable);
    a zip import is not supported (its path does not exist => ignored). Never created."""
    return Path(str(importlib.resources.files("bughunter") / kind))


def asset_dirs(kind: AssetKind, explicit: Path | None = None) -> list[AssetDir]:
    """The EXISTING folders of ``kind``, in search order; a folder already listed (same
    ``resolve()``) is dropped, the first kept. The CWD is never consulted."""
    candidates: list[AssetDir] = []
    if kind == "models" and explicit is not None:
        candidates.append(AssetDir("explicit", explicit))
    candidates.append(AssetDir("user", config.user_config_dir() / kind))
    checkout = config.checkout_models_dir() if kind == "models" else None
    if checkout is not None:  # a wheel: no checkout, its cards are "embedded"
        candidates.append(AssetDir("checkout", checkout))
    candidates.append(AssetDir("embedded", embedded_dir(kind)))
    found: list[AssetDir] = []
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            if not candidate.path.is_dir():
                continue
            key = candidate.path.resolve()
        except (OSError, RuntimeError):
            continue
        if key not in seen:
            seen.add(key)
            found.append(candidate)
    return found


def search_dirs(kind: AssetKind, explicit: Path | None = None) -> list[Path]:
    return [d.path for d in asset_dirs(kind, explicit)]


def is_bare_name(value: str) -> bool:
    """A NAME (resolved in the search folders), not a path: no ``/``, no ``\\``, no
    ``.yaml``/``.yml`` suffix."""
    return "/" not in value and "\\" not in value and not value.endswith(_CARD_SUFFIXES)


def _winners(dirs: list[AssetDir], sub: str | None) -> list[tuple[str, AssetDir]]:
    """``(stem, first folder holding it)`` of ``<d>[/sub]/*.yaml`` (files, not recursive),
    sorted by stem."""
    won: dict[str, AssetDir] = {}
    for d in dirs:
        folder = d.path / sub if sub else d.path
        try:
            entries = sorted(folder.glob("*.yaml"))
        except OSError:
            continue
        for entry in entries:
            if entry.stem not in won and entry.is_file():
                won[entry.stem] = d
    return sorted(won.items())


def list_cards(explicit: Path | None = None) -> list[tuple[str, AssetDir]]:
    return _winners(asset_dirs("models", explicit), None)


def list_routings(explicit: Path | None = None) -> list[tuple[str, AssetDir]]:
    return _winners(asset_dirs("models", explicit), ROUTING_SUBDIR)


def _resolve(value: str, *, explicit_dir: Path | None, what: str, routing: bool) -> Path:
    if not is_bare_name(value):
        return Path(value)
    kind = "routing file" if routing else "model card"
    if CARD_NAME_RE.fullmatch(value) is None:
        raise CardRefError(
            f"{what}: not a valid {kind} name (a name is 1 to 64 of A-Z a-z 0-9 . _ -, "
            "starting with a letter or a digit; a path contains a '/' or ends in .yaml)")
    dirs = search_dirs("models", explicit_dir)
    folders = [d / ROUTING_SUBDIR if routing else d for d in dirs]
    for folder in folders:
        candidate = folder / f"{value}.yaml"
        if candidate.is_file():
            return candidate.absolute()
    names = [name for name, _ in (list_routings if routing else list_cards)(explicit_dir)]
    raise CardRefError(
        f"{what}: no {kind} of that name (searched: "
        f"{', '.join(str(f) for f in folders) or 'no folder'}; known names: "
        f"{', '.join(names) or 'none'}); a path (with a '/' or a .yaml suffix) is used as "
        "typed")


def resolve_card_ref(value: str, *, explicit_dir: Path | None = None,
                     what: str = "--model") -> Path:
    """A NAME => the ABSOLUTE path of the first ``<d>/<value>.yaml`` of the search folders
    (an invalid or unknown name => :class:`CardRefError`); a namesake in the CWD NEVER
    counts. A PATH => ``Path(value)`` as typed (no I/O)."""
    return _resolve(value, explicit_dir=explicit_dir, what=what, routing=False)


def resolve_routing_ref(value: str, *, explicit_dir: Path | None = None,
                        what: str = "--routing") -> Path:
    """As :func:`resolve_card_ref`, for ``<d>/routing/<value>.yaml``."""
    return _resolve(value, explicit_dir=explicit_dir, what=what, routing=True)


def skills_root() -> Path:
    """``user_config_dir()/skills`` when its ``_manifest.json`` is a file: that WHOLE tree
    replaces the embedded one (never merged, never a per-skill fallback); else the embedded
    tree. Resolved on every call."""
    user = config.user_config_dir() / "skills"
    if (user / SKILLS_MANIFEST).is_file():
        return user
    return embedded_dir("skills")


__all__ = [
    "CARD_NAME_RE", "SKILLS_MANIFEST", "AssetDir", "AssetKind", "AssetOrigin", "CardRefError",
    "asset_dirs", "embedded_dir", "is_bare_name", "list_cards", "list_routings",
    "resolve_card_ref", "resolve_routing_ref", "search_dirs", "skills_root",
]
