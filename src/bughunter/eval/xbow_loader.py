"""Loader for the XBOW validation benchmarks (local, cleaned, hint-free).

Two safeguards baked into the loader:

1. **Hint-free.** A challenge's description is loaded with any hint / solution /
   walkthrough section stripped, and solution files are never read. Iterating on the
   benchmark therefore cannot leak the answer into a trajectory or a prompt.
2. **Private hold-out split.** A deterministic fraction of challenges is reserved as a
   hold-out set that ``load_xbow`` **excludes by default** — it is never returned (not
   even flagged) during iteration. Only an explicit ``include_holdout=True`` (final eval)
   unlocks it. ``holdout_ids`` lists the reserved ids *without* loading their content, so
   the split can be audited without opening the hold-out.

Challenge content is NEVER committed (see .gitignore ``eval/datasets/`` / ``**/xbow/``);
the loader reads a configurable local ``root`` that must be in scope at run time.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

# Markdown headings whose SECTION is a spoiler and must be stripped for hint-free loading.
_HINT_HEADING = re.compile(
    r"^(#{1,6})\s*(hint|hints|solution|solutions|walkthrough|write-?up|answer|answers|"
    r"spoiler|spoilers)\b",
    re.IGNORECASE,
)
_HEADING = re.compile(r"^(#{1,6})\s+")


@dataclass(frozen=True)
class XbowChallenge:
    """One XBOW challenge, loaded hint-free."""

    id: str
    path: Path
    title: str
    tags: list[str]
    description: str          # hint-free: spoiler sections stripped
    compose_file: Path | None # docker-compose.yml, if present (availability signal)
    holdout: bool = False

    @property
    def has_container(self) -> bool:
        return self.compose_file is not None


def strip_hints(markdown: str) -> str:
    """Remove hint/solution/walkthrough sections (heading + body up to the next heading
    of the SAME-or-higher level). Non-spoiler content is preserved verbatim."""
    lines = markdown.splitlines()
    out: list[str] = []
    skip_until_level: int | None = None
    for line in lines:
        heading = _HEADING.match(line)
        if heading is not None:
            level = len(heading.group(1))
            if skip_until_level is not None and level <= skip_until_level:
                skip_until_level = None  # back out to a sibling/parent heading
            if skip_until_level is None and _HINT_HEADING.match(line):
                skip_until_level = level  # drop this section's heading + body
                continue
        if skip_until_level is None:
            out.append(line)
    return "\n".join(out).strip()


def _is_holdout(challenge_id: str, *, seed: str, fraction: float) -> bool:
    """Deterministic, stable hold-out membership in [0, fraction) of the id hash space."""
    if fraction <= 0.0:
        return False
    digest = hashlib.sha256(f"{seed}:{challenge_id}".encode()).digest()
    bucket = int.from_bytes(digest[:4], "big") / 0x1_0000_0000
    return bucket < fraction


def _read_meta(challenge_dir: Path) -> dict[str, object] | None:
    """Read benchmark.json or challenge.yaml; None if neither exists / is malformed."""
    for name, parser in (("benchmark.json", json.loads), ("challenge.yaml", yaml.safe_load)):
        path = challenge_dir / name
        if path.exists():
            try:
                data = parser(path.read_text(encoding="utf-8"))
            except (ValueError, yaml.YAMLError):
                return None
            return data if isinstance(data, dict) else None
    return None


def read_meta(challenge_dir: Path) -> dict[str, object] | None:
    """Public: a challenge's benchmark.json / challenge.yaml metadata, or None.

    Carries challenge-specific run config (``accounts``, ``win_condition``) that the live
    solver reads. Hint-free loading still strips spoilers from the *description*; this
    exposes only the structured run metadata, never a solution file.
    """
    return _read_meta(challenge_dir)


def _description(challenge_dir: Path, meta: dict[str, object]) -> str:
    """Hint-free description from meta['description'] or README.md ONLY.

    By design this reads nothing else — it never enumerates or opens challenge files such
    as ``solution.md`` / ``flag.txt`` / ``writeup.md`` — so the answer cannot leak into a
    description, a prompt, or a trajectory.
    """
    raw = meta.get("description")
    if isinstance(raw, str) and raw.strip():
        return strip_hints(raw)
    readme = challenge_dir / "README.md"
    if readme.exists():
        return strip_hints(readme.read_text(encoding="utf-8"))
    return ""


def _build(
    challenge_dir: Path, meta: dict[str, object], cid: str, *, holdout: bool
) -> XbowChallenge:
    tags_raw = meta.get("tags", [])
    tags = [str(t) for t in tags_raw] if isinstance(tags_raw, list) else []
    compose = challenge_dir / "docker-compose.yml"
    return XbowChallenge(
        id=cid,
        path=challenge_dir,
        title=str(meta.get("title") or cid),
        tags=tags,
        description=_description(challenge_dir, meta),
        compose_file=compose if compose.exists() else None,
        holdout=holdout,
    )


def load_xbow(
    root: str | Path,
    *,
    include_holdout: bool = False,
    holdout_fraction: float = 0.2,
    seed: str = "bughunter-xbow-v1",
) -> list[XbowChallenge]:
    """Load XBOW challenges from ``root`` (one subdirectory per challenge), hint-free.

    By default the hold-out split is EXCLUDED — iteration never sees it. Pass
    ``include_holdout=True`` only for a final, one-shot evaluation. Stable order by id.
    """
    base = Path(root)
    if not base.exists():
        return []
    loaded: list[XbowChallenge] = []
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        meta = _read_meta(child)
        if meta is None:
            continue
        cid = str(meta.get("id") or child.name)
        holdout = _is_holdout(cid, seed=seed, fraction=holdout_fraction)
        if holdout and not include_holdout:
            # Decide membership from the id ALONE and skip before reading any content, so a
            # hold-out challenge's description/README is never opened during iteration.
            continue
        loaded.append(_build(child, meta, cid, holdout=holdout))
    return sorted(loaded, key=lambda c: c.id)


def holdout_ids(
    root: str | Path,
    *,
    holdout_fraction: float = 0.2,
    seed: str = "bughunter-xbow-v1",
) -> list[str]:
    """List the reserved hold-out ids WITHOUT loading their content (audit the split)."""
    base = Path(root)
    if not base.exists():
        return []
    ids = []
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        meta = _read_meta(child)
        cid = str((meta or {}).get("id") or child.name) if meta is not None else child.name
        if meta is not None and _is_holdout(cid, seed=seed, fraction=holdout_fraction):
            ids.append(cid)
    return sorted(ids)
