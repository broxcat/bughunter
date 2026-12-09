"""Skill catalogue integrity: every manifest entry resolves to a real SKILL.md with valid
YAML frontmatter, folder-name == ``name``, unique names, and the web2 vuln-class coverage
(>= 26 classes, each with a payloads.md). Pure data checks — no network, no model."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[1]
_SKILLS = _REPO / "src" / "bughunter" / "skills"
_MANIFEST = _SKILLS / "_manifest.json"


def _frontmatter(path: Path) -> dict[str, object]:
    text = path.read_text(encoding="utf-8")
    m = re.match(r"\A---\n(.*?)\n---\n", text, re.DOTALL)
    assert m is not None, f"{path}: missing YAML frontmatter"
    data = yaml.safe_load(m.group(1))
    assert isinstance(data, dict), f"{path}: frontmatter is not a mapping"
    return data


def _manifest() -> list[dict[str, object]]:
    import json

    raw = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    assert isinstance(raw, list)
    return raw


def test_every_manifest_entry_resolves_to_a_skill() -> None:
    for entry in _manifest():
        path = entry.get("path")
        assert isinstance(path, str) and path, f"entry {entry.get('name')}: no path"
        skill = _SKILLS / path
        assert skill.is_file(), f"{entry.get('name')}: path does not resolve -> {skill}"


def test_manifest_names_are_unique() -> None:
    names = [e["name"] for e in _manifest()]
    assert len(names) == len(set(names)), f"duplicate skill names: {names}"


def test_manifest_name_equals_folder_name() -> None:
    # The loader resolves a skill BY NAME (``<name>/SKILL.md`` or ``vuln/<name>/SKILL.md``),
    # so the folder that holds the SKILL.md must be exactly ``name``.
    for entry in _manifest():
        name = entry["name"]
        path = str(entry["path"])
        folder = Path(path).parent.name
        assert folder == name, f"{name}: lives in folder '{folder}' (path={path})"


def test_manifest_entry_frontmatter_matches_name() -> None:
    for entry in _manifest():
        data = _frontmatter(_SKILLS / str(entry["path"]))
        assert data.get("name") == entry["name"], (
            f"{entry['name']}: frontmatter name is {data.get('name')!r}"
        )
        assert isinstance(data.get("description"), str) and str(data["description"]).strip()
        triggers = data.get("triggers")
        assert isinstance(triggers, list) and triggers, f"{entry['name']}: empty triggers"
        assert isinstance(data.get("wstg"), list), f"{entry['name']}: wstg not a list"


def _vuln_dirs() -> list[Path]:
    return sorted(p for p in (_SKILLS / "vuln").iterdir() if p.is_dir())


def test_at_least_26_vuln_classes() -> None:
    assert len(_vuln_dirs()) >= 26, f"only {len(_vuln_dirs())} vuln classes found"


@pytest.mark.parametrize("vuln_dir", _vuln_dirs(), ids=lambda p: p.name)
def test_each_vuln_class_is_well_formed(vuln_dir: Path) -> None:
    skill = vuln_dir / "SKILL.md"
    payloads = vuln_dir / "payloads.md"
    assert skill.is_file(), f"{vuln_dir.name}: missing SKILL.md"
    assert payloads.is_file(), f"{vuln_dir.name}: missing payloads.md"
    data = _frontmatter(skill)
    assert data.get("name") == vuln_dir.name
    triggers = data.get("triggers")
    assert isinstance(triggers, list) and triggers
    wstg = data.get("wstg")
    assert isinstance(wstg, list) and wstg, f"{vuln_dir.name}: empty wstg"


def test_all_vuln_classes_are_in_the_manifest() -> None:
    manifest_vuln = {
        Path(str(e["path"])).parent.name
        for e in _manifest()
        if str(e["path"]).startswith("vuln/")
    }
    on_disk = {p.name for p in _vuln_dirs()}
    missing = on_disk - manifest_vuln
    assert not missing, f"vuln classes on disk but absent from manifest: {sorted(missing)}"
