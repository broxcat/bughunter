"""S5-B packaging: the wheel builds offline and runs from anywhere (PLAN §S5.10.7–8).

- I127: ``uv build --wheel --offline`` succeeds and ships the skills tree, the five
  model-card files and ``config.example.toml``, with no duplicate entry and nothing
  written into the repository. SKIP only when ``uv`` is absent or when it reports the
  build backend missing from its offline cache; any other build failure FAILS.
- I128: the extracted wheel, imported by ``python -I`` from a blank CWD with the extract
  FIRST on ``sys.path``, resolves cards, routings and skills by NAME inside the extract
  (``config.models_dir()``, ``assets.resolve_card_ref``/``resolve_routing_ref``,
  ``assets.skills_root``) and never reads nor creates anything in the CWD.
"""

from __future__ import annotations

import collections
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_PKG = _REPO / "src" / "bughunter"

_MODEL_FILES = {
    "claude-haiku.yaml",
    "claude-opus.yaml",
    "claude-sonnet.yaml",
    "aliases/model-aliases.yaml",
    "routing/example.yaml",
}


def _backend_missing_offline(output: str) -> bool:
    """uv's own wording when the build backend is not in its cache and the network is off."""
    return "build-system.requires" in output and (
        "not found in the cache" in output or "network was disabled" in output
    )


def _repo_listing() -> dict[str, list[str]]:
    # dist/, build/, *.egg-info would land in one of these folders.
    return {str(d): sorted(os.listdir(d)) for d in (_REPO, _REPO / "src", _PKG)}


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv not on PATH")
    out = tmp_path_factory.mktemp("wheel-out")
    before = _repo_listing()
    proc = subprocess.run(
        [uv, "build", "--wheel", "--offline", "--out-dir", str(out)],
        cwd=_REPO, capture_output=True, text=True, timeout=300, check=False,
    )
    output = proc.stdout + proc.stderr
    if proc.returncode != 0 and _backend_missing_offline(output):
        pytest.skip("build backend not in uv's offline cache")
    assert proc.returncode == 0, f"uv build --wheel --offline failed:\n{output}"
    assert _repo_listing() == before, "uv build wrote into the repository"
    assert not (_REPO / "dist").exists()
    wheels = sorted(out.glob("*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


# --- I127 -------------------------------------------------------------------------------------


def test_wheel_has_no_duplicate_entry(wheel: Path) -> None:
    names = zipfile.ZipFile(wheel).namelist()
    dups = sorted(n for n, c in collections.Counter(names).items() if c > 1)
    assert dups == []


def test_wheel_ships_the_skills_tree(wheel: Path) -> None:
    names = set(zipfile.ZipFile(wheel).namelist())
    root = _PKG / "skills"
    expected = {
        "bughunter/skills/" + p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    }
    assert "bughunter/skills/_manifest.json" in expected
    assert expected <= names, sorted(expected - names)


def test_wheel_ships_the_model_cards_byte_for_byte(wheel: Path) -> None:
    zf = zipfile.ZipFile(wheel)
    shipped = {
        n.removeprefix("bughunter/models/")
        for n in zf.namelist()
        if n.startswith("bughunter/models/") and not n.endswith("/")
    }
    assert shipped == _MODEL_FILES
    for rel in sorted(_MODEL_FILES):
        assert zf.read(f"bughunter/models/{rel}") == (_REPO / "models" / rel).read_bytes(), rel


def test_wheel_ships_the_config_template(wheel: Path) -> None:
    assert "bughunter/config.example.toml" in zipfile.ZipFile(wheel).namelist()


def test_wheel_ships_the_card_template(wheel: Path) -> None:
    # S9-D (§S9-D.6, I239): `bughunter setup --provider openai-compatible` renders it.
    zf = zipfile.ZipFile(wheel)
    assert "bughunter/card.openai-compatible.yaml.in" in zf.namelist()
    assert zf.read("bughunter/card.openai-compatible.yaml.in") == (
        _PKG / "card.openai-compatible.yaml.in").read_bytes()


def test_wheel_ships_the_notebook_package_and_templates(wheel: Path) -> None:
    # S8-B (§S8-B.7, hyp. 453): the notebook and its templates are package data.
    names = set(zipfile.ZipFile(wheel).namelist())
    root = _PKG / "notebook"
    expected = {
        "bughunter/notebook/" + p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    }
    pinned = {f"bughunter/notebook/templates/{n}" for n in ("hunt.md", "finding.md",
                                                             "wording.json")}
    assert pinned | {"bughunter/notebook/__init__.py"} <= expected
    assert expected <= names, sorted(expected - names)


# --- I128 -------------------------------------------------------------------------------------

# Runs under `python -I` (no PYTHONPATH, no user site, no script dir on sys.path); the venv's
# site-packages still provide httpx/yaml. argv[1] = the extract, put FIRST on sys.path.
_PROBE = r"""
import json, os, sys
ext = sys.argv[1]
sys.path.insert(0, ext)
cwd0 = os.getcwd()
import bughunter
from bughunter import assets, config
from bughunter.llm import load_model_card
from bughunter.llm.routing import load_phase_routing
from bughunter.orchestrator.context import load_skill_md
card = assets.resolve_card_ref("claude-sonnet")
routing_path = assets.resolve_routing_ref("example")
routing = load_phase_routing(routing_path)
skills = assets.skills_root()
mods = sorted(
    m.__file__
    for name, m in list(sys.modules.items())
    if (name == "bughunter" or name.startswith("bughunter."))
    and getattr(m, "__file__", None)
)
print(json.dumps({
    "file": bughunter.__file__,
    "modules": mods,
    "models_dir": str(config.models_dir()),
    "card": str(card),
    "card_is_absolute": card.is_absolute(),
    "card_id": load_model_card(card).id,
    "routing": str(routing_path),
    "routing_source": str(routing.source),
    "routing_default": routing.default.id if routing.default else None,
    "skills_root": str(skills),
    "skill_recon": len(load_skill_md(skills, "recon")),
    "cwd_after": os.getcwd(),
    "cwd0": cwd0,
    "cwd_entries": sorted(os.listdir(cwd0)),
}))
"""


def _under(path: str, root: Path) -> bool:
    return Path(path).resolve().is_relative_to(root)


def test_extracted_wheel_resolves_assets_by_name_from_any_cwd(
    wheel: Path, tmp_path: Path
) -> None:
    x = tmp_path / "x"
    ext = (x / "ext").resolve()
    ext.mkdir(parents=True)
    with zipfile.ZipFile(wheel) as zf:
        zf.extractall(ext)
    # models_dir()'s checkout rule looks at parents[2] of bughunter/config.py == <tmp>/x.
    assert not (x / "pyproject.toml").exists()
    blank = tmp_path / "blank-cwd"
    blank.mkdir()
    env = dict(os.environ)
    env.update({
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "xdg-config"),   # absent: no user models/skills
        "XDG_STATE_HOME": str(tmp_path / "xdg-state"),
    })
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _PROBE, str(ext)],
        cwd=blank, env=env, capture_output=True, text=True, timeout=120, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    got = json.loads(proc.stdout.strip().splitlines()[-1])

    pkg = ext / "bughunter"
    assert _under(got["file"], ext)
    assert got["modules"] and all(_under(m, ext) for m in got["modules"]), got["modules"]
    assert Path(got["models_dir"]).resolve() == pkg / "models"
    assert got["card_is_absolute"]
    assert Path(got["card"]).resolve() == pkg / "models" / "claude-sonnet.yaml"
    assert got["card_id"] == "claude-sonnet"
    assert Path(got["routing"]).resolve() == pkg / "models" / "routing" / "example.yaml"
    assert Path(got["routing_source"]).resolve() == Path(got["routing"]).resolve()
    assert got["routing_default"] == "claude-opus"
    assert Path(got["skills_root"]).resolve() == pkg / "skills"
    assert got["skill_recon"] > 0
    # The CWD is never consulted nor written: no models/, skills/, state, nothing.
    assert Path(got["cwd_after"]).resolve() == blank.resolve() == Path(got["cwd0"]).resolve()
    assert got["cwd_entries"] == []
    assert os.listdir(blank) == []
