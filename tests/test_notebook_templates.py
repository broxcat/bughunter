"""I212 — notebook templates (PLAN §S8-B.7). Static: no network, no generator call.

The three files live in ``bughunter/notebook/templates/``, are resolved through
``importlib.resources`` (never the CWD), carry exactly the frozen placeholders, the frozen
bare marker pairs and human headings in order, the six frozen wording keys, and no
denylisted string (§S8-A.5) outside the marker lines themselves.
"""

from __future__ import annotations

import importlib.resources
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from string import Template

import pytest

import bughunter

REPO = Path(__file__).resolve().parents[1]
PKG = Path(bughunter.__file__).resolve().parent
TEMPLATES = PKG / "notebook" / "templates"
FILES = ("finding.md", "hunt.md", "wording.json")

MARKER_RE = re.compile(
    r"<!-- bughunter:(begin|end) ([a-z][a-z0-9-]*)(?: sha256=([0-9a-f]{16}))? -->"
)
HUNT_BLOCKS = ("scope", "assets", "leads", "checklists", "optin", "findings")
DRAFT_BLOCKS = ("facts", "evidence")
HUNT_HEADINGS = [
    "## Program rules (human)",
    "## Leads and notes (human)",
    "## Journal (human)",
]
DRAFT_HEADINGS = [
    "## Summary (human)",
    "## Impact (human)",
    "## Severity — CVSS v3.1 (human)",
    "## Remediation (human)",
    "## Platform notes — YesWeHack / HackerOne (human)",
]
PLACEHOLDERS = {"hunt.md": {"target"}, "finding.md": {"target", "finding_id"}}
WORDING_KEYS = {
    "oos_reminder", "rate_reminder", "checklists_intro", "optin_intro", "optin_how",
    "no_checklists",
}


def _resolved() -> Path:
    return Path(str(importlib.resources.files("bughunter.notebook") / "templates")).resolve()


def _text(name: str) -> str:
    return (_resolved() / name).read_text(encoding="utf-8")


def _lines(name: str) -> list[str]:
    return _text(name).splitlines()


# --- tree + resolution ------------------------------------------------------------------------


def test_i212_tree_is_exactly_three_files() -> None:
    root = _resolved()
    assert root == TEMPLATES
    assert sorted(p.name for p in root.iterdir()) == sorted(FILES)
    assert all((root / name).is_file() for name in FILES)


def test_i212_importlib_ignores_a_cwd_homonym(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "bughunter" / "notebook" / "templates"
    fake.mkdir(parents=True)
    for name in FILES:
        (fake / name).write_text("HOMONYM\n", encoding="utf-8")
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "hunt.md").write_text("HOMONYM\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    root = _resolved()
    assert root == TEMPLATES
    for name in FILES:
        got = (root / name).read_bytes()
        assert got == (TEMPLATES / name).read_bytes()
        assert got != b"HOMONYM\n"


# --- placeholders -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(PLACEHOLDERS))
def test_i212_placeholders_exact(name: str) -> None:
    template = Template(_text(name))
    assert template.is_valid()
    assert set(template.get_identifiers()) == PLACEHOLDERS[name]
    full = {key: f"VALUE-{key}" for key in PLACEHOLDERS[name]}
    out = template.substitute(full)
    assert "$" not in out
    for key in PLACEHOLDERS[name]:
        assert f"VALUE-{key}" in out
        partial = {k: v for k, v in full.items() if k != key}
        with pytest.raises(KeyError):
            template.substitute(partial)


# --- marker pairs and headings ----------------------------------------------------------------


def _markers(lines: list[str]) -> list[tuple[int, str, str, str | None]]:
    found = []
    for index, line in enumerate(lines):
        match = MARKER_RE.fullmatch(line)
        if match:
            found.append((index, match.group(1), match.group(2), match.group(3)))
        else:
            assert "<!--" not in line, line  # no stray comment that could read as a marker
    return found


def _assert_bare_pairs(lines: list[str], blocks: tuple[str, ...]) -> dict[str, int]:
    markers = _markers(lines)
    expected = [(kind, block) for block in blocks for kind in ("begin", "end")]
    assert [(kind, block) for _, kind, block, _ in markers] == expected
    assert all(digest is None for *_, digest in markers)  # bare: no sha256 yet
    begins = {block: index for index, kind, block, _ in markers if kind == "begin"}
    ends = {block: index for index, kind, block, _ in markers if kind == "end"}
    for block in blocks:
        assert ends[block] == begins[block] + 1, block  # empty pair
    return begins


def test_i212_hunt_pairs_and_headings_in_order() -> None:
    lines = _lines("hunt.md")
    begins = _assert_bare_pairs(lines, HUNT_BLOCKS)
    headings = [line for line in lines if line.startswith("## ")]
    assert headings == HUNT_HEADINGS
    at = {h: lines.index(h) for h in HUNT_HEADINGS}
    assert at["## Program rules (human)"] < begins["scope"]
    assert begins["assets"] + 1 < at["## Leads and notes (human)"] < begins["checklists"]
    assert begins["leads"] + 1 < at["## Leads and notes (human)"]
    assert at["## Journal (human)"] > begins["findings"] + 1
    assert all(not line.startswith("#") for line in lines[at["## Journal (human)"] + 1:])


def test_i212_finding_pairs_and_headings_in_order() -> None:
    lines = _lines("finding.md")
    begins = _assert_bare_pairs(lines, DRAFT_BLOCKS)
    headings = [line for line in lines if line.startswith("## ")]
    assert headings == DRAFT_HEADINGS
    at = [lines.index(h) for h in DRAFT_HEADINGS]
    assert at == sorted(at)
    assert begins["facts"] == 0  # the generated '# <title>' opens the draft
    assert begins["facts"] + 1 < at[0] < begins["evidence"]  # facts, Summary, evidence
    assert begins["evidence"] + 1 < at[1]  # evidence, then Impact
    # The generated facts block carries the only H1 (the finding title).
    assert [line for line in lines if re.match(r"^#(?!#)", line)] == []


# --- wording ----------------------------------------------------------------------------------


def test_i212_wording_keys_and_shape() -> None:
    wording = json.loads(_text("wording.json"))
    assert isinstance(wording, dict)
    assert set(wording) == WORDING_KEYS
    for key, value in wording.items():
        assert isinstance(value, str) and value.strip() == value and value, key
        assert "\n" not in value and "\r" not in value, key
        assert "<!--" not in value, key


# --- denylist (§S8-A.5) -----------------------------------------------------------------------

DENY_SUBSTRINGS = [
    "javascript:", "onerror=", "onload=", "alert(", "document.cookie", "union select",
    "union all select", "sleep(", "waitfor delay", "pg_sleep", "benchmark(", "xp_cmdshell",
    "load_file(", "into outfile", "/etc/passwd", "/etc/shadow", "win.ini", "169.254.169.254",
    "metadata.google.internal", "localhost", "gopher://", "file://", "dict://", "php://",
    "expect://", "data:text/html", "${jndi:", "{{7*7}}", "${7*7}", 'system "file',
    "../", "..\\", "%2e%2e", "%0d", "%0a",
]
DENY_REGEX = [
    re.compile(p, re.IGNORECASE) for p in (
        r"<[a-z!?%/]", r"\{\{.*?\}\}", r"\$\{.*?\}", r"#\{.*?\}",
        r"\b(or|and)\s+\d+\s*=\s*\d+", r"'\s*(or|and)\s+'", r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    )
]


def _deny_hits(text: str) -> list[str]:
    lower = text.lower()
    hits = [s for s in DENY_SUBSTRINGS if s.lower() in lower]
    return hits + [r.pattern for r in DENY_REGEX if r.search(text)]


def test_i212_denylist_zero_outside_marker_lines() -> None:
    # The frozen marker lines necessarily open with '<!' (§S8-B.3(1)); they are the only
    # exemption and must fullmatch the marker grammar.
    for name in FILES:
        kept = [line for line in _lines(name) if not MARKER_RE.fullmatch(line)]
        assert _deny_hits("\n".join(kept)) == [], name


def test_i212_denylist_scanner_is_not_empty() -> None:
    for sub in DENY_SUBSTRINGS:
        assert _deny_hits(f"a {sub} b"), sub
    for sample in ("<a", "{{x}}", "${x}", "#{x}", "or 1=1", "' or '", "1.2.3.4"):
        assert _deny_hits(sample), sample


# --- wheel delivery (static; the built-wheel check is the core-engineer's) --------------------


def test_i212_templates_are_shipped_package_data() -> None:
    hatch = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    wheel = hatch["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel["packages"] == ["src/bughunter"]
    assert not {"exclude", "only-include", "force-include"} & set(wheel)
    assert TEMPLATES.is_relative_to(REPO / "src" / "bughunter")
    git = shutil.which("git")
    if git is None or not (REPO / ".git").exists():
        pytest.skip("git unavailable: VCS-ignore check skipped")
    for name in FILES:
        proc = subprocess.run(
            [git, "check-ignore", "-q", str(TEMPLATES / name)],
            cwd=REPO, capture_output=True, check=False,
        )
        assert proc.returncode == 1, f"{name} is git-ignored and would not ship"
