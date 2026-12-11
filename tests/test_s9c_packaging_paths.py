"""S9-C.4 — packaging leftovers (PLAN §S9-C.4, I234).

(1) The ChatGPT connector launches ``--model models/claude-opus.yaml mcp serve <TARGET>`` (a
card that exists) and every packaging text names the workspace ``bughunter_<target>/``.
(2) Under ``packaging/`` the old ``state/<target>`` layout is only named by the systemd
migration note; every ``models/*.yaml`` cited under ``packaging/`` or in ``README.md`` exists.

Deviation (reported): ``packaging/claude/**`` still names ``state/<target>/`` in its plugin
texts, but it is frozen byte for byte by I235 and out of this increment's files, so it is left
out of check (2) — a follow-up, not a regression this test can carry.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKAGING = REPO / "packaging"
CONNECTOR = PACKAGING / "chatgpt" / "connector.json"
OLD_LAYOUT = "state/<target>"
MODEL_REF = re.compile(r"models/[A-Za-z0-9_./-]+\.yaml")
FROZEN_ELSEWHERE = PACKAGING / "claude"   # I235: not touched by S9-C (see module docstring)


def _texts(root: Path) -> list[Path]:
    """EVERY file under ``root`` (decoded with ``errors="replace"``: nothing is skipped)."""
    return sorted(p for p in root.rglob("*") if p.is_file())


def test_i234_connector_args_are_exact() -> None:
    data = json.loads(CONNECTOR.read_text(encoding="utf-8"))
    args = data["mcpServers"]["bughunter"]["args"]
    assert args == ["--model", "models/claude-opus.yaml", "mcp", "serve", "<TARGET>"]
    assert (REPO / args[1]).is_file()
    comment = " ".join(data["$comment"])
    assert "bughunter_<target>/scope.json" in comment
    assert OLD_LAYOUT not in comment
    assert "or-claude-opus" not in CONNECTOR.read_text(encoding="utf-8")


def test_i234_packaging_texts_name_the_workspace() -> None:
    for path in (PACKAGING / "README.md", PACKAGING / "chatgpt" / "instructions.md"):
        text = path.read_text(encoding="utf-8")
        assert "`bughunter_<target>/scope.json`" in text, path
        assert OLD_LAYOUT not in text, path


def test_i234_old_layout_only_in_the_systemd_migration_note() -> None:
    hits: list[tuple[str, str]] = []
    for path in _texts(PACKAGING):
        if path.is_relative_to(FROZEN_ELSEWHERE):
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if OLD_LAYOUT in line:
                hits.append((path.relative_to(REPO).as_posix(), line))
    assert hits, "the systemd migration note is expected to name the old layout"
    for rel, line in hits:
        assert rel == "packaging/systemd/README.md", (rel, line)
        assert "Migration from the" in line, (rel, line)


def test_i234_every_cited_model_card_exists() -> None:
    cited: dict[str, set[str]] = {}
    for path in [*_texts(PACKAGING), REPO / "README.md"]:
        text = path.read_text(encoding="utf-8", errors="replace")
        for ref in MODEL_REF.findall(text):
            cited.setdefault(ref, set()).add(path.relative_to(REPO).as_posix())
    assert "models/claude-opus.yaml" in cited
    missing = {ref: sorted(where) for ref, where in cited.items() if not (REPO / ref).is_file()}
    assert missing == {}
