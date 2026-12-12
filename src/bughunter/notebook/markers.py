"""The marker-based preservation engine of the hunt notebook (PLAN §S8-B.3) — PURE.

Only the content BETWEEN the markers of a known block is regenerated; every other byte is
kept. A block whose content was edited by hand (fingerprint absent or stale, content not the
new rendering) is regenerated and its old content moved, verbatim, just below it. Malformed
markers refuse the whole file: guessing a boundary could swallow human text.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from bughunter.tools.safety import redact_observation_text, safe_observation_url

HUNT_BLOCKS: Final = ("scope", "assets", "leads", "checklists", "optin", "findings")
DRAFT_BLOCKS: Final = ("facts", "evidence")

MARKER_RE: Final = re.compile(
    r"<!-- bughunter:(begin|end) ([a-z][a-z0-9-]*)(?: sha256=([0-9a-f]{16}))? -->")
SALVAGE_NOTICE: Final = ('> [bughunter] Human edits found inside generated block "{id}" were '
                         "moved here unchanged; the block above was regenerated.")


class MalformedMarkers(ValueError):
    """The markers of a known block cannot be paired without guessing (§S8-B.3(4))."""

    def __init__(self, problems: tuple[str, ...]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class MergeResult:
    text: str
    salvaged: tuple[str, ...]
    absent: tuple[str, ...]
    unknown: tuple[str, ...]


def block_hash(content: str) -> str:
    """First 16 hex digits of the sha256 of the block content (UTF-8, ``\\n`` included)."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]


def _split_lines(text: str) -> list[str]:
    """Lines split on ``\\n`` ONLY, each keeping its terminator (the last may have none)."""
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _marker(line: str) -> re.Match[str] | None:
    body = line.removesuffix("\n")
    return MARKER_RE.fullmatch(body.removesuffix("\r"))


def merge_blocks(existing: str, rendered: Mapping[str, str],
                 known: tuple[str, ...]) -> MergeResult:
    """Replace the content of every known block present in ``existing`` by ``rendered[id]``."""
    lines = _split_lines(existing)
    begins: dict[str, list[int]] = {}
    ends: dict[str, list[int]] = {}
    hashes: dict[int, str | None] = {}
    unknown: list[str] = []
    for index, line in enumerate(lines):
        match = _marker(line)
        if match is None:
            continue
        kind, bid, digest = match.group(1), match.group(2), match.group(3)
        if bid not in known:
            if bid not in unknown:
                unknown.append(bid)
            continue
        (begins if kind == "begin" else ends).setdefault(bid, []).append(index)
        hashes[index] = digest
    problems: list[str] = []
    spans: list[tuple[int, int, str]] = []
    for bid in known:
        b, e = begins.get(bid, []), ends.get(bid, [])
        if len(b) > 1:
            problems.append(f'line {b[1] + 1}: second begin marker of block "{bid}"')
        if len(e) > 1:
            problems.append(f'line {e[1] + 1}: second end marker of block "{bid}"')
        if bool(b) != bool(e):
            line_no = (b or e)[0] + 1
            problems.append(f'line {line_no}: orphan marker of block "{bid}"')
        elif len(b) == 1 and len(e) == 1:
            if e[0] < b[0]:
                problems.append(f'line {e[0] + 1}: end marker before begin of block "{bid}"')
            else:
                spans.append((b[0], e[0], bid))
    spans.sort()
    reach = -1
    for start, end, bid in spans:
        if start < reach:
            problems.append(f'line {start + 1}: block "{bid}" nested in or overlapping another')
        reach = max(reach, end)
    if problems:
        raise MalformedMarkers(tuple(problems))

    out: list[str] = []
    salvaged: list[str] = []
    pos = 0
    for start, end, bid in spans:
        out.extend(lines[pos:start])
        pos = end + 1
        new = rendered.get(bid)
        if new is None:
            out.extend(lines[start:pos])
            continue
        if new and not new.endswith("\n"):
            new += "\n"
        content = "".join(lines[start + 1:end])
        term = "\r\n" if lines[start].endswith("\r\n") else "\n"
        out.append(f"<!-- bughunter:begin {bid} sha256={block_hash(new)} -->{term}")
        out.append(new)
        end_line = lines[end]
        if content and hashes[start] != block_hash(content) and content != new:
            out.append(end_line if end_line.endswith("\n") else end_line + "\n")
            out.extend((SALVAGE_NOTICE.format(id=bid) + "\n", content, "\n"))
            salvaged.append(bid)
        else:
            out.append(end_line)
    out.extend(lines[pos:])
    absent = tuple(bid for bid in known if bid not in begins and bid not in ends)
    return MergeResult(text="".join(out), salvaged=tuple(salvaged), absent=absent,
                       unknown=tuple(unknown))


# --- interpolation (§S8-B.3(5)): no generated line can ever form a marker ------------------

_FLATTEN: Final = str.maketrans({"\r": " ", "\n": " ", "\t": " "})


def _neutral(text: str) -> str:
    text = text.encode("utf-8", "replace").decode("utf-8")  # a lone surrogate from JSON
    return text.translate(_FLATTEN).replace("<!--", "&lt;!--")


def clean(value: object) -> str:
    """A free-text value on one line: redacted, flattened, ``<!--`` neutralised."""
    return _neutral(redact_observation_text(str(value)))


def clean_url(value: object) -> str:
    return _neutral(safe_observation_url(str(value)))


def cell(value: object) -> str:
    """:func:`clean` for a Markdown table cell (``|`` escaped)."""
    return clean(value).replace("|", "\\|")


def cell_url(value: object) -> str:
    return clean_url(value).replace("|", "\\|")
