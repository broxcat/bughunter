"""The hunt workspace notebook (PLAN « Incrément S8-B »): a living ``hunt.md`` and one
YesWeHack / HackerOne submission draft per confirmable finding, generated OFFLINE and
deterministically by ``bughunter notebook <target>`` — no model, no request, human in the loop.
"""

from __future__ import annotations

from .markers import (
    DRAFT_BLOCKS,
    HUNT_BLOCKS,
    MalformedMarkers,
    MergeResult,
    block_hash,
    merge_blocks,
)
from .scoring import AssetScore, score_assets
from .writer import NotebookResult, write_notebook

__all__ = [
    "DRAFT_BLOCKS", "HUNT_BLOCKS", "AssetScore", "MalformedMarkers", "MergeResult",
    "NotebookResult", "block_hash", "merge_blocks", "score_assets", "write_notebook",
]
