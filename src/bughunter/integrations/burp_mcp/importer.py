"""``bughunter burp import``: Burp proxy history -> ``endpoints.jsonl`` (PLAN §S11.4).

Lives in the Burp package, not in ``orchestrator/`` (I49: ``orchestrator/`` never imports
``integrations``, hyp. 611). Zero model, deterministic: :func:`run_import` reads the history
ALL-OR-NOTHING (``fetch_history``: a :class:`~.errors.BurpError` propagates and NOTHING is
persisted), re-filters every item by the scope (``ingest_items``), then :func:`merge_entries`
folds the entries into the ledger.

Merge (hyp. 603): an entry whose ``(METHOD, canonical URL)`` matches a ``recon`` / ``burp``
record (the LAST one of the fold) gets a NEW VERSION of that record (same id, same ts, other
fields intact) ONLY when its params change; any other source (``id_map``, ``*_config``,
``*_autohunt``…) is never a candidate nor modified. No match => a new ``source: "burp"``
record. A re-import of the same history appends nothing. BH65: a host the raw history names but
the merge leaves no trace of gets one (:func:`mark_seen`), outside the counters.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, replace
from typing import Any, Final

from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.recon_pipeline import named_hosts, templated_path
from bughunter.security import ScopeGuard
from bughunter.tools.recon.params import ParamItem, make_param, merge_params, path_id_param

from .allowlist import ReadOp
from .client import ToolPage
from .config import BurpMcpConfig
from .ingest import (
    BURP_SOURCE,
    DROP_KINDS,
    BurpEntry,
    HistoryReader,
    canonical_url,
    fetch_history,
    ingest_items,
)
from .report import NOTE_REFUSED, BurpImportReport

__all__ = [
    "MERGE_SOURCES",
    "LedgerMerge",
    "burp_params",
    "merge_entries",
    "run_import",
]

MERGE_SOURCES: Final = frozenset({"recon", "burp"})
BURP_SEEN: Final = "burp:seen"  # ``notes`` of a recon record whose host the history names


@dataclass(frozen=True)
class LedgerMerge:
    imported: int  # new records
    updated: int  # new versions (same id) of a matching recon/burp record
    duplicates: int  # entries already known with the same params: nothing appended


def burp_params(entry: BurpEntry) -> list[ParamItem]:
    """The entry's params + the recon's legacy path id when its path has an id segment
    (same ``{id}`` rule as the recon), merged."""
    extra = [path_id_param()] if templated_path(entry.path)[1] else []
    return merge_params([*entry.params, *extra])


def _mergeable(item: object) -> bool:
    """An existing params item ``make_param`` accepts (anything else is kept VERBATIM)."""
    if not isinstance(item, Mapping):
        return False
    where, source = item.get("in"), item.get("source")
    if not isinstance(where, str) or not isinstance(source, str):
        return False
    return make_param(item.get("name"), where, source) is not None


def _merged_params(current: Sequence[Any], entry: BurpEntry) -> list[dict[str, Any]]:
    """``legacy + merge_params(mergeables ∪ burp_params(entry))``: the items ``make_param``
    refuses stay verbatim and in front; a Burp item with the ``(name, in)`` of a legacy item
    is ignored (the legacy one already says it)."""
    legacy = [item for item in current if not _mergeable(item)]
    taken = {(item.get("name"), item.get("in")) for item in legacy if isinstance(item, Mapping)}
    mergeables = [item for item in current if _mergeable(item)]
    burp = [p for p in burp_params(entry) if (p["name"], p["in"]) not in taken]
    return [*legacy, *(dict(p) for p in merge_params([*mergeables, *burp]))]


def _key(method: str, url: str) -> tuple[str, str] | None:
    canonical = canonical_url(url)
    return None if canonical is None else (method.upper(), canonical)


def merge_entries(memory: Memory, entries: Sequence[BurpEntry]) -> LedgerMerge:
    """Fold ``entries`` (in ``(url, method)`` order) into the endpoint ledger (module doc).

    Candidates: the folded ``recon`` / ``burp`` records keyed by ``(METHOD, canonical URL)``
    (a recon URL with a query compares by its canonical form); several matches => the last
    of the fold. The index is kept up to date, so the result never depends on what this
    call appended before."""
    index: dict[tuple[str, str], Endpoint] = {}
    for ep in memory.endpoints():
        if ep.source not in MERGE_SOURCES:
            continue
        key = _key(ep.method, ep.url)
        if key is not None:
            index[key] = ep  # fold order: the last match wins
    imported = updated = duplicates = 0
    for entry in sorted(entries, key=lambda e: (e.url, e.method)):
        key = (entry.method.upper(), entry.url)
        current = index.get(key)
        if current is not None:
            params = _merged_params(current.params, entry)
            if params == current.params:
                duplicates += 1
                continue
            index[key] = memory.add_endpoint(replace(current, params=params))
            updated += 1
            continue
        index[key] = memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method=entry.method, url=entry.url,
            host=entry.host, path=entry.path, params=[dict(p) for p in burp_params(entry)],
            auth=entry.auth, source=BURP_SOURCE, status=entry.status,
            content_type=entry.content_type, tested_for=[], notes="",
        ))
        imported += 1
    return LedgerMerge(imported=imported, updated=updated, duplicates=duplicates)


class _HistoryTap:
    """Forwards every page UNCHANGED and keeps which ``hosts`` it names, never its text."""

    def __init__(self, reader: HistoryReader, hosts: Set[str]) -> None:
        self._reader = reader
        self._hosts = hosts
        self.named: set[str] = set()

    def read_page(self, op: ReadOp, *, offset: int, count: int) -> ToolPage:
        page = self._reader.read_page(op, offset=offset, count=count)
        for text in page.texts:
            self.named |= named_hosts(text, self._hosts)
        return page


def mark_seen(memory: Memory, named: Set[str]) -> None:
    """BH65 (PLAN §BH65.3(5)): leave ONE trace per host ``named`` by the history and of which the
    ledger holds only bare recon records — else what Burp saw there and the merge does not keep
    (a duplicate, a dropped item, a header) would be forgotten. A new version of one record, same
    id, ``notes`` only: no counter and no lead depends on it; the surface agent sees it like any
    other note. Idempotent."""
    bare: dict[str, Endpoint | None] = {}
    for ep in memory.endpoints():
        host = str(ep.host).lower()
        plain = ep.source == "recon" and not ep.params and not ep.notes
        bare[host] = ep if plain and bare.get(host, ep) is not None else None
    for host in sorted(named):
        if (quiet := bare.get(host)) is not None:
            memory.add_endpoint(replace(quiet, notes=BURP_SEEN))


def run_import(reader: HistoryReader, guard: ScopeGuard, memory: Memory, *,
               config: BurpMcpConfig) -> BurpImportReport:
    """Read the proxy history (all-or-nothing), filter it by the scope, merge it.

    A :class:`~.errors.BurpError` while reading propagates with NOTHING persisted; a page
    Burp flagged ``isError`` => ``ran=False`` (``NOTE_REFUSED``), nothing persisted either.
    Otherwise ``ran=True`` with the counters (``dropped``: the 8 kinds, 0 included)."""
    # Only a host already in the ledger can be marked: the merge never makes one bare.
    tap = _HistoryTap(reader, {str(ep.host).lower() for ep in memory.endpoints()})
    fetch = fetch_history(tap, config.limits)
    if fetch.refused:
        return BurpImportReport.not_run(NOTE_REFUSED)
    result = ingest_items(fetch, config.item_fields, guard)
    merge = merge_entries(memory, result.entries)
    mark_seen(memory, tap.named)
    return BurpImportReport(
        ran=True, note="", fetched=result.fetched, imported=merge.imported,
        updated=merge.updated, duplicates=merge.duplicates,
        dropped={kind: int(result.drops.get(kind, 0)) for kind in DROP_KINDS},
        truncated=result.truncated, dropped_origins=tuple(result.dropped_origins),
    )
