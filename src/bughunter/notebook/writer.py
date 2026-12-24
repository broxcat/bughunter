"""``bughunter notebook``: the living ``hunt.md`` and the ``findings/`` drafts (PLAN §S8-B).

Offline and deterministic: local files only, no model, no request, no clock, no absolute path
in the output. Writes: ``<t>/hunt.md``, ``<t>/leads.json`` (the candidate leads routed by
the skills/vuln surface table, §S10-C2), ``<t>/findings/`` (created only for a draft) and
``<t>/findings/<fd_id>.md`` — atomically and only when the bytes change; nothing is deleted,
the ledgers are only read.
"""

from __future__ import annotations

import json
import re
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from string import Template
from typing import Any, Final, TypeVar
from urllib.parse import urlsplit

from bughunter.campaign.transitions import is_confirmable
from bughunter.config import WORKSPACE_PREFIX
from bughunter.memory import Endpoint, Finding, Hypothesis
from bughunter.memory.durable import atomic_write_text, read_jsonl
from bughunter.security.scope import (
    Scope,
    asset_allows_url,
    is_excluded,
    is_port_excluded,
    load_scope,
)

from .checklists import Checklist, ChecklistIndex, load_index
from .leads import LEADS_FILE, leads_json, load_table, render_leads_block, route_leads
from .markers import (
    DRAFT_BLOCKS,
    HUNT_BLOCKS,
    MalformedMarkers,
    cell,
    cell_url,
    clean,
    merge_blocks,
)
from .scoring import AssetScore, endpoint_usable, score_assets, usable_assets

HUNT_FILE: Final = "hunt.md"
FINDINGS_DIR: Final = "findings"
MAX_ASSET_ROWS: Final = 50
MAX_APPLIES: Final = 10
FINDING_ID: Final = re.compile(r"fd_[0-9a-f]{24}")
SEVERITY_ORDER: Final = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
OPTIN_HEADING: Final = ("## Human opt-in only — mutating checklists "
                        "(never selected by default)")
NOT_MATCHED: Final = "NOT MATCHED — verify scope before any submission"
# A block absent from an existing hunt.md is never inserted (hyp. 446); these replace the
# generic note for the blocks added after hunt.md files already existed.
ABSENT_NOTES: Final = {
    "leads": ('hunt.md: block "leads" is absent (hunt.md predates it or it was removed by '
              "hand); not inserted: paste a bare leads marker pair to show it; leads.json is "
              "written regardless"),
}


@dataclass(frozen=True)
class NotebookResult:
    statuses: tuple[tuple[str, str], ...]
    notes: tuple[str, ...]
    refused: tuple[str, ...]
    ambiguous_hosts: tuple[str, ...] = ()  # S18: the routing report's, for the CLI emitter


@dataclass(frozen=True)
class _Row:
    finding: Finding
    reason: str | None  # None = eligible
    refs: tuple[str, str, str] = ("", "", "")  # request, response, validator (raw/…)


# --- package data (never the CWD, no override) ---------------------------------------------

def _template(name: str) -> str:
    return (files("bughunter.notebook") / "templates" / name).read_text(encoding="utf-8")


def _wording() -> dict[str, str]:
    data = json.loads(_template("wording.json"))
    return {str(k): clean(v) for k, v in data.items()}


# --- inputs ---------------------------------------------------------------------------------

def _folded(path: Path) -> list[dict[str, Any]]:
    folded: dict[object, dict[str, Any]] = {}
    for record in read_jsonl(path):
        folded[record["id"]] = record
    return list(folded.values())


_LEDGER_ERRORS: Final = (OSError, ValueError, KeyError, TypeError, AttributeError)
_T = TypeVar("_T")


def _read_ledger(path: Path, build: Callable[[dict[str, Any]], _T],
                 notes: list[str]) -> list[_T] | None:
    if not path.exists():
        notes.append(f"{path.name} absent")
        return []
    try:
        return [build(r) for r in _folded(path)]
    except _LEDGER_ERRORS:
        notes.append(f"{path.name} unreadable")
        return None


def _read_assets(target_dir: Path, notes: list[str]) -> object | None:
    try:
        doc: object = json.loads((target_dir / "assets.json").read_bytes().decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        doc = None
    if usable_assets(doc) is None:
        notes.append("assets.json absent or not bughunter/assets@1|@2: assets derived from "
                     "the endpoint hosts")
    return doc


def _load_scope(target_dir: Path) -> Scope | None:
    try:
        return load_scope(target_dir / "scope.json")
    except (OSError, ValueError, RecursionError, TypeError):
        return None


# --- hunt.md blocks -------------------------------------------------------------------------

def _block(lines: Sequence[str]) -> str:
    return "\n".join(lines) + "\n"


def _render_scope(scope: Scope | None, wording: Mapping[str, str]) -> str:
    if scope is None:
        return _block(["## Scope (generated)", "",
                       "scope.json is absent or invalid: fix it before any testing."])
    lines = ["## Scope (generated)", "", f"In scope ({len(scope.assets)}):", ""]
    lines += [f"- {clean(f'{a.fmt} {json.dumps(a.normalized)}')}" for a in scope.assets]
    lines += ["", f"Out of scope — exclusions ({len(scope.exclusions)}):", ""]
    lines += [f"- {clean(json.dumps(e))}" for e in scope.exclusions] or ["- none"]
    lines += ["", f"Time windows ({len(scope.time_windows)}):", ""]
    lines += [f"- {clean(f'{w.start_hhmm}-{w.end_hhmm} {w.tz}')}"
              for w in scope.time_windows] or ["- none (no time restriction recorded)"]
    lines += ["", f"- {wording['oos_reminder']}", f"- {wording['rate_reminder']}",
              "- scope.json is authoritative and enforced by scope_guard; this notebook "
              "applies nothing."]
    return _block(lines)


def _applies(checklist: Checklist, scores: Sequence[AssetScore]) -> list[str]:
    return [s.host for s in scores if checklist.applies_to(s)]


def _render_assets(scores: Sequence[AssetScore], statuses: Mapping[str, int | None],
                   index: ChecklistIndex | str) -> str:
    lines = ["## Assets by priority (generated)", ""]
    if not scores:
        return _block([*lines, "No assets yet."])
    lines += ["| # | priority | score | host | status | stacks | surfaces | signals | "
              "checklists | clones |", "|---|---|---|---|---|---|---|---|---|---|"]
    listed = (() if isinstance(index, str)
              else tuple(c for c in index.checklists if c.risk != "mutating"))
    for rank, s in enumerate(scores[:MAX_ASSET_ROWS], start=1):
        status = statuses.get(s.host)
        ids = ", ".join(c.id for c in listed if c.applies_to(s)) or "-"
        signals = ", ".join(f"{name}+{pts}" for name, pts in s.signals) or "-"
        clones = "-" if s.priority == "clone" else str(s.clones)
        lines.append(f"| {rank} | {s.priority} | {s.score} | {cell(s.host)} | "
                     f"{'-' if status is None else status} | {', '.join(s.stacks) or '-'} | "
                     f"{', '.join(s.surfaces) or '-'} | {signals} | {ids} | {clones} |")
    if len(scores) > MAX_ASSET_ROWS:
        lines += ["", f"… {len(scores) - MAX_ASSET_ROWS} more"]
    return _block(lines)


def _checklist_lines(checklist: Checklist, hosts: Sequence[str], rule: str,
                     items: bool, how: str) -> list[str]:
    applies = ", ".join(clean(h) for h in hosts[:MAX_APPLIES])
    if len(hosts) > MAX_APPLIES:
        applies += f" + {len(hosts) - MAX_APPLIES} more"
    body = [clean(line) for line in checklist.checks] if items else [how]
    return ["", f"### {checklist.id} ({checklist.risk})", f"> Rule ({checklist.risk}): {rule}",
            "", f"Applies to: {applies}", "", *body]


def _render_checklists(index: ChecklistIndex | str, scores: Sequence[AssetScore],
                       wording: Mapping[str, str], *, optin: bool, show: bool) -> str:
    heading = OPTIN_HEADING if optin else "## Read-only checklists — passive and active (generated)"
    if isinstance(index, str):
        return _block([heading, "", f"{wording['no_checklists']} Reason: {index}."])
    lines = [heading, "", wording["optin_intro" if optin else "checklists_intro"]]
    shown = 0
    for checklist in index.checklists:
        if (checklist.risk == "mutating") != optin:
            continue
        hosts = _applies(checklist, scores)
        if not hosts:
            continue
        rule = clean(index.rules[checklist.risk])
        lines += _checklist_lines(checklist, hosts, rule, show or not optin, wording["optin_how"])
        shown += 1
    if not shown:
        lines += ["", "No checklist of this kind matches the assets above."]
    return _block(lines)


def _render_findings(rows: Sequence[_Row] | None, stale: set[str]) -> str:
    lines = ["## Findings (generated)", ""]
    if rows is None:
        return _block([*lines, "findings.jsonl is unreadable: no draft written."])
    if not rows:
        return _block([*lines, "No findings yet."])
    lines += ["| severity | finding | title | draft |", "|---|---|---|---|"]
    for row in rows:
        f = row.finding
        if row.reason is None:
            draft = f"{FINDINGS_DIR}/{f.id}.md"
        elif f.id in stale:
            draft = f"stale: {FINDINGS_DIR}/{f.id}.md kept unchanged ({cell(row.reason)})"
        else:
            draft = f"not drafted: {cell(row.reason)}"
        lines.append(f"| {cell(f.severity)} | {cell(f.id)} | {cell(f.title)} | {draft} |")
    return _block(lines)


# --- findings/ eligibility and drafts (§S8-B.6) ----------------------------------------------

def _raw_ref(ref: object, target_dir: Path, raw_root: Path) -> str | None:
    """``raw/…`` when ``ref`` resolves to a REGULAR file under ``<t>/raw`` (a relative ref from
    the CWD — the form ``write_raw`` stores — else from ``target_dir.parent``, the pre-S10-WS
    form; S10-WS), else ``None``."""
    if not isinstance(ref, str) or not ref:
        return None
    path = Path(ref)
    candidates = (path,) if path.is_absolute() else (path, target_dir.parent / path)
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            if resolved.is_relative_to(raw_root) and stat.S_ISREG(resolved.stat().st_mode):
                return "raw/" + resolved.relative_to(raw_root).as_posix()
        except (OSError, ValueError, RuntimeError):
            continue
    return None


def _eligibility(f: Finding, target_dir: Path, raw_root: Path) -> _Row:
    if not isinstance(f.id, str) or not FINDING_ID.fullmatch(f.id):
        return _Row(f, "finding id is not fd_ + 24 hex: no draft file")
    if not is_confirmable(f):
        v = f.validator
        return _Row(f, f"not confirmable (status {f.status}, verdict "
                       f"{v.verdict if v else '-'}, independent "
                       f"{'yes' if v and v.independent is True else 'no'}, validator evidence "
                       f"{'set' if v and v.evidence_ref else 'empty'})")
    if f.evidence.captured is not True:
        return _Row(f, "raw evidence not captured")
    refs: list[str] = []
    for what, ref in (("request", f.evidence.request_ref), ("response", f.evidence.response_ref),
                      ("validator re-test", f.validator.evidence_ref if f.validator else "")):
        found = _raw_ref(ref, target_dir, raw_root)
        if found is None:
            return _Row(f, f"{what} evidence not found under raw/")
        refs.append(found)
    return _Row(f, None, (refs[0], refs[1], refs[2]))


def _asset_in_scope(scope: Scope | None, url: str) -> str:
    if scope is None or not url:
        return NOT_MATCHED
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return NOT_MATCHED
    if is_excluded(host, scope.exclusions) or is_port_excluded(url, scope.exclusions):
        return NOT_MATCHED
    for asset in scope.assets:
        if asset_allows_url(asset, url):
            return cell(f"{asset.normalized} ({asset.fmt})")
    return NOT_MATCHED


def _render_draft(row: _Row, hyp: Hypothesis | None, ep: Endpoint | None,
                  scope: Scope | None) -> dict[str, str]:
    f = row.finding
    url = ep.url if ep is not None else ""
    endpoint = f"{cell(ep.method.upper())} {cell_url(url)}" if ep is not None else "unknown"
    facts = [
        f"# {clean(f.title)}", "",
        "| Field (YesWeHack / HackerOne) | Value |", "|---|---|",
        f"| Title | {cell(f.title)} |",
        f"| Asset in scope (Scope / Asset) | {_asset_in_scope(scope, url)} |",
        f"| Endpoint | {endpoint} |",
        f"| Weakness (Bug type / Weakness) | {cell(', '.join(map(str, f.cwe))) or '-'} |",
        f"| Severity (bughunter, not CVSS) | {cell(f.severity)} |",
        f"| WSTG | {cell(', '.join(map(str, f.wstg))) or '-'} |",
        f"| Family | {cell(hyp.family) if hyp is not None else '-'} |",
        f"| Finding id | {f.id} |",
    ]
    steps = [f"{i}. {clean(step)}" for i, step in enumerate(f.repro_steps, start=1)]
    request, response, retest = row.refs
    evidence = [
        "## Steps to reproduce", "", *(steps or ["1. (no step recorded: write them)"]), "",
        "## Evidence (attach manually from raw/)", "",
        f"- Request: {clean(request)}", f"- Response: {clean(response)}",
        f"- Validator re-test: {clean(retest)}",
    ]
    return {"facts": _block(facts), "evidence": _block(evidence)}


# --- the merge-and-write step (§S8-B.2(3), §S8-B.3) ------------------------------------------

def _write_merged(path: Path, label: str, scaffold: Callable[[], str],
                  rendered: Mapping[str, str], known: tuple[str, ...],
                  notes: list[str], refused: list[str]) -> str | None:
    """Merge ``rendered`` into ``path`` (scaffolded when absent); the status, or ``None`` when
    the file is REFUSED (its bytes unchanged)."""
    old: str | None = None
    try:
        st = path.lstat()
    except FileNotFoundError:
        pass
    except OSError:
        return _refuse(label, "cannot be inspected", notes, refused)
    else:
        if not stat.S_ISREG(st.st_mode):
            return _refuse(label, "not a regular file", notes, refused)
        try:
            old = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            return _refuse(label, "not valid UTF-8", notes, refused)
        except OSError:
            return _refuse(label, "cannot be read", notes, refused)
    try:
        result = merge_blocks(scaffold() if old is None else old, rendered, known)
    except MalformedMarkers as exc:
        for problem in exc.problems:
            notes.append(f"{label}: malformed markers: {problem}")
        return _refuse(label, "markers are malformed, fix them by hand", notes, refused)
    for bid in result.salvaged:
        notes.append(f'{label}: human edits inside block "{bid}" were moved below it')
    for bid in result.absent:
        generic = f'{label}: block "{bid}" was removed by hand; not reinserted'
        notes.append(ABSENT_NOTES.get(bid, generic) if label == HUNT_FILE else generic)
    for bid in result.unknown:
        notes.append(f'{label}: marker pair "{bid}" is not a known block; kept as text')
    if result.text == old:
        return "unchanged"
    if not _store(path, result.text, label, notes, refused):
        return None
    return "created" if old is None else "updated"


def _write_generated(path: Path, label: str, text: str, notes: list[str],
                     refused: list[str]) -> str | None:
    """Write a WHOLLY generated file (no marker, nothing human inside): never through a
    symlink nor over a non-regular file, never when the bytes are already equal."""
    old: bytes | None = None
    try:
        st = path.lstat()
    except FileNotFoundError:
        pass
    except OSError:
        return _refuse(label, "cannot be inspected", notes, refused)
    else:
        if not stat.S_ISREG(st.st_mode):
            return _refuse(label, "not a regular file", notes, refused)
        try:
            old = path.read_bytes()
        except OSError:
            old = b""  # unreadable: compared as different, then replaced
        if old == text.encode("utf-8"):
            return "unchanged"
    if not _store(path, text, label, notes, refused):
        return None
    return "created" if old is None else "updated"


def _store(path: Path, text: str, label: str, notes: list[str], refused: list[str]) -> bool:
    """The ONE write of the notebook (atomic); a failure REFUSES ``label``."""
    try:
        atomic_write_text(path, text)
    except OSError:
        _refuse(label, "cannot be written", notes, refused)
        return False
    return True


def _refuse(label: str, why: str, notes: list[str], refused: list[str]) -> str | None:
    notes.append(f"{label}: REFUSED ({why}); file left unchanged")
    refused.append(label)
    return None


def _findings_dir_ready(findings_dir: Path) -> bool:
    """``findings/`` exists as a real directory, or is created here (the ONE ``mkdir``)."""
    try:
        st = findings_dir.lstat()
    except FileNotFoundError:
        try:
            findings_dir.mkdir()
        except OSError:
            return False
        return True
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def write_notebook(target_dir: Path, *, hunt_root: Path, show_mutating: bool = False,
                   vuln_root: Path | None = None) -> NotebookResult:
    """Regenerate ``hunt.md``, ``leads.json`` and the ``findings/`` drafts of ``target_dir``
    (§S8-B, §S10-C2). ``vuln_root`` defaults to the sibling of ``hunt_root``: the SAME skills
    tree as the checklists, never two trees mixed."""
    notes: list[str] = []
    refused: list[str] = []
    target = target_dir.resolve().name.removeprefix(WORKSPACE_PREFIX)
    wording = _wording()
    scope = _load_scope(target_dir)
    endpoints = _read_ledger(target_dir / "endpoints.jsonl", Endpoint.from_record, notes) or []
    endpoints = [ep for ep in endpoints if endpoint_usable(ep)]
    assets_doc = _read_assets(target_dir, notes)
    facts = usable_assets(assets_doc)
    scores = score_assets(assets_doc, endpoints)
    if facts is not None:
        listed = {a.host for a in facts}
        missing = {ep.host.lower() for ep in endpoints} - listed
        if missing:
            notes.append(f"{len(missing)} endpoint host(s) absent from assets.json: not scored")
    index = load_index(hunt_root)
    if isinstance(index, str):
        notes.append(f"no checklist listed: {index}")
    table = load_table(hunt_root.parent / "vuln" if vuln_root is None else vuln_root)
    report = route_leads(table, scope, assets_doc, endpoints)
    notes += report.notes
    leads_status = _write_generated(target_dir / LEADS_FILE, LEADS_FILE, leads_json(report),
                                    notes, refused)

    findings = _read_ledger(target_dir / "findings.jsonl", Finding.from_record, notes)
    hyps = _read_ledger(target_dir / "hypotheses.jsonl", Hypothesis.from_record, [])
    hyp_by_id = {h.id: h for h in hyps or []}
    ep_by_id = {ep.id: ep for ep in endpoints}
    raw_root = (target_dir / "raw").resolve()
    rows: list[_Row] | None = None
    if findings is not None:
        rows = sorted((_eligibility(f, target_dir, raw_root) for f in findings),
                      key=lambda r: (SEVERITY_ORDER.get(str(r.finding.severity).upper(), 9),
                                     str(r.finding.id)))

    findings_dir = target_dir / FINDINGS_DIR
    draft_status: dict[str, str] = {}
    stale: set[str] = set()
    dir_ready: bool | None = None
    for row in rows or []:
        f = row.finding
        label = f"{FINDINGS_DIR}/{f.id}.md"
        if row.reason is not None:
            if FINDING_ID.fullmatch(str(f.id)) and (findings_dir / f"{f.id}.md").exists():
                stale.add(f.id)
                draft_status[label] = "stale"
            continue
        if dir_ready is None:
            dir_ready = _findings_dir_ready(findings_dir)
        if not dir_ready:
            _refuse(label, "findings/ is not a usable directory", notes, refused)
            continue
        hyp = hyp_by_id.get(f.hypothesis_id)
        ep = ep_by_id.get(hyp.endpoint_id) if hyp is not None else None
        fid = f.id

        def scaffold(fid: str = fid) -> str:
            return Template(_template("finding.md")).substitute(target=target, finding_id=fid)

        status = _write_merged(findings_dir / f"{f.id}.md", label, scaffold,
                               _render_draft(row, hyp, ep, scope), DRAFT_BLOCKS, notes, refused)
        if status is not None:
            draft_status[label] = status

    statuses_by_host = {a.host: a.status for a in facts or []}
    rendered = {
        "scope": _render_scope(scope, wording),
        "assets": _render_assets(scores, statuses_by_host, index),
        "leads": render_leads_block(report),
        "checklists": _render_checklists(index, scores, wording, optin=False, show=False),
        "optin": _render_checklists(index, scores, wording, optin=True, show=show_mutating),
        "findings": _render_findings(rows, stale),
    }
    statuses: list[tuple[str, str]] = []
    hunt_status = _write_merged(
        target_dir / HUNT_FILE, HUNT_FILE,
        lambda: Template(_template("hunt.md")).substitute(target=target),
        rendered, HUNT_BLOCKS, notes, refused)
    if hunt_status is not None:
        statuses.append((HUNT_FILE, hunt_status))
    if leads_status is not None:
        statuses.append((LEADS_FILE, leads_status))
    statuses += sorted(draft_status.items())
    return NotebookResult(statuses=tuple(statuses), notes=tuple(notes), refused=tuple(refused),
                          ambiguous_hosts=report.ambiguous_hosts)
