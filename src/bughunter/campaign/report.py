"""Local campaign report (PLAN §S1.11, FIGÉ v1.12) — a FILE, never a submission.

``write_report`` renders the approved ``confirmed`` items of a campaign to
``bughunter_<t>/reports/<campaign_id>-<seq:02d>.md`` and ``.json``. It is deterministic (sorted
by severity, then item id; no timestamp in the content), sends NOTHING anywhere — no network
import, no platform client, no submit function exists in this package — and re-checks
every item at write time: the item must be ``confirmed`` AND its current finding must pass
the FULL ``is_confirmable`` predicate (validated + CONFIRMED verdict + independent +
non-empty ``evidence_ref``), otherwise it is excluded with a warning.

Every free-text field (title, repro steps, diff, URLs) is scrubbed; raw evidence is only
ever referenced by its path, relative to the target state directory.

BH24 (PLAN §BH24.7(b)): the per-item entries are unchanged; a ``groups`` summary (one object
per vulnerability class, from the SHARED ``memory.views.group_findings`` — affected hosts,
severity = MAX, ``clone_of`` mirrors as an annotation only) is added to the JSON and the MD.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from bughunter.memory import Endpoint, Finding, Hypothesis, Memory
from bughunter.memory.durable import atomic_write_text
from bughunter.memory.views import group_findings, load_clone_map
from bughunter.tools.safety import redact_observation_text, safe_observation_url

from .model import CampaignMeta, WorkItem
from .store import CampaignStore
from .transitions import is_confirmable

BANNER = (
    "NOT SUBMITTED — NON SOUMIS : manual review and MANUAL submission only; "
    "bughunter sends nothing to any platform."
)
DIFF_MAX_CHARS = 400
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _reports_dir(store: CampaignStore) -> Path:
    """The ONLY directory a campaign report may be written to: ``bughunter_<t>/reports``."""
    return store.meta_path.parent / "reports"


def _scrub(text: str) -> str:
    return redact_observation_text(str(text))


def _relative_ref(ref: str, base: Path) -> str:
    """An evidence ref as a path relative to ``bughunter_<t>/`` (never raw bytes)."""
    if not ref:
        return ""
    path = Path(ref)
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return _scrub(path.name if path.is_absolute() else ref)


def _requested_ids(path: Path) -> set[str]:
    """Item ids a written JSON report was ASKED to cover (included or excluded); ``set()``
    for a missing/unreadable file (the engine then simply re-renders it)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    ids = data.get("requested_ids") if isinstance(data, dict) else None
    if not isinstance(ids, list):
        return set()
    return {i for i in ids if isinstance(i, str)}


def _entry(
    item: WorkItem, finding: Finding, hyp: Hypothesis | None, ep: Endpoint | None,
    meta: CampaignMeta, base: Path,
) -> dict[str, Any]:
    validator = finding.validator
    assert validator is not None  # is_confirmable checked it
    return {
        "campaign_id": meta.id,
        "item_id": item.id,
        "finding_id": finding.id,
        "family": item.family,
        "title": _scrub(finding.title),
        "severity": finding.severity if finding.severity in _SEVERITY_ORDER else "INFO",
        "cwe": [_scrub(c) for c in finding.cwe],
        "wstg": [_scrub(w) for w in finding.wstg],
        "method": ep.method if ep is not None else "",
        "url": safe_observation_url(ep.url) if ep is not None else "",
        "repro_steps": [_scrub(s) for s in finding.repro_steps],
        "evidence": {
            "request_ref": _relative_ref(finding.evidence.request_ref, base),
            "response_ref": _relative_ref(finding.evidence.response_ref, base),
            "validator_ref": _relative_ref(validator.evidence_ref, base),
        },
        "diff": _scrub(finding.evidence.diff)[:DIFF_MAX_CHARS],
        "verdict": validator.verdict,
        "validator_model_id": _scrub(validator.model_id),
        "hunter_model_id": _scrub(hyp.model_id) if hyp is not None else "",
    }


def _render_md(meta: CampaignMeta, seq: int, entries: list[dict[str, Any]],
               excluded: list[dict[str, str]], groups: list[dict[str, Any]]) -> str:
    lines = [f"# bughunter campaign report {meta.id}-{seq:02d}", "", f"> **{BANNER}**", "",
             f"- campaign: `{meta.id}`", f"- target: `{_scrub(meta.target)}`",
             f"- findings: {len(entries)}", f"- vulnerability classes: {len(groups)}", ""]
    if groups:  # BH24 (PLAN §BH24.7(b)): the class summary, before the unchanged blocks
        number = {e["item_id"]: n for n, e in enumerate(entries, 1)}
        lines += ["## Vulnerability classes (one entry per class, affected hosts listed)", ""]
        for c, g in enumerate(groups, 1):
            members = ", ".join(
                f"{number[m['item_id']]} (`{m['item_id']}` / `{m['finding_id']}`, "
                f"`{m['origin']}`)" for m in g["members"])
            lines += [
                f"### C{c}. [{g['severity']}] {g['title']} — {len(g['origins'])} host(s)", "",
                f"- dedup_key: `{g['dedup_key']}`",
                f"- affected hosts: {', '.join(f'`{o}`' for o in g['origins'])}",
                f"- findings: {members}",
                *[f"- known mirrors (clone_of, annotation only): "
                  f"{', '.join(f'`{h}`' for h in note['hosts'])} = clone_of `{note['clone_of']}`"
                  for note in g["mirrors"]],
                "",
            ]
    for n, e in enumerate(entries, 1):
        lines += [
            f"## {n}. [{e['severity']}] {e['title']}", "",
            f"- item: `{e['item_id']}` — finding: `{e['finding_id']}` — family: {e['family']}",
            f"- CWE: {', '.join(e['cwe']) or '-'} — WSTG: {', '.join(e['wstg']) or '-'}",
            f"- endpoint: `{e['method']} {e['url']}`",
            f"- verdict: {e['verdict']} (validator model: `{e['validator_model_id']}`; "
            f"hunter model: `{e['hunter_model_id']}`)",
            f"- evidence: request `{e['evidence']['request_ref']}`, response "
            f"`{e['evidence']['response_ref']}`, validator `{e['evidence']['validator_ref']}`",
            "", "### Reproduction", "",
            *[f"{i}. {step}" for i, step in enumerate(e["repro_steps"], 1)],
            "", "### Diff (scrubbed, capped)", "", "```", e["diff"], "```", "",
        ]
    if excluded:
        lines += ["## Warnings — excluded at write time", ""]
        lines += [f"- `{x['item_id']}`: {x['reason']}" for x in excluded]
        lines.append("")
    return "\n".join(lines)


def write_report(
    memory: Memory, store: CampaignStore, meta: CampaignMeta, item_ids: Sequence[str], *,
    out_dir: Path, seq: int,
) -> tuple[Path, Path]:
    """Write ``<out_dir>/<campaign_id>-<seq:02d>.md`` + ``.json`` (local files only).

    ``out_dir`` must BE ``bughunter_<t>/reports`` of this store (I13) and the store lock must be
    held (a report is a campaign write; its paths go to ``meta.reports``). Each requested
    item is re-checked: ``confirmed`` + FULL ``is_confirmable`` of its current finding,
    otherwise excluded with a warning. Deterministic: severity, then item id.
    """
    if not store.locked:
        raise RuntimeError("write_report needs the campaign lock (store.lock())")
    if isinstance(item_ids, str):
        raise TypeError("item_ids must be a sequence of ids, not a bare str")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ValueError("seq must be an int >= 1")
    allowed = _reports_dir(store)
    if Path(out_dir).resolve() != allowed.resolve():
        raise ValueError(f"a campaign report is written only under {allowed}")
    base = store.meta_path.parent
    items = {i.id: i for i in store.items(meta.id)}
    findings = {f.id: f for f in memory.findings()}
    hyps = {h.id: h for h in memory.hypotheses()}
    endpoints = {e.id: e for e in memory.endpoints()}

    requested = list(dict.fromkeys(item_ids))
    entries: list[dict[str, Any]] = []
    excluded: list[dict[str, str]] = []
    for item_id in requested:
        item = items.get(item_id)
        finding = findings.get(item.finding_id) if item and item.finding_id else None
        if item is None:
            excluded.append({"item_id": _scrub(item_id), "reason": "unknown item"})
        elif item.status != "confirmed":
            excluded.append({"item_id": item.id, "reason": f"status is {item.status}"})
        elif finding is None or not is_confirmable(finding):
            excluded.append({"item_id": item.id, "reason": "finding is not confirmable "
                             "(validated + CONFIRMED + independent + evidence_ref)"})
        else:
            hyp = hyps.get(finding.hypothesis_id)
            ep = endpoints.get(hyp.endpoint_id if hyp is not None else item.ref_id)
            entries.append(_entry(item, finding, hyp, ep, meta, base))
    entries.sort(key=lambda e: (_SEVERITY_ORDER[e["severity"]], e["item_id"]))
    # BH24 (PLAN §BH24.7(b)): the SHARED class view over the RETAINED entries' findings
    classes = group_findings([findings[e["finding_id"]] for e in entries], hyps, endpoints,
                             clone_map=load_clone_map(memory.findings_path.parent))
    groups: list[dict[str, Any]] = []
    for g in classes:
        rep_entry = next(e for e in entries if e["finding_id"] == g.representative.id)
        groups.append({
            "dedup_key": g.dedup_key, "severity": rep_entry["severity"],
            "title": rep_entry["title"], "family": rep_entry["family"],
            "origins": list(g.origins),
            "members": [{"item_id": e["item_id"], "finding_id": e["finding_id"],
                         "origin": m.origin}
                        for m in g.members for e in entries
                        if e["finding_id"] == m.finding.id],
            "mirrors": [{"clone_of": n.clone_of, "hosts": list(n.hosts)} for n in g.mirrors],
        })

    allowed.mkdir(parents=True, exist_ok=True)
    stem = f"{meta.id}-{seq:02d}"
    md_path, json_path = allowed / f"{stem}.md", allowed / f"{stem}.json"
    payload = {
        "banner": BANNER, "campaign_id": meta.id, "seq": seq, "findings": entries,
        "excluded": excluded, "groups": groups,
        "requested_ids": [i if i in items else _scrub(i) for i in requested],
    }
    atomic_write_text(md_path, _render_md(meta, seq, entries, excluded, groups))
    atomic_write_text(json_path, json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                            indent=2) + "\n")
    return md_path, json_path
