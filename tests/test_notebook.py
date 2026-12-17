"""S8-B — the hunt workspace notebook (PLAN « Incrément S8-B », §S8-B.9 I203–I211).

``bughunter notebook <t>`` regenerates ``hunt.md`` and the ``findings/`` drafts OFFLINE and
deterministically. Hermetic: the demo fixture (``tests/fixtures/notebook_ws/demo.example``,
outside ``bughunter_*`` — F10) is copied to ``<tmp>/bughunter_demo.example`` per test; the
frozen outputs live in ``tests/fixtures/notebook_ws/expected/`` (regenerate deliberately with
``BUGHUNTER_REGEN_GOLDEN=1``).
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import socket
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bughunter import cli
from bughunter.campaign.report import BANNER
from bughunter.memory import Endpoint
from bughunter.notebook import (
    DRAFT_BLOCKS,
    HUNT_BLOCKS,
    AssetScore,
    MalformedMarkers,
    NotebookResult,
    merge_blocks,
    score_assets,
    write_notebook,
)
from bughunter.notebook.markers import MARKER_RE, SALVAGE_NOTICE
from bughunter.notebook.scoring import priority_of, stacks_of, surfaces_of, usable_assets
from test_burp_architecture import WEB_MODULES
from test_notebook_templates import _deny_hits

_REPO = Path(__file__).resolve().parents[1]
SRC = _REPO / "src" / "bughunter"
NB = SRC / "notebook"
FIXTURE = _REPO / "tests" / "fixtures" / "notebook_ws" / "demo.example"
EXPECTED = _REPO / "tests" / "fixtures" / "notebook_ws" / "expected"
HUNT_ROOT = SRC / "skills" / "hunt"
MANIFEST = json.loads((HUNT_ROOT / "_manifest.json").read_text(encoding="utf-8"))
RULES = {k: v["rule"] for k, v in MANIFEST["risk_rules"].items()}
MUTATING = sorted(c["id"] for c in MANIFEST["checklists"] if c["risk"] == "mutating")
WORDING = json.loads((NB / "templates" / "wording.json").read_text(encoding="utf-8"))
TDIR = "bughunter_demo.example"
F1, F2 = "fd_1a2b3c4d5e6f708192a3b4c5", "fd_00112233445566778899aabb"
DRAFT = f"findings/{F1}.md"
REGEN = bool(os.environ.get("BUGHUNTER_REGEN_GOLDEN"))
# S18-C (§S18C.9): `bughunter notebook` records the demo's idor (ACCOUNT) and business-logic
# (LOGIC) leads in ONE batch, the LAST stdout line.
ESC_DEMO = "escalations: 2 recorded, 0 already present -> escalations.jsonl\n"


# --- helpers -------------------------------------------------------------------------------

@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))  # absent: embedded skills
    monkeypatch.chdir(tmp_path)
    tdir = tmp_path / "workspaces" / TDIR
    shutil.copytree(FIXTURE, tdir)
    return tdir


def run(tdir: Path, *, hunt_root: Path = HUNT_ROOT, show: bool = False) -> NotebookResult:
    return write_notebook(tdir, hunt_root=hunt_root, show_mutating=show)


def cli_run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = cli.main(["notebook", "demo.example", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def tree(root: Path) -> dict[str, bytes | None]:
    return {p.relative_to(root).as_posix(): (None if p.is_dir() else p.read_bytes())
            for p in sorted(root.rglob("*"))}


def block(text: str, bid: str) -> str:
    """The content of block ``bid`` (lines between its markers)."""
    lines, inside, out = text.split("\n"), False, []
    for line in lines:
        m = MARKER_RE.fullmatch(line.rstrip("\r"))
        if m and m.group(2) == bid:
            if m.group(1) == "end":
                return "".join(f"{x}\n" for x in out)
            inside = True
        elif inside:
            out.append(line)
    raise AssertionError(f"block {bid} not found")


def outside(text: str, known: tuple[str, ...]) -> list[str]:
    """Every segment outside the known blocks, markers excluded."""
    segments, current, inside = [], "", False
    for line in text.splitlines(keepends=True):
        m = MARKER_RE.fullmatch(line.rstrip("\r\n"))
        if m and m.group(2) in known:
            if m.group(1) == "begin":
                segments.append(current)
                current, inside = "", True
            else:
                inside = False
        elif not inside:
            current += line
    return [*segments, current]


def append_record(path: Path, record: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in read(path).splitlines() if x.strip()]


def f1(tdir: Path) -> dict[str, Any]:
    return next(r for r in records(tdir / "findings.jsonl") if r["id"] == F1)


def statuses(res: NotebookResult) -> dict[str, str]:
    return dict(res.statuses)


def hunt_copy(tmp_path: Path, edit: Callable[[dict[str, Any]], None]) -> Path:
    root = tmp_path / "skills-copy" / "hunt"
    shutil.copytree(HUNT_ROOT, root)
    data = json.loads(read(root / "_manifest.json"))
    edit(data)
    (root / "_manifest.json").write_text(json.dumps(data), encoding="utf-8")
    return root


# --- the demo, frozen (§S8-B.10(2)) ----------------------------------------------------------

def test_demo_outputs_are_frozen_and_rerun_is_unchanged(ws: Path) -> None:
    res = run(ws)
    assert res.statuses == (("hunt.md", "created"), ("leads.json", "created"),
                            (DRAFT, "created")) and res.refused == ()
    assert sorted(p.name for p in (ws / "findings").iterdir()) == [f"{F1}.md"]
    for name, path in (("hunt.md", ws / "hunt.md"), (f"{F1}.md", ws / DRAFT),
                       ("leads.json", ws / "leads.json")):
        if REGEN:
            EXPECTED.mkdir(parents=True, exist_ok=True)
            (EXPECTED / name).write_bytes(path.read_bytes())
        assert path.read_bytes() == (EXPECTED / name).read_bytes(), name
    before = tree(ws)
    again = run(ws)
    assert again.statuses == (("hunt.md", "unchanged"), ("leads.json", "unchanged"),
                              (DRAFT, "unchanged"))
    assert tree(ws) == before


# --- I203 human notes ------------------------------------------------------------------------

def _plant_human(text: str, tag: str) -> str:
    out = [f"{tag} top note\n"]
    for i, line in enumerate(text.splitlines(keepends=True)):
        m = MARKER_RE.fullmatch(line.rstrip("\n"))
        if m and m.group(1) == "begin":
            out.append(f"{tag} human note {i} | <b>keep</b>\n")
        out.append(line)
    return "".join(out) + f"{tag} last note without newline"


def test_i203_human_text_in_every_zone_survives_changed_inputs(ws: Path) -> None:
    run(ws)
    planted: dict[Path, tuple[str, tuple[str, ...]]] = {}
    for path, known in ((ws / "hunt.md", HUNT_BLOCKS), (ws / DRAFT, DRAFT_BLOCKS)):
        text = _plant_human(read(path), path.name)
        path.write_bytes(text.encode("utf-8"))
        planted[path] = (text, known)
    append_record(ws / "endpoints.jsonl", {
        "id": "ep_new", "ts": "", "method": "POST", "url": "https://blog.demo.example/wp-login.php",
        "host": "blog.demo.example", "path": "/wp-login.php", "params": [], "auth": True})
    append_record(ws / "findings.jsonl", {**f1(ws), "title": "IDOR on profile (retitled)"})
    res = run(ws)
    assert statuses(res) == {"hunt.md": "updated", DRAFT: "updated", "leads.json": "unchanged"}
    for path, (text, known) in planted.items():
        new = read(path)
        assert new != text
        assert outside(new, known) == outside(text, known), path.name
        assert new.endswith(f"{path.name} last note without newline")
    assert "blog.demo.example | 200 | any, php, wordpress | auth-flow" in read(ws / "hunt.md")
    assert "# IDOR on profile (retitled)\n" in read(ws / DRAFT)
    assert statuses(run(ws)) == {"hunt.md": "unchanged", DRAFT: "unchanged",
                                 "leads.json": "unchanged"}


def test_i203_edits_inside_blocks_are_salvaged_verbatim(ws: Path) -> None:
    run(ws)
    originals: dict[Path, tuple[str, str, tuple[str, ...]]] = {}
    for path, known in ((ws / "hunt.md", HUNT_BLOCKS), (ws / DRAFT, DRAFT_BLOCKS)):
        text = read(path)
        edited = text
        for bid in known:
            edited = edited.replace(f"<!-- bughunter:end {bid} -->",
                                    f"my edit in {bid}\t| kept\n<!-- bughunter:end {bid} -->")
        path.write_bytes(edited.encode("utf-8"))
        originals[path] = (text, edited, known)
    res = run(ws)
    assert statuses(res) == {"hunt.md": "updated", DRAFT: "updated", "leads.json": "unchanged"}
    for path, (text, edited, known) in originals.items():
        new = read(path)
        for bid in known:
            assert block(new, bid) == block(text, bid)  # regenerated
            notice = SALVAGE_NOTICE.format(id=bid)
            assert f"<!-- bughunter:end {bid} -->\n{notice}\n{block(edited, bid)}\n" in new
            assert any(f'human edits inside block "{bid}"' in n for n in res.notes)
    assert statuses(run(ws)) == {"hunt.md": "unchanged", DRAFT: "unchanged",
                                 "leads.json": "unchanged"}


def test_i203_merge_rules_unit() -> None:
    known = ("a",)
    bare = "x\n<!-- bughunter:begin a -->\n<!-- bughunter:end a -->\ny"
    filled = merge_blocks(bare, {"a": "gen\n"}, known)
    assert filled.salvaged == () and filled.text.endswith("gen\n<!-- bughunter:end a -->\ny")
    # fingerprint matches the old rendering => silently regenerated (inputs changed)
    again = merge_blocks(filled.text, {"a": "gen2\n"}, known)
    assert again.salvaged == () and "gen2\n" in again.text and "gen\n" not in again.text
    # fingerprint absent but content == rendering => no salvage
    nohash = "<!-- bughunter:begin a -->\ngen\n<!-- bughunter:end a -->"
    assert merge_blocks(nohash, {"a": "gen\n"}, known).salvaged == ()
    # stale fingerprint + content != rendering => salvaged
    stale = "<!-- bughunter:begin a sha256=0000000000000000 -->\nmine\n<!-- bughunter:end a -->"
    res = merge_blocks(stale, {"a": "gen\n"}, known)
    assert res.salvaged == ("a",)
    assert res.text.endswith(f"<!-- bughunter:end a -->\n{SALVAGE_NOTICE.format(id='a')}\n"
                             "mine\n\n")


# --- I204 markers ----------------------------------------------------------------------------

def _idx(lines: list[str], kind: str, bid: str) -> int:
    return next(i for i, x in enumerate(lines)
                if (m := MARKER_RE.fullmatch(x)) and m.group(1) == kind and m.group(2) == bid)


def _two_begins(ls: list[str]) -> None:
    ls.insert(_idx(ls, "begin", "assets") + 1, "<!-- bughunter:begin assets -->")


def _two_ends(ls: list[str]) -> None:
    ls.insert(_idx(ls, "end", "assets"), "<!-- bughunter:end assets -->")


def _orphan_begin(ls: list[str]) -> None:
    del ls[_idx(ls, "end", "assets")]


def _orphan_end(ls: list[str]) -> None:
    del ls[_idx(ls, "begin", "assets")]


def _end_before_begin(ls: list[str]) -> None:
    b, e = _idx(ls, "begin", "assets"), _idx(ls, "end", "assets")
    ls[b], ls[e] = ls[e], ls[b]


def _nested(ls: list[str]) -> None:
    del ls[_idx(ls, "end", "assets")]
    del ls[_idx(ls, "begin", "assets")]
    at = _idx(ls, "begin", "scope") + 1
    ls[at:at] = ["<!-- bughunter:begin assets -->", "<!-- bughunter:end assets -->"]


def _overlapping(ls: list[str]) -> None:
    end = ls.pop(_idx(ls, "end", "scope"))
    ls.insert(_idx(ls, "begin", "assets") + 1, end)


MALFORMED: dict[str, Callable[[list[str]], None]] = {
    "two-begins": _two_begins, "two-ends": _two_ends, "orphan-begin": _orphan_begin,
    "orphan-end": _orphan_end, "end-before-begin": _end_before_begin, "nested": _nested,
    "overlapping": _overlapping,
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_i204_malformed_hunt_md_is_refused_others_processed(
        ws: Path, capsys: pytest.CaptureFixture[str], case: str) -> None:
    run(ws)
    lines = read(ws / "hunt.md").split("\n")
    MALFORMED[case](lines)
    (ws / "hunt.md").write_bytes("\n".join(lines).encode("utf-8"))
    before = (ws / "hunt.md").read_bytes()
    (ws / DRAFT).unlink()
    code, out, err = cli_run(capsys)
    assert code == 2
    assert (ws / "hunt.md").read_bytes() == before
    assert out == f"leads.json: unchanged\n{DRAFT}: created\n{ESC_DEMO}"
    assert "hunt.md: REFUSED" in err
    assert "malformed" in err


def test_i204_malformed_draft_is_refused_hunt_md_processed(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run(ws)
    lines = read(ws / DRAFT).split("\n")
    lines.insert(_idx(lines, "begin", "facts") + 1, "<!-- bughunter:begin facts -->")
    (ws / DRAFT).write_bytes("\n".join(lines).encode("utf-8"))
    before = (ws / DRAFT).read_bytes()
    (ws / "hunt.md").unlink()
    code, out, err = cli_run(capsys)
    assert code == 2 and (ws / DRAFT).read_bytes() == before
    assert out == f"hunt.md: created\nleads.json: unchanged\n{ESC_DEMO}"
    assert f"{DRAFT}: REFUSED" in err


def test_i204_malformed_raises_unit() -> None:
    with pytest.raises(MalformedMarkers):
        merge_blocks("<!-- bughunter:end a -->\n<!-- bughunter:begin a -->\n", {"a": ""}, ("a",))


def test_i204_absent_block_not_reinserted_bare_pair_restored(ws: Path) -> None:
    run(ws)
    lines = read(ws / "hunt.md").split("\n")
    del lines[_idx(lines, "end", "assets")]
    del lines[_idx(lines, "begin", "assets")]
    text = "\n".join(lines)
    (ws / "hunt.md").write_bytes(text.encode("utf-8"))
    res = run(ws)
    assert res.refused == () and statuses(res)["hunt.md"] == "unchanged"
    assert read(ws / "hunt.md") == text and "bughunter:begin assets" not in text
    assert any('block "assets" was removed by hand' in n for n in res.notes)
    (ws / "hunt.md").write_bytes(
        (text + "\n<!-- bughunter:begin assets -->\n<!-- bughunter:end assets -->\n").encode())
    assert statuses(run(ws))["hunt.md"] == "updated"
    assert "| 1 | P1 | 19 | api.demo.example |" in block(read(ws / "hunt.md"), "assets")


def test_i204_unknown_pair_is_human_text_and_cr_is_tolerated(ws: Path) -> None:
    run(ws)
    text = read(ws / "hunt.md")
    mine = "<!-- bughunter:begin mine -->\nhello\n<!-- bughunter:end mine -->\n"
    crlf = "".join(
        (line[:-1] + "\r\n") if MARKER_RE.fullmatch(line.rstrip("\n")) else line
        for line in text.splitlines(keepends=True))
    (ws / "hunt.md").write_bytes((mine + crlf).encode("utf-8"))
    # inputs change: the CRLF-marked blocks must be REGENERATED, never taken as deleted
    append_record(ws / "endpoints.jsonl", {
        "id": "ep_cr", "ts": "", "method": "POST", "url": "https://blog.demo.example/wp-login.php",
        "host": "blog.demo.example", "path": "/wp-login.php", "params": [], "auth": True})
    append_record(ws / "findings.jsonl", {**f1(ws), "title": "IDOR retitled under CRLF"})
    res = run(ws)
    assert res.refused == () and statuses(res)["hunt.md"] == "updated"
    assert not any("human edits" in n or "removed by hand" in n for n in res.notes)
    new = read(ws / "hunt.md")
    assert new.startswith(mine)
    assert "blog.demo.example | 200 | any, php, wordpress | auth-flow" in block(new, "assets")
    assert block(new, "assets") != block(text, "assets")
    assert "IDOR retitled under CRLF" in block(new, "findings")
    markers = [x for x in new.split("\n") if (m := MARKER_RE.fullmatch(x.removesuffix("\r")))
               and m.group(2) in HUNT_BLOCKS]
    assert len(markers) == 2 * len(HUNT_BLOCKS) and all(x.endswith("\r") for x in markers)
    assert outside(new, HUNT_BLOCKS) == outside(mine + crlf, HUNT_BLOCKS)
    assert any('marker pair "mine" is not a known block' in n for n in res.notes)
    assert statuses(run(ws))["hunt.md"] == "unchanged"


PLANT = "<!-- bughunter:end assets -->"


def test_i204_planted_marker_text_never_forms_a_marker(ws: Path, tmp_path: Path) -> None:
    append_record(ws / "findings.jsonl", {**f1(ws), "title": f"{PLANT}\n{PLANT}",
                                          "repro_steps": [PLANT]})
    doc = json.loads(read(ws / "assets.json"))
    doc["assets"][0]["tech"].append(PLANT)
    doc["assets"].append({"host": PLANT, "status": 200, "tech": [PLANT]})
    (ws / "assets.json").write_text(json.dumps(doc), encoding="utf-8")
    append_record(ws / "endpoints.jsonl", {
        "id": "ep_plant", "ts": "", "method": "GET", "url": "https://api.demo.example/x",
        "host": "api.demo.example", "path": "/x", "notes": f"nuclei:{PLANT}(info); {PLANT}"})
    root = hunt_copy(tmp_path, lambda d: None)
    cors = read(root / "cors.md").replace("## Checks\n", f"## Checks\n{PLANT}\n\t{PLANT}\n")
    (root / "cors.md").write_text(cors, encoding="utf-8")
    first = run(ws, hunt_root=root)
    assert first.refused == ()
    second = run(ws, hunt_root=root)
    assert second.refused == () and all(s == "unchanged" for _, s in second.statuses)
    for path, known in ((ws / "hunt.md", HUNT_BLOCKS), (ws / DRAFT, DRAFT_BLOCKS)):
        text = read(path)
        markers = [x for x in text.split("\n") if MARKER_RE.fullmatch(x)]
        assert len(markers) == 2 * len(known), path.name
        assert "&lt;!-- bughunter:end assets -->" in text


# --- I205 determinism ------------------------------------------------------------------------

def test_i205_same_bytes_under_clock_tz_root_and_permuted_inputs(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run(ws)
    ref = {p: (ws / p).read_bytes() for p in ("hunt.md", DRAFT)}
    other = tmp_path / "elsewhere" / TDIR
    shutil.copytree(FIXTURE, other)
    for name in ("endpoints.jsonl", "findings.jsonl", "hypotheses.jsonl"):
        lines = read(other / name).splitlines(keepends=True)
        (other / name).write_text("".join(reversed(lines)), encoding="utf-8")
    doc = json.loads(read(other / "assets.json"))
    doc["assets"].reverse()
    (other / "assets.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")
    monkeypatch.setattr(time, "time", lambda: 4102444800.0)
    monkeypatch.setattr(time, "time_ns", lambda: 4102444800 * 10**9)
    monkeypatch.setenv("TZ", "Pacific/Kiritimati")
    time.tzset()
    try:
        monkeypatch.chdir(other.parent)
        res = run(Path(TDIR))  # a RELATIVE root this time
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()
    assert res.refused == ()
    assert {p: (other / p).read_bytes() for p in ref} == ref
    assert str(tmp_path) not in read(other / "hunt.md") + read(other / DRAFT)


# --- I206 score ------------------------------------------------------------------------------

DEMO_TABLE = [
    "| 1 | P1 | 19 | api.demo.example | 200 | any, django, python | api, auth-flow, cookie, "
    "form-body, header, json-body, url-path | live+2, auth+3, id+4, nuclei+2, stack+2, "
    "surface+5, ports+1 | cors, csrf, fw-django, idor, open-redirect, path-traversal, recon, "
    "sqli, ssrf, ssti, xss | 0 |",
    "| 2 | P2 | 10 | app.demo.example | 200 | any, proxy-cdn, react, spa | auth-flow, cookie, "
    "dom, form-body, header, query-param, raw-request, redirect-param, static-file, url-path | "
    "live+2, stack+3, surface+5 | spa-react, cors, csrf, idor, open-redirect, path-traversal, "
    "recon, sqli, ssrf, ssti, xss | 1 |",
    "| 3 | P2 | 10 | blog.demo.example | 200 | any, php, wordpress | header, url-path, xml-body "
    "| live+2, nuclei+4, stack+2, surface+1, ports+1 | cms-wordpress, cors, fw-laravel, idor, "
    "path-traversal, recon, sqli, ssrf, xss, xxe | 0 |",
    "| 4 | clone | 0 | app2.demo.example | 200 | any, proxy-cdn, react, spa | - | - | - | - |",
]


def test_i206_literal_table_on_the_demo(ws: Path) -> None:
    res = run(ws)
    rows = [x for x in block(read(ws / "hunt.md"), "assets").split("\n") if x.startswith("| ")]
    assert rows[1:] == DEMO_TABLE
    assert any("1 endpoint host(s) absent from assets.json" in n for n in res.notes)


def ep(path: str = "/", *, host: str = "h.example", method: str = "GET", query: str = "",
       auth: bool = False, has_id: bool = False, notes: str = "", ctype: str = "",
       n: int = 0) -> Endpoint:
    url = f"https://{host}{path}" + (f"?{query}" if query else "")
    return Endpoint(id=f"ep_{n}_{path}", ts="", method=method, url=url, host=host, path=path,
                    params=[{"name": "id", "in": "path"}] if has_id else [], auth=auth,
                    content_type=ctype, notes=notes)


def doc(*entries: object) -> dict[str, object]:
    return {"schema": "bughunter/assets@1", "assets": list(entries)}


def only(scores: list[AssetScore], host: str = "h.example") -> AssetScore:
    return next(s for s in scores if s.host == host)


SIGNAL_CASES = [
    ("live", {"status": 200}, [], 2),
    ("auth", {}, [ep(auth=True)], 3),
    ("id", {}, [ep("/a/1", has_id=True)], 2),
    ("id", {}, [ep(f"/a/{i}", has_id=True) for i in range(3)], 6),
    ("id", {}, [ep(f"/a/{i}", has_id=True) for i in range(4)], 6),
    ("nuclei", {}, [ep(notes="nuclei:t1(info)")], 2),
    ("nuclei", {}, [ep("/a", notes="nuclei:t1(info)"), ep("/b", notes="nuclei:t1(info)")], 2),
    ("nuclei", {}, [ep(notes="; ".join(f"nuclei:t{i}(low)" for i in range(4)))], 6),
    ("stack", {"tech": ["Django"]}, [], 2),
    ("stack", {"tech": ["Django", "Laravel", "React"]}, [], 3),
    ("surface", {}, [ep(query="q=1")], 1),
    ("surface", {}, [ep("/api/login.xml", method="POST", query="next=1")], 5),
    ("ports", {"ports": [80, 443]}, [], 0),
    ("ports", {"ports": [8080]}, [], 1),
    ("ports", {"ports": [8080, 8443, 9000]}, [], 2),
]


@pytest.mark.parametrize(("signal", "fields", "eps", "points"), SIGNAL_CASES)
def test_i206_each_weight_and_cap(signal: str, fields: dict[str, object], eps: list[Endpoint],
                                  points: int) -> None:
    score = only(score_assets(doc({"host": "h.example", **fields}), eps))
    assert dict(score.signals).get(signal, 0) == points
    assert score.score == sum(p for _, p in score.signals)


def test_i206_priorities_ties_and_clone() -> None:
    assert [priority_of(s) for s in (12, 11, 6, 5, 0)] == ["P1", "P2", "P2", "P3", "P3"]
    scores = score_assets(doc({"host": "b.example", "status": 1}, {"host": "a.example",
                               "status": 1}, {"host": "c.example", "status": 1, "ports": [1]},
                              {"host": "d.example", "clone_of": "a.example"},
                              {"host": "e.example", "clone_of": "nowhere.example",
                               "status": 1}), [])
    assert [(s.host, s.score, s.priority, s.clones) for s in scores] == [
        ("c.example", 3, "P3", 0), ("a.example", 2, "P3", 1), ("b.example", 2, "P3", 0),
        ("e.example", 2, "P3", 0), ("d.example", 0, "clone", 0)]


@pytest.mark.parametrize("bad", [None, [], {"schema": "bughunter/assets@3", "assets": []},
                                 {"schema": "bughunter/assets@1", "assets": {}}])
def test_i206_unusable_assets_json_gives_pseudo_assets(bad: object) -> None:
    eps = [ep(host="z.example", auth=True), ep(host="Y.example")]
    scores = score_assets(bad, eps)
    assert sorted(s.host for s in scores) == ["y.example", "z.example"]
    assert dict(only(scores, "z.example").signals)["auth"] == 3
    assert "live" not in dict(only(scores, "y.example").signals)


ASSETS_NOTE = ("assets.json absent or not bughunter/assets@1|@2: assets derived from the "
               "endpoint hosts")
V2_SIGNALS = {"headers": {"access-control-allow-origin": "*", "server": "nginx"},
              "content_type": "application/json", "cname": ["x.herokudns.com"]}


def test_s10c1_assets_v2_is_usable_and_scores_like_v1(ws: Path) -> None:
    """I270: @2 (strict superset of @1) gives the SAME AssetFacts / scores / notebook as @1;
    the 3 new asset keys are never read by the scoring."""
    entries = [{"host": "h.example", "status": 200, "tech": ["Django"], "ports": [8080]},
               {"host": "c.example", "clone_of": "h.example"}]
    v1 = doc(*entries)
    v2 = {"schema": "bughunter/assets@2", "assets": [{**e, **V2_SIGNALS} for e in entries]}
    facts = usable_assets(v1)
    assert facts is not None and facts == usable_assets(v2)
    eps = [ep(auth=True), ep("/a/1", has_id=True)]
    assert score_assets(v1, eps) == score_assets(v2, eps)

    res_v1 = run(ws)
    hunt_v1 = block(read(ws / "hunt.md"), "assets")
    assert ASSETS_NOTE not in res_v1.notes
    path = ws / "assets.json"
    fixture = json.loads(read(path))
    assert fixture["schema"] == "bughunter/assets@1"  # the fixture stays @1 (compatibility)
    upgraded = {**fixture, "schema": "bughunter/assets@2",
                "assets": [{**a, **V2_SIGNALS} for a in fixture["assets"]]}
    path.write_text(json.dumps(upgraded), encoding="utf-8")
    res_v2 = run(ws)
    assert ASSETS_NOTE not in res_v2.notes
    assert block(read(ws / "hunt.md"), "assets") == hunt_v1


@pytest.mark.parametrize("schema", ["bughunter/assets@3", "bughunter/assets", None])
def test_s10c1_other_assets_schemas_are_refused_with_the_exact_note(ws: Path,
                                                                    schema: str | None) -> None:
    path = ws / "assets.json"
    fixture = json.loads(read(path))
    fixture.pop("schema")
    if schema is not None:
        fixture["schema"] = schema
    assert usable_assets(fixture) is None
    path.write_text(json.dumps(fixture), encoding="utf-8")
    assert ASSETS_NOTE in run(ws).notes


def test_i206_invalid_fields_take_defaults() -> None:
    scores = score_assets(doc(42, {"host": ""}, {"host": 5}, {
        "host": "H.example", "status": "200", "tech": ["Django", 7], "cdn": "yes",
        "clone_of": "", "ports": ["8080", 8081, True]}, {"host": "h.example", "status": 200}),
        [ep(host="other.example")])
    assert len(scores) == 1
    s = scores[0]
    assert (s.host, s.priority, s.stacks) == ("h.example", "P3", ("any", "django", "python"))
    assert dict(s.signals) == {"stack": 2, "ports": 1}


def test_i206_unreadable_endpoints_give_no_signal(ws: Path) -> None:
    lines = read(ws / "endpoints.jsonl").splitlines(keepends=True)
    (ws / "endpoints.jsonl").write_text(lines[0] + "{not json\n" + "".join(lines[1:]),
                                        encoding="utf-8")
    res = run(ws)
    assert "endpoints.jsonl unreadable" in res.notes
    rows = [x for x in block(read(ws / "hunt.md"), "assets").split("\n") if x.startswith("| ")]
    assert rows[1] == ("| 1 | P3 | 5 | api.demo.example | 200 | any, django, python | - | "
                       "live+2, stack+2, ports+1 | - | 0 |")


# --- I207 selection --------------------------------------------------------------------------

STACKS = [
    ("Django:4", {"django", "python"}), ("Laravel", {"laravel", "php"}), ("PHP:8", {"php"}),
    ("WordPress", {"wordpress", "php"}), ("Drupal", {"php"}), ("Joomla", {"php"}),
    ("Symfony", {"php"}), ("Python", {"python"}), ("Flask", {"python"}),
    ("FastAPI", {"python"}), ("React", {"react", "spa"}), ("Next.js", {"react", "spa"}),
    ("Angular", {"spa"}), ("Vue.js", {"spa"}), ("Nuxt", {"spa"}), ("Svelte", {"spa"}),
    ("Ember.js", {"spa"}), ("Cloudflare", {"proxy-cdn"}), ("Amazon CloudFront", {"proxy-cdn"}),
    ("Akamai", {"proxy-cdn"}), ("Fastly", {"proxy-cdn"}), ("Varnish", {"proxy-cdn"}),
    ("HAProxy", {"proxy-cdn"}), ("Envoy", {"proxy-cdn"}), ("Squid", {"proxy-cdn"}),
    ("Nginx", set()),
]


@pytest.mark.parametrize(("tech", "expected"), STACKS)
def test_i207_tech_to_stack(tech: str, expected: set[str]) -> None:
    assert stacks_of([tech], False) == {"any", *expected}


def test_i207_cdn_flag_is_proxy_cdn() -> None:
    assert stacks_of([], True) == {"any", "proxy-cdn"}
    assert stacks_of([], False) == {"any"}


NONE = frozenset({"any"})
SURFACES: list[tuple[Endpoint, frozenset[str], str]] = [
    (ep(query="q=1"), NONE, "query-param"),
    *[(ep(query=f"{n}=x"), NONE, "redirect-param") for n in (
        "callback", "continue", "dest", "destination", "goto", "Next", "redirect",
        "redirect_uri", "redirect_url", "return", "return_to", "returnurl", "url")],
    *[(ep(f"/{s}/x"), NONE, "api") for s in ("api", "GraphQL", "rest", "v2")],
    (ep(ctype="application/json"), NONE, "api"), (ep("/api"), NONE, "json-body"),
    (ep(auth=True), NONE, "auth-flow"),
    *[(ep(f"/my{w}x"), NONE, "auth-flow") for w in (
        "login", "logout", "signin", "oauth", "sso", "saml", "auth", "session", "password",
        "token")],
    (ep("/login"), NONE, "cookie"), (ep(method="post"), NONE, "form-body"),
    (ep(ctype="multipart/form-data"), NONE, "form-body"), (ep(auth=True), NONE, "form-body"),
    (ep(ctype="text/xml"), NONE, "xml-body"), (ep("/a.xml"), NONE, "xml-body"),
    (ep("/svc.wsdl"), NONE, "xml-body"), (ep("/soap/x"), NONE, "xml-body"),
    (ep("/xmlrpc.php"), NONE, "xml-body"),
    *[(ep(f"/f{s}"), NONE, "static-file") for s in (
        ".js", ".mjs", ".css", ".map", ".txt", ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".woff", ".woff2")],
    (ep(), frozenset({"any", "react"}), "dom"), (ep(), frozenset({"any", "spa"}), "dom"),
    (ep("/a.js"), NONE, "dom"), (ep("/a.mjs"), NONE, "dom"),
    (ep(), frozenset({"any", "proxy-cdn"}), "raw-request"),
    *[(ep(method=m), NONE, "state-change") for m in ("POST", "PUT", "PATCH", "DELETE")],
]


@pytest.mark.parametrize(("endpoint", "stacks", "surface"), SURFACES)
def test_i207_endpoint_to_surface(endpoint: Endpoint, stacks: frozenset[str],
                                  surface: str) -> None:
    assert surface in surfaces_of(endpoint, stacks)


def test_i207_plain_get_has_only_the_free_surfaces() -> None:
    assert surfaces_of(ep("/about"), NONE) == {"url-path", "header"}


@pytest.mark.parametrize("show", [False, True])
def test_i207_no_mutating_id_in_checklists_nor_assets(ws: Path, show: bool) -> None:
    run(ws, show=show)
    text = read(ws / "hunt.md")
    listed = block(text, "checklists")
    cells = {c for row in block(text, "assets").split("\n")[4:] if row.startswith("| ")
             for c in row.split(" | ")[8].split(", ")}
    for cid in MUTATING:
        assert f"### {cid} (" not in listed and cid not in cells
        assert f"### {cid} (mutating)" in block(text, "optin")
    first_item = next(x for x in read(HUNT_ROOT / "auth.md").split("\n") if x.startswith("1. "))
    assert (first_item in block(text, "optin")) is show
    assert (WORDING["optin_how"] in block(text, "optin")) is not show


def _schema(v: object) -> Callable[[dict[str, Any]], None]:
    return lambda d: d.update(schema=v)


INVALID_INDEX: dict[str, Callable[[dict[str, Any]], None]] = {
    "schema-1": _schema(1), "schema-3": _schema(3), "schema-true": _schema(True),
    "rules-missing": lambda d: d["risk_rules"].pop("mutating"),
    "rules-extra": lambda d: d["risk_rules"].update(other={"rule": "x"}),
    "rule-empty": lambda d: d["risk_rules"]["active"].update(rule=""),
    "checklists-not-list": lambda d: d.update(checklists={}),
    "not-object": lambda d: d.clear(),
}


@pytest.mark.parametrize("case", sorted(INVALID_INDEX))
def test_i207_invalid_index_means_zero_checklists(ws: Path, tmp_path: Path, case: str) -> None:
    root = hunt_copy(tmp_path, INVALID_INDEX[case])
    if case == "not-object":
        (root / "_manifest.json").write_text("[1]", encoding="utf-8")
    res = run(ws, hunt_root=root)
    assert res.refused == () and statuses(res)["hunt.md"] == "created"
    text = read(ws / "hunt.md")
    for bid in ("checklists", "optin"):
        assert f"{WORDING['no_checklists']} Reason: " in block(text, bid)
        assert "### " not in block(text, bid)
    assert "| 1 | P1 | 19 | api.demo.example |" in text  # the rest is generated


def test_i207_xdg_override_without_hunt_dir(ws: Path, tmp_path: Path,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    user = tmp_path / "xdg" / "bughunter" / "skills"
    user.mkdir(parents=True)
    shutil.copy(SRC / "skills" / "_manifest.json", user / "_manifest.json")
    code, out, _ = cli_run(capsys)
    assert code == 0 and "hunt.md: created" in out
    assert WORDING["no_checklists"] in block(read(ws / "hunt.md"), "checklists")


def test_i207_unknown_risk_or_relaxed_selection_stays_opt_in(ws: Path, tmp_path: Path) -> None:
    def edit(d: dict[str, Any]) -> None:
        d["risk_rules"]["mutating"]["selection"] = "default"
        next(c for c in d["checklists"] if c["id"] == "cors")["risk"] = "experimental"

    run(ws, hunt_root=hunt_copy(tmp_path, edit))
    text = read(ws / "hunt.md")
    assert "### cors (" not in block(text, "checklists")
    assert "### cors (mutating)" in block(text, "optin")
    assert "### auth (mutating)" in block(text, "optin")
    assert "### auth (" not in block(text, "checklists")


def test_i207_entry_path_and_bad_entries_are_ignored(ws: Path, tmp_path: Path) -> None:
    def edit(d: dict[str, Any]) -> None:
        next(c for c in d["checklists"] if c["id"] == "cors")["path"] = "../evil.md"
        base = {"stack": ["any"], "surface": ["header"], "risk": "active"}
        d["checklists"] += [{**base, "id": "Bad_Id"}, {**base, "id": "../evil"},
                            {**base, "id": "nostack", "stack": "any"},
                            {**base, "id": "norisk", "risk": 1},
                            {**base, "id": "huge"}, {**base, "id": "nochecks"}]

    root = hunt_copy(tmp_path, edit)
    (root.parent / "evil.md").write_text("## Checks\n1. EVIL ITEM\n", encoding="utf-8")
    for name in ("nostack", "norisk", "Bad_Id", "nochecks"):
        (root / f"{name}.md").write_text(
            "## Checks\n1. SHOULD NOT SHOW\n" if name != "nochecks" else "## Checks\n\n## X\n",
            encoding="utf-8")
    (root / "huge.md").write_text("## Checks\n1. SHOULD NOT SHOW\n" + "x" * 70000,
                                  encoding="utf-8")
    run(ws, hunt_root=root)
    text = read(ws / "hunt.md")
    assert "EVIL ITEM" not in text and "SHOULD NOT SHOW" not in text
    cors_first = next(x for x in read(HUNT_ROOT / "cors.md").split("\n") if x.startswith("1. "))
    assert cors_first in block(text, "checklists")


def test_i207_cwd_homonym_skills_and_templates_are_ignored(
        ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "skills" / "hunt").mkdir(parents=True)
    (tmp_path / "skills" / "_manifest.json").write_text("{}", encoding="utf-8")
    (tmp_path / "skills" / "hunt" / "_manifest.json").write_text('{"schema": 1}',
                                                                  encoding="utf-8")
    for tdir in (tmp_path / "templates", tmp_path / "notebook" / "templates",
                 tmp_path / "bughunter" / "notebook" / "templates"):
        tdir.mkdir(parents=True)
        for name, pairs in (("hunt.md", HUNT_BLOCKS), ("finding.md", DRAFT_BLOCKS)):
            body = "".join(f"<!-- bughunter:begin {b} -->\n<!-- bughunter:end {b} -->\n"
                           for b in pairs)
            (tdir / name).write_text(f"CWD HOMONYM $target\n{body}", encoding="utf-8")
        (tdir / "wording.json").write_text("{}", encoding="utf-8")
    code, out, _ = cli_run(capsys)
    assert code == 0 and out == (f"hunt.md: created\nleads.json: created\n{DRAFT}: created\n"
                                 f"{ESC_DEMO}")
    assert (ws / "hunt.md").read_bytes() == (EXPECTED / "hunt.md").read_bytes()
    assert (ws / DRAFT).read_bytes() == (EXPECTED / f"{F1}.md").read_bytes()


# --- I208 rule line --------------------------------------------------------------------------

def test_i208_every_rendered_checklist_is_followed_by_its_literal_rule(ws: Path) -> None:
    assert "OPTIONS and HEAD" in RULES["active"]
    run(ws, show=True)
    lines = read(ws / "hunt.md").split("\n")
    seen: dict[str, int] = {}
    for i, line in enumerate(lines):
        if line.startswith("### ") and line.endswith(")"):
            risk = line.rsplit("(", 1)[1][:-1]
            assert lines[i + 1] == f"> Rule ({risk}): {RULES[risk]}", line
            seen[risk] = seen.get(risk, 0) + 1
    assert set(seen) == {"passive", "active", "mutating"} and seen["active"] >= 10


# --- I209 raw evidence -----------------------------------------------------------------------

def _set(path: tuple[str, ...], value: object) -> Callable[[dict[str, Any], Path], None]:
    def edit(rec: dict[str, Any], _tdir: Path) -> None:
        target = rec
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return edit


def _link_out(rec: dict[str, Any], tdir: Path) -> None:
    (tdir / "raw" / "http" / "link.txt").symlink_to(tdir / "scope.json")
    rec["evidence"]["request_ref"] = f"{TDIR}/raw/http/link.txt"


def _absolute_out(rec: dict[str, Any], tdir: Path) -> None:
    rec["evidence"]["response_ref"] = str((tdir / "scope.json").resolve())


def _dir_ref(rec: dict[str, Any], tdir: Path) -> None:
    rec["validator"]["evidence_ref"] = f"{TDIR}/raw/http"


TOGGLES: dict[str, tuple[Callable[[dict[str, Any], Path], None], str]] = {
    "status": (_set(("status",), "draft"), "not confirmable"),
    "verdict": (_set(("validator", "verdict"), "INCONCLUSIVE"), "not confirmable"),
    "independent": (_set(("validator", "independent"), False), "not confirmable"),
    "evidence_ref-empty": (_set(("validator", "evidence_ref"), ""), "not confirmable"),
    "captured": (_set(("evidence", "captured"), False), "raw evidence not captured"),
    "request-absent": (_set(("evidence", "request_ref"), f"{TDIR}/raw/http/nope.txt"),
                       "request evidence not found under raw/"),
    "request-empty": (_set(("evidence", "request_ref"), ""),
                      "request evidence not found under raw/"),
    "response-absent": (_set(("evidence", "response_ref"), f"{TDIR}/raw/http/nope.txt"),
                        "response evidence not found under raw/"),
    "validator-absent": (_set(("validator", "evidence_ref"), f"{TDIR}/raw/nope.txt"),
                         "validator re-test evidence not found under raw/"),
    "dotdot": (_set(("evidence", "request_ref"), f"{TDIR}/raw/../scope.json"),
               "request evidence not found under raw/"),
    "link-out": (_link_out, "request evidence not found under raw/"),
    "absolute-out": (_absolute_out, "response evidence not found under raw/"),
    "not-regular": (_dir_ref, "validator re-test evidence not found under raw/"),
}


@pytest.mark.parametrize("case", sorted(TOGGLES))
def test_i209_each_condition_alone_blocks_the_draft(ws: Path, case: str) -> None:
    edit, reason = TOGGLES[case]
    rec = f1(ws)
    edit(rec, ws)
    append_record(ws / "findings.jsonl", rec)
    res = run(ws)
    assert res.statuses == (("hunt.md", "created"), ("leads.json", "created")) \
        and res.refused == ()
    assert not (ws / "findings").exists()
    row = next(x for x in block(read(ws / "hunt.md"), "findings").split("\n") if F1 in x)
    assert f"| not drafted: {reason}" in row


def test_i209_absolute_ref_inside_raw_is_eligible(ws: Path) -> None:
    rec = f1(ws)
    rec["evidence"]["request_ref"] = str((ws / "raw/http/f1_request.txt").resolve())
    append_record(ws / "findings.jsonl", rec)
    assert statuses(run(ws))[DRAFT] == "created"


I317_REFS: dict[str, tuple[str, bool]] = {   # request_ref -> drafted?
    "new": (f"workspaces/{TDIR}/raw/http/f1_request.txt", True),
    "legacy": (f"{TDIR}/raw/http/f1_request.txt", True),
    "other-target": ("workspaces/bughunter_other/raw/http/f1_request.txt", False),
    "other-target-legacy": ("bughunter_other/raw/http/f1_request.txt", False),
    "dotdot": (f"workspaces/{TDIR}/raw/../scope.json", False),
}


@pytest.mark.parametrize("case", sorted(I317_REFS))
def test_i317_cwd_and_legacy_refs_resolve_confined_to_the_target_raw(
        ws: Path, tmp_path: Path, case: str, capsys: pytest.CaptureFixture[str]) -> None:
    """S10-WS.4: a relative ref is tried from the CWD (the form ``write_raw`` stores), then
    from ``target_dir.parent`` (pre-S10-WS form); each candidate stays confined to <t>/raw."""
    other_raw = tmp_path / "workspaces" / "bughunter_other" / "raw" / "http"
    other_raw.mkdir(parents=True)
    shutil.copy(ws / "raw" / "http" / "f1_request.txt", other_raw / "f1_request.txt")
    ref, drafted = I317_REFS[case]
    rec = f1(ws)
    rec["evidence"]["request_ref"] = ref
    if case == "new":
        rec["evidence"]["response_ref"] = f"workspaces/{TDIR}/raw/http/f1_response.txt"
        rec["validator"]["evidence_ref"] = f"workspaces/{TDIR}/raw/validator/f1_retest.txt"
    append_record(ws / "findings.jsonl", rec)
    code, out, _ = cli_run(capsys)
    assert code == 0
    assert (f"{DRAFT}: created" in out) is drafted
    assert (ws / DRAFT).is_file() is drafted
    if not drafted:
        assert "request evidence not found under raw/" in read(ws / "hunt.md")


def test_i209_bad_id_gives_no_file_and_ineligible_draft_goes_stale(ws: Path) -> None:
    append_record(ws / "findings.jsonl", {**f1(ws), "id": "fd_NOT-HEX"})
    run(ws)
    assert sorted(p.name for p in (ws / "findings").iterdir()) == [f"{F1}.md"]
    assert "finding id is not fd_ + 24 hex" in read(ws / "hunt.md")
    (ws / "findings" / "notes.md").write_text("mine", encoding="utf-8")
    draft = (ws / DRAFT).read_bytes()
    before = set(tree(ws))
    append_record(ws / "findings.jsonl", {**f1(ws), "status": "retracted"})
    res = run(ws)
    assert statuses(res)[DRAFT] == "stale" and (ws / DRAFT).read_bytes() == draft
    assert set(tree(ws)) >= before and read(ws / "findings" / "notes.md") == "mine"
    assert f"stale: findings/{F1}.md kept unchanged" in block(read(ws / "hunt.md"), "findings")


def test_i209_unreadable_findings_ledger_gives_no_draft(ws: Path) -> None:
    (ws / "findings.jsonl").write_text('{"x": 1}\n{bad\n{"y": 2}\n', encoding="utf-8")
    res = run(ws)
    assert "findings.jsonl unreadable" in res.notes and not (ws / "findings").exists()
    assert "findings.jsonl is unreadable" in block(read(ws / "hunt.md"), "findings")


def test_i209_fixture_raw_is_inert() -> None:
    for path in sorted((FIXTURE / "raw").rglob("*")):
        if path.is_file():
            assert _deny_hits(read(path)) == [], path.name


# --- I210 sharing with campaign/report.py ----------------------------------------------------

# BH24 (PLAN §BH24.9): RECALCULATED LIVE, compensated by I743 (was
# 6b0dd9064c17f739e7c99aa8d575e202c595ed4fb8ac424d52f79ca0f135de0d).
REPORT_SHA256 = "9baf63d729d8fac39b0e2528c0eff60d61d747c3632dbc00827babaf72f441c8"


def _imports(path: Path) -> Iterator[tuple[str, list[str], ast.stmt]]:
    """(absolute module, imported names, node) of every import of ``path``."""
    for node in ast.walk(ast.parse(read(path))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, [], node
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                module = "bughunter.notebook" + (f".{module}" if module else "")
            yield module, [a.name for a in node.names], node


NB_FILES = sorted(NB.rglob("*.py"))


def test_i210_report_py_unchanged_and_campaign_only_via_is_confirmable() -> None:
    assert hashlib.sha256((SRC / "campaign" / "report.py").read_bytes()).hexdigest() \
        == REPORT_SHA256
    assert len(NB_FILES) >= 4
    uses = [(p.name, mod, names) for p in NB_FILES for mod, names, _ in _imports(p)
            if mod == "bughunter.campaign" or mod.startswith("bughunter.campaign.")]
    assert uses == [("writer.py", "bughunter.campaign.transitions", ["is_confirmable"])]


def test_i210_drafts_carry_no_diff_model_campaign_nor_banner(ws: Path) -> None:
    run(ws)
    draft = read(ws / DRAFT)
    for needle in ("DIFF-MUST-NOT-LEAK", "validator-model-x", "demo-model", BANNER, "diff"):
        assert needle not in draft, needle
    assert not any("reports" in p for p in tree(ws))


# --- I211 zero LLM / egress / footprint ------------------------------------------------------

FORBIDDEN = ("bughunter.llm", "bughunter.agents", "bughunter.mcp", "bughunter.orchestrator",
             "bughunter.integrations", "bughunter.eval", "bughunter.training", "bughunter.runner",
             "bughunter.tools.http", "bughunter.tools.recon", "socket", "ssl", "http",
             "urllib.request", "httpx", "requests", "subprocess", "asyncio", "time", "datetime",
             "random", "uuid", "secrets", "anthropic", "mcp", "os", "shutil", *WEB_MODULES)
WRITE_CALLS = ("write_text", "write_bytes", "unlink", "rename", "rmdir", "touch", "symlink_to",
               "chmod", "open", "hardlink_to", "makedirs", "remove")


def test_i211_ast_no_forbidden_import_in_notebook() -> None:
    hits = [(p.name, mod) for p in NB_FILES for mod, names, _ in _imports(p)
            for full in (mod, *(f"{mod}.{n}" for n in names))
            if any(full == f or full.startswith(f"{f}.") for f in FORBIDDEN)]
    assert hits == []


def test_i211_ast_writes_are_atomic_write_text_and_one_mkdir() -> None:
    calls: dict[str, list[str]] = {}
    for path in NB_FILES:
        for node in ast.walk(ast.parse(read(path))):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else (
                    func.id if isinstance(func, ast.Name) else "")
                calls.setdefault(name, []).append(path.name)
    assert calls.get("mkdir") == ["writer.py"]
    assert calls.get("atomic_write_text") == ["writer.py"]
    assert [n for n in WRITE_CALLS if n in calls] == []


def _snapshot(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts}


def test_i211_cli_offline_no_socket_no_seam_exact_footprint(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    attempts: list[str] = []

    def refuse(name: str) -> Callable[..., Any]:
        def call(*_a: object, **_k: object) -> Any:
            attempts.append(name)
            raise AssertionError(name)
        return call

    for name in ("__init__", "connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, refuse(f"socket.{name}"))
    for name in ("create_connection", "getaddrinfo", "socketpair"):
        monkeypatch.setattr(socket, name, refuse(name))
    for name in ("make_provider", "ScopeGuard", "HttpClient"):
        monkeypatch.setattr(cli, name, refuse(name))
    guarded = {d: _snapshot(d) for d in (_REPO / "tests" / "golden", SRC / "skills")}
    before = tree(tmp_path)
    code, out, _ = cli_run(capsys, "--show-mutating")
    assert code == 0 and attempts == []
    assert out == f"hunt.md: created\nleads.json: created\n{DRAFT}: created\n{ESC_DEMO}"
    after = tree(tmp_path)
    added = set(after) - set(before)
    added_ws = {f"workspaces/{TDIR}/{name}" for name in ("hunt.md", "findings", DRAFT,
                                                          "leads.json", "escalations.jsonl",
                                                          ".ledger.lock")}
    assert added == added_ws
    assert {k: v for k, v in after.items() if k in before} == before
    assert {d: _snapshot(d) for d in guarded} == guarded


def test_i211_absent_workspace_exit_2_nothing_created(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    before = tree(tmp_path)
    code, out, err = cli_run(capsys)
    assert code == 2 and out == "" and "run bughunter recon demo.example first" in err
    assert tree(tmp_path) == before
    (tmp_path / "workspaces").mkdir()
    (tmp_path / "workspaces" / TDIR).write_text("not a directory", encoding="utf-8")
    assert cli_run(capsys)[0] == 2 and tree(tmp_path) == {
        **before, "workspaces": None, f"workspaces/{TDIR}": b"not a directory"}
