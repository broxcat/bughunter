"""BH24 (PLAN « Incrément BH24 », §BH24.1–§BH24.12, I730–I743): multi-host DEDUP as a report
VIEW. ``Finding`` gains two optional fields computed at emission by ``Memory.add_finding``
(``origin`` = ``scheme://host[:port]``, ``dedup_key`` = a host-free class key); the schema is
versioned (``bughunter/finding@2``) and a v1 ledger is DERIVED at read time, never rewritten;
``bughunter report`` and ``campaign report`` group by class through ONE shared helper
(``memory.views.group_findings``: affected hosts listed, severity = MAX); ``clone_of`` is an
annotation only.

Fake hosts only (``a.mirror.test``, ``b.mirror.test``, ``host-a.test`` …): no network, no model.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import types
from collections import Counter
from collections.abc import Iterator
from dataclasses import fields, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import bughunter.notebook.scoring as scoring
import bughunter.orchestrator.recon_pipeline as recon_pipeline
from bughunter import cli, config
from bughunter.campaign import (
    CampaignConfig,
    CampaignMeta,
    CampaignStore,
    Transition,
    WorkItem,
    write_report,
)
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory, ValidatorVerdict
from bughunter.memory.ledger import (
    DEDUP_KEY_PREFIX,
    DEDUP_KEY_VERSION,
    FINDING_SCHEMA,
    ID_PLACEHOLDER,
    FindingIdentity,
    NoEvidence,
    dedup_key_of,
    derive_identity,
    family_token,
    finding_origin,
    is_dedup_key,
    signal_type,
    solo_dedup_key,
    templated_path,
    title_param,
)
from bughunter.memory.views import (
    ASSETS_FILE,
    ASSETS_SCHEMAS,
    NO_ORIGIN,
    FindingGroup,
    MirrorNote,
    group_findings,
    load_clone_map,
    mirror_notes,
    resolve_identity,
    severity_rank,
)
from bughunter.orchestrator.autohunt import synth_point
from bughunter.orchestrator.pipeline import decide_hunt_sqli, decide_hunt_xss
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx, whitespace_token_count
from bughunter.tools.emit_finding import EmitFinding
from test_hunter_toolbelt import record_pair

REPO = Path(__file__).resolve().parent.parent
BASE = "f5463f8"
# BH25 (PLAN §BH25.9): the delivered BH24 head — I743 / I743_b are RE-BOUNDED to BASE..BH24_HEAD
BH24_HEAD = "d0bb99b"
TARGET = "host-a.test"
TS = "2023-11-14T22:13:20.000Z"
V1_KEYS = ["id", "ts", "hypothesis_id", "title", "severity", "cwe", "wstg", "repro_steps",
           "evidence", "validator", "status"]
# the 5 FROZEN reference vectors of PLAN §BH24.4.2 (literal: never derived here)
KEY_XSS_SEARCH_Q = "bh24:48348bc4f35eb429e70757ad"
KEY_IDOR_NOTES = "bh24:115d949a73316f9f761a2633"
KEY_SQLI_P_ID_BOOLEAN = "bh24:8be84eb654c2b0dd8915102f"
KEY_SQLI_R_N_SECOND_ORDER_ERROR = "bh24:3821e5a97461ef1aa6d60971"
KEY_SOLO_FD_1 = "bh24:2dac458bdeef95b20811df72"


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a BH24 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# === shared builders ==========================================================================

def _endpoint(n: int | str, url: str, path: str | None = None) -> Endpoint:
    split = urlsplit(url)
    return Endpoint(id=f"ep_{n}", ts=TS, method="GET", url=url, host=split.hostname or "",
                    path=path if path is not None else (split.path or "/"))


def _finding(fid: str, hyp_id: str, title: str, severity: str = "LOW", *,
             cwe: list[str] | None = None, status: str = "draft",
             repro: list[str] | None = None, diff: str = "",
             validator: ValidatorVerdict | None = None,
             origin: str | None = None, dedup_key: str | None = None) -> Finding:
    return Finding(id=fid, ts=TS, hypothesis_id=hyp_id, title=title, severity=severity,
                   cwe=list(cwe if cwe is not None else ["CWE-79"]), wstg=[],
                   repro_steps=list(repro or []),
                   evidence=Evidence(f"raw/req_{fid}", f"raw/resp_{fid}", diff=diff,
                                     captured=True),
                   validator=validator, status=status, origin=origin, dedup_key=dedup_key)


Row = tuple[str, str | None, str, str, str]  # (finding id, url or None, family, title, severity)


class Scene:
    """In-memory ledgers: one endpoint + one hypothesis per finding (none when url is None)."""

    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.hyps: dict[str, Hypothesis] = {}
        self.eps: dict[str, Endpoint] = {}

    def add(self, fid: str, url: str | None, family: str, title: str, severity: str = "LOW",
            **kw: Any) -> Finding:
        hyp_id = f"hy_{fid}"
        if url is not None:
            ep = _endpoint(fid, url)
            self.eps[ep.id] = ep
            self.hyps[hyp_id] = Hypothesis(id=hyp_id, ts=TS, endpoint_id=ep.id, family=family)
        f = _finding(fid, hyp_id, title, severity, **kw)
        self.findings.append(f)
        return f

    def groups(self, findings: list[Finding] | None = None, **kw: Any) -> list[FindingGroup]:
        return group_findings(self.findings if findings is None else findings, self.hyps,
                              self.eps, **kw)


def _view(groups: list[FindingGroup]) -> list[tuple[str, str, tuple[str, ...], list[str]]]:
    return [(g.dedup_key, g.severity, g.origins, [m.finding.id for m in g.members])
            for g in groups]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "<absent>"


def _ledger_shas(ws: Path) -> dict[str, str]:
    return {n: _sha(ws / n) for n in ("findings.jsonl", "hypotheses.jsonl", "endpoints.jsonl")}


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    """The EXACT on-disk shape of ``durable.append_jsonl`` (sort_keys, ensure_ascii=False)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(
        (json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        for r in records))


def _report_lines(capsys: pytest.CaptureFixture[str], target: str = TARGET) -> list[str]:
    capsys.readouterr()
    assert cli.main(["report", target]) == 0
    return capsys.readouterr().out.splitlines()


# === git helpers (I737 / I739 / I740 base modules, I742, I743) ================================

def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _base_available() -> bool:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    return probe is not None and probe.returncode == 0


def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _base_module(monkeypatch: pytest.MonkeyPatch, rel: str, package: str,
                 tag: str) -> types.ModuleType | None:
    """``rel`` of f5463f8 executed in a THROWAWAY module (the I705 pattern; ``None`` w/o git)."""
    if not _base_available():
        return None
    name = f"{package}._bh24_base_{tag}"
    module = types.ModuleType(name)
    module.__package__ = package
    module.__file__ = str(REPO / rel)
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(rel), name, "exec"), module.__dict__)
    return module


# === I730 schema v2 ===========================================================================

def test_i730_finding_schema_v2_fields_and_record_shape() -> None:
    names = [f.name for f in fields(Finding)]
    assert names == [*V1_KEYS, "origin", "dedup_key"]
    defaults = {f.name: f.default for f in fields(Finding)}
    assert defaults["origin"] is None and defaults["dedup_key"] is None
    assert FINDING_SCHEMA == "bughunter/finding@2"
    plain = _finding("fd_1", "hy_1", "x")
    assert list(plain.to_record()) == V1_KEYS  # byte-level v1 shape, no "schema"
    keyed = replace(plain, origin="https://a.mirror.test", dedup_key=KEY_XSS_SEARCH_Q)
    rec = keyed.to_record()
    assert list(rec) == [*V1_KEYS, "schema", "origin", "dedup_key"]
    assert (rec["schema"], rec["origin"], rec["dedup_key"]) == (
        "bughunter/finding@2", "https://a.mirror.test", KEY_XSS_SEARCH_Q)
    # a key without an origin: the 3 keys are still written together, origin serialised null
    solo = replace(plain, dedup_key=KEY_SOLO_FD_1).to_record()
    assert solo["schema"] == FINDING_SCHEMA and solo["origin"] is None
    assert '"origin": null' in json.dumps(solo, sort_keys=True)
    only_origin = replace(plain, origin="https://a.mirror.test").to_record()
    assert only_origin["schema"] == FINDING_SCHEMA and only_origin["dedup_key"] is None
    # from_record: a v1 record => None fields; an unknown schema is tolerated; wrong types => None
    v1 = plain.to_record()
    assert Finding.from_record(v1) == plain
    assert Finding.from_record(v1).origin is None and Finding.from_record(v1).dedup_key is None
    assert Finding.from_record({**rec, "schema": "bughunter/finding@3"}) == keyed
    for bad in (7, ["x"], "", None, {"a": 1}, True):
        got = Finding.from_record({**v1, "origin": bad, "dedup_key": bad})
        assert got.origin is None and got.dedup_key is None, bad
    for f in (plain, keyed, replace(plain, dedup_key=KEY_SOLO_FD_1),
              replace(plain, origin="https://a.mirror.test")):
        assert Finding.from_record(f.to_record()) == f
    # on disk (sort_keys=True): the v1 line + 3 keys at their alphabetical place
    line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
    assert list(json.loads(line)) == sorted([*V1_KEYS, "schema", "origin", "dedup_key"])


# === I731 origin ==============================================================================

@pytest.mark.parametrize(("url", "origin"), [
    ("https://A.Example.test:443/x?q=1", "https://a.example.test"),
    ("http://h.test:80/", "http://h.test"),
    ("https://h.test:8443/p", "https://h.test:8443"),
    ("http://[2001:db8::1]:8080/z", "http://[2001:db8::1]:8080"),
    ("http://host-b.test:99999/", None),
    ("ftp://h/", None),
    ("https:///x", None),
    (None, None),
])
def test_i731_finding_origin_serialisation(url: object, origin: str | None) -> None:
    assert finding_origin(url) == origin


def test_i731_b_origin_edge_cases_are_total() -> None:
    assert finding_origin("HTTPS://H.TEST:443") == "https://h.test"  # scheme lower-cased too
    assert finding_origin("http://h.test:443/") == "http://h.test:443"  # not http's default
    assert finding_origin("https://h.test:80/") == "https://h.test:80"
    assert finding_origin("http://[::1") is None  # urlsplit ValueError
    assert finding_origin(b"http://h.test/") is None
    assert finding_origin(42) is None
    assert finding_origin("") is None
    assert finding_origin("//h.test/x") is None  # no scheme


# === I732 templated path ======================================================================

@pytest.mark.parametrize(("raw", "templated"), [
    ("/Users/42/Orders/7/", "/users/{id}/orders/{id}"),
    ("/api/notes/{id}", "/api/notes/{id}"),
    ("/api//v1/item/550e8400-e29b-41d4-a716-446655440000", "/api/v1/item/{id}"),
    ("/x/5f3e9a1b2c4d5e6f7a8b9c0d", "/x/{id}"),
    ("/cafebabe/deadbeef1", "/cafebabe/{id}"),
    ("/a;jsessionid=ABC/b", "/a/b"),
    ("", "/"),
    ("/search?q=1#f", "/search"),
])
def test_i732_templated_path_vectors(raw: str, templated: str) -> None:
    assert templated_path(raw) == templated


def test_i732_b_templated_path_edges() -> None:
    assert ID_PLACEHOLDER == "{id}"
    assert templated_path("/deadbeef") == "/deadbeef"  # hex WITHOUT a digit kept
    assert templated_path("/cafebabe") == "/cafebabe"
    assert templated_path("/abc1234") == "/abc1234"  # 7 hex: kept
    assert templated_path("/abc12345") == "/{id}"  # 8 hex with a digit
    assert templated_path("/a%2Fb/%41") == "/a%2fb/%41"  # percent-encoding NOT decoded
    assert templated_path("/users/{noteId}") == "/users/{id}"  # any template => one placeholder
    assert templated_path("/v1/x") == "/v1/x"  # mixed alnum, not hex-only
    assert templated_path("/x/\u0661\u0662") == "/x/\u0661\u0662"  # non-ASCII digits kept
    assert templated_path("/") == "/" and templated_path("//") == "/"
    assert templated_path("/a#frag/1") == "/a"
    assert templated_path(None) == "/" and templated_path(7) == "/"


# === I733 param / signal / family =============================================================

def test_i733_param_signal_family_extraction() -> None:
    assert title_param("Reflected XSS on /search [q]") == "q"
    assert title_param("SQL injection on /p [id] ") == "id"
    assert title_param("CSRF on /a[b]") == ""
    assert title_param("X [ ]") == ""
    assert title_param("IDOR on /api/notes/{id}") == ""
    assert title_param("SSTI on /x [UserName]") == "UserName"  # case PRESERVED
    assert title_param("x [" + "a" * 257 + "]") == ""
    sqli = ["Send GET https://h/p with 'id' set to a benign probe (variant 'v', boolean signal)."]
    assert signal_type("SQL injection on /p [id]", sqli, "") == "boolean"
    assert signal_type("Second-order SQL injection on /r [n]",
                       ["write then read (variant 'v', error signal)."], "") == (
        "second_order:error")
    assert signal_type("x", [], "marker_raw_reflection: marker present raw") == (
        "marker_raw_reflection")
    assert signal_type("x", ["timing signal"], "  boolean_differential: a vs b") == (
        "boolean_differential")  # the diff prefix wins over the step rule
    assert signal_type("x", ["(timing signal)"], "timing_differential:x") == "timing_differential"
    assert signal_type("x", [], "") == ""
    assert signal_type("x", ["no signal here", "boolean signal"], "") == ""  # first step only
    assert signal_type("x", ["a booleansignal"], "") == ""
    assert signal_type("  second-ORDER sqli", [], "") == "second_order:"
    assert signal_type("Second-orderX", ["error signal"], "") == "error"
    for bad in (None, 7, ["x"]):
        assert title_param(bad) == ""
        assert signal_type(bad, bad, bad) == ""
        assert family_token(bad, []) == "" and family_token("", bad if bad != ["x"] else []) == ""
        assert templated_path(bad) == "/"
    assert signal_type("x", "error signal", "") == ""  # a non-list repro is ignored
    assert signal_type("x", [None, "error signal"], "") == ""
    assert family_token("Open-Redirect ", []) == "open_redirect"
    assert family_token("open_redirect", ["CWE-601"]) == "open_redirect"
    assert family_token("", ["cwe-79 ", "CWE-80"]) == "cwe:CWE-79+CWE-80"
    assert family_token("  ", ["CWE-80", "cwe-79", "CWE-79", " ", 3]) == "cwe:CWE-79+CWE-80"
    assert family_token("", []) == "" and family_token(None, None) == ""
    assert family_token(7, ["x"]) == "cwe:X"  # a non-str family falls back to the CWEs


# === I734 key: reference vectors + CROSS-PROCESS determinism ==================================

_CHILD = """
import json, sys
from pathlib import Path
from bughunter.memory.ledger import Memory, derive_identity
m = Memory(Path(sys.argv[1]))
hyps = {h.id: h for h in m.hypotheses()}
eps = {e.id: e for e in m.endpoints()}
out = {}
for f in m.findings():
    h = hyps.get(f.hypothesis_id)
    e = eps.get(h.endpoint_id) if h is not None else None
    i = derive_identity(f, h, e)
    out[f.id] = [i.origin, i.dedup_key]
print(json.dumps(out, sort_keys=True))
"""


def _v1_scene(ws: Path) -> None:
    """Raw v1 ledgers: xss [q] on a.mirror, sqli boolean [id] on b.mirror, an orphan fd_1."""
    eps = [_endpoint("x", "https://a.mirror.test/search?q=1"),
           _endpoint("s", "https://b.mirror.test:8443/p")]
    hyps = [Hypothesis(id="hy_x", ts=TS, endpoint_id="ep_x", family="xss"),
            Hypothesis(id="hy_s", ts=TS, endpoint_id="ep_s", family="sqli")]
    findings = [
        _finding("fd_x", "hy_x", "Reflected XSS on /search [q]", "MEDIUM"),
        _finding("fd_s", "hy_s", "SQL injection on /p [id]", "HIGH", cwe=["CWE-89"],
                 repro=["Send GET https://b.mirror.test:8443/p with 'id' set to a benign probe "
                        "(variant 'v1', boolean signal)."]),
        _finding("fd_1", "hy_missing", "orphan", "LOW"),
    ]
    _write_jsonl(ws / "endpoints.jsonl", [e.to_record() for e in eps])
    _write_jsonl(ws / "hypotheses.jsonl", [h.to_record() for h in hyps])
    _write_jsonl(ws / "findings.jsonl", [f.to_record() for f in findings])


def test_i734_dedup_key_reference_vectors_and_cross_process_determinism(tmp_path: Path) -> None:
    assert (DEDUP_KEY_PREFIX, DEDUP_KEY_VERSION) == ("bh24:", 1)
    assert dedup_key_of("xss", "/search", "q", "") == KEY_XSS_SEARCH_Q
    assert dedup_key_of("idor", "/api/notes/{id}", "", "") == KEY_IDOR_NOTES
    assert dedup_key_of("sqli", "/p", "id", "boolean") == KEY_SQLI_P_ID_BOOLEAN
    assert dedup_key_of("sqli", "/r", "n", "second_order:error") == (
        KEY_SQLI_R_N_SECOND_ORDER_ERROR)
    assert solo_dedup_key("fd_1") == KEY_SOLO_FD_1
    # the canonical payload, recomputed independently (separators / ensure_ascii / [:24])
    payload = json.dumps(["bh24", 1, "key", "xss", "/search", "q", ""], ensure_ascii=True,
                         separators=(",", ":"))
    assert payload == '["bh24",1,"key","xss","/search","q",""]'
    assert "bh24:" + hashlib.sha256(payload.encode("ascii")).hexdigest()[:24] == KEY_XSS_SEARCH_Q
    # unambiguous components: a separator inside a component never collides
    assert dedup_key_of("a,b", "/", "", "") != dedup_key_of("a", ",b/", "", "")
    assert dedup_key_of("xss", "/search", "q", "") != dedup_key_of("xss", "/search", "Q", "")
    assert solo_dedup_key("fd_1") != dedup_key_of("solo", "fd_1", "", "")
    assert solo_dedup_key(1) == solo_dedup_key("1")
    # is_dedup_key: the exact format only
    assert is_dedup_key(KEY_XSS_SEARCH_Q) and is_dedup_key("bh24:" + "0" * 24)
    for bad in ("bh24:" + "0" * 23, "bh24:" + "0" * 25, "bh24:" + "A" * 24,
                "bh25:" + "0" * 24, "BH24:" + "0" * 24, KEY_XSS_SEARCH_Q + "\n",
                " " + KEY_XSS_SEARCH_Q, "bh24:" + "g" * 24, "", None, 7, [KEY_XSS_SEARCH_Q]):
        assert not is_dedup_key(bad), bad
    # same input twice => same key; across processes with different hash seeds => same keys
    ws = tmp_path / "scene"
    _v1_scene(ws)
    memory = Memory(ws)
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}
    local: dict[str, list[str | None]] = {}
    for f in memory.findings():
        h = hyps.get(f.hypothesis_id)
        e = eps.get(h.endpoint_id) if h is not None else None
        first, second = derive_identity(f, h, e), derive_identity(f, h, e)
        assert first == second
        local[f.id] = [first.origin, first.dedup_key]
    assert local == {
        "fd_x": ["https://a.mirror.test", KEY_XSS_SEARCH_Q],
        "fd_s": ["https://b.mirror.test:8443", KEY_SQLI_P_ID_BOOLEAN],
        "fd_1": [None, KEY_SOLO_FD_1],
    }
    for seed in ("0", "4242"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run([sys.executable, "-c", _CHILD, str(ws)], capture_output=True,
                             timeout=120, check=False, env=env)
        assert out.returncode == 0, out.stderr.decode("utf-8", "replace")
        assert json.loads(out.stdout) == local, seed


# === I735 emission populated, emitted == recomputed ===========================================

def _recomputed(memory: Memory, f: Finding) -> FindingIdentity:
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}
    h = hyps.get(f.hypothesis_id)
    return derive_identity(f, h, eps.get(h.endpoint_id) if h is not None else None)


def _disk(memory: Memory) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in memory.findings_path.read_text("utf-8").splitlines()]


class _ReadSpy:
    def __init__(self, memory: Memory, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[str] = []
        real = memory._read

        def spy(path: Path) -> list[dict[str, Any]]:
            self.calls.append(path.name)
            return real(path)

        monkeypatch.setattr(memory, "_read", spy)


def test_i735_emission_populates_and_emitted_equals_recomputed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (a) the facade populates a NEW finding (hypothesis + endpoint written before it)
    memory = Memory(tmp_path / "a")
    memory.add_endpoint(_endpoint(1, "https://A.Mirror.test:443/Search/42?q=1"))
    memory.add_hypothesis(Hypothesis(id="hy_1", ts="", endpoint_id="ep_1", family="XSS"))
    saved = memory.add_finding(_finding("fd_a", "hy_1", "Reflected XSS on /Search/42 [q]"))
    expected = dedup_key_of("xss", "/search/{id}", "q", "")
    assert (saved.origin, saved.dedup_key) == ("https://a.mirror.test", expected)
    (rec,) = _disk(memory)
    assert (rec["schema"], rec["origin"], rec["dedup_key"]) == (
        FINDING_SCHEMA, "https://a.mirror.test", expected)
    (loaded,) = memory.findings()
    assert loaded == saved
    assert _recomputed(memory, loaded) == FindingIdentity("https://a.mirror.test", expected)
    # (b) the REAL emission paths: two deterministic verticals and the model-path emit_finding
    vert = Memory(tmp_path / "b")
    ep = vert.add_endpoint(Endpoint(id=vert.new_id("ep"), ts="", method="GET",
                                    url="https://host-a.test/p", host="host-a.test", path="/p",
                                    params=[{"name": "q", "in": "query"}]))
    facts: dict[str, Any] = {"captured": True, "request_ref": "/tmp/req",
                             "response_ref": "/tmp/resp", "diff": "benign-diff"}
    out_x = decide_hunt_xss(vert, "unit/model", ep, synth_point("xss", path="/p", param="q"),
                            {**facts, "reflected_unescaped": True, "variant_used": "raw"})
    out_s = decide_hunt_sqli(vert, "unit/model", ep, synth_point("sqli", path="/p", param="q"),
                             {**facts, "confirmed": True, "signal_type": "error",
                              "variant_used": "v1", "engine": "mysql", "second_order": False})
    assert out_x.finding is not None and out_s.finding is not None
    for f in vert.findings():
        assert f.dedup_key is not None and f.origin == "https://host-a.test"
        assert _recomputed(vert, f) == FindingIdentity(f.origin, f.dedup_key)
    assert out_x.finding.dedup_key == dedup_key_of("xss", "/p", "q", "")
    assert out_s.finding.dedup_key == dedup_key_of("sqli", "/p", "q", "error")
    assert all(r["schema"] == FINDING_SCHEMA for r in _disk(vert))
    ws = tmp_path / "c"
    emit_mem = Memory(ws)
    ctx = RunCtx(target="https://host-a.test", raw_dir=ws / "raw", tool_output_max_tokens=10**9,
                 count_tokens=whitespace_token_count)
    ctx.raw_dir.mkdir(parents=True)
    marker = 'zqx"zqx<zqx>'
    head = b"HTTP 200 OK\r\ncontent-type: text/html\r\n\r\n"
    (ctx.raw_dir / "resp.http").write_bytes(head + f"<a title={marker}>x</a>".encode())
    (ctx.raw_dir / "base.http").write_bytes(head + b"clean")
    guard = ScopeGuard([detect_scope_asset("host-a.test")],
                       ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000))
    record_pair(ctx, "https://host-a.test:443/page", "raw/resp.http", "raw/base.http")
    res = EmitFinding(emit_mem).run({
        "title": "Reflected marker survives raw in attribute context",
        "url": "https://host-a.test:443/page", "family": "xss", "severity": "MEDIUM",
        "wstg": ["WSTG-INPV-01"], "cwe": ["CWE-79"], "repro_steps": ["fetch with the marker"],
        "signal": {"kind": "marker_raw_reflection", "marker": marker,
                   "response_ref": str(ctx.raw_dir / "resp.http"),
                   "baseline_ref": str(ctx.raw_dir / "base.http")}}, guard, ctx)
    assert res.facts["accepted"] is True
    (emitted,) = emit_mem.findings()
    assert emitted.origin == "https://host-a.test"
    assert emitted.dedup_key == dedup_key_of("xss", "/page", "", "marker_raw_reflection")
    assert _recomputed(emit_mem, emitted) == FindingIdentity(emitted.origin, emitted.dedup_key)
    # (c) a validation re-add of a v2 finding keeps both fields and reads NO ledger
    spy = _ReadSpy(memory, monkeypatch)
    verdict = ValidatorVerdict(verdict="CONFIRMED", independent=True, model_id="v",
                               evidence_ref="raw/v")
    again = memory.add_finding(replace(loaded, validator=verdict, status="validated"))
    assert spy.calls == []
    assert (again.origin, again.dedup_key) == (saved.origin, saved.dedup_key)
    assert _disk(memory)[-1]["dedup_key"] == expected
    # (d) NoEvidence is raised BEFORE any read
    for ev in (Evidence("r", "s", captured=False), Evidence("", "s", captured=True),
               Evidence("r", "", captured=True)):
        with pytest.raises(NoEvidence):
            memory.add_finding(replace(_finding("fd_n", "hy_1", "x"), evidence=ev))
    assert spy.calls == []
    # (e) a key carried explicitly is kept as is (never recomputed), origin too
    carried = memory.add_finding(_finding("fd_e", "hy_1", "Reflected XSS on /x [z]",
                                          dedup_key="bh24:" + "0" * 24))
    assert spy.calls == []
    assert (carried.origin, carried.dedup_key) == (None, "bh24:" + "0" * 24)
    assert _disk(memory)[-1]["dedup_key"] == "bh24:" + "0" * 24
    # a NEW finding does read the two ledgers (hypotheses, then endpoints)
    memory.add_finding(_finding("fd_f", "hy_1", "Reflected XSS on /x [z]"))
    # BH25 (PLAN §BH25.9): the BH25 idempotence lookup (findings) FOLLOWS the derivation
    assert spy.calls == ["hypotheses.jsonl", "endpoints.jsonl", "findings.jsonl"]


# === I736 emission fail-soft + solo ===========================================================

def test_i736_emission_is_fail_soft_and_solo_without_endpoint(tmp_path: Path) -> None:
    cases: dict[str, Memory] = {}
    # hypothesis absent
    cases["no-hyp"] = Memory(tmp_path / "no-hyp")
    cases["no-hyp"].add_endpoint(_endpoint(1, "https://a.mirror.test/x"))
    # endpoint absent
    cases["no-ep"] = Memory(tmp_path / "no-ep")
    cases["no-ep"].add_hypothesis(Hypothesis(id="hy_1", ts="", endpoint_id="ep_1", family="xss"))
    # a corrupt MIDDLE line in hypotheses.jsonl (read_jsonl raises ValueError)
    cases["corrupt"] = Memory(tmp_path / "corrupt")
    cases["corrupt"].add_endpoint(_endpoint(1, "https://a.mirror.test/x"))
    good = json.dumps(Hypothesis(id="hy_1", ts=TS, endpoint_id="ep_1", family="xss").to_record())
    cases["corrupt"].hypotheses_path.write_text(good + "\n{not json\n" + good + "\n", "utf-8")
    # an endpoint record without "url" (from_record KeyError)
    cases["no-url"] = Memory(tmp_path / "no-url")
    cases["no-url"].add_hypothesis(Hypothesis(id="hy_1", ts="", endpoint_id="ep_1",
                                              family="xss"))
    rec = _endpoint(1, "https://a.mirror.test/x").to_record()
    del rec["url"]
    _write_jsonl(cases["no-url"].endpoints_path, [rec])
    # a non-object hypothesis line, and a hypothesis pointing at a mismatched endpoint id
    cases["mismatch"] = Memory(tmp_path / "mismatch")
    cases["mismatch"].add_endpoint(_endpoint(2, "https://a.mirror.test/x"))
    cases["mismatch"].add_hypothesis(Hypothesis(id="hy_1", ts="", endpoint_id="ep_1",
                                                family="xss"))
    for name, memory in cases.items():
        saved = memory.add_finding(_finding("fd_1", "hy_1", "Reflected XSS on /x [q]"))
        assert saved.origin is None, name
        assert saved.dedup_key == solo_dedup_key("fd_1") == KEY_SOLO_FD_1, name
        (rec_disk,) = _disk(memory)
        assert rec_disk["dedup_key"] == KEY_SOLO_FD_1 and rec_disk["origin"] is None, name
        assert rec_disk["schema"] == FINDING_SCHEMA, name
    # two solo findings never merge, even with an identical class signature
    memory = cases["no-ep"]
    memory.add_finding(_finding("fd_2", "hy_1", "Reflected XSS on /x [q]"))
    groups = group_findings(memory.findings(), {}, {})
    assert len(groups) == 2 and all(len(g.members) == 1 for g in groups)
    # derive_identity itself is total on hostile endpoint values
    hyp = Hypothesis(id="hy_1", ts=TS, endpoint_id="ep_1", family="xss")
    odd = replace(_endpoint(1, "https://a.mirror.test/x"), url="http://[::1", path="/Y/7")
    ident = derive_identity(_finding("fd_1", "hy_1", "t [q]"), hyp, odd)
    assert ident == FindingIdentity(None, dedup_key_of("xss", "/y/{id}", "q", ""))
    # a hypothesis whose endpoint_id is not the endpoint given => solo (never a merge)
    other = _endpoint(2, "https://a.mirror.test/x")
    assert derive_identity(_finding("fd_1", "hy_1", "t [q]"), hyp, other) == FindingIdentity(
        None, KEY_SOLO_FD_1)
    assert derive_identity(_finding("fd_1", "hy_1", "t [q]"), None, other).origin is None


# === I737 BACKWARD COMPATIBILITY: a legacy (v1) ledger ========================================

META = CampaignMeta(id="cp_bh24", target=TARGET, created_ts=TS, config=CampaignConfig(),
                    state="running")


def _v1_record(n: int, sev: str) -> dict[str, Any]:
    """A raw v1 line in the exact golden shape of f5463f8 (routing_single_card.json)."""
    return {
        "cwe": ["CWE-639"],
        "evidence": {"captured": True,
                     "diff": "attacker@own=200 attacker@victim=200 victim@own=200; "
                             "attacker_got_victim_data=True",
                     "request_ref": f"raw/idor_probe/req-{n}.txt",
                     "response_ref": f"raw/idor_probe/res-{n}.http"},
        "hypothesis_id": f"hy_{n}", "id": f"fd_{n}",
        "repro_steps": ["Authenticate as two users (alice, bob).",
                        f"As alice, GET https://shop-{n}.test/api/notes/1{n} (bob's object).",
                        "Observe HTTP 200: the response equals bob's own view of the object "
                        "(cross-user read)."],
        "severity": sev, "status": "validated", "title": "IDOR on /api/notes/{id}", "ts": TS,
        "validator": {"evidence_ref": f"raw/idor_probe/val-{n}.http", "independent": True,
                      "model_id": "validator-card", "verdict": "CONFIRMED"},
        "wstg": ["WSTG-ATHZ-04"],
    }


def _legacy_workspace(ws: Path, hosts: dict[int, str], sevs: dict[int, str]) -> list[
        dict[str, Any]]:
    eps = [_endpoint(n, f"https://{h}/api/notes/1{n}") for n, h in hosts.items()]
    hyps = [Hypothesis(id=f"hy_{n}", ts=TS, endpoint_id=f"ep_{n}", family="idor",
                       state="confirmed", agent="hunter", model_id="hunter-card") for n in hosts]
    records = [_v1_record(n, sevs[n]) for n in hosts]
    _write_jsonl(ws / "endpoints.jsonl", [e.to_record() for e in eps])
    _write_jsonl(ws / "hypotheses.jsonl", [h.to_record() for h in hyps])
    _write_jsonl(ws / "findings.jsonl", records)
    return records


def _item(store: CampaignStore, n: int, finding_id: str) -> WorkItem:
    return store.put(WorkItem(
        id=f"wi_{n}", ts="", campaign_id=META.id, kind="endpoint",
        key=f"idor:GET:/api/notes/{n}:id", ref_id=f"ep_{n}", family="idor",
        status="confirmed", finding_id=finding_id, approved_by="import", source="import",
        last=Transition(src=None, dst="confirmed", event="IMPORTED", reason="IMPORTED",
                        actor="engine", step=0),
    ), create=True)


LEGACY_REPORT = [
    "[HIGH] IDOR on /api/notes/{id} (CWE-639) hosts=2: https://a.mirror.test, "
    "https://b.mirror.test",
    "  - https://a.mirror.test fd_1 [MEDIUM] status=validated validator=CONFIRMED "
    "evidence=raw/idor_probe/res-1.http",
    "  - https://b.mirror.test fd_2 [HIGH] status=validated validator=CONFIRMED "
    "evidence=raw/idor_probe/res-2.http",
]


def test_i737_legacy_ledger_loads_renders_and_is_never_rewritten(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    ws = config.target_dir(TARGET)
    records = _legacy_workspace(ws, {1: "a.mirror.test", 2: "b.mirror.test"},
                                {1: "MEDIUM", 2: "HIGH"})
    before = _ledger_shas(ws)
    raw_before = (ws / "findings.jsonl").read_bytes()
    memory = Memory(ws)
    loaded = memory.findings()
    assert [f.to_record() for f in loaded] == records  # 11 keys, values identical
    assert all(list(f.to_record()) == V1_KEYS for f in loaded)
    assert all(f.origin is None and f.dedup_key is None for f in loaded)
    # `bughunter report`: derived at read time => ONE class block, two origins, max severity
    assert _report_lines(capsys) == LEGACY_REPORT
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}
    assert {resolve_identity(f, hyps, eps).dedup_key for f in loaded} == {KEY_IDOR_NOTES}
    assert _ledger_shas(ws) == before
    # campaign report: same grouping, entries per item intact
    store = CampaignStore(ws)
    with store.lock():
        _item(store, 1, "fd_1")
        _item(store, 2, "fd_2")
        _md, js = write_report(memory, store, META, ["wi_1", "wi_2"],
                               out_dir=ws / "reports", seq=1)
    doc = json.loads(js.read_text("utf-8"))
    assert [e["finding_id"] for e in doc["findings"]] == ["fd_2", "fd_1"]
    assert [(g["dedup_key"], g["severity"], g["origins"]) for g in doc["groups"]] == [
        (KEY_IDOR_NOTES, "HIGH", ["https://a.mirror.test", "https://b.mirror.test"])]
    assert _ledger_shas(ws) == before
    # the notebook (offline) reads the same ledgers without rewriting them
    capsys.readouterr()
    assert cli.main(["notebook", TARGET]) == 0
    assert (ws / "hunt.md").is_file()  # the notebook really ran over the v1 ledgers
    capsys.readouterr()
    assert _ledger_shas(ws) == before
    assert (ws / "findings.jsonl").read_bytes() == raw_before
    # a MIXED ledger: 1 v1 record + 1 v2 record of the same class on 2 hosts => ONE group
    mixed = tmp_path / "mixed"
    _legacy_workspace(mixed, {1: "a.mirror.test", 2: "b.mirror.test"}, {1: "LOW", 2: "LOW"})
    v2 = {**_v1_record(2, "LOW"), "schema": FINDING_SCHEMA, "origin": "https://b.mirror.test",
          "dedup_key": KEY_IDOR_NOTES}
    _write_jsonl(mixed / "findings.jsonl", [_v1_record(1, "LOW"), v2])
    mm = Memory(mixed)
    groups = group_findings(mm.findings(), {h.id: h for h in mm.hypotheses()},
                            {e.id: e for e in mm.endpoints()})
    assert _view(groups) == [(KEY_IDOR_NOTES, "LOW",
                              ("https://a.mirror.test", "https://b.mirror.test"),
                              ["fd_1", "fd_2"])]
    # FORWARD compatibility: the f5463f8 reader loads a v2 record without error
    base = _base_module(monkeypatch, "src/bughunter/memory/ledger.py", "bughunter.memory",
                        "ledger")
    if base is None:
        pytest.skip("git history unavailable: f5463f8 is absent (forward-compat leg)")
    old = base.Finding.from_record(v2)
    assert old.id == "fd_2" and old.to_record() == _v1_record(2, "LOW")


# === I738 grouping + MAX severity =============================================================

def _mirrors_scene() -> Scene:
    s = Scene()
    s.add("f_1", "https://a.mirror.test/search?q=1", "xss", "Reflected XSS on /search [q]", "LOW")
    s.add("f_2", "https://b.mirror.test:8443/search", "xss", "Reflected XSS on /search [q]",
          "HIGH")
    return s


def test_i738_grouping_merges_mirrors_with_max_severity_and_separates_distinct_classes() -> None:
    s = _mirrors_scene()
    for order in (s.findings, list(reversed(s.findings))):
        (g,) = s.groups(order)
        assert g.dedup_key == KEY_XSS_SEARCH_Q
        assert g.origins == ("https://a.mirror.test", "https://b.mirror.test:8443")
        assert g.severity == "HIGH" and g.representative.id == "f_2"
        assert [(m.origin, m.finding.id) for m in g.members] == [
            ("https://a.mirror.test", "f_1"), ("https://b.mirror.test:8443", "f_2")]
        assert g.mirrors == ()
    # /users/1 vs /users/2 => one class
    s = Scene()
    s.add("f_1", "https://a.mirror.test/users/1", "idor", "IDOR on /users/1", "MEDIUM")
    s.add("f_2", "https://b.mirror.test/users/2", "idor", "IDOR on /users/2", "LOW")
    assert len(s.groups()) == 1 and s.groups()[0].severity == "MEDIUM"
    # a different param / family / signal => separate classes
    pairs: list[tuple[tuple[str, str, str, list[str]], tuple[str, str, str, list[str]]]] = [
        (("xss", "Reflected XSS on /search [q]", "/search", []),
         ("xss", "Reflected XSS on /search [s]", "/search", [])),
        (("xss", "Bug on /search [q]", "/search", []),
         ("sqli", "Bug on /search [q]", "/search", [])),
        (("sqli", "SQL injection on /p [id]", "/p", ["x (variant 'v', boolean signal)."]),
         ("sqli", "SQL injection on /p [id]", "/p", ["x (variant 'v', error signal)."])),
        (("sqli", "SQL injection on /r [n]", "/r", ["x (variant 'v', error signal)."]),
         ("sqli", "Second-order SQL injection on /r [n]", "/r",
          ["x (variant 'v', error signal)."])),
        (("xss", "XSS on /Search [q]", "/Search;x=1", []),
         ("xss", "XSS on /search2 [q]", "/search2", [])),
    ]
    for (fam1, t1, p1, r1), (fam2, t2, p2, r2) in pairs:
        s = Scene()
        s.add("f_1", f"https://a.mirror.test{p1}", fam1, t1, repro=r1)
        s.add("f_2", f"https://b.mirror.test{p2}", fam2, t2, repro=r2)
        assert len(s.groups()) == 2, (t1, t2)
    # path normalisation merges case, trailing slash, matrix params, numeric ids
    s = Scene()
    s.add("f_1", "https://a.mirror.test/Search/", "xss", "XSS [q]")
    s.add("f_2", "https://b.mirror.test/search;jsessionid=Z", "xss", "XSS [q]")
    s.add("f_3", "http://c.mirror.test/search?q=2", "Xss", "XSS [q]")
    (g,) = s.groups()
    assert g.origins == ("http://c.mirror.test", "https://a.mirror.test", "https://b.mirror.test")
    # a RETRACTED finding forms its own group: no severity / host inflation of the live class
    s = Scene()
    s.add("f_1", "https://a.mirror.test/search", "xss", "XSS [q]", "LOW")
    s.add("f_2", "https://b.mirror.test/search", "xss", "XSS [q]", "CRITICAL", status="retracted")
    groups = s.groups()
    assert [(g.severity, g.origins, g.representative.status) for g in groups] == [
        ("CRITICAL", ("https://b.mirror.test",), "retracted"),
        ("LOW", ("https://a.mirror.test",), "draft")]
    assert groups[0].dedup_key == groups[1].dedup_key
    # an unknown severity is the LOWEST; all unknown => the raw string of the representative
    s = Scene()
    s.add("f_1", "https://a.mirror.test/search", "xss", "XSS [q]", "Weird")
    s.add("f_2", "https://b.mirror.test/search", "xss", "XSS [q]", "LOW")
    assert s.groups()[0].severity == "LOW" and s.groups()[0].representative.id == "f_2"
    s = Scene()
    s.add("f_2", "https://a.mirror.test/search", "xss", "XSS [q]", "odd")
    s.add("f_1", "https://b.mirror.test/search", "xss", "XSS [q]", "Weird")
    assert s.groups()[0].severity == "Weird"
    assert [severity_rank(x) for x in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "low",
                                       None, ["HIGH"])] == [0, 1, 2, 3, 4, 9, 9, 9]
    # the same origin twice => one origin, two members (each still listed)
    s = Scene()
    s.add("f_1", "https://a.mirror.test/search", "xss", "XSS [q]")
    s.add("f_2", "https://a.mirror.test:443/search?q=9", "xss", "XSS [q]", "INFO")
    (g,) = s.groups()
    assert g.origins == ("https://a.mirror.test",) and len(g.members) == 2
    assert [m.finding.id for m in g.members] == ["f_1", "f_2"]  # (origin, rank, id)


def test_i738_b_group_order_member_order_and_permutation_invariance() -> None:
    s = Scene()
    s.add("f_9", "https://a.mirror.test/m", "xss", "XSS [m]", "MEDIUM")
    s.add("f_5", "https://a.mirror.test/h", "xss", "XSS [h]", "HIGH")
    s.add("f_3", "https://a.mirror.test/n", "xss", "XSS [n]", "MEDIUM")
    s.add("f_4", "https://b.mirror.test/n", "xss", "XSS [n]", "LOW")
    s.add("f_7", "https://c.mirror.test/n", "xss", "XSS [n]", "LOW")
    s.add("f_1", None, "xss", "orphan", "INFO")  # no hypothesis => "?" + a solo key
    reference = s.groups()
    assert [(g.severity, g.representative.id) for g in reference] == [
        ("HIGH", "f_5"), ("MEDIUM", "f_3"), ("MEDIUM", "f_9"), ("INFO", "f_1")]
    assert reference[3].origins == (NO_ORIGIN,)
    assert reference[3].dedup_key == solo_dedup_key("f_1")
    for perm in itertools.permutations(s.findings):
        assert s.groups(list(perm)) == reference
    # members sorted (origin with "?" last, severity rank, id)
    s = Scene()
    s.add("f_1", "https://z.mirror.test/", "xss", "X")
    s.add("f_2", "https://b.mirror.test/", "xss", "X", "INFO")
    s.add("f_3", "https://b.mirror.test/", "xss", "X", "HIGH")
    s.add("f_0", "http://h.test:99999/", "xss", "X", "CRITICAL")  # unresolvable origin
    (g,) = s.groups()
    assert g.origins == ("https://b.mirror.test", "https://z.mirror.test", NO_ORIGIN)
    assert [m.finding.id for m in g.members] == ["f_3", "f_2", "f_1", "f_0"]
    assert g.severity == "CRITICAL" and g.representative.id == "f_0"
    # the same id twice in the input: the last one seen wins (no double counting)
    s = _mirrors_scene()
    dup = replace(s.findings[0], severity="CRITICAL")
    (g,) = s.groups([*s.findings, dup])
    assert len(g.members) == 2 and g.severity == "CRITICAL"
    assert group_findings([], {}, {}) == []


def test_i738_c_persisted_key_wins_and_unknown_formats_are_recomputed() -> None:
    s = _mirrors_scene()
    hyps, eps = s.hyps, s.eps
    f1 = s.findings[0]
    # a current-format persisted key WINS over the derivation (hyp. 925)
    forced = replace(f1, dedup_key="bh24:" + "a" * 24, origin="https://elsewhere.test")
    assert resolve_identity(forced, hyps, eps) == FindingIdentity(
        "https://elsewhere.test", "bh24:" + "a" * 24)
    # a foreign / future / corrupt key is RECOMPUTED, an empty origin is derived
    for bad in ("bh99:" + "a" * 24, "bh24:XYZ", "", "bh24:" + "a" * 23):
        got = resolve_identity(replace(f1, dedup_key=bad, origin=""), hyps, eps)
        assert got == FindingIdentity("https://a.mirror.test", KEY_XSS_SEARCH_Q), bad
    # a persisted solo key + origin None: the origin is derived, the key kept
    solo = replace(f1, dedup_key=KEY_SOLO_FD_1, origin=None)
    assert resolve_identity(solo, hyps, eps) == FindingIdentity(
        "https://a.mirror.test", KEY_SOLO_FD_1)
    # grouping obeys the persisted key: same derivation, different stored keys => 2 groups
    f2 = s.findings[1]
    groups = s.groups([replace(f1, dedup_key="bh24:" + "1" * 24),
                       replace(f2, dedup_key="bh24:" + "2" * 24)])
    assert len(groups) == 2


# === I739 CLI rendering + single host =========================================================

def _disk_scene(ws: Path, rows: list[tuple[int, str | None, str, str, str]]) -> Memory:
    """rows: (n, url | None, family, title, severity) written through the real facade."""
    memory = Memory(ws)
    for n, url, family, title, sev in rows:
        if url is not None:
            memory.add_endpoint(_endpoint(n, url))
            memory.add_hypothesis(Hypothesis(id=f"hy_{n}", ts="", endpoint_id=f"ep_{n}",
                                             family=family))
        memory.add_finding(_finding(f"f_{n}", f"hy_{n}", title, sev))
    return memory


def test_i739_cli_report_renders_one_entry_per_class(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    ws = config.target_dir(TARGET)
    Memory(ws)
    assert _report_lines(capsys) == ["no findings yet."]
    memory = _disk_scene(ws, [
        (1, "https://a.mirror.test/search?q=1", "xss", "Reflected XSS on /search [q]", "LOW"),
        (2, "https://b.mirror.test:8443/search", "xss", "Reflected XSS on /search [q]", "HIGH"),
        (3, "https://a.mirror.test/other", "xss", "Reflected XSS on /other [q]", "MEDIUM"),
        (4, "https://a.mirror.test/same", "sqli", "SQL injection on /same [id]", "LOW"),
    ])
    # BH25 (PLAN §BH25.9): f_5 (same class, same origin as f_4) is a LEGACY duplicate: a RAW
    # JSONL line (BH25 makes that pair unreachable through add_finding); the view is unchanged
    memory.add_endpoint(_endpoint(5, "https://a.mirror.test/same"))
    memory.add_hypothesis(Hypothesis(id="hy_5", ts="", endpoint_id="ep_5", family="sqli"))
    f_4 = _disk(memory)[-1]
    legacy = _finding("f_5", "hy_5", "SQL injection on /same [id]", "INFO",
                      origin=f_4["origin"], dedup_key=f_4["dedup_key"]).to_record()
    with memory.findings_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(legacy, ensure_ascii=False, sort_keys=True) + "\n")
    _disk_scene(ws, [(6, None, "xss", "Orphan", "LOW")])
    before = _ledger_shas(ws)
    assert _report_lines(capsys) == [
        "[HIGH] Reflected XSS on /search [q] (CWE-79) hosts=2: https://a.mirror.test, "
        "https://b.mirror.test:8443",
        "  - https://a.mirror.test f_1 [LOW] status=draft validator=unvalidated "
        "evidence=raw/resp_f_1",
        "  - https://b.mirror.test:8443 f_2 [HIGH] status=draft validator=unvalidated "
        "evidence=raw/resp_f_2",
        "[MEDIUM] a.mirror.test Reflected XSS on /other [q] (CWE-79) status=draft "
        "validator=unvalidated",
        "[LOW] SQL injection on /same [id] (CWE-79) hosts=1: https://a.mirror.test",
        "  - https://a.mirror.test f_4 [LOW] status=draft validator=unvalidated "
        "evidence=raw/resp_f_4",
        "  - https://a.mirror.test f_5 [INFO] status=draft validator=unvalidated "
        "evidence=raw/resp_f_5",
        "[LOW] ? Orphan (CWE-79) status=draft validator=unvalidated",
    ]
    assert _ledger_shas(ws) == before  # read-only


def test_i739_b_single_host_report_is_the_f5463f8_line_byte_for_byte(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    ws = config.target_dir(TARGET)
    _disk_scene(ws, [
        (1, "https://host-a.test:8443/search?q=1", "xss", "Reflected XSS on /search [q]",
         "HIGH"),
        (2, "https://host-a.test/x", "idor", "IDOR on /x", "CRITICAL"),
        (3, "http://[2001:db8::1]:8080/z", "ssti", "SSTI on /z [n]", "Weird"),
        (4, "https://host-a.test:443/", "cors", "CORS on /", "MEDIUM"),
    ])
    now = _report_lines(capsys)
    expected = [
        "[CRITICAL] host-a.test IDOR on /x (CWE-79) status=draft validator=unvalidated",
        "[HIGH] host-a.test:8443 Reflected XSS on /search [q] (CWE-79) status=draft "
        "validator=unvalidated",
        "[MEDIUM] host-a.test:443 CORS on / (CWE-79) status=draft validator=unvalidated",
        "[Weird] [2001:db8::1]:8080 SSTI on /z [n] (CWE-79) status=draft validator=unvalidated",
    ]
    assert now == expected
    base_cli = _base_module(monkeypatch, "src/bughunter/cli.py", "bughunter", "cli")
    if base_cli is None:
        pytest.skip("git history unavailable: f5463f8 is absent (the literals above hold)")
    capsys.readouterr()
    assert base_cli.cmd_report(argparse.Namespace(target=TARGET)) == 0
    assert capsys.readouterr().out.splitlines() == now


# === I740 campaign report =====================================================================

def _confirmed(memory: Memory, n: int, url: str, sev: str, family: str = "idor",
               title: str = "IDOR on /api/notes/{id}") -> str:
    memory.add_endpoint(_endpoint(n, url))
    memory.add_hypothesis(Hypothesis(id=f"hy_{n}", ts="", endpoint_id=f"ep_{n}", family=family,
                                     state="confirmed", agent="hunter", model_id="hunter-card"))
    raw = memory.endpoints_path.parent / "raw" / "idor_probe"
    saved = memory.add_finding(Finding(
        id=f"fd_{n}", ts=TS, hypothesis_id=f"hy_{n}", title=title, severity=sev,
        cwe=["CWE-639"], wstg=["WSTG-ATHZ-04"], repro_steps=["Fetch as the other user."],
        evidence=Evidence(str(raw / f"req-{n}.txt"), str(raw / f"res-{n}.txt"),
                          diff="200 vs 403", captured=True),
        validator=ValidatorVerdict(verdict="CONFIRMED", independent=True,
                                   model_id="validator-card", evidence_ref=str(raw / f"v-{n}")),
        status="validated"))
    return saved.id


CLASS_MD = [
    "- vulnerability classes: 1",
    "",
    "## Vulnerability classes (one entry per class, affected hosts listed)",
    "",
    "### C1. [HIGH] IDOR on /api/notes/{id} — 2 host(s)",
    "",
    f"- dedup_key: `{KEY_IDOR_NOTES}`",
    "- affected hosts: `https://a.mirror.test`, `https://b.mirror.test:8443`",
    "- findings: 2 (`wi_1` / `fd_1`, `https://a.mirror.test`), "
    "1 (`wi_2` / `fd_2`, `https://b.mirror.test:8443`)",
]


def _campaign(ws: Path, ids: list[str], seq: int = 1,
              writer: Any = write_report) -> tuple[str, dict[str, Any]]:
    memory, store = Memory(ws), CampaignStore(ws)
    with store.lock():
        md, js = writer(memory, store, META, ids, out_dir=ws / "reports", seq=seq)
    return md.read_text("utf-8"), json.loads(js.read_text("utf-8"))


def test_i740_campaign_report_groups_and_keeps_every_entry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    memory, store = Memory(ws), CampaignStore(ws)
    f1 = _confirmed(memory, 1, "https://a.mirror.test/api/notes/11", "MEDIUM")
    f2 = _confirmed(memory, 2, "https://b.mirror.test:8443/api/notes/12", "HIGH")
    with store.lock():
        _item(store, 1, f1)
        _item(store, 2, f2)
    md, doc = _campaign(ws, ["wi_1", "wi_2"])
    assert doc["groups"] == [{
        "dedup_key": KEY_IDOR_NOTES, "severity": "HIGH", "title": "IDOR on /api/notes/{id}",
        "family": "idor", "origins": ["https://a.mirror.test", "https://b.mirror.test:8443"],
        "members": [{"item_id": "wi_1", "finding_id": "fd_1", "origin": "https://a.mirror.test"},
                    {"item_id": "wi_2", "finding_id": "fd_2",
                     "origin": "https://b.mirror.test:8443"}],
        "mirrors": []}]
    assert [e["item_id"] for e in doc["findings"]] == ["wi_2", "wi_1"]
    lines = md.splitlines()
    start = lines.index("- findings: 2") + 1
    assert lines[start:start + len(CLASS_MD)] == CLASS_MD
    assert lines[start + len(CLASS_MD):start + len(CLASS_MD) + 2] == [
        "", "## 1. [HIGH] IDOR on /api/notes/{id}"]
    base = _base_module(monkeypatch, "src/bughunter/campaign/report.py", "bughunter.campaign",
                        "report")
    if base is not None:
        base_md, base_doc = _campaign(ws, ["wi_1", "wi_2"], seq=2, writer=base.write_report)
        assert doc["findings"] == base_doc["findings"]  # every per-item entry, key for key
        assert {k: v for k, v in doc.items() if k not in ("groups", "seq")} == {
            k: v for k, v in base_doc.items() if k != "seq"}
        # the MD is the base MD + the class lines, nothing else
        base_lines = base_md.replace("cp_bh24-02", "cp_bh24-01").splitlines()
        assert lines == base_lines[:start] + CLASS_MD + base_lines[start:]
    # distinct classes => 2 groups
    f3 = _confirmed(memory, 3, "https://a.mirror.test/api/orders/7", "LOW",
                    title="IDOR on /api/orders/{id}")
    with store.lock():
        _item(store, 3, f3)
    _md3, doc3 = _campaign(ws, ["wi_1", "wi_2", "wi_3"], seq=3)
    assert [(g["severity"], [m["item_id"] for m in g["members"]]) for g in doc3["groups"]] == [
        ("HIGH", ["wi_1", "wi_2"]), ("LOW", ["wi_3"])]
    # no retained item => groups == [], "- vulnerability classes: 0", no section
    md0, doc0 = _campaign(ws, ["wi_404"], seq=4)
    assert doc0["groups"] == [] and doc0["findings"] == []
    assert "- vulnerability classes: 0" in md0.splitlines()
    assert "## Vulnerability classes" not in md0


# === I741 clone_of = annotation only ==========================================================

def _assets(ws: Path, doc: object) -> None:
    (ws / ASSETS_FILE).write_text(doc if isinstance(doc, str) else json.dumps(doc), "utf-8")


ASSETS_OK = {"schema": "bughunter/assets@2", "assets": [
    {"host": "a.mirror.test", "clone_of": None},
    {"host": "B.Mirror.test", "clone_of": "A.mirror.test"},
    {"host": "b.mirror.test", "clone_of": "other.test"},  # a later duplicate host: ignored
    {"host": "c.solo.test", "clone_of": "z.solo.test"},
]}
MIRROR_LINE = "  mirrors: a.mirror.test, b.mirror.test = known mirrors (clone_of a.mirror.test)"


def test_i741_clone_of_is_an_annotation_only(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert ASSETS_FILE == recon_pipeline.ASSETS_FILE
    assert ASSETS_SCHEMAS == scoring.ASSETS_SCHEMAS
    ws = config.target_dir(TARGET)
    _disk_scene(ws, [
        (1, "https://a.mirror.test/search", "xss", "Reflected XSS on /search [q]", "LOW"),
        (2, "https://b.mirror.test:8443/search", "xss", "Reflected XSS on /search [q]", "HIGH"),
        (3, "https://c.solo.test/search", "sqli", "SQL injection on /search [q]", "LOW"),
        (4, "https://d.other.test/search", "sqli", "SQL injection on /search [q]", "LOW"),
        (5, "https://b.mirror.test/single", "xss", "XSS on /single [q]", "INFO"),
    ])
    memory = Memory(ws)
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}

    def shape() -> list[tuple[str, tuple[Any, ...], tuple[str, ...], str]]:
        groups = group_findings(memory.findings(), hyps, eps, clone_map=load_clone_map(ws))
        return [(g.dedup_key, g.members, g.origins, g.severity) for g in groups]

    without = shape()
    plain_lines = _report_lines(capsys)
    assert all("mirrors:" not in ln for ln in plain_lines)
    _assets(ws, ASSETS_OK)
    assert load_clone_map(ws) == {"b.mirror.test": "a.mirror.test", "c.solo.test": "z.solo.test"}
    assert shape() == without  # the annotation NEVER changes the grouping
    groups = group_findings(memory.findings(), hyps, eps, clone_map=load_clone_map(ws))
    assert [g.mirrors for g in groups] == [
        (MirrorNote("a.mirror.test", ("a.mirror.test", "b.mirror.test")),), (), ()]
    lines = _report_lines(capsys)
    assert lines == [*plain_lines[:3], MIRROR_LINE, *plain_lines[3:]]
    # the single-finding group on b.mirror.test (a known mirror) is never annotated (MH1 line)
    assert lines[-1].startswith("[INFO] b.mirror.test XSS on /single [q]")
    # unusable assets.json => no annotation, no error
    for bad in ("{not json", "[]", {"schema": "bughunter/assets@9", "assets": []},
                {"schema": "bughunter/assets@2", "assets": {"host": "b.mirror.test"}},
                {"schema": "bughunter/assets@2", "assets": ["b.mirror.test", 7, None]},
                {"schema": "bughunter/assets@2", "assets": [
                    {"host": "b.mirror.test", "clone_of": ""},
                    {"host": "a.mirror.test", "clone_of": "A.Mirror.Test"}]},
                {"assets": ASSETS_OK["assets"]}, "[" * 100_000):
        _assets(ws, bad)
        assert load_clone_map(ws) == {}, str(bad)[:40]
        assert _report_lines(capsys) == plain_lines
        assert shape() == without
    (ws / ASSETS_FILE).unlink()
    assert load_clone_map(ws) == {}
    (ws / ASSETS_FILE).mkdir()  # unreadable as a file: OSError
    assert load_clone_map(ws) == {}
    # different clusters => no note; a "?" origin is never part of a cluster
    assert mirror_notes(["https://a.mirror.test", "https://c.solo.test"],
                           {"c.solo.test": "z.solo.test"}) == ()
    assert mirror_notes(["https://z.solo.test", "https://c.solo.test", NO_ORIGIN],
                           {"c.solo.test": "z.solo.test"}) == (
        MirrorNote("z.solo.test", ("c.solo.test", "z.solo.test")),)
    # two origins of ONE host (scheme / port) are one name, not mirrors
    assert mirror_notes(["http://b.mirror.test", "https://b.mirror.test:8443"],
                           {"b.mirror.test": "a.mirror.test"}) == ()
    # campaign JSON / MD carry the same annotation
    store = CampaignStore(tmp_path / "cw")
    cmem = Memory(tmp_path / "cw")
    f1 = _confirmed(cmem, 1, "https://a.mirror.test/api/notes/11", "MEDIUM")
    f2 = _confirmed(cmem, 2, "https://b.mirror.test/api/notes/12", "HIGH")
    with store.lock():
        _item(store, 1, f1)
        _item(store, 2, f2)
    md_plain, doc_plain = _campaign(tmp_path / "cw", ["wi_1", "wi_2"])
    assert doc_plain["groups"][0]["mirrors"] == []
    _assets(tmp_path / "cw", ASSETS_OK)
    md, doc = _campaign(tmp_path / "cw", ["wi_1", "wi_2"], seq=2)
    assert doc["groups"][0]["mirrors"] == [
        {"clone_of": "a.mirror.test", "hosts": ["a.mirror.test", "b.mirror.test"]}]
    assert {k: v for k, v in doc["groups"][0].items() if k != "mirrors"} == {
        k: v for k, v in doc_plain["groups"][0].items() if k != "mirrors"}
    note = ("- known mirrors (clone_of, annotation only): `a.mirror.test`, `b.mirror.test` = "
            "clone_of `a.mirror.test`")
    assert note in md.splitlines() and note not in md_plain.splitlines()
    assert [ln for ln in md.replace("cp_bh24-02", "cp_bh24-01").splitlines() if ln != note] == (
        md_plain.splitlines())


# === I742 no new finding semantics elsewhere ==================================================

def test_i742_no_new_finding_semantics_elsewhere() -> None:
    src = REPO / "src" / "bughunter"
    offenders: list[str] = []
    for path in sorted(src.rglob("*.py")):
        if path == src / "memory" / "ledger.py":
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else "")
            if name in ("Finding", "replace") and any(
                    k.arg in ("origin", "dedup_key") for k in node.keywords):
                offenders.append(f"{path.relative_to(REPO)}:{node.lineno}")
    assert offenders == []
    if not _base_available():
        pytest.skip("git history unavailable: f5463f8 is absent (the AST leg above holds)")
    exclude = ":(" + "exclude)"  # split: this file never carries the pathspec literally
    # HL1 (PLAN §HL1.6): the delivered BH24 range BASE..BH24_HEAD (immutable), then I755 / I770
    quiet = _git("diff", "--quiet", BASE, BH24_HEAD, "--", *[f"src/bughunter/{p}" for p in (
        "orchestrator", "tools", "security", "escalation", "notebook", "mcp", "training",
        "runner", "memory/__init__.py", "memory/durable.py", "memory/rotation.py", "campaign")],
        f"{exclude}src/bughunter/campaign/report.py")
    assert quiet is not None and quiet.returncode == 0


# === I743 perimeter / compensation (git; skipped without f5463f8) =============================

LEDGER = "src/bughunter/memory/ledger.py"
VIEWS = "src/bughunter/memory/views.py"
REPORT = "src/bughunter/campaign/report.py"
CLI = "src/bughunter/cli.py"
S3 = [LEDGER, VIEWS, REPORT]
G5 = ["tests/golden/routing_single_card.json", "tests/golden/burp_off.json",
      "tests/golden/pipeline_idor_orchestration.json", "tests/golden/campaign_report.md",
      "tests/golden/campaign_report.json"]
NEW_TEST = "tests/test_multihost_dedup.py"
_VIEWS_IMPORTS = [
    "json", "collections.abc.Iterable", "collections.abc.Mapping", "dataclasses.dataclass",
    "pathlib.Path", "typing.Final", "urllib.parse.urlsplit",
    "bughunter.memory.ledger.FindingIdentity", "bughunter.memory.ledger.derive_identity",
    "bughunter.memory.ledger.is_dedup_key"]
_SHARED = ["bughunter.memory.views.group_findings", "bughunter.memory.views.load_clone_map"]
SRC_TABLE: dict[str, tuple[frozenset[str], frozenset[str], list[str]]] = {
    LEDGER: (frozenset({"Finding", "Memory"}), frozenset({
        "FINDING_SCHEMA", "DEDUP_KEY_PREFIX", "DEDUP_KEY_VERSION", "ID_PLACEHOLDER",
        "_DEFAULT_PORTS", "_DEDUP_KEY_RE", "_PARAM_RE", "_SIGNAL_RE", "_DIFF_SIGNAL_KINDS",
        "_UUID_RE", "_HEX_RE", "_TEMPLATE_RE", "FindingIdentity", "_str", "_opt_str",
        "finding_origin", "_path_segment", "templated_path", "title_param", "signal_type",
        "family_token", "_key_hash", "dedup_key_of", "solo_dedup_key", "is_dedup_key",
        "derive_identity"}),
        ["hashlib", "json", "re", "typing.Final", "urllib.parse.urlsplit"]),
    VIEWS: (frozenset(), frozenset({
        "SEVERITY_RANK", "UNKNOWN_SEVERITY_RANK", "NO_ORIGIN", "ASSETS_FILE", "ASSETS_SCHEMAS",
        "GroupMember", "MirrorNote", "FindingGroup", "severity_rank", "resolve_identity",
        "_origin_order", "_origin_hostname", "load_clone_map", "mirror_notes",
        "group_findings"}), _VIEWS_IMPORTS),
    REPORT: (frozenset({"_render_md", "write_report"}), frozenset(), _SHARED),
    CLI: (frozenset({"cmd_report"}), frozenset(), _SHARED),
}
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_availability_breaker.py": (frozenset({
        "test_i648_goldens_and_fixtures_are_untouched",
        "test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths"}), frozenset()),
    "tests/test_escalation_availability.py": (
        frozenset({"S18D_CLI_PINS", "CLI_IMPORTS_SHA", "FROZEN_PATHS"}), frozenset()),
    "tests/test_escalation_notebook.py": (frozenset({"CLI_PINS", "FROZEN_PATHS"}), frozenset()),
    "tests/test_hunter_toolbelt.py": (frozenset({
        "test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base",
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set",
        "test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched"}), frozenset()),
    "tests/test_notebook.py": (frozenset({"REPORT_SHA256"}), frozenset()),
    "tests/test_multihost_fanout.py": (frozenset({
        "test_i714_report_line_carries_the_endpoint_host",
        "test_i714_b_finding_schema_is_unchanged",
        "test_i715_tripwire_excludes_are_the_declared_multiset"}), frozenset()),
    "tests/test_recon_follow_redirects.py": (frozenset({
        "test_i729_perimeter_definitions_imports_and_test_touches_are_exact", "_diff_lines"}),
        frozenset({"RF1_HEAD"})),
    "tests/test_scope_asset_types.py": (
        frozenset({"test_i701_changed_files_are_the_declared_set"}), frozenset()),
    "tests/test_scope_identity.py": (frozenset({
        "test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged"}),
        frozenset()),
}
# net ":(exclude)" pathspecs BH24 adds per touched test file, as an exact MULTISET
BH24_TRIPWIRE_EXCLUDES: dict[str, list[str]] = {
    "tests/test_availability_breaker.py": [*G5, *S3, *G5],
    "tests/test_escalation_availability.py": [*S3, *G5],
    "tests/test_escalation_notebook.py": [*S3, *G5],
    "tests/test_hunter_toolbelt.py": [*G5, *G5],
    "tests/test_notebook.py": [],
    "tests/test_multihost_fanout.py": [],
    "tests/test_recon_follow_redirects.py": [],
    "tests/test_scope_asset_types.py": [*G5],
    "tests/test_scope_identity.py": [*G5],
}


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I654 / I688 / I715 / I729 helper, copied locally)."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        for name in names:
            out[name] = hashlib.sha256(segment.encode("utf-8")).hexdigest()
    return out


def _imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return sorted(out)


def _names(*argv: str) -> set[str]:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return {ln for ln in out.stdout.decode("utf-8").splitlines() if ln.strip()}


def _touched() -> Iterator[tuple[str, frozenset[str], frozenset[str], list[str]]]:
    for rel, (amended, added, imports) in SRC_TABLE.items():
        yield rel, amended, added, imports
    for rel, (amended, added) in TEST_TOUCHES.items():
        yield rel, amended, added, []


def test_i743_perimeter_definitions_imports_and_test_touches_are_exact() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: f5463f8 is absent")
    allowed = {"PLAN.md", *S3, CLI, *G5, NEW_TEST, *TEST_TOUCHES}
    # BH25 (PLAN §BH25.9): RE-BOUNDED to the delivered range BASE..BH24_HEAD (was the working
    # tree), compensated by I755; the untracked check moved to I755
    changed = _names("diff", "--name-only", BASE, BH24_HEAD)
    assert changed <= allowed, changed - allowed
    assert {*S3, CLI, *G5} <= changed  # never stale
    assert _names("diff", "--name-only", BASE, BH24_HEAD, "--", "src/") == {*S3, CLI}
    assert _names("diff", "--name-only", "--diff-filter=AR", BASE, BH24_HEAD, "--",
                  "src/") == set()
    exclude = ":(" + "exclude)"
    quiet = _git("diff", "--quiet", BASE, BH24_HEAD, "--", "tests/fixtures", "tests/conftest.py",
                 "packaging", "README.md", ".claude", "models", "src/bughunter/AGENTS.md",
                 "tests/golden", *[f"{exclude}{g}" for g in G5])
    assert quiet is not None and quiet.returncode == 0
    for rel, amended, added, imports in _touched():
        base_src = _show(rel)
        now_src = _show(rel, BH24_HEAD)  # BH25 (PLAN §BH25.9): the delivered BH24 state
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k: v for k, v in base.items() if k not in amended} == {
            k: now[k] for k in base if k not in amended}, rel
        assert all(now[k] != base[k] for k in amended), rel  # never stale
        assert _imports(now_src) == sorted(_imports(base_src) + imports), rel


def test_i743_b_tripwire_excludes_are_the_declared_multiset() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: f5463f8 is absent")
    assert set(BH24_TRIPWIRE_EXCLUDES) == set(TEST_TOUCHES)  # never stale
    pattern = re.compile(r'"(:\(' + r'exclude\)[^"]*)"')
    for rel, expected in BH24_TRIPWIRE_EXCLUDES.items():
        diff = _git("diff", "-U0", BASE, BH24_HEAD, "--", rel)  # BH25 (PLAN §BH25.9): re-bound
        assert diff is not None and diff.returncode == 0, rel
        lines = diff.stdout.decode("utf-8").splitlines()
        added = [ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")]
        removed = [ln[1:] for ln in lines if ln.startswith("-") and not ln.startswith("---")]

        def excludes(chunk: list[str]) -> Counter[str]:
            return Counter(m for ln in chunk for m in pattern.findall(ln))

        exclude = ":(" + "exclude)"
        assert excludes(added) - excludes(removed) == Counter(
            f"{exclude}{p}" for p in expected), rel
        assert excludes(removed) - excludes(added) == Counter(), rel
        assert any("BH24 (PLAN §BH24.9)" in ln for ln in added), rel  # every touch is commented
