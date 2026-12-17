"""BH25 (PLAN « Incrément BH25 », §BH25.1–§BH25.11, I744–I755): ``Memory.add_finding`` is
IDEMPOTENT by the BH24 key ``(origin, dedup_key)``. An EMISSION (an id absent from the ledger,
``draft``, no verdict, resolved origin, current-format non-solo key) of a class already present
for the SAME origin is APPENDED under the existing finding id (last-wins fold) instead of adding
a finding; solo keys / unknown origins are NEVER merged; writes by id (validation transitions)
are unchanged; nothing is ever rewritten nor compacted retroactively.

Fake hosts only (``a.mirror.test``, ``b.mirror.test``, ``host-a.test``): no network, no model.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import os
import re
import socket
import subprocess
import sys
import types
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import bughunter.memory.ledger as ledger_mod
import bughunter.memory.rotation as rotation_mod
from bughunter.campaign import Transition, WorkItem, transition
from bughunter.campaign.transitions import is_confirmable
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory, ValidatorVerdict
from bughunter.memory.ledger import NoEvidence, dedup_key_of, solo_dedup_key
from bughunter.memory.views import draft_findings, group_findings
from bughunter.orchestrator.autohunt import synth_point
from bughunter.orchestrator.pipeline import decide_hunt_xss, hunt_idor_one, validate_idor_one
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx, whitespace_token_count
from bughunter.tools.emit_finding import EmitFinding

REPO = Path(__file__).resolve().parent.parent
BH24_HEAD = "d0bb99b"  # the BH25 base (the delivered BH24 head)
O_A = "https://a.mirror.test"
O_B = "https://b.mirror.test:8443"
# the FROZEN BH24 reference vector (PLAN §BH24.4.2): xss, /search, [q], no signal
KEY_XSS_SEARCH_Q = "bh24:48348bc4f35eb429e70757ad"
CONFIRMED = ValidatorVerdict(verdict="CONFIRMED", independent=True, model_id="v",
                             evidence_ref="raw/verdict")
REJECTED = ValidatorVerdict(verdict="REJECTED", independent=True, model_id="v",
                            evidence_ref="raw/verdict")


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a BH25 test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# === shared builders ==========================================================================

class _Clock:
    """A strictly increasing clock (1 s per call): every stamped ``ts`` is distinct."""

    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


def _mem(path: Path, **kw: Any) -> Memory:
    return Memory(path, clock=_Clock(), **kw)


def _seed(memory: Memory, n: int | str, url: str, family: str) -> str:
    """One endpoint ``ep_<n>`` + one hypothesis ``hy_<n>`` on it; returns the hypothesis id."""
    split = urlsplit(url)
    memory.add_endpoint(Endpoint(id=f"ep_{n}", ts="", method="GET", url=url,
                                 host=split.hostname or "", path=split.path or "/"))
    memory.add_hypothesis(Hypothesis(id=f"hy_{n}", ts="", endpoint_id=f"ep_{n}", family=family))
    return f"hy_{n}"


def _emission(fid: str, hyp_id: str, title: str, *, ref: str = "", repro: list[str] | None = None,
              status: str = "draft", validator: ValidatorVerdict | None = None,
              severity: str = "MEDIUM", origin: str | None = None,
              dedup_key: str | None = None) -> Finding:
    ref = ref or fid
    return Finding(id=fid, ts="", hypothesis_id=hyp_id, title=title, severity=severity,
                   cwe=["CWE-79"], wstg=["WSTG-INPV-01"],
                   repro_steps=list(repro if repro is not None else [f"replay {ref}"]),
                   evidence=Evidence(f"raw/req_{ref}", f"raw/{ref}", diff="", captured=True),
                   validator=validator, status=status, origin=origin, dedup_key=dedup_key)


def _emit(memory: Memory, n: int | str, url: str, family: str, title: str,
          **kw: Any) -> Finding:
    """A NEW endpoint + hypothesis (as auto-hunt / emit_finding do per pass), then the draft."""
    return memory.add_finding(_emission(f"fd_{n}", _seed(memory, n, url, family), title, **kw))


def _lines(memory: Memory) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in memory.findings_path.read_text("utf-8").splitlines()]


def _raw(path: Path, records: list[dict[str, Any]]) -> None:
    """APPEND raw lines in the EXACT on-disk shape of ``durable.append_jsonl``."""
    with path.open("ab") as fh:
        for record in records:
            fh.write((json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
                     .encode("utf-8"))


def _keyed(fid: str, status: str = "draft", *, origin: object = O_A,
           key: object = KEY_XSS_SEARCH_Q, validator: ValidatorVerdict | None = None,
           ts: str = "2023-11-14T22:13:20.000Z") -> dict[str, Any]:
    """A v2 record as a pre-BH25 facade wrote it (``origin`` / ``dedup_key`` persisted)."""
    record = replace(_emission(fid, f"hy_{fid}", "Reflected XSS on /search [q]",
                               status=status, validator=validator), ts=ts).to_record()
    record.update({"schema": "bughunter/finding@2", "origin": origin, "dedup_key": key})
    return record


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _ReadSpy:
    """Records the file name of every ``Memory._read`` (the facade's only ledger reader)."""

    def __init__(self, memory: Memory, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[str] = []
        real = memory._read

        def spy(path: Path) -> list[dict[str, Any]]:
            self.calls.append(path.name)
            return real(path)

        monkeypatch.setattr(memory, "_read", spy)


# === I744 base idempotence ====================================================================

def test_i744_same_origin_same_key_updates_the_existing_record(tmp_path: Path) -> None:
    memory = _mem(tmp_path / "a")
    first = _emit(memory, 1, "https://a.mirror.test/search?q=1", "xss",
                  "Reflected XSS on /search [q]", ref="r1", repro=["step one"])
    prefix = memory.findings_path.read_bytes()
    second = _emit(memory, 2, "https://a.mirror.test/search", "xss",
                   "Reflected XSS on /search [q]", ref="r2", repro=["step two"],
                   severity="HIGH")
    (folded,) = memory.findings()
    assert first.id == "fd_1" and second.id == "fd_1" and folded.id == "fd_1"
    assert second == folded  # the RETURN is the written (folded) record, under the 1st id
    assert (folded.origin, folded.dedup_key) == (O_A, KEY_XSS_SEARCH_Q)
    assert folded.evidence == Evidence("raw/req_r2", "raw/r2", diff="", captured=True)
    assert folded.repro_steps == ["step two"] and folded.hypothesis_id == "hy_2"
    assert folded.severity == "HIGH" and folded.status == "draft" and folded.validator is None
    assert folded.ts != first.ts and folded.ts > first.ts
    lines = _lines(memory)
    assert [ln["id"] for ln in lines] == ["fd_1", "fd_1"]  # an APPEND under the existing id
    assert lines[1] == second.to_record()
    assert memory.findings_path.read_bytes().startswith(prefix)  # the 1st line is untouched
    assert lines[0]["evidence"]["response_ref"] == "raw/r1"  # history kept
    # a third emission still lands on the same id
    third = _emit(memory, 3, "https://a.mirror.test/search", "xss",
                  "Reflected XSS on /search [q]", ref="r3")
    assert third.id == "fd_1" and len(memory.findings()) == 1
    assert memory.findings()[0].evidence.response_ref == "raw/r3"
    # the BH24 key is TEMPLATED: /users/1 then /users/2, same origin, same family => 1 record
    users = _mem(tmp_path / "users")
    u1 = _emit(users, 1, "https://a.mirror.test/users/1", "idor", "IDOR on /users/1")
    u2 = _emit(users, 2, "https://a.mirror.test/users/2", "idor", "IDOR on /users/2")
    assert u1.id == u2.id == "fd_1" and len(users.findings()) == 1
    assert users.findings()[0].hypothesis_id == "hy_2"
    assert u2.dedup_key == dedup_key_of("idor", "/users/{id}", "", "")


# === I745 different keys stay separate ========================================================

def test_i745_different_origin_or_key_stays_separate(tmp_path: Path) -> None:
    memory = _mem(tmp_path)
    xss_q = "Reflected XSS on /search [q]"
    saved = [
        _emit(memory, 1, "https://a.mirror.test/search", "xss", xss_q),
        _emit(memory, 2, "https://b.mirror.test:8443/search", "xss", xss_q),  # other origin
        _emit(memory, 3, "https://a.mirror.test/search", "xss",
              "Reflected XSS on /search [s]"),                                 # other param
        _emit(memory, 4, "https://a.mirror.test/search", "sqli", xss_q),      # other family
        _emit(memory, 5, "http://a.mirror.test/search", "xss", xss_q),        # other scheme
        _emit(memory, 6, "https://a.mirror.test/p", "sqli", "SQL injection on /p [id]",
              repro=["a boolean signal on id"]),                              # signal boolean
        _emit(memory, 7, "https://a.mirror.test/p", "sqli", "SQL injection on /p [id]",
              repro=["an error signal on id"]),                               # signal error
    ]
    assert [f.id for f in saved] == [f"fd_{n}" for n in range(1, 8)]
    assert len(memory.findings()) == 7
    assert len({(f.origin, f.dedup_key) for f in saved}) == 7
    # the two mirrors carry the SAME key: dedup across hosts stays a VIEW (BH24, unchanged)
    assert saved[0].dedup_key == saved[1].dedup_key == KEY_XSS_SEARCH_Q
    assert (saved[0].origin, saved[1].origin) == (O_A, O_B)
    assert saved[4].origin == "http://a.mirror.test"
    assert saved[5].dedup_key == dedup_key_of("sqli", "/p", "id", "boolean")
    assert saved[6].dedup_key == dedup_key_of("sqli", "/p", "id", "error")
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}
    groups = [g for g in group_findings(memory.findings(), hyps, eps)
              if g.dedup_key == KEY_XSS_SEARCH_Q]
    assert len(groups) == 1  # the key is host- AND scheme-free: 3 records, 1 VIEW group
    assert set(groups[0].origins) == {O_A, O_B, "http://a.mirror.test"}
    assert sorted(m.finding.id for m in groups[0].members) == ["fd_1", "fd_2", "fd_5"]


# === I746 solo / unknown origin never merged ==================================================

def test_i746_solo_and_unknown_origin_never_merge(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    title = "Reflected XSS on /search [q]"
    # without a hypothesis: SOLO keys (origin None) => 3 records
    no_hyp = _mem(tmp_path / "no-hyp")
    spy = _ReadSpy(no_hyp, monkeypatch)
    out = [no_hyp.add_finding(_emission(f"fd_{n}", "hy_missing", title)) for n in range(3)]
    assert "findings.jsonl" not in spy.calls  # never eligible: no lookup at all
    assert [f.id for f in out] == ["fd_0", "fd_1", "fd_2"] and len(no_hyp.findings()) == 3
    assert all(f.origin is None and f.dedup_key == solo_dedup_key(f.id) for f in out)
    # without an endpoint (the hypothesis names an absent one) => 3
    no_ep = _mem(tmp_path / "no-ep")
    no_ep.add_hypothesis(Hypothesis(id="hy_1", ts="", endpoint_id="ep_missing", family="xss"))
    out = [no_ep.add_finding(_emission(f"fd_{n}", "hy_1", title)) for n in range(3)]
    assert len(no_ep.findings()) == 3 and all(f.origin is None for f in out)
    # hyp.endpoint_id != the endpoint present for that URL => 3
    other = _mem(tmp_path / "other-ep")
    other.add_endpoint(Endpoint(id="ep_1", ts="", method="GET", url=f"{O_A}/search",
                                host="a.mirror.test", path="/search"))
    other.add_hypothesis(Hypothesis(id="hy_1", ts="", endpoint_id="ep_2", family="xss"))
    out = [other.add_finding(_emission(f"fd_{n}", "hy_1", title)) for n in range(3)]
    assert len(other.findings()) == 3
    assert all(f.dedup_key == solo_dedup_key(f.id) for f in out)
    # a NON-solo key but NO origin (non-http scheme, invalid port) => 3 each, findings never read
    for name, url in (("ftp", "ftp://a.mirror.test/search"),
                      ("port", "https://a.mirror.test:99999/search")):
        memory = _mem(tmp_path / name)
        spy = _ReadSpy(memory, monkeypatch)
        out = [_emit(memory, n, url, "xss", title) for n in range(3)]
        assert "findings.jsonl" not in spy.calls, name
        assert len(memory.findings()) == 3, name
        assert all(f.origin is None and f.dedup_key == KEY_XSS_SEARCH_Q for f in out), name
    # an empty origin carried explicitly is NOT a resolved origin
    empty = _mem(tmp_path / "empty")
    _raw(empty.findings_path, [_keyed("fd_x", origin="")])
    spy = _ReadSpy(empty, monkeypatch)
    got = empty.add_finding(_emission("fd_y", "hy_1", title, origin="",
                                      dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_y" and spy.calls == [] and len(empty.findings()) == 2
    # an out-of-format key carried explicitly is never eligible: inserted, findings never read
    fmt = _mem(tmp_path / "format")
    _raw(fmt.findings_path, [_keyed("fd_x", key="bh24:" + "a" * 23)])
    spy = _ReadSpy(fmt, monkeypatch)
    got = fmt.add_finding(_emission("fd_y", "hy_1", title, origin=O_A,
                                    dedup_key="bh24:" + "a" * 23))
    assert got.id == "fd_y" and spy.calls == [] and len(fmt.findings()) == 2
    # ENTRANT guard: the entrant carries its OWN solo key + an origin; a record of that origin
    # carries that same key => inserted, findings never read
    inc = _mem(tmp_path / "incoming")
    _raw(inc.findings_path, [_keyed("fd_x", key=solo_dedup_key("fd_s"))])
    spy = _ReadSpy(inc, monkeypatch)
    got = inc.add_finding(_emission("fd_s", "hy_1", title, origin=O_A,
                                    dedup_key=solo_dedup_key("fd_s")))
    assert got.id == "fd_s" and spy.calls == []
    assert sorted(f.id for f in inc.findings()) == ["fd_s", "fd_x"]
    # TARGET guard: a record whose key is ITS OWN solo key is never a target, even when an
    # entrant of the same origin carries that very key (non-solo for the entrant)
    tgt = _mem(tmp_path / "target")
    _raw(tgt.findings_path, [_keyed("fd_t", key=solo_dedup_key("fd_t"))])
    got = tgt.add_finding(_emission("fd_u", "hy_1", title, origin=O_A,
                                    dedup_key=solo_dedup_key("fd_t")))
    assert got.id == "fd_u" and sorted(f.id for f in tgt.findings()) == ["fd_t", "fd_u"]
    # control: the same scene with a NON-solo key does merge (the guards above are the cause)
    ctl = _mem(tmp_path / "control")
    _raw(ctl.findings_path, [_keyed("fd_t")])
    got = ctl.add_finding(_emission("fd_u", "hy_1", title, origin=O_A,
                                    dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_t" and [f.id for f in ctl.findings()] == ["fd_t"]


# === I747 re-run scenario =====================================================================

def test_i747_rerun_n_emissions_yield_one_finding(tmp_path: Path) -> None:
    n_passes = 5
    # (a) a deterministic vertical (the auto-hunt decision tail), endpoint re-seeded each pass
    vert = _mem(tmp_path / "vert")
    ids: list[str] = []
    for i in range(n_passes):
        ep = vert.add_endpoint(Endpoint(id=vert.new_id("ep"), ts="", method="GET",
                                        url="https://host-a.test/p", host="host-a.test",
                                        path="/p", params=[{"name": "q", "in": "query"}]))
        out = decide_hunt_xss(vert, "unit/model", ep, synth_point("xss", path="/p", param="q"),
                              {"captured": True, "request_ref": f"/tmp/req{i}",
                               "response_ref": f"/tmp/resp{i}", "diff": "benign-diff",
                               "reflected_unescaped": True, "variant_used": "raw"})
        assert out.finding is not None
        ids.append(out.finding.id)
    assert len(set(ids)) == 1
    (only,) = vert.findings()
    assert only.id == ids[0] and only.evidence.response_ref == f"/tmp/resp{n_passes - 1}"
    assert [f.id for f in draft_findings(vert)] == [ids[0]]
    assert [ln["id"] for ln in _lines(vert)] == ids
    assert len(vert.endpoints()) == n_passes and len(vert.hypotheses()) == n_passes
    # (b) the model path: emit_finding, same URL / same signal, n times
    ws = tmp_path / "emit"
    emit_mem = _mem(ws)
    ctx = RunCtx(target="https://host-a.test", raw_dir=ws / "raw", tool_output_max_tokens=10**9,
                 count_tokens=whitespace_token_count)
    ctx.raw_dir.mkdir(parents=True)
    marker = 'zqx"zqx<zqx>'
    head = b"HTTP 200 OK\r\ncontent-type: text/html\r\n\r\n"
    (ctx.raw_dir / "resp.http").write_bytes(head + f"<a title={marker}>x</a>".encode())
    (ctx.raw_dir / "base.http").write_bytes(head + b"clean")
    guard = ScopeGuard([detect_scope_asset("host-a.test")],
                       ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000))
    emit = EmitFinding(emit_mem)
    emitted: list[str] = []
    for _ in range(n_passes):
        res = emit.run({
            "title": "Reflected marker survives raw in attribute context",
            "url": "https://host-a.test/page", "family": "xss", "severity": "MEDIUM",
            "wstg": ["WSTG-INPV-01"], "cwe": ["CWE-79"], "repro_steps": ["fetch the marker"],
            "signal": {"kind": "marker_raw_reflection", "marker": marker,
                       "response_ref": str(ctx.raw_dir / "resp.http"),
                       "baseline_ref": str(ctx.raw_dir / "base.http")}}, guard, ctx)
        assert res.facts["accepted"] is True
        emitted.append(res.facts["finding_id"])
    (one,) = emit_mem.findings()
    assert emitted == [one.id] * n_passes
    assert [f.id for f in draft_findings(emit_mem)] == [one.id]
    assert [ln["id"] for ln in _lines(emit_mem)] == [one.id] * n_passes


# === I748 status policy =======================================================================

def _item(finding_id: str | None = None) -> WorkItem:
    return WorkItem(id="wi_1", ts="", campaign_id="cp_1", kind="endpoint", key="xss:GET:/s:q",
                    ref_id="ep_1", family="xss", status="to_hunt", approved_by="human",
                    source="config", finding_id=finding_id,
                    last=Transition(src=None, dst="to_hunt", event="CREATED", reason="CREATED",
                                    actor="engine", step=0))


def test_i748_status_policy_draft_refresh_validated_reconfirm_retracted_revive(
        tmp_path: Path) -> None:
    title = "Reflected XSS on /search [q]"
    url = "https://a.mirror.test/search"
    results: dict[str, Finding] = {}
    for target_status, verdict in (("draft", None), ("validated", CONFIRMED),
                                   ("retracted", REJECTED)):
        memory = _mem(tmp_path / target_status)
        first = _emit(memory, 1, url, "xss", title, ref="r1")
        if verdict is not None:
            judged = memory.add_finding(replace(first, ts="", validator=verdict,
                                                status=target_status))
            assert judged.id == "fd_1" and judged.status == target_status
        prior = _lines(memory)
        saved = _emit(memory, 2, url, "xss", title, ref="r2")
        (folded,) = memory.findings()
        assert saved == folded and saved.id == "fd_1", target_status
        assert saved.status == "draft" and saved.validator is None, target_status
        assert saved.evidence.response_ref == "raw/r2" and saved.hypothesis_id == "hy_2"
        assert not is_confirmable(saved)
        assert _lines(memory)[:-1] == prior  # earlier verdicts stay in the history
        if verdict is not None:
            assert _lines(memory)[-2]["status"] == target_status
            assert _lines(memory)[-2]["validator"] == verdict.to_record()
        # the caller contract: the campaign's HUNT_POSITIVE accepts the returned record
        moved = transition(_item(), "HUNT_POSITIVE", actor="engine", step=0, finding=saved)
        assert moved.status == "to_validate" and moved.finding_id == "fd_1", target_status
        results[target_status] = saved
    # a validated class re-emitted is re-confirmed by the next validation (1 record)
    memory = _mem(tmp_path / "validated")
    again = memory.add_finding(replace(results["validated"], ts="", validator=CONFIRMED,
                                       status="validated"))
    (folded,) = memory.findings()
    assert again == folded and folded.status == "validated" and is_confirmable(folded)
    assert folded.evidence.response_ref == "raw/r2"
    assert [ln["status"] for ln in _lines(memory)] == ["draft", "validated", "draft",
                                                       "validated"]
    # an unknown stored status (hand-edited ledger) follows the same rule
    odd = _mem(tmp_path / "odd")
    _raw(odd.findings_path, [_keyed("fd_x", status="weird")])
    got = odd.add_finding(_emission("fd_y", "hy_1", title, origin=O_A,
                                    dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_x" and got.status == "draft" and got.validator is None
    assert transition(_item(), "HUNT_POSITIVE", actor="engine", step=0,
                      finding=got).finding_id == "fd_x"


# === I749 same id = plain update ==============================================================

def test_i749_same_id_writes_are_plain_updates(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    memory = _mem(tmp_path / "polluted")
    _raw(memory.findings_path, [_keyed("fd_a"), _keyed("fd_b")])
    a, b = memory.findings()
    spy = _ReadSpy(memory, monkeypatch)
    before = memory.findings_path.read_bytes()
    spy.calls.clear()
    judged = memory.add_finding(replace(b, ts="", validator=CONFIRMED, status="validated"))
    assert spy.calls == []  # a transition by id reads NOTHING
    assert judged.id == "fd_b" and judged.status == "validated"
    after = memory.findings_path.read_bytes()
    assert after.startswith(before)
    added = [json.loads(ln) for ln in after[len(before):].decode("utf-8").splitlines()]
    assert [r["id"] for r in added] == ["fd_b"]
    assert {f.id: f for f in memory.findings()}["fd_a"] == a  # A untouched
    # a draft re-written under the EXISTING id A is appended under A, never redirected to B
    # (B is now the latest line of that class)
    rewritten = memory.add_finding(replace(a, ts="", evidence=Evidence(
        "raw/req_a2", "raw/a2", captured=True)))
    assert rewritten.id == "fd_a" and _lines(memory)[-1]["id"] == "fd_a"
    folded = {f.id: f for f in memory.findings()}
    assert folded["fd_a"].evidence.response_ref == "raw/a2"
    assert folded["fd_b"].status == "validated"
    # the 11-site flow, unchanged: a REAL vertical over the fake pipeline runtime — two hunt
    # passes (fresh endpoint each) merge, the validation writes its verdict under that id
    from test_pipeline import BASE, _deps

    deps, mem, _, http = _deps(tmp_path / "rt")

    def basket() -> Endpoint:
        return mem.add_endpoint(Endpoint(
            id=mem.new_id("ep"), ts="", method="GET", url=f"{BASE}/rest/basket/{{id}}",
            host="shop.test", path="/rest/basket/{id}", params=[{"name": "id", "in": "path"}],
            auth=True, source="test", tested_for=[]))

    with http, deps.logger:
        h1 = hunt_idor_one(deps, basket(), attacker="alice", victim="bob", id_pair=(10, 11))
        ep2 = basket()
        h2 = hunt_idor_one(deps, ep2, attacker="alice", victim="bob", id_pair=(10, 11))
        assert h1.finding is not None and h2.finding is not None
        assert h2.finding.id == h1.finding.id and len(mem.findings()) == 1
        v = validate_idor_one(deps, h2.finding, ep2, attacker="alice", victim="bob",
                              id_pair=(10, 11))
    assert v.finding is not None and v.finding.id == h1.finding.id
    (final,) = mem.findings()
    assert final.id == h1.finding.id and final.status == "validated"
    assert final.validator is not None and final.validator.verdict == "CONFIRMED"


# === I750 non-emissions never merged ==========================================================

def test_i750_non_draft_new_ids_are_plain_inserts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    memory = _mem(tmp_path)
    title = "Reflected XSS on /search [q]"
    base = _emit(memory, 1, "https://a.mirror.test/search", "xss", title)
    assert (base.origin, base.dedup_key) == (O_A, KEY_XSS_SEARCH_Q)
    spy = _ReadSpy(memory, monkeypatch)
    cases = [
        _emission("fd_v", "hy_1", title, status="validated", validator=CONFIRMED),
        _emission("fd_r", "hy_1", title, status="retracted", validator=REJECTED),
        _emission("fd_d", "hy_1", title, status="draft", validator=CONFIRMED),
        _emission("fd_n", "hy_1", title, status="validated", validator=None),
        _emission("fd_c", "hy_1", title, status="Draft"),
    ]
    for f in cases:
        got = memory.add_finding(f)
        assert got.id == f.id, f.id
        assert (got.origin, got.dedup_key) == (O_A, KEY_XSS_SEARCH_Q), f.id
    assert "findings.jsonl" not in spy.calls
    assert sorted(f.id for f in memory.findings()) == sorted(
        ["fd_1", "fd_v", "fd_r", "fd_d", "fd_n", "fd_c"])


# === I751 backward compatibility: legacy and polluted ledgers =================================

def test_i751_legacy_and_polluted_ledgers_load_and_are_never_rewritten(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    title = "Reflected XSS on /search [q]"
    url = "https://a.mirror.test/search"
    # (a) a v1 ledger (raw 11-key lines): a v1 record is NEVER a target
    v1 = _mem(tmp_path / "v1")
    _seed(v1, "v", url, "xss")
    legacy = replace(_emission("fd_v", "hy_v", title), ts="2023-11-14T22:13:20.000Z")
    _raw(v1.findings_path, [legacy.to_record()])
    assert len(legacy.to_record()) == 11
    prefix = v1.findings_path.read_bytes()
    first = _emit(v1, 2, url, "xss", title)
    assert first.id == "fd_2"  # inserted: the v1 record carries no key (never derived here)
    second = _emit(v1, 3, url, "xss", title)
    assert second.id == "fd_2"  # merged into the v2 record: at most ONE more per class
    assert v1.findings_path.read_bytes().startswith(prefix)
    assert sorted(f.id for f in v1.findings()) == ["fd_2", "fd_v"]
    assert {f.id: f for f in v1.findings()}["fd_v"] == legacy
    # (b) a POLLUTED ledger: 3 ids of one class (A, B validated, C), then a transition of A
    # written LAST => the new emission goes under A; B and C unchanged; no byte rewritten
    pol = _mem(tmp_path / "polluted")
    _seed(pol, "x", url, "xss")
    _raw(pol.findings_path, [
        _keyed("fd_a"), _keyed("fd_b", "validated", validator=CONFIRMED), _keyed("fd_c"),
        _keyed("fd_a", "retracted", validator=REJECTED, ts="2023-11-14T22:13:21.000Z")])
    loaded = {f.id: f for f in pol.findings()}
    assert sorted(loaded) == ["fd_a", "fd_b", "fd_c"]
    pre = pol.findings_path.read_bytes()
    pre_hyp, pre_ep = pol.hypotheses_path.read_bytes(), pol.endpoints_path.read_bytes()
    got = _emit(pol, 9, url, "xss", title, ref="r9")
    assert got.id == "fd_a" and got.status == "draft" and got.validator is None
    now = {f.id: f for f in pol.findings()}
    assert sorted(now) == ["fd_a", "fd_b", "fd_c"]  # NO new id
    assert now["fd_b"] == loaded["fd_b"] and now["fd_c"] == loaded["fd_c"]
    assert now["fd_a"].evidence.response_ref == "raw/r9"
    data = pol.findings_path.read_bytes()
    assert _sha(data[:len(pre)]) == _sha(pre)
    assert [json.loads(ln)["id"] for ln in data[len(pre):].decode().splitlines()] == ["fd_a"]
    # hypotheses / endpoints: only the scene's own appends
    hyp, ep = pol.hypotheses_path.read_bytes(), pol.endpoints_path.read_bytes()
    assert hyp.startswith(pre_hyp) and ep.startswith(pre_ep)
    assert [json.loads(ln)["id"] for ln in hyp[len(pre_hyp):].decode().splitlines()] == ["hy_9"]
    assert [json.loads(ln)["id"] for ln in ep[len(pre_ep):].decode().splitlines()] == ["ep_9"]
    # a second emission stays on A (stable after the first merge)
    assert _emit(pol, 10, url, "xss", title).id == "fd_a"
    # the choice is the id whose LAST line is latest — not the first id, not a first line
    mid = _mem(tmp_path / "polluted-mid")
    _raw(mid.findings_path, [
        _keyed("fd_a"), _keyed("fd_b"), _keyed("fd_c"),
        _keyed("fd_b", "validated", validator=CONFIRMED, ts="2023-11-14T22:13:21.000Z")])
    got = mid.add_finding(_emission("fd_e", "hy_1", title, origin=O_A,
                                    dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_b" and sorted(f.id for f in mid.findings()) == ["fd_a", "fd_b", "fd_c"]
    # (c) out-of-format keys / non-str origins are never targets; the FOLDED state decides
    odd = _mem(tmp_path / "odd")
    _raw(odd.findings_path, [
        _keyed("fd_k1", key="bh24:" + "a" * 23), _keyed("fd_k2", key="bh9:" + "a" * 24),
        _keyed("fd_k3", origin=1), _keyed("fd_k4", origin=None), _keyed("fd_k5", key=None)])
    got = odd.add_finding(_emission("fd_new", "hy_1", title, origin=O_A,
                                    dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_new" and len(odd.findings()) == 6
    hist = _mem(tmp_path / "history")
    # D first carried the class, then its LATEST line moved it to another key (hand edit):
    # only A matches in the folded state, although D's lines are later in the file
    _raw(hist.findings_path, [_keyed("fd_a"), _keyed("fd_d"),
                              _keyed("fd_d", key="bh24:" + "1" * 24)])
    got = hist.add_finding(_emission("fd_e", "hy_1", title, origin=O_A,
                                     dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_a"
    other = _mem(tmp_path / "other-origin")
    _raw(other.findings_path, [_keyed("fd_a"), _keyed("fd_b", origin=O_B)])
    got = other.add_finding(_emission("fd_e", "hy_1", title, origin=O_B,
                                      dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_b"  # origin AND key: the later same-key record of the OTHER origin
    # wins only for that origin
    got = other.add_finding(_emission("fd_f", "hy_1", title, origin=O_A,
                                      dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_a"
    # a record without a str id is ignored by the lookup (and the emission still lands)
    noid = _mem(tmp_path / "noid")
    _raw(noid.findings_path, [{**_keyed("fd_z"), "id": 7}, _keyed("fd_a")])
    got = noid.add_finding(_emission("fd_e", "hy_1", title, origin=O_A,
                                     dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_a"
    # ... and when the non-str-id record is the LATEST line of that class, it is still never a
    # target (it would win on line order if the str-id filter were missing)
    late = _mem(tmp_path / "noid-late")
    _raw(late.findings_path, [_keyed("fd_a"), {**_keyed("fd_z"), "id": 7}])
    got = late.add_finding(_emission("fd_e", "hy_1", title, origin=O_A,
                                     dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_a" and _lines(late)[-1]["id"] == "fd_a"
    assert sorted(str(f.id) for f in late.findings()) == ["7", "fd_a"]  # the ledger loads
    # (d) a corrupt MIDDLE line: the emission is inserted (fail-soft), never an exception
    bad = _mem(tmp_path / "corrupt")
    _raw(bad.findings_path, [_keyed("fd_a")])
    with bad.findings_path.open("ab") as fh:
        fh.write(b"{not json\n")
    _raw(bad.findings_path, [_keyed("fd_b")])
    pre = bad.findings_path.read_bytes()
    with pytest.raises(NoEvidence):  # NoEvidence first, before any read
        bad.add_finding(replace(_emission("fd_n", "hy_1", title, origin=O_A,
                                          dedup_key=KEY_XSS_SEARCH_Q),
                                evidence=Evidence("r", "s", captured=False)))
    assert bad.findings_path.read_bytes() == pre
    got = bad.add_finding(_emission("fd_e", "hy_1", title, origin=O_A,
                                    dedup_key=KEY_XSS_SEARCH_Q))
    assert got.id == "fd_e"
    data = bad.findings_path.read_bytes()
    assert data.startswith(pre) and json.loads(data[len(pre):])["id"] == "fd_e"
    with pytest.raises(ValueError):  # findings() keeps its behaviour (unchanged)
        bad.findings()
    # (e) a read error / a malformed record during the lookup => plain insert, never raises
    weird = _mem(tmp_path / "weird")

    def boom(_path: Path) -> list[dict[str, Any]]:
        raise OSError("unreadable")

    def malformed(_path: Path) -> list[Any]:
        return [["not", "a", "record"]]

    for n, reader in enumerate((boom, malformed)):
        monkeypatch.setattr(weird, "_read", reader)
        got = weird.add_finding(_emission(f"fd_{n}", "hy_1", title, origin=O_A,
                                          dedup_key=KEY_XSS_SEARCH_Q))
        assert got.id == f"fd_{n}"
    assert [ln["id"] for ln in _lines(weird)] == ["fd_0", "fd_1"]


# === I752 one ledger lock per write ===========================================================

def test_i752_lookup_and_append_share_one_ledger_lock(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    real_lock = ledger_mod.ledger_lock
    real_append = ledger_mod.append_jsonl
    real_compact = rotation_mod.compact_ledger

    @contextmanager
    def lock(target_dir: Path) -> Iterator[bool]:
        events.append("enter")
        with real_lock(target_dir) as held:
            yield held
        events.append("exit")

    def append(path: Path, record: Any, *, repair: bool) -> Any:
        events.append(f"append:{path.name}")
        return real_append(path, record, repair=repair)

    def compact(path: Path, **kw: Any) -> Any:
        events.append(f"compact:{path.name}")
        return real_compact(path, **kw)

    monkeypatch.setattr(ledger_mod, "ledger_lock", lock)
    monkeypatch.setattr(ledger_mod, "append_jsonl", append)
    monkeypatch.setattr(rotation_mod, "compact_ledger", compact)

    def traced(memory: Memory) -> None:
        real = memory._read

        def read(path: Path) -> list[dict[str, Any]]:
            events.append(f"read:{path.name}")
            return real(path)

        monkeypatch.setattr(memory, "_read", read)

    memory = _mem(tmp_path / "a")
    traced(memory)
    title = "Reflected XSS on /search [q]"
    url = "https://a.mirror.test/search"
    _seed(memory, 1, url, "xss")
    assert events == ["enter", "append:endpoints.jsonl", "exit",
                      "enter", "append:hypotheses.jsonl", "exit"]
    events.clear()
    first = memory.add_finding(_emission("fd_1", "hy_1", title))
    assert events == ["read:hypotheses.jsonl", "read:endpoints.jsonl",  # derivation: unlocked
                      "enter", "read:findings.jsonl", "append:findings.jsonl", "exit"]
    _seed(memory, 2, url, "xss")
    events.clear()
    merged = memory.add_finding(_emission("fd_2", "hy_2", title))
    assert merged.id == first.id
    assert events == ["read:hypotheses.jsonl", "read:endpoints.jsonl",
                      "enter", "read:findings.jsonl", "append:findings.jsonl", "exit"]
    events.clear()
    memory.add_finding(replace(merged, ts="", validator=CONFIRMED, status="validated"))
    assert events == ["enter", "append:findings.jsonl", "exit"]  # a transition: 0 read
    # size-triggered compaction runs under the SAME acquisition and keeps the folded state
    small = _mem(tmp_path / "b", rotate_max_bytes=1)
    traced(small)
    _seed(small, 1, url, "xss")
    small.add_finding(_emission("fd_1", "hy_1", title, ref="r1"))
    _seed(small, 2, url, "xss")
    events.clear()
    got = small.add_finding(_emission("fd_2", "hy_2", title, ref="r2"))
    assert got.id == "fd_1"
    assert events == ["read:hypotheses.jsonl", "read:endpoints.jsonl", "enter",
                      "read:findings.jsonl", "append:findings.jsonl",
                      "compact:findings.jsonl", "exit"]
    (only,) = small.findings()
    assert only.id == "fd_1" and only.evidence.response_ref == "raw/r2"
    assert [ln["id"] for ln in _lines(small)] == ["fd_1"]  # superseded lines folded away


# === I753 no deterministic regression =========================================================

def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _base_available() -> bool:
    probe = _git("cat-file", "-e", f"{BH24_HEAD}^{{commit}}")
    return probe is not None and probe.returncode == 0


def _show(rel: str, rev: str = BH24_HEAD) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _base_ledger(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """``memory/ledger.py`` of d0bb99b executed in a THROWAWAY module (the I705 pattern)."""
    name = "bughunter.memory._bh25_base_ledger"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.memory"
    module.__file__ = str(REPO / "src" / "bughunter" / "memory" / "ledger.py")
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show("src/bughunter/memory/ledger.py"), name, "exec"), module.__dict__)
    return module


def _distinct_scene(mod: Any, ws: Path) -> None:
    """K emissions of DISTINCT classes (+ solo, + no-origin, + transitions, + non-draft new
    ids) through ``mod.Memory``: the BH25 merge never fires, so the bytes must be d0bb99b's."""
    memory = mod.Memory(ws, clock=_Clock())
    rows = [(1, "https://a.mirror.test/search?q=1", "xss", "Reflected XSS on /search [q]"),
            (2, "https://b.mirror.test:8443/search", "xss", "Reflected XSS on /search [q]"),
            (3, "https://a.mirror.test/search", "xss", "Reflected XSS on /search [s]"),
            (4, "https://a.mirror.test/users/7", "idor", "IDOR on /users/7"),
            (5, "http://a.mirror.test/search", "xss", "Reflected XSS on /search [q]"),
            (6, "ftp://a.mirror.test/search", "xss", "Reflected XSS on /search [q]"),
            (7, "ftp://a.mirror.test/search", "xss", "Reflected XSS on /search [q]")]
    saved: dict[str, Any] = {}
    for n, url, family, title in rows:
        split = urlsplit(url)
        memory.add_endpoint(mod.Endpoint(id=f"ep_{n}", ts="", method="GET", url=url,
                                         host=split.hostname or "", path=split.path or "/"))
        memory.add_hypothesis(mod.Hypothesis(id=f"hy_{n}", ts="", endpoint_id=f"ep_{n}",
                                             family=family))
        saved[f"fd_{n}"] = memory.add_finding(mod.Finding(
            id=f"fd_{n}", ts="", hypothesis_id=f"hy_{n}", title=title, severity="LOW",
            cwe=["CWE-79"], wstg=[], repro_steps=[f"replay {n}"],
            evidence=mod.Evidence(f"raw/req_{n}", f"raw/resp_{n}", captured=True),
            validator=None, status="draft"))
    for n in range(2):  # solo: the hypothesis is absent
        saved[f"fd_s{n}"] = memory.add_finding(mod.Finding(
            id=f"fd_s{n}", ts="", hypothesis_id="hy_absent", title="Orphan", severity="LOW",
            cwe=[], wstg=[], repro_steps=[], evidence=mod.Evidence("raw/q", "raw/s",
                                                                   captured=True),
            validator=None, status="draft"))
    verdict = mod.ValidatorVerdict(verdict="CONFIRMED", independent=True, model_id="v",
                                   evidence_ref="raw/v")
    memory.add_finding(replace(saved["fd_1"], ts="", validator=verdict, status="validated"))
    memory.add_finding(replace(saved["fd_3"], ts="",
                               validator=replace(verdict, verdict="REJECTED"),
                               status="retracted"))
    # a non-draft NEW id of an existing class: a plain insert in both versions
    memory.add_finding(replace(saved["fd_1"], id="fd_8", ts="", dedup_key=None, origin=None,
                               validator=verdict, status="validated"))
    # a same-id draft rewrite: a plain update in both versions
    memory.add_finding(replace(saved["fd_2"], ts=""))


def test_i753_distinct_classes_are_byte_for_byte_d0bb99b(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import bughunter.memory as memory_pkg

    _distinct_scene(memory_pkg, tmp_path / "now")
    if not _base_available():
        pytest.skip("git history unavailable: d0bb99b is absent")
    _distinct_scene(_base_ledger(monkeypatch), tmp_path / "base")
    for name in ("findings.jsonl", "hypotheses.jsonl", "endpoints.jsonl"):
        now = (tmp_path / "now" / name).read_bytes()
        assert now and now == (tmp_path / "base" / name).read_bytes(), name
    assert len(Memory(tmp_path / "now").findings()) == 10


# === I754 no new semantics elsewhere ==========================================================

def test_i754_no_new_semantics_elsewhere() -> None:
    src = REPO / "src" / "bughunter"
    offenders: list[str] = []
    for path in sorted(src.rglob("*.py")):
        if "__pycache__" in path.parts or path == src / "memory" / "ledger.py":
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else "")
            if name == "add_finding" and (node.keywords or len(node.args) != 1):
                offenders.append(f"{path.relative_to(REPO)}:{node.lineno}")
    assert offenders == []
    sig = inspect.signature(Memory.add_finding)
    assert list(sig.parameters) == ["self", "f"]
    assert sig.parameters["f"].annotation in ("Finding", Finding)
    assert sig.return_annotation in ("Finding", Finding)
    if not _base_available():
        pytest.skip("git history unavailable: d0bb99b is absent (the AST leg above holds)")
    exclude = ":(" + "exclude)"  # split: this file never carries the pathspec literally
    quiet = _git("diff", "--quiet", BH24_HEAD, "--", "src/",
                 f"{exclude}src/bughunter/memory/ledger.py")
    assert quiet is not None and quiet.returncode == 0


# === I755 perimeter / compensation (git; skipped without d0bb99b) =============================

LEDGER = "src/bughunter/memory/ledger.py"
NEW_TEST = "tests/test_finding_idempotency.py"
# per touched test file: (AMENDED definitions, ADDED definitions) — PLAN §BH25.9 T-1…T-9
TEST_TOUCHES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "tests/test_equiv_cmdi.py": (frozenset({"_draft"}), frozenset()),
    "tests/test_equiv_csrf.py": (frozenset({"_draft"}), frozenset()),
    "tests/test_equiv_sqli.py": (frozenset({"_draft"}), frozenset()),
    "tests/test_equiv_xss.py": (frozenset({"_draft"}), frozenset()),
    "tests/test_kill_late.py": (
        frozenset({"test_outside_the_loop_an_mcp_handler_keeps_its_error"}), frozenset()),
    "tests/test_llm_stop.py": (
        frozenset({"test_a_stop_during_an_mcp_validate_keeps_the_judged_drafts"}),
        frozenset()),
    "tests/test_hunter_toolbelt.py": (frozenset({
        "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set",
        "test_i672_signal_object_and_json_string_give_identical_results",
        "test_i672_relative_and_absolute_refs_map_under_raw_dir_not_cwd",
        "test_i672_boolean_and_timing_accept_with_all_four_refs_as_handles"}), frozenset()),
    "tests/test_availability_breaker.py": (
        frozenset({"test_i660_d_the_existing_csrf_tests_are_untouched"}), frozenset()),
    "tests/test_multihost_dedup.py": (frozenset({
        "test_i735_emission_populates_and_emitted_equals_recomputed",
        "test_i739_cli_report_renders_one_entry_per_class",
        "test_i743_perimeter_definitions_imports_and_test_touches_are_exact",
        "test_i743_b_tripwire_excludes_are_the_declared_multiset"}),
        frozenset({"BH24_HEAD"})),
}


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I654 / I688 / I715 / I729 / I743 helper, copied locally)."""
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


def _touched() -> Iterator[tuple[str, frozenset[str], frozenset[str]]]:
    yield LEDGER, frozenset({"Memory"}), frozenset()
    for rel, (amended, added) in TEST_TOUCHES.items():
        yield rel, amended, added


def test_i755_perimeter_definitions_imports_and_test_touches_are_exact() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: d0bb99b is absent")
    allowed = {"PLAN.md", LEDGER, NEW_TEST, *TEST_TOUCHES}
    changed = _names("diff", "--name-only", BH24_HEAD)  # base vs the WORKING TREE
    assert changed <= allowed, changed - allowed
    assert LEDGER in changed  # never stale
    assert _names("diff", "--name-only", BH24_HEAD, "--", "src/") == {LEDGER}
    assert _names("diff", "--name-only", "--diff-filter=AR", BH24_HEAD, "--", "src/") == set()
    untracked = _names("ls-files", "--others", "--exclude-standard", "--", "src/", "tests/")
    assert untracked <= {NEW_TEST}, untracked  # before the commit: the new file only
    quiet = _git("diff", "--quiet", BH24_HEAD, "--", "tests/golden", "tests/fixtures",
                 "tests/conftest.py", "tests/_campaign_fakes.py", "packaging", "README.md",
                 ".claude", "models", "src/bughunter/AGENTS.md")
    assert quiet is not None and quiet.returncode == 0
    for rel, amended, added in _touched():
        base_src = _show(rel)
        now_src = (REPO / rel).read_text(encoding="utf-8")
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k: v for k, v in base.items() if k not in amended} == {
            k: now[k] for k in base if k not in amended}, rel
        assert all(now[k] != base[k] for k in amended), rel  # never stale
        assert _imports(now_src) == _imports(base_src), rel


def test_i755_b_tripwire_touches_are_commented_and_add_no_exclude() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: d0bb99b is absent")
    pattern = re.compile(r'"(:\(' + r'exclude\)[^"]*)"')
    for rel in TEST_TOUCHES:
        diff = _git("diff", "-U0", BH24_HEAD, "--", rel)  # base vs the WORKING TREE
        assert diff is not None and diff.returncode == 0, rel
        lines = diff.stdout.decode("utf-8").splitlines()
        added = [ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")]
        removed = [ln[1:] for ln in lines if ln.startswith("-") and not ln.startswith("---")]
        assert added, rel  # never stale

        def excludes(chunk: list[str]) -> Counter[str]:
            return Counter(m for ln in chunk for m in pattern.findall(ln))

        assert excludes(added) - excludes(removed) == Counter(), rel
        assert any("BH25 (PLAN §BH25.9)" in ln for ln in added), rel  # every touch commented
