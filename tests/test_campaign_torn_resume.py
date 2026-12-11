"""S1.5-1 — crash recovery acceptance (PLAN §S1.5.1, §S1.5.5 I21/I22/I23).

Through the real ``bughunter.cli.main([...])``: a campaign is killed in the middle of a hunt,
then every ledger it touches — ``endpoints`` / ``hypotheses`` / ``findings.jsonl`` AND
``campaign.jsonl`` / ``checkpoints.jsonl`` — is left with a record cut in the middle. ``campaign
resume`` must then behave exactly like the run without tearing (same exit codes, same final
statuses; only the item whose draft was torn is hunted again), raise nothing and leave every
file repaired. A corrupt MIDDLE line fails loud and leaves the memory ledgers untouched. Each
store append is fsync-ed. Only the live-infra seams are stubbed (provider, tokenizer, HTTP
transport, guard rate); verticals are the scripted ``FakeVertical`` (benign IDOR-style
placeholders, no payload); the autouse fixture refuses any socket (I9).
"""

from __future__ import annotations

import json
import os
import socket
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from _campaign_fakes import FakeVertical
from bughunter import cli, config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_INTERRUPTED,
    CampaignStore,
    Checkpoint,
)
from bughunter.campaign.model import Transition, WorkItem
from bughunter.campaign.transitions import transition
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.memory import Evidence, Finding
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient

TARGET = "shop.example"
CARD = str(Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml")
ASSETS = ["shop.example", "*.shop.example"]
MEMORY_LEDGERS = ("endpoints.jsonl", "hypotheses.jsonl", "findings.jsonl")
CAMPAIGN_LEDGERS = ("campaign.jsonl", "checkpoints.jsonl")
MARK = "tornmarker"
# What a kill -9 in the middle of an append leaves behind: a record cut mid-way.
FRAGMENTS = {
    "endpoints.jsonl": b'{"auth": true, "host": "shop.example", "id": "ep_' + MARK.encode()
                       + b'", "method": "GE',
    "hypotheses.jsonl": b'{"agent": "hunter", "endpoint_id": "ep_1", "family": "idor", '
                        b'"id": "hy_' + MARK.encode() + b'", "rationale": "obj',
    "campaign.jsonl": b'{"type": "work_item", "id": "wi_' + MARK.encode() + b'", "sta',
    "checkpoints.jsonl": b'{"type": "checkpoint", "id": "ck_' + MARK.encode() + b'", "ga',
}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign crash-resume test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


class _Brain:
    """Scripted model (never used for ranking here: --no-surface)."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        return CompletionResult(
            text=json.dumps({"thought": "rank", "action": {"tool": "final",
                                                           "args": {"ranking": []}}}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


@dataclass
class Rig:
    vertical: FakeVertical = field(default_factory=lambda: FakeVertical("idor"))
    http_requests: list[str] = field(default_factory=list)


@pytest.fixture
def rig(monkeypatch: pytest.MonkeyPatch) -> Rig:
    r = Rig()

    def handle(request: httpx.Request) -> httpx.Response:
        r.http_requests.append(str(request.url))
        return httpx.Response(404)

    transport = httpx.MockTransport(handle)

    def fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=transport))

    def fast_guard(scope: Any, target: str) -> ScopeGuard:
        return ScopeGuard(scope.assets,
                          ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100))

    monkeypatch.setattr(cli, "make_provider", lambda card: _Brain())
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", fake_http)
    monkeypatch.setattr(config, "build_guard", fast_guard)
    monkeypatch.setattr(cli, "build_verticals", lambda accounts, **kw: [r.vertical])
    return r


def _use_state(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(root))
    scope = config.scope_path(TARGET)
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.write_text(json.dumps({"assets": ASSETS, "exclusions": []}), encoding="utf-8")


def campaign(*args: str, model: bool = True) -> int:
    return cli.main([*(["--model", CARD] if model else []), "campaign", *args])


def tdir() -> Path:
    return config.target_dir(TARGET)


def _meta_id() -> str:
    data = json.loads((tdir() / "campaign.json").read_text(encoding="utf-8"))
    return str(data["id"])


def _pending() -> Checkpoint:
    ck = CampaignStore(tdir()).pending_checkpoint(_meta_id())
    assert ck is not None
    return ck


def _paused_after_crash(rig: Rig) -> list[int]:
    """run -> approve -> resume killed right after the hunter's draft (exit 130)."""
    rig.vertical.hunts = {"/a": ["crash-after-draft", "positive"]}
    codes = [campaign("run", TARGET, "--skip-recon", "--no-surface",
                      "--gates", "before_hunt,before_report")]
    assert _pending().gate == "before_hunt"
    codes.append(campaign("approve", TARGET, _pending().id, "--all", model=False))
    codes.append(campaign("resume", TARGET))
    return codes


def _tear_everything() -> None:
    """Cut the draft (last findings line) in the middle; leave a half-written record at the
    end of every other ledger."""
    findings = tdir() / "findings.jsonl"
    data = findings.read_bytes()
    start = data.rstrip(b"\n").rfind(b"\n") + 1
    last = data[start:]
    assert b'"status": "draft"' in last
    findings.write_bytes(data[:start] + last[: len(last) // 2])
    for name, fragment in FRAGMENTS.items():
        with (tdir() / name).open("ab") as fh:
            fh.write(fragment)


def _finish(codes: list[int]) -> dict[str, Any]:
    codes.append(campaign("resume", TARGET))
    assert _pending().gate == "before_report"
    codes.append(campaign("approve", TARGET, _pending().id, "--all", model=False))
    codes.append(campaign("resume", TARGET))
    store = CampaignStore(tdir())
    items = store.items(_meta_id())
    return {
        "codes": codes,
        "statuses": {i.key: i.status for i in items},
        "state": json.loads((tdir() / "campaign.json").read_text(encoding="utf-8"))["state"],
        "confirmed_findings": sum(1 for i in items if i.finding_id is not None),
        "reports": sorted(p.name.split("-", 1)[1] for p in (tdir() / "reports").iterdir()),
    }

_NEEDS_PROC_FD = pytest.mark.skipif(
    not Path("/proc/self/fd").exists(), reason="fsync spy resolves fds via /proc/self/fd (Linux)"
)



def test_torn_ledgers_then_resume_is_a_clean_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rig: Rig,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Reference run: same story, nothing torn.
    _use_state(monkeypatch, tmp_path / "clean")
    reference = _finish(_paused_after_crash(rig))
    assert reference["codes"] == [EXIT_CHECKPOINT, EXIT_DONE, EXIT_INTERRUPTED,
                                  EXIT_CHECKPOINT, EXIT_DONE, EXIT_DONE]
    assert len(rig.vertical.hunt_calls) == 1               # reconciled from the durable draft
    assert "torn last line" not in capsys.readouterr().err  # nothing torn, nothing noted

    # Same story, every ledger torn after the kill.
    rig.vertical = FakeVertical("idor")
    _use_state(monkeypatch, tmp_path / "torn")
    codes = _paused_after_crash(rig)
    before = {name: (tdir() / name).read_bytes() for name in (*MEMORY_LEDGERS,
                                                              *CAMPAIGN_LEDGERS)}
    _tear_everything()
    capsys.readouterr()
    torn = _finish(codes)

    assert torn == reference                               # same exits, statuses, report
    assert len(rig.vertical.hunt_calls) == 2               # only the torn draft is re-hunted
    assert len(rig.vertical.validate_calls) == 1
    assert rig.http_requests == []
    err = capsys.readouterr().err
    for name in (*MEMORY_LEDGERS, *CAMPAIGN_LEDGERS):
        assert f"{name}: torn last line" in err            # noted by the engine
        data = (tdir() / name).read_bytes()
        assert data.endswith(b"\n") and MARK.encode() not in data
        assert all(isinstance(json.loads(x), dict) for x in data.splitlines())
        if name != "findings.jsonl":
            assert data.startswith(before[name])           # complete records byte for byte
    findings = (tdir() / "findings.jsonl").read_bytes()
    draft_line = before["findings.jsonl"].rstrip(b"\n").rsplit(b"\n", 1)[-1]
    assert draft_line not in findings                      # the torn draft never came back
    assert findings.startswith(before["findings.jsonl"][: -len(draft_line) - 1])


@pytest.mark.parametrize("name", [*CAMPAIGN_LEDGERS, *MEMORY_LEDGERS])
def test_corrupt_middle_line_fails_loud_and_memory_is_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rig: Rig, name: str
) -> None:
    _use_state(monkeypatch, tmp_path / "state")
    _paused_after_crash(rig)
    path = tdir() / name
    corrupt = FRAGMENTS.get(name, FRAGMENTS["campaign.jsonl"])
    path.write_bytes(corrupt + b"\n" + path.read_bytes())   # a cut record, NOT the last line
    memory_before = {n: (tdir() / n).read_bytes() for n in MEMORY_LEDGERS}
    campaign_before = (tdir() / "campaign.jsonl").read_bytes()
    with pytest.raises(ValueError):
        campaign("resume", TARGET)
    assert {n: (tdir() / n).read_bytes() for n in MEMORY_LEDGERS} == memory_before
    assert path.read_bytes().startswith(corrupt + b"\n")   # never "repaired"
    if name == "campaign.jsonl":
        assert path.read_bytes() == campaign_before


@_NEEDS_PROC_FD
def test_every_store_append_is_fsynced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rig: Rig
) -> None:
    _use_state(monkeypatch, tmp_path / "state")
    synced: dict[str, int] = {}
    dirs: list[str] = []
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        name = Path(os.readlink(f"/proc/self/fd/{fd}")).name
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            dirs.append(name)
        else:
            synced[name] = synced.get(name, 0) + 1
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    _finish(_paused_after_crash(rig))
    for name in (*CAMPAIGN_LEDGERS, *MEMORY_LEDGERS):
        appended = len((tdir() / name).read_bytes().splitlines())
        assert synced[name] == appended, name              # one file fsync per append
    assert dirs.count(f"bughunter_{TARGET}") >= len(CAMPAIGN_LEDGERS) + len(MEMORY_LEDGERS)


# --- I21 (store): repairing a tail never revives a forged record nor admits a stale put -----

def _draft() -> Finding:
    return Finding(id="fd_1", ts="", hypothesis_id="hy_1", title="t", severity="LOW",
                   cwe=[], wstg=[], repro_steps=[],
                   evidence=Evidence("raw/a", "raw/b", captured=True), validator=None,
                   status="draft")


def test_repair_then_stale_put_is_still_refused(tmp_path: Path) -> None:
    store = CampaignStore(tmp_path / "t")
    with store.lock():
        a = store.put(WorkItem(
            id=store.new_id("wi"), ts="", campaign_id="cp_1", kind="endpoint",
            key="idor:GET:/rest/basket/{id}:id", ref_id="ep_1", family="idor",
            status="to_hunt", approved_by="ck_1", source="config",
            last=Transition(src=None, dst="to_hunt", event="CREATED", reason="CREATED",
                            actor="engine", step=0)), create=True)
        forged = a.to_record() | {"status": "confirmed", "finding_id": "fd_1"}
        line = json.dumps(forged, sort_keys=True).encode()
        with store.campaign_path.open("ab") as fh:
            fh.write(line[: len(line) - 3])                # a forged record, torn
        assert store.items("cp_1") == [a]                  # ignored on read
        b = store.put(transition(a, "HUNT_POSITIVE", actor="engine", step=1,
                                 finding=_draft()))         # repairs the tail, then appends
        data = store.campaign_path.read_bytes()
        assert b'"confirmed"' not in data and data.endswith(b"\n")
        assert [json.loads(x)["status"] for x in data.splitlines()] == ["to_hunt",
                                                                        "to_validate"]
        with pytest.raises(ValueError):                    # built from the stale `a`
            store.put(transition(a, "HUNT_NEGATIVE", actor="engine", step=2, feedback="f"))
        assert store.campaign_path.read_bytes() == data
        assert store.items("cp_1") == [b]


# --- I22: every whole-file rewrite = tmp fsync, os.replace, then fsync of the directory -----

@_NEEDS_PROC_FD
def test_whole_file_rewrites_fsync_the_directory_after_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rig: Rig
) -> None:
    _use_state(monkeypatch, tmp_path / "state")
    events: list[tuple[str, str]] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
        events.append((kind, Path(os.readlink(f"/proc/self/fd/{fd}")).name))
        real_fsync(fd)

    def replace(src: Any, dst: Any) -> None:
        events.append(("replace", f"{Path(src).name}>{Path(dst).name}"))
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    rig.vertical.hunts = {"/a": ["positive"]}
    assert campaign("run", TARGET, "--skip-recon", "--gates", "before_report") == (
        EXIT_CHECKPOINT)
    assert campaign("approve", TARGET, _pending().id, "--all", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_DONE

    cid = _meta_id()
    replaced: set[str] = set()
    for i, (kind, what) in enumerate(events):
        if kind != "replace":
            continue
        src, dst = what.split(">")
        replaced.add(dst)
        assert src == f".{dst}.tmp"
        assert events[i - 1] == ("file", src)              # tmp durable BEFORE the rename
        parent = "reports" if dst.startswith(f"{cid}-") else f"bughunter_{TARGET}"
        assert events[i + 1] == ("dir", parent)            # the rename made durable
    assert {"campaign.json", "surface.json", f"{cid}-01.md", f"{cid}-01.json"} <= replaced
    surface = (tdir() / "surface.json").read_bytes()       # same bytes as before S1.5-1
    assert surface == json.dumps(json.loads(surface), indent=2, ensure_ascii=False).encode()
