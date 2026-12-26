"""S3-0 — golden of ``recon`` and ``campaign run`` WITHOUT Burp, recorded on the code BEFORE
any Burp code (PLAN §S3.9 I46, §S3.10; nothing under ``src/`` changed by this unit).

S3-1..S3-4 add a read-only Burp MCP client that is OFF by default: with no ``--burp`` flag,
no ``burp …`` command and no Burp config, every command must stay byte-for-byte what it is
today. This golden pins, through the REAL ``bughunter.cli.main([...])`` and per command:

* ``campaign.json`` (whole file: today's ``CampaignConfig`` keys, no ``burp_history``) and
  every other state file the command created, appended to or rewrote — ``endpoints.jsonl``
  appends (scope filtering of the recon, what a re-run appends), ``campaign.jsonl``,
  ``checkpoints.jsonl``, ``campaign_cards.jsonl``, ledgers, trajectories, raw evidence,
  reports; ids / timestamps / run ids / latencies / tmp roots normalised (placeholders
  numbered in order of first appearance, so the PLAN's "hors ``id``/``ts``" holds while an
  extra or missing id still shows);
* how many times each per-command seam was built (provider per card id, ``make_counter``,
  ``config.build_guard``, ``HttpClient``, ``TrajectoryLogger``) — and, as a forward hook for
  I46, ``cli._burp_client_factory`` (absent today; S3-1 introduces it): a counting, raising
  spy installed with ``raising=False``, self-arming once ``bughunter.integrations`` exists
  (the factory name must then exist in cli). Name-independent tripwires back it up: any
  real ``subprocess.Popen`` or ``httpx.HTTPTransport`` construction, or ``HttpClient`` built
  with extra kwargs (e.g. a proxy/client), is counted and fails the golden;
* every provider request (``CompletionRequest`` + the HTTP POST of the real provider), every
  request to the target (``MockTransport``) and every argv of the fake recon runner;
* stdout AND stderr (a Burp "unavailable" note must not appear when Burp is off);
* the sha256 of each static prompt part (AGENTS.md, skills, manifest, tool catalogues).

Scenarios (IDOR only, benign placeholder data, no payload anywhere):

1. ``recon files.example`` twice (the second run pins what a re-run appends to the ledger), with
   a wildcard asset, a host exclusion and a URL-path exclusion: the fake ``katana`` "finds"
   in-scope paths, a duplicate, a query string, an excluded path, an excluded host, an
   in-scope sibling host and an out-of-scope host;
2. ``campaign run shop.example`` (wildcard + excluded host; recon discovers an in-scope
   sibling host => a recon asset behind ``after_recon``), every pending checkpoint approved
   with ``--all`` and followed by ``campaign resume`` until done, then ``campaign status``.

Technique and helpers are those of the S2-0 golden (``test_routing_single_card_golden``,
reused, not modified): the rig, ``_install`` seams, the recording provider on a
``MockTransport`` LLM, the uuid counter, the ``Normaliser``, the request / file-change
renderers and the static prompt parts. Local to this module: the scope with exclusions (the
counted guard honours them through the real ``config.build_policy``), a richer fake
``katana``, stderr / target-request / runner-argv recording, ``cwd`` moved to ``tmp_path``
(no ``.env`` of the checkout is read) and ``BUGHUNTER_BURP_CONFIG`` removed from the env.
Only ``shop.example/.campaign.lock`` (pid + ts) is outside the golden.

Regenerate ONLY on purpose (never in the gate):
``BUGHUNTER_REGEN_GOLDEN=1 uv run pytest tests/test_burp_off_golden.py``. With the switch
set the file is rewritten and the test fails on purpose; without it any difference — or a
missing golden — fails.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import os
import socket
import subprocess
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

import bughunter.orchestrator.recon_pipeline as recon_pipeline
from bughunter import cli, config
from bughunter.campaign import EXIT_CHECKPOINT, EXIT_DONE
from bughunter.security import Scope, ScopeGuard
from bughunter.tools.recon.external import CommandResult
from test_routing_single_card_golden import (
    CAMPAIGN,
    CARD_ID,
    CARD_YAML,
    Normaliser,
    Rig,
    _Call,
    _dump,
    _file_changes,
    _http,
    _install,
    _pending_checkpoint,
    _request,
    _setup_target,
    _static_parts,
    model_flags,
)

_GOLDEN = Path(__file__).resolve().parent / "golden" / "burp_off.json"
_REGEN_ENV = "BUGHUNTER_REGEN_GOLDEN"

RECON = "files.example"
SCOPES: dict[str, dict[str, list[str]]] = {
    RECON: {"assets": [RECON, f"*.{RECON}"],
            "exclusions": [f"private.{RECON}", f"https://{RECON}/admin"]},
    CAMPAIGN: {"assets": [CAMPAIGN, f"*.{CAMPAIGN}"], "exclusions": [f"admin.{CAMPAIGN}"]},
}
# What the fake katana "finds" when it crawls a given URL (benign placeholder paths only).
CRAWL: dict[str, list[str]] = {
    f"https://{RECON}/": [
        f"https://{RECON}/api/notes/12",
        f"https://{RECON}/api/notes/12",              # duplicate in one crawl
        f"https://{RECON}/search?q=report&page=2",    # query string
        f"https://{RECON}/admin/users",               # excluded URL path
        f"https://cdn.{RECON}/static/app.js",          # in-scope sibling host
        f"https://private.{RECON}/x",                  # excluded host
        "https://elsewhere.example/y",                 # out of scope
    ],
    f"https://{CAMPAIGN}/": [
        f"https://{CAMPAIGN}/api/notes/10",
        f"https://app.{CAMPAIGN}/api/profile/21",      # in-scope sibling => recon asset
        f"https://admin.{CAMPAIGN}/panel",             # excluded host
        "https://elsewhere.example/z",                 # out of scope
    ],
    f"https://app.{CAMPAIGN}/": [f"https://app.{CAMPAIGN}/api/notes/11"],
}
# pid + ts; every other file is recorded
SKIPPED_FILES = {f"state/bughunter_{CAMPAIGN}/.campaign.lock"}
BURP_ENV = "BUGHUNTER_BURP_CONFIG"
MAX_GATES = 8  # bound on the approve/resume loop (a stuck campaign fails, never spins)


# --- local seams (on top of the S2-0 rig) ------------------------------------------------

class _Runner:
    """Only ``katana`` exists; it "finds" the placeholder URLs of ``CRAWL``."""

    def __init__(self, argvs: list[list[str]]) -> None:
        self._argvs = argvs

    def available(self, tool: str) -> bool:
        return tool == "katana"

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None,
            cwd: str | None = None) -> CommandResult:
        self._argvs.append(list(argv))
        url = argv[argv.index("-u") + 1]
        out = "".join(f"{u}\n" for u in CRAWL.get(url, []))
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


@dataclass
class World:
    tmp_root: Path
    state_root: Path
    rig: Rig
    argvs: list[list[str]]


def _install_burp_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    state_root = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state_root))
    monkeypatch.delenv(BURP_ENV, raising=False)
    tmp_path.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(tmp_path)  # load_dotenv() reads ./.env: never the checkout's
    rig, argvs = Rig(), list[list[str]]()
    _install(monkeypatch, rig)

    def guard(scope: Scope, target: str) -> ScopeGuard:
        # The REAL exclusion classification (build_policy), deterministic identity / rate.
        rig.bump("build_guard")
        policy = dataclasses.replace(config.build_policy(scope), required_user_agent="t/1.0",
                                     required_headers=[], requests_per_second=100)
        return ScopeGuard(scope.assets, policy)

    def burp_client_factory(*_a: object, **_k: object) -> object:
        rig.bump("burp_client")
        raise AssertionError("a Burp client was built without any Burp flag/config")

    monkeypatch.setattr(config, "build_guard", guard)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: _Runner(argvs))
    # I46 hook: absent before S3-1 (raising=False), counted once it exists.
    if importlib.util.find_spec("bughunter.integrations") is not None:
        # self-arming: once the Burp package exists, the frozen hook name must exist too
        assert hasattr(cli, "_burp_client_factory"), "PLAN §S3.3: cli._burp_client_factory"
    monkeypatch.setattr(cli, "_burp_client_factory", burp_client_factory, raising=False)

    def tripwire(key: str) -> Any:
        # name-independent: no real subprocess / real httpx transport in a Burp-off run
        def init(*_a: object, **_k: object) -> None:
            rig.bump(key)
            raise AssertionError(f"{key} built in a Burp-off run")
        return init

    monkeypatch.setattr(subprocess.Popen, "__init__", tripwire("subprocess.Popen"))
    monkeypatch.setattr(httpx.HTTPTransport, "__init__", tripwire("httpx.HTTPTransport"))
    seam_http: Any = vars(cli)["HttpClient"]  # the S2-0 rig's counted seam

    def http(guard: ScopeGuard, **kw: Any) -> Any:
        if kw:  # today cli builds HttpClient(guard): any extra kwarg (proxy/client) shows
            rig.bump(f"HttpClient:{','.join(sorted(kw))}")
        return seam_http(guard, **kw)

    monkeypatch.setattr(cli, "HttpClient", http)
    for target, scope in SCOPES.items():
        _setup_target(target, scope["assets"])  # benign IDOR accounts.json
        config.scope_path(target).write_text(json.dumps(scope), encoding="utf-8")
    return World(tmp_path, state_root, rig, argvs)


# --- recording ---------------------------------------------------------------------------

@dataclass
class _Step:
    argv: list[str]
    exit: int
    stdout: str
    stderr: str
    built: dict[str, int]
    calls: list[_Call]
    target_requests: list[str]
    runner_argvs: list[list[str]]
    before: dict[str, bytes]
    after: dict[str, bytes]


@dataclass
class Recording:
    world: World
    recon: list[_Step]
    campaign: list[_Step]
    card_flags: list[str]


def _files(root: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and p.relative_to(root).as_posix() not in SKIPPED_FILES}


def record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
           capsys: pytest.CaptureFixture[str]) -> Recording:
    """Run both Burp-less scenarios through ``cli.main`` and return the raw recording."""
    world = _install_burp_off(tmp_path, monkeypatch)
    card_path = tmp_path / "cards" / "golden.yaml"
    card_path.parent.mkdir(parents=True, exist_ok=True)
    card_path.write_text(CARD_YAML, encoding="utf-8")
    rig = world.rig
    capsys.readouterr()

    def step(argv: list[str]) -> _Step:
        before = _files(world.tmp_root)
        n_calls, n_target, n_argv = len(rig.calls), len(rig.target_requests), len(world.argvs)
        rig.built.clear()
        code = cli.main(argv)
        out = capsys.readouterr()
        return _Step(argv, code, out.out, out.err, dict(rig.built), rig.calls[n_calls:],
                     rig.target_requests[n_target:], world.argvs[n_argv:], before,
                     _files(world.tmp_root))

    llm = model_flags(card_path)
    recon = [step(["recon", RECON]), step(["recon", RECON])]
    campaign = [step([*llm, "campaign", "run", CAMPAIGN])]
    for _ in range(MAX_GATES):
        if campaign[-1].exit != EXIT_CHECKPOINT:
            break
        campaign.append(step(["campaign", "approve", CAMPAIGN, _pending_checkpoint(), "--all"]))
        campaign.append(step([*llm, "campaign", "resume", CAMPAIGN]))
    campaign.append(step(["campaign", "status", CAMPAIGN]))
    return Recording(world, recon, campaign, llm)


def snapshot(rec: Recording) -> dict[str, Any]:
    """The comparable, normalised view of a recording (what the golden file stores)."""
    statics = _static_parts()
    norm = Normaliser(rec.world.tmp_root, rec.world.state_root, statics)
    n, flags_text = len(rec.card_flags), " ".join(rec.card_flags)

    def text(s: str) -> list[str]:
        return norm.text(s.replace(flags_text, "<CARD_FLAGS>")).splitlines()

    def one(s: _Step) -> dict[str, Any]:
        head = ["<CARD_FLAGS>"] if s.argv[:n] == rec.card_flags else [
            norm.text(x) for x in s.argv[:n]]
        return {
            "argv": [*head, *(norm.text(x) for x in s.argv[n:])],
            "exit": s.exit,
            "built": dict(sorted(s.built.items())),
            "requests": [
                {"card_id": c.card_id, "request": _request(c.request, norm),
                 "http": [_http(url, body, c.request, norm) for url, body in c.http]}
                for c in s.calls
            ],
            "target_requests": [norm.text(r) for r in s.target_requests],
            "runner_argvs": [[norm.text(a) for a in argv] for argv in s.runner_argvs],
            "files": _file_changes(s.before, s.after, norm),
            "stdout": text(s.stdout),
            "stderr": text(s.stderr),
        }

    return {"static_prompt_parts": {k: hashlib.sha256(v.encode("utf-8")).hexdigest()
                                    for k, v in sorted(statics)},
            "recon": [one(s) for s in rec.recon],
            "campaign": [one(s) for s in rec.campaign]}


def compare_with_golden(snap: dict[str, Any]) -> None:
    """Assert ``snap`` equals the golden, command by command, then as a whole."""
    assert _GOLDEN.exists(), f"missing golden {_GOLDEN}; record it with {_REGEN_ENV}=1"
    expected = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    assert snap.get("static_prompt_parts") == expected.get("static_prompt_parts"), (
        f"a static prompt part (AGENTS.md / skill / manifest / tool catalogue) changed: "
        f"its placeholder hides the bytes, the sha256 in {_GOLDEN.name} does not")
    for scenario in ("recon", "campaign"):
        got, want = snap.get(scenario, []), expected.get(scenario, [])
        assert [s["argv"] for s in got] == [s["argv"] for s in want], scenario
        for i, (g, w) in enumerate(zip(got, want, strict=True)):
            for key in sorted(set(g) | set(w)):
                assert g.get(key) == w.get(key), (
                    f"{scenario}[{i}] {' '.join(w['argv'])}: {key} drifted from {_GOLDEN.name}")
    assert snap == {k: v for k, v in expected.items() if not k.startswith("_")}


# --- tests ---------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in the Burp-off golden")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def recording(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
              capsys: pytest.CaptureFixture[str]) -> Iterator[Recording]:
    yield record(tmp_path, monkeypatch, capsys)


def test_burp_off_matches_golden(recording: Recording) -> None:
    snap = snapshot(recording)
    if os.environ.get(_REGEN_ENV) == "1":
        doc = ("S3-0 Burp-off golden (tests/test_burp_off_golden.py), recorded before any "
               "Burp code; PLAN §S3.9 I46, §S3.10. Regenerate only on purpose: "
               f"{_REGEN_ENV}=1 uv run pytest tests/test_burp_off_golden.py")
        _GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        _GOLDEN.write_text(_dump({"_doc": doc, **snap}), encoding="utf-8")
        pytest.fail(f"{_GOLDEN.name} regenerated ({_REGEN_ENV}=1); unset it and re-run")
    compare_with_golden(snap)


def test_recording_is_deterministic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture[str]) -> None:
    # Two independent recordings (other tmp roots, fresh ids) normalise identically: the
    # golden comparison can only fail on a real behaviour change.
    first = snapshot(record(tmp_path / "a", monkeypatch, capsys))
    second = snapshot(record(tmp_path / "b", monkeypatch, capsys))
    assert first == second


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_recorded_behaviour_is_the_burp_off_baseline(recording: Recording) -> None:
    # Sanity on what was recorded (independent of the golden bytes), so a regenerated
    # golden cannot quietly encode a broken or Burp-touched baseline.
    root = recording.world.state_root
    steps = [*recording.recon, *recording.campaign]
    assert all("burp_client" not in s.built for s in steps)          # I46: zero construction
    assert not any("burp" in p.relative_to(root).as_posix().lower()  # no burp/ file
                   for p in root.rglob("*"))
    # recon: deterministic, no LLM, exit 0; only in-scope, non-excluded endpoints
    first, second = recording.recon
    assert (first.exit, second.exit, first.calls, second.calls) == (0, 0, [], [])
    endpoints = _jsonl(root / f"bughunter_{RECON}" / "endpoints.jsonl")
    hosts = {e["host"] for e in endpoints}
    assert hosts == {RECON, f"cdn.{RECON}"}
    assert not any(e["path"].startswith("/admin") for e in endpoints)
    assert {e["source"] for e in endpoints} == {"recon"}
    # campaign: run -> gates -> done, on the single card, config without Burp
    camp = recording.campaign
    assert camp[0].exit == EXIT_CHECKPOINT and camp[-2].exit == EXIT_DONE
    assert any(c.calls for c in camp)
    # BH33 (PLAN §BH33.6): one HttpClient per command, plus one per recon (2 assets, then the
    # discovered one)
    llm_steps = [s for s in camp if s.argv[:2] == recording.card_flags]
    for s, clients in zip(llm_steps, (3, 2, 1, 1), strict=True):
        assert s.built == {f"provider:{CARD_ID}": 1, "make_counter": 1, "build_guard": 1,
                           "HttpClient": clients, "TrajectoryLogger": 1}, s.argv
    tdir = root / f"bughunter_{CAMPAIGN}"
    meta = json.loads((tdir / "campaign.json").read_text(encoding="utf-8"))
    assert meta["state"] == "done" and meta["card_id"] == CARD_ID
    assert "burp_history" not in meta["config"] and "routing" not in meta
    items = {i["key"]: i for i in _jsonl(tdir / "campaign.jsonl") if "key" in i}
    assert f"https://app.{CAMPAIGN}/" in items
    assert {i["source"] for i in items.values()} <= {"scope", "recon", "config", "import"}
    assert not any(f"admin.{CAMPAIGN}" in k or "elsewhere" in k for k in items)
    assert all(".invalid" not in r and "elsewhere" not in r and f"admin.{CAMPAIGN}" not in r
               for r in recording.world.rig.target_requests)


def test_missing_golden_fails_instead_of_recording(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regeneration is opt-in only: without the switch a missing golden is a failure.
    monkeypatch.delenv(_REGEN_ENV, raising=False)
    monkeypatch.setitem(globals(), "_GOLDEN", tmp_path / "absent.json")
    with pytest.raises(AssertionError, match="missing golden"):
        compare_with_golden({"recon": [], "campaign": []})
    assert not (tmp_path / "absent.json").exists()
