"""MH1 (PLAN « Incrément MH1 », §MH1.1–§MH1.10, I702–I715): multi-host fan-out made VISIBLE
and FAIR — httpx in sequential batches with a timeout PER batch (a timed-out batch no longer
erases the others), host-fair round-robin of the auto-hunt / auto-validate budget caps, fixed
truncation notes for the 5 silent recon caps, and the host derived AT RENDER TIME on every
``bughunter report`` line (no schema change).

Fake hosts only (``host-a.test`` … ``host-e.test``, ``api.example.test``), FAKE runners and an
``httpx.MockTransport``: no network, no real binary, no model.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import re
import subprocess
import sys
import types
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import asdict, dataclass, field, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

import bughunter.orchestrator.autohunt as autohunt
import bughunter.orchestrator.recon_pipeline as rp
import bughunter.tools.recon.external as external
from bughunter import cli, config
from bughunter.cli import main
from bughunter.memory import Endpoint, Memory
from bughunter.memory.ledger import Evidence, Finding, Hypothesis
from bughunter.orchestrator.autohunt import (
    AutoResult,
    cap_fair_order,
    eligible_leads,
    load_leads,
    round_robin_order,
)
from bughunter.orchestrator.recon_pipeline import (
    CAP_NOTE,
    CAP_STEP_TOOL,
    OOS_KEYS,
    ReconReport,
    run_recon_pipeline,
)
from bughunter.security import (
    Halt,
    HaltSource,
    KillSwitch,
    Scope,
    ScopeGuard,
    TimeWindow,
    detect_scope_asset,
)
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import (
    HTTPX,
    HTTPX_BATCH_NOTE,
    HTTPX_BATCH_SIZE,
    HTTPX_FINGERPRINT_FLAGS,
    HTTPX_PINS,
    HTTPX_SCHEME_FLAGS,
    HTTPX_SIGNAL_FLAGS,
    CommandResult,
    ReconIdentity,
    ReconStep,
    SubprocessRunner,
    _join_outputs,
    run_httpx,
)
from bughunter.tools.recon.jsextract import MAX_JS_FILES
from bughunter.tools.recon.openapi import MAX_SPEC_ORIGINS
from test_recon_orchestration import _nmap_xml, _scope

REPO = Path(__file__).resolve().parent.parent
MH1_BASE = "746662f"
# RF1 (PLAN §RF1.8): I715 re-bounded to the DELIVERED MH1 range, compensated by I729
MH1_HEAD = "95893e7"


# === shared git helpers (I705 / I710 base comparisons, I715) ==================================

def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _base_available() -> bool:
    probe = _git("cat-file", "-e", f"{MH1_BASE}^{{commit}}")
    return probe is not None and probe.returncode == 0


def _show(rel: str, rev: str = MH1_BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _base_external(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType | None:
    """``external.py`` of 746662f executed in a THROWAWAY module (``None`` without git)."""
    if not _base_available():
        return None
    name = "bughunter.tools.recon._mh1_base_external"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.tools.recon"
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show("src/bughunter/tools/recon/external.py"), name, "exec"), module.__dict__)
    return module


# === (a) httpx in batches — I702–I706 =========================================================

def _hosts(n: int) -> list[str]:
    return [f"h{i:03d}.host-a.test" for i in range(n)]


def _live(stdin: str) -> str:
    """The canned httpx jsonl of one batch: every stdin target is live (ends with "\\n")."""
    return "".join(json.dumps({"url": f"https://{h}/", "status_code": 200}) + "\n"
                   for h in stdin.split("\n"))


@dataclass
class _Launch:
    argv: list[str]
    stdin: str | None
    timeout: float
    cwd: str | None
    home: str | None


@dataclass
class BatchRunner:
    """Fake httpx: one canned result per launch; ``timeouts`` = 0-based launch numbers that
    "expire" (``timed_out=True`` WITH a non-empty stdout, which must be ignored)."""

    timeouts: set[int] = field(default_factory=set)
    launches: list[_Launch] = field(default_factory=list)
    active: bool = False

    def available(self, tool: str) -> bool:
        return tool == HTTPX

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        assert not self.active, "a second httpx launched while one was running"
        self.active = True
        try:
            n = len(self.launches)
            self.launches.append(_Launch(list(argv), stdin, timeout, cwd,
                                         None if env is None else env.get("HOME")))
            out = _live(stdin or "")
            if n in self.timeouts:
                return CommandResult(present=True, returncode=1, stdout=out, stderr="t/o",
                                     timed_out=True)
            return CommandResult(present=True, returncode=0, stdout=out, stderr="")
        finally:
            self.active = False


def _hx_guard() -> ScopeGuard:
    return ScopeGuard([detect_scope_asset("*.host-a.test")],
                      ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7,
                                      required_headers=[("X-Test-Researcher", "alice")]))


def _hx_ctx(root: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=root / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _expected_argv(identity: ReconIdentity) -> list[str]:
    """The 746662f httpx argv, rebuilt from the (unchanged) constants, + the HL1 Accept."""
    return [HTTPX, *HTTPX_PINS, "-json", "-silent", "-rl", str(identity.rate_per_second),
            *HTTPX_SCHEME_FLAGS, *HTTPX_FINGERPRINT_FLAGS, *HTTPX_SIGNAL_FLAGS,
            *identity.header_args(),
            "-H", "Accept: */*"]  # HL1 (PLAN §HL1.6)


def test_i702_httpx_splits_inputs_into_ordered_batches_with_the_same_argv(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert HTTPX_BATCH_SIZE == 50
    guard = _hx_guard()
    identity = ReconIdentity.from_guard(guard)
    hosts = _hosts(120)
    runner = BatchRunner()
    step = run_httpx(runner, guard, _hx_ctx(tmp_path), hosts, identity, timeout=33.0)
    assert [ln.stdin for ln in runner.launches] == [
        "\n".join(hosts[0:50]), "\n".join(hosts[50:100]), "\n".join(hosts[100:120])]
    # every batch: the SAME argv, == the argv of a 50-target call, == 746662f's (-rl unchanged)
    # + HL1 (PLAN §HL1.6): EXACTLY the two Accept elements, at the end
    one = BatchRunner()
    run_httpx(one, guard, _hx_ctx(tmp_path / "one"), hosts[:50], identity)
    assert len(one.launches) == 1
    for launch in runner.launches:
        assert launch.argv == one.launches[0].argv == _expected_argv(identity)
        assert launch.argv[launch.argv.index("-rl") + 1] == "7"
        assert launch.timeout == 33.0  # the timeout is PER BATCH
    homes = [ln.home for ln in runner.launches]
    assert None not in homes and len(set(homes)) == 3  # a fresh private HOME per batch
    assert [ln.cwd for ln in runner.launches] == homes
    assert step.ran and len(step.urls) == 120
    base = _base_external(monkeypatch)
    if base is not None:  # the 746662f wrapper's argv for the same identity + the HL1 Accept
        old = BatchRunner()
        base.run_httpx(old, guard, _hx_ctx(tmp_path / "old"), hosts[:50], identity)
        assert [*old.launches[0].argv, "-H", "Accept: */*"] == runner.launches[0].argv


def _raw(step: ReconStep) -> str:
    return Path(step.raw_ref).read_text(encoding="utf-8")


def test_i703_a_timed_out_batch_keeps_every_other_batch_and_is_noted(tmp_path: Path) -> None:
    guard = _hx_guard()
    identity = ReconIdentity.from_guard(guard)
    hosts = _hosts(120)
    runner = BatchRunner(timeouts={1})
    step = run_httpx(runner, guard, _hx_ctx(tmp_path), hosts, identity)
    assert len(runner.launches) == 3  # the 3rd batch still ran after the timeout
    kept = [*hosts[:50], *hosts[100:]]
    assert step.ran is True
    assert step.hosts == sorted(kept)
    assert step.urls == [f"https://{h}/" for h in kept]
    assert {str(e["host"]) for e in step.endpoints} == set(kept)
    assert not set(hosts[50:100]) & set(step.hosts)  # none of the timed-out batch
    assert step.note == ("70 live in-scope URL(s), 0 dropped out of scope; batches: 3, "
                         "timed out: 1, targets probed: 70/120, not probed (timeout): 50")
    out1 = _live(runner.launches[0].stdin or "")
    out3 = _live(runner.launches[2].stdin or "")
    assert _raw(step) == _join_outputs([out1, out3])
    # every batch expired: still ran=True, 0 URL, 0 probed
    every = BatchRunner(timeouts={0, 1, 2})
    gone = run_httpx(every, guard, _hx_ctx(tmp_path / "all"), hosts, identity)
    assert gone.ran is True and gone.urls == [] and gone.endpoints == []
    assert gone.note == ("0 live in-scope URL(s), 0 dropped out of scope; batches: 3, "
                         "timed out: 3, targets probed: 0/120, not probed (timeout): 120")
    assert _raw(gone) == ""
    # _join_outputs: PURE, newline only when needed
    assert _join_outputs(["x\ny"]) == "x\ny"
    assert _join_outputs([]) == ""
    assert _join_outputs(["a", "b"]) == "a\nb"
    assert _join_outputs(["a\n", "b"]) == "a\nb"
    assert _join_outputs(["", "b"]) == "b"
    assert _join_outputs(["a", ""]) == "a"
    assert HTTPX_BATCH_NOTE.format(batches=3, timed_out=1, probed=70, total=120,
                                   unprobed=50) == (
        "; batches: 3, timed out: 1, targets probed: 70/120, not probed (timeout): 50")


class _Boom(subprocess.SubprocessError):
    pass


def test_i704_subprocess_runner_flags_a_timeout_and_nothing_else(
        monkeypatch: pytest.MonkeyPatch) -> None:
    assert [f.name for f in fields(CommandResult)] == [
        "present", "returncode", "stdout", "stderr", "timed_out"]
    assert CommandResult(True, 0, "", "").timed_out is False
    runner = SubprocessRunner()
    monkeypatch.setattr(SubprocessRunner, "available", lambda self, tool: True)
    expired = subprocess.TimeoutExpired(["httpx"], 5.0)

    def raising(exc: BaseException) -> Callable[..., object]:
        def _run(*_a: object, **_kw: object) -> object:
            raise exc
        return _run

    monkeypatch.setattr(subprocess, "run", raising(expired))
    for stdin in (None, "a.host-a.test"):
        res = runner.run(["httpx"], stdin=stdin, timeout=5.0)
        assert res == CommandResult(True, 1, "", str(expired), timed_out=True)
    for exc in (OSError("nope"), subprocess.CalledProcessError(2, ["httpx"]), _Boom("x")):
        monkeypatch.setattr(subprocess, "run", raising(exc))
        res = runner.run(["httpx"], stdin="a", timeout=5.0)
        assert res == CommandResult(True, 1, "", str(exc)) and res.timed_out is False
    monkeypatch.setattr(SubprocessRunner, "available", lambda self, tool: False)
    absent = runner.run(["httpx"], timeout=5.0)
    assert (absent.present, absent.returncode, absent.stdout, absent.stderr,
            absent.timed_out) == (False, 127, "", "", False)


def _step_view(step: Any) -> dict[str, Any]:
    view = asdict(step)
    view.pop("raw_ref")
    view["raw"] = Path(step.raw_ref).read_text(encoding="utf-8")
    return view


def test_i705_one_batch_without_timeout_is_byte_identical(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard = _hx_guard()
    identity = ReconIdentity.from_guard(guard)
    hosts = _hosts(12)
    runner = BatchRunner()
    step = run_httpx(runner, guard, _hx_ctx(tmp_path), hosts, identity)
    assert len(runner.launches) == 1 and runner.launches[0].stdin == "\n".join(hosts)
    assert step.note == "12 live in-scope URL(s), 0 dropped out of scope"  # no "; batches:"
    assert _raw(step) == _live("\n".join(hosts))  # verbatim, no newline added
    # a runner whose stdout has NO final newline: kept verbatim too
    class NoNl(BatchRunner):
        def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
                env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
            res = super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)
            return CommandResult(True, 0, res.stdout.rstrip("\n"), "")
    nonl = run_httpx(NoNl(), guard, _hx_ctx(tmp_path / "nonl"), hosts, identity)
    assert _raw(nonl) == _live("\n".join(hosts)).rstrip("\n")
    # bounds: 50 => one batch, no summary; 51 => 50 + 1 with the summary
    r50 = BatchRunner()
    s50 = run_httpx(r50, guard, _hx_ctx(tmp_path / "50"), _hosts(50), identity)
    assert len(r50.launches) == 1 and "; batches:" not in s50.note
    r51 = BatchRunner()
    s51 = run_httpx(r51, guard, _hx_ctx(tmp_path / "51"), _hosts(51), identity)
    assert [len((ln.stdin or "").split("\n")) for ln in r51.launches] == [50, 1]
    assert s51.note == ("51 live in-scope URL(s), 0 dropped out of scope; batches: 2, "
                        "timed out: 0, targets probed: 51/51, not probed (timeout): 0")
    # ONE batch that expires: the summary is added
    r1 = BatchRunner(timeouts={0})
    s1 = run_httpx(r1, guard, _hx_ctx(tmp_path / "t1"), hosts, identity)
    assert s1.note == ("0 live in-scope URL(s), 0 dropped out of scope; batches: 1, "
                       "timed out: 1, targets probed: 0/12, not probed (timeout): 12")
    # the single-batch ReconStep == the one of 746662f's run_httpx
    base = _base_external(monkeypatch)
    if base is None:
        assert step.ran is True and step.dropped_out_of_scope == 0
        assert step.hosts == sorted(hosts) and step.urls == [f"https://{h}/" for h in hosts]
        return
    for n in (12, 50):
        new_r, old_r = BatchRunner(), BatchRunner()
        new = run_httpx(new_r, guard, _hx_ctx(tmp_path / f"n{n}"), _hosts(n), identity)
        old = base.run_httpx(old_r, guard, _hx_ctx(tmp_path / f"o{n}"), _hosts(n), identity)
        assert _step_view(new) == _step_view(old)
        # HL1 (PLAN §HL1.6): the old argv + EXACTLY the two Accept elements, at the end
        assert [ln.argv for ln in new_r.launches] == [
            [*ln.argv, "-H", "Accept: */*"] for ln in old_r.launches]
        assert [ln.stdin for ln in new_r.launches] == [ln.stdin for ln in old_r.launches]


def test_i706_home_unavailable_on_any_batch_fails_closed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    guard = _hx_guard()
    identity = ReconIdentity.from_guard(guard)
    real = external.isolated_home
    made: list[int] = []

    def flaky(tool: str) -> Any:
        made.append(1)
        if len(made) == 2:
            raise OSError("no tmp")
        return real(tool)

    monkeypatch.setattr(external, "isolated_home", flaky)
    runner = BatchRunner()
    step = run_httpx(runner, guard, _hx_ctx(tmp_path), _hosts(120), identity)
    assert step == ReconStep(tool="httpx", ran=False,
                             note="skipped: httpx private home unavailable")
    assert len(runner.launches) == 1 and len(made) == 2  # NO 3rd launch
    monkeypatch.setattr(external, "isolated_home", real)
    absent = BatchRunner()
    monkeypatch.setattr(absent, "available", lambda tool: False)
    assert run_httpx(absent, guard, _hx_ctx(tmp_path), _hosts(3), identity) == ReconStep(
        tool="httpx", ran=False, note="skipped: httpx not installed")
    empty = BatchRunner()
    assert run_httpx(empty, guard, _hx_ctx(tmp_path), [], identity) == ReconStep(
        tool="httpx", ran=True, note="no in-scope hosts to probe")
    assert absent.launches == [] and empty.launches == []


# === (b1) host-fair caps — I707–I711 ===========================================================

def test_i707_round_robin_and_cap_fair_order_are_pure_permutations() -> None:
    assert round_robin_order([]) == []
    assert round_robin_order(["a", "a", "b", "c", "b"]) == [0, 2, 3, 1, 4]
    assert round_robin_order(["x"] * 6) == list(range(6))  # one host => the identity
    hosts = ["a", "b", "a", "a", "c", "b", "c", "a"]
    order = round_robin_order(hosts)
    assert sorted(order) == list(range(len(hosts)))
    assert order == [0, 1, 4, 2, 5, 6, 3, 7]
    for h in set(hosts):  # the relative order inside a host is kept
        mine = [i for i in order if hosts[i] == h]
        assert mine == sorted(mine)
    fam = ["ssti"] * 8
    # no cap can truncate (n <= max_leads, every family <= max_per_class) => identity, even
    # multi-host; the bounds n == max_leads and count == max_per_class are "no truncation"
    assert cap_fair_order(hosts, fam, max_leads=8, max_per_class=8) == list(range(8))
    assert cap_fair_order(hosts, fam, max_leads=50, max_per_class=10) == list(range(8))
    assert cap_fair_order(hosts, fam, max_leads=7, max_per_class=8) == order
    assert cap_fair_order(hosts, fam, max_leads=8, max_per_class=7) == order
    mixed = ["ssti", "xss"] * 4
    assert cap_fair_order(hosts, mixed, max_leads=8, max_per_class=4) == list(range(8))
    assert cap_fair_order(hosts, mixed, max_leads=8, max_per_class=3) == order
    assert cap_fair_order([], [], max_leads=0, max_per_class=0) == []
    assert cap_fair_order(["x"] * 4, fam[:4], max_leads=1, max_per_class=1) == [0, 1, 2, 3]
    assert AutoResult().capped_hosts == 0
    assert [f.name for f in fields(AutoResult)][-1] == "capped_hosts"


TARGET = "http://host-a.test"
HOSTS5 = ["host-a.test", "host-b.test", "host-c.test", "host-d.test", "host-e.test"]


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.chdir(tmp_path)


def _ssti_page(request: httpx.Request) -> httpx.Response:
    value = request.url.params.get("name", "")
    rendered = "9801547" if "1337*7331" in value else value
    return httpx.Response(200, text=f"<html><body><p>Hello {rendered}</p></body></html>",
                          headers={"content-type": "text/html"})


@dataclass
class Net:
    """The MockTransport: records the FIRST-seen (host, path) of every request, in order."""

    down: set[str] = field(default_factory=set)
    seen: list[tuple[str, str]] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        key = (request.url.host, request.url.path)
        if request.url.host in self.down:
            raise httpx.ConnectError("refused", request=request)
        if key not in self.seen:
            self.seen.append(key)
        return _ssti_page(request)

    def reset(self) -> None:
        self.seen = []


def _wire(monkeypatch: pytest.MonkeyPatch, net: Net) -> list[AutoResult]:
    def _fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(net),
                                                     follow_redirects=False))

    def _fast_guard(scope: Scope, target: str) -> ScopeGuard:
        return ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="t/1.0",
                                                        requests_per_second=1000))

    results: list[AutoResult] = []
    real = cli._print_auto_summary

    def spy(mode: str, result: AutoResult) -> None:
        results.append(result)
        real(mode, result)

    monkeypatch.setattr(cli, "HttpClient", _fake_http)
    monkeypatch.setattr(config, "build_guard", _fast_guard)
    monkeypatch.setattr(cli, "_print_auto_summary", spy)
    return results


def _lead(host: str, path: str, vuln_class: str = "ssti",
          confidence: str = "high") -> dict[str, object]:
    return {"target": {"host": host, "path": path, "param": "name"}, "vuln_class": vuln_class,
            "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": confidence,
            "endpoint_ids": []}


def _write(hosts: list[str], leads: list[dict[str, object]]) -> Memory:
    scope_file = config.scope_path(TARGET)
    scope_file.parent.mkdir(parents=True, exist_ok=True)
    scope_file.write_text(json.dumps({"assets": hosts, "exclusions": []}), encoding="utf-8")
    doc = {"schema": "bughunter/leads@1", "leads": leads}
    (config.target_dir(TARGET) / "leads.json").write_text(json.dumps(doc), encoding="utf-8")
    return Memory(config.target_dir(TARGET))


def _per_host(seen: list[tuple[str, str]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for host, _ in seen:
        out[host] = out.get(host, 0) + 1
    return out


def _identity_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """The 746662f behaviour: the caps applied in the priority order (no round-robin)."""
    monkeypatch.setattr(autohunt, "cap_fair_order",
                        lambda hosts, families, **_kw: list(range(len(hosts))))


def _summary(out: str, mode: str) -> list[str]:
    return [ln for ln in out.splitlines() if ln.startswith(f"{mode}: ")]


def test_i708_autohunt_shares_the_caps_round_robin_across_hosts(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    net = Net()
    results = _wire(monkeypatch, net)
    leads = [_lead(h, f"/p{i}") for h in HOSTS5 for i in range(10)]
    _write(HOSTS5, leads)
    assert main(["hunt", TARGET, "--max-per-class", "10"]) == 0
    assert _per_host(net.seen) == dict.fromkeys(HOSTS5, 2)  # 2 each: no host starved
    (res,) = results
    assert res.probed == 10 and res.skipped_no_config_room == 40 and res.capped_hosts == 5
    assert _summary(capsys.readouterr().out, "auto-hunt")[-1] == (
        "auto-hunt: cap truncation: 40 lead(s) on 5 host(s) not probed "
        "(--max-leads / --max-per-class)")
    # CONTRAST (746662f order): host-a takes the 10 slots, the 4 others get nothing
    with monkeypatch.context() as m:
        _identity_order(m)
        net.reset()
        results.clear()
        _write(HOSTS5, leads)
        (config.target_dir(TARGET) / "findings.jsonl").unlink(missing_ok=True)
        assert main(["hunt", TARGET, "--max-per-class", "10"]) == 0
        assert _per_host(net.seen) == {"host-a.test": 10}
    capsys.readouterr()

    # --max-leads 6 over 3 hosts x 2 families: the spread between hosts is <= 1
    net.reset()
    results.clear()
    three = HOSTS5[:3]
    _write(three, [_lead(h, f"/{fam}{i}", fam) for h in three for fam in ("ssti", "xss")
                   for i in range(2)])
    assert main(["hunt", TARGET, "--max-leads", "6"]) == 0
    counts = _per_host(net.seen)
    assert set(counts) == set(three) and max(counts.values()) - min(counts.values()) <= 1
    (res,) = results
    assert res.probed == 6 and res.skipped_no_config_room == 12 - 6 and res.capped_hosts == 3
    capsys.readouterr()

    # a skipped lead (transport) never consumes a cap slot
    net.reset()
    results.clear()
    net.down = {"host-b.test"}
    _write(three, [_lead(h, f"/q{i}") for h in three for i in range(3)])
    assert main(["hunt", TARGET, "--max-per-class", "4"]) == 0
    (res,) = results
    assert res.probed == 4 and res.skipped_unreachable == 2  # b1, b2 skipped, slots kept
    assert res.skipped_no_config_room == 3 and res.capped_hosts == 3  # a3, b3, c3
    assert _per_host(net.seen) == {"host-a.test": 2, "host-c.test": 2}
    capsys.readouterr()


def _drafts_on(memory: Memory) -> dict[str, tuple[str, str]]:
    """finding id -> (host, path) of its endpoint."""
    hyps = {h.id: h for h in memory.hypotheses()}
    eps = {e.id: e for e in memory.endpoints()}
    out: dict[str, tuple[str, str]] = {}
    for f in memory.findings():
        hyp = hyps.get(f.hypothesis_id)
        ep = eps.get(hyp.endpoint_id) if hyp is not None else None
        if ep is not None:
            out[f.id] = (ep.host, ep.path)
    return out


def _orphans(memory: Memory) -> list[str]:
    """One draft with NO hypothesis and one whose hypothesis names NO endpoint."""
    ids: list[str] = []
    hyp = memory.add_hypothesis(Hypothesis(id="h_orphan", ts="", endpoint_id="ep_missing",
                                           family="ssti"))
    for hid in ("h_missing", hyp.id):
        f = memory.add_finding(Finding(
            id=f"f_orphan_{hid}", ts="", hypothesis_id=hid, title="orphan", severity="LOW",
            cwe=["CWE-1336"], wstg=[], repro_steps=[],
            evidence=Evidence("raw/req", "raw/resp", captured=True),
            validator=None, status="draft"))
        ids.append(f.id)
    return ids


def _run_validate(monkeypatch: pytest.MonkeyPatch, *, fair: bool) -> tuple[
        list[tuple[str, str]], AutoResult, Memory, list[str]]:
    net = Net()
    results = _wire(monkeypatch, net)
    three = HOSTS5[:3]
    memory = _write(three, [_lead(h, f"/p{i}") for h in three for i in range(3)])
    assert main(["hunt", TARGET]) == 0  # 9 leads, no truncation => 9 drafts grouped by host
    drafts = _drafts_on(memory)
    assert sorted(drafts.values()) == [(h, f"/p{i}") for h in three for i in range(3)]
    ids = sorted(drafts)
    assert [drafts[i][0] for i in ids] == [h for h in three for _ in range(3)]  # grouped
    orphans = _orphans(memory)
    net.reset()
    results.clear()
    with monkeypatch.context() as m:
        if not fair:
            _identity_order(m)
        assert main(["validate", TARGET, "--max-per-class", "3"]) == 0
    (res,) = results
    return list(net.seen), res, memory, orphans


def test_i709_autovalidate_round_robins_drafts_by_endpoint_host(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    seen, res, memory, orphans = _run_validate(monkeypatch, fair=True)
    assert seen == [("host-a.test", "/p0"), ("host-b.test", "/p0"), ("host-c.test", "/p0")]
    assert res.probed == 3 and res.skipped_no_config_room == 6 and res.capped_hosts == 3
    assert res.skipped_non_pilotable == 0  # the 2 orphans: plain `continue`, no cap consumed
    folded = {f.id: f for f in memory.findings()}
    assert all(folded[i].status == "draft" for i in orphans)
    # the lead paired with each re-tested draft is the draft's own (host, path)
    drafts = _drafts_on(memory)
    retested = sorted(drafts[i] for i, f in folded.items() if f.validator is not None)
    assert retested == sorted(seen)
    assert _summary(capsys.readouterr().out, "auto-validate")[-1] == (
        "auto-validate: cap truncation: 6 lead(s) on 3 host(s) not probed "
        "(--max-leads / --max-per-class)")


def test_i709_b_autovalidate_contrast_is_the_alphabetical_starvation(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    seen, res, _, _ = _run_validate(monkeypatch, fair=False)
    assert seen == [("host-a.test", "/p0"), ("host-a.test", "/p1"), ("host-a.test", "/p2")]
    assert res.probed == 3 and res.skipped_no_config_room == 6 and res.capped_hosts == 2


def _base_print_auto_summary() -> Callable[[str, AutoResult], None] | None:
    if not _base_available():
        return None
    source = _show("src/bughunter/cli.py")
    (node,) = [n for n in ast.parse(source).body
               if isinstance(n, ast.FunctionDef) and n.name == "_print_auto_summary"]
    segment = ast.get_source_segment(source, node)
    assert segment is not None
    namespace: dict[str, Any] = {"AutoResult": AutoResult}
    exec(segment, namespace)
    fn: Callable[[str, AutoResult], None] = namespace["_print_auto_summary"]
    return fn


def test_i710_cap_truncation_line_iff_a_cap_dropped_leads(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    net = Net()
    _wire(monkeypatch, net)
    two = HOSTS5[:2]
    _write(two, [_lead(h, f"/p{i}") for h in two for i in range(2)])
    assert main(["hunt", TARGET, "--max-per-class", "1"]) == 0
    out = capsys.readouterr().out
    assert _summary(out, "auto-hunt")[-1] == (
        "auto-hunt: cap truncation: 3 lead(s) on 2 host(s) not probed "
        "(--max-leads / --max-per-class)")
    (config.target_dir(TARGET) / "findings.jsonl").unlink()
    assert main(["hunt", TARGET]) == 0  # no truncation: no line
    out = capsys.readouterr().out
    assert "cap truncation" not in out
    assert main(["validate", TARGET, "--max-per-class", "1"]) == 0
    out = capsys.readouterr().out
    assert _summary(out, "auto-validate")[-1] == (
        "auto-validate: cap truncation: 3 lead(s) on 2 host(s) not probed "
        "(--max-leads / --max-per-class)")
    # without truncation, the summary is 746662f's, byte for byte
    base = _base_print_auto_summary()
    samples = [AutoResult(), AutoResult(probed=3, skipped_out_of_scope=1, skipped_unreachable=2),
               AutoResult(rate_limit_waits=2, skipped_rate_limited=1, skipped_quarantined=4,
                          capped_hosts=9)]
    for mode in ("auto-hunt", "auto-validate"):
        for result in samples:
            cli._print_auto_summary(mode, result)
            now = capsys.readouterr().out
            assert "cap truncation" not in now
            if base is not None:
                base(mode, result)
                assert now == capsys.readouterr().out
    cli._print_auto_summary("auto-hunt", AutoResult())
    assert capsys.readouterr().out == (
        "auto-hunt: probed=0 findings=0 skipped(non_pilotable=0 out_of_scope=0 "
        "no_config_room=0 unreachable=0)\n")
    cli._print_auto_summary("auto-hunt", AutoResult(skipped_no_config_room=4, capped_hosts=2))
    assert capsys.readouterr().out.splitlines()[-1] == (
        "auto-hunt: cap truncation: 4 lead(s) on 2 host(s) not probed "
        "(--max-leads / --max-per-class)")


def test_i711_order_is_unchanged_when_no_cap_can_truncate(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    net = Net()
    _wire(monkeypatch, net)
    three = HOSTS5[:3]
    leads = [_lead(h, f"/p{i}") for h in reversed(three) for i in range(2)]
    _write(three, leads)
    assert main(["hunt", TARGET]) == 0  # 6 leads, defaults 50/10: no cap can truncate
    expected = [(ld.host, ld.path) for ld in eligible_leads(
        load_leads(TARGET), configured_families=frozenset())]
    assert net.seen == expected  # == eligible_leads order (746662f), NOT round-robin
    assert expected[0][0] == expected[1][0]  # grouped: the order really is not round-robin
    assert "cap truncation" not in capsys.readouterr().out
    # ONE host WITH truncation: same leads, same order as 746662f
    one = ["host-a.test"]
    single = [_lead("host-a.test", f"/s{i}") for i in range(5)]
    runs: list[list[tuple[str, str]]] = []
    for fair in (True, False):
        net.reset()
        _write(one, single)
        (config.target_dir(TARGET) / "findings.jsonl").unlink(missing_ok=True)
        with monkeypatch.context() as m:
            if not fair:
                _identity_order(m)
            assert main(["hunt", TARGET, "--max-per-class", "2"]) == 0
        runs.append(list(net.seen))
    assert runs[0] == runs[1] == [("host-a.test", "/s0"), ("host-a.test", "/s1")]
    capsys.readouterr()


# === (b2) recon truncation notes — I712 / I713 =================================================

@dataclass
class ReconRunner:
    """subfinder lists the hosts, httpx says they are all live, katana answers per ``-u``."""

    hosts: list[str]
    katana: dict[str, str] = field(default_factory=dict)
    calls: list[list[str]] = field(default_factory=list)

    def available(self, tool: str) -> bool:
        return tool in ("subfinder", "httpx", "katana", "ffuf")

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.calls.append(list(argv))
        tool = argv[0]
        if tool == "subfinder":
            out = "".join(f"{h}\n" for h in self.hosts)
        elif tool == "httpx":
            out = "".join(json.dumps({"url": f"https://{h}/", "status_code": 200}) + "\n"
                          for h in (stdin or "").split("\n") if h)
        elif tool == "katana":
            out = self.katana.get(argv[argv.index("-u") + 1], "")
        else:
            out = ""
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")

    def targets(self, tool: str) -> list[str]:
        return [c[c.index("-u") + 1] for c in self.calls if c[0] == tool]


@dataclass
class ReconRun:
    report: ReconReport
    runner: ReconRunner
    requests: list[str]

    def caps(self) -> list[ReconStep]:
        return [s for s in self.report.steps if s.tool == CAP_STEP_TOOL]

    def index(self, phase: str) -> int:
        (idx,) = [i for i, s in enumerate(self.report.steps)
                  if s.tool == CAP_STEP_TOOL and s.note.startswith(f"{phase}: ")]
        return idx

    def view(self) -> list[tuple[str, str]]:
        return [(s.tool, s.note) for s in self.report.steps if s.tool != CAP_STEP_TOOL]


def _recon_hosts(n: int) -> list[str]:
    return [f"h{i:02d}.host-a.test" for i in range(n)]


def _recon(root: Path, n: int, *, crawl: bool = True, with_http: bool = True,
           js: int = 0) -> ReconRun:
    root.mkdir(parents=True, exist_ok=True)
    scope = Scope(assets=[detect_scope_asset("*.host-a.test")], exclusions=[])
    guard = ScopeGuard(scope.assets, ExecutionPolicy(required_user_agent="bh/1.0",
                                                     requests_per_second=1000))
    hosts = _recon_hosts(n)
    runner = ReconRunner(hosts)
    if js:
        runner.katana[f"https://{hosts[0]}/"] = "".join(
            f"https://{hosts[0]}/s{i:02d}.js\n" for i in range(js))
    requests: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(404)

    http = HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(handle))) \
        if with_http else None
    report = run_recon_pipeline(scope=scope, guard=guard, ctx=_hx_ctx(root),
                                memory=Memory(root / "state"), runner=runner, crawl=crawl,
                                http=http)
    return ReconRun(report, runner, requests)


def _without_notes(monkeypatch: pytest.MonkeyPatch, root: Path, n: int,
                   **kw: Any) -> ReconRun:
    """The same run with ``_cap_note`` disabled: the 746662f pipeline, note aside."""
    with monkeypatch.context() as m:
        m.setattr(rp, "_cap_note", lambda *a, **k: None)
        return _recon(root, n, **kw)


# phase -> (world kwargs, n hosts, item, total, cap)
CAP_CASES: dict[str, tuple[dict[str, Any], int, str, int, int]] = {
    "favicon": ({"crawl": False}, 27, "favicon URL(s)", 27, 25),
    "katana": ({"with_http": False}, 26, "crawl target(s)", 26, 25),
    "ffuf": ({"with_http": False}, 11, "live URL(s)", 11, 10),
    "openapi": ({}, 7, "live origin(s)", 7, 5),
    "js-extract": ({"js": 21}, 1, "in-scope JS file(s)", 21, 20),
}


def _favicons(run: ReconRun) -> list[str]:
    return [u for u in run.requests if u.endswith("/favicon.ico")]


def _origins_asked(run: ReconRun) -> list[str]:
    return sorted({u.split("/", 3)[2] for u in run.requests
                   if not u.endswith(("/favicon.ico", ".js"))})


@pytest.mark.parametrize("phase", list(CAP_CASES))
def test_i712_each_truncating_recon_cap_emits_one_fixed_note(
        phase: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert (rp._MAX_CRAWL_TARGETS, rp._MAX_FUZZ_TARGETS, rp._MAX_FAVICONS, MAX_SPEC_ORIGINS,
            MAX_JS_FILES) == (25, 10, 25, 5, 20)
    assert CAP_NOTE == "{phase}: {dropped} of {total} {item} dropped by cap {cap}"
    kw, n, item, total, cap = CAP_CASES[phase]
    run = _recon(tmp_path / "now", n, **kw)
    note = f"{phase}: {total - cap} of {total} {item} dropped by cap {cap}"
    idx = run.index(phase)
    step = run.report.steps[idx]
    assert step == ReconStep(tool="cap", ran=False, note=note)  # no [oos: …] suffix
    assert f"  [skip] cap: {note}" in run.report.tool_lines()
    steps = run.report.steps
    before = steps[idx - 1].tool
    if phase == "favicon":
        assert before == "httpx" and [s.tool for s in steps[:idx]].count("httpx") == 1
    elif phase in ("katana", "ffuf"):
        assert before == phase and all(s.tool != phase for s in steps[idx + 1:])
    else:
        assert before == phase
    # the phase sends / launches EXACTLY what 746662f did (the cap cuts the same items)
    base = _without_notes(monkeypatch, tmp_path / "base", n, **kw)
    assert base.caps() == []
    assert run.view() == base.view()
    assert run.runner.calls == base.runner.calls
    assert run.requests == base.requests
    assert run.report.oos_drops == base.report.oos_drops
    assert set(run.report.oos_drops) == set(OOS_KEYS)
    hosts = _recon_hosts(n)
    if phase == "favicon":
        assert _favicons(run) == [f"https://{h}/favicon.ico" for h in hosts[:25]]
    elif phase == "katana":
        assert run.runner.targets("katana") == [f"https://{h}/" for h in hosts[:25]]
    elif phase == "ffuf":
        assert run.runner.targets("ffuf") == [f"https://{h}/FUZZ" for h in hosts[:10]]
    elif phase == "openapi":
        assert _origins_asked(run) == hosts[:5]
    else:
        assert [u for u in run.requests if u.endswith(".js")] == [
            f"https://{hosts[0]}/s{i:02d}.js" for i in range(20)]


@pytest.mark.parametrize("phase", list(CAP_CASES))
@pytest.mark.parametrize("below", [0, 1])
def test_i713_no_truncation_no_cap_step(phase: str, below: int, tmp_path: Path,
                                        monkeypatch: pytest.MonkeyPatch) -> None:
    kw, n, _, total, cap = CAP_CASES[phase]
    # total == cap (the bound) and total < cap: shrink the world by (total - cap) + below
    shrink = total - cap + below
    if phase == "js-extract":
        kw = {**kw, "js": cap - below}
    else:
        n -= shrink
    run = _recon(tmp_path / "now", n, **kw)
    assert [s for s in run.caps() if s.note.startswith(f"{phase}: ")] == []
    base = _without_notes(monkeypatch, tmp_path / "base", n, **kw)
    assert run.view() == base.view()
    if phase != "katana":  # katana's world (26 -> 25 hosts) still truncates ffuf (cap 10)
        assert run.caps() == []


def test_i713_b_no_crawl_or_no_http_means_no_note_of_those_phases(tmp_path: Path) -> None:
    neither = _recon(tmp_path / "a", 30, crawl=False, with_http=False)
    assert neither.caps() == []
    favicon_only = _recon(tmp_path / "b", 30, crawl=False)
    assert [s.note.split(":")[0] for s in favicon_only.caps()] == ["favicon"]
    crawl_only = _recon(tmp_path / "c", 30, with_http=False)
    assert [s.note.split(":")[0] for s in crawl_only.caps()] == ["katana", "ffuf"]
    everything = _recon(tmp_path / "d", 30)
    assert [s.note.split(":")[0] for s in everything.caps()] == [
        "favicon", "katana", "ffuf", "openapi"]


# === (c) host at render time in `bughunter report` — I714 ======================================

def _report_memory() -> Memory:
    memory = Memory(config.target_dir(TARGET))
    cases = [  # (severity, url or None = no endpoint, hypothesis present?)
        ("CRITICAL", "https://host-a.test/x", True, "SQLi", ["CWE-89"]),
        ("HIGH", "https://api.example.test:8443/y?q=1", True, "Reflected XSS", ["CWE-79"]),
        ("MEDIUM", "http://[2001:db8::1]:8080/z", True, "SSTI", ["CWE-1336", "CWE-94"]),
        ("LOW", None, False, "No hypothesis", ["CWE-1"]),
        ("INFO", None, True, "No endpoint", []),
        ("INFO", "http://host-b.test:99999/", True, "Bad port", ["CWE-2"]),
        ("LOW", "https://host-c.test:443/", True, "Explicit port", ["CWE-3"]),
    ]
    for n, (sev, url, has_hyp, title, cwe) in enumerate(cases):
        ep_id = f"ep_{n}"
        if url is not None:
            memory.add_endpoint(Endpoint(id=ep_id, ts="", method="GET", url=url,
                                         host="ignored-host.test", path="/"))
        hyp_id = f"h_{n}"
        if has_hyp:
            memory.add_hypothesis(Hypothesis(id=hyp_id, ts="", endpoint_id=ep_id,
                                             family="xss"))
        memory.add_finding(Finding(
            id=f"f_{n}", ts="", hypothesis_id=hyp_id, title=title, severity=sev, cwe=cwe,
            wstg=[], repro_steps=[],
            evidence=Evidence(f"raw/req_{n}", f"raw/resp_{n}", captured=True),
            validator=None, status="draft"))
    return memory


def test_i714_report_line_carries_the_endpoint_host(
        capsys: pytest.CaptureFixture[str]) -> None:
    Memory(config.target_dir(TARGET))
    assert main(["report", TARGET]) == 0
    assert capsys.readouterr().out == "no findings yet.\n"
    _report_memory()
    assert main(["report", TARGET]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "[CRITICAL] host-a.test SQLi (CWE-89) status=draft validator=unvalidated",
        "[HIGH] api.example.test:8443 Reflected XSS (CWE-79) status=draft validator=unvalidated",
        "[MEDIUM] [2001:db8::1]:8080 SSTI (CWE-1336, CWE-94) status=draft "
        "validator=unvalidated",
        "[LOW] ? No hypothesis (CWE-1) status=draft validator=unvalidated",
        # BH24 (PLAN §BH24.9, hyp. 938): "Bad port" and "Explicit port" share the class
        # (xss, "/", "", "") => ONE block listing both origins, severity = MAX (deliberate)
        "[LOW] Explicit port (CWE-3) hosts=2: https://host-c.test, ?",
        "  - https://host-c.test f_6 [LOW] status=draft validator=unvalidated "
        "evidence=raw/resp_6",
        "  - ? f_5 [INFO] status=draft validator=unvalidated evidence=raw/resp_5",
        "[INFO] ? No endpoint () status=draft validator=unvalidated",
    ]


def test_i714_b_finding_schema_is_unchanged() -> None:
    # BH24 (PLAN §BH24.9): STRENGTHENED — the 11 v1 fields + the 2 optional BH24 ones; a finding
    # built without them still serialises to the 11 v1 keys (backward compatibility, byte level)
    assert [f.name for f in fields(Finding)] == [
        "id", "ts", "hypothesis_id", "title", "severity", "cwe", "wstg", "repro_steps",
        "evidence", "validator", "status", "origin", "dedup_key"]
    assert [f.name for f in fields(Evidence)] == [
        "request_ref", "response_ref", "diff", "captured",
        "replay", "verifier"]  # RE1 (PLAN §RE1.9), VA1 (PLAN §VA1.7)
    assert list(Evidence("a", "b").to_record()) == [
        "request_ref", "response_ref", "diff", "captured"]  # absent => the v1 / v2 bytes
    finding = Finding(id="f", ts="t", hypothesis_id="h", title="x", severity="LOW", cwe=[],
                      wstg=[], repro_steps=[], evidence=Evidence("a", "b"), validator=None,
                      status="draft")
    assert list(finding.to_record()) == [
        "id", "ts", "hypothesis_id", "title", "severity", "cwe", "wstg", "repro_steps",
        "evidence", "validator", "status"]
    keyed = Finding(id="f", ts="t", hypothesis_id="h", title="x", severity="LOW", cwe=[],
                    wstg=[], repro_steps=[], evidence=Evidence("a", "b"), validator=None,
                    status="draft", dedup_key="bh24:" + "0" * 24)
    assert list(keyed.to_record()) == [
        "id", "ts", "hypothesis_id", "title", "severity", "cwe", "wstg", "repro_steps",
        "evidence", "validator", "status", "schema", "origin", "dedup_key"]


# === I715 perimeter / compensation (git; skipped without 746662f) =============================

SRC_FILES = {
    "src/bughunter/tools/recon/external.py": (
        frozenset({"CommandResult", "SubprocessRunner", "run_httpx"}),
        frozenset({"HTTPX_BATCH_SIZE", "HTTPX_BATCH_NOTE", "_join_outputs"})),
    "src/bughunter/orchestrator/recon_pipeline.py": (
        frozenset({"_favicons", "run_recon_pipeline"}),
        frozenset({"CAP_STEP_TOOL", "CAP_NOTE", "_cap_note"})),
    "src/bughunter/orchestrator/autohunt.py": (
        frozenset({"AutoResult", "run_autohunt", "run_autovalidate"}),
        frozenset({"round_robin_order", "cap_fair_order"})),
    "src/bughunter/cli.py": (frozenset({"cmd_report", "_print_auto_summary"}), frozenset()),
}
TEST_FILES = {
    "tests/test_availability_breaker.py": (
        frozenset({"test_i654_a_tranche_pins",
                   "test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths",
                   "test_i645_b_a_skipped_lead_consumes_no_budget_cap"}),
        frozenset({"MH1_AUTOHUNT_ADDED", "MH1_CLI_AMENDED", "MH1_CLI_PRE"})),
    "tests/test_escalation_availability.py": (
        frozenset({"S18D_CLI_PINS", "S18E_AMENDED", "FROZEN_PATHS"}), frozenset()),
    "tests/test_escalation_notebook.py": (
        frozenset({"CLI_PINS", "S18D_AMENDED", "FROZEN_PATHS"}), frozenset()),
    "tests/test_escalation_wiring.py": (
        frozenset({"test_i611_autohunt_is_untouched"}),
        frozenset({"AUTOHUNT_SHA256_MH1", "MH1_BASE"})),
    "tests/test_hunter_toolbelt.py": (
        frozenset({"test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base",
                   "test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set",
                   "test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched"}),
        frozenset()),
    "tests/test_scope_identity.py": (
        frozenset({"test_i688_only_scope_and_config_changed_under_src",
                   "test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged",
                   # MH1 deviation (reported): the third I688 git wire re-bounded to T1_HEAD
                   "test_i688_tripwire_touches_are_per_file_excludes_only"}),
        frozenset()),
    "tests/test_scope_asset_types.py": (
        frozenset({"test_i701_changed_files_are_the_declared_set",
                   "test_i701_identity_tests_touch_only_the_three_repins",
                   "test_i701_toolbelt_touch_is_the_two_declared_lines"}),
        frozenset({"T2_HEAD"})),
    "tests/test_recon_orchestration.py": (frozenset({"test_tool_order_and_stdin"}), frozenset()),
}
NEW_TEST = "tests/test_multihost_fanout.py"
# MH1-FIX (PLAN v1.82.1): net ":(exclude)" pathspecs MH1 added per touched test file, pinned as
# an exact MULTISET (the I688 pattern). LITERAL strings, never derived from the live files.
MH1_TRIPWIRE_EXCLUDES: dict[str, list[str]] = {
    "tests/test_availability_breaker.py": [
        ":(exclude)src/bughunter/orchestrator/recon_pipeline.py",
        ":(exclude)src/bughunter/tools/recon/external.py"],
    "tests/test_escalation_availability.py": [
        ":(exclude)src/bughunter/orchestrator/recon_pipeline.py",
        ":(exclude)src/bughunter/tools/recon/external.py"],
    "tests/test_escalation_notebook.py": [
        ":(exclude)src/bughunter/orchestrator/recon_pipeline.py",
        ":(exclude)src/bughunter/tools/recon/external.py"],
    "tests/test_escalation_wiring.py": [],
    "tests/test_hunter_toolbelt.py": [
        ":(exclude)src/bughunter/orchestrator/autohunt.py",
        ":(exclude)src/bughunter/orchestrator/autohunt.py"],
    "tests/test_scope_identity.py": [],
    "tests/test_scope_asset_types.py": [],
    "tests/test_recon_orchestration.py": [],
}
QUIET_PATHS = [
    "tests/golden", "tests/fixtures", "tests/conftest.py", "packaging", "README.md", ".claude",
    "models", "src/bughunter/memory", "src/bughunter/campaign", "src/bughunter/notebook",
    "src/bughunter/security", "src/bughunter/tools/vuln", "src/bughunter/tools/recon/openapi.py",
    "src/bughunter/tools/recon/jsextract.py", "src/bughunter/tools/http.py"]


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I654 / I688 helper, copied locally)."""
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


def _declared(table: Mapping[str, tuple[frozenset[str], frozenset[str]]]) -> Iterator[
        tuple[str, frozenset[str], frozenset[str]]]:
    for rel, (amended, added) in table.items():
        yield rel, amended, added


def test_i715_perimeter_definitions_and_test_touches_are_exact() -> None:
    if not _base_available():
        pytest.skip("git history unavailable: 746662f is absent")
    # RF1 (PLAN §RF1.8): the MH1 range is 746662f..95893e7 (immutable), compensated by I729
    head = _git("cat-file", "-e", f"{MH1_HEAD}^{{commit}}")
    if head is None or head.returncode != 0:
        pytest.skip("git history unavailable: 95893e7 is absent")
    changed = _names("diff", "--name-only", MH1_BASE, MH1_HEAD)
    # MH1-FIX (PLAN v1.82.1): the new test file is committed now (it was green before the MH1
    # commit only because it was untracked); NEW_TEST has no 746662f blob, so not a TEST_FILES row
    allowed = {"PLAN.md", NEW_TEST, *SRC_FILES, *TEST_FILES}
    assert changed <= allowed, changed - allowed
    assert set(SRC_FILES) <= changed  # never stale
    quiet = _git("diff", "--quiet", MH1_BASE, MH1_HEAD, "--", *QUIET_PATHS)
    assert quiet is not None and quiet.returncode == 0
    for rel, amended, added in [*_declared(SRC_FILES), *_declared(TEST_FILES)]:
        base_src = _show(rel)
        now_src = _show(rel, MH1_HEAD)
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added, rel
        assert set(base) <= set(now), rel
        assert {k: v for k, v in base.items() if k not in amended} == {
            k: now[k] for k in base if k not in amended}, rel
        assert all(now[k] != base[k] for k in amended), rel  # never stale
        assert _imports(now_src) == _imports(base_src), rel


def test_i715_tripwire_excludes_are_the_declared_multiset() -> None:
    # MH1-FIX (PLAN v1.82.1): reviewer nit #1 / hyp. 904 (I715 side) - pin WHAT was added
    if not _base_available():
        pytest.skip("git history unavailable: 746662f is absent")
    assert set(MH1_TRIPWIRE_EXCLUDES) == set(TEST_FILES)  # never stale
    for rel, expected in MH1_TRIPWIRE_EXCLUDES.items():
        # BH24 (PLAN §BH24.9): re-bounded to the DELIVERED MH1 range, compensated by I743
        diff = _git("diff", "-U0", MH1_BASE, MH1_HEAD, "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        lines = diff.stdout.decode("utf-8").splitlines()
        added = [ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")]
        removed = [ln[1:] for ln in lines if ln.startswith("-") and not ln.startswith("---")]

        def excludes(chunk: list[str]) -> Counter[str]:
            return Counter(m for ln in chunk for m in re.findall(r'"(:\(exclude\)[^"]*)"', ln))

        # a re-punctuated existing line ("]" -> ",") shows as -/+: compare as multisets
        assert excludes(added) - excludes(removed) == Counter(expected), rel
        assert excludes(removed) - excludes(added) == Counter(), rel


# === BH37 (PLAN §BH37.4): a batch the launch gate refuses is not "probed" - I1004-I1009 ========

BH37_BASE = "47e86af"
SEEN = "0 live in-scope URL(s), 0 dropped out of scope"
OK, TIMEOUT, REFUSED = "ok", "timeout", "refused"


def _epoch(hour: int) -> float:
    return datetime(2023, 11, 14, hour, tzinfo=UTC).timestamp()


@dataclass
class Tool:
    """Fake tools below the gate; ``close_after`` = the launch that ends the time window."""

    close_after: int | None = None
    now: float = _epoch(10)
    launches: list[tuple[Any, ...]] = field(default_factory=list)
    nmap: str = ""

    def available(self, tool: str) -> bool:
        return tool in ("httpx", "nmap")

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.launches.append((tuple(argv), stdin, timeout, sorted(env or {}), cwd is None))
        if len(self.launches) == self.close_after:
            self.now = _epoch(20)
        if argv[0] == "nmap":
            return CommandResult(True, 0, self.nmap, "")
        out = "".join(json.dumps({"url": u if "://" in u else f"https://{u}/",
                                  "status_code": 200}) + "\n"
                      for u in (stdin or "").split("\n"))
        return CommandResult(True, 0, out, "")


@dataclass
class Gate:
    guard: ScopeGuard
    tool: Tool
    runner: Any
    checks: list[str]


def _gate(tool: Tool, monkeypatch: pytest.MonkeyPatch, *, forbidden: tuple[str, ...] = (),
          halts: HaltSource | None = None) -> Gate:
    guard = ScopeGuard(
        [detect_scope_asset("*.host-a.test")],
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7,
                        time_windows=[TimeWindow("09:00", "17:00", "UTC")],
                        forbidden_categories=list(forbidden)),  # type: ignore[arg-type]
        clock=lambda: tool.now, halts=halts)
    checks: list[str] = []
    real = guard.check_launch

    def spy(category: Any) -> Any:
        checks.append(category)
        return real(category)

    monkeypatch.setattr(guard, "check_launch", spy)
    return Gate(guard, tool, rp._GuardedRunner(tool, guard, 7), checks)


def _run(gate: Gate, root: Path, n: int, fn: Callable[..., Any] = run_httpx) -> Any:
    return fn(gate.runner, gate.guard, _hx_ctx(root), _hosts(n),
              ReconIdentity.from_guard(gate.guard), timeout=33.0)


def test_i1004_a_batch_refused_by_the_real_gate_is_neither_probed_nor_timed_out(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gate = _gate(Tool(close_after=1), monkeypatch)
    step = _run(gate, tmp_path / "a", 120)
    assert len(gate.tool.launches) == 1 and len(gate.checks) == 3
    assert step.note == (
        "50 live in-scope URL(s), 0 dropped out of scope; batches: 3, timed out: 0, "
        "targets probed: 50/120, not probed (timeout): 0, refused: 2, not probed (refused): 70")
    gate = _gate(Tool(now=_epoch(20)), monkeypatch)
    assert _run(gate, tmp_path / "b", 120).note == (
        f"{SEEN}; batches: 3, timed out: 0, targets probed: 0/120, not probed (timeout): 0, "
        "refused: 3, not probed (refused): 120")
    assert gate.tool.launches == []


@pytest.mark.parametrize("case", ["window", "category"])
def test_i1005_a_single_refused_batch_is_visible(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    gate = (_gate(Tool(now=_epoch(20)), monkeypatch) if case == "window"
            else _gate(Tool(), monkeypatch, forbidden=("ACTIVE_SCANNING",)))
    step = _run(gate, tmp_path, 12)
    assert gate.tool.launches == [] and step.ran is True
    assert step.note == (f"{SEEN}; batches: 1, timed out: 0, targets probed: 0/12, "
                         "not probed (timeout): 0, refused: 1, not probed (refused): 12")


@dataclass
class Canned:
    """One canned result per batch, in order."""

    results: list[CommandResult]
    sent: list[str | None] = field(default_factory=list)

    def available(self, tool: str) -> bool:
        return True

    def run(self, argv: list[str], *, stdin: str | None = None, timeout: float = 120.0,
            env: Mapping[str, str] | None = None, cwd: str | None = None) -> CommandResult:
        self.sent.append(stdin)
        return self.results[len(self.sent) - 1]


CANNED = {
    OK: CommandResult(True, 0, "", ""),
    TIMEOUT: CommandResult(True, 1, "", "t/o", timed_out=True),
    REFUSED: CommandResult(True, 126, "", "refused [OUTSIDE_TIME_WINDOW]"),
}


def _canned(root: Path, monkeypatch: pytest.MonkeyPatch, n: int, results: list[CommandResult],
            fn: Callable[..., Any] = run_httpx) -> Any:
    gate = _gate(Tool(), monkeypatch)
    gate.runner = Canned(results)
    return _run(gate, root, n, fn)


@pytest.mark.parametrize("kinds", list(itertools.product((OK, TIMEOUT, REFUSED), repeat=3)),
                         ids="-".join)
def test_i1006_every_mix_adds_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                 kinds: tuple[str, ...]) -> None:
    size = {k: sum(s for s, x in zip((50, 50, 20), kinds, strict=True) if x == k)
            for k in (OK, TIMEOUT, REFUSED)}
    assert sum(size.values()) == 120
    want = (f"{SEEN}; batches: 3, timed out: {kinds.count(TIMEOUT)}, targets probed: "
            f"{size[OK]}/120, not probed (timeout): {size[TIMEOUT]}")
    if REFUSED in kinds:
        want += f", refused: {kinds.count(REFUSED)}, not probed (refused): {size[REFUSED]}"
    assert _canned(tmp_path, monkeypatch, 120, [CANNED[k] for k in kinds]).note == want


def _bh37_base_run_httpx(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    probe = _git("cat-file", "-e", f"{BH37_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {BH37_BASE} is absent")
    name = "bughunter.tools.recon._bh37_base_external"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.tools.recon"
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show("src/bughunter/tools/recon/external.py", BH37_BASE), name, "exec"),
         module.__dict__)
    fn: Callable[..., Any] = module.run_httpx
    return fn


def _view(step: Any, *, note: bool) -> dict[str, Any]:
    view = asdict(step)
    view["raw"] = Path(view.pop("raw_ref")).read_bytes()
    if not note:
        del view["note"]
    return view


LIVE = json.dumps({"url": "https://h000.host-a.test/", "status_code": 200}) + "\n"
NOT_A_REFUSAL = {
    "wrapper-126": CommandResult(True, 126, LIVE, "sh: httpx: Permission denied"),
    "126-no-stderr": CommandResult(True, 126, LIVE, ""),
    "126-quoting": CommandResult(True, 126, LIVE, "proxy refused [x]"),
    "wrapper-126-silent": CommandResult(True, 126, "", "sh: httpx: Permission denied"),
    "126-no-bracket": CommandResult(True, 126, "", "refused: x"),
    "other-code": CommandResult(True, 1, LIVE, "refused [OUTSIDE_TIME_WINDOW]"),
    "not-started": CommandResult(True, 1, "", "[Errno 13] Permission denied"),
}


@pytest.mark.parametrize("n", [12, 120])
@pytest.mark.parametrize("last", [*NOT_A_REFUSAL, OK, TIMEOUT])
def test_i1007_without_a_refusal_the_step_is_the_base_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, n: int, last: str) -> None:
    base = _bh37_base_run_httpx(monkeypatch)
    result = {**CANNED, **NOT_A_REFUSAL}[last]
    results = [CANNED[TIMEOUT], CANNED[OK]][: 0 if n == 12 else 2] + [result]
    new = _canned(tmp_path / "new", monkeypatch, n, results)
    old = _canned(tmp_path / "old", monkeypatch, n, results, base)
    assert _view(new, note=True) == _view(old, note=True)
    assert "refused" not in new.note


@pytest.mark.parametrize("close_after", [None, 0, 1, 2, 3])
def test_i1008_the_scan_is_the_base_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                        close_after: int | None) -> None:
    base = _bh37_base_run_httpx(monkeypatch)
    seen = []
    for name, fn in (("new", run_httpx), ("old", base)):
        gate = _gate(Tool(close_after=close_after, now=_epoch(20 if close_after == 0 else 10)),
                     monkeypatch)
        step = _run(gate, tmp_path / name, 120, fn)
        assert len(gate.tool.launches) == (3 if close_after is None else close_after)
        assert gate.checks == ["ACTIVE_SCANNING"] * 3
        seen.append((gate.tool.launches, _view(step, note=False)))
    assert seen[0] == seen[1]


def test_i1008_b_a_refusal_that_halts_still_halts(tmp_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    halts = HaltSource(kill=KillSwitch((tmp_path / "KILL",)), window_halts=True)
    gate = _gate(Tool(close_after=1), monkeypatch, halts=halts)
    with pytest.raises(Halt) as info:
        _run(gate, tmp_path, 120)
    assert info.value.kind == "OUTSIDE_WINDOW" and len(gate.tool.launches) == 1


def test_i1008_c_batches_after_a_refused_one_are_launched_as_before(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _bh37_base_run_httpx(monkeypatch)
    seen, notes = [], []
    for name, fn in (("new", run_httpx), ("old", base)):
        gate = _gate(Tool(now=_epoch(20)), monkeypatch)
        check = gate.guard.check_launch

        def then_open(category: Any, check: Any = check, tool: Tool = gate.tool) -> Any:
            decision = check(category)
            tool.now = _epoch(10)  # the window opens right after the first (refused) check
            return decision

        monkeypatch.setattr(gate.guard, "check_launch", then_open)
        step = _run(gate, tmp_path / name, 120, fn)
        assert [stdin for _, stdin, *_ in gate.tool.launches] == [
            "\n".join(_hosts(120)[50:100]), "\n".join(_hosts(120)[100:])]
        assert gate.checks == ["ACTIVE_SCANNING"] * 3
        seen.append((gate.tool.launches, _view(step, note=False)))
        notes.append(step.note)
    assert seen[0] == seen[1]
    assert notes[0] == (
        "70 live in-scope URL(s), 0 dropped out of scope; batches: 3, timed out: 0, "
        "targets probed: 70/120, not probed (timeout): 0, refused: 1, not probed (refused): 50")


def test_i1009_both_httpx_passes_of_a_recon_report_their_refusals(tmp_path: Path) -> None:
    ip = "192.0.2.10"
    window = [TimeWindow("09:00", "17:00", "UTC")]
    notes = {}
    for close_after in (0, 2):
        tool = Tool(close_after=close_after, now=_epoch(10 if close_after else 20),
                    nmap=_nmap_xml({ip: [(8443, "https")]}))
        scope = _scope(["h.test", ip])
        guard = ScopeGuard(scope.assets, ExecutionPolicy(
            required_user_agent="t/1.0", requests_per_second=5, time_windows=window),
            clock=lambda t=tool: t.now)
        root = tmp_path / str(close_after)
        report = rp.run_recon_pipeline(
            scope=scope, guard=guard, ctx=_hx_ctx(root), memory=Memory(root / "state"),
            runner=tool)
        notes[close_after] = [ln for ln in report.tool_lines() if "] httpx" in ln]
    tail = "not probed (timeout): 0, refused: 1, not probed (refused): 1 [oos: 0 dropped]"
    assert notes[0] == [f"  [ran ] httpx: {SEEN}; batches: 1, timed out: 0, "
                        f"targets probed: 0/1, {tail}"]
    assert len(notes[2]) == 2 and "batches" not in notes[2][0]
    assert notes[2][1].endswith(f"targets probed: 0/1, {tail}")
