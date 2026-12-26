"""S4-1 — disk footprint of the kill-switch (PLAN « Incrément S4 » §S4.4.1 rule 7, I76 (b)–(c)).

(a) is the existing goldens (S1a, I29 ``routing_single_card.json``, S3-0 ``burp_off.json``,
S4-0 ``s4_state_files.json``) passing WITHOUT regeneration. Here:

(b) every attended command of the S4-0 scenarios (``recon``, ``surface``, ``hunt``,
    ``validate``, ``campaign run|resume|status|review|approve|reject|requeue|discard|report``)
    is run with SPIES on every filesystem mutation primitive (``os.mkdir``/``makedirs``/
    ``open``/``replace``/``rename``/``symlink``/``link``/``unlink``/``rmdir``/``truncate``,
    ``io.open``/``builtins.open`` in a write mode): none ever targets ``state/.runner`` or a
    ``KILL`` path — and the kill paths ARE ``lstat``-ed (the check is live in attended mode),
    and nothing exists there afterwards;
(c) ``state/.runner/`` appears only after ``runner kill`` (global), ``state/<t>/KILL`` only
    after ``runner kill --target``; ``runner unkill`` creates nothing.

Hermetic: the S4-0 rig (imported, unchanged) — scripted LLM on ``MockTransport``, benign IDOR
target, fake recon tool, the REAL ``config.build_guard``, sockets refused.
"""

from __future__ import annotations

import builtins
import io
import os
import socket
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from bughunter.cli import main
from test_s4_golden import (
    CAMPAIGN,
    SCENARIOS,
    STANDALONE,
    Driver,
    S4Rig,
    Scenario,
    install_s4,
    tree,
)

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


@dataclass
class Spy:
    """Every mutation attempted on a watched path, and every ``lstat`` of a KILL path."""

    state_root: Path
    touched: list[tuple[str, str]] = field(default_factory=list)
    lstats: list[str] = field(default_factory=list)
    names: set[str] = field(default_factory=set)       # positive control: every mutated name

    def watched(self, path: Any) -> bool:
        try:
            p = Path(os.fsdecode(path)) if not isinstance(path, int) else None
        except TypeError:
            return False
        if p is None:
            return False
        parts = p.parts
        return ".runner" in parts or p.name == "KILL" or p.name.startswith(".KILL")

    def note(self, op: str, path: Any) -> None:
        if not isinstance(path, int):
            self.names.add(Path(os.fsdecode(path)).name)
        if self.watched(path):
            self.touched.append((op, os.fsdecode(path)))


def _mode_writes(mode: str) -> bool:
    return any(c in mode for c in "wax+")


@pytest.fixture
def spy_install() -> Iterator[Any]:
    """``install(m, state_root) -> Spy``: patches the primitives in the MonkeyPatch ``m``."""

    def install(m: pytest.MonkeyPatch, state_root: Path) -> Spy:
        spy = Spy(state_root)

        def wrap_path_op(mod: Any, name: str, n_paths: int = 1) -> None:
            real = getattr(mod, name)

            def fake(*a: Any, **k: Any) -> Any:
                for p in a[:n_paths]:
                    spy.note(name, p)
                return real(*a, **k)

            m.setattr(mod, name, fake)

        for name in ("mkdir", "makedirs", "unlink", "remove", "rmdir", "truncate"):
            wrap_path_op(os, name)
        for name in ("replace", "rename", "symlink", "link"):
            wrap_path_op(os, name, 2)

        real_os_open = os.open

        def os_open(path: Any, flags: int, *a: Any, **k: Any) -> int:
            if flags & _WRITE_FLAGS:
                spy.note("os.open", path)
            return real_os_open(path, flags, *a, **k)

        m.setattr(os, "open", os_open)
        real_open = io.open

        def any_open(file: Any, mode: str = "r", *a: Any, **k: Any) -> Any:
            if _mode_writes(mode):
                spy.note("open", file)
            return real_open(file, mode, *a, **k)

        m.setattr(io, "open", any_open)
        m.setattr(builtins, "open", any_open)
        real_lstat = os.lstat

        def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
            if spy.watched(path):
                spy.lstats.append(os.fsdecode(path))
            return real_lstat(path, *a, **k)

        m.setattr(os, "lstat", lstat)
        return spy

    yield install


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in the S4 disk-footprint test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


ATTENDED = {"recon", "surface", "hunt", "validate", "run", "resume", "status", "review",
            "approve", "reject", "requeue", "discard", "report"}
NETWORKED = {"recon", "surface", "hunt", "validate", "run", "resume"}


def _verb(argv: list[str]) -> str:
    rest = [a for a in argv if not a.startswith("-")]
    for a in rest:
        if a in ATTENDED and a != "campaign":
            return a
    return ""


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_attended_commands_only_lstat_the_kill_paths(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    root = tmp_path / name
    state_root, flags = install_s4(root, monkeypatch, rig)
    sc = Scenario(name, root, state_root, flags, rig)
    capsys.readouterr()
    with monkeypatch.context() as m:                         # spies off before asserting
        spy = spy_install(m, state_root)
        SCENARIOS[name](Driver(sc, capsys))
    verbs = {_verb(s.argv) for s in sc.steps}
    assert verbs <= ATTENDED and verbs, verbs
    assert spy.touched == [], spy.touched                    # no mkdir/open/... on S4 paths
    # positive control: the spies DID see the commands' ordinary writes
    assert {".campaign.lock", "campaign.json"} & spy.names or "endpoints.jsonl" in spy.names
    for s in sc.steps:
        assert not any(k == ".runner" or k.startswith(".runner/") or k.endswith("/KILL")
                       for k in s.after), s.argv
        assert not any(("reqcap" in k) or ("meter" in k) for k in s.after), s.argv
    assert not (state_root / ".runner").exists()
    if verbs & NETWORKED and any(s.exit == 0 or s.llm_calls or s.target_requests
                                 for s in sc.steps):
        # the attended kill check is LIVE: both kill paths were lstat-ed (read-only)
        kills = {Path(p).relative_to(state_root).as_posix() for p in spy.lstats}
        assert ".runner/KILL" in kills, kills
        assert kills & {f"bughunter_{CAMPAIGN}/KILL", f"bughunter_{STANDALONE}/KILL"}, kills
    if any(s.target_requests for s in sc.steps):
        assert ".ratelimit" in spy.names                     # the real guard's own file


def test_runner_kill_global_is_the_only_creator_of_the_runner_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spy_install: Any
) -> None:
    rig = S4Rig()
    state_root, _ = install_s4(tmp_path, monkeypatch, rig)
    before = tree(state_root)
    with monkeypatch.context() as m:
        spy = spy_install(m, state_root)
        assert main(["runner", "unkill"]) == 0
        assert main(["runner", "unkill", "--target", CAMPAIGN]) == 0
        assert spy.touched == [] and tree(state_root) == before   # unkill of nothing
        assert main(["runner", "kill", "--target", CAMPAIGN]) == 0
        after_target = tree(state_root)
        assert set(after_target) - set(before) == {f"bughunter_{CAMPAIGN}/KILL"}
        assert not (state_root / ".runner").exists()
        assert main(["runner", "kill"]) == 0
        after_global = tree(state_root)
        assert set(after_global) - set(after_target) == {".runner", ".runner/KILL"}
    ops = {op for op, _ in spy.touched}
    assert ops <= {"mkdir", "makedirs", "open", "os.open", "replace", "unlink"}, spy.touched
    assert str(state_root).startswith(str(tmp_path))         # never the checkout's state/
    assert main(["runner", "unkill"]) == 0
    assert main(["runner", "unkill", "--target", CAMPAIGN]) == 0
    remaining = tree(state_root)
    assert set(remaining) - set(before) == {".runner"}      # the empty dir stays (harmless)


# --- S4-2 extension (I76 for what S4-2 adds) -------------------------------------------------
# (b) no attended command ever BUILDS an hourly cap / token meter / unattended halt source or
#     installs the unattended signal handlers (so no reqcap/meter file can appear);
# (c) ``state/.runner/`` (reqcap + meter only) appears after an UNATTENDED child, which adds no
#     new kind of file under ``state/<t>/``; a child halted in pre-flight creates nothing.

from bughunter import cli, config  # noqa: E402
from bughunter.campaign import CampaignStore  # noqa: E402
from bughunter.security import HourlyCap, TokenMeter  # noqa: E402


@dataclass
class Builds:
    calls: list[str] = field(default_factory=list)


def _spy_builds(m: pytest.MonkeyPatch) -> Builds:
    builds = Builds()
    for cls in (HourlyCap, TokenMeter):
        real_init = cls.__init__

        def init(self: Any, *a: Any, _real: Any = real_init, _n: str = cls.__name__,
                 **k: Any) -> None:
            builds.calls.append(_n)
            _real(self, *a, **k)

        m.setattr(cls, "__init__", init)
    real_halts = config.unattended_halts

    def halts(*a: Any, **k: Any) -> Any:
        builds.calls.append("unattended_halts")
        return real_halts(*a, **k)

    m.setattr(config, "unattended_halts", halts)

    def install(stop: Any) -> Any:
        builds.calls.append("signals")
        return lambda: None

    m.setattr(cli, "_install_unattended_signals", install)
    return builds


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_attended_commands_never_build_a_cap_or_a_meter(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    root = tmp_path / name
    state_root, flags = install_s4(root, monkeypatch, rig)
    sc = Scenario(name, root, state_root, flags, rig)
    capsys.readouterr()
    with monkeypatch.context() as m:
        builds = _spy_builds(m)
        spy = spy_install(m, state_root)
        SCENARIOS[name](Driver(sc, capsys))
    assert builds.calls == []
    assert spy.touched == [] and not (state_root / ".runner").exists()


def _runner_yaml(root: Path, card: str) -> Path:
    path = root / "etc" / "runner.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "version: 1\n"
        "targets:\n"
        f"  - target: {CAMPAIGN}\n"
        f"    model: {card}\n", encoding="utf-8")
    return path


def _to_hunt(sc: Scenario, run: Driver) -> None:
    """``campaign run`` (attended, three gates) up to the approved before_hunt gate."""
    step = run(["campaign", "run", CAMPAIGN], llm=True)
    store = CampaignStore(sc.state_root / f"bughunter_{CAMPAIGN}")
    for _ in range(4):
        meta = store.load_meta()
        assert meta is not None
        ck = store.pending_checkpoint(meta.id)
        if step.exit != 10 or ck is None:
            break
        run(["campaign", "approve", CAMPAIGN, ck.id, "--all"])
        if ck.gate == "before_hunt":
            return
        step = run(["campaign", "resume", CAMPAIGN], llm=True)
    raise AssertionError("no before_hunt gate reached")


@pytest.mark.parametrize("mode", ["attended", "unattended"])
def test_runner_dir_appears_only_with_an_unattended_child(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    state_root, flags = install_s4(tmp_path, monkeypatch, rig)
    monkeypatch.setattr(cli, "_unattended_clock", lambda: 1_700_000_000.0)
    monkeypatch.setattr(cli, "_install_unattended_signals", lambda stop: lambda: None)
    sc = Scenario(mode, tmp_path, state_root, flags, rig)
    run = Driver(sc, capsys)
    _to_hunt(sc, run)
    assert not (state_root / ".runner").exists()
    extra = (["--unattended", "--runner-config", str(_runner_yaml(tmp_path, flags[1]))]
             if mode == "unattended" else [])
    step = run(["campaign", "resume", CAMPAIGN, *extra], llm=True)
    assert step.exit in (0, 10, 11) and step.llm_calls and step.target_requests
    runner = sorted(k for k in step.after if k == ".runner" or k.startswith(".runner/"))
    if mode == "attended":
        assert runner == []
    else:
        assert runner == [".runner", ".runner/meter.json", ".runner/meter.lock", ".runner/reqcap",
                          f".runner/reqcap/{CAMPAIGN}.json", f".runner/reqcap/{CAMPAIGN}.lock",
                          ".runner/requests", f".runner/requests/{CAMPAIGN}.jsonl"]
    # no new KIND of file under state/<t>/ (same top-level names as the attended resume)
    names = {k.split("/")[1] for k in step.after if k.startswith(f"bughunter_{CAMPAIGN}/")}
    assert names <= {".campaign.lock", ".ledger.lock", ".ratelimit", "accounts.json",
                     "campaign.json", "campaign.jsonl", "campaign_cards.jsonl",
                     "checkpoints.jsonl", "endpoints.jsonl", "findings.jsonl",
                     "hypotheses.jsonl", "raw", "reports", "scope.json", "scope.md",
                     "surface.json", "trajectories.jsonl",
                     "assets.json", "recon.md"}, names  # BH33 (PLAN §BH33.6)
    assert not any(k.endswith("/KILL") for k in step.after)


def test_a_child_halted_in_preflight_touches_no_runner_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    spy_install: Any
) -> None:
    rig = S4Rig()
    state_root, flags = install_s4(tmp_path, monkeypatch, rig)
    sc = Scenario("preflight", tmp_path, state_root, flags, rig)
    run = Driver(sc, capsys)
    _to_hunt(sc, run)
    cfg = _runner_yaml(tmp_path, flags[1])
    cfg.write_text(cfg.read_text(encoding="utf-8")
                   + "budget:\n  tokens_per_24h: 1\n  llm_calls_per_24h: 1\n", encoding="utf-8")
    before = tree(state_root)
    with monkeypatch.context() as m:
        spy = spy_install(m, state_root)
        step = run(["campaign", "resume", CAMPAIGN, "--unattended", "--runner-config",
                    str(cfg)], llm=True)
    assert step.exit == 16 and spy.touched == [] and tree(state_root) == before


# --- S4-3 (I76 (c), I73): the runner subcommands' footprint --------------------------------


def test_s4_3_runner_commands_footprint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # status/review/release on a virgin state create NOTHING; stop creates .runner/STOP only;
    # a runner run creates only its own files under .runner/ and nothing under state/<t>/.
    from _runner_rig import make_campaign, make_rig, no_popen
    from bughunter import cli as cli_mod

    no_popen(monkeypatch)                     # backstop: no real process (S4-3)
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    monkeypatch.setattr(cli_mod, "_runner_deps", lambda cfg: rig.deps())
    cfg = str(rig.config(["a.example"]).source)
    make_campaign(rig.state, "a.example", pending=False)
    base = tree(rig.state)
    for argv in (["status"], ["review"], ["release", "--budget"],
                 ["release", "--target", "a.example"]):
        assert main(["runner", *argv, "--config", cfg]) == 0
        assert tree(rig.state) == base, argv
    assert main(["runner", "stop"]) == 0
    assert set(tree(rig.state)) - set(base) == {".runner", ".runner/STOP"}
    assert main(["runner", "run", "--config", cfg]) == 0          # consumes STOP
    assert main(["runner", "run", "--config", cfg, "--once"]) == 0
    after = tree(rig.state)
    assert {k: v for k, v in after.items() if not k.startswith(".runner")} == base
    assert sorted(k for k in after if k.startswith(".runner")) == [
        ".runner", ".runner/events.jsonl", ".runner/runner.json", ".runner/runner.lock",
        ".runner/state.lock"]


# --- S4-6 (I76 extended, I79): the per-request journal -------------------------------------
# (b) no attended command ever BUILDS a RequestJournal nor appends to one, and every guard of an
#     attended command has ``audit is None``; (c) ``runner requests`` creates nothing.

from bughunter.security import ScopeGuard  # noqa: E402
from bughunter.tools import requestlog  # noqa: E402


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_s4_6_attended_commands_never_journal_a_request(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    root = tmp_path / name
    state_root, flags = install_s4(root, monkeypatch, rig)
    sc = Scenario(name, root, state_root, flags, rig)
    capsys.readouterr()
    journal_calls: list[str] = []
    audits: list[object] = []
    with monkeypatch.context() as m:
        real_init = requestlog.RequestJournal.__init__

        def init(self: Any, *a: Any, **k: Any) -> None:
            journal_calls.append("RequestJournal")
            real_init(self, *a, **k)

        def append(*a: Any, **k: Any) -> Any:
            journal_calls.append("append_jsonl")
            raise AssertionError("an attended command journaled a request")

        m.setattr(requestlog.RequestJournal, "__init__", init)
        m.setattr(requestlog, "append_jsonl", append)
        real_check = ScopeGuard.check_url

        def check_url(self: ScopeGuard, *a: Any, **k: Any) -> Any:
            audits.append(self.audit)
            return real_check(self, *a, **k)

        m.setattr(ScopeGuard, "check_url", check_url)
        spy = spy_install(m, state_root)
        SCENARIOS[name](Driver(sc, capsys))
    assert journal_calls == [] and set(audits) <= {None}
    assert spy.touched == [] and not (state_root / ".runner").exists()
    for s in sc.steps:
        assert not any("requests" in k for k in s.after if k.startswith(".runner")), s.argv


def test_s4_6_runner_requests_creates_nothing(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    from _runner_rig import make_campaign, make_rig, no_popen

    no_popen(monkeypatch)
    rig = make_rig(tmp_path, monkeypatch)
    cfg = str(rig.config(["a.example"]).source)
    make_campaign(rig.state, "a.example", pending=False)
    base = tree(rig.tmp)
    for argv in ([], ["--json"], ["--target", "a.example", "--last", "1"]):
        assert main(["runner", "requests", "--config", cfg, *argv]) == 0
        assert tree(rig.tmp) == base, argv
    assert not (rig.state / ".runner").exists()


# --- S4-5 (I76 extended): the webhook channel adds no file and writes nothing on refusal -----


def test_s4_5_webhook_runner_footprint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # a webhook config: status/review/requests create nothing (no variable needed); a missing
    # variable or an in-scope endpoint => exit 2 with NOTHING written; a run with a webhook
    # creates exactly the files of a [log] run (the channel writes no file).
    import dataclasses
    import json

    import httpx

    from _runner_rig import make_campaign, make_rig, no_popen
    from bughunter import cli as cli_mod
    from bughunter.runner.notify import build_notifier

    no_popen(monkeypatch)
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    posts: list[str] = []

    def hook(request: httpx.Request) -> httpx.Response:
        posts.append(str(request.url))
        return httpx.Response(204)

    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(
        transport=httpx.MockTransport(hook), **kw))
    monkeypatch.setattr(cli_mod, "_runner_deps", lambda c: dataclasses.replace(
        rig.deps(), notifier=build_notifier(c)))
    make_campaign(rig.state, "a.example", pending=False)
    cfg = str(rig.config(["a.example"], notify={
        "channels": ["log", "webhook"], "webhook": {"url_env": "BUGHUNTER_WEBHOOK_URL"}}).source)
    base, base_state = tree(rig.tmp), tree(rig.state)
    for argv in (["status"], ["review"], ["requests"]):
        assert main(["runner", *argv, "--config", cfg]) == 0
        assert tree(rig.tmp) == base, argv
    assert main(["runner", "run", "--config", cfg, "--once"]) == 2          # variable unset
    monkeypatch.setenv("BUGHUNTER_WEBHOOK_URL", "https://hooks.a.example/h")  # in a's scope
    assert main(["runner", "run", "--config", cfg, "--once"]) == 2
    assert tree(rig.tmp) == base and posts == []
    monkeypatch.setenv("BUGHUNTER_WEBHOOK_URL", "https://hooks.notify.example/h")
    assert main(["runner", "run", "--config", cfg, "--once"]) == 0
    after = tree(rig.state)
    assert {k: v for k, v in after.items() if not k.startswith(".runner")} == base_state
    assert sorted(k for k in after if k.startswith(".runner")) == [
        ".runner", ".runner/events.jsonl", ".runner/runner.json", ".runner/runner.lock",
        ".runner/state.lock"]
    assert posts and set(posts) == {"https://hooks.notify.example/h"}
    assert "hooks.notify.example" not in json.dumps(
        [after[".runner/events.jsonl"], after[".runner/runner.json"]], default=str)


# --- S4-7b (I76 extended, I83): `runner egress` creates nothing ------------------------------


def test_s4_7b_runner_egress_creates_nothing(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    from _runner_rig import make_campaign, make_rig, no_popen
    from bughunter.runner import egress

    no_popen(monkeypatch)
    rig = make_rig(tmp_path, monkeypatch)
    monkeypatch.setattr(egress, "_resolve", lambda host: ("127.0.0.1",))
    monkeypatch.setattr(egress, "RESOLV_CONF", tmp_path / "absent-resolv.conf")
    cfg = str(rig.config(["a.example"]).source)
    make_campaign(rig.state, "a.example", pending=False)
    base = tree(rig.tmp)
    for argv in ([], ["--no-resolve"]):
        assert main(["runner", "egress", "--config", cfg, *argv]) == 0
        assert tree(rig.tmp) == base, argv
    assert not (rig.state / ".runner").exists()
    assert "IPAddressDeny=" in capsys.readouterr().out


# --- S4-9a (I99): the cost meter ---------------------------------------------------------------
# (b) no attended command ever BUILDS a CostMeter, also with a priced card; (c) an unattended
# child builds one only under a cost cap: without it no cost file; with it cost.json/cost.lock
# and nothing else; the read-only runner commands create nothing.

from bughunter.security import CostMeter  # noqa: E402

_TARIFF = 'tariff:\n  currency: EUR\n  input_per_mtok: "0.25"\n  output_per_mtok: "1.00"\n'


def _spy_cost_builds(m: pytest.MonkeyPatch) -> list[str]:
    built: list[str] = []
    real = CostMeter.__init__

    def init(self: Any, *a: Any, **k: Any) -> None:
        built.append("CostMeter")
        real(self, *a, **k)

    m.setattr(CostMeter, "__init__", init)
    return built


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_s4_9a_attended_commands_never_build_a_cost_meter(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    root = tmp_path / name
    state_root, flags = install_s4(root, monkeypatch, rig)
    sc = Scenario(name, root, state_root, flags, rig)
    capsys.readouterr()
    with monkeypatch.context() as m:
        built = _spy_cost_builds(m)
        spy = spy_install(m, state_root)
        SCENARIOS[name](Driver(sc, capsys))
    assert built == [] and spy.touched == []
    assert not any("cost" in k for s in sc.steps for k in s.after)


@pytest.mark.parametrize("capped", [False, True])
def test_s4_9a_cost_files_appear_only_under_a_cap(
    capped: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    rig = S4Rig()
    state_root, flags = install_s4(tmp_path, monkeypatch, rig)
    monkeypatch.setattr(cli, "_unattended_clock", lambda: 1_700_000_000.0)
    monkeypatch.setattr(cli, "_install_unattended_signals", lambda stop: lambda: None)
    sc = Scenario("cost", tmp_path, state_root, flags, rig)
    run = Driver(sc, capsys)
    _to_hunt(sc, run)
    card = Path(flags[1])
    card.write_text(card.read_text(encoding="utf-8") + _TARIFF, encoding="utf-8")
    cfg = _runner_yaml(tmp_path, flags[1])
    if capped:
        cfg.write_text(cfg.read_text(encoding="utf-8") + 'budget:\n  cost_per_24h: "900000"\n'
                       "  cost_currency: EUR\n", encoding="utf-8")
    built = _spy_cost_builds(monkeypatch)
    step = run(["campaign", "resume", CAMPAIGN, "--unattended", "--runner-config", str(cfg)],
               llm=True)
    assert step.exit in (0, 10, 11) and step.llm_calls
    cost = sorted(k for k in step.after if "cost" in k)
    assert cost == ([".runner/cost.json", ".runner/cost.lock"] if capped else [])
    assert built == (["CostMeter"] if capped else [])


# --- S4-9c (I99 for the LLM stop): KILL_LLM ----------------------------------------------------
# (b) every attended scenario only lstats the LLM flags (live check, nothing written); (c) a
# KILL_LLM appears only after ``runner kill --llm``, and neither switch ever creates the other.

@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_s4_9c_attended_commands_only_lstat_the_llm_flags(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], spy_install: Any
) -> None:
    rig = S4Rig()
    root = tmp_path / name
    state_root, flags = install_s4(root, monkeypatch, rig)
    sc = Scenario(name, root, state_root, flags, rig)
    capsys.readouterr()
    with monkeypatch.context() as m:
        spy = spy_install(m, state_root)
        real = os.lstat
        seen: list[str] = []

        def lstat(path: Any, *a: Any, **k: Any) -> os.stat_result:
            if str(path).endswith("KILL_LLM"):
                seen.append(os.fsdecode(path))
            return real(path, *a, **k)

        m.setattr(os, "lstat", lstat)
        SCENARIOS[name](Driver(sc, capsys))
    assert spy.touched == []
    assert not any("KILL_LLM" in k for s in sc.steps for k in s.after)
    if any(s.llm_calls for s in sc.steps):                    # the check is live: both flags
        rel = {Path(p).relative_to(state_root).as_posix() for p in seen}
        assert ".runner/KILL_LLM" in rel and rel & {f"bughunter_{CAMPAIGN}/KILL_LLM",
                                                    f"bughunter_{STANDALONE}/KILL_LLM"}, rel


def test_s4_9c_only_runner_kill_llm_creates_the_llm_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spy_install: Any
) -> None:
    rig = S4Rig()
    state_root, _ = install_s4(tmp_path, monkeypatch, rig)
    before = tree(state_root)
    with monkeypatch.context() as m:
        spy = spy_install(m, state_root)
        assert main(["runner", "unkill", "--llm"]) == 0
        assert main(["runner", "unkill", "--llm", "--target", CAMPAIGN]) == 0
        assert spy.touched == [] and tree(state_root) == before
        assert main(["runner", "kill", "--llm", "--target", CAMPAIGN]) == 0
        one = tree(state_root)
        assert set(one) - set(before) == {f"bughunter_{CAMPAIGN}/KILL_LLM"}
        assert main(["runner", "kill", "--llm"]) == 0
        both = tree(state_root)
        assert set(both) - set(one) == {".runner", ".runner/KILL_LLM"}
    # the kill-switch commands leave them alone
    assert main(["runner", "kill"]) == main(["runner", "unkill"]) == 0
    assert main(["runner", "unkill", "--target", CAMPAIGN]) == 0
    assert tree(state_root) == both
    assert main(["runner", "unkill", "--llm"]) == 0
    assert main(["runner", "unkill", "--llm", "--target", CAMPAIGN]) == 0
    assert set(tree(state_root)) - set(before) == {".runner"}
