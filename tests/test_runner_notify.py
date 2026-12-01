"""S4-3 — I71: notifications carry ids and counts only, never block (PLAN « Incrément S4 »
§S4.4.8, hyp. 128/141).

* every payload has EXACTLY the fixed keys, for every event type;
* canaries — the target name, its host, a URL, a finding title, a checkpoint note, the
  ``Halt.detail`` of a target kill (a path holding the target name) and the
  ``$BUGHUNTER_KILL_FILE`` path — appear in NO payload of an end-to-end run (they may
  appear in the LOCAL journal);
* ``dispatch_safely`` never raises (type name only); the default notifier is the log one and
  no HTTP client exists in the notify module.
"""

from __future__ import annotations

import ast
import json
import logging
import signal
from pathlib import Path

import pytest

from _campaign_fakes import add_draft
from _runner_rig import make_campaign, make_rig, no_network, no_popen
from bughunter import cli
from bughunter.memory import Memory
from bughunter.runner.events import EVENT_TYPES, Event
from bughunter.runner.notify import (
    NOTIFY_LOGGER,
    NOTIFY_MAX_RETRIES,
    PAYLOAD_KEYS,
    LogNotifier,
    build_notifier,
    dispatch_safely,
    notification_payload,
)
from bughunter.runner.supervisor import default_deps, run_runner
from bughunter.security import halt as halt_mod

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
CANARY_TARGET = "zz-canary-target.example"


@pytest.fixture(autouse=True)
def _no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    no_network(monkeypatch)
    no_popen(monkeypatch)


@pytest.mark.parametrize("name", sorted(EVENT_TYPES))
def test_every_payload_has_exactly_the_fixed_keys(name: str) -> None:
    event = Event(name, 1.0, target="secret-target.example", campaign_id="cp_1",  # type: ignore[arg-type]
                  checkpoint_id="ck_1", gate="after_recon", counts={"items": 2}, exit=3,
                  detail="/state/secret-target.example/KILL")
    payload = notification_payload(event, runner="vps-1",
                                   alias_of={"secret-target.example": "t7"})
    assert tuple(payload) == PAYLOAD_KEYS
    assert payload["alias"] == "t7" and payload["runner"] == "vps-1"
    assert "secret-target" not in json.dumps(payload)
    bare = notification_payload(Event(name, 1.0), runner="r", alias_of={})  # type: ignore[arg-type]
    assert tuple(bare) == PAYLOAD_KEYS and bare["alias"] is None


def test_an_unconfigured_target_gets_no_alias_at_all() -> None:
    payload = notification_payload(Event("child_error", 1.0, target="other.example"),
                                   runner="r", alias_of={"a.example": "t1"})
    assert payload["alias"] is None and "other" not in json.dumps(payload)


def test_dispatch_safely_never_raises_and_reports_the_type_only() -> None:
    class Broken:
        def send(self, payload: object) -> None:
            raise ValueError("https://secret.example/?token=abc")

    assert dispatch_safely(Broken(), {"v": 1}) == "ValueError"
    assert dispatch_safely(LogNotifier(), {"v": 1}) is None
    assert NOTIFY_MAX_RETRIES == 3


def test_the_default_notifier_is_the_log_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = rig.config(["a.example"])
    notifier = build_notifier(cfg)
    assert type(notifier) is LogNotifier
    assert type(default_deps(cfg).notifier) is LogNotifier
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        notifier.send({"v": 1, "event": "runner_started"})
    assert '"event": "runner_started"' in caplog.text


def test_the_notify_module_builds_no_network_client() -> None:
    tree = ast.parse((SRC / "runner" / "notify.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "json", "logging", "collections", "typing"}, imported


def test_no_canary_reaches_a_payload_end_to_end(tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    codes = [15, 17, 1, 130, 0, 2]
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (
        1.0, codes[n % len(codes)], {signal.SIGTERM: 130}))
    kill_file = tmp_path / "ops" / f"{CANARY_TARGET}-PANIC"
    monkeypatch.setenv(halt_mod.KILL_FILE_ENV, str(kill_file))
    camp = make_campaign(rig.state, CANARY_TARGET, pending=True, note_asset="canaryhost")
    add_draft(Memory(rig.state / CANARY_TARGET), "ep_canary", "idor",
              title="CanaryFindingTitle on https://canaryhost.example/admin")  # benign data
    del camp
    make_campaign(rig.state, "b.example")
    cfg = rig.config([CANARY_TARGET, "b.example"], max_concurrent_campaigns=2,
                     error_backoff_s=[1], max_consecutive_errors=100)

    def hook(total: float) -> None:
        if total == 20:
            assert cli.main(
                ["runner", "kill", "--target", CANARY_TARGET]) == 0
        if total == 60:
            assert cli.main(
                ["runner", "unkill", "--target", CANARY_TARGET]) == 0
        if total == 200:   # a human touches the $BUGHUNTER_KILL_FILE flag only
            kill_file.parent.mkdir()
            kill_file.write_text("")

    rig.sleep.hook = hook
    assert run_runner(cfg, rig.deps()) == 14
    payloads = json.dumps(rig.notifier.payloads)
    events = {p["event"] for p in rig.notifier.payloads}
    assert {"checkpoint_pending", "kill_engaged", "target_suspended", "rate_cap_paused",
            "rate_cap_resumed", "window_paused", "child_error", "campaign_done",
            "runner_started", "runner_stopped"} <= events
    for canary in (CANARY_TARGET, "canaryhost", "zz-canary", "https://", "/admin",
                   "CanaryFindingTitle",
                   str(kill_file), "PANIC", str(rig.state), "KILL"):
        assert canary not in payloads, canary
    journal = json.dumps(rig.events())
    assert str(kill_file) in journal                    # the detail stays LOCAL
    assert all(p["alias"] in (None, "t1", "t2") for p in rig.notifier.payloads)
