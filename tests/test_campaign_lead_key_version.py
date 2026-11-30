"""S1.5-2 — the ``Lead.key`` format is frozen PER CAMPAIGN (PLAN §S1.5.2, §S1.5.5 I25).

``CampaignMeta.lead_key_version``: absent from an older ``campaign.json`` => 1, set to 2 by
``new_campaign``, validated, preserved by every rewrite. A v1 campaign (legacy
``campaign.json``) resumed by the engine only ever sees v1 keys: no v2 item is created, no v1
item is withdrawn, nothing is hunted twice, and ``requeue`` still finds its lead. ``campaign
status`` shows the version. Hermetic (tmp ledgers, fake verticals, socket refused — I9).
"""

from __future__ import annotations

import json
import socket
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from _campaign_fakes import World, world
from bughunter import config
from bughunter.campaign import (
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_NEEDS_HUMAN,
    CampaignConfig,
    CampaignMeta,
    CampaignStore,
    decide,
    new_campaign,
    requeue,
)
from bughunter.cli import main
from test_campaign_lead_key_hosts import A, HostVertical, cfg


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign lead-key-version test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _record(**kw: Any) -> dict[str, Any]:
    meta = CampaignMeta(id="cp_1", target="t", created_ts="2026-01-01T00:00:00Z",
                        config=CampaignConfig(), state="running")
    return meta.to_record() | kw


def make_legacy(w: World) -> None:
    """Rewrite ``campaign.json`` as an S1 campaign wrote it: no ``lead_key_version``."""
    record = json.loads(w.store.meta_path.read_text(encoding="utf-8"))
    del record["lead_key_version"]
    w.store.meta_path.write_text(json.dumps(record), encoding="utf-8")


def events(w: World) -> list[str]:
    lines = w.store.campaign_path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line)["last"]["event"] for line in lines
            if json.loads(line).get("type") == "work_item"]


# --- CampaignMeta ------------------------------------------------------------------------------

def test_meta_absent_version_is_1_and_record_always_carries_it() -> None:
    record = _record()
    assert record["lead_key_version"] == 1                       # to_record always writes it
    del record["lead_key_version"]
    assert CampaignMeta.from_record(record).lead_key_version == 1
    assert CampaignMeta(id="cp_1", target="t", created_ts="", config=CampaignConfig(),
                        state="running").lead_key_version == 1   # dataclass default


@pytest.mark.parametrize("version", [1, 2])
def test_meta_round_trip(version: int) -> None:
    meta = CampaignMeta.from_record(_record(lead_key_version=version))
    assert meta.lead_key_version == version
    again = CampaignMeta.from_record(json.loads(json.dumps(meta.to_record())))
    assert again == meta and again.to_record()["lead_key_version"] == version


@pytest.mark.parametrize("bad", [0, 3, -1, True, False, 2.0, "2", None, [2]])
def test_meta_rejects_unknown_versions(bad: Any) -> None:
    with pytest.raises(ValueError):
        CampaignMeta.from_record(_record(lead_key_version=bad))


def test_new_campaign_is_v2_and_rewrites_preserve_it(tmp_path: Path) -> None:
    v = HostVertical("idor")
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    assert json.loads(w.store.meta_path.read_text())["lead_key_version"] == 2
    with w.store.lock():
        w.store.save_meta(replace(w.meta(), iterations=3))
    assert w.meta().lead_key_version == 2
    r = w.run()
    assert r.exit_code == EXIT_CHECKPOINT and w.meta().lead_key_version == 2
    with w.store.lock():
        decide(w.store, w.meta(), str(r.pending_checkpoint), approve="all")
    assert w.run().exit_code == EXIT_DONE
    assert json.loads(w.store.meta_path.read_text())["lead_key_version"] == 2
    assert set(v.versions) == {2}


# --- a legacy v1 campaign resumes with v1 keys only ---------------------------------------

def test_v1_campaign_resumes_with_v1_keys_only_and_never_rehunts(tmp_path: Path) -> None:
    v = HostVertical("idor")                                     # same path on two hosts
    w = world(tmp_path, [v], config=cfg(gates=frozenset({"before_hunt"})))
    make_legacy(w)
    assert w.meta().lead_key_version == 1

    r1 = w.run()                                                 # seeds, pauses at before_hunt
    assert r1.exit_code == EXIT_CHECKPOINT
    (item,) = [i for i in w.items() if i.kind == "endpoint"]     # v1: host-blind, ONE item
    assert item.key == "idor:GET:/a:p"
    with w.store.lock():
        decide(w.store, w.meta(), str(r1.pending_checkpoint), approve="all")

    r2 = w.run()                                                 # resume: recheck + hunt
    assert r2.exit_code == EXIT_DONE
    assert v.hunted == [(item.ref_id, "idor:GET:/a:p")]
    r3 = w.run()                                                 # resume again: nothing new
    assert r3.exit_code == EXIT_DONE
    assert len(v.hunted) == 1                                    # no duplicate re-hunt

    keys = [i.key for i in w.items() if i.kind == "endpoint"]
    assert keys == ["idor:GET:/a:p"]                             # no v2 item ever created
    assert "WITHDRAWN" not in events(w)                          # no CONFIG_REMOVED
    assert set(v.versions) == {1}                                # never mixed
    assert w.meta().lead_key_version == 1                        # never upgraded in place
    assert json.loads(w.store.meta_path.read_text())["lead_key_version"] == 1


@pytest.mark.parametrize(("legacy", "key"), [
    (True, "idor:GET:/a:p"), (False, "idor:GET:https://shop.example/a:p"),
])
def test_requeue_finds_the_lead_at_the_campaign_version(
    tmp_path: Path, legacy: bool, key: str,
) -> None:
    v = HostVertical("idor", urls=(A,), hunts={"/a": ["unprobed"]})
    w = world(tmp_path, [v], config=cfg())
    if legacy:
        make_legacy(w)
    assert w.run().exit_code == EXIT_NEEDS_HUMAN
    (item,) = [i for i in w.items() if i.kind == "endpoint"]
    assert (item.key, item.status) == (key, "needs_human")
    with w.store.lock():
        out = requeue(w.store, w.meta(), w.guard, w.memory, w.env.verticals, item.id)
    assert (out.status, out.last.event) == ("to_hunt", "HUMAN_REQUEUE")
    assert set(v.versions) == {1 if legacy else 2}


# --- campaign status ---------------------------------------------------------------------------

@pytest.mark.parametrize(("legacy", "version"), [(True, 1), (False, 2)])
def test_status_shows_the_lead_key_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    legacy: bool, version: int,
) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    store = CampaignStore(config.target_dir("shop.example"))
    with store.lock():
        new_campaign(store, "shop.example", CampaignConfig(surface=False), card_id="card-x")
    if legacy:
        record = json.loads(store.meta_path.read_text(encoding="utf-8"))
        del record["lead_key_version"]
        store.meta_path.write_text(json.dumps(record), encoding="utf-8")

    assert main(["campaign", "status", "shop.example", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["lead_key_version"] == version
    assert main(["campaign", "status", "shop.example"]) == 0
    config_line = capsys.readouterr().out.splitlines()[1]
    assert config_line.startswith("  gates=") and config_line.endswith(f" lead_keys=v{version}")

