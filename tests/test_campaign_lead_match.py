"""S1.5-2 review advisories (PLAN §S1.5.2, I25).

(a) A work item names ONE lead: ``engine._Engine.lead_for`` and ``checkpoints._lead_for``
match on BOTH ``Lead.key`` and ``Lead.endpoint.id``. A same-key variant on another endpoint
with a LOWER id (listed first) is never picked, nor is a lead of the item's endpoint under
another key. (b) ``CampaignMeta`` validates ``lead_key_version`` on EVERY construction (and
``dataclasses.replace``), not only in ``from_record``.

Hermetic: tmp ledgers, a stub vertical, placeholder hosts, socket refused (I9).
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

import bughunter.campaign.engine as engine_mod
from _campaign_fakes import FakeVertical, world
from bughunter.campaign import CampaignConfig, CampaignMeta, Transition, WorkItem
from bughunter.campaign.checkpoints import _lead_for
from bughunter.memory import Endpoint, Memory
from bughunter.orchestrator.verticals import Lead

KEY = "idor:GET:https://shop.example/a:p"
OTHER_KEY = "idor:GET:https://shop.example/b:p"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a lead-match test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@dataclass
class TwinVertical(FakeVertical):
    """``leads`` lists, in order: a same-KEY variant on the lower-id endpoint, the target
    endpoint under ANOTHER key, then the right lead (key AND endpoint)."""

    eps: list[Endpoint] = field(default_factory=list)

    def leads(self, memory: Memory, *, key_version: int = 1) -> list[Lead]:
        low, high = self.eps
        return [Lead("idor", low, KEY, (low.url,)), Lead("idor", high, OTHER_KEY, (high.url,)),
                Lead("idor", high, KEY, (high.url,))]


def _endpoints(memory: Memory) -> list[Endpoint]:
    out = []
    for path in ("/a", "/a2"):
        out.append(memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=f"https://shop.example{path}",
            host="shop.example", path=path, params=[{"name": "p", "in": "query"}],
            auth=True, source="test", tested_for=[])))
    low, high = sorted(out, key=lambda e: e.id)
    assert low.id < high.id
    return [low, high]


def _item(ref_id: str, key: str = KEY) -> WorkItem:
    return WorkItem(id="wi_1", ts="", campaign_id="cp_1", kind="endpoint", key=key,
                    ref_id=ref_id, family="idor", status="to_hunt", source="config",
                    last=Transition(src=None, dst="to_hunt", event="CREATED", reason="CREATED",
                                    actor="engine", step=0))


def test_engine_lead_for_matches_key_and_endpoint_id(tmp_path: Path) -> None:
    v = TwinVertical("idor")
    w = world(tmp_path, [v], config=CampaignConfig(surface=False, skip_recon=True))
    v.eps = _endpoints(w.memory)
    low, high = v.eps
    eng = engine_mod._Engine(w.env, w.meta())
    expected = v.leads(w.memory)[2]
    got = eng.lead_for(_item(high.id))
    assert got == expected and got.endpoint.id == high.id and got.key == KEY
    assert eng.lead_for(_item(low.id)) == v.leads(w.memory)[0]
    assert eng.lead_for(_item("ep_missing")) is None              # key alone is not enough
    assert eng.lead_for(_item(high.id, key="idor:GET:https://shop.example/z:p")) is None


def test_checkpoints_lead_for_matches_key_and_endpoint_id(tmp_path: Path) -> None:
    memory = Memory(tmp_path)
    v = TwinVertical("idor", eps=_endpoints(memory))
    low, high = v.eps
    got = _lead_for([v], memory, _item(high.id), key_version=1)
    assert got == v.leads(memory)[2] and got is not None and got.endpoint.id == high.id
    assert _lead_for([v], memory, _item(low.id), key_version=1) == v.leads(memory)[0]
    assert _lead_for([v], memory, _item("ep_missing"), key_version=1) is None
    assert _lead_for([v], memory, _item(high.id, key="idor:GET:https://shop.example/z:p"),
                     key_version=1) is None


# --- (b) CampaignMeta validates lead_key_version in __post_init__ --------------------------

def _meta(**kw: Any) -> CampaignMeta:
    return CampaignMeta(id="cp_1", target="t", created_ts="2026-01-01T00:00:00Z",
                        config=CampaignConfig(), state="running", **kw)


@pytest.mark.parametrize("version", [1, 2])
def test_meta_accepts_known_versions(version: int) -> None:
    assert _meta(lead_key_version=version).lead_key_version == version
    assert _meta().lead_key_version == 1


@pytest.mark.parametrize("bad", [0, 3, -1, True, False, "2", 2.0, None])
def test_meta_refuses_an_unknown_version_on_construction_and_replace(bad: Any) -> None:
    with pytest.raises(ValueError, match="lead_key_version"):
        _meta(lead_key_version=bad)
    with pytest.raises(ValueError, match="lead_key_version"):
        replace(_meta(), lead_key_version=bad)
    with pytest.raises(ValueError, match="lead_key_version"):
        CampaignMeta.from_record(_meta().to_record() | {"lead_key_version": bad})
