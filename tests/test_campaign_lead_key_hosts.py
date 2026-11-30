"""S1.5-2 — same path on two in-scope hosts => two leads, both admitted, both hunted
(PLAN §S1.5.2, §S1.5.5 I24).

Three layers, all hermetic (tmp ledgers, real store / admission / guard / engine, no provider,
no HTTP — the autouse fixture refuses any socket, I9):

* admission alone, fed by the REAL cmdi vertical (``build_verticals``) with v2 keys;
* the engine over the REAL vertical's ``seed``/``leads`` (only ``hunt`` is scripted);
* the engine over :class:`HostVertical`, a ``FakeVertical`` whose keys come from the real
  ``lead_key(..., version=key_version)`` and that records every ``key_version`` it is given.

Placeholder IDOR-style hosts under ``*.example`` only; no payload content anywhere.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import pytest

from _campaign_fakes import FakeVertical, World, digest, world
from bughunter.campaign import EXIT_DONE, CampaignConfig
from bughunter.campaign.admission import admit_lead
from bughunter.memory import Endpoint, Finding, Memory
from bughunter.orchestrator.pipeline import HuntOutcome, RuntimeDeps, ValidateOutcome
from bughunter.orchestrator.verticals import Lead, Vertical, build_verticals, lead_key
from bughunter.security import Scope

NO_GATES: frozenset[Any] = frozenset()
A = "https://shop.example/a"                 # two in-scope hosts (ASSETS: apex + wildcard),
B = "https://api.shop.example/a"             # SAME path


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign lead-key test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def cfg(**kw: Any) -> CampaignConfig:
    base: dict[str, Any] = {"surface": False, "skip_recon": True, "gates": NO_GATES,
                            "max_attempts": 1}
    base.update(kw)
    return CampaignConfig(**base)


@dataclass
class HostVertical(FakeVertical):
    """A ``FakeVertical`` seeded with explicit URLs (several hosts, one path) whose
    ``Lead.key`` is the REAL ``lead_key`` at the version the caller passes."""

    urls: tuple[str, ...] = (A, B)
    versions: list[int] = field(default_factory=list)
    hunted: list[tuple[str, str]] = field(default_factory=list)      # (endpoint id, key)

    def __post_init__(self) -> None:
        self.on_hunt = lambda lead: self.hunted.append((lead.endpoint.id, lead.key))

    def seed(self, memory: Memory, scope: Scope) -> int:
        existing = {e.url for e in memory.endpoints() if e.source == f"fake:{self.family}"}
        seeded = 0
        for url in self.urls:
            if url in existing:
                continue
            split = urlsplit(url)
            memory.add_endpoint(Endpoint(
                id=memory.new_id("ep"), ts="", method="GET", url=url,
                host=split.hostname or "", path=split.path or url,
                params=[{"name": "p", "in": "query"}], auth=True,
                source=f"fake:{self.family}", tested_for=[],
            ))
            seeded += 1
        return seeded

    def leads(self, memory: Memory, *, key_version: int = 1) -> list[Lead]:
        self.versions.append(key_version)
        return [
            Lead(self.family, ep, lead_key(self.family, ep, "p", version=cast(Any, key_version)),
                 (ep.url,))
            for ep in sorted(memory.endpoints(), key=lambda e: e.id)
            if ep.source == f"fake:{self.family}"
        ]

    def endpoint_ids(self, memory: Memory) -> dict[str, str]:
        return {e.url: e.id for e in memory.endpoints() if e.source == f"fake:{self.family}"}


def endpoint_items(w: World) -> list[Any]:
    return sorted((i for i in w.items() if i.kind == "endpoint"), key=lambda i: i.id)


# --- engine over HostVertical (fake hunt, real keys) ------------------------------------------

def test_same_path_on_two_in_scope_hosts_both_admitted_and_both_hunted(tmp_path: Path) -> None:
    v = HostVertical("idor")
    w = world(tmp_path, [v], config=cfg())
    assert w.meta().lead_key_version == 2
    r = w.run()
    assert r.exit_code == EXIT_DONE
    ids = v.endpoint_ids(w.memory)
    items = endpoint_items(w)
    assert [(i.key, i.ref_id) for i in items] == [
        ("idor:GET:https://shop.example/a:p", ids[A]),
        ("idor:GET:https://api.shop.example/a:p", ids[B]),
    ]
    assert all(i.approved_by == "auto:no-gate" for i in items)        # both ALLOW
    assert sorted(v.hunted) == sorted((i.ref_id, i.key) for i in items)  # both hunted, once
    assert w.store.dropped(w.meta().id) == []
    assert set(v.versions) == {2}                                      # seed AND lead_for


def test_scheme_variants_out_of_scope_and_unusable_origins(tmp_path: Path) -> None:
    urls = (A, B,
            "http://shop.example/a",                 # other scheme => a distinct lead
            "HTTPS://Shop.Example.:443/a",           # case / default port / dot => A
            "https://shop.example:443/a",            # => A
            "https://other.example/a",               # out of scope
            "https://secret.shop.example/a",         # excluded by the policy
            "/a")                                    # no origin => "-" => BAD_URL
    v = HostVertical("idor", urls=urls)
    w = world(tmp_path, [v], config=cfg())
    assert w.run().exit_code == EXIT_DONE
    ids = v.endpoint_ids(w.memory)
    items = endpoint_items(w)
    assert [(i.key, i.ref_id) for i in items] == [
        ("idor:GET:https://shop.example/a:p", ids[A]),               # FIRST endpoint kept
        ("idor:GET:https://api.shop.example/a:p", ids[B]),
        ("idor:GET:http://shop.example/a:p", ids["http://shop.example/a"]),
    ]
    assert sorted(v.hunted) == sorted((i.ref_id, i.key) for i in items)
    dropped = sorted((d.reason, d.candidate) for d in w.store.dropped(w.meta().id))
    assert [reason for reason, _ in dropped] == ["BAD_URL", "EXCLUDED", "OUT_OF_SCOPE"]
    hunted_ids = {ep_id for ep_id, _ in v.hunted}
    for url in urls[3:]:
        assert ids[url] not in hunted_ids


# --- admission fed by the REAL cmdi vertical ---------------------------------------------------

_CMDI: dict[str, object] = {"cmdi": {"points": [{"endpoint": "/c", "param": "p"}]}}


def _real_cmdi() -> Vertical:
    (vertical,) = build_verticals(_CMDI, enable_mutation=False, enable_timing=False,
                                  enable_second_order=False)
    return vertical


def _add(memory: Memory, url: str) -> Endpoint:
    return memory.add_endpoint(Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=url, host=urlsplit(url).hostname or "",
        path="/c", params=[{"name": "p", "in": "query"}], auth=True, source="recon",
        tested_for=[]))


def _admit(w: World, lead: Lead) -> Any:
    with w.store.lock():
        return admit_lead(w.store, w.guard, w.meta(), lead, status="to_hunt", finding_id=None,
                          approved_by="auto:no-gate", source="config")


def test_admission_two_hosts_allow_variants_duplicate_out_of_scope_dropped(
    tmp_path: Path,
) -> None:
    w = world(tmp_path, [], config=cfg())
    vertical = _real_cmdi()
    eps = [_add(w.memory, url) for url in (
        "https://shop.example/c", "https://api.shop.example/c",
        "HTTPS://SHOP.example:443/c", "https://other.example/c", "/c")]
    leads = {lead.endpoint.id: lead for lead in vertical.leads(w.memory, key_version=2)}
    first, second, variant, outside, bad = (leads[e.id] for e in eps)

    a1 = _admit(w, first)
    a2 = _admit(w, second)
    assert (a1.reason, a2.reason) == ("ALLOW", "ALLOW")
    assert a1.item.key == "cmdi:GET:https://shop.example/c:p"
    assert a2.item.key == "cmdi:GET:https://api.shop.example/c:p"
    before = w.items()

    dup = _admit(w, variant)                           # same canonical origin => same lead
    assert dup.reason == "DUPLICATE" and dup.item == a1.item
    assert dup.item.ref_id == eps[0].id                # never repointed to the variant
    out = _admit(w, outside)
    assert (out.reason, out.item) == ("OUT_OF_SCOPE", None)
    unusable = _admit(w, bad)
    assert bad.key == "cmdi:GET:-/c:p" and (unusable.reason, unusable.item) == ("BAD_URL", None)
    assert w.items() == before                       # no item created, none modified
    assert sorted(d.reason for d in w.store.dropped(w.meta().id)) == ["BAD_URL", "OUT_OF_SCOPE"]
    assert [i.ref_id for i in endpoint_items(w)] == [eps[0].id, eps[1].id]


def test_admission_scope_before_dedupe_never_repoints_a_v1_item(tmp_path: Path) -> None:
    """v1 keys are host-blind: an out-of-scope endpoint shares the in-scope item's key, and
    must still be DROPPED (traced), never folded into — or repointing — the existing item."""
    w = world(tmp_path, [], config=cfg())
    vertical = _real_cmdi()
    inside, outside = (_add(w.memory, u) for u in ("https://shop.example/c",
                                                   "https://other.example/c"))
    leads = {lead.endpoint.id: lead for lead in vertical.leads(w.memory, key_version=1)}
    assert leads[inside.id].key == leads[outside.id].key == "cmdi:GET:/c:p"
    created = _admit(w, leads[inside.id])
    assert created.reason == "ALLOW"
    refused = _admit(w, leads[outside.id])
    assert (refused.reason, refused.item) == ("OUT_OF_SCOPE", None)
    (item,) = endpoint_items(w)
    assert item == created.item and item.ref_id == inside.id


# --- engine over the REAL vertical's seed/leads ------------------------------------------------

@dataclass
class _RealLeads:
    """The REAL cmdi vertical for ``seed``/``leads`` (so the engine's ``key_version`` reaches
    the production ``lead_key``); only ``hunt`` is scripted (negative, no probe)."""

    inner: Vertical
    hunted: list[tuple[str, str]] = field(default_factory=list)

    @property
    def family(self) -> Any:
        return self.inner.family

    @property
    def mutating(self) -> bool:
        return self.inner.mutating

    def seed(self, memory: Memory, scope: Scope) -> int:
        return self.inner.seed(memory, scope)

    def leads(self, memory: Memory, *, key_version: Any = 1) -> list[Lead]:
        return self.inner.leads(memory, key_version=key_version)

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Any, *,
             max_steps: int | None = None) -> HuntOutcome:
        self.hunted.append((lead.endpoint.id, lead.key))
        memory = cast(Any, deps).memory
        memory.add_endpoint(replace(lead.endpoint, ts="", tested_for=["cmdi"]))
        return HuntOutcome(lead.endpoint.id, "cmdi", probed=True, positive=False,
                           hypothesis=None, finding=None, digest=digest("cmdi", probed=True))

    def validate(self, deps: RuntimeDeps, lead: Lead, finding: Finding, *,
                 persist_unprobed: bool, max_steps: int | None = None) -> ValidateOutcome:
        raise AssertionError("no draft => no validation")


def test_engine_real_vertical_hunts_both_hosts(tmp_path: Path) -> None:
    real = _RealLeads(_real_cmdi())
    w = world(tmp_path, [real], config=cfg())
    seeded = _real_cmdi().seed(w.memory, w.env.scope)  # the config point on the scope seed URL
    assert seeded == 1
    (seed_ep,) = w.memory.endpoints()
    assert seed_ep.url == "https://shop.example/c"
    other = _add(w.memory, "https://api.shop.example/c")   # same path seen on a second host
    assert w.run().exit_code == EXIT_DONE
    items = endpoint_items(w)
    assert [(i.ref_id, i.key) for i in items] == [
        (seed_ep.id, "cmdi:GET:https://shop.example/c:p"),
        (other.id, "cmdi:GET:https://api.shop.example/c:p"),
    ]
    assert sorted(real.hunted) == sorted((i.ref_id, i.key) for i in items)
