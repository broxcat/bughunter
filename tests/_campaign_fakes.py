"""Hermetic fakes shared by the S1b-2 campaign tests (engine / checkpoints / report).

* :class:`FakeVertical` — a scripted ``Vertical``: ``hunt``/``validate`` return
  ``HuntOutcome``/``ValidateOutcome`` built from BENIGN ``FactsDigest`` values (a family
  signal key rendered ``true``/``false``) and write plain ledger records. No probe, no
  provider, no HTTP, no payload content.
* :class:`FakeRecon` — the ``CampaignEnv.recon`` callable: records every sub-scope it is
  given and returns a canned ``ReconReport`` (persisting its endpoints like the real one).
* :class:`SpyGuard` — a real ``ScopeGuard`` that logs ``covers_url`` calls and can revoke.

All URLs are placeholder hosts under ``*.example``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from bughunter.campaign import (
    CampaignConfig,
    CampaignEnv,
    CampaignMeta,
    CampaignResult,
    CampaignStore,
    new_campaign,
    run_campaign,
)
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory, ValidatorVerdict
from bughunter.orchestrator.pipeline import (
    _DIGEST_FIELDS,
    FactsDigest,
    Family,
    HuntOutcome,
    RuntimeDeps,
    ValidateOutcome,
)
from bughunter.orchestrator.recon_pipeline import ReconReport
from bughunter.orchestrator.verticals import Lead
from bughunter.security import ExecutionPolicy, RateLimiter, Scope, ScopeGuard, detect_scope_asset

HOST = "shop.example"
ASSETS = ("shop.example", "*.shop.example")


class Clock:
    """Strictly increasing fake clock shared by the store AND the memory (ts comparable)."""

    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


class SpyGuard(ScopeGuard):
    """A real guard that records ``covers_url`` calls into ``log`` and can be revoked."""

    def __init__(self, assets: Sequence[str], log: list[tuple[str, str]]) -> None:
        policy = ExecutionPolicy(required_user_agent="t/1.0",
                                 host_exclusions=["secret.shop.example"])
        super().__init__([detect_scope_asset(a) for a in assets], policy,
                         clock=lambda: 1_700_000_000.0,
                         limiter=RateLimiter(max_events=1, window_s=3600.0))
        self.log = log
        self.revoked: set[str] = set()

    def covers_url(self, url: str) -> bool:
        self.log.append(("covers", url))
        if any(url.startswith(prefix) for prefix in self.revoked):
            return False
        return super().covers_url(url)


@dataclass
class FakeDeps:
    """Only ``guard`` is read by the engine (precondition 0); the fakes ignore the rest."""

    guard: ScopeGuard
    phase: str = ""
    memory: Memory | None = None


def digest(family: Family, *, probed: bool, signal: bool = False) -> FactsDigest:
    if not probed:
        return FactsDigest(family=family, probed=False, signal=False, fields=())
    key = _DIGEST_FIELDS[family][0]
    return FactsDigest(family=family, probed=True, signal=signal,
                       fields=((key, "true" if signal else "false"),))


def add_draft(memory: Memory, endpoint_id: str, family: str, *, title: str = "",
              model_id: str = "fake-hunter") -> Finding:
    hyp = memory.add_hypothesis(Hypothesis(
        id=memory.new_id("hy"), ts="", endpoint_id=endpoint_id, family=family,
        state="confirmed", agent="hunter", model_id=model_id,
    ))
    raw = memory.endpoints_path.parent / "raw" / f"{family}_probe"
    return memory.add_finding(Finding(
        id=memory.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title=title or f"Fake {family} finding", severity="HIGH", cwe=["CWE-639"],
        wstg=["WSTG-ATHZ-04"], repro_steps=["Authenticate as two users.", "Fetch the object."],
        evidence=Evidence(request_ref=str(raw / "req-1.txt"), response_ref=str(raw / "res-1.txt"),
                          diff="status 200 vs 403", captured=True),
        validator=None, status="draft",
    ))


def verdict(memory: Memory, finding: Finding, *, confirmed: bool,
            evidence_ref: str | None = None, independent: bool = True) -> Finding:
    ref = finding.evidence.response_ref if evidence_ref is None else evidence_ref
    return memory.add_finding(replace(
        finding, ts="", status="validated" if confirmed else "retracted",
        validator=ValidatorVerdict(verdict="CONFIRMED" if confirmed else "REJECTED",
                                   independent=independent, model_id="fake-validator",
                                   evidence_ref=ref),
    ))


@dataclass
class FakeVertical:
    """Scripted vertical. ``hunts``/``validates`` map an endpoint path to the sequence of
    outcomes ("positive"/"negative"/"unprobed"/"raise"/"crash-after-draft" and
    "confirm"/"reject"/"unprobed"/"raise"/"crash-after-verdict"); the last one repeats."""

    family: Family
    paths: tuple[str, ...] = ("/a",)
    mutating: bool = False
    hunts: dict[str, list[str]] = field(default_factory=dict)
    validates: dict[str, list[str]] = field(default_factory=dict)
    host: str = HOST
    hunt_calls: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    validate_calls: list[tuple[str, Finding]] = field(default_factory=list)
    on_hunt: Callable[[Lead], None] | None = None

    def _url(self, path: str) -> str:
        return f"https://{self.host}{path}"

    def seed(self, memory: Memory, scope: Scope) -> int:
        existing = {(e.path, e.source) for e in memory.endpoints()}
        seeded = 0
        for path in self.paths:
            if (path, f"fake:{self.family}") in existing:
                continue
            memory.add_endpoint(Endpoint(
                id=memory.new_id("ep"), ts="", method="GET", url=self._url(path),
                host=self.host, path=path, params=[{"name": "p", "in": "query"}],
                auth=True, source=f"fake:{self.family}", tested_for=[],
            ))
            seeded += 1
        return seeded

    def leads(self, memory: Memory, *, key_version: int = 1) -> list[Lead]:
        out = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            if ep.source == f"fake:{self.family}" and ep.path in self.paths:
                out.append(Lead(self.family, ep, f"{self.family}:GET:{ep.path}:p", (ep.url,)))
        return out

    @staticmethod
    def _next(plan: dict[str, list[str]], path: str, calls: int, default: str) -> str:
        seq = plan.get(path) or [default]
        return seq[min(calls, len(seq) - 1)]

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        memory = cast(Any, deps).memory
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.hunt_calls if p == path)
        self.hunt_calls.append((path, tuple(feedback)))
        if self.on_hunt is not None:
            self.on_hunt(lead)
        kind = self._next(self.hunts, path, n, "negative")
        ep_id = lead.endpoint.id
        if kind == "raise":
            raise ConnectionError("provider unreachable")
        if kind == "unprobed":
            return HuntOutcome(ep_id, self.family, probed=False, positive=False,
                               hypothesis=None, finding=None,
                               digest=digest(self.family, probed=False))
        memory.add_endpoint(replace(lead.endpoint, ts="",
                                    tested_for=sorted({*lead.endpoint.tested_for, self.family})))
        if kind in ("positive", "crash-after-draft"):
            draft = add_draft(memory, ep_id, self.family)
            if kind == "crash-after-draft":
                raise KeyboardInterrupt
            return HuntOutcome(ep_id, self.family, probed=True, positive=True, hypothesis=None,
                               finding=draft, digest=digest(self.family, probed=True,
                                                            signal=True))
        return HuntOutcome(ep_id, self.family, probed=True, positive=False, hypothesis=None,
                           finding=None, digest=digest(self.family, probed=True))

    def validate(self, deps: RuntimeDeps, lead: Lead, finding: Finding, *,
                 persist_unprobed: bool, max_steps: int | None = None) -> ValidateOutcome:
        assert persist_unprobed is False  # campaign mode: an unprobed draft stays a draft
        memory = cast(Any, deps).memory
        path = lead.endpoint.path
        n = sum(1 for p, _ in self.validate_calls if p == path)
        self.validate_calls.append((path, finding))
        kind = self._next(self.validates, path, n, "confirm")
        if kind == "raise":
            raise ConnectionError("provider unreachable")
        if kind == "unprobed":
            return ValidateOutcome(finding.id, self.family, probed=False, confirmed=False,
                                   finding=None, digest=digest(self.family, probed=False))
        confirmed = kind in ("confirm", "crash-after-verdict")
        saved = verdict(memory, finding, confirmed=confirmed)
        if kind == "crash-after-verdict":
            raise KeyboardInterrupt
        return ValidateOutcome(finding.id, self.family, probed=True, confirmed=confirmed,
                               finding=saved, digest=digest(self.family, probed=True,
                                                            signal=confirmed))


@dataclass
class FakeRecon:
    """``CampaignEnv.recon``: ``found`` maps an asset key to discovered endpoint URLs."""

    memory: Memory
    found: dict[str, list[str]] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)
    fail: type[BaseException] | None = None
    on_call: Callable[[str], None] | None = None

    def __call__(self, scope: Scope) -> ReconReport:
        (asset,) = scope.assets
        self.calls.append(asset.normalized)
        if self.on_call is not None:
            self.on_call(asset.normalized)
        if self.fail is not None:
            raise self.fail("recon tool failed")
        endpoints = []
        for url in self.found.get(asset.normalized, []):
            split = urlsplit(url)
            endpoints.append(self.memory.add_endpoint(Endpoint(
                id=self.memory.new_id("ep"), ts="", method="GET", url=url,
                host=split.hostname or "", path=split.path or "/", source="recon",
                tested_for=[],
            )))
        # Like run_recon_pipeline: a URL asset is seeded as a URL, never as a reconned host.
        hosts = [asset.hostname] if asset.hostname and asset.fmt != "URL" else []
        return ReconReport(steps=[], endpoints=endpoints, hosts=hosts, scope_assets=1)


@dataclass
class World:
    env: CampaignEnv
    store: CampaignStore
    memory: Memory
    recon: FakeRecon
    guard: ScopeGuard
    log: list[tuple[str, str]]

    def meta(self) -> CampaignMeta:
        meta = self.store.load_meta()
        assert meta is not None
        return meta

    def run(self) -> CampaignResult:
        with self.store.lock():
            return run_campaign(self.env, self.meta())

    def items(self) -> list[Any]:
        return self.store.items(self.meta().id)

    def item(self, key_part: str) -> Any:
        (match,) = [i for i in self.items() if key_part in i.key]
        return match


def world(
    tmp_path: Path, verticals: Sequence[Any], *, config: CampaignConfig | None = None,
    assets: Sequence[str] = ASSETS, found: dict[str, list[str]] | None = None,
    deps_for: Callable[[Any], Any] | None = None,
) -> World:
    clock = Clock()
    target_dir = tmp_path / "bughunter_t"
    store = CampaignStore(target_dir, clock=clock)
    memory = Memory(target_dir, clock=clock)
    log: list[tuple[str, str]] = []
    guard = SpyGuard(assets, log)
    recon = FakeRecon(memory, dict(found or {}))
    scope = Scope(assets=[detect_scope_asset(a) for a in assets], exclusions=[])

    def default_deps(phase: Any) -> Any:
        return FakeDeps(guard, str(phase), memory)

    env = CampaignEnv(
        scope=scope, guard=guard, memory=memory, store=store, verticals=list(verticals),
        deps_for=cast(Any, deps_for or default_deps), recon=recon,
        report_dir=target_dir / "reports",
    )
    with store.lock():
        new_campaign(store, "t", config or CampaignConfig(surface=False), card_id="card-x")
    return World(env, store, memory, recon, guard, log)
