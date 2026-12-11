"""Deterministic campaign engine (PLAN §S1.9, FIGÉ v1.12).

``run_campaign`` drives the work queue under the campaign lock held by its caller:

0. preconditions — lock held, ``meta`` matches the store (id, target directory), the SAME
   guard AND the same Memory in every LLM phase, each phase on the card id frozen by
   ``meta.routing`` (when set); a ``pending`` checkpoint returns at once (no work);
1. reconciliation with the ledgers (crash-safe, idempotent): a ``to_hunt`` item whose
   newer captured draft exists (for ITS endpoint AND family) => ``HUNT_POSITIVE``; a
   ``to_validate`` item whose finding is already confirmable/retracted =>
   ``VALIDATE_CONFIRMED``/``VALIDATE_REJECTED``. A torn last JSONL line (kill -9 during an
   append) — campaign store AND memory ledgers — is skipped by the readers and noted here
   (read-only detection; the next append under the writers' lock repairs it, §S1.5.1);
2. scope/config re-check of every non-terminal item (``needs_human`` excepted) =>
   ``WITHDRAWN`` (``SCOPE_REVOKED`` / ``CONFIG_REMOVED``);
3. bootstrap of an empty campaign from ``scope.json`` (unless ``skip_recon``);
4. the loop: lead seeding (only via ``initial_lead_status`` -> ``admit_lead``), surface
   ranking (non fatal), selection, human gates, local report, then ONE dispatch per
   iteration — ``meta.iterations`` is persisted BEFORE it, ``in_scope`` is replayed right
   before it, and ``max_iterations`` bounds every dispatch;
5. halts (S4-1, §S4.4.4): ``env.halt_check`` runs AFTER the ``max_iterations`` check and
   BEFORE the iteration counter moves (S4-9c: for a hunt/validate pick ``env.llm_check`` runs
   right before it; it only DEFERS the surface ranking); a :class:`Halt` raised anywhere in
   the run (dispatch check, a request, a model call, a recon launch) ends it ``paused`` with
   ``HALT_EXIT[kind]`` — no transition for the current item (status, attempts, feedback
   untouched); a halt is neither an error nor a scope refusal. An exception that leaves a
   subtask (hunt, validate, recon, ranking) while a kill is engaged is that kill (S4-10a).

Writes: only through :class:`CampaignStore`, and only items returned by ``transition()``
/ ``with_approval()`` / admission — plus the one same-state write the PLAN reserves for a
surface ``priority`` (§S1.5(b)). Feedback reaches ``Vertical.hunt`` only;
``Vertical.validate`` has no such parameter and receives the ledger draft untouched.
Nothing here submits anything anywhere.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import get_args
from urllib.parse import urlsplit

from bughunter.config import target_dir as config_target_dir
from bughunter.llm.routing import ROUTABLE_PHASES, RoutablePhase
from bughunter.memory import Finding, Hypothesis, Memory
from bughunter.memory.durable import torn_tail
from bughunter.orchestrator.pipeline import (
    FactsDigest,
    HuntOutcome,
    RuntimeDeps,
    ValidateOutcome,
    run_surface,
)
from bughunter.orchestrator.recon_pipeline import ReconReport
from bughunter.orchestrator.verticals import CURRENT_LEAD_KEY_VERSION, Lead, Vertical
from bughunter.security import Scope, ScopeGuard, detect_scope_asset
from bughunter.security.halt import HALT_EXIT, Halt
from bughunter.security.scope import parse_http_url

from .admission import admit_asset, admit_lead, in_scope
from .checkpoints import open_checkpoint
from .feedback import Cause, derive_feedback
from .model import (
    TERMINAL,
    CampaignConfig,
    CampaignMeta,
    CampaignState,
    Checkpoint,
    Gate,
    Phase,
    Status,
    WorkItem,
    _canonical_routing,
    validate_config,
)
from .report import _requested_ids, write_report
from .store import CampaignStore, _iso_utc
from .transitions import (
    _is_capturable_draft,
    initial_lead_status,
    is_confirmable,
    transition,
)

EXIT_DONE, EXIT_ERROR, EXIT_USAGE = 0, 1, 2
EXIT_CHECKPOINT, EXIT_NEEDS_HUMAN, EXIT_CAP, EXIT_LOCKED = 10, 11, 12, 13
EXIT_INTERRUPTED = 130
EXIT_KILLED, EXIT_RATE_CAP, EXIT_BUDGET, EXIT_OUTSIDE_WINDOW = 14, 15, 16, 17  # S4, all paused
EXIT_JOURNAL = 18  # S4-6: the unattended request journal is unwritable (paused, fail closed)
EXIT_COST = 20     # S4-9a: the optional monetary cap (paused; a human releases the budget)
EXIT_LLM_STOP = 19  # S4-9c: the LLM stop (paused; a human lifts it; recon and gates go on)

_LOG = logging.getLogger(__name__)
_LLM_PHASES: tuple[RoutablePhase, ...] = ROUTABLE_PHASES  # single source (S2-3, §S2.4)
_STATUSES: tuple[Status, ...] = get_args(Status)


def _torn_file(path: Path) -> bool:
    """Read-only diagnostic: ``path`` currently ends with a torn line (never repaired here)."""
    try:
        return torn_tail(path.read_bytes())
    except FileNotFoundError:
        return False


@dataclass
class CampaignEnv:
    scope: Scope
    guard: ScopeGuard                          # ONE instance: admission, recon, every phase
    memory: Memory
    store: CampaignStore
    verticals: list[Vertical]
    deps_for: Callable[[Phase], RuntimeDeps]   # S2: one deps per DISTINCT routed card
    recon: Callable[[Scope], ReconReport]      # S1: run_recon_pipeline(scope=s, guard=env.guard…)
    report_dir: Path                           # bughunter_<t>/reports
    halt_check: Callable[[], None] | None = None  # S4-1: raises Halt; None => no check
    llm_check: Callable[[], None] | None = None   # S4-9c: LLM stop (hunt/validate/surface)


@dataclass(frozen=True)
class CampaignResult:
    exit_code: int
    state: CampaignState
    iterations: int
    counts: Mapping[Status, int]
    pending_checkpoint: str | None
    report_paths: tuple[Path, ...] = ()


def new_campaign(
    store: CampaignStore, target: str, config: CampaignConfig, *, card_id: str,
    routing: Mapping[RoutablePhase, str] | None = None,
) -> CampaignMeta:
    """Create and persist a new campaign (lock required). An unfinished campaign on the
    same target is never overwritten (``run --new`` abandons it explicitly first).

    ``routing`` (S2-3): the TOTAL phase -> card id map of a multi-card run, frozen in
    ``meta.routing``; ``None`` or ``card_id`` on every phase stores ``()`` (single card:
    ``campaign.json`` unchanged)."""
    frozen = _canonical_routing(card_id, routing)  # before any read/write: fail early
    if config_target_dir(target).name != store.meta_path.parent.name:  # bughunter_<t> (S5)
        raise ValueError(f"target {target!r} does not own {store.meta_path.parent}")
    existing = store.load_meta()
    if existing is not None and existing.state not in ("done", "abandoned"):
        raise ValueError(f"campaign {existing.id} is {existing.state}: abandon it first")
    validate_config(config)
    meta = CampaignMeta(id=store.new_id("cp"), target=target,
                        created_ts=_iso_utc(time.time()), config=config,
                        state="running", card_id=card_id,
                        lead_key_version=CURRENT_LEAD_KEY_VERSION, routing=frozen)
    store.save_meta(meta)
    return meta


def run_campaign(env: CampaignEnv, meta: CampaignMeta) -> CampaignResult:
    """Run the campaign until a gate, a cap, an error, ``needs_human`` or completion."""
    return _Engine(env, meta).run()


def _belongs(hyp: Hypothesis | None, endpoint_id: str, family: str | None) -> bool:
    """A finding (through its hypothesis) is bound to ONE (endpoint, family) lead."""
    return hyp is not None and hyp.endpoint_id == endpoint_id and hyp.family == family


def _priority_key(item: WorkItem) -> tuple[bool, int, str]:
    return (item.priority is None, item.priority or 0, item.id)


# -- S4-8 (§S4.16.5, v1.22.11): the PURE dispatch / gate rules, single source shared by the
# engine (``select``/``idle``/``run``), the CLI and the runner. ``mutating`` is the vertical's
# RUNTIME property (sqli is mutating only with second order on): the exact functions take it.

_OPENABLE: tuple[Gate, ...] = ("after_recon", "before_hunt")   # before_report: never here
_PROGRESS_STATUSES: frozenset[Status] = frozenset({"to_recon", "to_hunt", "to_validate"})


def _recon_ready(items: list[WorkItem]) -> list[WorkItem]:
    return sorted((i for i in items if i.status == "to_recon" and i.approved_by),
                  key=lambda i: i.id)


def _select(items: list[WorkItem], mutating: Callable[[WorkItem], bool]) -> WorkItem | None:
    """The next dispatch (§S1.9 4c): approved ``to_recon`` (id order), then ``to_validate``
    (a mutating vertical's replay needs an approval, I19), then approved ``to_hunt``."""
    recon = _recon_ready(items)
    if recon:
        return recon[0]
    validate = sorted((i for i in items if i.status == "to_validate" and (
        i.approved_by is not None or not mutating(i))), key=_priority_key)
    if validate:
        return validate[0]
    hunt = sorted((i for i in items if i.status == "to_hunt" and i.approved_by),
                  key=_priority_key)
    return hunt[0] if hunt else None


def _waiting(items: list[WorkItem], gate: Gate, pendings: Sequence[Checkpoint],
             mutating: Callable[[WorkItem], bool]) -> list[WorkItem]:
    """Items waiting for ``gate`` (the predicates of ``idle``), minus every item already held
    by a pending checkpoint, in the order the checkpoint freezes them."""
    held = {item_id for ck in pendings for item_id in ck.item_ids}
    if gate == "after_recon":
        return sorted((i for i in items if i.status == "to_recon" and i.approved_by is None
                       and i.id not in held), key=lambda i: i.id)
    if gate == "before_hunt":
        return sorted((i for i in items if i.approved_by is None and i.id not in held and (
            i.status == "to_hunt" or (i.status == "to_validate" and mutating(i)))),
            key=_priority_key)
    return []


def _unheld(items: list[WorkItem], pendings: Sequence[Checkpoint]) -> list[WorkItem]:
    """``items`` minus every item held by a pending checkpoint (a held item is never
    dispatched, even if its vertical's ``mutating`` changed since the gate opened)."""
    held = {item_id for ck in pendings for item_id in ck.item_ids}
    return [i for i in items if i.id not in held] if held else items


def has_dispatchable(items: list[WorkItem], *, mutating: Callable[[WorkItem], bool],
                     pendings: Sequence[Checkpoint] = ()) -> bool:
    """EXACT (engine): the engine's selection has something to dispatch over ``items``,
    the items held by ``pendings`` excluded (S4-8 review N4; ``()`` = every item)."""
    return _select(_unheld(items, pendings), mutating) is not None


def openable_gates(items: list[WorkItem], pendings: Sequence[Checkpoint],
                   gates: frozenset[Gate], *,
                   mutating: Callable[[WorkItem], bool]) -> tuple[Gate, ...]:
    """EXACT (engine): in the order ("after_recon", "before_hunt"), each gate of ``gates``
    with no pending checkpoint of its own and >= 1 item waiting for it outside every pending
    checkpoint. ``before_report`` is never returned (it opens only once nothing is pending)."""
    return tuple(gate for gate in _OPENABLE
                 if gate in gates and not any(ck.gate == gate for ck in pendings)
                 and _waiting(items, gate, pendings, mutating))


def must_wait(items: list[WorkItem], pendings: Sequence[Checkpoint],
              gates: frozenset[Gate], *, mutating: Callable[[WorkItem], bool]) -> bool:
    """EXACT (engine): a checkpoint is pending and the engine can neither dispatch nor open
    a gate — a ``per_gate`` run then returns 10 without writing anything."""
    return bool(pendings) and not has_dispatchable(
        items, mutating=mutating, pendings=pendings) and not (
        openable_gates(items, pendings, gates, mutating=mutating))


def may_progress(items: list[WorkItem], pendings: Sequence[Checkpoint]) -> bool:
    """OVER-APPROXIMATION without the verticals (runner, unattended step 3; hyp. 245): an
    item in ``to_recon``/``to_hunt``/``to_validate`` held by NO pending checkpoint. Never
    False when the engine could progress (at worst one launch that exits 10)."""
    held = {item_id for ck in pendings for item_id in ck.item_ids}
    return any(i.status in _PROGRESS_STATUSES and i.id not in held for i in items)


class _Engine:
    def __init__(self, env: CampaignEnv, meta: CampaignMeta) -> None:
        self.env = env
        self.meta = meta
        self.store = env.store
        self.memory = env.memory
        self.cfg = meta.config
        families = set(meta.config.families)
        self.verticals: dict[str, Vertical] = {
            v.family: v for v in env.verticals if not families or v.family in families
        }
        self.deps: dict[Phase, RuntimeDeps] = {}
        self.need_seed = True
        self.report_paths: list[Path] = []

    # -- plumbing -----------------------------------------------------------------------

    def items(self) -> list[WorkItem]:
        return self.store.items(self.meta.id)

    def put(self, item: WorkItem) -> WorkItem:
        return self.store.put(item)

    def save(self, meta: CampaignMeta) -> None:
        self.meta = meta
        self.store.save_meta(meta)

    def counts(self) -> dict[Status, int]:
        counts: dict[Status, int] = dict.fromkeys(_STATUSES, 0)
        for item in self.items():
            counts[item.status] += 1
        return counts

    def result(self, code: int, state: CampaignState, pending: str | None) -> CampaignResult:
        return CampaignResult(exit_code=code, state=state, iterations=self.meta.iterations,
                              counts=self.counts(), pending_checkpoint=pending,
                              report_paths=tuple(self.report_paths))

    def finish(self, code: int, state: CampaignState, pending: str | None = None
               ) -> CampaignResult:
        self.save(replace(self.meta, state=state, last_exit=code))
        return self.result(code, state, pending)

    def check_kill(self) -> None:
        """``Halt(KILL_SWITCH)`` when a kill flag is engaged (S4-10a): a failure that comes out
        of a subtask after the kill IS the kill. No halt source => nothing."""
        if self.env.guard.halts is not None:
            self.env.guard.halts.check_kill()

    def fail(self, exc: Exception) -> CampaignResult:
        """Provider/runtime failure: no transition for the item, resumable (14 under a kill)."""
        self.check_kill()
        _LOG.error("campaign %s: runtime error (%s); state=error, resume possible",
                   self.meta.id, type(exc).__name__)
        return self.finish(EXIT_ERROR, "error")

    def lead_for(self, item: WorkItem) -> Lead | None:
        vertical = self.verticals.get(str(item.family))
        if vertical is None:
            return None
        for lead in vertical.leads(self.memory, key_version=self.meta.lead_key_version):
            if lead.key == item.key and lead.endpoint.id == item.ref_id:
                return lead
        return None

    def withdraw(self, item: WorkItem, reason: str) -> None:
        self.put(transition(item, "WITHDRAWN", actor="engine", step=self.meta.iterations,
                            reason=reason))

    def findings(self) -> dict[str, Finding]:
        return {f.id: f for f in self.memory.findings()}

    def hypotheses(self) -> dict[str, Hypothesis]:
        return {h.id: h for h in self.memory.hypotheses()}

    # -- 0. preconditions ---------------------------------------------------------------

    def preconditions(self) -> None:
        if not self.store.locked:
            raise RuntimeError("run_campaign needs the campaign lock held by the caller")
        target_dir = self.store.meta_path.parent
        if config_target_dir(self.meta.target).name != target_dir.name:
            raise RuntimeError(f"campaign target {self.meta.target!r} does not match "
                               f"{target_dir}")
        stored = self.store.load_meta()
        if stored is None or stored.id != self.meta.id:
            raise RuntimeError("meta is not the campaign persisted in this store")
        if self.meta.state == "abandoned":
            raise RuntimeError(f"campaign {self.meta.id} was abandoned")
        validate_config(self.cfg)
        frozen = dict(self.meta.routing)  # () => no per-phase constraint (single card)
        for phase in _LLM_PHASES:
            deps = self.env.deps_for(phase)
            if deps.guard is not self.env.guard:
                raise RuntimeError(f"deps_for({phase!r}) uses another ScopeGuard instance")
            if deps.memory is not self.env.memory:  # I31: one ledger façade per campaign
                raise RuntimeError(f"deps_for({phase!r}) uses another Memory instance")
            if frozen and deps.card.id != frozen[phase]:  # I33: the frozen routing holds
                raise RuntimeError(f"deps_for({phase!r}) runs card {deps.card.id!r} but the "
                                   f"campaign routing freezes {frozen[phase]!r}")
            self.deps[phase] = deps
        for path in (self.store.campaign_path, self.store.checkpoints_path,
                     self.memory.endpoints_path, self.memory.hypotheses_path,
                     self.memory.findings_path):
            if _torn_file(path):
                _LOG.warning("%s: torn last line (interrupted append) skipped", path.name)

    # -- run ----------------------------------------------------------------------------

    def run(self) -> CampaignResult:
        self.preconditions()
        if self.cfg.gating == "per_gate":  # S4-8: pending gates wait, the rest runs
            pendings = self.store.pending_checkpoints(self.meta.id)
            if must_wait(self.items(), pendings, self.cfg.gates, mutating=self.mutating):
                return self.result(EXIT_CHECKPOINT, "paused", pendings[0].id)  # no write
        else:
            pending = self.store.pending_checkpoint(self.meta.id)
            if pending is not None:
                return self.result(EXIT_CHECKPOINT, "paused", pending.id)  # no work at all
        try:
            self.save(replace(self.meta, state="running"))
            self.reconcile()
            self.recheck()
            self.bootstrap()
            return self.loop()
        except KeyboardInterrupt:
            return self.finish(EXIT_INTERRUPTED, "paused")
        except Halt as halt:  # kill / stop / caps / window: paused, the item untouched
            _LOG.warning("campaign %s: halted (%s); state=paused, resume once lifted",
                         self.meta.id, halt.kind)
            return self.finish(HALT_EXIT[halt.kind], "paused")

    # -- 1. reconciliation --------------------------------------------------------------

    def reconcile(self) -> None:
        findings, hyps = self.findings(), self.hypotheses()
        step = self.meta.iterations
        for item in self.items():
            if item.kind != "endpoint":
                continue
            if item.status == "to_hunt" and item.approved_by is not None:
                newer = [f for f in findings.values()
                         if _is_capturable_draft(f) and f.ts >= item.ts
                         and _belongs(hyps.get(f.hypothesis_id), item.ref_id, item.family)]
                if newer:
                    draft = max(newer, key=lambda f: f.id)
                    self.put(transition(item, "HUNT_POSITIVE", actor="engine", step=step,
                                        finding=draft))
            elif item.status == "to_validate" and item.finding_id is not None:
                current = findings.get(item.finding_id)
                if current is None:
                    continue
                if is_confirmable(current):
                    self.put(transition(item, "VALIDATE_CONFIRMED", actor="engine",
                                        step=step, finding=current))
                elif current.status == "retracted":
                    # The validator's digest died with the crash: an honest, fact-less entry.
                    assert item.family is not None  # an endpoint item always has one
                    digest = FactsDigest(family=item.family, probed=True, signal=False,
                                         fields=())
                    entry = derive_feedback("VALIDATE_REJECTED", digest,
                                            attempt=item.attempts + 1)
                    self.put(transition(item, "VALIDATE_REJECTED", actor="engine", step=step,
                                        finding=current, feedback=entry))

    # -- 2. scope / config re-check -----------------------------------------------------

    def recheck(self) -> None:
        for item in self.items():
            if item.status in TERMINAL or item.status == "needs_human":
                continue
            self.check_dispatchable(item)

    def check_dispatchable(self, item: WorkItem) -> tuple[bool, Lead | None]:
        """Replay scope (and config) for ``item``: ``(True, lead)`` (``lead`` is ``None``
        for an asset), or the item is WITHDRAWN and ``(False, None)`` is returned."""
        if item.kind == "asset":
            if not in_scope(self.env.guard, item, None):
                self.withdraw(item, "SCOPE_REVOKED")
                return False, None
            return True, None
        lead = self.lead_for(item)
        if lead is None:
            self.withdraw(item, "CONFIG_REMOVED")
            return False, None
        if not in_scope(self.env.guard, item, lead):
            self.withdraw(item, "SCOPE_REVOKED")
            return False, None
        return True, lead

    # -- 3. bootstrap -------------------------------------------------------------------

    def bootstrap(self) -> None:
        if self.items() or self.cfg.skip_recon:
            return
        for asset in self.env.scope.assets:
            admit_asset(self.store, self.env.guard, self.meta, asset.normalized,
                        source="scope", approved_by="scope")

    # -- 4. loop ------------------------------------------------------------------------

    def loop(self) -> CampaignResult:
        while True:
            items = self.items()
            if self.need_seed and not self.recon_ready(items):
                self.seed_leads()
                self.need_seed = False
                self.rank_surface()
                items = self.items()
            pick = self.select(self.unheld(items))
            if pick is None:
                return self.idle(items)
            if self.meta.iterations >= self.cfg.max_iterations:
                return self.finish(EXIT_CAP, "capped")
            if pick.status != "to_recon" and self.env.llm_check is not None:
                self.env.llm_check()  # S4-9c: before halt_check, so never a 15/16/17/20 instead
            if self.env.halt_check is not None:
                self.env.halt_check()  # BEFORE iterations += 1: a halt consumes nothing
            failed = self.dispatch(pick)
            if failed is not None:
                return failed

    @staticmethod
    def recon_ready(items: list[WorkItem]) -> list[WorkItem]:
        return _recon_ready(items)

    def mutating(self, item: WorkItem) -> bool:
        vertical = self.verticals.get(str(item.family))
        return vertical is not None and vertical.mutating

    def unheld(self, items: list[WorkItem]) -> list[WorkItem]:
        """``per_gate``: the items no pending checkpoint holds (S4-8 review N4); campaign
        gating: ``items`` unchanged (no pending checkpoint while the loop runs)."""
        if self.cfg.gating != "per_gate":
            return items
        return _unheld(items, self.store.pending_checkpoints(self.meta.id))

    def select(self, items: list[WorkItem]) -> WorkItem | None:
        return _select(items, self.mutating)  # the single source of has_dispatchable

    # -- 4b. leads + surface ------------------------------------------------------------

    def seed_leads(self) -> None:
        gated = "before_hunt" in self.cfg.gates
        for vertical in self.verticals.values():
            vertical.seed(self.memory, self.env.scope)
            findings, hyps = self.findings(), self.hypotheses()
            for lead in vertical.leads(self.memory, key_version=self.meta.lead_key_version):
                mine = [f for f in findings.values()
                        if _belongs(hyps.get(f.hypothesis_id), lead.endpoint.id, lead.family)]
                last = max(mine, key=lambda f: f.id) if mine else None
                initial = initial_lead_status(tested=lead.family in lead.endpoint.tested_for,
                                              last_finding=last, retest=self.cfg.retest)
                if initial is None:
                    continue
                status, finding_id, event = initial
                if event == "IMPORTED":
                    admit_lead(self.store, self.env.guard, self.meta, lead, status=status,
                               finding_id=finding_id, approved_by="import", source="import")
                else:
                    admit_lead(self.store, self.env.guard, self.meta, lead, status=status,
                               finding_id=finding_id,
                               approved_by=None if gated else "auto:no-gate", source="config")

    def rank_surface(self) -> None:
        if not self.cfg.surface:
            return
        items = self.items()
        unranked = sorted((i for i in items if i.kind == "endpoint" and i.priority is None
                           and i.status not in TERMINAL), key=lambda i: i.id)
        if not unranked:
            return
        ranked_ids: list[str] = []
        try:
            self.check_kill()  # S4-10a: an empty view never reaches the loop's own checks
            if self.env.llm_check is not None:
                self.env.llm_check()
            ranking = run_surface(self.deps["surface"])
            ranked_ids = [str(r.get("endpoint_id", "")) for r in ranking]
        except Halt as halt:  # S4-9c: the LLM stop DEFERS the ranking, nothing is written
            if halt.kind != "LLM_STOP":
                raise
            _LOG.warning("campaign %s: surface ranking deferred (LLM stop)", self.meta.id)
            return
        except Exception as exc:  # non fatal: script order (PLAN §S1.9 4b)
            self.check_kill()  # S4-10a: killed => no priority written
            _LOG.warning("campaign %s: surface ranking failed (%s); script order kept",
                         self.meta.id, type(exc).__name__)
        rank = {eid: n for n, eid in enumerate(dict.fromkeys(ranked_ids))}
        known = [i.priority for i in items if i.priority is not None]
        offset = max(known) + 1 if known else 0
        tail = offset + len(rank)
        for item in unranked:
            if item.ref_id in rank:
                priority = offset + rank[item.ref_id]
            else:
                priority, tail = tail, tail + 1
            self.put(replace(item, ts="", priority=priority))  # same-state write (§S1.5(b))

    # -- 4d. nothing executable: gates, report, end -------------------------------------

    def idle(self, items: list[WorkItem]) -> CampaignResult:
        gates = self.cfg.gates
        if self.cfg.gating == "per_gate":
            # S4-8: every openable gate opens (both may, in one idle); then any pending
            # checkpoint (old or new) pauses the run on the smallest id — before_report is
            # therefore never opened while another checkpoint is pending.
            pendings = self.store.pending_checkpoints(self.meta.id)
            for gate in openable_gates(items, pendings, gates, mutating=self.mutating):
                waiting = _waiting(items, gate, pendings, self.mutating)
                open_checkpoint(self.store, self.meta, gate, [i.id for i in waiting])
            pendings = self.store.pending_checkpoints(self.meta.id)
            if pendings:
                return self.finish(EXIT_CHECKPOINT, "paused", pendings[0].id)
        else:  # §S1.9 (d) unchanged: one pending per campaign, after_recon first
            opened = openable_gates(items, (), gates, mutating=self.mutating)
            if opened:
                return self.gate(opened[0], _waiting(items, opened[0], (), self.mutating))
        paused = self.reports(items)
        if paused is not None:
            return paused
        if any(i.status == "needs_human" for i in items):
            return self.finish(EXIT_NEEDS_HUMAN, "blocked")
        return self.finish(EXIT_DONE, "done")

    def gate(self, gate: Gate, waiting: list[WorkItem]) -> CampaignResult:
        ck = open_checkpoint(self.store, self.meta, gate, [i.id for i in waiting])
        return self.finish(EXIT_CHECKPOINT, "paused", ck.id)

    def reported_ids(self) -> set[str]:
        base = self.store.meta_path.parent
        ids: set[str] = set()
        for rel in self.meta.reports:
            if rel.endswith(".json"):
                ids |= _requested_ids(base / rel)
        return ids

    def write(self, item_ids: list[str]) -> set[str]:
        seq = sum(1 for r in self.meta.reports if r.endswith(".md")) + 1
        md, js = write_report(self.memory, self.store, self.meta, item_ids,
                              out_dir=self.env.report_dir, seq=seq)
        base = self.store.meta_path.parent.resolve()
        rels = tuple(p.resolve().relative_to(base).as_posix() for p in (md, js))
        self.report_paths += [md, js]
        if any(r not in self.meta.reports for r in rels):
            added = tuple(r for r in rels if r not in self.meta.reports)
            self.save(replace(self.meta, reports=(*self.meta.reports, *added)))
        return set(item_ids)

    def reports(self, items: list[WorkItem]) -> CampaignResult | None:
        reported = self.reported_ids()
        report_cks = [c for c in self.store.checkpoints(self.meta.id)
                      if c.gate == "before_report"]
        for ck in report_cks:
            if ck.state == "decided" and ck.approved_ids and not (
                set(ck.approved_ids) <= reported
            ):
                reported |= self.write(list(ck.approved_ids))
        held = {i for c in report_cks for i in c.item_ids}
        fresh = [i for i in items if i.status == "confirmed" and i.id not in held
                 and i.id not in reported]
        if not fresh:
            return None
        if "before_report" in self.cfg.gates:
            return self.gate("before_report", fresh)
        self.write([i.id for i in fresh])  # no gate: direct local report
        return None

    # -- 4e. one iteration --------------------------------------------------------------

    def dispatch(self, item: WorkItem) -> CampaignResult | None:
        self.save(replace(self.meta, iterations=self.meta.iterations + 1))  # BEFORE dispatch
        allowed, lead = self.check_dispatchable(item)   # in_scope right before (I16)
        if not allowed:
            return None
        if lead is None:
            self.recon_asset(item)
            return None
        vertical = self.verticals[str(item.family)]
        if item.status == "to_hunt":
            return self.hunt(item, vertical, lead)
        return self.validate(item, vertical, lead)

    def recon_asset(self, item: WorkItem) -> None:
        step = self.meta.iterations
        try:
            sub = Scope(assets=[detect_scope_asset(item.ref_id)],
                        exclusions=list(self.env.scope.exclusions))
            report = self.env.recon(sub)
        except Exception as exc:  # a recon failure is the item's, not the campaign's
            self.check_kill()  # S4-10a: killed => the item is untouched
            self.put(transition(item, "RECON_FAILED", actor="engine", step=step,
                                feedback=type(exc).__name__))
            return
        approver = None if "after_recon" in self.cfg.gates else "auto:no-gate"
        for candidate in self.recon_candidates(item, report):
            # An admission ValueError is a programming error: it propagates.
            admit_asset(self.store, self.env.guard, self.meta, candidate, source="recon",
                        approved_by=approver)
        self.put(transition(item, "RECON_DONE", actor="engine", step=step))
        self.need_seed = True

    def recon_candidates(self, item: WorkItem, report: ReconReport) -> list[str]:
        """Origins of the endpoints this recon persisted, minus the hosts already
        reconned in this run, the asset's own host and the hosts of known asset keys."""
        skip = {h.lower() for h in report.hosts}
        for key in [item.key, *(i.key for i in self.items() if i.kind == "asset")]:
            split = parse_http_url(key)
            skip.add(split.hostname if split is not None else key.lower())
        out: list[str] = []
        for ep in report.endpoints:
            host = (ep.host or "").lower()
            if not host or host in skip:
                continue
            try:
                parts = urlsplit(ep.url)
                candidate = f"{parts.scheme}://{parts.netloc}/"
            except ValueError:
                candidate = ep.url  # admission drops it as BAD_URL
            if candidate not in out:
                out.append(candidate)
        return out

    def hunt(self, item: WorkItem, vertical: Vertical, lead: Lead) -> CampaignResult | None:
        try:
            # The frozen --max-steps bounds EVERY subtask (PLAN §S1.5.3); always passed.
            out = vertical.hunt(self.deps["hunt"], lead, item.feedback,
                                max_steps=self.meta.config.max_steps)
        except Exception as exc:
            return self.fail(exc)
        if out.endpoint_id != item.ref_id or out.family != item.family:
            return self.fail(RuntimeError("hunt outcome is not this lead's"))
        step = self.meta.iterations
        if out.finding is not None:
            if not _belongs(self.hypotheses().get(out.finding.hypothesis_id), item.ref_id,
                            item.family):
                return self.fail(RuntimeError("hunt draft is bound to another lead"))
            self.put(transition(item, "HUNT_POSITIVE", actor="engine", step=step,
                                finding=out.finding))
            return None
        if not out.probed:
            # Unprobed (rows 5/8 only): reason SCOPE_REFUSED iff every tool call was refused
            # by the scope guard with no request sent (S2-6; the existing HUNT_UNPROBED hint is
            # exact there), else PARTIAL_REFUSED iff every call was refused and >= 1 after
            # requests were sent (S2.5-2, its own fixed hint), else STEP_BUDGET iff the subtask
            # ran out of steps (its own fixed hint), else today's HUNT_UNPROBED. The three
            # flags are mutually exclusive (checked by HuntOutcome).
            cause: Cause | None = ("STEP_BUDGET" if out.step_budget_exhausted
                                   else "PARTIAL_REFUSED" if out.partial_refused else None)
            entry = derive_feedback("HUNT_UNPROBED", out.digest, attempt=item.attempts + 1,
                                    cause=cause)
            self.put(transition(item, "HUNT_UNPROBED", actor="engine", step=step,
                                feedback=entry, reason=_unprobed_reason(out)))
            return None
        entry = derive_feedback("HUNT_NEGATIVE", out.digest, attempt=item.attempts + 1)
        self.put(transition(item, "HUNT_NEGATIVE", actor="engine", step=step, feedback=entry))
        return None

    def validate(self, item: WorkItem, vertical: Vertical, lead: Lead
                 ) -> CampaignResult | None:
        if self.mutating(item) and item.approved_by is None:  # selection never gets here
            raise RuntimeError(f"{item.id}: unapproved replay of a mutating vertical")
        draft = self.findings().get(item.finding_id or "")
        if draft is None or draft.status != "draft":
            return self.fail(RuntimeError(f"{item.id}: current finding is not a draft"))
        try:
            # NO feedback here (structural): the validator gets the ledger draft only.
            out = vertical.validate(self.deps["validate"], lead, draft, persist_unprobed=False,
                                    max_steps=self.meta.config.max_steps)
        except Exception as exc:
            return self.fail(exc)
        if out.finding_id != draft.id or out.family != item.family:
            return self.fail(RuntimeError("validate outcome is not this finding's"))
        step = self.meta.iterations
        if out.confirmed:
            self.put(transition(item, "VALIDATE_CONFIRMED", actor="engine", step=step,
                                finding=out.finding))
        elif not out.probed:
            current = self.findings().get(draft.id, draft)  # the draft, left unwritten
            # Row 8 never carries feedback; the cause (step budget, scope or partial refusal)
            # is only its reason.
            self.put(transition(item, "VALIDATE_UNPROBED", actor="engine", step=step,
                                finding=current, reason=_unprobed_reason(out)))
        else:
            entry = derive_feedback("VALIDATE_REJECTED", out.digest, attempt=item.attempts + 1)
            self.put(transition(item, "VALIDATE_REJECTED", actor="engine", step=step,
                                finding=out.finding, feedback=entry))
        return None


def _unprobed_reason(out: HuntOutcome | ValidateOutcome) -> str | None:
    """Caller reason of rows 5/8 (§S2.7): the most precise cause wins."""
    if out.scope_refused:
        return "SCOPE_REFUSED"
    if out.partial_refused:
        return "PARTIAL_REFUSED"
    return "STEP_BUDGET" if out.step_budget_exhausted else None


def next_pick_is_recon(items: list[WorkItem]) -> bool:
    """Read-only: the engine's next dispatch over ``items`` is an asset's recon (it picks an
    approved ``to_recon`` asset before anything else). The single source of that rule for
    the unattended pre-flight and dispatch check (S4-2); writes nothing."""
    return bool(_Engine.recon_ready(items))


__all__ = [
    "EXIT_BUDGET", "EXIT_CAP", "EXIT_CHECKPOINT", "EXIT_COST", "EXIT_DONE", "EXIT_ERROR",
    "EXIT_INTERRUPTED", "EXIT_JOURNAL", "EXIT_KILLED", "EXIT_LLM_STOP", "EXIT_LOCKED",
    "EXIT_NEEDS_HUMAN", "EXIT_OUTSIDE_WINDOW", "EXIT_RATE_CAP", "EXIT_USAGE", "CampaignEnv",
    "CampaignResult",
    "has_dispatchable", "may_progress", "must_wait", "new_campaign", "next_pick_is_recon",
    "openable_gates", "run_campaign",
]
