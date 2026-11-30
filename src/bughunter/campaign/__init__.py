"""Semi-autonomous campaign mode (PLAN « Incrément S1 », S1b — FIGÉ v1.12).

S1b-1: the work-queue model, the PURE transition table, deterministic hunter feedback,
scope admission (the ONLY way to create an item) and the file store. S1b-2: the
deterministic engine, human checkpoints and the local (never submitted) report. The CLI
lands in S1b-3.
"""

from __future__ import annotations

from .admission import Admission, admit_asset, admit_lead, in_scope
from .checkpoints import (
    decide,
    discard,
    open_checkpoint,
    render_review,
    requeue,
    resolve_selector,
)
from .engine import (
    EXIT_CAP,
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_LOCKED,
    EXIT_NEEDS_HUMAN,
    EXIT_USAGE,
    CampaignEnv,
    CampaignResult,
    new_campaign,
    run_campaign,
)
from .feedback import derive_feedback, push_feedback
from .model import (
    ASSET_STATUSES,
    DEFAULT_GATES,
    ENDPOINT_STATUSES,
    FEEDBACK_MAX_CHARS,
    FEEDBACK_MAX_ENTRIES,
    NOTE_MAX_CHARS,
    TERMINAL,
    Actor,
    CampaignConfig,
    CampaignMeta,
    CampaignState,
    Checkpoint,
    DroppedCandidate,
    Gate,
    Kind,
    Phase,
    Status,
    Transition,
    WorkItem,
    validate_config,
)
from .report import write_report
from .store import CampaignLocked, CampaignStore
from .transitions import Event, IllegalTransition, initial_lead_status, transition, with_approval

__all__ = [
    "ASSET_STATUSES",
    "DEFAULT_GATES",
    "ENDPOINT_STATUSES",
    "EXIT_CAP",
    "EXIT_CHECKPOINT",
    "EXIT_DONE",
    "EXIT_ERROR",
    "EXIT_INTERRUPTED",
    "EXIT_LOCKED",
    "EXIT_NEEDS_HUMAN",
    "EXIT_USAGE",
    "FEEDBACK_MAX_CHARS",
    "FEEDBACK_MAX_ENTRIES",
    "NOTE_MAX_CHARS",
    "TERMINAL",
    "Actor",
    "Admission",
    "CampaignConfig",
    "CampaignEnv",
    "CampaignLocked",
    "CampaignMeta",
    "CampaignResult",
    "CampaignState",
    "CampaignStore",
    "Checkpoint",
    "DroppedCandidate",
    "Event",
    "Gate",
    "IllegalTransition",
    "Kind",
    "Phase",
    "Status",
    "Transition",
    "WorkItem",
    "admit_asset",
    "admit_lead",
    "decide",
    "derive_feedback",
    "discard",
    "in_scope",
    "initial_lead_status",
    "new_campaign",
    "open_checkpoint",
    "push_feedback",
    "render_review",
    "requeue",
    "resolve_selector",
    "run_campaign",
    "transition",
    "validate_config",
    "with_approval",
    "write_report",
]
