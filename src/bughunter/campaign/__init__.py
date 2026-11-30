"""Semi-autonomous campaign mode (PLAN « Incrément S1 », S1b — FIGÉ v1.12).

S1b-1 (this unit): the work-queue model, the PURE transition table, deterministic hunter
feedback, scope admission (the ONLY way to create an item) and the file store. The engine,
human checkpoints and the local report land in S1b-2; the CLI in S1b-3.
"""

from __future__ import annotations

from .admission import Admission, admit_asset, admit_lead, in_scope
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
from .store import CampaignLocked, CampaignStore
from .transitions import Event, IllegalTransition, initial_lead_status, transition, with_approval

__all__ = [
    "ASSET_STATUSES",
    "DEFAULT_GATES",
    "ENDPOINT_STATUSES",
    "FEEDBACK_MAX_CHARS",
    "FEEDBACK_MAX_ENTRIES",
    "NOTE_MAX_CHARS",
    "TERMINAL",
    "Actor",
    "Admission",
    "CampaignConfig",
    "CampaignLocked",
    "CampaignMeta",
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
    "derive_feedback",
    "in_scope",
    "initial_lead_status",
    "push_feedback",
    "transition",
    "validate_config",
    "with_approval",
]
