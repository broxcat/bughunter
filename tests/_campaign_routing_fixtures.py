"""Shared S2 campaign-routing world (PLAN §S2.9) for test modules OTHER than
``test_campaign_routing.py`` (which keeps its own ``cw`` fixture, unchanged).

``make_cw`` builds the same world as ``test_campaign_routing.cw``: four cards under
``tmp_path`` (``*.invalid`` endpoints), ONE fake recording provider per card (the real
``OpenAICompatibleProvider`` on a ``MockTransport`` LLM that returns usage numbers), the
golden rig's counter / HTTP client / guard / logger spies, and the target with its scope and
benign IDOR accounts. A plain function (not a fixture), so a test module wraps it in a
3-line fixture instead of importing a fixture name (ruff F811) or a plugin.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from _routing_cards import write_card
from bughunter import cli
from bughunter.llm.model_card import ModelCard, load_model_card
from test_campaign_routing import CW, _ClosingProvider
from test_cli_routing import _CARD_FIELDS, _ROOMY
from test_routing_single_card_golden import CAMPAIGN, Rig, _install, _setup_target


def make_cw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
            capsys: pytest.CaptureFixture[str]) -> CW:
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    paths = {cid: write_card(tmp_path / "cards" / f"{cid[:2]}.yaml", cid, **_ROOMY, **f)
             for cid, f in _CARD_FIELDS.items()}
    cards = {cid: load_model_card(p) for cid, p in paths.items()}
    rig = Rig()
    _install(monkeypatch, rig)
    closed: list[str] = []
    fakes: list[tuple[ModelCard, _ClosingProvider]] = []

    def provider(card: ModelCard) -> _ClosingProvider:  # ONE fake provider per card value
        rig.bump(f"provider:{card.id}")
        for known, fake in fakes:
            if known == card:
                return fake
        fakes.append((card, _ClosingProvider(rig, card, closed)))
        return fakes[-1][1]

    monkeypatch.setattr(cli, "OpenAICompatibleProvider", provider)
    _setup_target(CAMPAIGN, [CAMPAIGN, f"*.{CAMPAIGN}"])
    capsys.readouterr()
    return CW(tmp_path, state, rig, cards, paths, closed, capsys)
