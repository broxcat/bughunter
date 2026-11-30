"""Hermetic helpers shared by the S2-1 routing tests (PLAN §S2.9).

Writes minimal, VALID model cards into a tmp folder with arbitrary ids, distinct
``model``/sampling fields and ``*.invalid`` endpoints — nothing is ever contacted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

_BASE: dict[str, Any] = {
    "endpoint": "http://card.invalid/v1",
    "api_key_env": None,
    "model": None,
    "context_window": 8192,
    "max_output_tokens": 512,
    "kv_cache_budget_tokens": 6000,
    "tool_output_max_tokens": 400,
    "tokenizer": "server",
    "hf_tokenizer_id": None,
    "tokenize_endpoint": "/tokenize",
    "chat_template": "generic",
    "tool_calling": "prompted",
    "reasoning": "never",
    "temperature": 0.1,
    "top_p": 0.9,
    "stop": ["<stop-a>"],
    "request_timeout_s": 30,
}


def write_card(path: Path, card_id: str, **fields: Any) -> Path:
    """A valid card ``card_id`` at ``path`` (parents created); ``fields`` override the base."""
    data = {"id": card_id, **_BASE, "endpoint": f"http://{card_id}.invalid/v1", **fields}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def write_routing(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path
