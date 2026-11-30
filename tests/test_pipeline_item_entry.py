"""S1a-2 — per-item hunt/validate entry points (PLAN §S1.2 / §S1.13 I12 / §S1.14).

Covers the behaviour the per-item refactor ADDS on top of the byte-for-byte golden
(``test_pipeline_item_equivalence.py``):

* the hunter STATE SLICE carries NO ``feedback`` key by default, and the key appears only
  when ``feedback`` is non-empty — both via ``hunt_idor_one`` and via the single shared
  helper (``_feedback_slice``) tested alone;
* ``hunt_sqli_one`` REFUSES a second-order point (a ``setter``) without
  ``enable_second_order`` by raising ``ValueError`` BEFORE issuing any request (no HTTP
  fixture needed — the guard is the first statement);
* ``digest_facts`` whitelists only short, safe scalars per family.

Benign IDOR only (cross-user read); no injection payload content anywhere. The per-family
behaviour of cmdi/xss/sqli/csrf stays proven by their existing, unchanged test files.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.memory import Endpoint, Evidence, Finding, Memory
from bughunter.orchestrator.pipeline import (
    FactsDigest,
    SqliPoint,
    SqliSetter,
    _feedback_slice,
    digest_facts,
    hunt_idor_one,
    hunt_sqli_one,
    validate_sqli_one,
)
from test_pipeline import BASE, _balanced, _deps


class _Recorder:
    """Wraps a provider and records every request it receives."""

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self.requests: list[CompletionRequest] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.requests.append(req)
        return self._inner.complete(req)  # type: ignore[attr-defined]


def _hunter_idor_slices(requests: list[CompletionRequest]) -> list[dict[str, object]]:
    """The STATE SLICE of each hunter/idor TASK message among the recorded requests."""
    slices: list[dict[str, object]] = []
    for req in requests:
        users = [m for m in req.messages if m.role == "user"]
        if users and users[0].content.startswith("TASK (hunter / skill:idor)"):
            state = _balanced(users[0].content, "STATE SLICE:")
            assert state is not None
            slices.append(state)
    return slices


def _basket_endpoint(mem: Memory) -> Endpoint:
    return Endpoint(
        id=mem.new_id("ep"), ts="", method="GET",
        url=f"{BASE}/rest/basket/{{id}}", host="shop.test", path="/rest/basket/{id}",
        params=[{"name": "id", "in": "path"}], auth=True, source="test", tested_for=[],
    )


# --- feedback slice (hunt_idor_one) ---------------------------------------------------


def test_hunt_idor_one_default_slice_has_no_feedback_key(tmp_path: Path) -> None:
    deps, memory, _, http = _deps(tmp_path)
    rec = _Recorder(deps.provider)
    deps.provider = rec  # type: ignore[assignment]
    ep = _basket_endpoint(memory)
    with http, deps.logger:
        hunt_idor_one(deps, ep, attacker="alice", victim="bob", id_pair=(10, 11))
    slices = _hunter_idor_slices(rec.requests)
    assert slices, "no hunter/idor TASK was issued"
    for state in slices:
        assert "feedback" not in state


def test_hunt_idor_one_adds_feedback_key_when_non_empty(tmp_path: Path) -> None:
    deps, memory, _, http = _deps(tmp_path)
    rec = _Recorder(deps.provider)
    deps.provider = rec  # type: ignore[assignment]
    ep = _basket_endpoint(memory)
    with http, deps.logger:
        hunt_idor_one(deps, ep, attacker="alice", victim="bob", id_pair=(10, 11),
                      feedback=["prior attempt returned 403; try the sibling id"])
    slices = _hunter_idor_slices(rec.requests)
    assert slices, "no hunter/idor TASK was issued"
    for state in slices:
        assert state["feedback"] == ["prior attempt returned 403; try the sibling id"]


# --- the single shared helper, tested alone -------------------------------------------


def test_feedback_slice_empty_returns_state_untouched() -> None:
    base = {"endpoint": "e", "family": "idor"}
    out = _feedback_slice(base, ())
    assert out is base  # the one place the key is introduced leaves an empty feedback alone
    assert "feedback" not in out


def test_feedback_slice_non_empty_adds_key_without_mutating() -> None:
    base = {"endpoint": "e", "family": "idor"}
    out = _feedback_slice(base, ["a", "b"])
    assert out == {"endpoint": "e", "family": "idor", "feedback": ["a", "b"]}
    assert base == {"endpoint": "e", "family": "idor"}  # original is not mutated
    assert out is not base


# --- explicit refusal of un-gated second-order sqli -----------------------------------


def test_hunt_sqli_one_refuses_second_order_before_any_request(tmp_path: Path) -> None:
    deps, memory, _, _http = _deps(tmp_path)
    rec = _Recorder(deps.provider)
    deps.provider = rec  # type: ignore[assignment]
    point = SqliPoint(endpoint="/reader", param="q",
                      setter=SqliSetter(endpoint="/writer", param="q"))
    ep = Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=f"{BASE}/reader",
        host="shop.test", path="/reader", params=[{"name": "q", "in": "query"}],
        auth=False, source="test", tested_for=[],
    )
    with pytest.raises(ValueError, match="second_order"):
        hunt_sqli_one(deps, ep, point, identity=None, enable_second_order=False)
    assert rec.requests == []  # refused before any provider / HTTP request


def test_validate_sqli_one_refuses_second_order_before_any_request(tmp_path: Path) -> None:
    deps, memory, _, _http = _deps(tmp_path)
    rec = _Recorder(deps.provider)
    deps.provider = rec  # type: ignore[assignment]
    point = SqliPoint(endpoint="/reader", param="q",
                      setter=SqliSetter(endpoint="/writer", param="q"))
    ep = Endpoint(
        id=memory.new_id("ep"), ts="", method="GET", url=f"{BASE}/reader",
        host="shop.test", path="/reader", params=[{"name": "q", "in": "query"}],
        auth=False, source="test", tested_for=[],
    )
    finding = Finding(
        id="fd_x", ts="", hypothesis_id="hy_x", title="t", severity="HIGH", cwe=[], wstg=[],
        repro_steps=[], evidence=Evidence(request_ref="r", response_ref="s", captured=True),
        validator=None, status="draft",
    )
    with pytest.raises(ValueError, match="second_order"):
        validate_sqli_one(deps, finding, ep, point, identity=None, enable_second_order=False)
    assert rec.requests == []  # refused before any provider / HTTP request


# --- digest_facts whitelist -----------------------------------------------------------


def test_digest_facts_none_is_unprobed() -> None:
    d = digest_facts("idor", None)
    assert d == FactsDigest(family="idor", probed=False, signal=False, fields=())


def test_digest_facts_whitelists_short_safe_scalars_only() -> None:
    facts = {
        "cross_user_access": True,
        "status_self_other": 200,
        # Non-whitelisted keys carry values that WOULD pass the value pattern, so only the
        # key whitelist can drop them.
        "diff": "short",
        "request_ref": "req_0001",
        "status_anon_other": "a value with spaces",  # whitelisted key, unsafe value -> omitted
        "status_self_own": "ok\n",                   # trailing newline -> omitted (fullmatch)
        "status_other_own": 10**40,                  # over-long int -> omitted
    }
    d = digest_facts("idor", facts)
    assert d.probed is True
    assert d.signal is True  # cross_user_access is the idor signal
    assert d.fields == (("cross_user_access", "true"), ("status_self_other", "200"))
    keys = {k for k, _ in d.fields}
    assert "diff" not in keys and "request_ref" not in keys


def test_digest_facts_signal_comes_from_the_family_signal_key() -> None:
    # signal key falsy while another whitelisted key is truthy -> no signal
    d = digest_facts("idor", {"cross_user_access": False, "status_anon_other": 200})
    assert d.probed is True
    assert d.signal is False
