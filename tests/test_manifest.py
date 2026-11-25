"""Tests for progressive disclosure + fresh validator context (PLAN §8/§9)."""

from __future__ import annotations

import json
from pathlib import Path

from bughunter.llm.templates.generic import GenericTemplate
from bughunter.orchestrator.context import (
    SkillInfo,
    Task,
    build_context,
    build_validator_context,
    load_manifest,
    render_manifest,
)

_TEMPLATE = GenericTemplate()


def _write_manifest(root: Path, entries: list[dict[str, object]]) -> None:
    (root / "_manifest.json").write_text(json.dumps(entries), encoding="utf-8")


def test_load_manifest_missing_file_returns_empty(tmp_path: Path) -> None:
    assert load_manifest(tmp_path) == []


def test_load_manifest_parses_and_ignores_unknown_fields(tmp_path: Path) -> None:
    _write_manifest(
        tmp_path,
        [
            {
                "name": "idor",
                "description": "Insecure direct object references",
                "triggers": ["authz", "/orders/{id}"],
                "wstg": ["WSTG-ATHZ-04"],
                "budget_tokens": 2800,
                "path": "vuln/idor/SKILL.md",
                "unknown_field": "ignored",
            }
        ],
    )
    infos = load_manifest(tmp_path)
    assert len(infos) == 1
    info = infos[0]
    assert isinstance(info, SkillInfo)
    assert info.name == "idor"
    assert info.triggers == ["authz", "/orders/{id}"]
    assert info.wstg == ["WSTG-ATHZ-04"]
    assert info.budget_tokens == 2800
    assert info.path == "vuln/idor/SKILL.md"


def test_load_manifest_skips_malformed_entries(tmp_path: Path) -> None:
    raw = [
        "not-an-object",
        {"description": "no name"},
        {"name": "", "description": "empty name"},
        {"name": "ok", "description": "fine"},
    ]
    (tmp_path / "_manifest.json").write_text(json.dumps(raw), encoding="utf-8")
    infos = load_manifest(tmp_path)
    assert [i.name for i in infos] == ["ok"]


def test_render_manifest_empty() -> None:
    assert render_manifest([]) == ""


def test_render_manifest_shows_only_name_desc_triggers() -> None:
    info = SkillInfo(
        name="idor",
        description="Insecure direct object references",
        triggers=["authz", "object id"],
        wstg=["WSTG-ATHZ-04"],
        budget_tokens=2800,
        path="vuln/idor/SKILL.md",
    )
    rendered = render_manifest([info])
    assert "idor" in rendered
    assert "Insecure direct object references" in rendered
    assert "authz" in rendered
    assert "object id" in rendered
    # never leak body/wstg/budget/path
    assert "WSTG-ATHZ-04" not in rendered
    assert "2800" not in rendered
    assert "vuln/idor/SKILL.md" not in rendered


def test_build_validator_context_excludes_hunter_rationale() -> None:
    hunter_secret = "HUNTER_RATIONALE_SENTINEL_do_not_leak"
    claim = {
        "endpoint": "https://juice/rest/basket/2",
        "family": "idor",
        "expected_signal": "cross-user basket contents returned",
        # even if a caller wrongly stuffs rationale into the claim payload,
        # it is the caller's bug; our context builder must not add hunter thought.
    }
    repro_steps = ["login as A", "GET /rest/basket/2 (B's basket)"]
    messages = build_validator_context(
        claim=claim,
        repro_steps=repro_steps,
        validate_skill_md="VALIDATE SKILL: re-run the deterministic test.",
        template=_TEMPLATE,
        reasoning="none",
    )
    blob = "\n".join(m.content for m in messages)
    assert hunter_secret not in blob
    # claim + repro steps are present
    assert "rest/basket/2" in blob
    assert "cross-user basket contents returned" in blob
    assert "login as A" in blob
    assert "VALIDATE SKILL" in blob
    # exactly a fresh system + user pair
    assert [m.role for m in messages] == ["system", "user"]


def test_build_context_includes_manifest_when_skills_root_given(tmp_path: Path) -> None:
    _write_manifest(
        tmp_path,
        [{"name": "idor", "description": "IDOR skill", "triggers": ["authz"]}],
    )
    task = Task(agent="hunter", skill="idor", goal="test", state_slice={})
    messages = build_context(
        task,
        template=_TEMPLATE,
        tool_specs=[],
        agents_md="rules",
        skill_md="BODY",
        reasoning="none",
        skills_root=tmp_path,
    )
    system = messages[0].content
    assert "IDOR skill" in system
    assert "authz" in system
    # the active body is still injected
    assert "BODY" in system


def test_build_context_without_skills_root_has_no_manifest(tmp_path: Path) -> None:
    _write_manifest(
        tmp_path,
        [{"name": "idor", "description": "IDOR skill", "triggers": ["authz"]}],
    )
    task = Task(agent="hunter", skill="idor", goal="test", state_slice={})
    messages = build_context(
        task,
        template=_TEMPLATE,
        tool_specs=[],
        agents_md="rules",
        skill_md="BODY",
        reasoning="none",
    )
    assert "IDOR skill" not in messages[0].content


def test_build_validator_context_is_minimal_two_messages() -> None:
    messages = build_validator_context(
        claim={"endpoint": "e", "family": "idor", "expected_signal": "s"},
        repro_steps=["step one"],
        validate_skill_md="skill",
        template=_TEMPLATE,
        reasoning="none",
    )
    assert len(messages) == 2
