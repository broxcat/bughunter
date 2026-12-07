"""Doctor report: lists model cards (valid + invalid) and external-tool presence."""

from __future__ import annotations

from pathlib import Path

from bughunter import doctor
from test_recon_external import FakeRunner


def test_report_lists_cards_and_tools(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    (models / "good.yaml").write_text(
        (Path("models/or-claude-opus.yaml").read_text()), encoding="utf-8"
    )
    (models / "bad.yaml").write_text("not: a valid card\n", encoding="utf-8")
    runner = FakeRunner({}, present={"subfinder"})
    report = doctor.build_report(models, runner)

    ok = [c for c in report.cards if c.ok]
    bad = [c for c in report.cards if not c.ok]
    assert any(c.id == "or-claude-opus" for c in ok)
    assert len(bad) == 1 and "bad.yaml" in bad[0].path

    rendered = report.render()
    assert "subfinder: present" in rendered
    assert "httpx: absent" in rendered
    assert "INVALID" in rendered


def test_report_with_no_models_dir(tmp_path: Path) -> None:
    report = doctor.build_report(tmp_path / "nope", FakeRunner({}, present=set()))
    assert report.cards == []
    assert "none found" in report.render()
