"""Doctor-style environment report for ``bughunter status``.

Lists the model cards it can find and which external recon tools are installed, so the
user knows BEFORE a run what will actually execute (and what will be gracefully skipped).
Pure inspection — it never runs a model or a scan.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from bughunter.llm.model_card import ModelCardError, load_model_card
from bughunter.tools.recon.external import KNOWN_TOOLS, CommandRunner, SubprocessRunner


@dataclass(frozen=True)
class CardInfo:
    path: str
    ok: bool
    id: str = ""
    endpoint: str = ""
    tool_calling: str = ""
    context_window: int = 0
    error: str = ""


@dataclass(frozen=True)
class ToolInfo:
    name: str
    present: bool


@dataclass
class DoctorReport:
    cards: list[CardInfo] = field(default_factory=list)
    tools: list[ToolInfo] = field(default_factory=list)

    def render(self) -> str:
        lines = ["model cards:"]
        if not self.cards:
            lines.append("  (none found — pass --model <card.yaml>)")
        for card in self.cards:
            if card.ok:
                lines.append(
                    f"  - {card.path}: id={card.id} endpoint={card.endpoint} "
                    f"tool_calling={card.tool_calling} ctx={card.context_window}"
                )
            else:
                lines.append(f"  - {card.path}: INVALID ({card.error})")
        lines.append("external recon tools:")
        for tool in self.tools:
            mark = "present" if tool.present else "absent (step will be skipped)"
            lines.append(f"  - {tool.name}: {mark}")
        return "\n".join(lines)


def scan_model_cards(models_dir: Path) -> list[CardInfo]:
    infos: list[CardInfo] = []
    if not models_dir.exists():
        return infos
    for path in sorted(models_dir.glob("*.yaml")):
        try:
            card = load_model_card(path)
        except (ModelCardError, ValueError, OSError) as exc:
            infos.append(CardInfo(path=str(path), ok=False, error=f"{type(exc).__name__}: {exc}"))
            continue
        infos.append(
            CardInfo(
                path=str(path), ok=True, id=card.id, endpoint=card.endpoint,
                tool_calling=card.tool_calling, context_window=card.context_window,
            )
        )
    return infos


def build_report(models_dir: Path, runner: CommandRunner | None = None) -> DoctorReport:
    runner = runner or SubprocessRunner()
    tools = [ToolInfo(name=t, present=runner.available(t)) for t in KNOWN_TOOLS]
    return DoctorReport(cards=scan_model_cards(models_dir), tools=tools)
