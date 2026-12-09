"""Doctor-style environment report for ``bughunter status`` / ``bughunter doctor``.

Lists the model cards it can find and which external recon tools are installed, so the
user knows BEFORE a run what will actually execute (and what will be gracefully skipped).
``bughunter doctor`` adds the Claude Code bootstrap checks (claude CLI + bughunter on PATH,
a valid project ``.mcp.json`` registering both MCP servers, and whether the Burp Suite MCP
is reachable). Pure inspection — it never runs a model or a scan.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from bughunter.llm.model_card import ModelCardError, load_model_card
from bughunter.tools.recon.external import KNOWN_TOOLS, CommandRunner, SubprocessRunner

# Default Burp Suite MCP endpoint: the native Streamable HTTP transport of the BApp-store
# "MCP Server" extension (host/port configurable in Burp's MCP tab). Overridable by the
# BURP_MCP_URL env var at the call site.
DEFAULT_BURP_MCP_URL = "http://127.0.0.1:9876/mcp"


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


# --- Claude Code bootstrap checks (``bughunter doctor``) ------------------------------------


@dataclass(frozen=True)
class EnvCheck:
    """One bootstrap check. ``advisory`` means a failure is non-fatal (e.g. Burp down)."""

    name: str
    ok: bool
    detail: str = ""
    advisory: bool = False


# A Burp probe returns (reachable, detail). Injected in tests; the default does one short
# HTTP round-trip and treats ANY response (even 4xx/405) as "Burp is listening".
BurpProbe = Callable[[str], "tuple[bool, str]"]


def _default_burp_probe(url: str) -> tuple[bool, str]:
    import httpx

    try:
        resp = httpx.get(url, timeout=2.0)
    except httpx.HTTPError as exc:
        return False, f"not reachable at {url} ({type(exc).__name__})"
    return True, f"reachable at {url} (HTTP {resp.status_code})"


def _check_project_mcp_json(path: Path) -> EnvCheck:
    name = "project .mcp.json"
    if not path.exists():
        return EnvCheck(name, False, f"missing at {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return EnvCheck(name, False, f"invalid JSON ({type(exc).__name__})")
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict) or "bughunter" not in servers:
        return EnvCheck(name, False, "no 'mcpServers.bughunter' entry")
    has_burp = "burp" in servers
    return EnvCheck(name, True, f"registers bughunter{' + burp' if has_burp else ''} at {path}")


def _check_project_qwen_settings(path: Path) -> EnvCheck:
    """Validate the Qwen Code project config: ``.qwen/settings.json`` must register BOTH the
    bughunter and burp MCP servers under ``mcpServers``."""
    name = "project .qwen settings"
    if not path.exists():
        return EnvCheck(name, False, f"missing at {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return EnvCheck(name, False, f"invalid JSON ({type(exc).__name__})")
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict) or "bughunter" not in servers:
        return EnvCheck(name, False, "no 'mcpServers.bughunter' entry")
    if "burp" not in servers:
        return EnvCheck(name, False, "no 'mcpServers.burp' entry")
    return EnvCheck(name, True, f"registers bughunter + burp at {path}")


def bootstrap_checks(
    project_root: Path,
    burp_url: str = DEFAULT_BURP_MCP_URL,
    *,
    harness: str = "claude",
    which: Callable[[str], str | None] = shutil.which,
    burp_probe: BurpProbe | None = None,
) -> list[EnvCheck]:
    """Bootstrap checks for the selected ``harness`` (default ``claude``, preserving the
    original behaviour). All probes are injectable so the suite stays hermetic. Only the Burp
    check is advisory (bughunter never launches Burp itself)."""
    probe = burp_probe or _default_burp_probe
    checks: list[EnvCheck] = []

    if harness == "qwen-code":
        qwen = which("qwen")
        checks.append(EnvCheck("qwen CLI on PATH", qwen is not None,
                               qwen or "not found — install Qwen Code"))
        bh = which("bughunter")
        checks.append(EnvCheck("bughunter on PATH", bh is not None,
                               bh or "not found — `uv pip install -e .` or `pipx install .`"))
        checks.append(_check_project_qwen_settings(project_root / ".qwen" / "settings.json"))
    else:
        claude = which("claude")
        checks.append(EnvCheck("claude CLI on PATH", claude is not None,
                               claude or "not found — install Claude Code"))
        bh = which("bughunter")
        checks.append(EnvCheck("bughunter on PATH", bh is not None,
                               bh or "not found — `uv pip install -e .` or `pipx install .`"))
        checks.append(_check_project_mcp_json(project_root / ".mcp.json"))

    ok, detail = probe(burp_url)
    if not ok:
        detail += " — start Burp, enable the 'MCP Server' extension (BApp Store), check the port"
    checks.append(EnvCheck("Burp Suite MCP", ok, detail, advisory=True))
    return checks


def render_bootstrap(checks: list[EnvCheck], harness: str = "claude") -> str:
    label = "Qwen Code" if harness == "qwen-code" else "Claude Code"
    lines = [f"bootstrap ({label}):"]
    for c in checks:
        mark = "ok" if c.ok else ("advisory" if c.advisory else "MISSING")
        lines.append(f"  - {c.name}: {mark} ({c.detail})")
    return "\n".join(lines)
