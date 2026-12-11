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
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

from bughunter.assets import AssetDir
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
    origin: str | None = None  # S5-B: the search folder it came from (None: a single folder)


@dataclass(frozen=True)
class ToolInfo:
    name: str
    present: bool


@dataclass
class DoctorReport:
    cards: list[CardInfo] = field(default_factory=list)
    tools: list[ToolInfo] = field(default_factory=list)
    config_line: str | None = None  # S5-B: rendered as is, before the recon tools
    _NONE_FOUND: ClassVar[str] = "  (none found — pass --model <card.yaml>)"

    def render(self) -> str:
        lines = ["model cards:"]
        if not self.cards:
            lines.append(self._NONE_FOUND)
        for card in self.cards:
            suffix = f" [{card.origin}]" if card.origin else ""
            if card.ok:
                lines.append(
                    f"  - {card.path}: id={card.id} endpoint={card.endpoint} "
                    f"tool_calling={card.tool_calling} ctx={card.context_window}{suffix}"
                )
            else:
                lines.append(f"  - {card.path}: INVALID ({card.error}){suffix}")
        if self.config_line:
            lines.append(self.config_line)
        lines.append("external recon tools:")
        for tool in self.tools:
            mark = "present" if tool.present else "absent (step will be skipped)"
            lines.append(f"  - {tool.name}: {mark}")
        return "\n".join(lines)


@dataclass
class _NamedReport(DoctorReport):
    """The report of the search folders (``bughunter status|doctor``): cards are NAMES."""

    _NONE_FOUND: ClassVar[str] = "  (none found — pass --model <name|card.yaml>)"


def _card_info(path: Path) -> CardInfo:
    try:
        card = load_model_card(path)
    except (ModelCardError, ValueError, OSError) as exc:
        return CardInfo(path=str(path), ok=False, error=f"{type(exc).__name__}: {exc}")
    return CardInfo(
        path=str(path), ok=True, id=card.id, endpoint=card.endpoint,
        tool_calling=card.tool_calling, context_window=card.context_window,
    )


def scan_model_cards(models_dir: Path) -> list[CardInfo]:
    if not models_dir.exists():
        return []
    return [_card_info(path) for path in sorted(models_dir.glob("*.yaml"))]


def _searched_card_info(path: Path, origin: str) -> CardInfo:
    """A card of a search folder (any of them may be the user's): pure inspection, NEVER
    fails — any error (broken YAML, ModelCardError, OSError, …) is an INVALID line naming its
    type only, never a text that could quote the file."""
    try:
        card = load_model_card(path)
    except Exception as exc:  # noqa: BLE001 - doctor/status always exit 0
        return CardInfo(path=str(path), ok=False, error=type(exc).__name__, origin=origin)
    return CardInfo(
        path=str(path), ok=True, id=card.id, endpoint=card.endpoint,
        tool_calling=card.tool_calling, context_window=card.context_window, origin=origin,
    )


def scan_asset_dirs(dirs: Sequence[AssetDir]) -> list[CardInfo]:
    """``*.yaml`` of every folder (not recursive), the FIRST folder holding a stem wins (a
    later namesake is masked, never repeated); sorted by stem, each tagged with its origin.
    An unusable card is listed INVALID (its error type only), never raised."""
    won: dict[str, tuple[Path, str]] = {}
    for d in dirs:
        try:
            entries = sorted(d.path.glob("*.yaml"))
        except OSError:
            continue
        for path in entries:
            won.setdefault(path.stem, (path, d.origin))
    return [_searched_card_info(path, origin) for _, (path, origin) in sorted(won.items())]


def build_report(models: Path | Sequence[AssetDir], runner: CommandRunner | None = None, *,
                 config_line: str | None = None) -> DoctorReport:
    """``models`` a ``Path``: one folder, today's report byte for byte (MCP, tests); a
    sequence of :class:`AssetDir`: the search folders, names with their origin (S5-B)."""
    runner = runner or SubprocessRunner()
    tools = [ToolInfo(name=t, present=runner.available(t)) for t in KNOWN_TOOLS]
    if isinstance(models, Path):
        return DoctorReport(cards=scan_model_cards(models), tools=tools,
                            config_line=config_line)
    return _NamedReport(cards=scan_asset_dirs(models), tools=tools, config_line=config_line)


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

    from bughunter.config import ConfigFileError, required_user_agent

    try:
        user_agent = required_user_agent()  # the resolved UA, never httpx's default (§S9.7)
    except ConfigFileError:  # fixed reason, and NO request at all
        return False, "config.toml invalid — fix it before probing Burp"
    try:
        resp = httpx.get(url, timeout=2.0, headers={"User-Agent": user_agent})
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


def bootstrap_checks(
    project_root: Path,
    burp_url: str = DEFAULT_BURP_MCP_URL,
    *,
    which: Callable[[str], str | None] = shutil.which,
    burp_probe: BurpProbe | None = None,
) -> list[EnvCheck]:
    """The Claude Code bootstrap checks. All probes are injectable so the suite stays
    hermetic. Only the Burp check is advisory (bughunter never launches Burp itself)."""
    probe = burp_probe or _default_burp_probe
    checks: list[EnvCheck] = []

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


def render_bootstrap(checks: list[EnvCheck]) -> str:
    lines = ["bootstrap (Claude Code):"]
    for c in checks:
        mark = "ok" if c.ok else ("advisory" if c.advisory else "MISSING")
        lines.append(f"  - {c.name}: {mark} ({c.detail})")
    return "\n".join(lines)
