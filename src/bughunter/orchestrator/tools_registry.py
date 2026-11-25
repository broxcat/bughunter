"""Builds the runtime tool registry + their catalog specs for the prompt."""

from __future__ import annotations

from bughunter.llm import ToolSpec
from bughunter.tools import Tool
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.http_probe import HttpProbe


def build_tools(http: HttpClient) -> dict[str, Tool]:
    """The tools available to runtime agents in P0."""
    probe = HttpProbe(http)
    return {probe.name: probe}


def tool_specs() -> list[ToolSpec]:
    """Catalog shown to the model (name + description + args). The raw body is never here."""
    return [
        ToolSpec(
            name="http_probe",
            description=(
                "GET one in-scope http(s) URL. Returns status, safe header facts, page "
                "title and any redirect Location (NOT followed). Read-only; action-shaped "
                "URLs are rejected."
            ),
            parameters={"url": "absolute in-scope http(s) URL to fetch"},
        ),
    ]
