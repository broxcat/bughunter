"""S1a-3 — cross-cutting ``build_verticals`` checks + ``cli._*`` aliases (PLAN §S1.3, §S1.14).

Only checks that are not specific to one family live here: canonical order, the
``families`` filter, empty accounts, and the alias identity of the helpers moved out of
``cli.py``. Each test uses the minimal inline config it needs; per-family gating, seeding
and leads live in one file per family (``test_verticals_<family>.py``, v1.12.1 rule).
Pure parsing: no ledger writes, no network, inert placeholder values only.
"""

from __future__ import annotations

from bughunter import cli
from bughunter.orchestrator import verticals
from bughunter.orchestrator.verticals import build_verticals


def _point(path: str) -> dict[str, object]:
    return {"points": [{"endpoint": path, "param": "p"}]}


def test_canonical_order() -> None:
    # Keys deliberately listed in REVERSE of the canonical order.
    accounts: dict[str, object] = {
        "csrf": {"points": [{"endpoint": "/e", "fields": {"f": "1"}, "success": "ok",
                             "restore": {"f": "0"}}]},
        "jwt": {"points": [{"endpoint": "/j", "identity": "A"}]},
        "nosqli": _point("/n"),
        "path_traversal": {"points": [{"endpoint": "/pt", "param": "p",
                                       "known_file": "/robots.txt"}]},
        "cors": {"points": [{"endpoint": "/g"}]},
        "open_redirect": _point("/f"),
        "ssti": _point("/s"),
        "sqli": _point("/d"),
        "xss": _point("/c"),
        "cmdi": _point("/b"),
        "attacker": "A", "victim": "B", "id_map": {"/a/{id}": [1, 2]},
    }
    verts = build_verticals(
        accounts, enable_mutation=True, enable_timing=False, enable_second_order=False,
    )
    assert [v.family for v in verts] == [
        "idor", "cmdi", "xss", "sqli", "ssti", "open_redirect", "cors",
        "path_traversal", "nosqli", "jwt", "csrf",
    ]


def test_families_filter_restricts_output() -> None:
    accounts: dict[str, object] = {"cmdi": _point("/b"), "xss": _point("/c")}
    verts = build_verticals(
        accounts, enable_mutation=False, enable_timing=False, enable_second_order=False,
        families={"xss"},
    )
    assert [v.family for v in verts] == ["xss"]


def test_empty_accounts_builds_nothing() -> None:
    for accounts in (None, {}):
        assert build_verticals(
            accounts, enable_mutation=True, enable_timing=True, enable_second_order=True,
        ) == []


def test_cli_aliases_point_at_moved_helpers() -> None:
    # Existing tests call e.g. ``cli._sqli_config``; those names must stay importable and
    # resolve to the SAME functions now living in orchestrator/verticals.py.
    names = (
        "_idor_inputs", "_seed_id_map_endpoints", "_cmdi_config", "_seed_cmdi_endpoints",
        "_xss_config", "_seed_xss_endpoints", "_sqli_config", "_sqli_setter",
        "_seed_sqli_endpoints", "_csrf_config", "_seed_csrf_endpoints",
        "_ssti_config", "_seed_ssti_endpoints", "_open_redirect_config",
        "_seed_open_redirect_endpoints", "_cors_config", "_seed_cors_endpoints",
        "_path_traversal_config", "_seed_path_traversal_endpoints",
        "_nosqli_config", "_seed_nosqli_endpoints", "_jwt_config", "_seed_jwt_endpoints",
    )
    for name in names:
        assert getattr(cli, name) is getattr(verticals, name), name
