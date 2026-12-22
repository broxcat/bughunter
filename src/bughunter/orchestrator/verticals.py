"""Per-family verticals (PLAN §S1.3, S1a).

A *vertical* bundles everything one vulnerability family needs to run as an attack
surface: parse its ``accounts.json`` config, seed the ledger with the endpoints it will
probe, enumerate its :class:`Lead` s (deduplicated units of work with the CONCRETE URLs a
probe would hit), and drive a single per-item hunt/validate on top of the ``*_one``
functions frozen in ``orchestrator/pipeline.py`` (S1a-2).

The config parsing + seeding helpers below are a PURE MOVE out of ``cli.py`` (their old
``cli._*`` names stay importable as aliases); the CLI commands still call them and the
``run_*`` loops, so their behaviour is byte-for-byte identical. Nothing here sends a
request on its own — every probe goes through the ``*_one`` functions, which gate scope.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol
from urllib.parse import urlsplit

from bughunter import config
from bughunter.memory import Endpoint, Finding, Memory
from bughunter.security import Scope
from bughunter.tools.recon.params import config_params

from .pipeline import (
    CmdiPoint,
    CorsPoint,
    CsrfPoint,
    Family,
    HuntOutcome,
    JwtPoint,
    NosqliPoint,
    OpenRedirectPoint,
    PathTraversalPoint,
    RuntimeDeps,
    SqliPoint,
    SqliSetter,
    SstiPoint,
    ValidateOutcome,
    XssPoint,
    _endpoint_param,
    _sqli_setter_state,
    hunt_cmdi_one,
    hunt_cors_one,
    hunt_csrf_one,
    hunt_idor_one,
    hunt_jwt_one,
    hunt_nosqli_one,
    hunt_open_redirect_one,
    hunt_path_traversal_one,
    hunt_sqli_one,
    hunt_ssti_one,
    hunt_xss_one,
    validate_cmdi_one,
    validate_cors_one,
    validate_csrf_one,
    validate_idor_one,
    validate_jwt_one,
    validate_nosqli_one,
    validate_open_redirect_one,
    validate_path_traversal_one,
    validate_sqli_one,
    validate_ssti_one,
    validate_xss_one,
)

# --- config parsing (moved verbatim from cli.py; aliased back there) ----------


def _idor_inputs(
    accounts: dict[str, object] | None,
) -> tuple[str, str, dict[str, tuple[int, int]]] | None:
    """Extract (attacker, victim, id_map) from accounts.json for the IDOR vertical.

    Returns None when the config is absent, incomplete, or malformed — the caller then
    falls back to the generic probe loop. A well-formed ``id_map`` is an object of
    ``path -> [id_self, id_other]`` with at least one entry.
    """
    if not isinstance(accounts, dict):
        return None
    if not all(k in accounts for k in ("attacker", "victim", "id_map")):
        return None
    raw_map = accounts["id_map"]
    if not isinstance(raw_map, dict) or not raw_map:
        return None
    id_map: dict[str, tuple[int, int]] = {}
    for key, pair in raw_map.items():
        seq = list(pair) if isinstance(pair, (list, tuple)) else []
        if len(seq) != 2:
            return None
        try:
            id_map[str(key)] = (int(seq[0]), int(seq[1]))
        except (TypeError, ValueError):
            return None
    return str(accounts["attacker"]), str(accounts["victim"]), id_map


# --- GUIDE1 (PLAN §GUIDE1.5): Volet 3 — 2nd-account IDOR synthesised from the ledger ----------


def _identity_labels(accounts: Mapping[str, object] | None) -> list[str]:
    """Operator-PROVIDED identity labels (keys of ``accounts['identities']``), in FILE order,
    de-duplicated, non-empty ``str`` only. ``[]`` when absent/malformed. NEVER fabricates one
    (GUIDE1, §GUIDE1.5). These are the ``SessionStore`` labels the operator configured; the 2nd
    account is given, never minted."""
    if not isinstance(accounts, Mapping):
        return []
    identities = accounts.get("identities")
    if not isinstance(identities, Mapping):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for key in identities:
        if isinstance(key, str) and key and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _is_object_id_segment(segment: str) -> bool:
    """A path segment that is a plain non-negative integer object id (ASCII digits only)."""
    return bool(segment) and segment.isascii() and segment.isdigit()


def _templatise_last_int(path: str) -> tuple[str, int] | None:
    """``(templated_path, observed_id)`` where the LAST integer path segment is replaced by
    ``{id}`` (one ``{id}`` per template), or ``None`` when no segment is an integer. PURE; the
    query string (ids there are out of scope, hyp. 1027) is dropped before templatising."""
    bare = path.split("?", 1)[0]
    segments = bare.split("/")
    last_idx = None
    for i, seg in enumerate(segments):
        if _is_object_id_segment(seg):
            last_idx = i
    if last_idx is None:
        return None
    observed = int(segments[last_idx])
    segments[last_idx] = "{id}"
    return "/".join(segments), observed


def object_id_pairs(endpoints: Sequence[Endpoint]) -> dict[str, tuple[int, int]]:
    """``{templated_path: (id_self, id_other)}`` for each ledger path whose LAST integer segment
    was OBSERVED with >= 2 DISTINCT integer ids (GUIDE1, §GUIDE1.5). The templated path replaces
    that one segment with ``{id}``. The two SMALLEST distinct ids, ascending (deterministic).

    PURE; NEVER fabricates an id — a path seen with a single id is DROPPED (anti-hallucination,
    benign-by-construction). Query-string ids are out of scope (hyp. 1027).
    """
    observed: dict[str, set[int]] = {}
    for ep in endpoints:
        if not isinstance(ep.path, str) or not ep.path:
            continue
        templated = _templatise_last_int(ep.path)
        if templated is None:
            continue
        template, obs_id = templated
        observed.setdefault(template, set()).add(obs_id)
    out: dict[str, tuple[int, int]] = {}
    for template in sorted(observed):
        ids = sorted(observed[template])
        if len(ids) >= 2:
            out[template] = (ids[0], ids[1])
    return out


def synth_idor_inputs(
    accounts: Mapping[str, object] | None, endpoints: Sequence[Endpoint],
) -> tuple[str, str, dict[str, tuple[int, int]]] | None:
    """Volet 3 (GUIDE1, §GUIDE1.5): ``(attacker, victim, id_map)`` synthesised for a BENIGN
    cross-account READ differential, or ``None``.

    ``None`` UNLESS the operator provided >= 2 identities (attacker = ``labels[0]``,
    victim = ``labels[1]``, file order — hyp. 1029) AND :func:`object_id_pairs` yields >= 1
    template. NEVER fabricates an identity or an id. The id_map keys are the templated paths
    (each holds ``{id}`` so ``_seed_id_map_endpoints``/``_IdorVertical`` rewrite them), so the
    tuple is the SAME shape as a hand-written ``_idor_inputs`` and the whole IDOR downstream
    (seed → ``run_hunt`` → ``validate`` → escalation) is reused byte-for-byte.
    """
    labels = _identity_labels(accounts)
    if len(labels) < 2:
        return None
    id_map = object_id_pairs(endpoints)
    if not id_map:
        return None
    return labels[0], labels[1], id_map


def _seed_id_map_endpoints(
    memory: Memory, scope: Scope, id_map: dict[str, tuple[int, int]]
) -> int:
    """Seed each id_map path as an auth, untested-for-idor endpoint template.

    ``run_hunt`` only tests endpoints already recorded in the ledger whose ``path`` is a
    key of ``id_map`` (``untested_endpoints(... 'idor', auth=True)``). Recon records the
    CONCRETE ids it observes (``/rest/basket/1``), never the ``{id}`` template, so without
    this the CLI IDOR vertical would have nothing to hunt. Idempotent: a path already in
    the ledger is left alone (re-runs don't duplicate it; folds last-wins on id).
    """
    existing = {ep.path for ep in memory.endpoints()}
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for path in id_map:
        if path in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method="GET", url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": "id", "in": "path"}], auth=True, source="id_map",
                tested_for=[],
            )
        )
        seeded += 1
    return seeded


def _cmdi_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[CmdiPoint]] | None:
    """Extract (identity, points) from accounts.json for the command-injection vertical.

    Shape::

        "cmdi": {"identity": "A",
                 "points": [{"endpoint": "/api/ping", "param": "host", "method": "GET"}]}

    Returns None when absent/malformed (the caller then skips the cmdi vertical). A valid
    config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults
    to GET. ``identity`` is optional (cmdi may be unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("cmdi")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[CmdiPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            CmdiPoint(endpoint=endpoint, param=param, method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_cmdi_endpoints(
    memory: Memory, scope: Scope, points: list[CmdiPoint]
) -> int:
    """Seed each cmdi point's endpoint path as an untested-for-cmdi endpoint template.

    ``run_hunt_cmdi`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the cmdi vertical would have nothing to hunt. Idempotent: a path already
    in the ledger is left alone (folds last-wins).
    """
    # Key by (path, param): two parameters on the same path are each seeded (and tested),
    # never collapsed to one. Idempotent across re-runs.
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="cmdi_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _xss_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[XssPoint]] | None:
    """Extract (identity, points) from accounts.json for the reflected-XSS vertical.

    Shape::

        "xss": {"identity": "A",
                "points": [{"endpoint": "/search", "param": "q", "method": "GET",
                            "extra_params": {"Submit": "Submit"}}]}

    Returns None when absent/malformed (the caller then skips the xss vertical). A valid
    config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults to
    GET. ``identity`` is optional (reflected XSS is often unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("xss")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[XssPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            XssPoint(endpoint=endpoint, param=param, method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_xss_endpoints(
    memory: Memory, scope: Scope, points: list[XssPoint]
) -> int:
    """Seed each xss point's endpoint path as an untested-for-xss endpoint template.

    ``run_hunt_xss`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the xss vertical would have nothing to hunt. Idempotent: a path already in
    the ledger is left alone (folds last-wins). Keyed by (path, param) like cmdi.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="xss_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _ssti_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[SstiPoint]] | None:
    """Extract (identity, points) from accounts.json for the server-side template-injection
    vertical.

    Shape::

        "ssti": {"identity": "A",
                 "points": [{"endpoint": "/page", "param": "name", "method": "GET",
                             "extra_params": {"Submit": "Submit"}}]}

    Returns None when absent/malformed (the caller then skips the ssti vertical). A valid config
    has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults to GET.
    ``identity`` is optional (template injection is often unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("ssti")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[SstiPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            SstiPoint(endpoint=endpoint, param=param, method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_ssti_endpoints(
    memory: Memory, scope: Scope, points: list[SstiPoint]
) -> int:
    """Seed each ssti point's endpoint path as an untested-for-ssti endpoint template.

    ``run_hunt_ssti`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the ssti vertical would have nothing to hunt. Idempotent: a path already in
    the ledger is left alone (folds last-wins). Keyed by (path, param) like xss.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="ssti_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _open_redirect_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[OpenRedirectPoint]] | None:
    """Extract (identity, points) from accounts.json for the open-redirect vertical.

    Shape::

        "open_redirect": {"identity": "A",
                          "points": [{"endpoint": "/redirect", "param": "url",
                                      "method": "GET"}]}

    Returns None when absent/malformed (the caller then skips the open-redirect vertical). A
    valid config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults
    to GET. ``identity`` is optional (open redirects are often unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("open_redirect")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[OpenRedirectPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            OpenRedirectPoint(endpoint=endpoint, param=param, method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_open_redirect_endpoints(
    memory: Memory, scope: Scope, points: list[OpenRedirectPoint]
) -> int:
    """Seed each open-redirect point's endpoint path as an untested-for-open_redirect template.

    ``run_hunt_open_redirect`` only tests endpoints recorded in the ledger whose ``path``
    matches a configured point. Recon records concrete observed URLs, not these injection
    points, so without seeding the vertical would have nothing to hunt. Idempotent; keyed by
    (path, param) like xss.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="open_redirect_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _sqli_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[SqliPoint]] | None:
    """Extract (identity, points) from accounts.json for the SQL-injection vertical.

    Shape (single-request)::

        "sqli": {"identity": "A",
                 "points": [{"endpoint": "/vulnerabilities/sqli/", "param": "id",
                             "method": "GET", "extra_params": {"Submit": "Submit"}}]}

    Shape (SECOND-ORDER — add an optional ``setter``; endpoint/param/method then describe the
    READER)::

        "points": [{"endpoint": "/vulnerabilities/sqli/", "param": "id", "method": "GET",
                    "setter": {"endpoint": "/vulnerabilities/sqli/session-input.php",
                               "param": "id", "method": "POST",
                               "extra_params": {"Submit": "Submit"}}}]

    Returns None when absent/malformed (the caller then skips the sqli vertical). A valid
    config has at least one point with an ``endpoint`` and a ``param``; ``method`` defaults to
    GET. ``identity`` is optional. The time-based signal (``--enable-timing``) and second-order
    mode (``--enable-second-order``) are run-level flags; a point WITHOUT a ``setter`` keeps the
    single-request behaviour unchanged (backward compatible).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("sqli")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[SqliPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        try:
            setter = _sqli_setter(entry.get("setter"))
        except ValueError:
            return None  # a present-but-malformed setter rejects the whole config
        points.append(
            SqliPoint(
                endpoint=endpoint, param=param, method=method, extra_params=extra,
                setter=setter,
            )
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _sqli_setter(raw: object) -> SqliSetter | None:
    """Parse an optional second-order ``setter`` object. None when absent; ValueError when
    present-but-malformed (so the caller rejects the whole sqli config rather than silently
    downgrading an intended second-order point to single-request)."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("sqli setter must be an object")
    endpoint = raw.get("endpoint")
    param = raw.get("param")
    if not isinstance(endpoint, str) or not endpoint:
        raise ValueError("sqli setter needs a non-empty 'endpoint'")
    if not isinstance(param, str) or not param:
        raise ValueError("sqli setter needs a non-empty 'param'")
    method = str(raw.get("method", "POST")).upper()
    if method not in ("GET", "POST"):
        raise ValueError("sqli setter 'method' must be GET or POST")
    raw_extra = raw.get("extra_params", {})
    if not isinstance(raw_extra, dict):
        raise ValueError("sqli setter 'extra_params' must be an object")
    extra = {str(k): str(v) for k, v in raw_extra.items()}
    return SqliSetter(endpoint=endpoint, param=param, method=method, extra_params=extra)


def _seed_sqli_endpoints(
    memory: Memory, scope: Scope, points: list[SqliPoint]
) -> int:
    """Seed each sqli point's endpoint path as an untested-for-sqli endpoint template.

    ``run_hunt_sqli`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the sqli vertical would have nothing to hunt. Idempotent; keyed by
    (path, param) like cmdi/xss so two params on one path are each tested.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="sqli_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _csrf_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[CsrfPoint]] | None:
    """Extract (identity, points) from accounts.json for the CSRF (mutating) vertical.

    Shape::

        "csrf": {"identity": "A",
                 "points": [{"endpoint": "/account/password", "method": "GET",
                             "fields": {"password_new": "bhx-Pw-1", "password_conf":
                             "bhx-Pw-1", "Change": "Change"},
                             "success": "Password Changed",
                             "restore": {"password_new": "<orig>", "password_conf":
                             "<orig>", "Change": "Change"}}]}

    Returns None when absent/malformed (the caller then skips the csrf vertical). A valid
    point has a non-empty ``endpoint``, ``fields`` and a ``success`` signal; ``method``
    defaults to GET; ``restore`` is optional but strongly recommended (reversibility).
    ``identity`` is optional but CSRF normally needs an authenticated session.
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("csrf")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[CsrfPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_fields = entry.get("fields")
        if not isinstance(raw_fields, dict) or not raw_fields:
            return None
        fields = {str(k): str(v) for k, v in raw_fields.items()}
        success = entry.get("success")
        if not isinstance(success, str) or not success:
            return None
        # Reversibility is a hard constraint for this MUTATING vertical: a point MUST carry a
        # non-empty 'restore' so the benign change is always put back (never leave state
        # mutated). A missing/empty restore makes the whole config invalid (vertical skipped).
        raw_restore = entry.get("restore")
        if not isinstance(raw_restore, dict) or not raw_restore:
            return None
        restore = {str(k): str(v) for k, v in raw_restore.items()}
        points.append(
            CsrfPoint(
                endpoint=endpoint, method=method, fields=fields,
                success=success, restore=restore,
            )
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_csrf_endpoints(
    memory: Memory, scope: Scope, points: list[CsrfPoint]
) -> int:
    """Seed each csrf point's endpoint path as an untested-for-csrf endpoint template.

    ``run_hunt_csrf`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these action endpoints, so
    without seeding the csrf vertical would have nothing to hunt. Idempotent: a path already
    in the ledger is left alone (folds last-wins).
    """
    existing = {ep.path for ep in memory.endpoints()}
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if path in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": "csrf", "in": "form"}], auth=True, source="csrf_config",
                tested_for=[],
            )
        )
        existing.add(path)
        seeded += 1
    return seeded


def _cors_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[CorsPoint]] | None:
    """Extract (identity, points) from accounts.json for the CORS vertical.

    Shape (like csrf but header-only — no fields/success/restore)::

        "cors": {"identity": "A",
                 "points": [{"endpoint": "/api/data", "method": "GET"}]}

    Returns None when absent/malformed (the caller then skips the cors vertical). A valid point
    has a non-empty ``endpoint``; ``method`` defaults to GET. ``identity`` is optional (an
    insecure CORS policy is interesting precisely when it exposes authenticated responses, but
    the probe never issues a credentialed cross-origin request).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("cors")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[CorsPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        points.append(CorsPoint(endpoint=endpoint, method=method))
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_cors_endpoints(
    memory: Memory, scope: Scope, points: list[CorsPoint]
) -> int:
    """Seed each cors point's endpoint path as an untested-for-cors endpoint template.

    ``run_hunt_cors`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these endpoints, so without
    seeding the cors vertical would have nothing to hunt. Idempotent: a path already in the
    ledger is left alone (folds last-wins). Keyed by path only (CORS has no param); the seeded
    ``params`` carry a placeholder header marker.
    """
    existing = {ep.path for ep in memory.endpoints()}
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if path in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": "cors", "in": "header"}], auth=True, source="cors_config",
                tested_for=[],
            )
        )
        existing.add(path)
        seeded += 1
    return seeded


def _path_traversal_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[PathTraversalPoint]] | None:
    """Extract (identity, points) from accounts.json for the path-traversal vertical.

    Shape::

        "path_traversal": {"identity": "A",
                           "points": [{"endpoint": "/download", "param": "file",
                                       "known_file": "/robots.txt", "method": "GET",
                                       "extra_params": {}}]}

    Returns None when absent/malformed (the caller then skips the path-traversal vertical). A
    valid point has non-empty ``endpoint``, ``param`` AND ``known_file`` (the PUBLIC marker
    file); ``method`` defaults to GET. ``identity`` is optional (traversal is often
    unauthenticated).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("path_traversal")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[PathTraversalPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        known_file = entry.get("known_file")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        if not isinstance(known_file, str) or not known_file:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        points.append(
            PathTraversalPoint(endpoint=endpoint, param=param, known_file=known_file,
                               method=method, extra_params=extra)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_path_traversal_endpoints(
    memory: Memory, scope: Scope, points: list[PathTraversalPoint]
) -> int:
    """Seed each path-traversal point's endpoint path as an untested template.

    ``run_hunt_path_traversal`` only tests endpoints recorded in the ledger whose ``path``
    matches a configured point. Recon records concrete observed URLs, not these injection
    points, so without seeding the vertical would have nothing to hunt. Idempotent; keyed by
    (path, param) like ssti.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="path_traversal_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _nosqli_config(
    accounts: dict[str, object] | None,
) -> tuple[str | None, list[NosqliPoint]] | None:
    """Extract (identity, points) from accounts.json for the NoSQL-injection vertical.

    Shape::

        "nosqli": {"identity": "A",
                   "points": [{"endpoint": "/search", "param": "q", "method": "GET",
                               "body": "{\\"q\\":\\"x\\"}", "extra_params": {}}]}

    Returns None when absent/malformed (the caller then skips the nosqli vertical). A valid
    point has non-empty ``endpoint`` and ``param``; ``method`` defaults to GET; ``body`` is an
    optional JSON-object template string (body injection on a POST). ``identity`` is optional.

    BH62 (§BH62.3(e)): an optional ``params`` list selects GROUP mode (the operator hits ALL
    listed params together). Absent/empty => mono (``params=()``, unchanged). Present => a
    non-empty list of non-empty strings with ``method == "POST"``, a non-null ``body`` and
    ``param`` among the members (the representative); any violation yields None (skip).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("nosqli")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[NosqliPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        param = entry.get("param")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(param, str) or not param:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        body_raw = entry.get("body")
        body = body_raw if isinstance(body_raw, str) and body_raw else None
        raw_extra = entry.get("extra_params", {})
        if not isinstance(raw_extra, dict):
            return None
        extra = {str(k): str(v) for k, v in raw_extra.items()}
        # BH62 (§BH62.3(e)): optional ``params`` list => GROUP mode. Absent/empty => mono (``()``,
        # unchanged). Present => non-empty strings only, and the point MUST be a POST with a
        # non-null ``body`` whose ``param`` is one of the members (the representative); any
        # violation => return None (same strict "absent/malformed => skip" policy as the rest).
        raw_params = entry.get("params")
        group: tuple[str, ...] = ()
        if raw_params is not None:
            if not isinstance(raw_params, list) or not raw_params:
                return None
            if any(not isinstance(p, str) or not p for p in raw_params):
                return None
            if method != "POST" or body is None or param not in raw_params:
                return None
            group = tuple(str(p) for p in raw_params)
        points.append(
            NosqliPoint(endpoint=endpoint, param=param, method=method, body=body,
                        extra_params=extra, params=group)
        )
    identity_raw = raw.get("identity")
    identity = str(identity_raw) if isinstance(identity_raw, str) and identity_raw else None
    return identity, points


def _seed_nosqli_endpoints(
    memory: Memory, scope: Scope, points: list[NosqliPoint]
) -> int:
    """Seed each nosqli point's endpoint path as an untested-for-nosqli endpoint template.

    ``run_hunt_nosqli`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these injection points, so
    without seeding the vertical would have nothing to hunt. Idempotent; keyed by (path, param)
    like ssti.
    """
    existing = {
        (ep.path, str(p.get("name", "")))
        for ep in memory.endpoints()
        for p in (config_params(ep.params) or [{}])
    }
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if (path, point.param) in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": point.param, "in": "query" if point.method == "GET" else "body"}],
                auth=True, source="nosqli_config", tested_for=[],
            )
        )
        existing.add((path, point.param))
        seeded += 1
    return seeded


def _jwt_config(
    accounts: dict[str, object] | None,
) -> tuple[None, list[JwtPoint]] | None:
    """Extract (None, points) from accounts.json for the JWT vertical.

    Shape (identity is PER POINT — jwt manipulates the token of that identity)::

        "jwt": {"points": [{"endpoint": "/api/me", "identity": "A", "method": "GET"}]}

    Returns None when absent/malformed (the caller then skips the jwt vertical). A valid point
    has non-empty ``endpoint`` AND ``identity``; ``method`` defaults to GET. The family-level
    identity is unused for jwt (always ``None``).
    """
    if not isinstance(accounts, dict):
        return None
    raw = accounts.get("jwt")
    if not isinstance(raw, dict):
        return None
    raw_points = raw.get("points")
    if not isinstance(raw_points, list) or not raw_points:
        return None
    points: list[JwtPoint] = []
    for entry in raw_points:
        if not isinstance(entry, dict):
            return None
        endpoint = entry.get("endpoint")
        identity = entry.get("identity")
        if not isinstance(endpoint, str) or not endpoint:
            return None
        if not isinstance(identity, str) or not identity:
            return None
        method = str(entry.get("method", "GET")).upper()
        if method not in ("GET", "POST"):
            return None
        points.append(JwtPoint(endpoint=endpoint, identity=identity, method=method))
    return None, points


def _seed_jwt_endpoints(
    memory: Memory, scope: Scope, points: list[JwtPoint]
) -> int:
    """Seed each jwt point's endpoint path as an untested-for-jwt endpoint template.

    ``run_hunt_jwt`` only tests endpoints recorded in the ledger whose ``path`` matches a
    configured point. Recon records concrete observed URLs, not these endpoints, so without
    seeding the jwt vertical would have nothing to hunt. Idempotent: a path already in the
    ledger is left alone (folds last-wins). Keyed by path only (jwt has no param); the seeded
    ``params`` carry a placeholder header marker.
    """
    existing = {ep.path for ep in memory.endpoints()}
    seeds = config.seed_urls(scope)
    origin = ""
    if seeds:
        parts = urlsplit(seeds[0])
        origin = f"{parts.scheme}://{parts.netloc}"
    seeded = 0
    for point in points:
        path = point.endpoint
        if path in existing:
            continue
        url = path if path.lower().startswith(("http://", "https://")) else f"{origin}{path}"
        memory.add_endpoint(
            Endpoint(
                id=memory.new_id("ep"), ts="", method=point.method, url=url,
                host=urlsplit(url).hostname or "", path=path,
                params=[{"name": "jwt", "in": "header"}], auth=True, source="jwt_config",
                tested_for=[],
            )
        )
        existing.add(path)
        seeded += 1
    return seeded


# --- Lead + Vertical contract (PLAN §S1.3) -----------------------------------


LeadKeyVersion = Literal[1, 2]
LEAD_KEY_VERSIONS: tuple[LeadKeyVersion, ...] = (1, 2)
CURRENT_LEAD_KEY_VERSION: LeadKeyVersion = 2          # every NEW campaign (PLAN §S1.5.2)

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
_NO_ORIGIN = "-"


def lead_origin(url: str) -> str:
    """Canonical ``scheme://host[:port]`` of ``url`` for a v2 lead key (PLAN §S1.5.2).

    Same shape as the recon asset key (§S1.8): scheme and host lower-cased, the scheme's
    default port dropped, IPv6 literals bracketed — plus ONE trailing dot removed from the
    host. NEVER raises: a non-http(s) scheme, an empty host or an invalid port yields
    ``"-"`` (such a lead's targets are not covered either, so admission drops it before any
    de-duplication).
    """
    if not isinstance(url, str):
        return _NO_ORIGIN
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return _NO_ORIGIN
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return _NO_ORIGIN
    host = (parts.hostname or "").lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return _NO_ORIGIN
    if ":" in host:
        host = f"[{host}]"
    suffix = "" if port is None or port == _DEFAULT_PORTS[scheme] else f":{port}"
    return f"{scheme}://{host}{suffix}"


def lead_key(family: Family, ep: Endpoint, param: str, *, version: LeadKeyVersion) -> str:
    """The ONLY builder of ``Lead.key`` (PLAN §S1.5.2). v1 is byte-for-byte the S1 key;
    v2 adds the endpoint's canonical origin so the same path on two hosts never collides."""
    if (isinstance(version, bool) or not isinstance(version, int)
            or version not in LEAD_KEY_VERSIONS):
        raise ValueError(f"unknown lead key version: {version!r}")
    if version == 1:
        return f"{family}:{ep.method}:{ep.path}:{param}"
    return f"{family}:{ep.method.upper()}:{lead_origin(ep.url)}{ep.path}:{param}"


@dataclass(frozen=True)
class Lead:
    """One deduplicated unit of work for a family: an endpoint + the CONCRETE URLs a probe
    would hit (checked later by campaign admission — a target outside scope is refused)."""

    family: Family
    endpoint: Endpoint
    key: str                         # lead_key(): v1 "<family>:<METHOD>:<path>:<param>", v2
                                     # "<family>:<METHOD>:<scheme://host[:port]><path>:<param>"
    targets: tuple[str, ...]         # concrete URLs the probe will touch


class Vertical(Protocol):
    """Everything one family needs to hunt its surface (PLAN §S1.3).

    ``seed``/``leads`` are deterministic ledger operations; ``hunt``/``validate`` each drive
    exactly ONE per-item probe via the ``*_one`` functions. ``validate`` has NO feedback
    parameter (the validator context is independent of the hunter's reasoning).
    """

    family: Family
    mutating: bool                   # csrf; sqli iff second-order active with ≥1 setter

    def seed(self, memory: Memory, scope: Scope) -> int: ...
    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]: ...
    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome: ...
    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome: ...


@dataclass
class _IdorVertical:
    attacker: str
    victim: str
    id_map: dict[str, tuple[int, int]]
    family: Family = field(default="idor", init=False)
    mutating: bool = field(default=False, init=False)

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_id_map_endpoints(memory, scope, self.id_map)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            if not ep.auth or ep.path not in self.id_map:
                continue
            id_self, id_other = self.id_map[ep.path]
            targets = (ep.url.replace("{id}", str(id_self)), ep.url.replace("{id}", str(id_other)))
            key = lead_key("idor", ep, _endpoint_param(ep), version=key_version)
            out.append(Lead("idor", ep, key, targets))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        return hunt_idor_one(
            deps, lead.endpoint, attacker=self.attacker, victim=self.victim,
            id_pair=self.id_map[lead.endpoint.path], feedback=feedback, max_steps=max_steps,
        )

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        return validate_idor_one(
            deps, finding, lead.endpoint, attacker=self.attacker, victim=self.victim,
            id_pair=self.id_map[lead.endpoint.path], persist_unprobed=persist_unprobed,
            max_steps=max_steps,
        )


@dataclass
class _CmdiVertical:
    identity: str | None
    points: list[CmdiPoint]
    family: Family = field(default="cmdi", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> CmdiPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_cmdi_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("cmdi", ep, point.param, version=key_version)
            out.append(Lead("cmdi", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None  # leads() only yields matched endpoints
        return hunt_cmdi_one(deps, lead.endpoint, point, identity=self.identity, feedback=feedback,
                             max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_cmdi_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _XssVertical:
    identity: str | None
    points: list[XssPoint]
    family: Family = field(default="xss", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> XssPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_xss_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("xss", ep, point.param, version=key_version)
            out.append(Lead("xss", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_xss_one(deps, lead.endpoint, point, identity=self.identity, feedback=feedback,
                             max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_xss_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _SstiVertical:
    identity: str | None
    points: list[SstiPoint]
    family: Family = field(default="ssti", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> SstiPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_ssti_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("ssti", ep, point.param, version=key_version)
            out.append(Lead("ssti", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_ssti_one(deps, lead.endpoint, point, identity=self.identity,
                             feedback=feedback, max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_ssti_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _OpenRedirectVertical:
    identity: str | None
    points: list[OpenRedirectPoint]
    family: Family = field(default="open_redirect", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> OpenRedirectPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_open_redirect_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("open_redirect", ep, point.param, version=key_version)
            out.append(Lead("open_redirect", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_open_redirect_one(deps, lead.endpoint, point, identity=self.identity,
                                      feedback=feedback, max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_open_redirect_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _SqliVertical:
    identity: str | None
    points: list[SqliPoint]          # second-order points are filtered out when the flag is off
    enable_timing: bool
    enable_second_order: bool
    family: Family = field(default="sqli", init=False)
    mutating: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        # Mutating iff a second-order point (its setter WRITES server state) is actually live.
        self.mutating = any(p.setter is not None for p in self.points)

    def _point(self, ep: Endpoint) -> SqliPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_sqli_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            targets: tuple[str, ...] = (ep.url,)
            if point.setter is not None and self.enable_second_order:
                targets = (ep.url, str(_sqli_setter_state(ep, point.setter)["url"]))
            key = lead_key("sqli", ep, point.param, version=key_version)
            out.append(Lead("sqli", ep, key, targets))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_sqli_one(
            deps, lead.endpoint, point, identity=self.identity,
            enable_timing=self.enable_timing, enable_second_order=self.enable_second_order,
            feedback=feedback, max_steps=max_steps,
        )

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_sqli_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            enable_timing=self.enable_timing, enable_second_order=self.enable_second_order,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _CsrfVertical:
    identity: str | None
    points: list[CsrfPoint]
    family: Family = field(default="csrf", init=False)
    mutating: bool = field(default=True, init=False)

    def _point(self, ep: Endpoint) -> CsrfPoint | None:
        # Last-wins, exactly like run_hunt_csrf's ``{p.endpoint: p}``.
        return {p.endpoint: p for p in self.points}.get(ep.path)

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_csrf_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("csrf", ep, _endpoint_param(ep), version=key_version)
            out.append(Lead("csrf", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_csrf_one(deps, lead.endpoint, point, identity=self.identity, feedback=feedback,
                             max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_csrf_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _CorsVertical:
    identity: str | None
    points: list[CorsPoint]
    family: Family = field(default="cors", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> CorsPoint | None:
        # Last-wins, exactly like run_hunt_cors's ``{p.endpoint: p}``.
        return {p.endpoint: p for p in self.points}.get(ep.path)

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_cors_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("cors", ep, "", version=key_version)
            out.append(Lead("cors", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_cors_one(deps, lead.endpoint, point, identity=self.identity,
                             feedback=feedback, max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_cors_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _PathTraversalVertical:
    identity: str | None
    points: list[PathTraversalPoint]
    family: Family = field(default="path_traversal", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> PathTraversalPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_path_traversal_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("path_traversal", ep, point.param, version=key_version)
            out.append(Lead("path_traversal", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_path_traversal_one(deps, lead.endpoint, point, identity=self.identity,
                                       feedback=feedback, max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_path_traversal_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _NosqliVertical:
    identity: str | None
    points: list[NosqliPoint]
    family: Family = field(default="nosqli", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> NosqliPoint | None:
        # Last-wins, exactly like the run_hunt_* lookup ``{(p.endpoint, p.param): p}``.
        return {(p.endpoint, p.param): p for p in self.points}.get(
            (ep.path, _endpoint_param(ep))
        )

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_nosqli_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("nosqli", ep, point.param, version=key_version)
            out.append(Lead("nosqli", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return hunt_nosqli_one(deps, lead.endpoint, point, identity=self.identity,
                               feedback=feedback, max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_nosqli_one(
            deps, finding, lead.endpoint, point, identity=self.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


@dataclass
class _JwtVertical:
    identity: str | None
    points: list[JwtPoint]
    family: Family = field(default="jwt", init=False)
    mutating: bool = field(default=False, init=False)

    def _point(self, ep: Endpoint) -> JwtPoint | None:
        # Last-wins, exactly like run_hunt_jwt's ``{p.endpoint: p}``.
        return {p.endpoint: p for p in self.points}.get(ep.path)

    def seed(self, memory: Memory, scope: Scope) -> int:
        return _seed_jwt_endpoints(memory, scope, self.points)

    def leads(self, memory: Memory, *, key_version: LeadKeyVersion = 1) -> list[Lead]:
        out: list[Lead] = []
        for ep in sorted(memory.endpoints(), key=lambda e: e.id):
            point = self._point(ep)
            if point is None:
                continue
            key = lead_key("jwt", ep, "", version=key_version)
            out.append(Lead("jwt", ep, key, (ep.url,)))
        return out

    def hunt(self, deps: RuntimeDeps, lead: Lead, feedback: Sequence[str], *,
             max_steps: int | None = None) -> HuntOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        # jwt manipulates the token of the POINT's own identity (not a family-level identity).
        return hunt_jwt_one(deps, lead.endpoint, point, identity=point.identity,
                            feedback=feedback, max_steps=max_steps)

    def validate(
        self, deps: RuntimeDeps, lead: Lead, finding: Finding, *, persist_unprobed: bool,
        max_steps: int | None = None,
    ) -> ValidateOutcome:
        point = self._point(lead.endpoint)
        assert point is not None
        return validate_jwt_one(
            deps, finding, lead.endpoint, point, identity=point.identity,
            persist_unprobed=persist_unprobed, max_steps=max_steps,
        )


def build_verticals(
    accounts: Mapping[str, object] | None, *, enable_mutation: bool,
    enable_timing: bool, enable_second_order: bool,
    families: Collection[Family] | None = None,
) -> list[Vertical]:
    """Build the configured verticals from ``accounts.json`` (PLAN §S1.3).

    Mirrors the current CLI gating EXACTLY: csrf is absent unless ``enable_mutation``; a sqli
    point carrying a ``setter`` (second-order, writes server state) is dropped unless
    ``enable_second_order`` (and the sqli vertical is omitted when no live point remains).
    ``families`` optionally restricts which families are built; order
    is canonical (idor, cmdi, xss, sqli, ssti, open_redirect, cors, path_traversal, nosqli,
    jwt, csrf).
    """
    acc: dict[str, object] | None = dict(accounts) if isinstance(accounts, Mapping) else None
    selected = set(families) if families is not None else None

    def want(fam: Family) -> bool:
        return selected is None or fam in selected

    verticals: list[Vertical] = []
    if want("idor"):
        idor = _idor_inputs(acc)
        if idor is not None:
            attacker, victim, id_map = idor
            verticals.append(_IdorVertical(attacker, victim, id_map))
    if want("cmdi"):
        cmdi = _cmdi_config(acc)
        if cmdi is not None:
            cmdi_identity, cmdi_points = cmdi
            verticals.append(_CmdiVertical(cmdi_identity, cmdi_points))
    if want("xss"):
        xss = _xss_config(acc)
        if xss is not None:
            xss_identity, xss_points = xss
            verticals.append(_XssVertical(xss_identity, xss_points))
    if want("sqli"):
        sqli = _sqli_config(acc)
        if sqli is not None:
            sqli_identity, sqli_points = sqli
            # Second-order points WRITE server state: drop them unless explicitly enabled
            # (matches run_hunt_sqli, which skips — never freezes — such points).
            live_points = [p for p in sqli_points if p.setter is None or enable_second_order]
            if live_points:  # no live point => nothing to hunt; don't emit an empty vertical
                verticals.append(
                    _SqliVertical(sqli_identity, live_points, enable_timing, enable_second_order)
                )
    if want("ssti"):
        ssti = _ssti_config(acc)
        if ssti is not None:
            ssti_identity, ssti_points = ssti
            verticals.append(_SstiVertical(ssti_identity, ssti_points))
    if want("open_redirect"):
        open_redirect = _open_redirect_config(acc)
        if open_redirect is not None:
            open_redirect_identity, open_redirect_points = open_redirect
            verticals.append(
                _OpenRedirectVertical(open_redirect_identity, open_redirect_points)
            )
    if want("cors"):
        cors = _cors_config(acc)
        if cors is not None:
            cors_identity, cors_points = cors
            verticals.append(_CorsVertical(cors_identity, cors_points))
    if want("path_traversal"):
        path_traversal = _path_traversal_config(acc)
        if path_traversal is not None:
            path_traversal_identity, path_traversal_points = path_traversal
            verticals.append(
                _PathTraversalVertical(path_traversal_identity, path_traversal_points)
            )
    if want("nosqli"):
        nosqli = _nosqli_config(acc)
        if nosqli is not None:
            nosqli_identity, nosqli_points = nosqli
            verticals.append(_NosqliVertical(nosqli_identity, nosqli_points))
    if want("jwt"):
        jwt = _jwt_config(acc)
        if jwt is not None:
            jwt_identity, jwt_points = jwt
            verticals.append(_JwtVertical(jwt_identity, jwt_points))
    if want("csrf") and enable_mutation:
        csrf = _csrf_config(acc)
        if csrf is not None:
            csrf_identity, csrf_points = csrf
            verticals.append(_CsrfVertical(csrf_identity, csrf_points))
    return verticals
