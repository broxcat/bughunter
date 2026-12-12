"""OpenAPI 3 / Swagger 2 specs -> operations and parameter NAMES (PLAN §S10-PD.4).

Pure and deterministic: bytes in, a :class:`SpecResult` out — no I/O, no scope guard, no
network, no model. The caller fetches the candidate document through its own guarded client;
this module never contacts nor builds a URL on another host: a spec that names a different
host (v2 ``host``, v3 ``servers[].url``) only loses its base path, and every operation stays
on the origin the document was fetched from.

Safety of the loader (:func:`load_spec_document`): a size cap before any parse, a cheap markup
sniff (a SPA catch-all ``index.html`` or a swagger-ui page is never a spec), JSON first, then
YAML only after an event pre-scan that refuses every alias, anchor, explicit tag and directive
(no alias => no expansion bomb, no custom constructor) and bounds the event count and the
nesting. ``$ref`` are followed only inside the document (a fixed set of local pointers), with
a bounded cumulative depth and a cycle stop; anything else is ignored. Values (``example``,
``default``, ``enum``…) are never read: only parameter and property NAMES leave this module.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlsplit

import yaml
from yaml.events import (
    AliasEvent,
    CollectionEndEvent,
    CollectionStartEvent,
    DocumentStartEvent,
    NodeEvent,
    ScalarEvent,
)

from .params import MAX_PARAMS_PER_ENDPOINT, ParamItem, merge_params, valid_param_name

SPEC_CANDIDATE_PATHS: Final = ("/openapi.json", "/swagger.json", "/openapi.yaml",
                               "/swagger.yaml", "/api-docs", "/v2/api-docs", "/v3/api-docs")
MAX_SPEC_ORIGINS: Final = 5
MAX_SPEC_BYTES: Final = 1_048_576  # 1 MiB: larger bodies are refused unparsed
MAX_YAML_EVENTS: Final = 400_000
MAX_SPEC_NESTING: Final = 64
MAX_SPEC_OPERATIONS: Final = 500
MAX_REF_DEPTH: Final = 3
SPEC_METHODS: Final = ("get", "put", "post", "delete", "options", "head", "patch")
SPEC_REJECT_REASONS: Final = ("too-large", "undecodable", "markup", "unparseable",
                              "unsafe-yaml", "too-complex", "not-a-mapping", "not-openapi")

_SOURCE: Final = "openapi"
_MAX_PATH_KEY: Final = 1024
# Local pointers only (fullmatch); the last token is JSON-pointer escaped (~1 -> /, ~0 -> ~).
_LOCAL_REF_RE: Final = re.compile(
    r"#/(definitions|parameters|components/(?:schemas|parameters|requestBodies))/([^/]+)"
)
_PATH_KEY_BAD_RE: Final = re.compile(r"[?#\s\x00-\x1f\x7f]")
_BASE_SEGMENT_BAD_RE: Final = re.compile(r"[?#{}\s\x00-\x1f\x7f]")
_TEMPLATE_SEGMENT_RE: Final = re.compile(r"(?:[^{}]|\{[^{}]+\})+")  # fullmatch: balanced
_PLACEHOLDER_RE: Final = re.compile(r"(\{[^{}]+\})")
_JSON_MEDIA: Final = "application/json"
_FORM_MEDIA: Final = ("application/x-www-form-urlencoded", "multipart/form-data")


@dataclass(frozen=True)
class SpecOperation:
    method: str                          # UPPER case
    path: str                            # base_path + the `paths` key, braces VERBATIM
    templated: bool                      # "{" in path
    params: tuple[ParamItem, ...]        # merge_params output; source "openapi" for all


@dataclass(frozen=True)
class SpecResult:
    ok: bool
    reason: str                          # "" iff ok, else one of SPEC_REJECT_REASONS
    version: str                         # "2" | "3" iff ok, else ""
    base_path: str                       # "" or "/seg[/seg…]" without a trailing "/"
    operations: tuple[SpecOperation, ...]  # sorted (path, method), capped AFTER the sort
    truncated: bool                      # more than MAX_SPEC_OPERATIONS operations


def _rejected(reason: str) -> SpecResult:
    return SpecResult(ok=False, reason=reason, version="", base_path="", operations=(),
                      truncated=False)


# --- loading -----------------------------------------------------------------------------------


def _yaml_refusal(text: str) -> str:
    """The pre-scan over the PARSE EVENTS (no constructor runs): ``""`` when the document may
    be loaded, else the reject reason. Stops at the first offending event."""
    events = 0
    depth = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            events += 1
            if events > MAX_YAML_EVENTS:
                return "too-complex"
            if isinstance(event, AliasEvent):
                return "unsafe-yaml"
            if isinstance(event, NodeEvent) and event.anchor is not None:
                return "unsafe-yaml"
            if isinstance(event, (ScalarEvent, CollectionStartEvent)) and event.tag is not None:
                return "unsafe-yaml"
            if isinstance(event, DocumentStartEvent) and (
                event.version is not None or event.tags is not None
            ):
                return "unsafe-yaml"
            if isinstance(event, CollectionStartEvent):
                depth += 1
                if depth > MAX_SPEC_NESTING:
                    return "too-complex"
            elif isinstance(event, CollectionEndEvent):
                depth -= 1
    except yaml.YAMLError:
        return "unparseable"
    except RecursionError:
        return "too-complex"
    return ""


def _load_yaml(text: str) -> tuple[object, str]:
    refusal = _yaml_refusal(text)
    if refusal:
        return None, refusal
    try:
        return yaml.load(text, Loader=yaml.SafeLoader), ""  # noqa: S506 - SafeLoader
    except RecursionError:
        return None, "too-complex"
    except (yaml.YAMLError, ValueError, OverflowError):
        # SafeLoader's own constructors raise ValueError on e.g. an impossible date
        # (2024-13-45) or an int past the str-digits limit: still "unparseable".
        return None, "unparseable"


def load_spec_document(body: bytes) -> tuple[dict[Any, Any] | None, str]:
    """``(doc, "")`` or ``(None, reason)``. Order: size cap (nothing parsed), UTF-8 (BOM
    allowed), markup sniff, JSON, else YAML behind the event pre-scan; the root must be a
    mapping."""
    if len(body) > MAX_SPEC_BYTES:
        return None, "too-large"
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, "undecodable"
    if text.lstrip().startswith("<"):
        return None, "markup"
    doc: object
    try:
        doc = json.loads(text)
    except RecursionError:
        return None, "too-complex"
    except ValueError:
        doc, reason = _load_yaml(text)
        if reason:
            return None, reason
    if not isinstance(doc, dict):
        return None, "not-a-mapping"
    return doc, ""


# --- version / base path -----------------------------------------------------------------------


def _scalar(value: object) -> bool:
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def _version(doc: dict[Any, Any]) -> str:
    value = doc.get("openapi")
    if _scalar(value) and str(value).startswith("3."):
        return "3"
    value = doc.get("swagger")
    if _scalar(value) and str(value).startswith("2"):
        return "2"
    return ""


def _hostname(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _same_host(host: str | None, origin_host: str | None) -> bool:
    return bool(host) and bool(origin_host) and host == origin_host


def _normalize_base(path: str) -> str:
    """``/seg[/seg…]`` without a trailing ``/``; any empty segment or one holding ``?#{}``,
    whitespace or a control character => ``""``."""
    path = path.rstrip("/")
    if not path.startswith("/"):
        return ""
    for segment in path[1:].split("/"):
        if not segment or _BASE_SEGMENT_BAD_RE.search(segment):
            return ""
    return path


def _base_v2(doc: dict[Any, Any], origin_host: str | None) -> str:
    base = doc.get("basePath")
    if not isinstance(base, str) or not base.startswith("/"):
        return ""
    host = doc.get("host")
    if isinstance(host, str) and not _same_host(_hostname("//" + host), origin_host):
        return ""  # the spec describes another host: never borrow its base path
    return _normalize_base(base)


def _base_v3(doc: dict[Any, Any], origin_host: str | None) -> str:
    servers = doc.get("servers")
    if not isinstance(servers, list) or not servers or not isinstance(servers[0], dict):
        return ""
    url = servers[0].get("url")
    if not isinstance(url, str) or "{" in url:
        return ""
    try:
        split = urlsplit(url)
    except ValueError:
        return ""
    if split.scheme or split.netloc:  # absolute (or //host): same hostname only
        if not _same_host(split.hostname, origin_host):
            return ""
    elif not url.startswith("/"):
        return ""
    return _normalize_base(split.path)


# --- local $ref resolution and property names --------------------------------------------------

_Resolved = tuple[dict[Any, Any], int, frozenset[str]]


class _Resolver:
    """Local ``$ref`` + ``allOf`` walker over ONE document, memoised so that a spec whose
    operations all point at the same (large) schema costs that schema once."""

    def __init__(self, doc: dict[Any, Any]) -> None:
        self._doc = doc
        self._own: dict[int, tuple[str, ...]] = {}
        self._schemas: dict[tuple[int, int, frozenset[str]], tuple[str, ...]] = {}

    def _lookup(self, ref: str) -> object:
        match = _LOCAL_REF_RE.fullmatch(ref)
        if match is None:
            return None  # remote / unsupported pointer: ignored, never fetched
        node: object = self._doc
        for part in match.group(1).split("/"):
            node = node.get(part) if isinstance(node, dict) else None
        name = match.group(2).replace("~1", "/").replace("~0", "~")
        return node.get(name) if isinstance(node, dict) else None

    def deref(self, node: object, depth: int, seen: frozenset[str]) -> _Resolved | None:
        """Follow a ``$ref`` chain; each hop costs 1 of :data:`MAX_REF_DEPTH` (cumulative with
        ``allOf``). A cycle, a non-local pointer or a non-mapping target => None."""
        while isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str) or ref in seen or depth + 1 > MAX_REF_DEPTH:
                return None
            node = self._lookup(ref)
            depth += 1
            seen = seen | {ref}
        if not isinstance(node, dict):
            return None
        return node, depth, seen

    def _own_names(self, node: dict[Any, Any]) -> tuple[str, ...]:
        """The valid ``str`` keys of ``node["properties"]``, sorted, at most
        :data:`MAX_PARAMS_PER_ENDPOINT` (a larger set can never survive the merge cap: its
        items all share one location)."""
        key = id(node)
        if key not in self._own:
            props = node.get("properties")
            names = {k for k in props if valid_param_name(k)} if isinstance(props, dict) else set()
            self._own[key] = tuple(sorted(names)[:MAX_PARAMS_PER_ENDPOINT])
        return self._own[key]

    def schema_names(self, schema: object, depth: int, seen: frozenset[str]) -> tuple[str, ...]:
        """Property names of the resolved schema ∪ those of its ``allOf`` members (one level:
        no nested ``allOf``, no ``oneOf``/``anyOf``)."""
        resolved = self.deref(schema, depth, seen)
        if resolved is None:
            return ()
        node, depth, seen = resolved
        key = (id(node), depth, seen)
        if key in self._schemas:
            return self._schemas[key]
        names = set(self._own_names(node))
        members = node.get("allOf")
        if isinstance(members, list) and depth + 1 <= MAX_REF_DEPTH:
            visited = {id(node)}
            for member in members:
                hit = self.deref(member, depth + 1, seen)
                if hit is None or id(hit[0]) in visited:
                    continue
                visited.add(id(hit[0]))
                names.update(self._own_names(hit[0]))
        result = tuple(sorted(names)[:MAX_PARAMS_PER_ENDPOINT])
        self._schemas[key] = result
        return result


# --- operations --------------------------------------------------------------------------------


def _item(name: object, where: str) -> dict[str, object]:
    return {"name": name, "in": where, "source": _SOURCE}


def _parameters(resolver: _Resolver, raw: object, version: str) -> list[dict[str, object]]:
    """``parameters`` (path- or operation-level) -> raw items; v2 ``body`` expands to the
    schema's property names. ``header`` / ``cookie`` / anything else is ignored."""
    if not isinstance(raw, list):
        return []
    simple = {"query": "query", "path": "path"}
    if version == "2":
        simple["formData"] = "form"
    items: list[dict[str, object]] = []
    for entry in raw:
        resolved = resolver.deref(entry, 0, frozenset())
        if resolved is None:
            continue
        param, depth, seen = resolved
        where = param.get("in")
        if not isinstance(where, str):
            continue
        if where in simple:
            items.append(_item(param.get("name"), simple[where]))
        elif version == "2" and where == "body":
            items += [_item(n, "body")
                      for n in resolver.schema_names(param.get("schema"), depth, seen)]
    return items


def _media_location(media: str) -> str | None:
    kind = media.split(";", 1)[0].strip().lower()
    if kind == _JSON_MEDIA or kind.endswith("+json"):
        return "body"
    if kind in _FORM_MEDIA:
        return "form"
    return None


def _request_body(resolver: _Resolver, raw: object) -> list[dict[str, object]]:
    """v3 ``requestBody.content``: JSON media => ``body``, form media => ``form``."""
    resolved = resolver.deref(raw, 0, frozenset())
    if resolved is None:
        return []
    body, depth, seen = resolved
    content = body.get("content")
    if not isinstance(content, dict):
        return []
    items: list[dict[str, object]] = []
    for media, media_object in content.items():
        if not isinstance(media, str) or not isinstance(media_object, dict):
            continue
        where = _media_location(media)
        if where is None:
            continue
        items += [_item(n, where)
                  for n in resolver.schema_names(media_object.get("schema"), depth, seen)]
    return items


def _path_key_ok(key: object) -> bool:
    return (isinstance(key, str) and key.startswith("/") and len(key) <= _MAX_PATH_KEY
            and _PATH_KEY_BAD_RE.search(key) is None)


def _operations(doc: dict[Any, Any], version: str,
                base: str) -> tuple[tuple[SpecOperation, ...], bool]:
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return (), False
    found: list[tuple[str, str, dict[Any, Any], dict[Any, Any]]] = []
    for key, path_item in paths.items():
        if not _path_key_ok(key) or not isinstance(path_item, dict):
            continue
        for method in SPEC_METHODS:
            op = path_item.get(method)
            if isinstance(op, dict):
                found.append((base + key, method.upper(), path_item, op))
    found.sort(key=lambda t: (t[0], t[1]))
    truncated = len(found) > MAX_SPEC_OPERATIONS
    resolver = _Resolver(doc)
    operations: list[SpecOperation] = []
    for path, method, path_item, op in found[:MAX_SPEC_OPERATIONS]:
        items = [*_parameters(resolver, path_item.get("parameters"), version),
                 *_parameters(resolver, op.get("parameters"), version)]
        if version == "3":
            items += _request_body(resolver, op.get("requestBody"))
        operations.append(SpecOperation(method=method, path=path, templated="{" in path,
                                        params=tuple(merge_params(items))))
    return tuple(operations), truncated


def _parse(body: bytes, origin: str) -> SpecResult:
    doc, reason = load_spec_document(body)
    if doc is None:
        return _rejected(reason)
    version = _version(doc)
    if not version:
        return _rejected("not-openapi")
    origin_host = _hostname(origin)
    base = _base_v2(doc, origin_host) if version == "2" else _base_v3(doc, origin_host)
    operations, truncated = _operations(doc, version, base)
    return SpecResult(ok=True, reason="", version=version, base_path=base,
                      operations=operations, truncated=truncated)


def parse_openapi(body: bytes, *, origin: str) -> SpecResult:
    """The spec fetched from ``origin`` (``scheme://netloc``) as sorted operations with their
    parameter NAMES, or a rejection. NEVER raises: anything unforeseen is ``unparseable``."""
    try:
        return _parse(body, origin)
    except RecursionError:
        return _rejected("too-complex")
    except Exception:  # noqa: BLE001 - total function by contract (I334)
        return _rejected("unparseable")


# --- template matching -------------------------------------------------------------------------


def _segment_literals(segment: str) -> list[str] | None:
    """The literals around the ``{…}`` placeholders of one template segment (``k``
    placeholders => ``k + 1`` literals, possibly empty), or None for unbalanced / empty
    braces."""
    if _TEMPLATE_SEGMENT_RE.fullmatch(segment) is None:
        return None
    return _PLACEHOLDER_RE.split(segment)[::2]


def _placeholders_match(literals: list[str], text: str) -> bool:
    """``text`` fullmatches ``re.escape(L0) + "[^/]+" + re.escape(L1) + … + re.escape(Lk)``
    (``text`` is one segment: it holds no ``/``). Decided by the leftmost-literal scan of
    wildcard matching — linear, no backtracking blow-up on a hostile template."""
    first, last = literals[0], literals[-1]
    if not text.startswith(first) or not text.endswith(last):
        return False
    pos, end = len(first), len(text) - len(last)
    for literal in literals[1:-1]:
        found = text.find(literal, pos + 1, end - 1)
        if found < 0:
            return False
        pos = found + len(literal)
    return pos + 1 <= end


def template_matches(template: str, path: str) -> bool:
    """``path`` (no ``{``) has as many ``/`` segments as ``template``; a template segment with
    ``{…}`` placeholders matches as the regex "literals escaped, each ``{x}`` -> ``[^/]+``"
    (fullmatch), any other segment by strict equality. Unbalanced braces => False."""
    if not isinstance(template, str) or not isinstance(path, str) or "{" in path:
        return False
    t_segments = template.split("/")
    p_segments = path.split("/")
    if len(t_segments) != len(p_segments):
        return False
    for t_seg, p_seg in zip(t_segments, p_segments, strict=True):
        if "{" in t_seg or "}" in t_seg:
            literals = _segment_literals(t_seg)
            if literals is None or not _placeholders_match(literals, p_seg):
                return False
        elif t_seg != p_seg:
            return False
    return True
