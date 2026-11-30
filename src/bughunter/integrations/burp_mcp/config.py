"""Burp MCP client config: dedicated YAML file, explicit opt-in (PLAN §S3.2). No network I/O.

Validated entirely at LOAD time, before any transport exists; any error is a
:class:`BurpConfigError` (exit 2). Unknown keys are refused at EVERY level — there is no
``headers`` / ``token`` / ``env`` field, so a secret cannot be written in this file. Error
messages name the offending KEY and the rule, never the value (the value could be a secret
typed in the wrong place).

Path resolution: ``--burp-config <file>`` > ``$BUGHUNTER_BURP_CONFIG`` > NO implicit
default (hyp. 92).
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, cast
from urllib.parse import urlsplit

import yaml

from .allowlist import ENABLED_OPS, READ_OPS, ReadOp, deny_match, read_shape_ok
from .errors import BurpConfigError

__all__ = [
    "BURP_CONFIG_ENV",
    "BURP_CONFIG_KIND",
    "BURP_CONFIG_VERSION",
    "BurpLimits",
    "BurpMcpConfig",
    "LIMIT_RANGES",
    "PAGING_ARG_NAMES",
    "ItemFields",
    "Paging",
    "check_loopback_url",
    "key_hint",
    "load_burp_config",
    "parse_burp_config",
    "resolve_burp_config_path",
]

BURP_CONFIG_ENV = "BUGHUNTER_BURP_CONFIG"
BURP_CONFIG_KIND = "burp_mcp"
BURP_CONFIG_VERSION = 1
Transport = Literal["http", "stdio"]

_MAX_CONFIG_BYTES = 64 * 1024
_MAX_ARGV = 64
_MAX_ARG_CHARS = 4096
_TOOL_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
# FROZEN: the only names a paging argument may have (never a free argument name).
PAGING_ARG_NAMES: frozenset[str] = frozenset(
    {"count", "offset", "limit", "page_size", "page", "start", "cursor"})
_HINT = re.compile(r"[a-z_]{1,24}")
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
_URL_PATH = re.compile(r"(?:/[A-Za-z0-9._~!$&'()*+,;=:@/-]{0,255})?")
_URL_CHARS = re.compile(r"[\x21-\x7e]+")  # visible ASCII: no space, control, non-ASCII

_TOP_KEYS = frozenset(
    {"kind", "version", "transport", "http", "stdio", "tools", "paging", "item_fields",
     "limits"}
)


@dataclass(frozen=True)
class BurpLimits:
    """Bounds of one client (§S3.2); every value range-checked at load."""

    page_size: int = 50
    max_pages: int = 100
    max_items: int = 5000
    max_response_bytes: int = 8 * 1024 * 1024
    max_item_bytes: int = 1024 * 1024
    connect_timeout_s: int = 5
    call_timeout_s: int = 60


LIMIT_RANGES: Mapping[str, tuple[int, int]] = MappingProxyType({
    "page_size": (1, 200),
    "max_pages": (1, 1000),
    "max_items": (1, 50_000),
    "max_response_bytes": (64 * 1024, 64 * 1024 * 1024),
    "max_item_bytes": (4 * 1024, 8 * 1024 * 1024),
    "connect_timeout_s": (1, 60),
    "call_timeout_s": (5, 600),  # Burp may wait for a human approval (§S3.0 B7)
})


@dataclass(frozen=True)
class Paging:
    """Names of the pagination arguments of the read tool (À CONFIRMER, v1.17.1)."""

    count_arg: str = "count"
    offset_arg: str = "offset"


@dataclass(frozen=True)
class ItemFields:
    """Keys of one history item (À CONFIRMER, pinned in v1.17.1, Q8). ``method`` is unset by
    default: the method then comes from the request line (§S3.6)."""

    url: str = "url"
    request: str = "request"
    response: str = "response"
    method: str | None = None


@dataclass(frozen=True)
class BurpMcpConfig:
    """A validated Burp MCP config. ``tools`` holds the EXPLICIT entries only (an enabled op
    absent from it falls back to ``DEFAULT_TOOL_NAMES`` at resolution)."""

    source: Path
    transport: Transport
    http_url: str | None = None
    stdio_argv: tuple[str, ...] | None = None
    tools: Mapping[ReadOp, str] = field(default_factory=lambda: MappingProxyType({}))
    paging: Paging = field(default_factory=Paging)
    item_fields: ItemFields = field(default_factory=ItemFields)
    limits: BurpLimits = field(default_factory=BurpLimits)


# --------------------------------------------------------------------------- path


def resolve_burp_config_path(
    flag: str | None, environ: Mapping[str, str] | None = None
) -> Path:
    """``--burp-config`` > ``$BUGHUNTER_BURP_CONFIG`` > error (no implicit default).

    An EMPTY flag value is refused (fail closed, never read as "absent")."""
    if flag is not None:
        if not flag.strip():
            raise BurpConfigError("--burp-config is empty")
        return Path(flag)
    env = os.environ if environ is None else environ
    value = env.get(BURP_CONFIG_ENV, "")
    if value.strip():
        return Path(value)
    raise BurpConfigError(
        f"no Burp MCP config: pass --burp-config <file> or set {BURP_CONFIG_ENV} "
        "(example: configs/burp_mcp.example.yaml)"
    )


# --------------------------------------------------------------------------- YAML


class _UniqueKeyLoader(yaml.SafeLoader):
    """``SafeLoader`` refusing duplicate mapping keys (same rule as the routing files)."""


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
    loader.flatten_mapping(node)
    seen: list[Any] = []
    for key_node, _value_node in node.value:
        key = loader.construct_object(key_node)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key_hint(key)}", key_node.start_mark
            )
        seen.append(key)
    return loader.construct_mapping(node)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _read_yaml(path: Path) -> dict[Any, Any]:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise BurpConfigError(
            f"cannot read Burp MCP config {path} ({type(exc).__name__})"
        ) from None
    if len(raw) > _MAX_CONFIG_BYTES:
        raise BurpConfigError(f"Burp MCP config {path} is larger than {_MAX_CONFIG_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
        data = yaml.load(text, Loader=_UniqueKeyLoader)  # SafeLoader subclass
    except UnicodeDecodeError:
        raise BurpConfigError(f"Burp MCP config {path} is not UTF-8") from None
    except yaml.constructor.ConstructorError as exc:
        # Only "duplicate key" is ours; other constructor errors stay generic.
        what = exc.problem if exc.problem and exc.problem.startswith("duplicate key") else (
            "unsupported YAML construct")
        raise BurpConfigError(f"Burp MCP config {path}: {what}") from None
    except (yaml.YAMLError, RecursionError) as exc:
        raise BurpConfigError(
            f"Burp MCP config {path} is not valid YAML ({type(exc).__name__})"
        ) from None
    if not isinstance(data, dict):
        raise BurpConfigError(f"Burp MCP config {path} must be a YAML mapping")
    return data


def _keys_ok(data: Mapping[Any, Any], allowed: frozenset[str], where: str) -> None:
    bad = [k for k in data if not isinstance(k, str) or k not in allowed]
    if bad:
        raise BurpConfigError(
            f"{where}: {len(bad)} unknown key(s), first: {key_hint(bad[0])} "
            f"(allowed: {', '.join(sorted(allowed))})")


def _section(data: Mapping[Any, Any], key: str) -> dict[Any, Any] | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, dict):
        raise BurpConfigError(f"'{key}' must be a mapping")
    return value


def _strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def key_hint(key: Any) -> str:
    """A key shown in an error ONLY when it is a short lower-case word (``headers``,
    ``token``); anything else — digits, case, symbols, length > 24 — is ``<hidden>``: a
    mistyped key may be a pasted secret, and the raw key is never echoed."""
    return repr(key) if isinstance(key, str) and _HINT.fullmatch(key) else "<hidden>"


# --------------------------------------------------------------------------- rules


def check_loopback_url(url: str) -> str:
    """Return ``url`` unchanged iff it is an http(s) URL on a LITERAL loopback address.

    Host = an IPv4 literal of ``127.0.0.0/8`` or the IPv6 literal ``[::1]``: ``localhost`` and
    every DNS name are refused (no resolution ever happens); no userinfo, query, fragment,
    backslash, space, control or non-ASCII character. Raises :class:`BurpConfigError`."""
    if not isinstance(url, str) or not url:
        raise BurpConfigError("http.url must be a non-empty string")
    if _URL_CHARS.fullmatch(url) is None or "\\" in url:
        raise BurpConfigError(
            "http.url: only visible ASCII characters (no space, control or backslash)"
        )
    if "?" in url or "#" in url:
        raise BurpConfigError("http.url: no query or fragment allowed")
    try:
        parts = urlsplit(url)
        port = parts.port  # ValueError on a bad port
    except ValueError:
        raise BurpConfigError("http.url: not a valid URL") from None
    if parts.scheme not in ("http", "https"):
        raise BurpConfigError("http.url: scheme must be http or https")
    if "@" in parts.netloc:
        raise BurpConfigError("http.url: no userinfo allowed")
    if port is not None and port == 0:
        raise BurpConfigError("http.url: port 0 is not valid")
    host = parts.hostname or ""
    bracketed = parts.netloc.startswith("[")
    try:
        if bracketed:
            if "%" in host:
                raise ValueError("zone id")
            ok = ipaddress.IPv6Address(host) == ipaddress.IPv6Address("::1")
        else:
            ok = ipaddress.IPv4Address(host) in ipaddress.IPv4Network("127.0.0.0/8")
    except ValueError:
        ok = False
    if not ok:
        raise BurpConfigError(
            "http.url: host must be a LITERAL loopback address (127.0.0.0/8 or [::1]); "
            "'localhost' and DNS names are refused"
        )
    if _URL_PATH.fullmatch(parts.path) is None:
        raise BurpConfigError("http.url: invalid path")
    return url


def _check_argv(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise BurpConfigError("stdio.argv must be a non-empty list of strings")
    if len(value) > _MAX_ARGV:
        raise BurpConfigError(f"stdio.argv: at most {_MAX_ARGV} entries")
    for i, arg in enumerate(value):
        if not isinstance(arg, str):
            raise BurpConfigError(f"stdio.argv[{i}] must be a string")
        if "\x00" in arg:
            raise BurpConfigError(f"stdio.argv[{i}] contains a NUL byte")
        if len(arg) > _MAX_ARG_CHARS:
            raise BurpConfigError(f"stdio.argv[{i}] is longer than {_MAX_ARG_CHARS} characters")
    if not value[0].strip():
        raise BurpConfigError("stdio.argv[0] (the program) must not be empty")
    return tuple(value)


def _check_tools(section: Mapping[Any, Any]) -> Mapping[ReadOp, str]:
    tools: dict[ReadOp, str] = {}
    owner: dict[str, str] = {}
    for key, name in section.items():
        if not isinstance(key, str) or key not in READ_OPS:
            raise BurpConfigError(
                f"tools: unknown operation {key_hint(key)} "
                f"(read operations: {', '.join(READ_OPS)})"
            )
        if key not in ENABLED_OPS:
            raise BurpConfigError(
                f"tools: operation {key!r} is not enabled in this version "
                f"(enabled: {', '.join(sorted(ENABLED_OPS))})"
            )
        if not isinstance(name, str) or _TOOL_NAME.fullmatch(name) is None:
            raise BurpConfigError(f"tools.{key}: tool name must match ^[a-z][a-z0-9_]{{0,63}}$")
        if deny_match(name):
            raise BurpConfigError(
                f"tools.{key}: the name matches an active/mutating Burp tool (denylist); "
                "only read tools can be mapped"
            )
        if not read_shape_ok(key, name):
            raise BurpConfigError(
                f"tools.{key}: the name is not of the read-only shape of this operation "
                "(e.g. get_<...>history<...>)"
            )
        if name in owner:
            raise BurpConfigError(f"tools: {owner[name]!r} and {key!r} map to the same tool")
        owner[name] = key
        tools[key] = name
    return MappingProxyType(tools)


def _check_names(section: Mapping[Any, Any], pattern: re.Pattern[str], where: str,
                 *, nullable: frozenset[str] = frozenset()) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for key, value in section.items():
        if value is None and key in nullable:
            out[key] = None
            continue
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            raise BurpConfigError(f"{where}.{key}: must match ^{pattern.pattern}$")
        out[key] = value
    return out


def _check_limits(section: Mapping[Any, Any]) -> BurpLimits:
    values: dict[str, int] = {}
    for key, value in section.items():
        lo, hi = LIMIT_RANGES[key]
        if not _strict_int(value) or not lo <= value <= hi:
            raise BurpConfigError(f"limits.{key}: integer in {lo}..{hi} expected")
        values[key] = value
    return BurpLimits(**values)


def parse_burp_config(data: Mapping[Any, Any], source: Path) -> BurpMcpConfig:
    """Validate an already-decoded config mapping (see :func:`load_burp_config`)."""
    if data.get("kind") != BURP_CONFIG_KIND:
        raise BurpConfigError(f"{source}: 'kind' must be {BURP_CONFIG_KIND!r}")
    version = data.get("version")
    if not _strict_int(version) or version != BURP_CONFIG_VERSION:
        raise BurpConfigError(f"{source}: 'version' must be the integer {BURP_CONFIG_VERSION}")
    _keys_ok(data, _TOP_KEYS, str(source))
    transport = data.get("transport")
    if transport not in ("http", "stdio"):
        raise BurpConfigError(
            f"{source}: 'transport' must be 'http' or 'stdio' (legacy SSE is not supported)"
        )

    http_url: str | None = None
    http = _section(data, "http")
    if http is not None:
        _keys_ok(http, frozenset({"url"}), "http")
        if "url" not in http:
            raise BurpConfigError("http: 'url' is required")
        http_url = check_loopback_url(http["url"])
    argv: tuple[str, ...] | None = None
    stdio = _section(data, "stdio")
    if stdio is not None:
        _keys_ok(stdio, frozenset({"argv"}), "stdio")
        if "argv" not in stdio:
            raise BurpConfigError("stdio: 'argv' is required")
        argv = _check_argv(stdio["argv"])
    if transport == "http" and http_url is None:
        raise BurpConfigError(f"{source}: transport 'http' requires an 'http' section")
    if transport == "stdio" and argv is None:
        raise BurpConfigError(f"{source}: transport 'stdio' requires a 'stdio' section")

    tools_section = _section(data, "tools")
    tools = _check_tools(tools_section) if tools_section is not None else MappingProxyType({})

    paging_section = _section(data, "paging") or {}
    _keys_ok(paging_section, frozenset({"count_arg", "offset_arg"}), "paging")
    for key, value in paging_section.items():
        if not isinstance(value, str) or value not in PAGING_ARG_NAMES:
            raise BurpConfigError(
                f"paging.{key}: must be one of {', '.join(sorted(PAGING_ARG_NAMES))}")
    paging = Paging(**cast(dict[str, str], dict(paging_section)))
    if paging.count_arg == paging.offset_arg:
        raise BurpConfigError("paging: count_arg and offset_arg must differ")

    fields_section = _section(data, "item_fields") or {}
    _keys_ok(fields_section, frozenset({"url", "request", "response", "method"}), "item_fields")
    names = _check_names(fields_section, _FIELD_NAME, "item_fields",
                         nullable=frozenset({"method"}))
    defaults = ItemFields()
    item_fields = ItemFields(
        url=names.get("url") or defaults.url,
        request=names.get("request") or defaults.request,
        response=names.get("response") or defaults.response,
        method=names.get("method"),
    )
    used = [v for v in (item_fields.url, item_fields.request, item_fields.response,
                        item_fields.method) if v is not None]
    if len(set(used)) != len(used):
        raise BurpConfigError("item_fields: two fields name the same item key")

    limits_section = _section(data, "limits") or {}
    _keys_ok(limits_section, frozenset(LIMIT_RANGES), "limits")
    limits = _check_limits(limits_section)

    return BurpMcpConfig(
        source=source, transport=cast(Transport, transport), http_url=http_url,
        stdio_argv=argv, tools=tools, paging=paging, item_fields=item_fields, limits=limits,
    )


def load_burp_config(path: str | os.PathLike[str]) -> BurpMcpConfig:
    """Read and validate a Burp MCP config file. Raises :class:`BurpConfigError`."""
    source = Path(path)
    return parse_burp_config(_read_yaml(source), source)
