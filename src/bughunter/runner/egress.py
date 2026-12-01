"""Kernel egress drop-in renderer (S4-7b, PLAN « Incrément S4 » §S4.16.4(b), v1.22.9; I83).

``bughunter runner egress`` RENDERS a systemd drop-in (``IPAddressDeny=`` /
``IPAddressAllow=``) for the runner's unit; the OPERATOR reviews and installs it. This module
writes nothing and runs nothing: it plans and renders text. It is a layer IN ADDITION to the
scope guard, never a replacement — the guard stays the primary defence, untouched.

systemd semantics (``systemd.resource-control(5)``): a packet matching ``IPAddressAllow=`` is
allowed, else one matching ``IPAddressDeny=`` is refused, else allowed — Allow wins over Deny.

* Never allowed, in both modes (Allow wins over Deny): a cloud metadata address
  (:data:`METADATA_ADDRESSES`) from any source, and :data:`NEVER_ALLOW` (link-local,
  multicast, reserved) — except the EXACT address of a link-local DNS resolver; an internal
  asset is admitted only if it lies inside ONE internal range. Otherwise exit 2.
* ``deny-internal`` (default): ``Deny`` = :data:`INTERNAL_RANGES`; ``Allow`` = ``localhost`` +
  the endpoint / DNS-resolver addresses that fall in those ranges + the scope's IP / CIDR /
  URL-with-IP assets that overlap them. A scope NAME is never resolved nor allowed (a name that
  resolves inside is exactly the DNS rebinding to block). The public Internet stays open.
* ``allowlist`` (opt-in): ``Deny`` = ``any``; ``Allow`` = ``localhost`` + every endpoint and
  resolver address + every scope IP / CIDR + the resolved addresses of the scope's EXACT
  hosts; a wildcard asset, an unreadable scope or ``resolv.conf``, or a name that cannot be
  resolved is an :class:`EgressError` (exit 2).

The output carries CIDRs, roles and aliases only: never a target name, a URL, an endpoint host
name or a secret.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from bughunter.security.scope import Scope, ScopeAsset

__all__ = [
    "EMBEDDING_PREFIXES", "INTERNAL_RANGES", "METADATA_ADDRESSES", "NEVER_ALLOW", "RESOLV_CONF",
    "EgressError", "EgressMode", "EgressPlan", "Endpoint",
    "parse_resolv_conf", "plan_egress", "render_dropin",
]

EgressMode = Literal["deny-internal", "allowlist"]
INTERNAL_RANGES: tuple[str, ...] = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "fc00::/7", "fe80::/10", "ff00::/8")
RESOLV_CONF = Path("/etc/resolv.conf")          # read by the CLI, passed as text (test seam)

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network
_INTERNAL: tuple[_Net, ...] = tuple(ipaddress.ip_network(r) for r in INTERNAL_RANGES)
# v1.22.10 (§S4.16.4(b)): Allow wins over Deny — these never reach IPAddressAllow= (only
# exception: the EXACT address of a link-local DNS resolver of resolv.conf, never metadata)
NEVER_ALLOW: tuple[str, ...] = (
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "fe80::/10", "ff00::/8")
METADATA_ADDRESSES: tuple[str, ...] = (
    "169.254.169.254/32", "169.254.170.2/32", "fd00:ec2::254/128", "100.100.100.200/32")
_NEVER: tuple[_Net, ...] = tuple(ipaddress.ip_network(n) for n in NEVER_ALLOW)
_METADATA: tuple[_Net, ...] = tuple(ipaddress.ip_network(n) for n in METADATA_ADDRESSES)
_LINK_LOCAL: tuple[_Net, ...] = (ipaddress.ip_network("169.254.0.0/16"),
                                 ipaddress.ip_network("fe80::/10"))
# v1.22.11 (§S4.16.20 (b)): IPv6 forms embedding an IPv4 are REFUSED everywhere (an entry for
# them would never match: such a packet leaves as IPv4) — `::1` excepted
EMBEDDING_PREFIXES: tuple[str, ...] = (
    "::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16")
_EMBEDDING: tuple[_Net, ...] = tuple(ipaddress.ip_network(n) for n in EMBEDDING_PREFIXES)
_LOOPBACK6 = ipaddress.ip_network("::1/128")
# the address token ends at whitespace or ';' — a token containing '#' (e.g. `10.0.0.2#53`) is
# not an address: the line is ignored (v1.22.11, §S4.16.20 (c))
_NAMESERVER = re.compile(r"[ \t]*nameserver[ \t]+([^ \t;]+)")
_NAMED_FORMATS = ("DOMAIN", "SUBDOMAIN", "HOSTNAME")


class EgressError(ValueError):
    """The drop-in cannot be rendered (exit 2); the message names a role or an alias, never
    a host, a URL or a secret."""


@dataclass(frozen=True)
class Endpoint:
    role: str      # "llm endpoint #<n>" | "tokenizer endpoint #<n>" | "webhook endpoint" |
    host: str      # "smtp endpoint" | "dns resolver #<n>"


@dataclass(frozen=True)
class EgressPlan:
    mode: EgressMode
    allow: tuple[str, ...]      # "localhost" first, then sorted CIDRs
    deny: tuple[str, ...]       # INTERNAL_RANGES (deny-internal) | ("any",) (allowlist)
    notes: tuple[str, ...]      # comment lines WITHOUT the leading "# "


def parse_resolv_conf(text: str) -> tuple[str, ...]:
    """The ``nameserver <address>`` entries whose address is a canonical literal IP, in order,
    without duplicates. The address token ends at whitespace or ``;``; a token that is not a
    canonical IP for ``ipaddress``, or that contains ``#`` (``10.0.0.2#53``, ``fe80::1%eth0#53``,
    ``10.2``, ``010.0.0.2``…), is ignored, as is
    any other line (``#`` / ``;`` comment lines included)."""
    out: list[str] = []
    for line in text.splitlines():
        match = _NAMESERVER.match(line)
        if match is None:
            continue
        value = match.group(1)
        if "#" in value:  # an IPv6 zone id may hold '#': never an address here
            continue
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        if value not in out:
            out.append(value)
    return tuple(out)


def _resolve(host: str) -> tuple[str, ...]:
    """Seam: ``socket.getaddrinfo(host, None)`` addresses, deduplicated, order kept."""
    out: list[str] = []
    for *_rest, sockaddr in socket.getaddrinfo(host, None):
        address = str(sockaddr[0])
        if address not in out:
            out.append(address)
    return tuple(out)


def _net_of(address: str) -> _Net | None:
    """``/32`` or ``/128`` of a literal address (an IPv6 zone is dropped), else ``None``."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return ipaddress.ip_network((int(ip), ip.max_prefixlen))


def _internal(net: _Net) -> bool:
    return any(net.version == r.version and net.overlaps(r) for r in _INTERNAL)


def _hits(net: _Net, ranges: Sequence[_Net]) -> bool:
    return any(net.version == r.version and net.overlaps(r) for r in ranges)


def _embeds_ipv4(net: _Net) -> bool:
    return net.version == 6 and net != _LOOPBACK6 and _hits(net, _EMBEDDING)


def _check_endpoint(net: _Net, role: str, *, resolver: bool) -> None:
    """``net`` = the /32 or /128 of an endpoint (LLM, tokenizer, webhook, SMTP) or a resolver."""
    if _embeds_ipv4(net):
        raise EgressError(f"{role} is an IPv6 form embedding an IPv4: write the IPv4 itself")
    if _hits(net, _METADATA):
        raise EgressError(f"{role} is a cloud metadata address: never allowed"
                          + (" (point /etc/resolv.conf at the systemd-resolved stub "
                             "127.0.0.53)" if resolver else ""))
    if _hits(net, _NEVER) and not (resolver and _hits(net, _LINK_LOCAL)):
        raise EgressError(f"{role} lies in a never-allowed range "
                          "(link-local, multicast, reserved)")


def _check_asset(net: _Net, alias: str) -> None:
    """An IP / CIDR / URL-with-IP asset, OR a resolved address of an exact scope host
    (allowlist)."""
    if _embeds_ipv4(net):
        raise EgressError(f"scope of {alias}: an asset is an IPv6 form embedding an IPv4: "
                          "write the IPv4 itself")
    if _hits(net, _NEVER) or _hits(net, _METADATA):
        raise EgressError(f"scope of {alias}: an asset overlaps a never-allowed range "
                          "(link-local/metadata, multicast, reserved): narrow the scope")
    if _internal(net) and not any(net.version == r.version and net.subnet_of(r)  # type: ignore[arg-type]
                                  for r in _INTERNAL):
        raise EgressError(f"scope of {alias}: an asset spans beyond an internal range: "
                          "narrow it to the internal part you are authorised to test")


def _lookup(host: str, resolve: Callable[[str], Sequence[str]] | None) -> list[_Net]:
    """A literal IP => itself; a name => its resolved addresses ([] = unresolved)."""
    literal = _net_of(host)
    if literal is not None:
        return [literal]
    if resolve is None:
        return []
    try:
        answers = resolve(host)
    except (OSError, ValueError):          # socket.gaierror is an OSError, UnicodeError too
        return []
    return [net for net in (_net_of(a) for a in answers) if net is not None]


def _asset_net(asset: ScopeAsset) -> _Net | None:
    """The network of an IP / CIDR / URL-with-IP-host asset, else ``None`` (a name)."""
    if asset.fmt == "CIDR":
        return ipaddress.ip_network(asset.normalized, strict=False)
    if asset.fmt in ("IP", "URL") and asset.hostname is not None:
        return _net_of(asset.hostname.strip("[]"))
    return None


def plan_egress(*, mode: EgressMode, endpoints: Sequence[Endpoint],
                scopes: Mapping[str, Scope | None],
                resolve: Callable[[str], Sequence[str]] | None,
                resolvers: Sequence[str] | None) -> EgressPlan:
    """The drop-in plan (module rules). Deterministic for a given input."""
    if mode not in ("deny-internal", "allowlist"):
        raise EgressError(f"unknown egress mode {mode!r}")
    allowlist = mode == "allowlist"
    allowed: dict[_Net, str] = {}
    warnings: list[str] = []

    def allow(net: _Net, why: str) -> None:
        if allowlist or _internal(net):
            allowed.setdefault(net, why)

    every = [*endpoints, *(Endpoint(f"dns resolver #{i}", r)
                           for i, r in enumerate(resolvers or (), start=1))]
    for endpoint in every:
        nets = _lookup(endpoint.host, resolve)
        if not nets:
            if allowlist:
                raise EgressError(f"{endpoint.role} could not be resolved: the allowlist needs "
                                  "every address (drop --no-resolve, or use deny-internal)")
            warnings.append(f"unresolved: {endpoint.role} (allow it by hand if it is internal)")
        for net in nets:
            _check_endpoint(net, endpoint.role,
                            resolver=endpoint.role.startswith("dns resolver #"))
            allow(net, endpoint.role)
    if resolvers is None:
        if allowlist:
            raise EgressError("resolv.conf unreadable: the allowlist needs the DNS resolvers")
        warnings.append("resolv.conf unreadable: allow your DNS resolver by hand if it is "
                        "not loopback")
    for alias, scope in scopes.items():
        why = f"scope asset of {alias}"
        if scope is None:
            if allowlist:
                raise EgressError(f"scope of {alias} unreadable: the allowlist needs it")
            warnings.append(f"scope of {alias} unreadable: its IP/CIDR assets are not allowed")
            continue
        for asset in scope.assets:
            if asset.fmt == "WILDCARD_DOMAIN":
                if allowlist:
                    raise EgressError(f"scope of {alias} has a wildcard asset: an allowlist "
                                      "cannot cover it (use deny-internal)")
                continue
            asset_net = _asset_net(asset)
            if asset_net is not None:
                _check_asset(asset_net, alias)
                allow(asset_net, why)
                continue
            if not allowlist:      # a scope NAME is never resolved nor allowed (rebinding)
                continue
            host = asset.hostname
            nets = _lookup(host, resolve) if host is not None else []
            if not nets:
                raise EgressError(f"scope of {alias}: an exact host could not be resolved "
                                  "(the allowlist needs every address)")
            for resolved in nets:
                _check_asset(resolved, alias)
                if _internal(resolved):
                    raise EgressError(f"scope of {alias}: an exact host resolves into an internal "
                                      "range: declare internal targets as IP/CIDR assets")
                allow(resolved, why)
    ordered = sorted(allowed, key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    notes = [f"allow {net}: {allowed[net]}" for net in ordered] + warnings
    return EgressPlan(mode=mode, allow=("localhost", *(str(n) for n in ordered)),
                      deny=("any",) if allowlist else INTERNAL_RANGES, notes=tuple(notes))


def render_dropin(plan: EgressPlan, *, generated_ts: str) -> str:
    """The drop-in text, EXACT (comments on their own lines only: systemd has no trailing
    comments; the two empty assignments reset the lists)."""
    lines = [
        f"# bughunter runner egress (mode: {plan.mode}), generated {generated_ts}",
        "# Kernel egress layer IN ADDITION to the scope guard: it never replaces it.",
        "# Review it, then install it as documented in packaging/systemd/README.md.",
        "[Service]",
        "IPAddressDeny=",
        "IPAddressAllow=",
        *(f"# {note}" for note in plan.notes),
        f"IPAddressDeny={' '.join(plan.deny)}",
        f"IPAddressAllow={' '.join(plan.allow)}",
    ]
    return "\n".join(lines) + "\n"
