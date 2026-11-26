"""Tests for deterministic scope parsing / normalisation."""

from __future__ import annotations

import json

import pytest

from bughunter.security.scope import (
    ScopeError,
    asset_allows_host,
    asset_allows_url,
    detect_scope_asset,
    load_scope,
    matches_host,
    normalize_fqdn,
)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Example.COM", "example.com"),
        ("api.example.com.", "api.example.com"),
        ("*.example.com", "*.example.com"),
    ],
)
def test_normalize_fqdn_ok(value: str, expected: str) -> None:
    assert normalize_fqdn(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "no-dot",
        "1.2.3.4",  # IPv4 is not an FQDN
        "has space.com",
        "http://example.com",  # scheme rejected
        "-bad.example.com",
    ],
)
def test_normalize_fqdn_rejects(value: str) -> None:
    with pytest.raises(ScopeError):
        normalize_fqdn(value)


@pytest.mark.parametrize(
    "value,fmt,hostname,executable",
    [
        ("example.com", "DOMAIN", "example.com", True),
        ("api.example.com", "SUBDOMAIN", "api.example.com", True),
        ("*.example.com", "WILDCARD_DOMAIN", None, True),
        ("https://example.com/app", "URL", "example.com", True),
        ("10.0.0.1", "IP", "10.0.0.1", False),
        ("10.0.0.0/24", "CIDR", None, False),
        ("localhost", "HOSTNAME", "localhost", False),
    ],
)
def test_detect_scope_asset(value: str, fmt: str, hostname: str | None, executable: bool) -> None:
    asset = detect_scope_asset(value)
    assert asset.fmt == fmt
    assert asset.hostname == hostname
    assert asset.executable is executable


@pytest.mark.parametrize(
    "value",
    [
        "",
        "has space.com",
        "https://user:pass@example.com/",  # credentials
        "https://example.com/?q=1",  # query
        "https://example.com/#frag",  # fragment
        "https://example.com/%2e%2e/",  # ambiguous encoding
        "back\\slash.com",
        "999.1.1.1",  # invalid octet
        "10.0.0.0/33",  # invalid CIDR
    ],
)
def test_detect_scope_asset_rejects(value: str) -> None:
    with pytest.raises(ScopeError):
        detect_scope_asset(value)


def test_matches_host_wildcard_subdomains_only() -> None:
    # Wildcard covers subdomains but NOT the apex.
    assert matches_host("api.example.com", "*.example.com") is True
    assert matches_host("a.b.example.com", "*.example.com") is True
    assert matches_host("example.com", "*.example.com") is False
    # Exact rule matches only itself.
    assert matches_host("example.com", "example.com") is True
    assert matches_host("api.example.com", "example.com") is False


@pytest.mark.parametrize(
    "value,normalized",
    [
        ("http://localhost:3000", "http://localhost:3000/"),
        ("http://localhost:3000/app", "http://localhost:3000/app"),
        ("http://localhost", "http://localhost/"),
    ],
)
def test_single_label_host_is_accepted_as_a_scope_url(value: str, normalized: str) -> None:
    asset = detect_scope_asset(value)
    assert asset.fmt == "URL"
    assert asset.hostname == "localhost"
    assert asset.normalized == normalized


def test_localhost_url_locks_the_origin() -> None:
    asset = detect_scope_asset("http://localhost:3000")
    # the exact origin (scheme + host + port) is allowed, path-prefixed...
    assert asset_allows_url(asset, "http://localhost:3000/rest/basket/1") is True
    assert asset_allows_url(asset, "http://localhost:3000/") is True
    assert asset_allows_host(asset, "localhost") is True
    # ...and the origin lock still holds: a different scheme/port/host is rejected.
    assert asset_allows_url(asset, "https://localhost:3000/") is False  # scheme
    assert asset_allows_url(asset, "http://localhost:3001/") is False  # port
    assert asset_allows_url(asset, "http://evil.test/") is False  # host
    assert asset_allows_host(asset, "evil.test") is False


@pytest.mark.parametrize(
    "value",
    [
        "http://bad_host:3000",  # underscore is not a valid DNS label
        "http://-leading.test/",  # label cannot start with a hyphen
        "http://ho!st/",  # illegal character
    ],
)
def test_genuinely_invalid_url_host_is_still_rejected(value: str) -> None:
    with pytest.raises(ScopeError):
        detect_scope_asset(value)


def test_asset_allows_host_and_url() -> None:
    wildcard = detect_scope_asset("*.example.com")
    assert asset_allows_host(wildcard, "api.example.com") is True
    assert asset_allows_host(wildcard, "example.com") is False  # apex not matched

    url_asset = detect_scope_asset("https://example.com/app")
    assert asset_allows_url(url_asset, "https://example.com/app/users") is True
    assert asset_allows_url(url_asset, "https://example.com/other") is False
    assert asset_allows_url(url_asset, "https://evil.com/app") is False


def test_load_scope(tmp_path) -> None:
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps(
            {
                "assets": ["*.example.com", "https://api.example.com/v1"],
                "exclusions": ["admin.example.com"],
            }
        ),
        encoding="utf-8",
    )
    scope = load_scope(path)
    assert len(scope.assets) == 2
    assert scope.exclusions == ["admin.example.com"]
    assert scope.allows_host("api.example.com") is True
    assert scope.allows_url("https://api.example.com/v1/orders") is True
