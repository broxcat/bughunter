"""Adversarial table tests for the mandatory scope guard (both axes)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from bughunter.security.policy import ExecutionPolicy, TestCategory, TimeWindow
from bughunter.security.scope import detect_scope_asset
from bughunter.security.scope_guard import RateLimiter, ScopeGuard, is_safe_read_url

SCOPE = [detect_scope_asset("*.example.com"), detect_scope_asset("example.com")]
CALLBACKS = [detect_scope_asset("oast.attacker-controlled.com")]


def make_guard(
    *,
    policy: ExecutionPolicy | None = None,
    clock: float | None = None,
    limiter: RateLimiter | None = None,
) -> ScopeGuard:
    pol = policy or ExecutionPolicy(required_user_agent="bughunter/test")
    return ScopeGuard(
        assets=SCOPE,
        policy=pol,
        clock=(lambda: clock) if clock is not None else None,
        limiter=limiter or RateLimiter(max_events=1000, window_s=1.0),
        callback_allowlist=CALLBACKS,
    )


ACTIVE: TestCategory = "ACTIVE_SCANNING"


@pytest.mark.parametrize(
    "url,category,mutating,policy,expect",
    [
        # Out of scope host.
        ("https://evil.com/", ACTIVE, False, None, "OUT_OF_SCOPE"),
        # Wildcard does NOT cover the apex via a URL.
        ("https://example.com/x", ACTIVE, False, None, "ALLOW"),  # apex is a DOMAIN asset
        # Excluded host (deny wins even though wildcard covers it).
        (
            "https://admin.example.com/",
            ACTIVE,
            False,
            ExecutionPolicy(
                required_user_agent="ua", host_exclusions=["admin.example.com"]
            ),
            "EXCLUDED",
        ),
        # URL path exclusion.
        (
            "https://api.example.com/private/x",
            ACTIVE,
            False,
            ExecutionPolicy(required_user_agent="ua", url_exclusions=["/private/*"]),
            "EXCLUDED",
        ),
        # Forbidden category.
        (
            "https://api.example.com/",
            "BRUTE_FORCE",
            False,
            ExecutionPolicy(
                required_user_agent="ua", forbidden_categories=["BRUTE_FORCE"]
            ),
            "DENY_CATEGORY",
        ),
        # Action-shaped URL on a read (non-mutating) request.
        ("https://api.example.com/account/delete", ACTIVE, False, None, "UNSAFE_ACTION"),
        # Same action URL is allowed when explicitly mutating.
        ("https://api.example.com/account/delete", ACTIVE, True, None, "ALLOW"),
        # Structurally bad URL (non-http scheme).
        ("ftp://api.example.com/", ACTIVE, False, None, "BAD_URL"),
        # A plain read in scope.
        ("https://api.example.com/orders/42", ACTIVE, False, None, "ALLOW"),
    ],
)
def test_check_url_table(
    url: str,
    category: TestCategory,
    mutating: bool,
    policy: ExecutionPolicy | None,
    expect: str,
) -> None:
    guard = make_guard(policy=policy)
    decision = guard.check_url(url, category, mutating=mutating)
    assert decision.reason == expect
    assert decision.allow is (expect == "ALLOW")


def test_check_host_wildcard_apex_not_matched() -> None:
    # A wildcard-only scope must not authorise the apex host.
    guard = ScopeGuard(
        assets=[detect_scope_asset("*.example.com")],
        policy=ExecutionPolicy(required_user_agent="ua"),
    )
    assert guard.check_host("api.example.com").reason == "ALLOW"
    assert guard.check_host("example.com").reason == "OUT_OF_SCOPE"


def test_rate_limited() -> None:
    limiter = RateLimiter(max_events=1, window_s=1.0)
    guard = make_guard(clock=1000.0, limiter=limiter)
    first = guard.check_url("https://api.example.com/a", ACTIVE)
    second = guard.check_url("https://api.example.com/b", ACTIVE)
    assert first.reason == "ALLOW"
    assert second.reason == "RATE_LIMITED"


def test_rate_limiter_file_lock(tmp_path) -> None:
    path = tmp_path / "state" / "t" / ".ratelimit"
    limiter = RateLimiter(max_events=2, window_s=1.0, path=path)
    assert limiter.allow(now=5.0) is True
    assert limiter.allow(now=5.1) is True
    assert limiter.allow(now=5.2) is False
    # Sliding window: once events age out, requests are allowed again.
    assert limiter.allow(now=7.0) is True
    assert path.exists()


def test_outside_time_window() -> None:
    # 03:00 UTC, window is 09:00-17:00 UTC.
    epoch = datetime(2021, 1, 1, 3, 0, tzinfo=UTC).timestamp()
    policy = ExecutionPolicy(
        required_user_agent="ua",
        time_windows=[TimeWindow("09:00", "17:00", "UTC")],
    )
    guard = make_guard(policy=policy, clock=epoch)
    assert guard.check_url("https://api.example.com/", ACTIVE).reason == "OUTSIDE_TIME_WINDOW"
    # Inside the window it passes.
    inside = datetime(2021, 1, 1, 12, 0, tzinfo=UTC).timestamp()
    guard_in = make_guard(policy=policy, clock=inside)
    assert guard_in.check_url("https://api.example.com/", ACTIVE).reason == "ALLOW"


def test_callback_allowlist() -> None:
    guard = make_guard()
    allow = guard.check_callback("http://oast.attacker-controlled.com/abc")
    deny = guard.check_callback("http://evil.com/abc")
    # A target in the normal scope is NOT a valid callback (dedicated allowlist).
    not_callback = guard.check_callback("api.example.com")
    assert allow.reason == "ALLOW"
    assert deny.reason == "CALLBACK_NOT_ALLOWED"
    assert not_callback.reason == "CALLBACK_NOT_ALLOWED"


def test_callback_without_allowlist_denies() -> None:
    guard = ScopeGuard(assets=SCOPE, policy=ExecutionPolicy(required_user_agent="ua"))
    assert guard.check_callback("oast.attacker-controlled.com").reason == "CALLBACK_NOT_ALLOWED"


def test_redirect_target_out_of_scope() -> None:
    guard = make_guard()
    decision = guard.check_redirect(
        "https://evil.com/next", "https://api.example.com/login", ACTIVE
    )
    assert decision.reason == "REDIRECT_OUT_OF_SCOPE"
    assert decision.allow is False
    # A relative, in-scope redirect is allowed.
    ok = guard.check_redirect("/dashboard", "https://api.example.com/login", ACTIVE)
    assert ok.reason == "ALLOW"


def test_identify_forces_identity_headers() -> None:
    policy = ExecutionPolicy(
        required_user_agent="bughunter-research/1.0",
        required_headers=[("X-Bug-Bounty", "program-xyz")],
    )
    guard = make_guard(policy=policy)
    headers = guard.identify({"user-agent": "spoofed", "Accept": "*/*"})
    assert headers["User-Agent"] == "bughunter-research/1.0"
    assert headers["X-Bug-Bounty"] == "program-xyz"
    assert headers["Accept"] == "*/*"
    assert "user-agent" not in headers  # spoofed lowercased variant removed


@pytest.mark.parametrize(
    "url,safe",
    [
        ("https://api.example.com/orders/42", True),
        ("https://api.example.com/account/delete", False),
        ("https://api.example.com/logout", False),
        ("https://api.example.com/oauth/authorize?client_id=x&response_type=code", False),
        ("https://api.example.com/search?action=delete", False),
        ("ftp://api.example.com/x", False),
    ],
)
def test_is_safe_read_url(url: str, safe: bool) -> None:
    assert is_safe_read_url(url) is safe
