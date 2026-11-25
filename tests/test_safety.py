"""Credential scrubbing (tools/safety.py)."""

from __future__ import annotations

import json

from bughunter.tools.safety import (
    is_safe_read_url,
    redact_observation_text,
    safe_observation_url,
)


def test_bearer_token_redacted() -> None:
    out = redact_observation_text("Authorization: Bearer abc.DEF-123_xyz==")
    assert "abc.DEF" not in out
    assert "[REDACTED" in out


def test_jwt_redacted() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4"
    out = redact_observation_text(f"token={jwt}")
    assert jwt not in out
    assert "[REDACTED" in out


def test_cookie_and_apikey_kv_redacted() -> None:
    out = redact_observation_text("Set-Cookie: session=deadbeef; api_key=SECRETVALUE")
    assert "deadbeef" not in out
    assert "SECRETVALUE" not in out


def test_json_sensitive_keys_scrubbed() -> None:
    payload = json.dumps({"user": "alice", "password": "hunter2", "nested": {"token": "T0P"}})
    out = redact_observation_text(payload)
    assert "hunter2" not in out
    assert "T0P" not in out
    assert "alice" in out  # non-sensitive values preserved
    # still valid JSON
    reloaded = json.loads(out)
    assert reloaded["password"] == "[REDACTED CREDENTIAL]"
    assert reloaded["nested"]["token"] == "[REDACTED CREDENTIAL]"


def test_url_credentials_and_long_token_stripped() -> None:
    url = "https://user:pass@example.com/session/ABCDEF/data?access_token=zzz&ok=1"
    safe = safe_observation_url(url)
    assert "user:pass" not in safe
    assert "pass@" not in safe
    assert "zzz" not in safe
    assert "[REDACTED]" in safe


def test_url_in_free_text_is_sanitized() -> None:
    out = redact_observation_text("see https://u:p@h.example.com/x?token=SEKRIT for details")
    assert "u:p@" not in out
    assert "SEKRIT" not in out


def test_is_safe_read_url_reexport() -> None:
    assert is_safe_read_url("https://example.com/profile")
    assert not is_safe_read_url("https://example.com/account/delete")
