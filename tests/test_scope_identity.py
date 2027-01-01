"""T1 (multihost-t1-identity, PLAN §T1): per-program identity headers in ``scope.json``.

``identity.headers`` is parsed fail-closed by ``security/scope.py`` (I684, I685) and merged into
``ExecutionPolicy.required_headers`` by ``config.build_policy`` with the SCOPE winning a
case-insensitive collision over the env-derived ``X-Bughunter-Researcher`` (I686); the unchanged
consumers (``ScopeGuard.identify``, ``ReconIdentity.header_args``) carry them (I687); the change
is confined to the two declared source files (I688). Generic FAKE values only, no network.

T1-HARDEN (PLAN §T1.10, v1.80.1): reserved names extended to client-IP spoofing, ``If-*``
conditionals and ``Via`` / ``Max-Forwards`` (I689); a literal ``User-Agent`` is refused (I690);
``$BUGHUNTER_HUNTER_USERNAME`` follows the identity value rule, fail-closed (I691); ``scope.md``
lists ``identity`` read-only, only when set (I692).

v1.80.2 (PLAN §T1.11): five more source-IP spoofing names reserved (I689 extended).
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import json
import os
import re
import socket
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from bughunter import config
from bughunter.cli import main
from bughunter.security import ScopeError, ScopeGuard, detect_scope_asset, load_scope
from bughunter.security.policy import (
    DEFAULT_REQUESTS_PER_SECOND,
    FALLBACK_USER_AGENT,
    ExecutionPolicy,
    TimeWindow,
)
from bughunter.security.scope import (
    _HEADER_TOKEN_RE,
    IDENTITY_DENIED_NAMES,
    IDENTITY_DENIED_PREFIXES,
    IDENTITY_HEADER_NAME_MAX,
    IDENTITY_HEADER_VALUE_MAX,
    IDENTITY_HEADERS_MAX,
    IDENTITY_PREFIX_EXCEPTIONS,
    SCOPE_IDENTITY_DENIED_ERROR,
    SCOPE_IDENTITY_DUPLICATE_ERROR,
    SCOPE_IDENTITY_ERROR,
    SCOPE_IDENTITY_HEADERS_ERROR,
    SCOPE_UA_ERROR,
    Scope,
    ScopeIdentity,
    _identity_name_ok,
    _identity_value_ok,
    _load_identity,
    is_valid_identity_value,
    parse_scope,
)
from bughunter.tools.recon.external import ReconIdentity

REPO = Path(__file__).resolve().parents[1]
BASE = "2f1d86f"  # the T1 tranche base (v1.79)
TARGET = "shop.example"
USERNAME_ENV = "BUGHUNTER_HUNTER_USERNAME"
UA_ENV = "BUGHUNTER_" + "USER_AGENT"
SCOPE_UA = "scope-ua/1.0 (+test)"
ENV_UA = "env-ua/1.0"
SECRET = "sentinel-value-zz9"  # must never be echoed by an error message


@pytest.fixture(autouse=True)
def _clean_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No ambient identity / rate / workspace variable; the workspace root is in tmp_path."""
    for var in (USERNAME_ENV, UA_ENV, "BUGHUNTER_RPS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def doc(identity: Any = None, *, with_identity: bool = True, **extra: Any) -> str:
    body: dict[str, Any] = {"assets": [TARGET], "exclusions": []}
    if with_identity:
        body["identity"] = identity
    body.update(extra)
    return json.dumps(body)


def parse_identity(identity: Any) -> ScopeIdentity | None:
    return parse_scope(doc(identity)).identity


def refused(identity: Any) -> str:
    with pytest.raises(ScopeError) as info:
        parse_scope(doc(identity))
    return str(info.value)


def headers_doc(headers: Any) -> dict[str, Any]:
    return {"headers": headers}


# === I684 parse / normalisation ==============================================================

@pytest.mark.parametrize("text", [
    doc(with_identity=False), doc(None), doc({}), doc({"headers": {}}),
], ids=["absent", "null", "empty-object", "empty-headers"])
def test_i684_absent_null_and_empty_normalise_to_none(text: str) -> None:
    assert parse_scope(text).identity is None


def test_i684_valid_block_keeps_document_order_and_casing() -> None:
    identity = parse_identity({"headers": {"X-Test-Researcher": "alice-test",
                                           "x-test-program": "prog-01",
                                           "X-BUGHUNTER-RESEARCHER": "alice test"}})
    assert identity is not None
    assert identity == ScopeIdentity(headers=(("X-Test-Researcher", "alice-test"),
                                              ("x-test-program", "prog-01"),
                                              ("X-BUGHUNTER-RESEARCHER", "alice test")))
    assert isinstance(identity.headers, tuple)


def test_i684_scope_without_identity_stays_constructible() -> None:
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[])
    assert scope.identity is None
    assert scope == parse_scope(doc(with_identity=False))
    positional = Scope([detect_scope_asset(TARGET)], [], (), None)
    assert positional.identity is None
    # T2 (PLAN §T2.8): dropped appended after identity
    assert [f.name for f in dataclasses.fields(Scope)][-2:] == ["identity", "dropped"]


def test_i684_load_scope_file_equals_parse_scope_text(tmp_path: Path) -> None:
    text = doc({"headers": {"X-Test-Researcher": "alice-test"}}, user_agent=SCOPE_UA)
    path = tmp_path / "scope.json"
    path.write_text(text, encoding="utf-8")
    assert load_scope(path) == parse_scope(text)


def test_i684_top_level_user_agent_still_parsed_next_to_identity() -> None:
    scope = parse_scope(doc({"headers": {"X-Test-Researcher": "alice-test"}},
                            user_agent=SCOPE_UA))
    assert scope.user_agent == SCOPE_UA
    assert scope.identity == ScopeIdentity(headers=(("X-Test-Researcher", "alice-test"),))


def test_i684_load_identity_direct() -> None:
    assert _load_identity(None) is None
    assert _load_identity({}) is None
    assert _load_identity({"headers": {}}) is None
    assert _load_identity({"headers": {"X-A": "b"}}) == ScopeIdentity(headers=(("X-A", "b"),))


# === I685 fail-closed + anti header-splitting ================================================

SPLITTERS = ["\r", "\n", "\r\n", "\x00"]
SPLIT_IDS = ["CR", "LF", "CRLF", "NUL"]


@pytest.mark.parametrize("bad", SPLITTERS, ids=SPLIT_IDS)
@pytest.mark.parametrize("where", ["middle", "trailing", "leading", "injected-header"])
def test_i685_header_splitting_in_a_name_is_refused(bad: str, where: str) -> None:
    name = {"middle": f"X-Test{bad}Researcher", "trailing": f"X-Test-Researcher{bad}",
            "leading": f"{bad}X-Test-Researcher",
            "injected-header": f"X-Test{bad}Set-Cookie: {SECRET}"}[where]
    assert not _identity_name_ok(name)
    message = refused({"headers": {name: "alice-test"}})
    assert message == SCOPE_IDENTITY_HEADERS_ERROR
    assert SECRET not in message and "Researcher" not in message


@pytest.mark.parametrize("bad", SPLITTERS, ids=SPLIT_IDS)
@pytest.mark.parametrize("where", ["middle", "trailing", "leading", "injected-header"])
def test_i685_header_splitting_in_a_value_is_refused(bad: str, where: str) -> None:
    value = {"middle": f"alice{bad}test", "trailing": f"{SECRET}{bad}",
             "leading": f"{bad}{SECRET}",
             "injected-header": f"{SECRET}{bad}Set-Cookie: session=1"}[where]
    assert not _identity_value_ok(value)
    message = refused({"headers": {"X-Test-Researcher": value}})
    assert message == SCOPE_IDENTITY_HEADERS_ERROR
    assert SECRET not in message


def test_i685_token_regex_is_fullmatch_only_never_anchored() -> None:
    """A ``$`` anchor accepts a trailing newline: the token is checked by ``fullmatch`` ONLY."""
    pattern = _HEADER_TOKEN_RE.pattern
    assert not pattern.startswith("^") and not pattern.endswith("$")
    assert "\\Z" not in pattern
    source = inspect.getsource(_identity_name_ok)
    assert "_HEADER_TOKEN_RE.fullmatch(name)" in source
    assert ".match(" not in source and ".search(" not in source
    assert _HEADER_TOKEN_RE.fullmatch("X-Test-Researcher\n") is None
    assert _HEADER_TOKEN_RE.fullmatch("X-Test-Researcher") is not None


def test_i685_crlf_nul_are_checked_explicitly_in_both_predicates() -> None:
    for fn in (_identity_name_ok, _identity_value_ok):
        assert '("\\r", "\\n", "\\x00")' in inspect.getsource(fn), fn.__name__


@pytest.mark.parametrize("identity", [[], ["headers"], "headers", "", 1, 0, 1.5, True, False],
                         ids=lambda v: f"{type(v).__name__}:{v!r}")
def test_i685_identity_must_be_an_object(identity: Any) -> None:
    assert refused(identity) == SCOPE_IDENTITY_ERROR


@pytest.mark.parametrize("identity", [
    {"extra": 1},
    {"headers": {}, "extra": 1},
    {"user_agent": SECRET},
    {"user_agent": SECRET, "headers": {"X-Test-Researcher": "alice-test"}},
    {"Headers": {"X-Test-Researcher": "alice-test"}},
], ids=["unknown", "unknown+headers", "user_agent", "user_agent+headers", "wrong-case-key"])
def test_i685_unknown_key_and_identity_user_agent_are_refused(identity: dict[str, Any]) -> None:
    message = refused(identity)
    assert message == SCOPE_IDENTITY_ERROR
    assert SECRET not in message


@pytest.mark.parametrize("headers", [None, [], [["X-Test-Researcher", "alice-test"]],
                                     "X-Test-Researcher: alice-test", 1, True],
                         ids=["null", "list", "pairs", "string", "number", "bool"])
def test_i685_headers_must_be_an_object(headers: Any) -> None:
    assert refused(headers_doc(headers)) == SCOPE_IDENTITY_HEADERS_ERROR


@pytest.mark.parametrize("value", [1, 0, 1.5, True, False, None, [], ["alice-test"], {},
                                   {"nested": "alice-test"}],
                         ids=lambda v: f"{type(v).__name__}:{v!r}")
def test_i685_non_string_value_is_refused(value: Any) -> None:
    assert not _identity_value_ok(value)
    assert refused(headers_doc({"X-Test-Researcher": value})) == SCOPE_IDENTITY_HEADERS_ERROR


@pytest.mark.parametrize("name", [
    "", " ", "X Test", "X-Test ", " X-Test", "X-Test:", "X:Test", "X-Tést", "X-Test\t",
    "X-Test(1)", "X-Test/1", "X-Test@", "X-Test\x7f", "X-Te\u2028st",
    "X" * (IDENTITY_HEADER_NAME_MAX + 1),
], ids=lambda v: repr(v)[:24])
def test_i685_malformed_name_is_refused(name: str) -> None:
    assert not _identity_name_ok(name)
    assert refused(headers_doc({name: "alice-test"})) == SCOPE_IDENTITY_HEADERS_ERROR


@pytest.mark.parametrize("value", [
    "", " ", " alice-test", "alice-test ", "alice\ttest", "\talice-test", "alice\x7ftest",
    "alicé-test", "alice\u00a0test", "alice\x1btest",
    "a" * (IDENTITY_HEADER_VALUE_MAX + 1),
], ids=lambda v: repr(v)[:24])
def test_i685_malformed_value_is_refused(value: str) -> None:
    assert not _identity_value_ok(value)
    assert refused(headers_doc({"X-Test-Researcher": value})) == SCOPE_IDENTITY_HEADERS_ERROR


def test_i685_more_than_sixteen_headers_is_refused() -> None:
    headers = {f"X-Test-{i}": "v" for i in range(IDENTITY_HEADERS_MAX + 1)}
    assert refused(headers_doc(headers)) == SCOPE_IDENTITY_HEADERS_ERROR


def test_i685_denied_names_are_the_frozen_set() -> None:
    """Amended by T1.10(A): the 24 names of §T1.4 + 8 (client-IP spoofing, hop-by-hop routing),
    and the ``if-`` prefix appended LAST. Amended by T1.11: + 5 source-IP spoofing names."""
    assert frozenset({
        "user-agent", "host", "transfer-encoding", "connection", "keep-alive", "upgrade", "te",
        "trailer", "expect", "cookie", "authorization", "origin", "referer", "accept",
        "accept-encoding", "range", "forwarded", "x-real-ip", "x-original-url", "x-rewrite-url",
        "x-http-method-override", "x-http-method", "x-method-override", "x-host",
        # T1.10
        "x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip", "x-forwarded",
        "x-original-host", "via", "max-forwards",
        # T1.11
        "client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-cluster-client-ip",
    }) == IDENTITY_DENIED_NAMES
    assert len(IDENTITY_DENIED_NAMES) == 37
    assert IDENTITY_DENIED_PREFIXES == ("content-", "proxy-", "x-forwarded-", "x-bughunter-",
                                        "if-")
    assert frozenset({"x-bughunter-researcher"}) == IDENTITY_PREFIX_EXCEPTIONS
    assert (IDENTITY_HEADERS_MAX, IDENTITY_HEADER_NAME_MAX, IDENTITY_HEADER_VALUE_MAX) == (
        16, 64, 256)


@pytest.mark.parametrize("name", sorted(IDENTITY_DENIED_NAMES))
@pytest.mark.parametrize("casing", ["original", "upper", "title"])
def test_i685_every_denied_name_is_refused_in_any_casing(name: str, casing: str) -> None:
    spelled = {"original": name, "upper": name.upper(), "title": name.title()}[casing]
    message = refused(headers_doc({"X-Test-Researcher": "alice-test", spelled: SECRET}))
    assert message == SCOPE_IDENTITY_DENIED_ERROR
    assert SECRET not in message


@pytest.mark.parametrize("name", ["Content-Type", "content-length", "Proxy-Authorization",
                                  "X-Forwarded-For", "x-forwarded-host", "X-Bughunter-Req-Id",
                                  "X-BUGHUNTER-TOKEN"])
def test_i685_denied_prefixes_are_refused(name: str) -> None:
    assert refused(headers_doc({name: "alice-test"})) == SCOPE_IDENTITY_DENIED_ERROR


@pytest.mark.parametrize("dup", [("X-Test-A", "x-test-a"), ("x-test-a", "X-TEST-A"),
                                 ("X-Bughunter-Researcher", "x-bughunter-researcher")])
def test_i685_case_insensitive_duplicates_are_refused(dup: tuple[str, str]) -> None:
    message = refused(headers_doc({dup[0]: "alice-test", dup[1]: SECRET}))
    assert message == SCOPE_IDENTITY_DUPLICATE_ERROR
    assert SECRET not in message


@pytest.mark.parametrize("name", ["X-Bughunter-Researcher", "x-bughunter-researcher",
                                  "X-BUGHUNTER-RESEARCHER", "x-BugHunter-researcher"])
def test_i685_researcher_header_is_the_only_reserved_prefix_exception(name: str) -> None:
    assert parse_identity(headers_doc({name: "alice-test"})) == ScopeIdentity(
        headers=((name, "alice-test"),))


def test_i685_bounds_are_accepted() -> None:
    long_name = "X" * IDENTITY_HEADER_NAME_MAX
    printable = "".join(chr(c) for c in range(0x21, 0x7F))  # every visible ASCII char
    headers = {"a": "b", long_name: "v", "X-Value-Max": "a" * IDENTITY_HEADER_VALUE_MAX,
               "X-Printable": printable, "X-Inner-Space": "alice  test",
               "X-Tchar!#$%&'*+-.^_`|~09": "alice test (+https://researcher.example/)"}
    headers.update({f"X-Test-{i}": "v" for i in range(IDENTITY_HEADERS_MAX - len(headers))})
    assert len(headers) == IDENTITY_HEADERS_MAX
    identity = parse_identity(headers_doc(headers))
    assert identity is not None and identity.headers == tuple(headers.items())


def test_i685_error_precedence_ua_then_identity_then_time_windows() -> None:
    with pytest.raises(ScopeError) as ua_first:
        parse_scope(doc({"headers": {"Host": "x"}}, user_agent="", time_windows="bad"))
    assert str(ua_first.value) == SCOPE_UA_ERROR
    with pytest.raises(ScopeError) as identity_second:
        parse_scope(doc({"headers": {"Host": "x"}}, time_windows="bad"))
    assert str(identity_second.value) == SCOPE_IDENTITY_DENIED_ERROR


def test_i685_messages_are_fixed_constants() -> None:
    for message in (SCOPE_IDENTITY_ERROR, SCOPE_IDENTITY_HEADERS_ERROR,
                    SCOPE_IDENTITY_DENIED_ERROR, SCOPE_IDENTITY_DUPLICATE_ERROR):
        assert message.startswith("scope.json 'identity")
        assert "{" not in message and "%" not in message


# === I686 policy / precedence ================================================================

EXCLUSIONS = ["admin.shop.example", "https://shop.example/private"]
WINDOWS = [{"start": "09:00", "end": "18:00", "tz": "UTC"}]


def a_scope(identity: Any = None, *, with_identity: bool = True, **extra: Any) -> Scope:
    body: dict[str, Any] = {"assets": [TARGET], "exclusions": EXCLUSIONS,
                            "time_windows": WINDOWS}
    if with_identity:
        body["identity"] = identity
    body.update(extra)
    return parse_scope(json.dumps(body))


def hand_built(headers: list[tuple[str, str]], ua: str = FALLBACK_USER_AGENT) -> ExecutionPolicy:
    return ExecutionPolicy(
        required_user_agent=ua,
        required_headers=headers,
        requests_per_second=DEFAULT_REQUESTS_PER_SECOND,
        host_exclusions=["admin.shop.example"],
        url_exclusions=["/private"],
        time_windows=[TimeWindow("09:00", "18:00", "UTC")],
    )


def test_i686_backward_compat_without_identity_no_env() -> None:
    assert config.build_policy(a_scope(with_identity=False)) == hand_built([])
    assert config.build_policy(None) == ExecutionPolicy(
        required_user_agent=FALLBACK_USER_AGENT, required_headers=[],
        requests_per_second=DEFAULT_REQUESTS_PER_SECOND)
    assert config.build_policy() == config.build_policy(None)


def test_i686_backward_compat_without_identity_with_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(USERNAME_ENV, "alice-test")
    expected = [("X-Bughunter-Researcher", "alice-test")]
    assert config.build_policy(a_scope(with_identity=False)) == hand_built(expected)
    assert config.build_policy(None) == ExecutionPolicy(
        required_user_agent=FALLBACK_USER_AGENT, required_headers=expected,
        requests_per_second=DEFAULT_REQUESTS_PER_SECOND)


@pytest.mark.parametrize("env", [None, "alice-test"])
@pytest.mark.parametrize("identity", [None, {}, {"headers": {}}], ids=["null", "{}", "empty"])
def test_i686_empty_identity_policy_equals_absent(monkeypatch: pytest.MonkeyPatch,
                                                  env: str | None, identity: Any) -> None:
    if env is not None:
        monkeypatch.setenv(USERNAME_ENV, env)
    assert config.build_policy(a_scope(identity)) == config.build_policy(
        a_scope(with_identity=False))


def test_i686_no_collision_is_env_then_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(USERNAME_ENV, "alice-env")
    scope = a_scope({"headers": {"X-Test-Researcher": "alice-test", "X-Test-Program": "p-01"}})
    assert config.build_policy(scope) == hand_built([
        ("X-Bughunter-Researcher", "alice-env"), ("X-Test-Researcher", "alice-test"),
        ("X-Test-Program", "p-01")])


@pytest.mark.parametrize("spelled", ["x-bughunter-researcher", "X-Bughunter-Researcher",
                                     "X-BUGHUNTER-RESEARCHER"])
def test_i686_scope_header_wins_a_collision_in_scope_position(
        monkeypatch: pytest.MonkeyPatch, spelled: str) -> None:
    monkeypatch.setenv(USERNAME_ENV, "alice-env")
    scope = a_scope({"headers": {"X-Test-A": "1", spelled: "bob-test", "X-Test-B": "2"}})
    headers = config.build_policy(scope).required_headers
    assert headers == [("X-Test-A", "1"), (spelled, "bob-test"), ("X-Test-B", "2")]
    assert all(value != "alice-env" for _, value in headers)


def test_i686_without_env_required_headers_are_the_scope_ones() -> None:
    scope = a_scope({"headers": {"X-Test-Researcher": "alice-test", "x-test-b": "2"}})
    assert scope.identity is not None
    assert config.build_policy(scope).required_headers == list(scope.identity.headers)


def test_i686_user_agent_is_unchanged_by_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(UA_ENV, ENV_UA)
    block = {"headers": {"X-Test-Researcher": "alice-test"}}
    assert config.build_policy(a_scope(block)).required_user_agent == ENV_UA
    assert config.build_policy(a_scope(with_identity=False)).required_user_agent == ENV_UA
    assert config.build_policy(a_scope(block, user_agent=SCOPE_UA)).required_user_agent == SCOPE_UA
    assert config.build_policy(
        a_scope(with_identity=False, user_agent=SCOPE_UA)).required_user_agent == SCOPE_UA
    monkeypatch.delenv(UA_ENV)
    assert config.build_policy(a_scope(block)).required_user_agent == FALLBACK_USER_AGENT


def test_i686_precedence_rule_is_documented_above_the_merge() -> None:
    source = inspect.getsource(config.build_policy)
    comment, _, merge = source.partition("if scope is not None and scope.identity is not None:")
    assert merge, "the identity merge is missing"
    block = comment.rstrip().splitlines()[-4:]
    assert all(line.strip().startswith("#") for line in block)
    text = " ".join(block)
    assert "take precedence" in text and "DROPPED" in text and "case-insensitive" in text
    assert "THEN scope headers" in text
    assert "scope wins on collision" in (config.build_policy.__doc__ or "")


# === I687 consumers ==========================================================================

def test_i687_guard_identify_carries_scope_headers_and_keeps_the_ua(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(USERNAME_ENV, "alice-env")
    scope = a_scope({"headers": {"X-Test-Researcher": "alice-test",
                                 "x-bughunter-researcher": "bob-test"}}, user_agent=SCOPE_UA)
    guard = ScopeGuard(scope.assets, config.build_policy(scope))
    out = guard.identify({"x-test-researcher": "spoofed", "USER-AGENT": "other/1.0",
                          "X-Bughunter-Researcher": "spoofed", "Accept": "text/html"})
    assert out == {"Accept": "text/html", "User-Agent": SCOPE_UA,
                   "X-Test-Researcher": "alice-test", "x-bughunter-researcher": "bob-test"}


def test_i687_recon_identity_header_args() -> None:
    scope = a_scope({"headers": {"X-Test-Researcher": "alice-test"}}, user_agent=SCOPE_UA)
    guard = ScopeGuard(scope.assets, config.build_policy(scope))
    args = ReconIdentity.from_guard(guard).header_args()
    assert "X-Test-Researcher: alice-test" in args
    assert args == ["-H", f"User-Agent: {SCOPE_UA}", "-H", "X-Test-Researcher: alice-test"]
    assert sum(a.lower().startswith("user-agent:") for a in args) == 1


def write_ws_scope(body: dict[str, Any]) -> Path:
    path = config.scope_path(TARGET)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    return path


def test_i687_set_scope_user_agent_preserves_the_identity_block() -> None:
    block = {"headers": {"X-Test-Researcher": "alice-test", "x-test-program": "p-01"}}
    path = write_ws_scope({"assets": [TARGET], "identity": block, "exclusions": []})
    before = load_scope(path).identity
    assert before is not None
    assert config.set_scope_user_agent(TARGET, SCOPE_UA) is True
    data = json.loads(path.read_text(encoding="utf-8"))
    assert list(data) == ["assets", "identity", "exclusions", "user_agent"]
    assert data["identity"] == block
    assert load_scope(path).identity == before
    assert config.set_scope_user_agent(TARGET, None) is True
    data = json.loads(path.read_text(encoding="utf-8"))
    assert list(data) == ["assets", "identity", "exclusions"]
    assert load_scope(path).identity == before


@pytest.mark.parametrize("identity", [{"headers": {"Cookie": SECRET}}, {"user_agent": SECRET},
                                      {"headers": {"X-Test": f"a\r\n{SECRET}"}}])
def test_i687_invalid_identity_refuses_set_scope_user_agent_file_intact(identity: Any) -> None:
    path = write_ws_scope({"assets": [TARGET], "exclusions": [], "identity": identity})
    original = path.read_bytes()
    with pytest.raises(ScopeError) as info:
        config.set_scope_user_agent(TARGET, SCOPE_UA)
    assert SECRET not in str(info.value)
    assert path.read_bytes() == original


# === I688 perimeter / compensation (git; skipped without the base) ===========================

SCOPE_PY = "src/bughunter/security/scope.py"
CONFIG_PY = "src/bughunter/config.py"
SCOPE_AMENDED = frozenset({"Scope", "load_scope", "parse_scope"})
SCOPE_ADDED = frozenset({
    "ScopeIdentity", "IDENTITY_HEADERS_MAX", "IDENTITY_HEADER_NAME_MAX",
    "IDENTITY_HEADER_VALUE_MAX", "IDENTITY_DENIED_NAMES", "IDENTITY_DENIED_PREFIXES",
    "IDENTITY_PREFIX_EXCEPTIONS", "_HEADER_TOKEN_RE", "SCOPE_IDENTITY_ERROR",
    "SCOPE_IDENTITY_HEADERS_ERROR", "SCOPE_IDENTITY_DENIED_ERROR",
    "SCOPE_IDENTITY_DUPLICATE_ERROR", "_identity_name_ok", "_identity_value_ok",
    "_load_identity",
    "is_valid_identity_value"})  # T1.10(A)
T1_COMMIT = "3439083"  # the T1 commit (v1.80): base of the T1.10 hardening pass
T110_SCOPE_CHANGED = frozenset({
    "IDENTITY_DENIED_NAMES", "IDENTITY_DENIED_PREFIXES", "SCOPE_IDENTITY_DENIED_ERROR"})
T110_COMMIT = "96dc265"  # the T1.10 commit (v1.80.1): base of the T1.11 pass
T111_SCOPE_CHANGED = frozenset({"IDENTITY_DENIED_NAMES"})
T111_ADDED_NAMES = frozenset({
    "client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-cluster-client-ip"})
T1_HEAD = "fa63c4a"  # T2 (PLAN §T2.8): I688 pinned to the T1 range; T2 delta pinned by I701
CONFIG_AMENDED = frozenset({"build_policy", "render_scope_md"})  # T1 + T1.10(B)(C)
CONFIG_ADDED = frozenset({  # T1.10(B)
    "HUNTER_USERNAME_ENV_PATH", "HUNTER_USERNAME_ENV_REASON", "HunterUsernameEnvError"})
TESTS_ALLOWED = frozenset({
    "tests/test_scope_identity.py", "tests/test_availability_breaker.py",
    "tests/test_escalation_availability.py", "tests/test_escalation_notebook.py",
    "tests/test_hunter_toolbelt.py"})


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _require_base() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1 base is absent")


def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


def _names(*argv: str) -> set[str]:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return {line for line in out.stdout.decode("utf-8").splitlines() if line.strip()}


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I654 / I636 helper, copied locally)."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        segment = ast.get_source_segment(source, node)
        assert segment is not None
        for name in names:
            out[name] = hashlib.sha256(segment.encode("utf-8")).hexdigest()
    return out


def _imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return sorted(out)


def test_i688_only_scope_and_config_changed_under_src() -> None:
    _require_base()
    # MH1 (PLAN §MH1.8): re-bounded to the delivered T1 range, compensated by I715
    probe = _git("cat-file", "-e", f"{T1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1 head is absent")
    assert _names("diff", "--name-only", BASE, T1_HEAD, "--", "src/") <= {SCOPE_PY, CONFIG_PY}
    # CC1 (PLAN §CC1.8): the one module added since, compensated by I798
    new = _names("diff", "--name-only", "--diff-filter=AR", BASE, "--", "src/") | _names(
        "ls-files", "--others", "--exclude-standard", "--", "src/")
    # RE1 (PLAN §RE1.9): + exactly three modules, compensated by I814
    # BH73 (PLAN §BH73.7): + the NEW identity-carrier module (the free-hunt eyes' opt-in carrier)
    # BH85 (PLAN §BH85.2): + the NEW lanes package + the 3 lane skills + manifest
    assert new <= {"src/bughunter/orchestrator/run_control.py", "src/bughunter/memory/replay.py",
                   "src/bughunter/tools/proof.py", "src/bughunter/tools/replay.py",
                   "src/bughunter/tools/identity_carrier.py",
                   "src/bughunter/orchestrator/lanes/__init__.py",
                   "src/bughunter/orchestrator/lanes/schema.py",
                   "src/bughunter/orchestrator/lanes/registry.py",
                   "src/bughunter/orchestrator/lanes/router.py",
                   "src/bughunter/orchestrator/lanes/specialist.py",
                   "src/bughunter/orchestrator/lanes/dispatcher.py",
                   "src/bughunter/orchestrator/lanes/coverage.py",
                   "src/bughunter/skills/lanes/_lanes_manifest.json",
                   "src/bughunter/skills/lanes/INPV-01/SKILL.md",
                   "src/bughunter/skills/lanes/INPV-05/SKILL.md",
                   "src/bughunter/skills/lanes/AUTHZ-04/SKILL.md",
                   # BH90 (PLAN §BH90.x): + the 4 NEW lane skills
                   "src/bughunter/skills/lanes/INPV-12/SKILL.md",
                   "src/bughunter/skills/lanes/INPV-18/SKILL.md",
                   "src/bughunter/skills/lanes/CLNT-07/SKILL.md",
                   "src/bughunter/skills/lanes/INPV-05.6/SKILL.md"}


def test_i688_scope_py_amends_exactly_three_definitions_and_adds_the_frozen_names() -> None:
    _require_base()
    probe = _git("cat-file", "-e", f"{T1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1 head is absent")
    base_src = _show(SCOPE_PY)
    now_src = _show(SCOPE_PY, T1_HEAD)
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) - set(base) == SCOPE_ADDED
    assert set(base) <= set(now)
    assert {k: v for k, v in base.items() if k not in SCOPE_AMENDED} == {
        k: now[k] for k in base if k not in SCOPE_AMENDED}
    assert all(now[k] != base[k] for k in SCOPE_AMENDED)  # never stale
    assert _imports(now_src) == _imports(base_src)
    # T1.10(A) sub-check vs the T1 commit: only the three denylist definitions moved
    probe = _git("cat-file", "-e", f"{T1_COMMIT}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1 commit is absent")
    t1_src = _show(SCOPE_PY, T1_COMMIT)
    t1 = _definition_hashes(t1_src)
    assert set(now) - set(t1) == {"is_valid_identity_value"}
    assert set(t1) <= set(now)
    assert {k: v for k, v in t1.items() if k not in T110_SCOPE_CHANGED} == {
        k: now[k] for k in t1 if k not in T110_SCOPE_CHANGED}
    assert all(now[k] != t1[k] for k in T110_SCOPE_CHANGED)  # never stale
    assert _imports(now_src) == _imports(t1_src)
    # T1.11 sub-check vs the T1.10 commit: only the denylist set moved, by exactly 5 additions
    probe = _git("cat-file", "-e", f"{T110_COMMIT}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1.10 commit is absent")
    t110_src = _show(SCOPE_PY, T110_COMMIT)
    t110 = _definition_hashes(t110_src)
    assert set(now) == set(t110)
    assert {k: v for k, v in t110.items() if k not in T111_SCOPE_CHANGED} == {
        k: now[k] for k in t110 if k not in T111_SCOPE_CHANGED}
    assert all(now[k] != t110[k] for k in T111_SCOPE_CHANGED)  # never stale
    assert _imports(now_src) == _imports(t110_src)
    before = _denied_names_literal(t110_src)
    after = _denied_names_literal(now_src)
    assert before < after and after - before == T111_ADDED_NAMES
    assert after == IDENTITY_DENIED_NAMES


def _denied_names_literal(source: str) -> frozenset[str]:
    """The string literals of ``IDENTITY_DENIED_NAMES = frozenset({...})`` (no import, no eval)."""
    for node in ast.parse(source).body:
        if (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
                and node.target.id == "IDENTITY_DENIED_NAMES"):
            call = node.value
            assert isinstance(call, ast.Call) and len(call.args) == 1
            literal = call.args[0]
            assert isinstance(literal, ast.Set)
            names = [e.value for e in literal.elts if isinstance(e, ast.Constant)]
            assert len(names) == len(literal.elts) == len(set(names))
            assert all(isinstance(n, str) for n in names)
            return frozenset(str(n) for n in names)
    raise AssertionError("IDENTITY_DENIED_NAMES not found")


def test_i688_config_py_amends_only_build_policy() -> None:
    """Amended by T1.10(E): ``render_scope_md`` amended too, exactly three names added, one
    import added."""
    _require_base()
    base_src = _show(CONFIG_PY)
    # BH68 (PLAN §BH68.7): read at the BH68 base, compensated by I943
    now_src = _show(CONFIG_PY, "1fb6a16")
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) - set(base) == CONFIG_ADDED
    assert set(base) <= set(now)
    assert {k: v for k, v in base.items() if k not in CONFIG_AMENDED} == {
        k: now[k] for k in base if k not in CONFIG_AMENDED}
    assert all(now[k] != base[k] for k in CONFIG_AMENDED)  # never stale
    assert _imports(now_src) == sorted(
        _imports(base_src) + ["bughunter.security.scope.is_valid_identity_value"])


def test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged() -> None:
    _require_base()
    probe = _git("cat-file", "-e", f"{T1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1 head is absent")
    changed = _names("diff", "--name-only", BASE, T1_HEAD, "--", "tests/")
    assert changed <= TESTS_ALLOWED, changed - TESTS_ALLOWED
    quiet = _git("diff", "--quiet", BASE, "--", "tests/golden", "tests/fixtures",
                 "tests/conftest.py", "packaging",
                 # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
                 ":(exclude)packaging/systemd/README.md",
                 # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
                 ":(exclude)tests/golden/routing_single_card.json",
                 ":(exclude)tests/golden/burp_off.json",
                 ":(exclude)tests/golden/pipeline_idor_orchestration.json",
                 ":(exclude)tests/golden/campaign_report.md",
                 ":(exclude)tests/golden/campaign_report.json",
                 # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
                 ":(exclude)tests/golden/s4_state_files.json")
    assert quiet is not None and quiet.returncode == 0
    assert _names("ls-files", "--others", "--exclude-standard", "--", "tests/golden",
                  "tests/fixtures", "packaging") == set()
    # T1.10(D)(E): README.md left the --quiet list for this EXACT check (anchor + block only)
    readme_base = _show("README.md")
    assert readme_base.count(README_ANCHOR) == 1
    # CC1 (PLAN §CC1.8): read at the CC1 base, compensated by I798
    readme_now = _show("README.md", "f0e7a4a")
    assert readme_now == readme_base.replace(README_ANCHOR, README_ANCHOR + README_T110_BLOCK, 1)
    # MH1 (PLAN §MH1.8): re-bounded to the delivered T1 range, compensated by I715
    assert _names("diff", "--name-only", BASE, T1_HEAD, "--", "src/") <= {SCOPE_PY, CONFIG_PY}


README_ANCHOR = "`time_windows`, and `user_agent` (set with `bughunter user-agent`, see above).\n"
README_T110_BLOCK = """
Optional key `identity`: per-program attribution headers, forced on every request like the
User-Agent. Headers only: the User-Agent stays the top-level `user_agent`.

```json
{ "assets": ["*.acme.com"], "exclusions": [],
  "identity": { "headers": { "X-Bug-Bounty": "your-platform-username" } } }
```

At most 16 headers: each name an HTTP token, each value 1 to 256 printable ASCII characters.
On a same-name header `scope.json` wins over `BUGHUNTER_HUNTER_USERNAME`
(`X-Bughunter-Researcher`), which follows the same value rule (exit 2 otherwise). Refused
(`ScopeError`, nothing sent): `User-Agent`, credentials, framing, routing, forwarding and
client-IP headers (`Host`, `Via`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Client-IP`, \u2026),
conditionals (`If-*`), per-request headers and `X-Bughunter-*` other than
`X-Bughunter-Researcher`. `scope.md` lists them read-only.
"""


TRIPWIRE_EXCLUDES = {  # PLAN §T1.6: per-FILE excludes only, exactly these, per file
    "tests/test_availability_breaker.py": [":(exclude)src/bughunter/security/scope.py",
                                           ":(exclude)src/bughunter/config.py"],
    "tests/test_escalation_availability.py": [":(exclude)src/bughunter/security/scope.py",
                                              ":(exclude)src/bughunter/config.py"],
    "tests/test_escalation_notebook.py": [":(exclude)src/bughunter/security/scope.py"],
    "tests/test_hunter_toolbelt.py": [":(exclude)src/bughunter/security/scope.py",
                                      ":(exclude)src/bughunter/security/scope.py"],
}

TRIPWIRE_SITES = {"tests/test_availability_breaker.py": 1,
                  "tests/test_escalation_availability.py": 1,
                  "tests/test_escalation_notebook.py": 1, "tests/test_hunter_toolbelt.py": 3}
T110_MARKER = "# T1.10 (PLAN §T1.10(E)): README.md compensated by I688 (exact block)"
TRIPWIRE_SITES_T110 = {"tests/test_escalation_availability.py": 1,
                       "tests/test_availability_breaker.py": 1,
                       "tests/test_hunter_toolbelt.py": 1,
                       "tests/test_escalation_notebook.py": 0}


def test_i688_tripwire_touches_are_per_file_excludes_only() -> None:
    _require_base()
    # MH1 (PLAN §MH1.8): re-bounded to the delivered T1 range, compensated by I715
    probe = _git("cat-file", "-e", f"{T1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T1 head is absent")
    for rel, expected in TRIPWIRE_EXCLUDES.items():
        diff = _git("diff", "-U0", BASE, T1_HEAD, "--", rel)
        assert diff is not None and diff.returncode == 0, rel
        lines = diff.stdout.decode("utf-8").splitlines()
        added = [ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")]
        removed = [ln[1:] for ln in lines if ln.startswith("-") and not ln.startswith("---")]

        def excludes(chunk: list[str]) -> Counter[str]:
            return Counter(m for ln in chunk for m in re.findall(r'"(:\(exclude\)[^"]*)"', ln))

        # a re-punctuated existing line ("]" -> ",") shows as -/+: compare as multisets
        assert excludes(added) - excludes(removed) == Counter(expected), rel
        assert excludes(removed) - excludes(added) == Counter(), rel
        assert sum("# T1 (PLAN §T1.6): per-FILE, compensated by I688" in ln
                   for ln in added) == TRIPWIRE_SITES[rel], rel
        assert sum(T110_MARKER in ln for ln in added) == TRIPWIRE_SITES_T110[rel], rel
    assert set(TRIPWIRE_SITES_T110) == set(TRIPWIRE_EXCLUDES)


# === I689 reserved names extended (T1.10(A)) ==================================================

DENIED_MESSAGE_T110 = (
    "scope.json 'identity.headers' must not set User-Agent (use 'user_agent'), a credential, "
    "a framing, routing, forwarding or client-IP header, a conditional If-* header, a "
    "per-request header or a reserved X-Bughunter-* header")
# LITERAL names (never derived from the live set: removing one from the set must turn this red)
T110_NEW_NAMES = ["X-Client-IP", "True-Client-IP", "CF-Connecting-IP", "Fastly-Client-IP",
                  "X-Forwarded", "X-Original-Host", "Via", "Max-Forwards"]


def test_i689_denied_message_is_the_frozen_text() -> None:
    assert SCOPE_IDENTITY_DENIED_ERROR == DENIED_MESSAGE_T110


@pytest.mark.parametrize("name", T110_NEW_NAMES)
@pytest.mark.parametrize("casing", ["original", "upper", "title"])
def test_i689_new_reserved_names_are_refused_in_any_casing(name: str, casing: str) -> None:
    spelled = {"original": name, "upper": name.upper(), "title": name.title()}[casing]
    message = refused(headers_doc({"X-Test-Researcher": "alice-test", spelled: SECRET}))
    assert message == DENIED_MESSAGE_T110
    assert SECRET not in message


@pytest.mark.parametrize("name", ["If-Match", "If-None-Match", "If-Modified-Since",
                                  "If-Unmodified-Since", "If-Range", "IF-MATCH", "if-none-match"])
def test_i689_conditional_if_headers_are_refused(name: str) -> None:
    message = refused(headers_doc({name: SECRET}))
    assert message == DENIED_MESSAGE_T110
    assert SECRET not in message


@pytest.mark.parametrize("name", ["X-Forwarded", "x-forwarded", "X-Forwarded-For",
                                  "Forwarded", "X-Real-IP", "Via", "Max-Forwards"])
def test_i689_forwarding_and_routing_family_is_refused(name: str) -> None:
    message = refused(headers_doc({"X-Test-Researcher": "alice-test", name: SECRET}))
    assert message == DENIED_MESSAGE_T110
    assert SECRET not in message


@pytest.mark.parametrize("name", ["X-If-Test", "Iffy-Test", "X-Test-Via", "X-Client-IP-Test"])
def test_i689_near_misses_are_accepted(name: str) -> None:
    """Names compare EXACTLY; only the five prefixes are prefixes: no over-blocking."""
    assert parse_identity(headers_doc({name: "alice-test"})) == ScopeIdentity(
        headers=((name, "alice-test"),))


# --- T1.11 (v1.80.2): source-IP spoofing completed -------------------------------------------
# LITERAL names (never derived from the live set: removing one from the set must turn this red)
T111_NEW_NAMES = ["Client-IP", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr",
                  "X-Cluster-Client-IP"]


@pytest.mark.parametrize("name", T111_NEW_NAMES)
@pytest.mark.parametrize("casing", ["original", "upper", "lower"])
def test_i689_t111_source_ip_names_are_refused_in_any_casing(name: str, casing: str) -> None:
    spelled = {"original": name, "upper": name.upper(), "lower": name.lower()}[casing]
    message = refused(headers_doc({"X-Test-Researcher": "alice-test", spelled: SECRET}))
    assert message == DENIED_MESSAGE_T110 == SCOPE_IDENTITY_DENIED_ERROR
    assert SECRET not in message


@pytest.mark.parametrize("name", ["X-Remote-IP-Test", "X-Test-Client-IP", "Client-IP-Test",
                                  "X-Originating-IP-Test", "X-Remote-Addr-Test",
                                  "X-Test-Cluster-Client-IP"])
def test_i689_t111_near_misses_are_accepted(name: str) -> None:
    """The five T1.11 names compare EXACTLY (no prefix added): neighbours stay accepted."""
    assert parse_identity(headers_doc({name: "alice-test"})) == ScopeIdentity(
        headers=((name, "alice-test"),))


# === I690 a literal User-Agent is refused (N1) ================================================

LITERAL_UAS = ["User-Agent", "user-agent", "USER-AGENT", "uSeR-aGeNt"]


@pytest.mark.parametrize("name", LITERAL_UAS)
@pytest.mark.parametrize("alongside", [False, True], ids=["alone", "with-valid-header"])
def test_i690_literal_user_agent_is_refused_by_parse_and_load(
        tmp_path: Path, name: str, alongside: bool) -> None:
    headers = {"X-Test-Researcher": "alice-test"} if alongside else {}
    headers[name] = SECRET
    text = doc(headers_doc(headers))
    with pytest.raises(ScopeError) as parsed:
        parse_scope(text)
    path = tmp_path / "scope.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ScopeError) as loaded:
        load_scope(path)
    for info in (parsed, loaded):
        assert str(info.value) == SCOPE_IDENTITY_DENIED_ERROR
        assert SECRET not in str(info.value) and SECRET not in repr(info.value)


def test_i690_valid_identity_keeps_the_resolved_s9_user_agent(
        monkeypatch: pytest.MonkeyPatch) -> None:
    scope = a_scope({"headers": {"X-Test-Researcher": "alice-test"}}, user_agent=SCOPE_UA)
    policy = config.build_policy(scope)
    assert policy.required_user_agent == SCOPE_UA == config.resolve_user_agent(scope)[0]
    assert all(n.lower() != "user-agent" for n, _ in policy.required_headers)
    monkeypatch.setenv(UA_ENV, ENV_UA)
    scope = a_scope({"headers": {"X-Test-Researcher": "alice-test"}})
    assert config.build_policy(scope).required_user_agent == ENV_UA


# === I691 $BUGHUNTER_HUNTER_USERNAME validated fail-closed (hyp. 865) =========================

USERNAME_LINE = ("error: invalid config file $BUGHUNTER_HUNTER_USERNAME: environment variable "
                 "must be 1 to 256 printable ASCII characters without leading or trailing space\n")
CANARY = "UNCANARY4k"
USERNAME_INVALID = {
    **{f"{sid}-{where}": value
       for bad, sid in zip(SPLITTERS, SPLIT_IDS, strict=True)
       for where, value in (("middle", f"{CANARY}{bad}X-Injected: 1"),
                            ("end", f"{CANARY}{bad}"),
                            ("start", f"{bad}{CANARY}"))},
    "htab": f"{CANARY}\tz",
    "us-0x1f": f"{CANARY}\x1fz",
    "del-0x7f": f"{CANARY}\x7fz",
    "non-ascii": f"{CANARY}\u00e9",
    "leading-space": f" {CANARY}",
    "trailing-space": f"{CANARY} ",
    "257": (CANARY * 26)[:IDENTITY_HEADER_VALUE_MAX + 1],
}
USERNAME_VALID = {"alice-test": "alice-test", "1": "Z",
                  "256": (CANARY * 26)[:IDENTITY_HEADER_VALUE_MAX], "inner-space": "alice test"}


def set_username(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """``os.environ`` refuses an embedded NUL (``ValueError``): for that value only, the process
    environment is replaced by a dict copy for the test (build_policy reads ``os.environ``)."""
    if "\x00" in value:
        monkeypatch.setattr(os, "environ", {**os.environ, USERNAME_ENV: value})
    else:
        monkeypatch.setenv(USERNAME_ENV, value)


def test_i691_the_frozen_contract() -> None:
    assert Path("$BUGHUNTER_HUNTER_USERNAME") == config.HUNTER_USERNAME_ENV_PATH
    assert config.HUNTER_USERNAME_ENV_REASON == (
        "environment variable must be 1 to 256 printable ASCII characters without leading or "
        "trailing space")
    assert issubclass(config.HunterUsernameEnvError, config.ConfigFileError)
    assert list(inspect.signature(config.HunterUsernameEnvError).parameters) == []
    with pytest.raises(TypeError):
        config.HunterUsernameEnvError("value")  # type: ignore[call-arg]
    exc = config.HunterUsernameEnvError()
    assert vars(exc) == {"path": config.HUNTER_USERNAME_ENV_PATH,
                         "reason": config.HUNTER_USERNAME_ENV_REASON}
    assert f"error: {exc}\n" == USERNAME_LINE
    assert len(USERNAME_INVALID["257"]) == IDENTITY_HEADER_VALUE_MAX + 1
    assert len(USERNAME_VALID["256"]) == IDENTITY_HEADER_VALUE_MAX
    assert len(USERNAME_INVALID) == 12 + 7


def test_i691_the_rule_is_the_identity_value_rule() -> None:
    for value in [*USERNAME_INVALID.values(), *USERNAME_VALID.values(), "", 1, None]:
        assert is_valid_identity_value(value) is _identity_value_ok(value)
    assert "is_valid_identity_value(username)" in inspect.getsource(config.build_policy)


@pytest.mark.parametrize("value", list(USERNAME_INVALID.values()), ids=list(USERNAME_INVALID))
def test_i691_an_invalid_username_is_refused_without_its_value(
        monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    set_username(monkeypatch, value)
    assert os.environ.get(USERNAME_ENV) == value
    scopes = [None, a_scope(with_identity=False),
              a_scope({"headers": {"X-Test-Researcher": "alice-test"}}),
              # the scope OVERRIDES the env header: the env value is validated all the same
              a_scope({"headers": {"X-Bughunter-Researcher": "bob-test"}})]
    for scope in scopes:
        with pytest.raises(config.HunterUsernameEnvError) as info:
            config.build_policy(scope)
        exc = info.value
        assert isinstance(exc, config.ConfigFileError)
        for text in (str(exc), repr(exc), str(exc.path), exc.reason, *map(str, exc.args)):
            assert CANARY not in text and value not in text
        assert vars(exc) == {"path": config.HUNTER_USERNAME_ENV_PATH,
                             "reason": config.HUNTER_USERNAME_ENV_REASON}


@pytest.mark.parametrize("value", list(USERNAME_VALID.values()), ids=list(USERNAME_VALID))
def test_i691_a_valid_username_becomes_the_researcher_header(
        monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv(USERNAME_ENV, value)
    assert config.build_policy(None).required_headers == [("X-Bughunter-Researcher", value)]
    assert config.build_policy(a_scope(with_identity=False)) == hand_built(
        [("X-Bughunter-Researcher", value)])


@pytest.mark.parametrize("env", ["", None], ids=["empty", "unset"])
def test_i691_empty_or_unset_username_adds_nothing(monkeypatch: pytest.MonkeyPatch,
                                                    env: str | None) -> None:
    if env is not None:
        monkeypatch.setenv(USERNAME_ENV, env)
    assert config.build_policy(None).required_headers == []
    assert config.build_policy(a_scope(with_identity=False)) == hand_built([])


@pytest.fixture
def cli_ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A virgin CWD and a workspace whose scope.json exists; the username env is invalid."""
    monkeypatch.chdir(tmp_path)
    write_ws_scope({"assets": [TARGET], "exclusions": []})
    monkeypatch.setenv(USERNAME_ENV, USERNAME_INVALID["CRLF-middle"])
    return tmp_path


def test_i691_main_recon_exits_2_at_the_exact_line(
        cli_ws: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise OSError("network disabled in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    capsys.readouterr()
    assert main(["recon", TARGET]) == 2
    out = capsys.readouterr()
    assert (out.out, out.err) == ("", USERNAME_LINE)
    assert list(cli_ws.rglob("endpoints.jsonl")) == []


def test_i691_mcp_serve_exits_2_before_any_json_rpc(
        cli_ws: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.2)
    try:
        port = srv.getsockname()[1]
        write_ws_scope({"assets": [TARGET, f"http://127.0.0.1:{port}/"], "exclusions": []})
        monkeypatch.setattr("sys.stdin", None)               # never read: no JSON-RPC at all
        capsys.readouterr()
        assert main(["mcp", "serve", TARGET]) == 2
        out = capsys.readouterr()
        assert (out.out, out.err) == ("", USERNAME_LINE)
        with pytest.raises(TimeoutError):
            srv.accept()                                     # zero connection received
    finally:
        srv.close()


# === I692 scope.md lists identity read-only, ONLY when set (T1.10(C)) =========================

RESOLVED_UA: tuple[str, config.UaSource] = (SCOPE_UA, "scope")
IDENTITY_SECTION = [
    "",
    "## Identity headers (2, read-only)",
    "~~~text",
    '"X-Test-Researcher": "alice-test"',
    '"x-test-program": "say \\"hi\\" \\\\ bye"',
    "~~~",
    "set in scope.json `identity.headers` (editing this file has no effect)",
]
WITHOUT_IDENTITY_MD = (
    "<!-- Generated from scope.json by bughunter. Do not edit: scope.json is authoritative. -->\n"
    "# Scope\n"
    "\n"
    "## Assets (1)\n"
    "~~~text\n"
    'DOMAIN "shop.example"\n'
    "~~~\n"
    "\n"
    "## Exclusions (2)\n"
    "~~~text\n"
    '"admin.shop.example"\n'
    '"https://shop.example/private"\n'
    "~~~\n"
    "\n"
    "## Time windows (1)\n"
    "~~~text\n"
    "09:00-18:00 UTC\n"
    "~~~\n"
    "\n"
    "## User-Agent (read-only)\n"
    "~~~text\n"
    '"scope-ua/1.0 (+test)"\n'
    "~~~\n"
    "source: scope\n"
    "set with `bughunter user-agent <target> --set <UA>` (stored in scope.json; editing this "
    "file has no effect)\n")


def identity_scope() -> Scope:
    return a_scope({"headers": {"X-Test-Researcher": "alice-test",
                                "x-test-program": 'say "hi" \\ bye'}})


def test_i692_section_is_exact_and_placed_before_the_user_agent() -> None:
    lines = config.render_scope_md(identity_scope(), RESOLVED_UA).split("\n")
    start = lines.index("## Identity headers (2, read-only)") - 1
    assert lines[start:start + len(IDENTITY_SECTION)] == IDENTITY_SECTION
    assert lines.index("## Time windows (1)") < start
    assert lines.index("## Exclusions (2)") < start
    assert start + len(IDENTITY_SECTION) == lines.index("## User-Agent (read-only)") - 1
    assert sum(ln.startswith("## ") for ln in lines[lines.index("## User-Agent (read-only)"):]
               ) == 1  # the User-Agent stays LAST


def test_i692_render_is_pure_and_backward_compatible() -> None:
    scope = identity_scope()
    with_md = config.render_scope_md(scope, RESOLVED_UA)
    assert with_md == config.render_scope_md(scope, RESOLVED_UA)
    without = dataclasses.replace(scope, identity=None)
    assert with_md.count("\n".join(IDENTITY_SECTION) + "\n") == 1
    assert with_md.replace("\n".join(IDENTITY_SECTION) + "\n", "", 1) == config.render_scope_md(
        without, RESOLVED_UA)
    assert config.render_scope_md(without, RESOLVED_UA) == WITHOUT_IDENTITY_MD
    assert config.render_scope_md(a_scope(with_identity=False), RESOLVED_UA) == (
        WITHOUT_IDENTITY_MD)
    assert "Identity" not in WITHOUT_IDENTITY_MD


@pytest.mark.parametrize("identity", [None, {}, {"headers": {}}], ids=["null", "{}", "empty"])
def test_i692_empty_identity_renders_no_section(identity: Any) -> None:
    assert config.render_scope_md(a_scope(identity), RESOLVED_UA) == WITHOUT_IDENTITY_MD


def test_i692_write_scope_view_writes_the_section(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(USERNAME_ENV, "alice-env")  # the env header is NOT part of the view
    block = {"headers": {"X-Test-Researcher": "alice-test"}}
    write_ws_scope({"assets": [TARGET], "exclusions": [], "identity": block})
    scope = load_scope(config.scope_path(TARGET))
    assert config.write_scope_view(TARGET, scope) is True
    text = config.scope_view_path(TARGET).read_text(encoding="utf-8")
    assert "\n## Identity headers (1, read-only)\n~~~text\n" \
           '"X-Test-Researcher": "alice-test"\n~~~\n' \
           "set in scope.json `identity.headers` (editing this file has no effect)\n" in text
    assert "alice-env" not in text
    assert text.index("## Identity headers") < text.index("## User-Agent (read-only)")
