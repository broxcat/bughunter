"""T1 (multihost-t1-identity, PLAN §T1): per-program identity headers in ``scope.json``.

``identity.headers`` is parsed fail-closed by ``security/scope.py`` (I684, I685) and merged into
``ExecutionPolicy.required_headers`` by ``config.build_policy`` with the SCOPE winning a
case-insensitive collision over the env-derived ``X-Bughunter-Researcher`` (I686); the unchanged
consumers (``ScopeGuard.identify``, ``ReconIdentity.header_args``) carry them (I687); the change
is confined to the two declared source files (I688). Generic FAKE values only, no network.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from bughunter import config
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
    assert [f.name for f in dataclasses.fields(Scope)][-1] == "identity"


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
    assert frozenset({
        "user-agent", "host", "transfer-encoding", "connection", "keep-alive", "upgrade", "te",
        "trailer", "expect", "cookie", "authorization", "origin", "referer", "accept",
        "accept-encoding", "range", "forwarded", "x-real-ip", "x-original-url", "x-rewrite-url",
        "x-http-method-override", "x-http-method", "x-method-override", "x-host",
    }) == IDENTITY_DENIED_NAMES
    assert len(IDENTITY_DENIED_NAMES) == 24
    assert IDENTITY_DENIED_PREFIXES == ("content-", "proxy-", "x-forwarded-", "x-bughunter-")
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
    "_load_identity"})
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


def _show(rel: str) -> str:
    shown = _git("show", f"{BASE}:{rel}")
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
    assert _names("diff", "--name-only", BASE, "--", "src/") <= {SCOPE_PY, CONFIG_PY}
    assert _names("diff", "--name-only", "--diff-filter=AR", BASE, "--", "src/") == set()
    assert _names("ls-files", "--others", "--exclude-standard", "--", "src/") == set()


def test_i688_scope_py_amends_exactly_three_definitions_and_adds_the_frozen_names() -> None:
    _require_base()
    base_src = _show(SCOPE_PY)
    now_src = (REPO / SCOPE_PY).read_text(encoding="utf-8")
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) - set(base) == SCOPE_ADDED
    assert set(base) <= set(now)
    assert {k: v for k, v in base.items() if k not in SCOPE_AMENDED} == {
        k: now[k] for k in base if k not in SCOPE_AMENDED}
    assert all(now[k] != base[k] for k in SCOPE_AMENDED)  # never stale
    assert _imports(now_src) == _imports(base_src)


def test_i688_config_py_amends_only_build_policy() -> None:
    _require_base()
    base_src = _show(CONFIG_PY)
    now_src = (REPO / CONFIG_PY).read_text(encoding="utf-8")
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert sorted(now) == sorted(base)
    assert {k: v for k, v in now.items() if k != "build_policy"} == {
        k: v for k, v in base.items() if k != "build_policy"}
    assert now["build_policy"] != base["build_policy"]
    assert _imports(now_src) == _imports(base_src)


def test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged() -> None:
    _require_base()
    changed = _names("diff", "--name-only", BASE, "--", "tests/")
    untracked = _names("ls-files", "--others", "--exclude-standard", "--", "tests/")
    assert changed | untracked <= TESTS_ALLOWED, (changed | untracked) - TESTS_ALLOWED
    quiet = _git("diff", "--quiet", BASE, "--", "tests/golden", "tests/fixtures",
                 "tests/conftest.py", "README.md", "packaging")
    assert quiet is not None and quiet.returncode == 0
    assert _names("ls-files", "--others", "--exclude-standard", "--", "tests/golden",
                  "tests/fixtures", "packaging") == set()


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


def test_i688_tripwire_touches_are_per_file_excludes_only() -> None:
    _require_base()
    for rel, expected in TRIPWIRE_EXCLUDES.items():
        diff = _git("diff", "-U0", BASE, "--", rel)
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
