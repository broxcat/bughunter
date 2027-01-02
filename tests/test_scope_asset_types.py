"""T2 (multihost-t2-asset-types, BH-22, PLAN §T2): typed assets in ``scope.json``.

An ``assets`` entry is a bare string (scanned exactly as in v1.80.2, I693) or an object
``{"asset", "type", "value"?}``: ONLY ``web`` / ``api`` are scanned (I694), every other type is
dropped AT LOAD and recorded in ``Scope.dropped`` (mobile I695/I696, unknown I697), never handed
to :func:`detect_scope_asset` (I699). Malformed entries fail closed with fixed messages that
never echo the value (I698). ``value`` is stored, not wired (I700). Perimeter pinned by I701.
Generic FAKE values only (``example.test``, ``*.acme.example``, ``com.acme.app``), no network.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import json
import os
import subprocess
import sys
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bughunter import config
from bughunter.security import ScopeError, ScopeGuard
from bughunter.security import scope as scope_mod
from bughunter.security.policy import FALLBACK_USER_AGENT
from bughunter.security.scope import (
    ASSET_TEXT_MAX,
    ASSET_TYPES_NOT_SCANNABLE,
    ASSET_TYPES_SCANNABLE,
    ASSET_VALUES,
    DROP_TYPE_NOT_SCANNABLE,
    DROP_TYPE_UNKNOWN,
    SCOPE_ASSET_ENTRY_ERROR,
    SCOPE_ASSET_OBJECT_ERROR,
    SCOPE_ASSET_TYPE_ERROR,
    SCOPE_ASSET_VALUE_ERROR,
    SCOPE_UA_ERROR,
    DroppedAsset,
    Scope,
    ScopeAsset,
    detect_scope_asset,
    load_scope,
    parse_scope,
)

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
BASE = "fa63c4a"  # the T2 tranche base (v1.80.2)
SCOPE_PY = "src/bughunter/security/scope.py"
BUNDLE = "com.acme.app"  # a FAKE bundle id that looks like a host
CANARY = "CANARYq7x"  # must never be echoed by an error message
TARGET = "shop.example"


@pytest.fixture(autouse=True)
def _clean_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No ambient ``BUGHUNTER_*`` variable; the workspace root is in tmp_path."""
    for var in [v for v in os.environ if v.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


def doc(*assets: Any, **extra: Any) -> str:
    body: dict[str, Any] = {"assets": list(assets), "exclusions": []}
    body.update(extra)
    return json.dumps(body)


def typed(asset: Any, kind: Any, value: Any = None, *, with_value: bool = False) -> dict[str, Any]:
    entry: dict[str, Any] = {"asset": asset, "type": kind}
    if with_value or value is not None:
        entry["value"] = value
    return entry


def refused(*assets: Any, **extra: Any) -> str:
    with pytest.raises(ScopeError) as info:
        parse_scope(doc(*assets, **extra))
    exc = info.value
    message = str(exc)
    assert CANARY not in message
    assert CANARY not in repr(exc)
    assert all(CANARY not in str(a) for a in exc.args)
    return message


# === I693 bare strings byte-identical to fa63c4a (git) =======================================


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _require_base() -> None:
    probe = _git("cat-file", "-e", f"{BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T2 base is absent")


def _show(rel: str, rev: str = BASE) -> str:
    shown = _git("show", f"{rev}:{rel}")
    assert shown is not None and shown.returncode == 0, rel
    return shown.stdout.decode("utf-8")


@pytest.fixture(scope="module")
def old() -> Iterator[types.ModuleType]:
    """The fa63c4a ``security/scope.py`` executed in a throwaway module."""
    _require_base()
    name = "bughunter.security._scope_fa63c4a"
    module = types.ModuleType(name)
    module.__package__ = "bughunter.security"
    sys.modules[name] = module
    try:
        exec(compile(_show(SCOPE_PY), f"<{BASE}:{SCOPE_PY}>", "exec"), module.__dict__)
        yield module
    finally:
        sys.modules.pop(name, None)


BARE_ASSETS = [
    "example.test",  # DOMAIN
    "api.example.test",  # SUBDOMAIN
    "intranet",  # HOSTNAME
    "*.acme.example",  # WILDCARD_DOMAIN
    "https://app.example.test:8443/x/",  # URL with port and path
    "http://APP.example.test/",  # URL, upper-case host
    "192.0.2.7",  # IP
    "2001:db8::1",  # IPv6
    "192.0.2.0/24",  # CIDR
    "2001:db8::/32",  # IPv6 CIDR
    BUNDLE,  # host-like bare string: scanned (it is untyped)
    "  example.test  ",
    r"\*.acme.example",
]
BARE_DOCS = [
    doc(*BARE_ASSETS),
    doc("example.test", "example.test", "*.acme.example"),  # duplicates kept
    doc(),
    json.dumps({"exclusions": ["admin.example.test"]}),  # assets absent
    json.dumps({}),
    doc(*BARE_ASSETS[:4], exclusions=["admin.example.test", "https://example.test/private"],
        time_windows=[{"start": "09:00", "end": "18:00", "tz": "UTC"}],
        user_agent="scope-ua/1.0 (+test)",
        identity={"headers": {"X-Test-Researcher": "alice-test"}}),
    doc("example.test", identity=None, user_agent=None, time_windows=[]),
]
BARE_INVALID = ["", "   ", "a b", "https://", "192.0.2.0/99", "example.test/x", "a\\b",
                "https://u:p@example.test/", "https://example.test/?q=1", "x" * 2049]


def _common_fields(scope: Any) -> dict[str, Any]:
    return {
        "assets": [(a.original, a.normalized, a.fmt, a.hostname, a.executable)
                   for a in scope.assets],
        "exclusions": scope.exclusions, "time_windows": scope.time_windows,
        "user_agent": scope.user_agent,
        "identity": None if scope.identity is None else scope.identity.headers,
    }


@pytest.mark.parametrize("text", BARE_DOCS)
def test_i693_bare_string_scope_is_byte_identical_to_the_base(old: types.ModuleType,
                                                              text: str) -> None:
    new_scope, old_scope = parse_scope(text), old.parse_scope(text)
    assert repr(new_scope) == repr(old_scope)
    assert _common_fields(new_scope) == _common_fields(old_scope)
    assert [f.name for f in dataclasses.fields(old_scope)] == [
        f.name for f in dataclasses.fields(new_scope)][:-1]
    assert new_scope.dropped == ()
    assert all(a.asset_type is None and a.value is None for a in new_scope.assets)
    assert [repr(a) for a in new_scope.assets] == [repr(a) for a in old_scope.assets]


@pytest.mark.parametrize("bad", BARE_INVALID)
def test_i693_invalid_bare_strings_raise_the_same_message(old: types.ModuleType,
                                                          bad: str) -> None:
    with pytest.raises(ScopeError) as new_info:
        parse_scope(doc(bad))
    with pytest.raises(old.ScopeError) as old_info:
        old.parse_scope(doc(bad))
    assert str(new_info.value) == str(old_info.value)


def test_i693_bare_scope_equals_keyword_and_positional_construction() -> None:
    assets = [detect_scope_asset("example.test")]
    scope = parse_scope(doc("example.test"))
    assert scope == Scope(assets=assets, exclusions=[])
    assert scope == Scope(assets, [], (), None)
    assert ScopeAsset("example.test", "example.test", "DOMAIN", "example.test", True) == \
        assets[0]


def test_i693_load_scope_file_equals_parse_scope_text(tmp_path: Path) -> None:
    text = doc("example.test", typed("api.example.test", "api", "high"),
               typed(BUNDLE, "mobile-ios"))
    path = tmp_path / "scope.json"
    path.write_text(text, encoding="utf-8")
    assert load_scope(path) == parse_scope(text)
    assert load_scope(path).dropped == parse_scope(text).dropped != ()


# === I694 web / api scanned, value stored ====================================================

SCANNED_STRINGS = ["example.test", "*.acme.example", "https://app.example.test/x/", "192.0.2.7",
                   "192.0.2.0/24"]
VALUE_CASES: list[tuple[Any, bool]] = [(None, False), (None, True), ("critical", True),
                                       ("high", True), ("medium", True), ("low", True)]
VALUE_IDS = ["absent", "null", "critical", "high", "medium", "low"]
PROBE_HOSTS = ["example.test", "www.example.test", "a.acme.example", "acme.example",
               "app.example.test", "192.0.2.7", "192.0.2.9", "198.51.100.1", BUNDLE]
PROBE_URLS = ["https://example.test/", "https://a.acme.example/p", "https://app.example.test/x/y",
              "https://app.example.test/other", "http://192.0.2.7/", "https://192.0.2.9/",
              f"https://{BUNDLE}/"]


@pytest.mark.parametrize("kind", ["web", "api"])
@pytest.mark.parametrize(("value", "with_value"), VALUE_CASES, ids=VALUE_IDS)
@pytest.mark.parametrize("text", SCANNED_STRINGS)
def test_i694_web_and_api_are_scanned_with_the_value_stored(kind: str, value: Any,
                                                            with_value: bool, text: str) -> None:
    scope = parse_scope(doc(typed(text, kind, value, with_value=with_value)))
    bare = parse_scope(doc(text))
    assert scope.dropped == ()
    assert len(scope.assets) == 1
    asset = scope.assets[0]
    assert asset == dataclasses.replace(detect_scope_asset(text), asset_type=kind, value=value)
    assert asset.asset_type == kind
    assert asset.value == value
    plain = bare.assets[0]
    assert (asset.original, asset.normalized, asset.fmt, asset.hostname, asset.executable) == (
        plain.original, plain.normalized, plain.fmt, plain.hostname, plain.executable)
    assert [scope.allows_host(h) for h in PROBE_HOSTS] == [bare.allows_host(h)
                                                            for h in PROBE_HOSTS]
    assert [scope.allows_url(u) for u in PROBE_URLS] == [bare.allows_url(u) for u in PROBE_URLS]
    assert any(scope.allows_host(h) for h in PROBE_HOSTS) or any(
        scope.allows_url(u) for u in PROBE_URLS)


def test_i694_document_order_is_kept_in_a_mixed_scope() -> None:
    scope = parse_scope(doc(
        "example.test",
        typed("api.example.test", "api", "high"),
        typed(BUNDLE, "mobile-android", "medium"),
        typed("https://app.example.test/", "web"),
        "*.acme.example",
        typed(BUNDLE, "mobile-ios"),
    ))
    assert [(a.original, a.asset_type, a.value) for a in scope.assets] == [
        ("example.test", None, None), ("api.example.test", "api", "high"),
        ("https://app.example.test/", "web", None), ("*.acme.example", None, None)]
    assert scope.dropped == (
        DroppedAsset(BUNDLE, "mobile-android", "medium", "type-not-scannable"),
        DroppedAsset(BUNDLE, "mobile-ios", None, "type-not-scannable"))
    assert not scope.allows_host(BUNDLE)


@pytest.mark.parametrize("near", ["web-app", "webapp", "apis"])
def test_i694_near_miss_types_are_not_scanned(near: str) -> None:
    scope = parse_scope(doc(typed("example.test", near)))
    assert scope.assets == []
    assert scope.dropped == (DroppedAsset("example.test", near, None, "type-unknown"),)
    assert not scope.allows_host("example.test")


@pytest.mark.parametrize("cased", ["Web", "WEB", "Api", "API"])
def test_i694_miscased_scannable_type_is_refused_not_scanned(cased: str) -> None:
    assert refused(typed("example.test", cased)) == SCOPE_ASSET_TYPE_ERROR


def test_i694_typed_scope_repr_hides_the_new_fields() -> None:
    typed_scope = parse_scope(doc(typed("example.test", "web", "low"), typed(BUNDLE, "mobile-ios")))
    bare_scope = parse_scope(doc("example.test"))
    assert repr(typed_scope) == repr(bare_scope)
    assert typed_scope != bare_scope  # the new fields still take part in equality


# === I695 mobile dropped and recorded ========================================================

MOBILE = ["mobile-ios", "mobile-android"]


@pytest.mark.parametrize("kind", MOBILE)
@pytest.mark.parametrize(("value", "with_value"), VALUE_CASES, ids=VALUE_IDS)
def test_i695_mobile_is_absent_from_assets_and_recorded(kind: str, value: Any,
                                                        with_value: bool) -> None:
    scope = parse_scope(doc(typed(BUNDLE, kind, value, with_value=with_value)))
    assert scope.assets == []
    assert scope.dropped == (DroppedAsset(BUNDLE, kind, value, DROP_TYPE_NOT_SCANNABLE),)
    assert scope.dropped[0].reason == "type-not-scannable"


def test_i695_dropped_keeps_document_order_and_the_text_as_written() -> None:
    scope = parse_scope(doc(
        typed(BUNDLE, "mobile-ios"),
        typed("  Com.Acme.App  ", "mobile-android", "low"),
        typed("Acme app (beta)", "mobile-ios", "critical"),
    ))
    assert scope.assets == []
    assert scope.dropped == (
        DroppedAsset("com.acme.app", "mobile-ios", None, "type-not-scannable"),
        DroppedAsset("  Com.Acme.App  ", "mobile-android", "low", "type-not-scannable"),
        DroppedAsset("Acme app (beta)", "mobile-ios", "critical", "type-not-scannable"))
    assert all(type(d) is DroppedAsset for d in scope.dropped)
    assert isinstance(scope.dropped, tuple)


def test_i695_an_all_mobile_scope_has_no_asset() -> None:
    scope = parse_scope(doc(*(typed(BUNDLE, k) for k in MOBILE)))
    assert scope.assets == []
    assert len(scope.dropped) == 2
    assert [d.asset_type for d in scope.dropped] == MOBILE


# === I696 a host-like mobile asset is never a host ===========================================

HOSTLIKE = [BUNDLE, "*.acme.example", f"https://{BUNDLE}/", "192.0.2.7"]
HOSTLIKE_PROBES = [BUNDLE, "a.acme.example", "192.0.2.7"]


@pytest.mark.parametrize("kind", MOBILE)
@pytest.mark.parametrize("text", HOSTLIKE)
def test_i696_host_like_mobile_is_never_a_host(kind: str, text: str) -> None:
    scope = parse_scope(doc(typed(text, kind, "critical")))
    assert scope.assets == []
    assert not any(scope.allows_host(h) for h in HOSTLIKE_PROBES)
    assert not scope.allows_url(f"https://{BUNDLE}/")
    assert not scope.allows_url("https://a.acme.example/")
    guard = ScopeGuard(scope.assets, config.build_policy(scope))
    decision = guard.check_host(BUNDLE)
    assert decision.allow is False
    assert decision.reason == "OUT_OF_SCOPE"
    assert not guard.covers_url(f"https://{BUNDLE}/")
    assert not guard.covers_url("https://a.acme.example/")
    assert config.seed_urls(scope) == []
    rendered = config.render_scope_md(scope, (FALLBACK_USER_AGENT, "fallback"))
    # BH31 (PLAN §BH31.5): shown ONCE, as a dropped entry, and nowhere else in the view
    line = f"{json.dumps(text)} type={kind} reason=type-not-scannable"
    assert rendered.split("\n").count(line) == 1
    elsewhere = rendered.replace(line, "")
    assert BUNDLE not in elsewhere
    assert text not in elsewhere


def test_i696_contrast_the_same_bare_string_is_a_host() -> None:
    scope = parse_scope(doc(BUNDLE))
    assert scope.allows_host(BUNDLE)
    assert scope.allows_url(f"https://{BUNDLE}/")
    guard = ScopeGuard(scope.assets, config.build_policy(scope))
    assert guard.check_host(BUNDLE).allow is True
    assert guard.covers_url(f"https://{BUNDLE}/")
    assert config.seed_urls(scope) != []
    assert BUNDLE in config.render_scope_md(scope, (FALLBACK_USER_AGENT, "fallback"))


def test_i696_mobile_next_to_a_scanned_asset_stays_out() -> None:
    scope = parse_scope(doc("example.test", typed(BUNDLE, "mobile-android"),
                            typed(BUNDLE, "mobile-ios")))
    guard = ScopeGuard(scope.assets, config.build_policy(scope))
    assert guard.check_host("example.test").allow is True
    assert guard.check_host(BUNDLE).allow is False
    assert BUNDLE not in " ".join(config.seed_urls(scope))


# === I697 unknown type => default-deny =======================================================

UNKNOWN = ["other", "source-code", "executable", "hardware", "web-app", "webapp", "apis", "a",
           "a" + "b" * 31, "mobile", "ios", "android", "mobile-ios-x", "web2", "api-"]


@pytest.mark.parametrize("kind", UNKNOWN)
@pytest.mark.parametrize("text", [BUNDLE, "example.test", "*.acme.example", "192.0.2.7"])
def test_i697_unknown_type_is_dropped_as_unknown(kind: str, text: str) -> None:
    scope = parse_scope(doc(typed(text, kind)))
    assert scope.assets == []
    assert scope.dropped == (DroppedAsset(text, kind, None, DROP_TYPE_UNKNOWN),)
    assert scope.dropped[0].reason == "type-unknown"
    assert not any(scope.allows_host(h) for h in [*HOSTLIKE_PROBES, "example.test"])


def test_i697_the_two_reasons_are_distinguished() -> None:
    scope = parse_scope(doc(typed(BUNDLE, "mobile-ios"), typed(BUNDLE, "other"),
                            typed(BUNDLE, "mobile-android")))
    assert [d.reason for d in scope.dropped] == [
        "type-not-scannable", "type-unknown", "type-not-scannable"]


def test_i697_frozen_constants_are_literal() -> None:
    assert frozenset({"web", "api"}) == ASSET_TYPES_SCANNABLE
    assert frozenset({"mobile-ios", "mobile-android"}) == ASSET_TYPES_NOT_SCANNABLE
    assert ASSET_VALUES == ("critical", "high", "medium", "low")
    assert DROP_TYPE_NOT_SCANNABLE == "type-not-scannable"
    assert DROP_TYPE_UNKNOWN == "type-unknown"
    assert ASSET_TEXT_MAX == 2048
    assert not ASSET_TYPES_SCANNABLE & ASSET_TYPES_NOT_SCANNABLE


# === I698 malformed => ScopeError, fixed message, no echo ====================================

ENTRY_MESSAGE = "scope.json 'assets' entries must be strings or objects"
OBJECT_MESSAGE = (
    "scope.json 'assets' objects must have the keys 'asset' and 'type', optionally 'value' and "
    "'tls', and nothing else; 'asset' must be a non-blank printable string of at most 2048 "
    "characters")  # 'tls': BH72 (PLAN §BH72.15)
TYPE_MESSAGE = (
    "scope.json 'assets' object 'type' must be a lower-case token of 1 to 32 characters "
    "(a-z, 0-9, '-', starting with a letter); only 'web' and 'api' are scanned")
VALUE_MESSAGE = (
    "scope.json 'assets' object 'value' must be 'critical', 'high', 'medium' or 'low' when set")


def test_i698_the_four_messages_are_the_frozen_text() -> None:
    assert SCOPE_ASSET_ENTRY_ERROR == ENTRY_MESSAGE
    assert SCOPE_ASSET_OBJECT_ERROR == OBJECT_MESSAGE
    assert SCOPE_ASSET_TYPE_ERROR == TYPE_MESSAGE
    assert SCOPE_ASSET_VALUE_ERROR == VALUE_MESSAGE


@pytest.mark.parametrize("entry", [1, 1.5, True, False, None, [], ["example.test"], [CANARY],
                                   [{"asset": CANARY, "type": "web"}]],
                         ids=["int", "float", "true", "false", "null", "empty-list", "list",
                              "canary-list", "nested-object"])
def test_i698_non_string_non_object_entry_is_refused(entry: Any) -> None:
    assert refused(entry) == ENTRY_MESSAGE
    assert refused("example.test", entry) == ENTRY_MESSAGE


OBJECT_CASES: list[Any] = [
    {},
    {"asset": f"{CANARY}.example.test"},
    {"type": "web"},
    {"asset": BUNDLE},
    {"asset": "example.test", "value": "high"},
    {"value": "high"},
    {"asset": "example.test", "type": "web", "note": CANARY},
    {"asset": "example.test", "type": "web", "Type": "web"},
    {"asset": "example.test", "type": "web", CANARY: "x"},
    {"Asset": "example.test", "type": "web"},
]


@pytest.mark.parametrize("entry", OBJECT_CASES)
def test_i698_object_with_missing_or_unknown_keys_is_refused(entry: Any) -> None:
    assert refused(entry) == OBJECT_MESSAGE


@pytest.mark.parametrize("entry", [{"asset": BUNDLE}, {"asset": "example.test", "value": "high"}])
def test_i698_object_without_type_is_never_a_bare_string(entry: Any) -> None:
    with pytest.raises(ScopeError):
        parse_scope(doc(entry))
    assert parse_scope(doc(entry["asset"])).allows_host(entry["asset"])  # contrast


BAD_ASSET_TEXT: list[Any] = [
    1, 1.5, True, None, [CANARY], {CANARY: CANARY}, "", "   ", "\t",
    CANARY + "a" * (ASSET_TEXT_MAX + 1 - len(CANARY)),
    f"{CANARY}\napp", f"{CANARY}\rapp", f"{CANARY}\tapp", f"{CANARY}\x00app",
    f"{CANARY}\x7fapp", f"{CANARY}\x1bapp", f"{CANARY}\u2028app", f"{CANARY}\x85app",
    f"{CANARY}.example.test\n",
]


@pytest.mark.parametrize("kind", ["web", "api", "mobile-ios", "other"])
@pytest.mark.parametrize("text", BAD_ASSET_TEXT)
def test_i698_bad_asset_text_is_refused_for_every_type(kind: str, text: Any) -> None:
    assert refused(typed(text, kind)) == OBJECT_MESSAGE


BAD_TYPES: list[Any] = [
    1, True, None, [CANARY], ["web"], {"web": 1}, "", "Web", "API", "MOBILE-IOS", "web ", " web",
    "web\n", "mobile ios", "mobile_ios", "1web", "-web", "a" * 33, "wéb", "web\u0131",
    f"{CANARY}", "mobile-ios\n", "web\x00",
]


@pytest.mark.parametrize("kind", BAD_TYPES)
def test_i698_bad_type_is_refused(kind: Any) -> None:
    assert refused(typed(f"{CANARY}.example.test", kind)) == TYPE_MESSAGE
    assert refused(typed(f"{CANARY} app", kind, "high")) == TYPE_MESSAGE


BAD_VALUES: list[Any] = ["High", "CRITICAL", "urgent", "", " low", "low ", "low\n", 1, 0, True,
                         False, [], ["low"], {}, CANARY, f"{CANARY}high"]


@pytest.mark.parametrize("kind", ["web", "api", "mobile-ios", "mobile-android", "other"])
@pytest.mark.parametrize("value", BAD_VALUES)
def test_i698_bad_value_is_refused_for_every_type(kind: str, value: Any) -> None:
    assert refused(typed(f"{CANARY}.example.test", kind, value, with_value=True)) == VALUE_MESSAGE


def test_i698_accepted_bounds() -> None:
    long_text = "x" * ASSET_TEXT_MAX
    scope = parse_scope(doc(typed(long_text, "mobile-ios"), typed(BUNDLE, "a"),
                            typed(BUNDLE, "a" + "b" * 31), typed("Acme app", "mobile-android")))
    assert [d.asset for d in scope.dropped] == [long_text, BUNDLE, BUNDLE, "Acme app"]
    assert [d.asset_type for d in scope.dropped] == [
        "mobile-ios", "a", "a" + "b" * 31, "mobile-android"]


@pytest.mark.parametrize("text", ["a b", "https://", "192.0.2.0/99", "example.test/x",
                                  "https://u:p@example.test/", "https://example.test/?q=1",
                                  "a\\b", "*.*.example.test"])
@pytest.mark.parametrize("kind", ["web", "api"])
def test_i698_scanned_entry_with_a_bad_host_raises_the_existing_message(kind: str,
                                                                       text: str) -> None:
    with pytest.raises(ScopeError) as expected:
        detect_scope_asset(text)
    with pytest.raises(ScopeError) as got:
        parse_scope(doc(typed(text, kind)))
    assert str(got.value) == str(expected.value)
    assert str(got.value) not in {ENTRY_MESSAGE, OBJECT_MESSAGE, TYPE_MESSAGE, VALUE_MESSAGE}


def test_i698_first_error_in_document_order_wins() -> None:
    value_bad = typed(BUNDLE, "mobile-ios", "urgent")
    type_bad = typed(BUNDLE, "Mobile-ios")
    object_bad = {"asset": BUNDLE}
    assert refused(value_bad, type_bad, object_bad, 1) == VALUE_MESSAGE
    assert refused(type_bad, value_bad, object_bad, 1) == TYPE_MESSAGE
    assert refused(object_bad, type_bad, value_bad, 1) == OBJECT_MESSAGE
    assert refused(1, object_bad, type_bad, value_bad) == ENTRY_MESSAGE
    assert refused("example.test", typed(BUNDLE, "mobile-ios"), value_bad) == VALUE_MESSAGE


def test_i698_an_asset_error_wins_over_other_keys() -> None:
    bad_ua = "bad\nua" + CANARY
    assert refused(typed(BUNDLE, "Web"), user_agent=bad_ua) == TYPE_MESSAGE
    assert refused(typed(BUNDLE, "other"), user_agent=bad_ua) == SCOPE_UA_ERROR  # valid entry
    assert refused(typed(BUNDLE, "web", "x"), identity={"headers": {"Cookie": CANARY}}) == \
        VALUE_MESSAGE
    assert refused({"asset": BUNDLE}, time_windows=[{"start": CANARY}]) == OBJECT_MESSAGE


def write_ws_scope(body: dict[str, Any]) -> Path:
    path = config.scope_path(TARGET)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    return path


def test_i698_set_scope_user_agent_preserves_typed_objects() -> None:
    entries = ["example.test", typed("api.example.test", "api", "high"),
               typed(BUNDLE, "mobile-ios", "low"), typed(BUNDLE, "other")]
    path = write_ws_scope({"assets": entries, "exclusions": []})
    before = load_scope(path)
    assert config.set_scope_user_agent(TARGET, "scope-ua/1.0 (+test)") is True
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["assets"] == entries
    after_set = load_scope(path)
    assert after_set.user_agent == "scope-ua/1.0 (+test)"
    assert (after_set.assets, after_set.dropped) == (before.assets, before.dropped)
    assert config.set_scope_user_agent(TARGET, None) is True
    assert json.loads(path.read_text(encoding="utf-8"))["assets"] == entries
    assert load_scope(path) == before


@pytest.mark.parametrize("entry", [typed(CANARY, "Web"), typed(CANARY, "mobile-ios", "urgent"),
                                   {"asset": CANARY}, 1])
def test_i698_invalid_typed_scope_refuses_set_scope_user_agent_file_intact(entry: Any) -> None:
    path = write_ws_scope({"assets": ["example.test", entry], "exclusions": []})
    original = path.read_bytes()
    with pytest.raises(ScopeError) as info:
        config.set_scope_user_agent(TARGET, "scope-ua/1.0 (+test)")
    assert CANARY not in str(info.value)
    assert path.read_bytes() == original


# === I699 detect_scope_asset never called on a dropped asset =================================


def _spy(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    original: Callable[[str], ScopeAsset] = scope_mod.detect_scope_asset

    def spy(value: str) -> ScopeAsset:
        calls.append(value)
        return original(value)

    monkeypatch.setattr(scope_mod, "detect_scope_asset", spy)
    return calls


def test_i699_detect_is_called_on_scanned_entries_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _spy(monkeypatch)
    scope = parse_scope(doc("example.test", typed(BUNDLE, "mobile-ios"),
                            typed("other.example.test", "other", "low"),
                            typed("https://app.example.test/", "web"),
                            typed("droid.example.test", "mobile-android"),
                            typed("api.example.test", "api", "high")))
    assert calls == ["example.test", "https://app.example.test/", "api.example.test"]
    assert len(scope.assets) == 3
    assert len(scope.dropped) == 3


@pytest.mark.parametrize("text", ["Acme app (beta)", "com acme app", "https://", "a/b/c",
                                  "192.0.2.0/99", "https://u:p@x.example.test/"])
@pytest.mark.parametrize("kind", ["mobile-ios", "mobile-android", "other"])
def test_i699_a_dropped_text_invalid_as_a_host_does_not_raise(
        monkeypatch: pytest.MonkeyPatch, kind: str, text: str) -> None:
    calls = _spy(monkeypatch)
    scope = parse_scope(doc(typed(text, kind)))
    assert calls == []
    assert scope.assets == []
    assert [d.asset for d in scope.dropped] == [text]


def test_i699_ast_detect_appears_only_at_the_two_frozen_sites() -> None:
    tree = ast.parse((REPO / SCOPE_PY).read_text(encoding="utf-8"))
    func = next(n for n in tree.body
                if isinstance(n, ast.FunctionDef) and n.name == "_load_asset_entry")

    def detect_calls(nodes: list[ast.stmt]) -> int:
        return sum(isinstance(n, ast.Name) and n.id == "detect_scope_asset"
                   for stmt in nodes for n in ast.walk(stmt))

    assert detect_calls(func.body) == 2
    ifs = [s for s in func.body if isinstance(s, ast.If)]
    str_branch = [s for s in ifs if ast.unparse(s.test) == "isinstance(raw, str)"]
    scan_branch = [s for s in ifs if ast.unparse(s.test) == "kind in ASSET_TYPES_SCANNABLE"]
    assert len(str_branch) == len(scan_branch) == 1
    assert detect_calls(str_branch[0].body) == 1 and str_branch[0].orelse == []
    assert detect_calls(scan_branch[0].body) == 1 and scan_branch[0].orelse == []
    assert ifs.index(str_branch[0]) == 0 and ifs.index(scan_branch[0]) == len(ifs) - 1
    assert detect_calls([s for s in func.body if s not in (str_branch[0], scan_branch[0])]) == 0


# === I700 shape contract + value stored, not wired ===========================================


def test_i700_field_shape() -> None:
    asset_fields = dataclasses.fields(ScopeAsset)
    assert [f.name for f in asset_fields] == [
        "original", "normalized", "fmt", "hostname", "executable", "asset_type", "value",
        "tls"]  # BH72 (PLAN §BH72.15)
    for f in asset_fields[-3:]:
        assert f.default is None and f.repr is False and f.compare is True
    assert all(f.repr for f in asset_fields[:-3])
    scope_fields = dataclasses.fields(Scope)
    assert [f.name for f in scope_fields][-1] == "dropped"
    assert scope_fields[-1].default == () and scope_fields[-1].repr is False
    assert all(f.repr for f in scope_fields[:-1])
    dropped_fields = dataclasses.fields(DroppedAsset)
    assert [f.name for f in dropped_fields] == ["asset", "asset_type", "value", "reason"]
    assert all(f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
               for f in dropped_fields)
    dropped = DroppedAsset(BUNDLE, "mobile-ios", None, DROP_TYPE_NOT_SCANNABLE)
    with pytest.raises(dataclasses.FrozenInstanceError):
        dropped.asset = "x"  # type: ignore[misc]
    hash(dropped)


def _value_scope(value: str | None) -> Scope:
    return parse_scope(doc(typed("example.test", "web", value),
                           typed("*.acme.example", "api", value),
                           typed("https://app.example.test/x/", "web", value),
                           typed(BUNDLE, "mobile-ios", value),
                           exclusions=["admin.example.test"]))


def test_i700_value_is_stored_but_not_wired() -> None:
    scopes = [_value_scope(v) for v in ("critical", "low", None)]
    assert [s.assets[0].value for s in scopes] == ["critical", "low", None]
    assert [s.dropped[0].value for s in scopes] == ["critical", "low", None]
    probes_h = ["example.test", "a.acme.example", "app.example.test", "admin.example.test", BUNDLE]
    probes_u = ["https://example.test/", "https://a.acme.example/", "https://app.example.test/x/y",
                "https://app.example.test/z", f"https://{BUNDLE}/"]
    outputs = []
    for scope in scopes:
        policy = config.build_policy(scope)
        guard = ScopeGuard(scope.assets, policy)
        outputs.append((policy, [guard.check_host(h) for h in probes_h],
                        [guard.covers_url(u) for u in probes_u], config.seed_urls(scope),
                        config.render_scope_md(scope, (FALLBACK_USER_AGENT, "fallback"))))
    assert outputs[0] == outputs[1] == outputs[2]
    # BH31 (PLAN §BH31.5): the dropped entry is shown ONCE, its `value` never
    line = f'"{BUNDLE}" type=mobile-ios reason=type-not-scannable'
    view = outputs[0][4]
    assert view.split("\n").count(line) == 1
    elsewhere = view.replace(line, "")
    assert BUNDLE not in elsewhere and "mobile-ios" not in elsewhere
    assert "critical" not in view


NOT_WIRED_NAMES = {"DroppedAsset", "ASSET_VALUES", "ASSET_TYPES_SCANNABLE",
                   "ASSET_TYPES_NOT_SCANNABLE"}


def test_i700_ast_no_consumer_reads_the_new_fields() -> None:
    offenders: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        if "__pycache__" in path.parts or path == REPO / SCOPE_PY:
            continue
        rel = path.relative_to(REPO).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and node.attr == "asset_type":
                offenders.append(f"{rel}: .asset_type")
            elif isinstance(node, ast.Name) and node.id in NOT_WIRED_NAMES:
                offenders.append(f"{rel}: {node.id}")
            elif isinstance(node, ast.alias) and (
                    node.name.rsplit(".", 1)[-1] in NOT_WIRED_NAMES
                    or node.asname in NOT_WIRED_NAMES):
                offenders.append(f"{rel}: import {node.name}")
    # BH31 (PLAN §BH31.5): ONE reader, named: the display line of a dropped entry
    assert offenders == ["src/bughunter/config.py: .asset_type"]
    reads = [ast.unparse(node) for node in ast.walk(ast.parse(
                 inspect.getsource(config._dropped_lines)))
             if isinstance(node, ast.Attribute) and node.attr == "asset_type"]
    assert reads == ["entry.asset_type"]


# === I701 perimeter / compensation (git; skipped without the base) ===========================

ALLOWED_DIFF = {"PLAN.md", SCOPE_PY, "tests/test_scope_asset_types.py",
                "tests/test_scope_identity.py", "tests/test_hunter_toolbelt.py"}
SCOPE_AMENDED = frozenset({"ScopeAsset", "Scope", "parse_scope"})
SCOPE_ADDED = frozenset({
    "ASSET_TYPES_SCANNABLE", "ASSET_TYPES_NOT_SCANNABLE", "ASSET_VALUES", "ASSET_TEXT_MAX",
    "_ASSET_TYPE_RE", "_ASSET_KEYS", "DROP_TYPE_NOT_SCANNABLE", "DROP_TYPE_UNKNOWN",
    "SCOPE_ASSET_ENTRY_ERROR", "SCOPE_ASSET_OBJECT_ERROR", "SCOPE_ASSET_TYPE_ERROR",
    "SCOPE_ASSET_VALUE_ERROR", "DroppedAsset", "_load_asset_entry"})
IDENTITY_TESTS = "tests/test_scope_identity.py"
IDENTITY_AMENDED = frozenset({
    "test_i684_scope_without_identity_stays_constructible",
    "test_i688_scope_py_amends_exactly_three_definitions_and_adds_the_frozen_names",
    "test_i688_test_touches_are_the_declared_set_and_frozen_trees_unchanged"})
TOOLBELT_TESTS = "tests/test_hunter_toolbelt.py"
TOOLBELT_ADDED = ["# T2 (PLAN §T2.8): per-FILE, compensated by I701",
                  '"tests/test_scope_asset_types.py",']
# MH1 (PLAN §MH1.8): I701 re-bounded to the delivered T2 range, compensated by I715
T2_HEAD = "746662f"


def _names(*argv: str) -> set[str]:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return {line for line in out.stdout.decode("utf-8").splitlines() if line.strip()}


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of ``ast.get_source_segment`` of every module-level def / class / assignment
    (the I688 helper, copied locally)."""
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


def test_i701_changed_files_are_the_declared_set() -> None:
    _require_base()
    # MH1 (PLAN §MH1.8): re-bounded to the delivered T2 range (the untracked check moved to
    # I715), compensated by I715
    probe = _git("cat-file", "-e", f"{T2_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T2 head is absent")
    changed = _names("diff", "--name-only", BASE, T2_HEAD)
    assert changed <= ALLOWED_DIFF, changed - ALLOWED_DIFF
    assert SCOPE_PY in changed  # never stale
    quiet = _git("diff", "--quiet", BASE, "--", "tests/golden", "tests/fixtures",
                 "tests/conftest.py", "packaging", "README.md", ".claude",
                 # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
                 ":(exclude)README.md", ":(exclude)packaging/systemd/README.md",
                 # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
                 ":(exclude)tests/golden/routing_single_card.json",
                 ":(exclude)tests/golden/burp_off.json",
                 ":(exclude)tests/golden/pipeline_idor_orchestration.json",
                 ":(exclude)tests/golden/campaign_report.md",
                 ":(exclude)tests/golden/campaign_report.json",
                 # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
                 ":(exclude)tests/golden/s4_state_files.json",
                 # BH92 (PLAN §AGENTS): per-FILE, compensated by I1198
                 ":(exclude).claude/agents/verifier.md")
    assert quiet is not None and quiet.returncode == 0


def test_i701_scope_py_amends_three_definitions_and_adds_the_frozen_names() -> None:
    _require_base()
    base_src = _show(SCOPE_PY)
    # BH68 (PLAN §BH68.7): read at the BH68 base, compensated by I943
    now_src = _show(SCOPE_PY, "1fb6a16")
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) - set(base) == SCOPE_ADDED
    assert set(base) <= set(now)
    assert {k: v for k, v in base.items() if k not in SCOPE_AMENDED} == {
        k: now[k] for k in base if k not in SCOPE_AMENDED}
    assert all(now[k] != base[k] for k in SCOPE_AMENDED)  # never stale
    assert _imports(now_src) == sorted(
        _imports(base_src) + ["dataclasses.field", "dataclasses.replace"])


def test_i701_identity_tests_touch_only_the_three_repins() -> None:
    _require_base()
    # MH1 (PLAN §MH1.8): re-bounded to the delivered T2 range, compensated by I715
    probe = _git("cat-file", "-e", f"{T2_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T2 head is absent")
    base_src = _show(IDENTITY_TESTS)
    now_src = _show(IDENTITY_TESTS, T2_HEAD)
    base, now = _definition_hashes(base_src), _definition_hashes(now_src)
    assert set(now) - set(base) == {"T1_HEAD"}
    assert set(base) <= set(now)
    assert {k: v for k, v in base.items() if k not in IDENTITY_AMENDED} == {
        k: now[k] for k in base if k not in IDENTITY_AMENDED}
    assert all(now[k] != base[k] for k in IDENTITY_AMENDED)  # never stale
    assert _imports(now_src) == _imports(base_src)


def test_i701_toolbelt_touch_is_the_two_declared_lines() -> None:
    _require_base()
    # MH1 (PLAN §MH1.8): re-bounded to the delivered T2 range, compensated by I715
    probe = _git("cat-file", "-e", f"{T2_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable: the T2 head is absent")
    diff = _git("diff", "-U0", BASE, T2_HEAD, "--", TOOLBELT_TESTS)
    assert diff is not None and diff.returncode == 0
    lines = diff.stdout.decode("utf-8").splitlines()
    added = [ln[1:].strip() for ln in lines if ln.startswith("+") and not ln.startswith("+++")]
    removed = [ln for ln in lines if ln.startswith("-") and not ln.startswith("---")]
    assert removed == []
    assert added == TOOLBELT_ADDED
