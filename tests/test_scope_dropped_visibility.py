"""BH31 gate: the ``scope.json`` entries dropped by their type are SHOWN with their reason, by the
scope view and by ``bughunter recon``, and the README documents the typed entries (PLAN
« Incrément BH31 », I1026–I1035). Display and doc only: the scan is the one of 318b596.

Fake hosts, fake tools, ``httpx.MockTransport``: no network, no model.
"""

from __future__ import annotations

import ast
import copy
import io
import json
import re
import sys
import types
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import test_campaign_recon_parity as parity
from bughunter import config
from bughunter.campaign import CampaignStore
from bughunter.campaign.admission import admit_asset, in_scope
from bughunter.security import Scope, ScopeError, ScopeGuard
from bughunter.security.scope import ASSET_VALUES, DroppedAsset, parse_scope
from test_recon_ffuf_accept import _hermetic, _show
from test_recon_katana_accept import _git, _names, _untracked
from test_scope_port_exclusion import _changed, _definitions, _imports

__all__ = ["_hermetic"]  # autouse here too: no BUGHUNTER_* variable, no socket

REPO = Path(__file__).resolve().parents[1]
BASE = "318b596"  # the BH31 base (PLAN v1.109.8)
BH68_HEAD = "e756378"  # where I943 stops, hence where its sequel starts
NEW_TEST = "tests/test_scope_dropped_visibility.py"
CONFIG_PY, CLI_PY = "src/bughunter/config.py", "src/bughunter/cli.py"
SCOPE_PY = "src/bughunter/security/scope.py"

HOST, make, World = parity.HOST, parity.make, parity.World  # make: the real commands' fixture
Make = parity.Make
BUNDLE = "com.acme.app"  # a bundle id that reads as a host name
UA: tuple[str, config.UaSource] = ("t/1.0", "env")
TITLE = "## Entries dropped by type: they authorize nothing"
NOTE = "entries dropped by type: "
STILL = " (a host that another entry covers can still be scanned)"
NOT_SCANNABLE, UNKNOWN = "type-not-scannable", "type-unknown"


# --- helpers ----------------------------------------------------------------------------------

def typed(asset: str, kind: str, value: str | None = None) -> dict[str, Any]:
    entry = {"asset": asset, "type": kind}
    return entry if value is None else {**entry, "value": value}


def scope_of(*entries: Any, **extra: Any) -> Scope:
    return parse_scope(json.dumps({"assets": list(entries), "exclusions": [], **extra}))


def view_of(scope: Scope) -> str:
    return config.render_scope_md(scope, UA)


def fenced(view: str, title: str) -> list[str]:
    """The lines of the one ``~~~`` block of the section whose heading starts with ``title``."""
    lines = view.split("\n")
    [at] = [i for i, ln in enumerate(lines) if ln.startswith(title)]
    assert lines[at + 1] == "~~~text", title
    return lines[at + 2:lines.index("~~~", at + 2)]


def guard_of(scope: Scope) -> ScopeGuard:
    return ScopeGuard(scope.assets, config.build_policy(scope))


def split_line(line: str) -> tuple[str, str]:
    """(the text a displayed line carries, what follows it): the JSON must be whole."""
    text, end = json.JSONDecoder().raw_decode(line)
    assert isinstance(text, str)
    return text, line[end:]


@pytest.fixture
def base_config(monkeypatch: pytest.MonkeyPatch) -> Any:
    """``config.py`` of 318b596 in a THROWAWAY module."""
    _need()
    name = "bughunter._bh31_base_config"
    module = types.ModuleType(name)
    module.__package__ = "bughunter"
    module.__file__ = config.__file__
    monkeypatch.setitem(sys.modules, name, module)
    exec(compile(_show(CONFIG_PY, BASE), name, "exec"), module.__dict__)
    assert not hasattr(module, "dropped_notes")
    return module


# === I1026 the view ===========================================================================

ENTRIES = ["example.test", typed(BUNDLE, "mobile-ios", "critical"),
           typed("https://api.example.test/", "api"),
           typed("  Acme App (beta)", "mobile-android"), typed("acme desktop client", "other")]
SECTION = """\
## Entries dropped by type: they authorize nothing (3)
~~~text
"com.acme.app" type=mobile-ios reason=type-not-scannable
"  Acme App (beta)" type=mobile-android reason=type-not-scannable
"acme desktop client" type=other reason=type-unknown
~~~
a typed entry that is neither `web` nor `api` is dropped: it authorizes no request. \
It is not an exclusion either: `Assets` and `Exclusions` above alone decide what is in scope
"""
VIEW = """\
<!-- Generated from scope.json by bughunter. Do not edit: scope.json is authoritative. -->
# Scope

## Assets (2)
~~~text
DOMAIN "example.test"
URL "https://api.example.test/"
~~~

## Exclusions (1)
~~~text
"admin.example.test"
~~~

""" + SECTION + """
## Time windows (1)
~~~text
09:00-18:00 UTC
~~~

## Identity headers (1, read-only)
~~~text
"X-Bug-Bounty": "someone"
~~~
set in scope.json `identity.headers` (editing this file has no effect)

## User-Agent (read-only)
~~~text
"t/1.0"
~~~
source: env
set with `bughunter user-agent <target> --set <UA>` (stored in scope.json; \
editing this file has no effect)
"""
EXTRA: dict[str, Any] = {
    "exclusions": ["admin.example.test"],
    "time_windows": [{"start": "09:00", "end": "18:00", "tz": "UTC"}],
    "identity": {"headers": {"X-Bug-Bounty": "someone"}}}


def test_i1026_the_whole_view_exactly() -> None:
    scope = scope_of(*ENTRIES, **EXTRA)
    before = copy.deepcopy(scope)
    assert view_of(scope) == VIEW
    assert view_of(scope) == VIEW and scope == before  # pure


def test_i1026_the_section_follows_no_exclusion_too_and_the_user_agent_stays_last() -> None:
    view = view_of(scope_of(*ENTRIES))
    assert f"\n## Exclusions (0)\n(none)\n\n{SECTION}\n## User-Agent (read-only)\n" in view
    assert [ln for ln in view.split("\n") if ln.startswith("## ")][-1] == (
        "## User-Agent (read-only)")


def _write_scope(*entries: Any, **extra: Any) -> None:
    path = config.scope_path(HOST)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"assets": list(entries), "exclusions": [], **extra}), "utf-8")


@pytest.fixture
def state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "t/1.0")


@pytest.mark.usefixtures("state")
def test_i1026_loading_the_scope_writes_it_in_the_view() -> None:
    _write_scope(*ENTRIES, **EXTRA)
    raw = config.scope_path(HOST).read_bytes()
    config.resolve_scope(HOST, create=False)
    assert config.scope_view_path(HOST).read_text("utf-8") == VIEW
    assert config.scope_path(HOST).read_bytes() == raw  # scope.json is never touched


@pytest.mark.usefixtures("state")
def test_i1026_the_view_says_so_when_everything_is_dropped() -> None:
    _write_scope(*(e for e in ENTRIES if isinstance(e, dict) and e["type"] != "api"))
    assert config.resolve_scope(HOST, create=False).assets == []
    view = config.scope_view_path(HOST).read_text("utf-8")
    assert f"## Assets (0)\n~~~text\n~~~\n\n## Exclusions (0)\n(none)\n\n{SECTION}\n" in view


# === I1027 nothing dropped, nothing shown =====================================================

NOTHING_DROPPED: dict[str, list[Any]] = {
    "empty": [],
    "bare": [HOST, "*.acme.example", "https://app.example.test/x/", "192.0.2.7", "192.0.2.0/24"],
    "typed": [typed(HOST, "web", "critical"), typed("*.acme.example", "api"), "a.example"],
}


@pytest.mark.parametrize("extra", [{}, EXTRA], ids=["plain", "all-sections"])
@pytest.mark.parametrize("case", list(NOTHING_DROPPED))
def test_i1027_the_view_is_the_base_one(base_config: Any, case: str,
                                        extra: dict[str, Any]) -> None:
    scope = scope_of(*NOTHING_DROPPED[case], **extra)
    assert view_of(scope) == base_config.render_scope_md(scope, UA)
    assert config.dropped_notes(HOST, scope) == []


@pytest.mark.parametrize("extra", [{}, EXTRA], ids=["plain", "all-sections"])
def test_i1027_without_its_section_the_view_is_the_base_one(base_config: Any,
                                                            extra: dict[str, Any]) -> None:
    scope = scope_of(*ENTRIES, **extra)
    view = view_of(scope)
    assert view.count(SECTION + "\n") == 1
    assert view.replace(SECTION + "\n", "") == base_config.render_scope_md(scope, UA)


@pytest.mark.parametrize("case", ["bare", "typed"])
def test_i1027_recon_prints_no_line_more(make: Make, capsys: pytest.CaptureFixture[str],
                                         case: str) -> None:
    entries = NOTHING_DROPPED[case]
    assert make(*entries).recon().launches
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"target: {HOST}  assets: {len(entries)}"
    assert lines[1].startswith(("  [ran ]", "  [skip]"))  # the tools come right after
    assert not any("dropped by type" in ln or "full list" in ln for ln in lines)


# === I1028 the command line ===================================================================

def shown(entry: dict[str, Any], reason: str) -> str:
    """The expected line of one entry on the command line (PLAN §BH31.2-3)."""
    text = entry["asset"]
    cut = "..." if len(text) > 120 else ""
    return f"  {json.dumps(text[:120])}{cut} type={entry['type']} reason={reason}"


def recon_lines(world: parity.World, capsys: pytest.CaptureFixture[str]
                ) -> tuple[list[str], parity.Out]:
    """What ``recon`` printed BEFORE its first launch."""
    early: list[str] = []

    def first(_argv: list[str]) -> None:
        if not early:
            early.append(capsys.readouterr().out)

    world.on_tool = first
    out = world.recon()
    assert out.launches and len(early) == 1
    assert NOTE not in capsys.readouterr().out  # said once, and not after the recon
    return early[0].splitlines(), out


def full_list(line: str, entries: Sequence[dict[str, Any]], reason: str, out: parity.Out) -> None:
    """``line`` names the view, which has EVERY entry whole."""
    path = Path(json.loads(line.removeprefix("  full list: ")))
    assert path == out.tdir / "scope.md"
    assert fenced(path.read_text("utf-8"), TITLE) == [
        f"{json.dumps(e['asset'])} type={e['type']} reason={reason}" for e in entries]


@pytest.mark.parametrize("count", [0, 1, 10, 11, 25])
def test_i1028_at_most_ten_entries(make: Make, capsys: pytest.CaptureFixture[str],
                                   count: int) -> None:
    entries = [typed(f"com.acme.app{i}", "mobile-ios") for i in range(count)]
    lines, out = recon_lines(make(HOST, *entries), capsys)
    assert lines[0] == f"target: {HOST}  assets: 1"
    notes = [f"{NOTE}{count}{STILL}"] if count else []
    notes += [shown(e, NOT_SCANNABLE) for e in entries[:10]]
    assert lines[1:1 + len(notes)] == notes
    rest = lines[1 + len(notes):]
    assert len(rest) == (count > 10)
    if rest:
        full_list(rest[0], entries, NOT_SCANNABLE, out)


@pytest.mark.parametrize("size", [1, 119, 120, 121, 2048])
@pytest.mark.parametrize("char", ["a", "é", "\U0001f600"], ids=["ascii", "accent", "emoji"])
def test_i1028_at_most_120_characters(make: Make, capsys: pytest.CaptureFixture[str], size: int,
                                      char: str) -> None:
    entries = [typed(char * size, "other"), typed("short", "other")]
    lines, out = recon_lines(make(HOST, *entries), capsys)
    assert lines[1:4] == [f"{NOTE}2{STILL}", *(shown(e, UNKNOWN) for e in entries)]
    text, after = split_line(lines[2].strip())
    assert text == char * min(size, 120)
    assert after == ("..." if size > 120 else "") + " type=other reason=type-unknown"
    assert len(lines[4:]) == (size > 120)
    if lines[4:]:
        full_list(lines[4], entries, UNKNOWN, out)


def test_i1028_one_full_list_line_when_both_bounds_bite(make: Make,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    entries = [typed("b" * 121, "other") for _ in range(12)]
    lines, out = recon_lines(make(HOST, *entries), capsys)
    assert lines[1:-1] == [f"{NOTE}12{STILL}", *(shown(e, UNKNOWN) for e in entries[:10])]
    full_list(lines[-1], entries, UNKNOWN, out)


def test_i1028_type_and_reason_in_file_order(make: Make,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    lines, _out = recon_lines(make(HOST, *ENTRIES), capsys)
    assert lines == [
        f"target: {HOST}  assets: 3", f"{NOTE}3{STILL}",
        '  "com.acme.app" type=mobile-ios reason=type-not-scannable',
        '  "  Acme App (beta)" type=mobile-android reason=type-not-scannable',
        '  "acme desktop client" type=other reason=type-unknown']


# === I1029 neither one for the other ==========================================================

# (the entry, True when scanned, the line it must have in the view)
MIXED: list[tuple[Any, bool, str]] = [
    (typed(BUNDLE, "mobile-ios"), False, f'"{BUNDLE}" type=mobile-ios reason={NOT_SCANNABLE}'),
    (HOST, True, f'DOMAIN "{HOST}"'),
    ("*.acme.example", True, 'WILDCARD_DOMAIN "*.acme.example"'),
    (typed("in.acme.example", "other"), False,
     f'"in.acme.example" type=other reason={UNKNOWN}'),  # covered by the wildcard above
    (typed("https://app.example.test/x/", "web", "low"), True,
     'URL "https://app.example.test/x/"'),
    (typed("api.example.test", "api"), True, 'SUBDOMAIN "api.example.test"'),
    (typed("twin.example", "web"), True, 'DOMAIN "twin.example"'),
    (typed("twin.example", "mobile-ios"), False,
     f'"twin.example" type=mobile-ios reason={NOT_SCANNABLE}'),
    (typed("192.0.2.0/28", "web"), True, 'CIDR "192.0.2.0/28"'),
    (typed("198.51.100.7", "hardware"), False, f'"198.51.100.7" type=hardware reason={UNKNOWN}'),
    (typed("acme desktop client", "executable"), False,
     f'"acme desktop client" type=executable reason={UNKNOWN}'),
]
SCANNED = [line for _e, ok, line in MIXED if ok]
DROPPED = [line for _e, ok, line in MIXED if not ok]
EXCLUDED = ["admin.acme.example"]


def mixed(*, dropped: bool = True) -> Scope:
    return scope_of(*(e for e, ok, _line in MIXED if ok or dropped), exclusions=EXCLUDED)


def test_i1029_every_entry_once_and_on_its_side() -> None:
    scope = mixed()
    view = view_of(scope)
    assert fenced(view, "## Assets") == SCANNED
    assert fenced(view, TITLE) == DROPPED
    assert len(SCANNED) + len(DROPPED) == len(MIXED)
    notes = config.dropped_notes(HOST, scope)
    assert notes == [f"{NOTE}{len(DROPPED)}{STILL}", *(f"  {ln}" for ln in DROPPED)]


def test_i1029_the_guard_agrees_with_both_sides() -> None:
    guard = guard_of(mixed())
    for host in (HOST, "x.acme.example", "app.example.test", "api.example.test", "twin.example",
                 "192.0.2.3"):
        assert guard.check_host(host).allow is True, host
    for host in (BUNDLE, "198.51.100.7"):
        assert guard.check_host(host).reason == "OUT_OF_SCOPE", host


def test_i1029_a_dropped_entry_is_not_an_exclusion() -> None:
    scope = mixed()
    assert fenced(view_of(scope), "## Exclusions") == ['"admin.acme.example"']
    assert scope.exclusions == EXCLUDED
    guard = guard_of(scope)
    assert guard.check_host("admin.acme.example").reason == "EXCLUDED"  # CONTROL
    for host in ("twin.example", "in.acme.example"):  # dropped, and covered by an asset
        assert guard.check_host(host).allow is True, host
        assert guard.covers_url(f"https://{host}/x"), host


# === I1030 the scan is the same ===============================================================

COVERED = typed(HOST, "mobile-ios")          # dropped, and covered by an asset
HOST_LIKE = typed(BUNDLE, "mobile-android")  # dropped, and it WOULD answer if it were scanned
KEPT = [HOST, typed("*.acme.example", "web"), typed("https://api.example.test/", "api", "high")]
WITH = [HOST_LIKE, KEPT[0], COVERED, KEPT[1], typed("in.acme.example", "other", "low"),
        typed("https://gone.example/", "other"), KEPT[2], typed("acme desktop client", "other")]
WITH_NOTES = [
    f"{NOTE}5{STILL}",
    f'  "{BUNDLE}" type=mobile-android reason={NOT_SCANNABLE}',
    f'  "{HOST}" type=mobile-ios reason={NOT_SCANNABLE}',
    f'  "in.acme.example" type=other reason={UNKNOWN}',
    f'  "https://gone.example/" type=other reason={UNKNOWN}',
    f'  "acme desktop client" type=other reason={UNKNOWN}']
PROBED = [HOST, "in.acme.example", "x.acme.example", "acme.example", "api.example.test", BUNDLE,
          "gone.example", "other.example"]


def answering(make: Make) -> parity.World:
    """Every host of ``PROBED`` answers, in scope or not."""
    return make(**parity._apps(*(f"https://{h}" for h in PROBED)), subs=["x.acme.example"])


def test_i1030_the_guard_and_the_seeds(make: Make) -> None:
    answering(make)  # the rate limit is 1000 here
    one, other = scope_of(*KEPT), scope_of(*WITH)
    assert len(other.dropped) == 5 and one.dropped == ()  # CONTROL
    assert one.assets == other.assets and one.exclusions == other.exclusions
    assert config.build_policy(one) == config.build_policy(other)
    assert config.seed_urls(one) == config.seed_urls(other) != []
    verdicts = []
    for scope in (one, other):
        guard = guard_of(scope)
        verdicts.append((
            [(d.allow, d.reason) for d in map(guard.check_host, PROBED)],
            [(d.allow, d.reason) for d in (
                guard.check_url(f"https://{h}/x", "READ_ONLY") for h in PROBED)],
            [guard.covers_url(f"https://{h}/x") for h in PROBED]))
    assert verdicts[0] == verdicts[1]
    inside = [True, True, True, False, True, False, False, False]  # CONTROL
    assert [allow for allow, _reason in verdicts[0][0]] == inside == verdicts[0][2]


def test_i1030_recon(make: Make, capsys: pytest.CaptureFixture[str]) -> None:
    world, outs, texts = answering(make), [], []
    for label, entries in (("without", KEPT), ("with", WITH)):
        world.assets = entries
        outs.append(world.recon(label))
        texts.append(capsys.readouterr().out.replace(str(world.tdir(label)), "<tdir>")
                     .splitlines())
    without, with_ = outs
    parity._same(without, with_)
    assert without.launches and without.requests() and without.ledger()  # CONTROL
    assert HOST in without.assets() and "x.acme.example" in without.assets()
    assert BUNDLE not in json.dumps([with_.launches, with_.requests(), with_.ledger()])
    assert texts[1] == [texts[0][0], *WITH_NOTES, *texts[0][1:]] and len(texts[0]) > 2


def test_i1030_campaign_and_admission(make: Make) -> None:
    world, outs, admitted = answering(make), [], []
    for label, entries in (("without", KEPT), ("with", WITH)):
        world.assets = entries
        outs.append(world.campaign(label))
        items = world.items(label)
        store = CampaignStore(world.tdir(label))
        meta = store.load_meta()
        assert meta is not None
        guard, some = guard_of(scope_of(*entries)), items[HOST]
        verdicts: list[Any] = [sorted((k, i.status) for k, i in items.items())]
        for source, approver in (("scope", "scope"), ("recon", None)):
            for text in [*PROBED, *(f"https://{h}/" for h in PROBED), "*.acme.example",
                         "acme desktop client"]:
                with store.lock():
                    got = admit_asset(store, guard, meta, text, approved_by=approver,
                                      source=source)  # type: ignore[arg-type]
                item = replace(some, key=text, ref_id=text, source=source)
                verdicts.append((source, text, got.reason, in_scope(guard, item, None)))
        admitted.append(verdicts)
    without, with_ = outs
    assert without.code == with_.code
    parity._same(without, with_)
    assert without.launches and without.requests() and without.ledger()  # CONTROL
    assert admitted[0] == admitted[1]
    assert ("recon", BUNDLE, "OUT_OF_SCOPE", False) in admitted[1]
    assert {v[3] for v in admitted[1][1:]} == {True, False}
    assert "ALLOW" in {v[2] for v in admitted[1][1:]}


def test_i1030_recon_scans_nothing_when_everything_is_dropped(
        make: Make, capsys: pytest.CaptureFixture[str]) -> None:
    world = answering(make)
    world.assets = [HOST_LIKE, COVERED]
    out = world.recon()
    assert out.requests() == [] and out.ledger() == []
    asked = json.dumps(out.launches)
    assert BUNDLE not in asked and HOST not in asked
    assert capsys.readouterr().out.splitlines()[:4] == [
        f"target: {HOST}  assets: 0", f"{NOTE}2{STILL}", *WITH_NOTES[1:3]]


# === I1031 the README tells the truth =========================================================

def readme_block() -> str:
    text = (REPO / "README.md").read_text("utf-8")
    start = text.index("**Typed assets.**")
    return text[start:text.index("Optional key `identity`", start)]


def table() -> list[tuple[str, str, str]]:
    """(label, `type` to write, result) of each row, the backquotes left in."""
    rows = [tuple(c.strip() for c in ln.strip("|").split("|"))
            for ln in readme_block().splitlines() if ln.startswith("|")]
    assert rows[0] == ("Label on the program page", "`type` to write", "Result")
    assert rows[1] == ("---", "---", "---") and len(rows) == 7
    return [(a, b, c) for a, b, c in rows[2:]]


def ticked(text: str) -> list[str]:
    return re.findall(r"`([^`]+)`", text)


LABELS = {"Web Application": "web", "API": "api", "Mobile Application iOS": "mobile-ios",
          "Mobile Application Android": "mobile-android"}


def test_i1031_the_example_loads_as_it_says() -> None:
    [example] = re.findall(r"^```json\n(.*?)^```$", readme_block(), re.S | re.M)
    assert len(json.loads(example)["assets"]) == 3
    scope = parse_scope(example)
    assert [(a.original, a.asset_type, a.value) for a in scope.assets] == [
        ("*.acme.com", None, None), ("https://api.acme.com", "api", "critical")]
    assert scope.dropped == (DroppedAsset(BUNDLE, "mobile-android", "high", NOT_SCANNABLE),)


def test_i1031_the_four_labels_are_the_expected_ones() -> None:
    rows = table()
    assert {ticked(label)[0]: ticked(kind)[0] for label, kind, _r in rows[:4]} == LABELS
    assert rows[4][0] == "anything else"


@pytest.mark.parametrize("row", range(5))
def test_i1031_each_row_gives_the_fate_it_says(row: int) -> None:
    _label, kind, result = table()[row]
    [token] = ticked(kind)
    scope = scope_of(typed("app.example.test", token))
    if result == "scanned":
        assert (len(scope.assets), scope.dropped) == (1, ())
        assert scope.allows_host("app.example.test")
    else:
        [reason] = ticked(result)
        assert result == f"dropped: `{reason}`"
        assert scope.assets == []
        assert scope.dropped == (DroppedAsset("app.example.test", token, None, reason),)


@pytest.mark.parametrize("label", list(LABELS))
def test_i1031_a_label_copied_as_is_is_refused(make: Make, capsys: pytest.CaptureFixture[str],
                                              label: str) -> None:
    entry = typed("app.example.test", label)
    with pytest.raises(ScopeError):
        scope_of(HOST, entry)
    out = make(HOST, entry).main("cli", "recon", HOST)
    assert (out.code, out.launches, out.requests()) == (2, [], [])
    said = capsys.readouterr()
    assert said.out == "" and "'type' must be a lower-case token" in said.err


def test_i1031_the_fields_are_the_ones_described() -> None:
    block = readme_block()
    [line] = [ln for ln in block.splitlines() if ln.startswith("- `value` (optional)")]
    values = ticked(line)[1:]
    assert tuple(values) == ASSET_VALUES and len(values) == 4
    for value in values:
        assert scope_of(typed(HOST, "web", value)).assets[0].value == value
    for asset in (HOST, "*.acme.example", "https://api.example.test/", "192.0.2.7",
                  "192.0.2.0/24"):  # a host, a wildcard, a URL, an IP or a CIDR
        assert len(scope_of(typed(asset, "web")).assets) == 1
    with pytest.raises(ScopeError):
        scope_of(typed("acme desktop client", "web"))
    assert "at most 32\n  characters" in block
    assert len(scope_of(typed(HOST, "a" * 32)).dropped) == 1
    for kind in ("a" * 33, "1a", "-a", "Other"):
        with pytest.raises(ScopeError):
            scope_of(typed(HOST, kind))


def test_i1031_the_warnings_are_true() -> None:
    block = " ".join(readme_block().split())
    assert f"the bare string `{BUNDLE}` reads as a host name and would be scanned" in block
    bare = scope_of(BUNDLE)
    assert bare.allows_host(BUNDLE) and config.seed_urls(bare) == [f"https://{BUNDLE}/"]
    [count] = re.findall(r"prints them \(the first (\d+)\)", block)
    assert int(count) == config._DROPPED_SHOWN
    assert f"`{config.SCOPE_VIEW_NAME}` lists every dropped entry with its reason" in block


# === I1032 hostile text =======================================================================

LOADABLE = ["~~~", "~~~text", "`", "```", "# Scope", "## Assets (9)", '"', 'a" type=web reason="',
            "\\", "\\u202e", "é", "\U0001f600", "'; ls", "x" * 2048, "\U0001f600" * 2048,
            '"' * 2048, "\\" * 2048]
UNLOADABLE = ["\u202egnp.exe", "\u2066x\u2069", "a\n~~~\n# Scope\n", "a\r\nb", "\x1b[2J", "\x00",
              "a\u2028b", "\ud800"]


def hostile(text: str) -> Scope:
    if text in LOADABLE:
        return scope_of(HOST, typed(text, "other"), typed("next", "other"))
    with pytest.raises(ScopeError):
        scope_of(HOST, typed(text, "other"))
    benign = scope_of(HOST, typed("next", "other"))
    return replace(benign, dropped=(DroppedAsset(text, "other", None, UNKNOWN), *benign.dropped))


@pytest.mark.parametrize("text", LOADABLE + UNLOADABLE, ids=lambda t: ascii(t)[:24])
def test_i1032_one_ascii_line_per_entry(text: str) -> None:
    scope = hostile(text)
    view, calm = view_of(scope), view_of(scope_of(HOST, typed("a", "other"), typed("b", "other")))
    assert view.isascii() and all(c == "\n" or c.isprintable() for c in view)
    lines = fenced(view, TITLE)
    assert [split_line(ln) for ln in lines] == [
        (text, " type=other reason=type-unknown"), ("next", " type=other reason=type-unknown")]
    for start in ("~~~", "#"):
        assert sum(ln.startswith(start) for ln in view.splitlines()) == sum(
            ln.startswith(start) for ln in calm.splitlines()), start
    assert len(view.splitlines()) == len(calm.splitlines())

    notes = config.dropped_notes(HOST, scope)
    assert "\n".join(notes).isascii() and all(ln.isprintable() for ln in notes)
    assert len(notes) == 3 + (len(text) > 120) and notes[0] == f"{NOTE}2{STILL}"
    cut = "..." if len(text) > 120 else ""
    assert split_line(notes[1].strip()) == (text[:120], f"{cut} type=other reason=type-unknown")


def test_i1032_the_command_prints_it_so(make: Make, capsys: pytest.CaptureFixture[str]) -> None:
    texts = LOADABLE[-10:]
    lines, _out = recon_lines(make(HOST, *(typed(t, "other") for t in texts)), capsys)
    assert all(ln.isascii() and ln.isprintable() for ln in lines)
    assert len(lines) == 1 + 1 + 10 + 1 and lines[1] == f"{NOTE}10{STILL}"
    assert [split_line(ln.strip())[0] for ln in lines[2:12]] == [t[:120] for t in texts]


# === I1034 a host that a dropped entry names too ==============================================

def test_i1034_the_lines_are_true_of_the_hosts_really_asked(
        make: Make, capsys: pytest.CaptureFixture[str]) -> None:
    hosts = ["twin.example", "in.acme.example", "alone.example"]  # all three would answer
    world = make(typed(hosts[0], "web"), "*.acme.example", typed(hosts[0], "mobile-ios"),
                 *(typed(h, "other") for h in hosts[1:]),
                 **parity._apps(*(f"https://{h}" for h in hosts)), subs=[hosts[1]])
    out = world.recon()
    said, view = capsys.readouterr().out, out.raw("scope.md").decode("utf-8")
    assert said.splitlines()[:5] == [
        f"target: {HOST}  assets: 2",
        "entries dropped by type: 3 (a host that another entry covers can still be scanned)",
        '  "twin.example" type=mobile-ios reason=type-not-scannable',
        '  "in.acme.example" type=other reason=type-unknown',
        '  "alone.example" type=other reason=type-unknown']
    assert len(fenced(view, TITLE)) == 3
    asked = {urlsplit(u).hostname for u in out.requests()}
    assert {"twin.example", "in.acme.example"} <= asked  # dropped entries, hosts scanned
    assert "alone.example" not in json.dumps([out.launches, out.requests()])
    assert "not scanned" not in said.lower() and "not scanned" not in view.lower()


# === I1035 the display stops no recon =========================================================

HIDDEN = {"entries": [typed(f"com.acme.app{i}", "mobile-ios") for i in range(11)],
          "text": [typed("b" * 121, "other")]}


def _strict_recon(world: parity.World, label: str, encoding: str) -> tuple[str, Any, str]:
    """(how ``recon`` ended, what it launched and requested, what it printed) on a stdout that
    refuses what ``encoding`` lacks."""
    raw = io.BytesIO()
    launches, seen = len(world.launches), len(world.seen)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding=encoding, errors="strict",
                                                   write_through=True))
        try:
            end = str(world.main(label, "recon", HOST).code)
        except UnicodeEncodeError as exc:  # hyp. 1317: compared, never expected
            end = type(exc).__name__
        text = raw.getvalue().decode(encoding)
    return end, (world.launches[launches:], [s.url for s in world.seen[seen:]]), text


@pytest.mark.parametrize("hidden", list(HIDDEN))
@pytest.mark.parametrize(("folder", "encoding"), [
    ("caf\u00e9", "ascii"), ("\u65e5", "latin-1"), ("x\udce9", "utf-8"), ("x\udce9", "ascii")],
    ids=["accent-ascii", "kanji-latin1", "surrogate-utf8", "surrogate-ascii"])
def test_i1035_a_folder_stdout_cannot_say_stops_no_recon(make: Make, folder: str, encoding: str,
                                                         hidden: str) -> None:
    world = make(HOST, **parity._apps(f"https://{HOST}"))
    end, did, _text = _strict_recon(world, f"{folder}-without", encoding)
    assert did[0] and did[1]  # CONTROL: the scan happened

    world.assets = [HOST, *HIDDEN[hidden]]
    end_with, did_with, text = _strict_recon(world, f"{folder}-with", encoding)
    assert did_with == did  # launched and requested the same, whatever is displayed
    assert end_with == end

    view = world.tdir(f"{folder}-with") / "scope.md"
    with pytest.raises(UnicodeEncodeError):
        str(view).encode(encoding)  # CONTROL: printed raw, this path is refused
    [line] = [ln for ln in text.splitlines() if ln.startswith("  full list: ")]
    said = json.loads(line.removeprefix("  full list: "))
    assert ascii(said) == ascii(str(view))  # escaped: a lone surrogate would crash pytest's report
    assert view.is_file()
    notes = config.dropped_notes(HOST, scope_of(*world.assets))
    assert notes[-1] == line
    assert all(ln.isascii() and ln.isprintable() for ln in notes)


# === I1033 the perimeter ======================================================================

def _need() -> None:
    for rev in (BASE, BH68_HEAD):
        probe = _git("cat-file", "-e", f"{rev}^{{commit}}")
        if probe is None or probe.returncode != 0:
            pytest.skip(f"git history unavailable: {rev} is absent")


def _head() -> str | None:
    """The commit that ADDED this file; None before it (the working tree is then read)."""
    out = _git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--", NEW_TEST)
    assert out is not None and out.returncode == 0
    commits = out.stdout.decode("ascii").split()
    return commits[-1] if commits else None


def _now(rel: str) -> str:
    head = _head()
    return (REPO / rel).read_text("utf-8") if head is None else _show(rel, head)


def _assert_touch(rel: str, rev: str, amended: set[str], added: set[str],
                  imports: Sequence[str] = ()) -> None:
    old, new = ast.parse(_show(rel, rev)), ast.parse(_now(rel))
    was, now = _definitions(old.body), _definitions(new.body)
    assert set(now) - set(was) == added, rel
    assert [k for k in now if k not in added] == list(was), rel  # none removed nor reordered
    assert _changed(was, now) == amended, rel
    assert _imports(new) == sorted([*_imports(old), *imports]), rel


ADDED = {"_DROPPED_SHOWN", "_DROPPED_TEXT_SHOWN", "_dropped_lines", "dropped_notes"}
SOURCES: dict[str, tuple[set[str], set[str]]] = {
    CONFIG_PY: ({"render_scope_md"}, ADDED), CLI_PY: ({"cmd_recon"}, set())}
# The sequel of I943, e756378..BH31: its five files -> (amended, added) by BH67, BH38 and BH31.
SEQUEL: dict[str, tuple[set[str], set[str]]] = {
    SCOPE_PY: ({"_is_excluded_as_is", "asset_allows_host", "asset_allows_url"},
               {"_BRACKETED_NET_RE", "_asset_url", "_same_host"}),
    CONFIG_PY: ({"render_scope_md"},
                {"RECON_MAX_SECONDS_ENV_PATH", "RECON_MAX_SECONDS_ENV_REASON",
                 "ReconMaxSecondsEnvError", "recon_max_seconds"} | ADDED),
    "src/bughunter/security/scope_guard.py": (set(), set()),
    "src/bughunter/notebook/leads.py": (set(), set()),
    "src/bughunter/notebook/writer.py": (set(), set()),
}
MARK = "BH31 (PLAN §BH31.5)"
# file -> (amended definitions, new imports, number of marks)
TEST_TOUCHES: dict[str, tuple[set[str], list[str], int]] = {
    "tests/test_scope_asset_types.py": (
        {"test_i696_host_like_mobile_is_never_a_host", "test_i700_value_is_stored_but_not_wired",
         "test_i700_ast_no_consumer_reads_the_new_fields"}, ["inspect"], 3),
    "tests/test_escalation_availability.py": ({"S18D_CLI_PINS"}, [], 1),
    "tests/test_hunter_toolbelt.py": (
        {"test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set"}, [], 1),
}


def test_i1033_the_changed_files_are_the_declared_set() -> None:
    _need()
    head = _head()
    changed = _names("diff", "--name-only", "--no-renames", BASE, *([head] if head else []))
    if head is None:
        changed |= _untracked("src", "tests")
    assert changed - {"PLAN.md"} == {*SOURCES, *TEST_TOUCHES, "README.md", NEW_TEST}


@pytest.mark.parametrize("rel", list(SOURCES))
def test_i1033_the_sources_change_by_the_declared_definitions(rel: str) -> None:
    _need()
    _assert_touch(rel, BASE, *SOURCES[rel])


@pytest.mark.parametrize("rel", list(SEQUEL))
def test_i1033_the_sequel_of_i943(rel: str) -> None:
    _need()
    _assert_touch(rel, BH68_HEAD, *SEQUEL[rel])


def test_i1033_the_readme_gains_its_block_alone() -> None:
    _need()
    now = _now("README.md")
    start = now.index("**Typed assets.**")
    end = now.index("Optional key `identity`", start)
    assert now[:start] + now[end:] == _show("README.md", BASE)


@pytest.mark.parametrize("rel", list(TEST_TOUCHES))
def test_i1033_every_test_touch_is_declared_and_marked(rel: str) -> None:
    _need()
    amended, imports, marks = TEST_TOUCHES[rel]
    _assert_touch(rel, BASE, amended, set(), imports)
    head = _head()
    diff = _git("diff", "-U0", BASE, *([head] if head else []), "--", rel)
    assert diff is not None and diff.returncode == 0, rel
    lines = [ln[1:] for ln in diff.stdout.decode("utf-8").splitlines()
             if ln.startswith("+") and not ln.startswith("+++")]
    assert sum(MARK in ln for ln in lines) == marks, rel
    assert not any(":(" + "exclude)" in ln for ln in lines), rel
