"""S1b-1 — scope admission, the ONLY way into the queue (PLAN §S1.8, §S1.13 I1/I2/I15).

I1 (discovered asset out of scope => no WorkItem, a traced ``dropped``), I2 (a lead with
ANY uncovered target — or none — is refused; a shrunk scope fails ``in_scope``), dedupe
by key without ever re-pointing an item at an unchecked endpoint, ``CAP_ITEMS``, a
path-restricted URL asset never widened, approvals bound to the frozen gates, and I15
(AST: ``admission.py`` is the only module passing ``create=True``). Fake clock, benign
IDOR-style placeholder URLs, no network.
"""

from __future__ import annotations

import ast
import socket
from collections.abc import Iterator
from pathlib import Path

import pytest

import bughunter
from bughunter.campaign.admission import admit_asset, admit_lead, in_scope
from bughunter.campaign.model import CampaignConfig, CampaignMeta, WorkItem
from bughunter.campaign.store import CampaignStore
from bughunter.memory import Endpoint
from bughunter.orchestrator.verticals import Lead
from bughunter.security import ExecutionPolicy, RateLimiter, ScopeGuard, detect_scope_asset

ASSETS = ("app.example", "*.corp.example", "https://shop.example/app/")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign unit test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _guard(assets: tuple[str, ...] = ASSETS) -> ScopeGuard:
    policy = ExecutionPolicy(required_user_agent="t/1.0",
                             host_exclusions=["secret.corp.example"])
    return ScopeGuard([detect_scope_asset(a) for a in assets], policy,
                      clock=lambda: 1_700_000_000.0,
                      limiter=RateLimiter(max_events=1, window_s=3600.0))


class _Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        self.now += 1.0
        return self.now


@pytest.fixture
def store(tmp_path: Path) -> Iterator[CampaignStore]:
    s = CampaignStore(tmp_path / "t", clock=_Clock())
    with s.lock():
        yield s


def _meta(**cfg: object) -> CampaignMeta:
    return CampaignMeta(id="cp_1", target="t", created_ts="", state="running",
                        config=CampaignConfig(**cfg))  # type: ignore[arg-type]


def _lead(ep_id: str, host: str, *, path: str = "/rest/basket/{id}",
          targets: tuple[str, ...] | None = None) -> Lead:
    url = f"https://{host}{path}"
    ep = Endpoint(id=ep_id, ts="", method="GET", url=url, host=host, path=path,
                  params=[{"name": "id", "in": "path"}], auth=True)
    if targets is None:
        targets = (url.replace("{id}", "1"), url.replace("{id}", "2"))
    return Lead("idor", ep, f"idor:GET:{path}:id", targets)


def _lines(store: CampaignStore) -> int:
    if not store.campaign_path.exists():
        return 0
    return len(store.campaign_path.read_text(encoding="utf-8").splitlines())


# --- I1: discovered assets ----------------------------------------------------------

@pytest.mark.parametrize(("candidate", "reason"), [
    ("https://other.example/x", "OUT_OF_SCOPE"),
    ("other.example", "OUT_OF_SCOPE"),                        # bare host: check_host
    ("https://secret.corp.example/", "EXCLUDED"),
    ("secret.corp.example", "EXCLUDED"),
    ("https://shop.example/app/page", "OUT_OF_SCOPE"),        # path-restricted: not widened
    ("https://user:pw@app.example/", "BAD_URL"),
    ("ftp://app.example/", "BAD_URL"),
    ("*.corp.example", "BAD_URL"),                            # no wildcard smuggled as host
    ("10.0.0.0/8", "BAD_URL"),
])
def test_i1_discovered_asset_out_of_scope_is_dropped(
    store: CampaignStore, candidate: str, reason: str
) -> None:
    adm = admit_asset(store, _guard(), _meta(), candidate, source="recon", approved_by=None)
    assert (adm.admitted, adm.item, adm.reason) == (False, None, reason)
    assert store.items("cp_1") == []
    (dropped,) = store.dropped("cp_1")
    assert dropped == adm.dropped and dropped.reason == reason and dropped.source == "recon"
    assert "pw" not in dropped.candidate and len(dropped.candidate) <= 200


@pytest.mark.parametrize(("candidate", "key"), [
    ("https://api.corp.example/v1/items?id=3", "https://api.corp.example/"),
    ("https://app.example:443/x", "https://app.example/"),
    ("http://app.example:8080/a", "http://app.example:8080/"),
    ("API.corp.example", "api.corp.example"),
])
def test_in_scope_discovered_asset_is_admitted(
    store: CampaignStore, candidate: str, key: str
) -> None:
    adm = admit_asset(store, _guard(), _meta(), candidate, source="recon", approved_by=None)
    assert adm.admitted and adm.reason == "ALLOW" and adm.dropped is None
    item = adm.item
    assert item is not None and store.items("cp_1") == [item]
    assert (item.kind, item.key, item.ref_id, item.status, item.source, item.approved_by) == (
        "asset", key, key, "to_recon", "recon", None
    )
    assert item.last is not None and (item.last.src, item.last.event) == (None, "CREATED")
    assert detect_scope_asset(item.ref_id).normalized == item.ref_id   # recon re-parses it


def test_admission_never_consumes_the_rate_limit(store: CampaignStore) -> None:
    guard = _guard()
    for c in ("https://a.corp.example/", "b.corp.example", "https://other.example/"):
        admit_asset(store, guard, _meta(), c, source="recon", approved_by=None)
    admit_lead(store, guard, _meta(), _lead("ep_1", "app.example"), status="to_hunt",
               finding_id=None, approved_by=None, source="config")
    assert guard.check_url("https://app.example/x", "AUTHENTICATED_TESTING").allow


def test_scope_asset_must_be_a_guard_asset(store: CampaignStore) -> None:
    ok = admit_asset(store, _guard(), _meta(), "app.example", source="scope",
                     approved_by="scope")
    assert ok.admitted and ok.item is not None and ok.item.approved_by == "scope"
    bad = admit_asset(store, _guard(), _meta(), "other.example", source="scope",
                      approved_by="scope")
    assert not bad.admitted and bad.reason == "OUT_OF_SCOPE" and bad.item is None
    assert [i.key for i in store.items("cp_1")] == ["app.example"]


def test_asset_approval_is_bound_to_the_frozen_gates(store: CampaignStore) -> None:
    with pytest.raises(ValueError):          # after_recon gated => cannot pre-approve
        admit_asset(store, _guard(), _meta(), "a.corp.example", source="recon",
                    approved_by="human")
    with pytest.raises(ValueError):
        admit_asset(store, _guard(), _meta(), "app.example", source="scope", approved_by=None)
    no_gate = _meta(gates=frozenset({"before_hunt"}))
    adm = admit_asset(store, _guard(), no_gate, "a.corp.example", source="recon",
                      approved_by="auto:no-gate")
    assert adm.item is not None and adm.item.approved_by == "auto:no-gate"
    assert _lines(store) == 1


# --- I2: leads ------------------------------------------------------------------------

def test_lead_with_all_targets_covered_is_admitted(store: CampaignStore) -> None:
    lead = _lead("ep_1", "app.example")
    adm = admit_lead(store, _guard(), _meta(max_attempts=3), lead, status="to_hunt",
                     finding_id=None, approved_by=None, source="config")
    item = adm.item
    assert adm.admitted and item is not None
    assert (item.kind, item.key, item.ref_id, item.family, item.max_attempts) == (
        "endpoint", lead.key, "ep_1", "idor", 3
    )
    assert in_scope(_guard(), item, lead)


@pytest.mark.parametrize(("targets", "reason"), [
    (("https://app.example/rest/basket/1", "https://other.example/rest/basket/2"),
     "OUT_OF_SCOPE"),
    (("https://app.example/rest/basket/1", "https://secret.corp.example/b/2"), "EXCLUDED"),
    (("https://app.example/rest/basket/1", "not a url"), "BAD_URL"),
    ((), "BAD_URL"),                                          # empty targets: refused
])
def test_i2_lead_with_any_uncovered_target_is_refused(
    store: CampaignStore, targets: tuple[str, ...], reason: str
) -> None:
    lead = _lead("ep_1", "app.example", targets=targets)
    adm = admit_lead(store, _guard(), _meta(), lead, status="to_hunt", finding_id=None,
                     approved_by=None, source="config")
    assert (adm.admitted, adm.item, adm.reason) == (False, None, reason)
    assert store.items("cp_1") == []
    assert adm.dropped is not None and store.dropped("cp_1") == [adm.dropped]
    assert adm.dropped.source == "config"


def test_i2_bare_str_targets_are_refused(store: CampaignStore) -> None:
    lead = _lead("ep_1", "app.example", targets="https://app.example/rest/basket/1")  # type: ignore[arg-type]
    adm = admit_lead(store, _guard(), _meta(), lead, status="to_hunt", finding_id=None,
                     approved_by=None, source="config")
    assert not adm.admitted and store.items("cp_1") == []


def test_i2_shrunk_scope_fails_in_scope(store: CampaignStore) -> None:
    lead = _lead("ep_1", "app.example")
    item = admit_lead(store, _guard(), _meta(), lead, status="to_hunt", finding_id=None,
                      approved_by=None, source="config").item
    asset = admit_asset(store, _guard(), _meta(), "app.example", source="scope",
                        approved_by="scope").item
    disc = admit_asset(store, _guard(), _meta(), "https://x.corp.example/", source="recon",
                       approved_by=None).item
    assert item is not None and asset is not None and disc is not None
    shrunk = _guard(("https://shop.example/app/",))
    assert in_scope(_guard(), item, lead) and not in_scope(shrunk, item, lead)
    assert in_scope(_guard(), asset, None) and not in_scope(shrunk, asset, None)
    assert in_scope(_guard(), disc, None) and not in_scope(shrunk, disc, None)


def test_in_scope_binds_the_lead_to_the_item(store: CampaignStore) -> None:
    lead = _lead("ep_1", "app.example")
    item = admit_lead(store, _guard(), _meta(), lead, status="to_hunt", finding_id=None,
                      approved_by=None, source="config").item
    assert item is not None
    other_ep = _lead("ep_2", "x.corp.example")               # same key, other endpoint
    assert other_ep.key == item.key
    assert not in_scope(_guard(), item, other_ep)
    assert not in_scope(_guard(), item, None)
    assert not in_scope(_guard(), item, _lead("ep_1", "app.example", targets=()))
    asset = admit_asset(store, _guard(), _meta(), "app.example", source="scope",
                        approved_by="scope").item
    assert asset is not None and not in_scope(_guard(), asset, lead)


# --- dedupe ---------------------------------------------------------------------------

def test_duplicate_returns_the_existing_item_unchanged(store: CampaignStore) -> None:
    first = admit_lead(store, _guard(), _meta(), _lead("ep_a", "app.example"),
                       status="to_hunt", finding_id=None, approved_by=None, source="config")
    n = _lines(store)
    again = admit_lead(store, _guard(), _meta(), _lead("ep_a", "app.example"),
                       status="to_hunt", finding_id=None, approved_by=None, source="config")
    assert (again.admitted, again.reason, again.item, again.dropped) == (
        False, "DUPLICATE", first.item, None
    )
    assert _lines(store) == n


def test_same_key_other_host_never_repoints_the_item(store: CampaignStore) -> None:
    """Lead.key has no host: a same-key lead elsewhere is scope-checked FIRST, and a
    duplicate keeps the ref_id (hence targets) checked when the item was admitted."""
    first = admit_lead(store, _guard(), _meta(), _lead("ep_a", "app.example"),
                       status="to_hunt", finding_id=None, approved_by=None, source="config")
    assert first.item is not None
    outside = admit_lead(store, _guard(), _meta(), _lead("ep_b", "other.example"),
                         status="to_hunt", finding_id=None, approved_by=None,
                         source="config")
    assert outside.reason == "OUT_OF_SCOPE" and outside.dropped is not None
    inside = admit_lead(store, _guard(), _meta(), _lead("ep_c", "y.corp.example"),
                        status="to_hunt", finding_id=None, approved_by=None, source="config")
    assert inside.reason == "DUPLICATE"
    (item,) = store.items("cp_1")
    assert item == first.item and item.ref_id == "ep_a"


def test_dedupe_assets_by_key(store: CampaignStore) -> None:
    a = admit_asset(store, _guard(), _meta(), "https://z.corp.example/a", source="recon",
                    approved_by=None)
    b = admit_asset(store, _guard(), _meta(), "https://z.corp.example/b?q=1", source="recon",
                    approved_by=None)
    assert a.admitted and b.reason == "DUPLICATE" and b.item == a.item


# --- CAP_ITEMS ------------------------------------------------------------------------

def test_cap_items(store: CampaignStore) -> None:
    meta = _meta(max_items=2)
    for i in range(2):
        assert admit_lead(store, _guard(), meta, _lead(f"ep_{i}", "app.example",
                                                       path=f"/r{i}/{{id}}"),
                          status="to_hunt", finding_id=None, approved_by=None,
                          source="config").admitted
    over = admit_lead(store, _guard(), meta, _lead("ep_9", "app.example", path="/r9/{id}"),
                      status="to_hunt", finding_id=None, approved_by=None, source="config")
    assert (over.admitted, over.reason, over.item) == (False, "CAP_ITEMS", None)
    assert over.dropped is not None and over.dropped.reason == "CAP_ITEMS"
    dup = admit_lead(store, _guard(), meta, _lead("ep_0", "app.example", path="/r0/{id}"),
                     status="to_hunt", finding_id=None, approved_by=None, source="config")
    assert dup.reason == "DUPLICATE"                          # duplicates are not capped
    asset = admit_asset(store, _guard(), meta, "q.corp.example", source="recon",
                        approved_by=None)
    assert asset.reason == "CAP_ITEMS"
    assert len(store.items("cp_1")) == 2


# --- status / approval consistency ----------------------------------------------------

def test_lead_status_and_approval_consistency(store: CampaignStore) -> None:
    lead = _lead("ep_1", "app.example")
    bad_calls: list[dict[str, object]] = [
        {"status": "to_hunt", "finding_id": "fd_1", "approved_by": None, "source": "config"},
        {"status": "to_validate", "finding_id": None, "approved_by": None, "source": "config"},
        {"status": "confirmed", "finding_id": "fd_1", "approved_by": None, "source": "config"},
        {"status": "to_hunt", "finding_id": None, "approved_by": "import", "source": "import"},
        {"status": "needs_human", "finding_id": None, "approved_by": None, "source": "config"},
        {"status": "to_hunt", "finding_id": None, "approved_by": "human", "source": "config"},
        {"status": "to_hunt", "finding_id": None, "approved_by": "auto:no-gate",
         "source": "config"},                                 # before_hunt is gated
    ]
    for kwargs in bad_calls:
        with pytest.raises(ValueError):
            admit_lead(store, _guard(), _meta(), lead, **kwargs)  # type: ignore[arg-type]
    assert _lines(store) == 0
    imported = admit_lead(store, _guard(), _meta(), lead, status="confirmed",
                          finding_id="fd_1", approved_by="import", source="import")
    assert imported.item is not None and imported.item.last is not None
    assert (imported.item.status, imported.item.last.event) == ("confirmed", "IMPORTED")
    no_gate = _meta(gates=frozenset())
    auto = admit_lead(store, _guard(), no_gate, _lead("ep_2", "app.example", path="/o/{id}"),
                      status="to_validate", finding_id="fd_2", approved_by="auto:no-gate",
                      source="config")
    assert auto.item is not None and auto.item.approved_by == "auto:no-gate"


# --- I15: a single door ---------------------------------------------------------------

# Unrelated APIs that legitimately take a ``create=`` keyword (exact file + callee).
_CREATE_ALLOWLIST = {("cli.py", "_resolve_scope"), ("cli.py", "resolve_scope")}


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""                                     # getattr(...)(...), lambdas, …: unnamed


def _create_true_callers() -> set[str]:
    """Modules that could pass a truthy ``create`` to ANY callee (covers getattr, aliases,
    ``functools.partial``), a ``**kwargs`` into ``put``, or a ``"create"`` dict key."""
    root = Path(bughunter.__file__).parent
    callers: set[str] = set()
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict) and any(
                isinstance(k, ast.Constant) and k.value == "create" for k in node.keys
            ):
                callers.add(rel)
            if not isinstance(node, ast.Call):
                continue
            name = _callee(node.func)
            for kw in node.keywords:
                literal_false = isinstance(kw.value, ast.Constant) and kw.value.value is False
                if kw.arg == "create" and not literal_false and (rel, name) not in (
                    _CREATE_ALLOWLIST
                ):
                    callers.add(rel)
                if kw.arg is None and name == "put":
                    callers.add(rel)
    return callers


def test_i15_admission_is_the_only_module_creating_items() -> None:
    assert _create_true_callers() == {"campaign/admission.py"}


# --- BLOCK 1: a bare host never widens a URL asset -------------------------------------

URL_ONLY = ("https://shop.example/app/", "http://10.0.0.5:8080/app/")


@pytest.mark.parametrize("host", ["shop.example", "10.0.0.5", "SHOP.example"])
def test_bare_host_of_a_url_asset_is_dropped(store: CampaignStore, host: str) -> None:
    guard = _guard(URL_ONLY)
    assert guard.check_host(host.lower()).allow                    # the guard alone says yes
    adm = admit_asset(store, guard, _meta(), host, source="recon", approved_by=None)
    assert (adm.admitted, adm.item, adm.reason) == (False, None, "OUT_OF_SCOPE")
    assert store.items("cp_1") == []


@pytest.mark.parametrize("key", ["shop.example", "10.0.0.5"])
def test_handmade_bare_host_asset_fails_in_scope(key: str) -> None:
    item = WorkItem(id="wi_1", ts="", campaign_id="cp_1", kind="asset", key=key, ref_id=key,
                    family=None, status="to_recon", approved_by="human", source="recon")
    assert not in_scope(_guard(URL_ONLY), item, None)
    assert in_scope(_guard(("shop.example", "http://10.0.0.5:8080/app/")), item, None) is (
        key == "shop.example"
    )


# --- BLOCK 3: IPv6 never crashes -------------------------------------------------------

@pytest.mark.parametrize("candidate", ["http://[fe80::1]/x", "https://[::1]:8443/a",
                                       "http://[fe80::1"])
def test_ipv6_url_candidate_is_bad_url(store: CampaignStore, candidate: str) -> None:
    adm = admit_asset(store, _guard(), _meta(), candidate, source="recon", approved_by=None)
    assert (adm.admitted, adm.reason) == (False, "BAD_URL")
    assert store.items("cp_1") == []


def test_ipv6_bare_host_is_dropped(store: CampaignStore) -> None:
    adm = admit_asset(store, _guard(), _meta(), "fe80::1", source="recon", approved_by=None)
    assert not adm.admitted and store.items("cp_1") == []


# --- fail closed -------------------------------------------------------------------------

def test_in_scope_fails_closed_for_an_unknown_source(store: CampaignStore) -> None:
    item = admit_asset(store, _guard(), _meta(), "app.example", source="scope",
                       approved_by="scope").item
    assert item is not None and in_scope(_guard(), item, None)
    object.__setattr__(item, "source", "burp")                      # e.g. a future S3 source
    assert not in_scope(_guard(), item, None)


def test_non_str_target_is_bad_url(store: CampaignStore) -> None:
    lead = _lead("ep_1", "app.example",
                 targets=("https://app.example/rest/basket/1", 123))  # type: ignore[arg-type]
    adm = admit_lead(store, _guard(), _meta(), lead, status="to_hunt", finding_id=None,
                     approved_by=None, source="config")
    assert (adm.admitted, adm.reason) == (False, "BAD_URL") and store.items("cp_1") == []


# --- dropped dedupe ----------------------------------------------------------------------

def test_dropped_records_are_deduped(store: CampaignStore) -> None:
    first = admit_asset(store, _guard(), _meta(), "https://other.example/x", source="recon",
                        approved_by=None)
    again = admit_asset(store, _guard(), _meta(), "https://other.example/x", source="recon",
                        approved_by=None)
    assert first.dropped is not None and again.dropped == first.dropped
    assert store.dropped("cp_1") == [first.dropped]
    other = admit_lead(store, _guard(), _meta(),
                       _lead("ep_1", "app.example", targets=("https://other.example/x",)),
                       status="to_hunt", finding_id=None, approved_by=None, source="config")
    assert other.dropped is not None and other.dropped.id != first.dropped.id  # other source
    assert len(store.dropped("cp_1")) == 2
