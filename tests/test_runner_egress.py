"""S4-7b — the kernel egress drop-in renderer (PLAN « Incrément S4 » §S4.16.4(b) as re-read in
v1.22.9; I83).

* ``plan_egress`` / ``render_dropin`` are deterministic (same input => same bytes; golden text);
  deny-internal denies EVERY range of ``INTERNAL_RANGES`` and allows EXACTLY ``localhost`` +
  the internal endpoint / DNS-resolver addresses + the internal IP / CIDR assets; a scope
  host resolving to ``10.x`` is NOT allowed and a scope name is never even resolved; allowlist
  + a wildcard asset / an unreadable scope or resolv.conf / an unresolved name => 2;
* ``runner egress`` writes nothing (identical tree, no ``state/.runner/``), reads the
  environment like ``runner run`` (missing variable => 2), resolves through the injected seam
  only (sockets refused), prints CIDRs / roles / aliases only (target names, URLs, endpoint
  host names and secrets are canaries); no comment at the end of a line; the shipped unit is
  unchanged; no ``systemctl`` string in the code.
"""

from __future__ import annotations

import ast
import ipaddress
import json
import socket
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

from _runner_rig import Rig, make_campaign, make_rig, no_network, no_popen, tree
from bughunter import cli
from bughunter.runner import egress
from bughunter.runner.egress import (
    INTERNAL_RANGES,
    EgressError,
    EgressPlan,
    Endpoint,
    parse_resolv_conf,
    plan_egress,
    render_dropin,
)
from bughunter.security.scope import Scope, detect_scope_asset

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bughunter"
SMOKE = ROOT / "tests" / "fixtures" / "offline-card.yaml"
UNIT = ROOT / "packaging" / "systemd" / "bughunter-runner.service"
URL_ENV, TOKEN_ENV = "BUGHUNTER_WEBHOOK_URL", "BUGHUNTER_WEBHOOK_TOKEN"
WEBHOOK_URL = "https://hooks.canaryhook.example/s/CANARYPATH?k=CANARYQUERY"
CANARIES = ("canaryhook", "CANARYPATH", "CANARYQUERY", "CANARYTOKEN", "canarysmtp",
            "canary-target", "canaryllm", "https://", "http://")


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    no_network(monkeypatch)
    no_popen(monkeypatch)

    def no_dns(*a: object, **k: object) -> None:
        raise AssertionError("real DNS in an S4-7b test")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    for var in (URL_ENV, TOKEN_ENV, "BUGHUNTER_SMTP_USER", "BUGHUNTER_SMTP_PASSWORD"):
        monkeypatch.delenv(var, raising=False)
    yield


class FakeDNS:
    """The injected resolver: ``answers[name]`` (absent => failure); records every query."""

    def __init__(self, answers: dict[str, Sequence[str]] | None = None) -> None:
        self.answers = dict(answers or {})
        self.queries: list[str] = []

    def __call__(self, host: str) -> Sequence[str]:
        self.queries.append(host)
        if host not in self.answers:
            raise socket.gaierror(-2, "Name or service not known")
        return self.answers[host]


def scope(*assets: str) -> Scope:
    return Scope(assets=[detect_scope_asset(a) for a in assets], exclusions=[])


def lines(text: str) -> list[str]:
    return text.splitlines()


def allow_line(text: str) -> list[str]:
    (line,) = [x for x in lines(text) if x.startswith("IPAddressAllow=") and x != "IPAddressAllow="]
    return line.removeprefix("IPAddressAllow=").split(" ")


def deny_line(text: str) -> list[str]:
    (line,) = [x for x in lines(text) if x.startswith("IPAddressDeny=") and x != "IPAddressDeny="]
    return line.removeprefix("IPAddressDeny=").split(" ")


# --- resolv.conf --------------------------------------------------------------------------------


def test_parse_resolv_conf() -> None:
    text = ("# generated\n; comment\nsearch example.internal\noptions edns0\n"
            "nameserver 100.100.100.100\n\tnameserver\t10.0.0.2  # vpc\n"
            "nameserver 100.100.100.100\nnameserver resolver.example\n"
            "nameserver fd7a:115c:a1e0::53\n#nameserver 9.9.9.9\nnameserver 127.0.0.53;x\n"
            "nameserver\nnameserver 1.2.3\n  nameserver 8.8.8.8\n")
    assert parse_resolv_conf(text) == ("100.100.100.100", "10.0.0.2", "fd7a:115c:a1e0::53",
                                       "127.0.0.53", "8.8.8.8")
    assert parse_resolv_conf("") == () and Path("/etc/resolv.conf") == egress.RESOLV_CONF


def test_the_resolve_seam_dedups_and_keeps_order(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(host: str, port: object) -> list[Any]:
        assert port is None
        return [(socket.AF_INET, 1, 6, "", ("10.0.0.7", 0)),
                (socket.AF_INET, 2, 17, "", ("10.0.0.7", 0)),
                (socket.AF_INET6, 1, 6, "", ("fd00::7", 0, 0, 0)),
                (socket.AF_INET, 1, 6, "", ("10.0.0.8", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    assert egress._resolve("llm.internal") == ("10.0.0.7", "fd00::7", "10.0.0.8")


# --- plan_egress: deny-internal -------------------------------------------------------------------


def test_deny_internal_denies_every_internal_range_and_allows_exactly_what_is_needed() -> None:
    dns = FakeDNS({"llm.canaryllm.example": ["100.101.102.103"],
                   "pub.canaryllm.example": ["203.0.113.10"],
                   "canary-target.example": ["10.9.9.9"]})
    plan = plan_egress(
        mode="deny-internal",
        endpoints=[Endpoint("llm endpoint #1", "llm.canaryllm.example"),
                   Endpoint("llm endpoint #2", "pub.canaryllm.example"),
                   Endpoint("tokenizer endpoint #2", "fd7a:115c:a1e0::9"),
                   Endpoint("webhook endpoint", "127.0.0.1"),
                   Endpoint("smtp endpoint", "192.168.1.25")],
        scopes={"t1": scope("canary-target.example", "*.canary-target.example",
                            "10.20.0.0/16", "203.0.113.0/24", "https://172.16.5.5/app",
                            "fd00:1::/64"),
                "t2": None},
        resolve=dns, resolvers=["100.100.100.100", "127.0.0.53", "8.8.8.8", "10.0.0.2"])
    assert plan.deny == INTERNAL_RANGES
    assert plan.allow == ("localhost", "10.0.0.2/32", "10.20.0.0/16", "100.100.100.100/32",
                          "100.101.102.103/32", "172.16.5.5/32", "192.168.1.25/32",
                          "fd00:1::/64", "fd7a:115c:a1e0::9/128")
    assert "canary-target.example" not in dns.queries               # a scope name: never resolved
    assert dns.queries == ["llm.canaryllm.example", "pub.canaryllm.example"]
    assert plan.notes == (
        "allow 10.0.0.2/32: dns resolver #4", "allow 10.20.0.0/16: scope asset of t1",
        "allow 100.100.100.100/32: dns resolver #1", "allow 100.101.102.103/32: llm endpoint #1",
        "allow 172.16.5.5/32: scope asset of t1", "allow 192.168.1.25/32: smtp endpoint",
        "allow fd00:1::/64: scope asset of t1",
        "allow fd7a:115c:a1e0::9/128: tokenizer endpoint #2",
        "scope of t2 unreadable: its IP/CIDR assets are not allowed")


def test_a_scope_host_resolving_internal_is_never_allowed() -> None:
    dns = FakeDNS({"intranet.example": ["10.0.0.5"], "a.example": ["10.0.0.6"]})
    plan = plan_egress(mode="deny-internal", endpoints=[],
                       scopes={"t1": scope("a.example", "intranet", "https://a.example/x")},
                       resolve=dns, resolvers=[])
    assert plan.allow == ("localhost",) and dns.queries == []


def test_unresolved_endpoints_and_unreadable_resolv_conf_are_notes() -> None:
    plan = plan_egress(mode="deny-internal",
                       endpoints=[Endpoint("llm endpoint #1", "llm.canaryllm.example")],
                       scopes={}, resolve=None, resolvers=None)
    assert plan.allow == ("localhost",) and plan.deny == INTERNAL_RANGES
    assert plan.notes == (
        "unresolved: llm endpoint #1 (allow it by hand if it is internal)",
        "resolv.conf unreadable: allow your DNS resolver by hand if it is not loopback")
    failing = plan_egress(mode="deny-internal",
                          endpoints=[Endpoint("webhook endpoint", "hooks.canaryhook.example")],
                          scopes={}, resolve=FakeDNS(), resolvers=[])
    assert failing.notes == ("unresolved: webhook endpoint (allow it by hand if it is internal)",)


@pytest.mark.parametrize(("resolver", "allowed"), [
    ("100.100.100.100", ["100.100.100.100/32"]), ("127.0.0.53", []), ("::1", []),
    ("169.254.169.253", ["169.254.169.253/32"]), ("8.8.8.8", []), ("fe80::1%eth0", ["fe80::1/128"]),
])
def test_dns_resolvers_in_deny_internal(resolver: str, allowed: list[str]) -> None:
    plan = plan_egress(mode="deny-internal", endpoints=[], scopes={}, resolve=None,
                       resolvers=parse_resolv_conf(f"nameserver {resolver}\n"))
    assert list(plan.allow) == ["localhost", *allowed]


def test_every_internal_range_is_denied_and_covered() -> None:
    text = render_dropin(plan_egress(mode="deny-internal", endpoints=[], scopes={},
                                     resolve=None, resolvers=[]), generated_ts="T")
    assert deny_line(text) == list(INTERNAL_RANGES)
    for needed in ("169.254.169.254", "10.0.0.1", "172.31.255.255", "192.168.0.1",
                   "100.64.0.1", "0.0.0.0", "fd00::1", "fe80::1", "192.0.0.170", "224.0.0.1"):
        ip = ipaddress.ip_address(needed)
        assert any(ip in ipaddress.ip_network(r) for r in INTERNAL_RANGES), needed
    for public in ("8.8.8.8", "203.0.113.1", "2001:db8::1", "127.0.0.1"):
        ip = ipaddress.ip_address(public)
        assert not any(ip in ipaddress.ip_network(r) for r in INTERNAL_RANGES), public


# --- plan_egress: allowlist -----------------------------------------------------------------------


def test_allowlist_denies_any_and_allows_every_needed_address() -> None:
    dns = FakeDNS({"llm.canaryllm.example": ["203.0.113.10", "2001:db8::10"],
                   "canary-target.example": ["198.51.100.7", "198.51.100.7"],
                   "api.canary-target.example": ["198.51.100.8"]})
    plan = plan_egress(
        mode="allowlist",
        endpoints=[Endpoint("llm endpoint #1", "llm.canaryllm.example"),
                   Endpoint("webhook endpoint", "203.0.113.10")],
        scopes={"t1": scope("canary-target.example", "api.canary-target.example",
                            "192.0.2.0/24", "https://192.0.2.200/x")},
        resolve=dns, resolvers=["1.1.1.1"])
    assert plan.deny == ("any",)
    assert plan.allow == ("localhost", "1.1.1.1/32", "192.0.2.0/24", "192.0.2.200/32",
                          "198.51.100.7/32", "198.51.100.8/32", "203.0.113.10/32",
                          "2001:db8::10/128")
    assert "allow 203.0.113.10/32: llm endpoint #1" in plan.notes        # first role wins
    assert "allow 1.1.1.1/32: dns resolver #1" in plan.notes


@pytest.mark.parametrize(("kwargs", "match"), [
    ({"scopes": {"t1": scope("*.canary-target.example")}}, "scope of t1 has a wildcard"),
    ({"scopes": {"t1": None}}, "scope of t1 unreadable"),
    ({"resolvers": None}, "resolv.conf unreadable"),
    ({"resolve": None, "scopes": {"t1": scope("canary-target.example")}}, "scope of t1"),
    ({"resolve": None, "endpoints": [Endpoint("llm endpoint #1", "llm.canaryllm.example")]},
     "llm endpoint #1 could not be resolved"),
    ({"scopes": {"t1": scope("canary-target.example")}}, "scope of t1: an exact host"),
    ({"endpoints": [Endpoint("smtp endpoint", "smtp.canarysmtp.example")]},
     "smtp endpoint could not be resolved"),
])
def test_allowlist_refusals_name_roles_and_aliases_only(kwargs: dict[str, Any],
                                                        match: str) -> None:
    args: dict[str, Any] = {"mode": "allowlist", "endpoints": [], "scopes": {},
                            "resolve": FakeDNS(), "resolvers": []}
    args.update(kwargs)
    with pytest.raises(EgressError, match=match) as info:
        plan_egress(**args)
    for canary in CANARIES:
        assert canary not in str(info.value), canary


def test_an_unknown_mode_is_refused() -> None:
    with pytest.raises(EgressError):
        plan_egress(mode="open", endpoints=[], scopes={}, resolve=None,  # type: ignore[arg-type]
                    resolvers=[])


# --- render_dropin --------------------------------------------------------------------------------


GOLDEN = """\
# bughunter runner egress (mode: deny-internal), generated 2026-12-01T00:00:00Z
# Kernel egress layer IN ADDITION to the scope guard: it never replaces it.
# Review it, then install it as documented in packaging/systemd/README.md.
[Service]
IPAddressDeny=
IPAddressAllow=
# allow 10.0.0.2/32: dns resolver #1
# allow 100.101.102.103/32: llm endpoint #1
# scope of t2 unreadable: its IP/CIDR assets are not allowed
IPAddressDeny=0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 \
192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4 fc00::/7 fe80::/10 ff00::/8
IPAddressAllow=localhost 10.0.0.2/32 100.101.102.103/32
"""


def _golden_plan(order: int) -> EgressPlan:
    endpoints = [Endpoint("llm endpoint #1", "100.101.102.103"),
                 Endpoint("llm endpoint #2", "203.0.113.4")]
    scopes: dict[str, Scope | None] = {"t2": None}
    return plan_egress(mode="deny-internal", endpoints=endpoints[::order], scopes=scopes,
                       resolve=None, resolvers=["10.0.0.2"])


def test_render_is_exact_and_deterministic() -> None:
    text = render_dropin(_golden_plan(1), generated_ts="2026-12-01T00:00:00Z")
    assert text == GOLDEN
    assert text == render_dropin(_golden_plan(1), generated_ts="2026-12-01T00:00:00Z")
    assert text == render_dropin(_golden_plan(-1), generated_ts="2026-12-01T00:00:00Z")
    allowlist = render_dropin(EgressPlan("allowlist", ("localhost", "192.0.2.1/32"), ("any",),
                                         ()), generated_ts="T")
    assert allowlist.endswith("IPAddressDeny=any\nIPAddressAllow=localhost 192.0.2.1/32\n")


def test_no_comment_at_the_end_of_a_line() -> None:
    plan = plan_egress(mode="deny-internal", endpoints=[Endpoint("llm endpoint #1", "10.1.1.1")],
                       scopes={"t1": None}, resolve=None, resolvers=None)
    for line in lines(render_dropin(plan, generated_ts="T")):
        assert line.startswith("#") or "#" not in line, line
        assert line == line.strip()


def test_sorting_ipv4_then_ipv6_network_then_prefix_and_dedup() -> None:
    plan = plan_egress(mode="allowlist",
                       endpoints=[Endpoint("a", "fd00::1"), Endpoint("b", "10.0.0.1"),
                                  Endpoint("c", "10.0.0.1"), Endpoint("d", "9.0.0.0")],
                       scopes={"t1": scope("10.0.0.0/8", "10.0.0.0/24", "fd12::/16")},
                       resolve=None, resolvers=[])
    assert plan.allow == ("localhost", "9.0.0.0/32", "10.0.0.0/8", "10.0.0.0/24",
                          "10.0.0.1/32", "fd00::1/128", "fd12::/16")
    assert "allow 10.0.0.1/32: b" in plan.notes and "allow 10.0.0.1/32: c" not in plan.notes


# --- module guards --------------------------------------------------------------------------------


_ALLOWED_IMPORTS = {"__future__", "collections.abc", "dataclasses", "ipaddress", "re", "socket",
                    "typing", "urllib.parse", "bughunter.security.scope",
                    "pathlib"}    # pathlib: RESOLV_CONF = Path(...) (see the delivery note)


def test_egress_imports_writes_and_strings() -> None:
    tree_ = ast.parse((SRC / "runner" / "egress.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree_):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 or node.module == "config", node.module
            if node.level == 0 and node.module:
                imported.add(node.module)
    assert imported <= _ALLOWED_IMPORTS, imported - _ALLOWED_IMPORTS
    called = {ast.unparse(n.func) for n in ast.walk(tree_) if isinstance(n, ast.Call)}
    assert not {c for c in called if c.split(".")[-1] in {
        "open", "write_text", "write_bytes", "mkdir", "unlink", "replace", "rename",
        "atomic_write_text", "append_jsonl", "system", "run", "Popen"}}, called
    assert "scope_guard" not in (SRC / "runner" / "egress.py").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", [SRC / "runner" / "egress.py", SRC / "cli.py"])
def test_no_systemctl_string_in_the_code(path: Path) -> None:
    tree_ = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree_):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert "systemctl" not in node.value and "systemd-run" not in node.value


def test_the_shipped_unit_is_unchanged_by_the_drop_in() -> None:
    text = UNIT.read_text(encoding="utf-8")
    assert "IPAddressDeny" not in text and "IPAddressAllow" not in text


def test_the_runner_parser_offers_egress_without_installing(
        capsys: pytest.CaptureFixture[str]) -> None:
    parser = cli.build_parser()
    with pytest.raises(SystemExit) as info:
        parser.parse_args(["runner", "egress", "--egress-mode", "open"])
    assert info.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice: 'open'" in err and "ambiguous" not in err      # the right reason
    args = parser.parse_args(["runner", "egress"])
    assert (args.egress_mode, args.no_resolve, args.func) == ("deny-internal", False,
                                                             cli.cmd_runner_egress)
    for mode in ("deny-internal", "allowlist"):
        assert parser.parse_args(["runner", "egress", "--egress-mode", mode]).egress_mode == mode


# --- the CLI --------------------------------------------------------------------------------------


def card(tmp: Path, name: str, endpoint: str, tokenize: str = "/tokenize") -> Path:
    text = SMOKE.read_text(encoding="utf-8")
    text = text.replace("id: test-offline", f"id: {name}")
    text = text.replace("endpoint: http://localhost:9/v1", f"endpoint: {endpoint}")
    # The offline fixture is an approx card; these cases need a SERVER tokenizer, whose
    # host is the second egress endpoint a card can name.
    assert "tokenizer: approx" in text
    text = text.replace("tokenizer: approx", f"tokenizer: server\ntokenize_endpoint: {tokenize}")
    path = tmp / "cards" / f"{name}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def write_cfg(rig: Rig, targets: list[dict[str, Any]], notify: dict[str, Any] | None = None
              ) -> str:
    doc: dict[str, Any] = {"version": 1, "runner_label": "vps-test", "dispatch_reserve": 6,
                           "recon_reserve": 30, "targets": targets}
    if notify is not None:
        doc["notify"] = notify
    path = rig.tmp / "etc" / "runner.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=True), encoding="utf-8")
    return str(path)


def _scope_file(rig: Rig, target: str, assets: list[str]) -> None:
    path = rig.state / f"bughunter_{target}" / "scope.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"assets": assets, "exclusions": []}), encoding="utf-8")


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Rig, FakeDNS, Path]:
    rig = make_rig(tmp_path, monkeypatch)
    dns = FakeDNS({"llm.canaryllm.example": ["100.101.102.103"],
                   "tok.canaryllm.example": ["10.3.3.3"],
                   "localhost": ["127.0.0.1", "::1"],
                   "hooks.canaryhook.example": ["203.0.113.50"],
                   "smtp.canarysmtp.example": ["192.168.7.7"],
                   "canary-target.example": ["198.51.100.66"],
                   "api.canary-target.example": ["198.51.100.9"]})
    monkeypatch.setattr(egress, "_resolve", dns)
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 100.100.100.100\nnameserver 127.0.0.53\n")
    monkeypatch.setattr(egress, "RESOLV_CONF", resolv)
    monkeypatch.setattr(cli, "_runner_now", lambda: 1_796_083_200.0)   # 2026-12-01T00:00:00Z

    def refuse(*a: object, **k: object) -> None:
        raise AssertionError("runner egress built a notifier")

    monkeypatch.setattr(cli, "build_notifier", refuse)
    return rig, dns, resolv


def _targets(rig: Rig) -> list[dict[str, Any]]:
    a = card(rig.tmp, "card-a", "http://llm.canaryllm.example:8080/v1",
             "http://tok.canaryllm.example:8081/tokenize")
    card(rig.tmp, "card-b", "http://localhost:9/v1")
    routing = rig.tmp / "cards" / "routing.yaml"
    routing.write_text(yaml.safe_dump({"kind": "routing", "version": 1, "default": "card-b.yaml",
                                       "phases": {"hunt": "card-a.yaml"}}), encoding="utf-8")
    make_campaign(rig.state, "canary-target.example")
    make_campaign(rig.state, "other.example")
    _scope_file(rig, "canary-target.example",
                ["canary-target.example", "api.canary-target.example", "10.20.0.0/16"])
    _scope_file(rig, "other.example", ["192.0.2.0/24"])
    return [{"target": "canary-target.example", "alias": "t1", "model": str(a)},
            {"target": "other.example", "alias": "t2", "routing": str(routing)}]


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_runner_egress_deny_internal_end_to_end(setup: tuple[Rig, FakeDNS, Path],
                                                monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    rig, dns, _ = setup
    targets = _targets(rig)
    cfg = write_cfg(rig, targets, notify={
        "channels": ["log", "webhook", "email"], "webhook": {"url_env": URL_ENV,
                                                            "token_env": TOKEN_ENV},
        "email": {"host": "smtp.canarysmtp.example", "port": 587, "security": "starttls",
                  "sender": "b@notify.example", "recipients": ["o@notify.example"]}})
    monkeypatch.setenv(URL_ENV, WEBHOOK_URL)
    monkeypatch.setenv(TOKEN_ENV, "CANARYTOKEN-1")
    before = tree(rig.tmp)
    code, out, err = _run(["runner", "egress", "--config", cfg], capsys)
    assert (code, err) == (0, "")
    assert tree(rig.tmp) == before and not (rig.state / ".runner").exists()
    assert out.startswith("# bughunter runner egress (mode: deny-internal), generated "
                          "2026-12-01T00:00:00Z\n")
    assert deny_line(out) == list(INTERNAL_RANGES)
    assert allow_line(out) == ["localhost", "10.3.3.3/32", "10.20.0.0/16",
                               "100.100.100.100/32", "100.101.102.103/32", "192.168.7.7/32"]
    assert "# allow 100.101.102.103/32: llm endpoint #1" in out
    assert "# allow 10.3.3.3/32: tokenizer endpoint #1" in out
    assert "# allow 192.168.7.7/32: smtp endpoint" in out
    assert "# allow 100.100.100.100/32: dns resolver #1" in out
    assert "# allow 10.20.0.0/16: scope asset of t1" in out
    assert "203.0.113.50" not in out                            # a public webhook: no line
    assert "canary-target.example" not in dns.queries and "api.canary-target.example" \
        not in dns.queries                                      # scope names never resolved
    for canary in CANARIES:
        assert canary not in out, canary


def test_runner_egress_allowlist_lists_the_webhook_ip_never_its_name(
        setup: tuple[Rig, FakeDNS, Path], monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig, dns, _ = setup
    targets = _targets(rig)
    cfg = write_cfg(rig, targets, notify={"channels": ["log", "webhook"],
                                          "webhook": {"url_env": URL_ENV}})
    monkeypatch.setenv(URL_ENV, WEBHOOK_URL)
    code, out, err = _run(["runner", "egress", "--config", cfg, "--egress-mode", "allowlist"],
                           capsys)
    assert (code, err) == (0, "")
    assert deny_line(out) == ["any"]
    assert allow_line(out) == ["localhost", "10.3.3.3/32", "10.20.0.0/16",
                               "100.100.100.100/32", "100.101.102.103/32", "127.0.0.1/32",
                               "127.0.0.53/32", "192.0.2.0/24", "198.51.100.9/32",
                               "198.51.100.66/32", "203.0.113.50/32", "::1/128"]
    assert "# allow 203.0.113.50/32: webhook endpoint" in out
    assert "# allow 198.51.100.66/32: scope asset of t1" in out
    for canary in CANARIES:
        assert canary not in out, canary


def test_no_resolve_never_resolves(setup: tuple[Rig, FakeDNS, Path],
                                   capsys: pytest.CaptureFixture[str]) -> None:
    rig, dns, _ = setup
    cfg = write_cfg(rig, _targets(rig))
    code, out, _ = _run(["runner", "egress", "--config", cfg, "--no-resolve"], capsys)
    assert code == 0 and dns.queries == []
    assert "# unresolved: llm endpoint #1 (allow it by hand if it is internal)" in out
    assert "# unresolved: tokenizer endpoint #1 (allow it by hand if it is internal)" in out
    assert allow_line(out) == ["localhost", "10.20.0.0/16", "100.100.100.100/32"]
    code, out, err = _run(["runner", "egress", "--config", cfg, "--no-resolve", "--egress-mode",
                           "allowlist"], capsys)
    assert code == 2 and out == "" and "could not be resolved" in err and dns.queries == []


def test_allowlist_with_a_wildcard_scope_exits_2(setup: tuple[Rig, FakeDNS, Path],
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    targets = _targets(rig)
    _scope_file(rig, "other.example", ["*.other.example"])
    cfg = write_cfg(rig, targets)
    before = tree(rig.tmp)
    code, out, err = _run(["runner", "egress", "--config", cfg, "--egress-mode", "allowlist"],
                           capsys)
    assert code == 2 and out == "" and "scope of t2 has a wildcard asset" in err
    assert "other.example" not in err and tree(rig.tmp) == before
    code, out, _ = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 0                                           # deny-internal: fine


def test_unreadable_resolv_conf(setup: tuple[Rig, FakeDNS, Path],
                                monkeypatch: pytest.MonkeyPatch,
                                capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, resolv = setup
    cfg = write_cfg(rig, _targets(rig))
    monkeypatch.setattr(egress, "RESOLV_CONF", resolv.parent / "missing.conf")
    code, out, _ = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 0
    assert ("# resolv.conf unreadable: allow your DNS resolver by hand if it is not "
            "loopback") in out
    code, out, err = _run(["runner", "egress", "--config", cfg, "--egress-mode", "allowlist"],
                           capsys)
    assert code == 2 and "resolv.conf unreadable" in err


def test_unreadable_scope_is_a_note(setup: tuple[Rig, FakeDNS, Path],
                                    capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    targets = _targets(rig)
    (rig.state / "bughunter_other.example" / "scope.json").write_text("{torn")
    cfg = write_cfg(rig, targets)
    code, out, _ = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 0 and "# scope of t2 unreadable: its IP/CIDR assets are not allowed" in out


def test_missing_variable_exits_2_before_the_cards(setup: tuple[Rig, FakeDNS, Path],
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    cfg = write_cfg(rig, [{"target": "x.example", "alias": "t1",
                           "model": str(rig.tmp / "missing-card.yaml")}],
                    notify={"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV}})
    before = tree(rig.tmp)
    code, out, err = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 2 and out == "" and f"${URL_ENV} is not set" in err
    assert tree(rig.tmp) == before and not (rig.state / ".runner").exists()


@pytest.mark.parametrize("broken", ["missing", "invalid", "yaml", "routing"])
def test_an_unloadable_card_exits_2_naming_the_alias(
        broken: str, setup: tuple[Rig, FakeDNS, Path],
        capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    path = rig.tmp / "cards" / "canarybroken.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    entry: dict[str, Any] = {"target": "canary-target.example", "alias": "t1"}
    if broken == "invalid":
        path.write_text("id: x\n")
    elif broken == "yaml":
        path.write_text("id: [unclosed\n")
    elif broken == "routing":
        path.write_text("kind: routing\nversion: 1\ndefault: nowhere.yaml\n")
    entry["routing" if broken == "routing" else "model"] = str(path)
    cfg = write_cfg(rig, [entry])
    code, out, err = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 2 and out == ""
    assert "target t1: cannot load its model card(s) (" in err and "Traceback" not in err
    assert "canarybroken" not in err and "canary-target" not in err


def test_an_invalid_config_exits_2(setup: tuple[Rig, FakeDNS, Path],
                                   capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    bad = rig.tmp / "etc" / "bad.yaml"
    bad.parent.mkdir(parents=True, exist_ok=True)
    bad.write_text("version: 1\ntargets: []\n")
    code, out, err = _run(["runner", "egress", "--config", str(bad)], capsys)
    assert code == 2 and out == "" and "targets" in err


def test_identical_cards_and_hosts_are_merged(setup: tuple[Rig, FakeDNS, Path],
                                              capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    a = card(rig.tmp, "card-a", "http://10.1.1.1:8080/v1")
    b = card(rig.tmp, "card-b", "http://10.1.1.1:9090/v1", "http://10.2.2.2/tokenize")
    for t in ("a.example", "b.example", "c.example"):
        make_campaign(rig.state, t)
    cfg = write_cfg(rig, [{"target": "a.example", "alias": "t1", "model": str(a)},
                          {"target": "b.example", "alias": "t2", "model": str(a)},
                          {"target": "c.example", "alias": "t3", "model": str(b)}])
    code, out, _ = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 0
    notes = [x for x in lines(out) if x.startswith("# allow")]
    assert notes == ["# allow 10.1.1.1/32: llm endpoint #1",
                     "# allow 10.2.2.2/32: tokenizer endpoint #2",
                     "# allow 100.100.100.100/32: dns resolver #1"]


def test_runner_egress_twice_gives_the_same_bytes(setup: tuple[Rig, FakeDNS, Path],
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    cfg = write_cfg(rig, _targets(rig))
    first = _run(["runner", "egress", "--config", cfg], capsys)
    second = _run(["runner", "egress", "--config", cfg], capsys)
    assert first == second and first[0] == 0


# --- v1.22.10: never-allowed ranges and metadata addresses (Allow wins over Deny) ---------------

NEVER_MSG = ("scope of t1: an asset overlaps a never-allowed range (link-local/metadata, "
             "multicast, reserved): narrow the scope")
BEYOND_MSG = ("scope of t1: an asset spans beyond an internal range: narrow it to the internal "
              "part you are authorised to test")
MODES = ("deny-internal", "allowlist")


def assert_safe(plan: EgressPlan, resolver_nets: Sequence[str] = ()) -> None:
    """PROPERTY: no allow entry overlaps a metadata address; an entry overlapping NEVER_ALLOW
    is the exact /32 | /128 link-local address of a DNS resolver."""
    metadata = [ipaddress.ip_network(m) for m in egress.METADATA_ADDRESSES]
    never = [ipaddress.ip_network(n) for n in egress.NEVER_ALLOW]
    link_local = [ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10")]
    resolver_notes = {n.split(": ", 1)[0].removeprefix("allow ") for n in plan.notes
                      if n.startswith("allow ") and n.endswith(tuple(
                          f"dns resolver #{i}" for i in range(1, 50)))}
    for entry in plan.allow[1:]:
        net = ipaddress.ip_network(entry)
        assert not any(net.version == m.version and net.overlaps(m) for m in metadata), entry
        if any(net.version == r.version and net.overlaps(r) for r in never):
            assert net.prefixlen == net.max_prefixlen, entry
            assert any(net.version == r.version and net.subnet_of(r)  # type: ignore[arg-type]
                       for r in link_local), entry
            assert entry in resolver_notes, entry
    assert plan.allow[0] == "localhost"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("asset", "message"), [
    ("169.254.169.254", NEVER_MSG), ("169.0.0.0/8", NEVER_MSG), ("0.0.0.0/0", NEVER_MSG),
    ("224.0.0.1", NEVER_MSG), ("http://[fe80::1]/", NEVER_MSG), ("240.0.0.0/8", NEVER_MSG),
    ("https://[fd00:ec2::254]/x", NEVER_MSG), ("100.100.100.200", NEVER_MSG),
    ("fc00::/7", NEVER_MSG),                                  # holds fd00:ec2::254
    ("10.0.0.0/7", BEYOND_MSG), ("172.0.0.0/8", BEYOND_MSG), ("192.168.0.0/15", BEYOND_MSG),
    ("100.0.0.0/8", NEVER_MSG),                               # holds 100.100.100.200
])
def test_an_asset_never_reopens_a_forbidden_range(mode: str, asset: str, message: str) -> None:
    with pytest.raises(EgressError) as info:
        plan_egress(mode=mode, endpoints=[], scopes={"t1": scope(asset)},  # type: ignore[arg-type]
                    resolve=None, resolvers=[])
    assert str(info.value) == message
    assert asset.split("/")[0] not in str(info.value)


@pytest.mark.parametrize(("asset", "deny_internal", "allowlist"), [
    ("10.0.0.0/8", ["10.0.0.0/8"], ["10.0.0.0/8"]),
    ("10.1.2.0/24", ["10.1.2.0/24"], ["10.1.2.0/24"]),
    ("172.16.0.0/12", ["172.16.0.0/12"], ["172.16.0.0/12"]),
    ("192.168.1.7", ["192.168.1.7/32"], ["192.168.1.7/32"]),
    ("fd12::/16", ["fd12::/16"], ["fd12::/16"]),
    ("203.0.113.0/24", [], ["203.0.113.0/24"]),
    ("https://198.51.100.4/app", [], ["198.51.100.4/32"]),
])
def test_admitted_assets_both_modes(asset: str, deny_internal: list[str],
                                    allowlist: list[str]) -> None:
    for mode, expected in (("deny-internal", deny_internal), ("allowlist", allowlist)):
        plan = plan_egress(mode=mode, endpoints=[], scopes={"t1": scope(asset)},  # type: ignore[arg-type]
                           resolve=None, resolvers=[])
        assert list(plan.allow) == ["localhost", *expected], mode
        assert list(plan.notes) == [f"allow {e}: scope asset of t1" for e in expected]
        assert_safe(plan)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("resolver", "entry"), [
    ("169.254.169.253", "169.254.169.253/32"), ("fe80::1%eth0", "fe80::1/128"),
    ("fe80::53", "fe80::53/128"),
])
def test_an_exact_link_local_resolver_is_the_only_exception(mode: str, resolver: str,
                                                            entry: str) -> None:
    plan = plan_egress(mode=mode, endpoints=[], scopes={}, resolve=None,  # type: ignore[arg-type]
                       resolvers=parse_resolv_conf(f"nameserver {resolver}\n"))
    assert list(plan.allow) == ["localhost", entry]
    assert list(plan.notes) == [f"allow {entry}: dns resolver #1"]
    assert_safe(plan)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("resolver", "message"), [
    ("169.254.169.254", "dns resolver #1 is a cloud metadata address: never allowed (point "
                        "/etc/resolv.conf at the systemd-resolved stub 127.0.0.53)"),
    ("fd00:ec2::254", "dns resolver #1 is a cloud metadata address: never allowed (point "
                      "/etc/resolv.conf at the systemd-resolved stub 127.0.0.53)"),
    ("100.100.100.200", "dns resolver #1 is a cloud metadata address: never allowed (point "
                        "/etc/resolv.conf at the systemd-resolved stub 127.0.0.53)"),
    ("169.254.170.2", "dns resolver #1 is a cloud metadata address: never allowed (point "
                      "/etc/resolv.conf at the systemd-resolved stub 127.0.0.53)"),
    ("224.0.0.251", "dns resolver #1 lies in a never-allowed range (link-local, multicast, "
                    "reserved)"),
    ("0.0.0.0", "dns resolver #1 lies in a never-allowed range (link-local, multicast, "
                "reserved)"),
    ("ff02::fb", "dns resolver #1 lies in a never-allowed range (link-local, multicast, "
                 "reserved)"),
])
def test_forbidden_resolvers_exit_2(mode: str, resolver: str, message: str) -> None:
    with pytest.raises(EgressError) as info:
        plan_egress(mode=mode, endpoints=[], scopes={}, resolve=None,  # type: ignore[arg-type]
                    resolvers=parse_resolv_conf(f"nameserver {resolver}\n"))
    assert str(info.value) == message


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("host", "answers", "message"), [
    ("169.254.10.10", None, "llm endpoint #1 lies in a never-allowed range (link-local, "
                            "multicast, reserved)"),
    ("llm.canaryllm.example", ["169.254.169.254"],
     "llm endpoint #1 is a cloud metadata address: never allowed"),
    ("llm.canaryllm.example", ["203.0.113.9", "fd00:ec2::254"],
     "llm endpoint #1 is a cloud metadata address: never allowed"),
    ("fe80::1", None, "llm endpoint #1 lies in a never-allowed range (link-local, multicast, "
                      "reserved)"),
    ("239.1.1.1", None, "llm endpoint #1 lies in a never-allowed range (link-local, multicast, "
                        "reserved)"),
])
def test_forbidden_endpoints_exit_2(mode: str, host: str, answers: list[str] | None,
                                    message: str) -> None:
    dns = FakeDNS({host: answers} if answers is not None else {})
    with pytest.raises(EgressError) as info:
        plan_egress(mode=mode, endpoints=[Endpoint("llm endpoint #1", host)],  # type: ignore[arg-type]
                    scopes={}, resolve=dns, resolvers=[])
    assert str(info.value) == message
    assert "canaryllm" not in str(info.value)


def test_an_exact_scope_host_resolving_to_metadata_exits_2_in_allowlist() -> None:
    dns = FakeDNS({"canary-target.example": ["198.51.100.1", "169.254.169.254"]})
    with pytest.raises(EgressError) as info:
        plan_egress(mode="allowlist", endpoints=[],
                    scopes={"t1": scope("canary-target.example")}, resolve=dns, resolvers=[])
    assert str(info.value) == NEVER_MSG
    plan = plan_egress(mode="deny-internal", endpoints=[],          # never resolved there
                       scopes={"t1": scope("canary-target.example")}, resolve=dns, resolvers=[])
    assert plan.allow == ("localhost",) and dns.queries == ["canary-target.example"]


_POOL_ASSETS = ("10.0.0.0/8", "10.1.0.0/16", "192.168.0.0/16", "172.20.0.0/14", "fd12::/16",
                "203.0.113.0/24", "169.254.169.254", "0.0.0.0/0", "10.0.0.0/7", "fc00::/7",
                "https://100.64.3.4/x", "224.0.0.0/4")
_POOL_RESOLVERS = ("100.100.100.100", "169.254.169.253", "169.254.169.254", "fe80::1",
                   "224.0.0.251", "127.0.0.53", "8.8.8.8", "100.100.100.200")
_POOL_ENDPOINTS = ("100.101.102.103", "169.254.10.10", "10.3.3.3", "203.0.113.50",
                   "fd00:ec2::254", "127.0.0.1")


@pytest.mark.parametrize("mode", MODES)
def test_property_no_rendered_plan_reopens_metadata_or_never_allow(mode: str) -> None:
    rendered = refused = 0
    for i in range(len(_POOL_ASSETS)):
        for j in range(len(_POOL_RESOLVERS)):
            for k in range(len(_POOL_ENDPOINTS)):
                assets = (_POOL_ASSETS[i], _POOL_ASSETS[(i + 5) % len(_POOL_ASSETS)])
                resolvers = (_POOL_RESOLVERS[j], _POOL_RESOLVERS[(j + 3) % len(_POOL_RESOLVERS)])
                try:
                    plan = plan_egress(
                        mode=mode,  # type: ignore[arg-type]
                        endpoints=[Endpoint("llm endpoint #1", _POOL_ENDPOINTS[k])],
                        scopes={"t1": scope(*assets)}, resolve=None, resolvers=resolvers)
                except EgressError:
                    refused += 1
                    continue
                rendered += 1
                assert_safe(plan)
                assert_safe_text(render_dropin(plan, generated_ts="T"))
    assert rendered > 20 and refused > 20


def assert_safe_text(text: str) -> None:
    metadata = [ipaddress.ip_network(m) for m in egress.METADATA_ADDRESSES]
    for entry in allow_line(text)[1:]:
        net = ipaddress.ip_network(entry)
        assert not any(net.version == m.version and net.overlaps(m) for m in metadata), entry


@pytest.mark.parametrize("mode", MODES)
def test_runner_egress_with_a_metadata_asset_exits_2(mode: str,
                                                     setup: tuple[Rig, FakeDNS, Path],
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    rig, _, _ = setup
    targets = _targets(rig)
    _scope_file(rig, "other.example", ["192.0.2.0/24", "169.254.169.254"])
    cfg = write_cfg(rig, targets)
    before = tree(rig.tmp)
    code, out, err = _run(["runner", "egress", "--config", cfg, "--egress-mode", mode], capsys)
    assert code == 2 and out == "" and tree(rig.tmp) == before
    assert NEVER_MSG.replace("t1", "t2") in err and "169.254" not in err


def test_the_constants_are_exact() -> None:
    assert egress.NEVER_ALLOW == ("0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
                                  "fe80::/10", "ff00::/8")
    assert egress.METADATA_ADDRESSES == ("169.254.169.254/32", "169.254.170.2/32",
                                         "fd00:ec2::254/128", "100.100.100.200/32")


# --- S4-7c (§S4.16.20): internal scope names (allowlist), IPv4-embedding IPv6, resolv.conf forms --

INTERNAL_NAME_MSG = ("scope of t1: an exact host resolves into an internal range: declare "
                     "internal targets as IP/CIDR assets")
EMBED_ASSET_MSG = ("scope of t1: an asset is an IPv6 form embedding an IPv4: write the IPv4 "
                   "itself")


@pytest.mark.parametrize("address", ["10.0.0.5", "100.64.1.1", "fd12::5", "192.168.3.3"])
def test_s4_7c_allowlist_refuses_a_scope_name_resolving_internal(address: str) -> None:
    dns = FakeDNS({"canary-target.example": ["198.51.100.1", address]})
    with pytest.raises(EgressError) as info:
        plan_egress(mode="allowlist", endpoints=[],
                    scopes={"t1": scope("canary-target.example")}, resolve=dns, resolvers=[])
    assert str(info.value) == INTERNAL_NAME_MSG
    assert "canary" not in str(info.value) and address not in str(info.value)


def test_s4_7c_a_public_scope_name_stays_allowed_and_deny_internal_is_unchanged() -> None:
    dns = FakeDNS({"canary-target.example": ["198.51.100.1"]})
    plan = plan_egress(mode="allowlist", endpoints=[],
                       scopes={"t1": scope("canary-target.example")}, resolve=dns, resolvers=[])
    assert plan.allow == ("localhost", "198.51.100.1/32")
    assert plan.notes == ("allow 198.51.100.1/32: scope asset of t1",)
    internal = FakeDNS({"canary-target.example": ["10.0.0.5"]})
    plan = plan_egress(mode="deny-internal", endpoints=[],
                       scopes={"t1": scope("canary-target.example")}, resolve=internal,
                       resolvers=[])
    assert plan.allow == ("localhost",) and plan.notes == () and internal.queries == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("asset", [
    "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::/48", "::ffff:10.0.0.5",
    "::10.0.0.5", "::ffff:0:10.0.0.5", "::", "64:ff9b:1::5", "::ffff:198.51.100.1",
    "2002:c633:6401::/48", "https://[::ffff:203.0.113.5]/x",
])
def test_s4_7c_an_ipv4_embedding_asset_exits_2(mode: str, asset: str) -> None:
    with pytest.raises(EgressError) as info:
        plan_egress(mode=mode, endpoints=[], scopes={"t1": scope(asset)},  # type: ignore[arg-type]
                    resolve=None, resolvers=[])
    assert str(info.value) == EMBED_ASSET_MSG


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(("resolver", "endpoint", "answers", "message"), [
    ("::ffff:10.0.0.2", None, None,
     "dns resolver #1 is an IPv6 form embedding an IPv4: write the IPv4 itself"),
    (None, "64:ff9b::cb00:7105", None,
     "llm endpoint #1 is an IPv6 form embedding an IPv4: write the IPv4 itself"),
    (None, "::ffff:100.101.102.103", None,
     "llm endpoint #1 is an IPv6 form embedding an IPv4: write the IPv4 itself"),
    (None, "llm.canaryllm.example", ["203.0.113.9", "2002:cb00:7109::1"],
     "llm endpoint #1 is an IPv6 form embedding an IPv4: write the IPv4 itself"),
])
def test_s4_7c_an_ipv4_embedding_endpoint_or_resolver_exits_2(
        mode: str, resolver: str | None, endpoint: str | None, answers: list[str] | None,
        message: str) -> None:
    dns = FakeDNS({endpoint: answers} if endpoint and answers else {})
    endpoints = [Endpoint("llm endpoint #1", endpoint)] if endpoint else []
    with pytest.raises(EgressError) as info:
        plan_egress(mode=mode, endpoints=endpoints, scopes={},  # type: ignore[arg-type]
                    resolve=dns, resolvers=[resolver] if resolver else [])
    assert str(info.value) == message and "canary" not in str(info.value)


def test_s4_7c_an_exact_scope_host_resolving_to_an_embedding_form_exits_2() -> None:
    dns = FakeDNS({"canary-target.example": ["::ffff:198.51.100.1"]})
    with pytest.raises(EgressError) as info:
        plan_egress(mode="allowlist", endpoints=[],
                    scopes={"t1": scope("canary-target.example")}, resolve=dns, resolvers=[])
    assert str(info.value) == EMBED_ASSET_MSG


def test_s4_7c_loopback_v6_stays_admitted() -> None:
    for mode, expected in (("deny-internal", ("localhost",)),
                           ("allowlist", ("localhost", "::1/128"))):
        plan = plan_egress(mode=mode, endpoints=[Endpoint("llm endpoint #1", "::1")],  # type: ignore[arg-type]
                           scopes={}, resolve=None, resolvers=["::1"])
        assert plan.allow == expected, mode
    assert egress.EMBEDDING_PREFIXES == ("::/96", "::ffff:0:0/96", "::ffff:0:0:0/96",
                                         "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16")


def test_s4_7c_resolv_conf_address_port_and_short_forms_are_ignored() -> None:
    text = ("nameserver 10.0.0.2#53\nnameserver 10.2\nnameserver 010.000.000.002\n"
            "nameserver 0x0a.0.0.2\nnameserver 127.1\nnameserver 167772162\n"
            "nameserver [fd00::53]\nnameserver 100.100.100.100\n")
    assert parse_resolv_conf(text) == ("100.100.100.100",)
    assert parse_resolv_conf("nameserver 10.0.0.2#53\n") == ()
    zoned = "nameserver fe80::1%eth0#53\nnameserver fd12::1%#x\nnameserver 2::%#b\n"
    assert parse_resolv_conf(zoned) == ()
    for mode in MODES:
        plan = plan_egress(mode=mode, endpoints=[], scopes={},  # type: ignore[arg-type]
                           resolve=None, resolvers=parse_resolv_conf("nameserver 10.0.0.2#53\n"))
        assert plan.allow == ("localhost",) and plan.notes == ()


def test_s4_7c_runner_egress_allowlist_with_an_internal_scope_name_exits_2(
        setup: tuple[Rig, FakeDNS, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rig, dns, _ = setup
    targets = _targets(rig)
    dns.answers["canary-target.example"] = ["10.66.0.1"]
    cfg = write_cfg(rig, targets)
    before = tree(rig.tmp)
    code, out, err = _run(["runner", "egress", "--config", cfg, "--egress-mode", "allowlist"],
                          capsys)
    assert code == 2 and out == "" and tree(rig.tmp) == before
    assert INTERNAL_NAME_MSG in err and "canary-target" not in err and "10.66" not in err
    code, out, _ = _run(["runner", "egress", "--config", cfg], capsys)
    assert code == 0 and "10.66.0.1" not in out                 # deny-internal: never resolved


def test_s4_7c_runbook_states_the_rules() -> None:
    text = " ".join((ROOT / "packaging" / "systemd" / "README.md").read_text(
        encoding="utf-8").split())
    for phrase in ("allowlist mode, a scope name that resolves into an internal range is "
                   "refused: declare internal targets as IP/CIDR assets",
                   "An IPv6 form embedding an IPv4", "write the IPv4 itself",
                   "the address ends at whitespace or `;`", "`10.0.0.2#53`"):
        assert phrase in text, phrase
    assert "glibc" not in text


# --- the shipped cloud cards (native Anthropic API) -----------------------------------------------


def test_shipped_cloud_routing_allows_anthropic_from_the_cards(
        setup: tuple[Rig, FakeDNS, Path], monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    # The LLM host comes from the cards' `endpoint` (https://api.anthropic.com): the two
    # tiers of the shipped routing share it (merged), no tokenizer endpoint (the anthropic
    # tokenizer reuses the same host), no host model server. deny-internal: a public address,
    # nothing added; allowlist: its addresses resolved NOW. Never the host name in the output.
    rig, dns, _ = setup
    cdn = ["104.18.2.115", "104.18.3.115"]
    dns.answers["api.anthropic.com"] = cdn
    make_campaign(rig.state, "canary-target.example")
    _scope_file(rig, "canary-target.example", ["canary-target.example"])
    routing = ROOT / "models" / "routing" / "example.yaml"
    cfg = write_cfg(rig, [{"target": "canary-target.example", "alias": "t1",
                           "routing": str(routing)}])
    code, out, err = _run(["runner", "egress", "--config", cfg], capsys)
    assert (code, err) == (0, "")
    assert allow_line(out) == ["localhost", "100.100.100.100/32"]
    assert dns.queries.count("api.anthropic.com") == 1 and "llm endpoint #2" not in out
    code, out, err = _run(["runner", "egress", "--config", cfg, "--egress-mode", "allowlist"],
                          capsys)
    assert (code, err) == (0, "")
    for address in cdn:
        assert f"# allow {address}/32: llm endpoint #1" in out
    assert "tokenizer endpoint" not in out and "anthropic" not in out
    assert ":8080" not in out and ":11434" not in out
