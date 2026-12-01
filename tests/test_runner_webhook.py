"""S4-5 — the pinned webhook notifier and bounded delivery (PLAN « Incrément S4 » §S4.16.3,
I80, I81, decision D2).

* I80 (pinned webhook): every POST targets EXACTLY the configured URL, at most one per
  notification; a 3xx fails with ONE request (never followed); ``trust_env=False`` even with
  proxy variables set; an injected client with ``trust_env`` / ``follow_redirects`` =>
  ``ValueError``; EXACT headers; body = canonical JSON of EXACTLY ``PAYLOAD_KEYS`` (<= 4096,
  never truncated); a lying ``Content-Length`` reads <= 4096 bytes; the URL and the token
  (canaries) appear in no exception, no ``events.jsonl`` line, no stderr; ``http://`` to a
  name or a public IP, userinfo, a fragment, a link-local / metadata IP => exit 2;
  ``http://100.64.1.2/h`` and ``http://127.0.0.1:8/h`` accepted; an endpoint inside a
  target's scope => 2; a missing/empty variable => 2 WITHOUT ``state/.runner/``; ``channels``
  without ``log`` => 2.
* I81 (non-blocking, bounded): a channel that "lasts" (the fake clock advanced by the fake
  channel) => no payload STARTED after ``NOTIFY_SEND_BUDGET_S``, the rest deferred without a
  counted attempt; a failure => ``notify_failed`` with ``detail`` ``channel:Type``; at most
  ``NOTIFY_MAX_RETRIES`` retries; a webhook retry never re-sends the log (fan-out); exit 16
  and the kill replayed with a webhook: ``HALT`` / the stop persisted BEFORE the POST (spy);
  ``[log]`` => ``LogNotifier`` exactly, no ``httpx.Client`` nor ``smtplib.SMTP`` built, no
  variable read, no ``scope.json`` read.

Hermetic: ``httpx.MockTransport`` behind an injected client factory, sockets and processes
refused, fake clocks; no real webhook, DNS or daemon. Canary values only.
"""

from __future__ import annotations

import ast
import json
import logging
import signal
import smtplib
import traceback
from collections.abc import Callable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from _runner_rig import Rig, make_campaign, make_rig, no_network, no_popen, tree
from bughunter import cli
from bughunter.runner import channels
from bughunter.runner import supervisor as sup
from bughunter.runner.channels import (
    NOTIFY_USER_AGENT,
    WEBHOOK_MAX_BODY,
    WEBHOOK_MAX_RESPONSE,
    ChannelError,
    ResolvedChannels,
    WebhookNotifier,
    check_webhook_url,
    resolve_channels,
)
from bughunter.runner.config import (
    RunnerConfig,
    RunnerConfigError,
    WebhookConfig,
    load_runner_config,
    parse_runner_config,
)
from bughunter.runner.events import Event
from bughunter.runner.notify import (
    NOTIFY_DELIVERED_MAX,
    NOTIFY_LOGGER,
    NOTIFY_MAX_RETRIES,
    NOTIFY_SEND_BUDGET_S,
    PAYLOAD_KEYS,
    FanoutNotifier,
    LogNotifier,
    NotifyDeliveryError,
    build_notifier,
    close_notifier,
    dispatch_local,
    dispatch_safely,
    notification_payload,
)
from bughunter.runner.supervisor import run_runner

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
EXAMPLE = Path(__file__).resolve().parents[1] / "configs" / "runner.example.yaml"
URL_ENV, TOKEN_ENV = "BUGHUNTER_WEBHOOK_URL", "BUGHUNTER_WEBHOOK_TOKEN"
CANARY_URL = "https://hooks.canaryendpoint.example/s/CANARYURLPATH?k=CANARYQUERY"
CANARY_TOKEN = "CANARYTOKEN-0123456789abcdef"
CANARIES = ("CANARYURLPATH", "CANARYQUERY", "canaryendpoint", "CANARYTOKEN")
_REAL_CLIENT = httpx.Client


@pytest.fixture(autouse=True)
def _no_socket(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    no_network(monkeypatch)
    no_popen(monkeypatch)
    for var in (URL_ENV, TOKEN_ENV, "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy",
                "http_proxy", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(var, raising=False)
    yield
    channels._SECRET_FILTER.secrets.clear()      # this file's endpoints stay this file's


# --- helpers -----------------------------------------------------------------------------------


class Hook:
    """A recording webhook endpoint (``MockTransport`` handler)."""

    def __init__(self, status: int = 200, *, raises: BaseException | None = None,
                 headers: Mapping[str, str] | None = None,
                 on_request: Callable[[httpx.Request], None] | None = None) -> None:
        self.status = status
        self.raises = raises
        self.headers = dict(headers or {})
        self.on_request = on_request
        self.requests: list[httpx.Request] = []
        self.bodies: list[bytes] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        self.bodies.append(request.read())
        if self.on_request is not None:
            self.on_request(request)
        if self.raises is not None:
            raise self.raises
        return httpx.Response(self.status, headers=self.headers, content=b"ok")

    def payloads(self) -> list[dict[str, Any]]:
        return [json.loads(b) for b in self.bodies]

    def events(self) -> list[str]:
        return [p["event"] for p in self.payloads()]


def mock_client(hook: Callable[[httpx.Request], httpx.Response], **over: Any) -> httpx.Client:
    kwargs: dict[str, Any] = {"follow_redirects": False, "trust_env": False}
    kwargs.update(over)
    return _REAL_CLIENT(transport=httpx.MockTransport(hook), **kwargs)


def install_factory(monkeypatch: pytest.MonkeyPatch,
                    hook: Callable[[httpx.Request], httpx.Response]) -> list[dict[str, Any]]:
    """Every client the CODE builds goes to ``hook`` (its kwargs recorded, kept as is)."""
    built: list[dict[str, Any]] = []

    def factory(*args: Any, **kwargs: Any) -> httpx.Client:
        assert not args
        built.append(dict(kwargs))
        return _REAL_CLIENT(transport=httpx.MockTransport(hook), **kwargs)

    monkeypatch.setattr(httpx, "Client", factory)
    return built


def payload(event: str = "kill_engaged", **over: Any) -> dict[str, object]:
    p = notification_payload(Event(event, 1.5, target="secret-target.example",  # type: ignore[arg-type]
                                   campaign_id="cp_1", counts={"items": 2}, exit=14,
                                   detail="/state/secret-target.example/KILL"),
                             runner="vps-1", alias_of={"secret-target.example": "t1"})
    p.update(over)
    return p


def webhook_cfg(rig: Rig, targets: tuple[str, ...] = ("a.example",), *,
                channels_: list[str] | None = None, **webhook: Any) -> RunnerConfig:
    section: dict[str, Any] = {"url_env": URL_ENV}
    section.update(webhook)
    return rig.config(list(targets), notify={"channels": channels_ or ["log", "webhook"],
                                             "webhook": section})


def no_canary(text: str) -> None:
    for canary in CANARIES:
        assert canary not in text, canary


def exc_text(exc: BaseException) -> str:
    """What an operator could ever see of ``exc``: its message, repr, and every exception
    of the chain a traceback would display (``from None`` hides the context)."""
    parts: list[str] = []
    current: BaseException | None = exc
    while current is not None:
        parts += [str(current), repr(current), *traceback.format_exception_only(current)]
        if current.__cause__ is not None:
            current = current.__cause__
        elif not current.__suppress_context__:
            current = current.__context__
        else:
            current = None
    return "\n".join(parts)


# --- check_webhook_url (pure) ------------------------------------------------------------------

ACCEPTED = [
    "https://hooks.example/h", "https://hooks.example:8443/a/b?x=1", "HTTPS://Hooks.Example/h",
    "http://100.64.1.2/h", "http://127.0.0.1:8/h", "http://127.255.0.9/h", "http://[::1]:9/h",
    "http://100.127.255.254/h", "http://[fd7a:115c:a1e0::1]:80/h", "https://100.64.1.2/h",
    "https://8.8.8.8/h", "https://[2001:db8::1]/h",
    "https://hooks.example.com/h", "https://198.51.100.7/h", "https://a1.example/h",
    "https://hooks.x0.example/h", "https://[::ffff:203.0.113.5]/h", "https://[2002:cb00:7105::]/h",
]


@pytest.mark.parametrize("url", ACCEPTED)
def test_accepted_webhook_urls(url: str) -> None:
    assert check_webhook_url(url) == url


REFUSED = [
    "http://canary.example/h",                       # http to a NAME (MagicDNS included)
    "http://canary/h", "http://localhost/h",
    "http://8.8.8.8/h", "http://10.0.0.1/h", "http://192.168.1.1/h",   # http to non-loopback
    "http://100.128.0.1/h", "http://100.63.255.255/h",                   # outside 100.64/10
    "http://[fd7a:115c:a1e1::1]/h", "http://[::ffff:127.0.0.1]/h",
    "https://user:pw@canary.example/h", "https://user@canary.example/h",
    "https://@canary.example/h",
    "https://canary.example/h#CANARYFRAG", "https://canary.example/h#",
    "https://169.254.169.254/", "http://169.254.169.254/latest", "https://169.254.0.1/",
    "https://0.0.0.0/", "https://0.1.2.3/", "https://[fe80::1]/", "https://[febf::1]/",
    "https://[::]/", "https://[::ffff:169.254.169.254]/", "https://[::ffff:0.0.0.0]/",
    "ftp://canary.example/", "file:///etc/passwd", "javascript:alert(1)", "canary.example/h",
    "https:///h", "https://canary.example/ h", "https://canary.example/\th",
    "https://canary.example/\x00", "https://canary.example/\x7f", "https://canary.example/\x85",
    "https://canary.example\r\nX-Injected: 1/", " https://canary.example/h",
    "https://[::1/", "https://canary.example:99999/", "",
    "https://canary.example/" + "a" * 2030,
    "https://exämple.test/h", "https://canary.example/é", "https://xn--canary.example/\u200b",
    # v1.22.7 (§S4.16.15.E.1): non-canonical numeric hosts, trailing dot, embedded link-local
    "https://2852039166/h", "https://0xa9fea9fe/h", "https://169.254.43518/h",
    "https://0xcb.0.113.5/h", "https://3405803781/h", "https://canary.example.123/h",
    "https://canary.0x10/h", "https://canary.0X/h", "https://canary.example./h",
    "https://intranet./h", "http://127.0.0.1./h", "https://[64:ff9b::a9fe:a9fe]/h",
    "https://[2002:a9fe:a9fe::]/h", "http://[64:ff9b::7f00:1]/h", "http://[2002:7f00:1::]/h",
]


@pytest.mark.parametrize("url", REFUSED)
def test_refused_webhook_urls_never_echo_the_value(url: str) -> None:
    with pytest.raises(RunnerConfigError) as info:
        check_webhook_url(url)
    message = exc_text(info.value)
    for piece in ("canary", "CANARY", "169.254", "8.8.8.8", "fe80", "pw@", "passwd", "alert",
                  "exämple", "é"):
        assert piece not in message, (piece, message)
    assert info.value.__cause__ is None


def test_the_url_must_be_ascii_an_idn_host_in_punycode() -> None:
    # hyp. 229: httpx logs the ENCODED url; the log filter compares strings
    with pytest.raises(RunnerConfigError,
                       match=r"^the webhook URL must be ASCII \(write an IDN host in punycode\)$"):
        check_webhook_url("https://exämple.test/h")
    assert check_webhook_url("https://xn--exmple-cua.test/h") == "https://xn--exmple-cua.test/h"


def test_host_form_helpers() -> None:
    from ipaddress import IPv4Address, ip_address

    from bughunter.runner.channels import canonical_host, check_host_form, embedded_addresses

    assert canonical_host("A.Example.") == "a.example" and canonical_host("a.example") \
        == "a.example" and canonical_host("a..") == "a."
    assert embedded_addresses(ip_address("203.0.113.5")) == (IPv4Address("203.0.113.5"),)
    for v6 in ("::ffff:203.0.113.5", "64:ff9b::cb00:7105", "2002:cb00:7105::"):
        assert IPv4Address("203.0.113.5") in embedded_addresses(ip_address(v6)), v6
    assert embedded_addresses(ip_address("2001:db8::1")) == (ip_address("2001:db8::1"),)
    assert check_host_form("198.51.100.7", "w") == IPv4Address("198.51.100.7")
    assert check_host_form("hooks.example", "w") is None
    for bad, rule in (("2852039166", "numeric"), ("0xa9fea9fe", "numeric"),
                      ("169.254.43518", "numeric"), ("0xcb.0.113.5", "numeric"),
                      ("a.example.", "end with '.'"), ("intranet.", "end with '.'")):
        with pytest.raises(RunnerConfigError, match=rule) as info:
            check_host_form(bad, "the webhook URL")
        assert bad not in str(info.value)


def test_url_length_bound_is_2048() -> None:
    base = "https://hooks.example/"
    assert check_webhook_url(base + "a" * (2048 - len(base))) is not None
    with pytest.raises(RunnerConfigError, match="2048"):
        check_webhook_url(base + "a" * (2049 - len(base)))


def test_check_webhook_url_is_pure() -> None:
    tree_ = ast.parse((SRC / "runner" / "channels.py").read_text(encoding="utf-8"))
    (fn,) = [n for n in tree_.body if isinstance(n, ast.FunctionDef)
             and n.name == "check_webhook_url"]
    called = {ast.unparse(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call)}
    assert not {c for c in called if c.startswith(("os.", "socket", "httpx", "open"))}, called


# --- config (runner/config.py) -------------------------------------------------------------------


def _doc(notify: Any) -> dict[str, Any]:
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["notify"] = notify
    return dict(doc)


def test_the_webhook_section_parses_with_its_defaults() -> None:
    cfg = parse_runner_config(_doc({"channels": ["log", "webhook"],
                                    "webhook": {"url_env": URL_ENV}}), source=EXAMPLE)
    assert cfg.notify.channels == ("log", "webhook")
    assert cfg.notify.webhook == WebhookConfig(url_env=URL_ENV, token_env=None, timeout_s=5.0,
                                               ca_file=None)
    full = parse_runner_config(_doc({"channels": ["webhook", "log"], "webhook": {
        "url_env": URL_ENV, "token_env": TOKEN_ENV, "timeout_s": 10,
        "ca_file": "/etc/bughunter/webhook-ca.pem"}}), source=EXAMPLE)
    assert full.notify.channels == ("webhook", "log")
    assert full.notify.webhook == WebhookConfig(URL_ENV, TOKEN_ENV, 10.0,
                                                Path("/etc/bughunter/webhook-ca.pem"))
    assert isinstance(full.notify.webhook.timeout_s, float)
    one = parse_runner_config(_doc({"channels": ["log", "webhook"], "webhook": {
        "url_env": "_", "timeout_s": 1}}), source=EXAMPLE)
    assert one.notify.webhook is not None and one.notify.webhook.timeout_s == 1.0
    assert load_runner_config(EXAMPLE).notify.webhook is None      # off by default


def test_the_example_webhook_block_is_valid_once_uncommented() -> None:
    text = EXAMPLE.read_text(encoding="utf-8")
    lines = []
    for line in text.splitlines():
        if line.startswith("  channels: [log]"):
            line = "  channels: [log, webhook]"
        elif line.startswith("  # webhook:") or line.startswith("  #   "):
            line = "  " + line[4:]
        lines.append(line)
    cfg = parse_runner_config(yaml.safe_load("\n".join(lines)), source=EXAMPLE)
    assert cfg.notify.webhook == WebhookConfig(URL_ENV, TOKEN_ENV, 5.0,
                                               Path("/etc/bughunter/webhook-ca.pem"))


@pytest.mark.parametrize(("notify", "match"), [
    ({"channels": ["webhook"]}, "notify.channels"),
    ({"channels": ["webhook"], "webhook": {"url_env": URL_ENV}}, "notify.channels"),
    ({"channels": ["log", "webhook"]}, "notify.channels"),
    ({"channels": ["log"], "webhook": {"url_env": URL_ENV}}, "notify.channels"),
    ({"channels": ["log", "email"]}, "notify.channels"),
    ({"channels": ["log", "webhook", "webhook"], "webhook": {"url_env": URL_ENV}},
     "notify.channels"),
    ({"channels": "log"}, "notify.channels"),
    ({"channels": ["log"], "email": {"host": "x"}}, "notify.channels"),
    ({"channels": ["log", "webhook"], "webhook": "CANARYVAL"}, "notify.webhook"),
    ({"channels": ["log", "webhook"], "webhook": {}}, "url_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "bogus": 1}},
     "unknown key"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": "canaryval"}}, "url_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": "CANARY VAL"}}, "url_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": "1CANARYVAL"}}, "url_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": "C" * 65}}, "url_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": 5}}, "url_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV,
                                                  "token_env": "canaryval"}}, "token_env"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "timeout_s": 0}},
     "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "timeout_s": 0.99}},
     "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "timeout_s": 10.01}},
     "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "timeout_s": 600}},
     "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "timeout_s": True}},
     "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "timeout_s": "5"}},
     "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV,
                                                  "timeout_s": float("inf")}}, "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV,
                                                  "timeout_s": float("nan")}}, "timeout_s"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV,
                                                  "ca_file": "canaryval/ca.pem"}}, "ca_file"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "ca_file": ""}},
     "ca_file"),
    ({"channels": ["log", "webhook"], "webhook": {"url_env": URL_ENV, "ca_file": 3}},
     "ca_file"),
    ({"channels": ["log", "webhook"], "webhook": {"url": "https://canaryval.example/"}},
     "secret"),
])
def test_invalid_notify_sections_exit_2_naming_the_key(notify: dict[str, Any],
                                                        match: str) -> None:
    with pytest.raises(RunnerConfigError, match=match) as info:
        parse_runner_config(_doc(notify), source=EXAMPLE)
    assert "canaryval" not in str(info.value).lower()


def test_runner_package_does_not_import_the_network_module() -> None:
    tree_ = ast.parse((SRC / "runner" / "__init__.py").read_text(encoding="utf-8"))
    imported = {(n.module or "") for n in ast.walk(tree_) if isinstance(n, ast.ImportFrom)}
    imported |= {a.name for n in ast.walk(tree_) if isinstance(n, ast.Import) for a in n.names}
    assert not any("channels" in m or "httpx" in m for m in imported), imported
    from bughunter import runner

    assert runner.WebhookConfig is WebhookConfig


def test_only_channels_imports_network_modules_in_runner() -> None:
    owners: dict[str, set[str]] = {}
    for path in sorted((SRC / "runner").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top in {"httpx", "smtplib", "ssl", "email", "socket", "requests", "urllib3",
                           "http"}:
                    owners.setdefault(top, set()).add(path.name)
    assert owners == {"httpx": {"channels.py"}, "ssl": {"channels.py"}, "smtplib": {"channels.py"}, "email": {"channels.py"}, "socket": {"egress.py"}}, owners  # noqa: E501
    notify_tree = ast.parse((SRC / "runner" / "notify.py").read_text(encoding="utf-8"))
    lazy = [n for n in ast.walk(notify_tree) if isinstance(n, ast.ImportFrom)
            and any(a.name == "channels" for a in n.names)]
    assert len(lazy) == 1 and lazy[0].level == 1 and lazy[0].col_offset > 0   # in a function


# --- resolve_channels -----------------------------------------------------------------------------


class Untouchable(Mapping[str, str]):
    def __getitem__(self, key: str) -> str:
        raise AssertionError("an environment variable was read")

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("the environment was listed")

    def __len__(self) -> int:
        raise AssertionError("the environment was measured")


def test_log_only_resolves_nothing_and_reads_nothing(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = rig.config(["a.example"])
    resolved = resolve_channels(cfg, Untouchable())
    assert resolved == ResolvedChannels(None, None, None, None)
    assert resolved.endpoint_hosts(cfg) == ()

    class Os:
        @property
        def environ(self) -> Mapping[str, str]:
            raise AssertionError("os.environ was read")

        def lstat(self, *a: object) -> None:
            raise AssertionError("a file was inspected")

        access = lstat

    with monkeypatch.context() as m:
        m.setattr(channels, "os", Os())
        assert resolve_channels(cfg) == ResolvedChannels(None, None, None, None)


def test_resolve_reads_the_named_variables(tmp_path: Path,
                                           monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = webhook_cfg(rig, token_env=TOKEN_ENV)
    resolved = resolve_channels(cfg, {URL_ENV: CANARY_URL, TOKEN_ENV: CANARY_TOKEN})
    assert (resolved.webhook_url, resolved.webhook_token) == (CANARY_URL, CANARY_TOKEN)
    assert resolved.endpoint_hosts(cfg) == (("webhook endpoint", "hooks.canaryendpoint.example"),)
    no_canary(repr(resolved))
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    monkeypatch.setenv(TOKEN_ENV, CANARY_TOKEN)
    assert resolve_channels(cfg) == resolved                  # None => os.environ


@pytest.mark.parametrize(("env", "match"), [
    ({}, rf"notify\.webhook\.url_env: \${URL_ENV} is not set"),
    ({URL_ENV: ""}, rf"notify\.webhook\.url_env: \${URL_ENV} is not set"),
    ({URL_ENV: "http://hooks.canaryendpoint.example/CANARYURLPATH"}, URL_ENV),
    ({URL_ENV: "https://u:CANARYTOKEN@hooks.canaryendpoint.example/"}, URL_ENV),
    ({URL_ENV: CANARY_URL}, rf"notify\.webhook\.token_env: \${TOKEN_ENV} is not set"),
    ({URL_ENV: CANARY_URL, TOKEN_ENV: ""}, TOKEN_ENV),
    ({URL_ENV: CANARY_URL, TOKEN_ENV: "CANARYTOKEN\r\nX-Injected: 1"}, TOKEN_ENV),
    ({URL_ENV: CANARY_URL, TOKEN_ENV: "CANARYTOKEN with space"}, TOKEN_ENV),
    ({URL_ENV: CANARY_URL, TOKEN_ENV: "CANARYTOKEN" + "x" * 4090}, TOKEN_ENV),
    ({URL_ENV: CANARY_URL, TOKEN_ENV: "CANARYTOKENé"}, TOKEN_ENV),
])
def test_resolve_failures_name_the_variable_never_the_value(
        env: dict[str, str], match: str, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = webhook_cfg(rig, token_env=TOKEN_ENV)
    with pytest.raises(RunnerConfigError, match=match) as info:
        resolve_channels(cfg, env)
    no_canary(exc_text(info.value))


def test_token_bounds_are_visible_ascii_1_to_4096(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = webhook_cfg(rig, token_env=TOKEN_ENV)
    for token in ("!", "~" * 4096, "a" * 4096):
        assert resolve_channels(cfg, {URL_ENV: CANARY_URL, TOKEN_ENV: token}).webhook_token \
            == token
    with pytest.raises(RunnerConfigError):
        resolve_channels(cfg, {URL_ENV: CANARY_URL, TOKEN_ENV: "a" * 4097})


def test_ca_file_must_be_a_regular_readable_file_not_a_link(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    link = tmp_path / "link.pem"
    link.symlink_to(ca)
    env = {URL_ENV: CANARY_URL}
    assert resolve_channels(webhook_cfg(rig, ca_file=str(ca)), env).webhook_url == CANARY_URL
    for bad in (tmp_path / "missing.pem", link, tmp_path):
        with pytest.raises(RunnerConfigError, match=r"notify\.webhook\.ca_file") as info:
            resolve_channels(webhook_cfg(rig, ca_file=str(bad)), env)
        assert str(tmp_path) not in str(info.value)
    unreadable = webhook_cfg(rig, ca_file=str(ca))
    with monkeypatch.context() as m, pytest.raises(
            RunnerConfigError, match=r"notify\.webhook\.ca_file is not readable"):
        m.setattr(channels.os, "access", lambda *a, **k: False)
        resolve_channels(unreadable, env)


# --- WebhookNotifier (I80) ------------------------------------------------------------------------


def test_one_post_to_exactly_the_url_with_exact_headers_and_canonical_body() -> None:
    hook = Hook(204)
    notifier = WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5,
                               client=mock_client(hook))
    p = payload()
    notifier.send(p)
    (request,) = hook.requests
    assert request.method == "POST" and str(request.url) == CANARY_URL
    assert dict(request.headers) == {
        "host": "hooks.canaryendpoint.example", "content-length": str(len(hook.bodies[0])),
        "content-type": "application/json", "accept-encoding": "identity",
        "user-agent": NOTIFY_USER_AGENT, "authorization": f"Bearer {CANARY_TOKEN}"}
    assert hook.bodies[0] == json.dumps(p, sort_keys=True, separators=(",", ":"),
                                        ensure_ascii=True).encode("ascii")
    assert tuple(sorted(json.loads(hook.bodies[0]))) == tuple(sorted(PAYLOAD_KEYS))
    for target_data in ("secret-target", "KILL", "/state"):
        assert target_data.encode() not in hook.bodies[0]


def test_no_token_no_authorization_and_non_ascii_payload_values_are_escaped() -> None:
    hook = Hook()
    WebhookNotifier(CANARY_URL, token=None, timeout_s=5,
                    client=mock_client(hook, headers={"X-Extra": "1"})).send(
        payload(runner="vps-é"))
    (request,) = hook.requests
    assert set(request.headers) == {"host", "content-length", "content-type",
                                    "accept-encoding", "user-agent"}
    assert b"\\u00e9" in hook.bodies[0] and hook.bodies[0].isascii()


@pytest.mark.parametrize("bad", [
    {k: v for k, v in payload().items() if k != "alias"},
    {**payload(), "target": "secret-target.example"},
    {**payload(), "detail": "/state/x/KILL"},
])
def test_only_exactly_the_payload_keys_are_ever_posted(bad: dict[str, object]) -> None:
    hook = Hook()
    with pytest.raises(ValueError):
        WebhookNotifier(CANARY_URL, token=None, timeout_s=5, client=mock_client(hook)).send(bad)
    assert hook.requests == []


def test_a_body_over_4096_bytes_is_refused_never_truncated() -> None:
    hook = Hook()
    notifier = WebhookNotifier(CANARY_URL, token=None, timeout_s=5, client=mock_client(hook))
    base = len(json.dumps(payload(counts={}), sort_keys=True, separators=(",", ":")))
    fill = WEBHOOK_MAX_BODY - base - len('"":0')
    exact = payload(counts={"k" * fill: 0})
    notifier.send(exact)
    assert len(hook.bodies[0]) == WEBHOOK_MAX_BODY
    with pytest.raises(ValueError, match="4096"):
        notifier.send(payload(counts={"k" * (fill + 1): 0}))
    assert len(hook.requests) == 1


@pytest.mark.parametrize("status", [300, 301, 302, 303, 307, 308])
def test_a_redirect_is_a_failure_with_a_single_request(status: int) -> None:
    hook = Hook(status, headers={"Location": "https://elsewhere.example/steal"})
    notifier = WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5,
                               client=mock_client(hook))
    with pytest.raises(ChannelError) as info:
        notifier.send(payload())
    assert str(info.value) == f"HTTP status {status}"
    assert [str(r.url) for r in hook.requests] == [CANARY_URL]


@pytest.mark.parametrize(("status", "ok"), [(200, True), (201, True), (204, True), (299, True),
                                            (400, False), (401, False), (404, False),
                                            (500, False), (503, False)])
def test_only_2xx_is_a_success(status: int, ok: bool) -> None:
    notifier = WebhookNotifier(CANARY_URL, token=None, timeout_s=5,
                               client=mock_client(Hook(status)))
    if ok:
        notifier.send(payload())
    else:
        with pytest.raises(ChannelError, match=f"^HTTP status {status}$"):
            notifier.send(payload())


@pytest.mark.parametrize("over", [{"follow_redirects": True}, {"trust_env": True},
                                  {"follow_redirects": True, "trust_env": True}])
def test_an_injected_client_must_be_pinned(over: dict[str, bool]) -> None:
    with pytest.raises(ValueError) as info:
        WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5,
                        client=mock_client(Hook(), **over))
    no_canary(exc_text(info.value))


def test_the_built_client_is_pinned_even_with_proxy_variables(
        monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"):
        monkeypatch.setenv(var, "http://127.0.0.1:9")
    real = WebhookNotifier(CANARY_URL, token=None, timeout_s=7)       # a REAL client, unused
    try:
        assert real._client.trust_env is False and real._client.follow_redirects is False
        assert real._client._mounts == {}                             # no proxy transport
        assert real._client.timeout == httpx.Timeout(7.0)
    finally:
        real.close()
    hook = Hook()
    built = install_factory(monkeypatch, hook)
    WebhookNotifier(CANARY_URL, token=None, timeout_s=3).send(payload())
    (kwargs,) = built
    assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False
    timeout = kwargs["timeout"]
    assert isinstance(timeout, httpx.Timeout)
    assert (timeout.connect, timeout.read, timeout.write, timeout.pool) == (3.0, 3.0, 3.0, 3.0)
    assert kwargs["verify"] is True
    assert [str(r.url) for r in hook.requests] == [CANARY_URL]


def test_ca_file_builds_a_verifying_context(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    import ssl

    import certifi

    ca = tmp_path / "ca.pem"
    ca.write_bytes(Path(certifi.where()).read_bytes())
    built = install_factory(monkeypatch, Hook())
    WebhookNotifier(CANARY_URL, token=None, timeout_s=5, ca_file=ca)
    (kwargs,) = built
    assert isinstance(kwargs["verify"], ssl.SSLContext)
    assert kwargs["verify"].verify_mode == ssl.CERT_REQUIRED and kwargs["verify"].check_hostname


@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan"), True])
def test_the_timeout_is_always_finite_and_positive(value: float) -> None:
    with pytest.raises(ValueError):
        WebhookNotifier(CANARY_URL, token=None, timeout_s=value, client=mock_client(Hook()))


def test_the_notifier_rechecks_the_url_and_the_token() -> None:
    for url in ("http://hooks.canaryendpoint.example/CANARYURLPATH",
                "https://169.254.169.254/CANARYURLPATH"):
        with pytest.raises(ValueError) as info:
            WebhookNotifier(url, token=None, timeout_s=5, client=mock_client(Hook()))
        no_canary(exc_text(info.value))
    with pytest.raises(ValueError) as info:
        WebhookNotifier(CANARY_URL, token="CANARYTOKEN\nX: 1", timeout_s=5,
                        client=mock_client(Hook()))
    no_canary(exc_text(info.value))


class Drip(httpx.SyncByteStream):
    def __init__(self, chunk: int = 1024, total: int = 1 << 20,
                 tick: Callable[[], None] | None = None) -> None:
        self.chunk, self.total, self.tick = chunk, total, tick
        self.pulled = 0
        self.closed = False

    def __iter__(self) -> Iterator[bytes]:
        while self.pulled < self.total:
            self.pulled += self.chunk
            if self.tick is not None:
                self.tick()
            yield b"x" * self.chunk

    def close(self) -> None:
        self.closed = True


def test_a_lying_content_length_reads_at_most_4096_bytes() -> None:
    drip = Drip()

    def hook(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Length": "10"}, stream=drip)

    WebhookNotifier(CANARY_URL, token=None, timeout_s=5, client=mock_client(hook)).send(payload())
    assert drip.pulled <= WEBHOOK_MAX_RESPONSE and drip.closed
    big = Drip(chunk=WEBHOOK_MAX_RESPONSE * 4, total=WEBHOOK_MAX_RESPONSE * 64)

    def hook_big(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, stream=big)

    with pytest.raises(ChannelError, match="HTTP status 500"):
        WebhookNotifier(CANARY_URL, token=None, timeout_s=5,
                        client=mock_client(hook_big)).send(payload())
    assert big.pulled == WEBHOOK_MAX_RESPONSE * 4 and big.closed     # one chunk, then dropped


def test_a_dripping_response_is_abandoned_at_the_channel_timeout(
        monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(channels, "_monotonic", lambda: now[0])

    def tick() -> None:
        now[0] += 2.0

    drip = Drip(chunk=1, total=WEBHOOK_MAX_RESPONSE, tick=tick)

    def hook(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=drip)

    WebhookNotifier(CANARY_URL, token=None, timeout_s=5, client=mock_client(hook)).send(payload())
    assert drip.pulled == 3 and drip.closed               # 2, 4, 6 s: past 5 s => abandoned


@pytest.mark.parametrize("error", [
    httpx.ConnectTimeout(f"timed out connecting to {CANARY_URL}"),
    httpx.ConnectError(f"[Errno 111] {CANARY_URL} token={CANARY_TOKEN}"),
    httpx.ReadTimeout(CANARY_URL), httpx.RemoteProtocolError(CANARY_URL),
    httpx.ProxyError(CANARY_URL), httpx.UnsupportedProtocol(CANARY_URL),
    OSError(f"cannot reach {CANARY_URL}"),
])
def test_transport_errors_carry_the_type_name_only(error: BaseException) -> None:
    hook = Hook(raises=error)
    notifier = WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5,
                               client=mock_client(hook))
    with pytest.raises(ChannelError) as info:
        notifier.send(payload())
    assert str(info.value) == type(error).__name__
    assert info.value.__cause__ is None and info.value.__suppress_context__
    no_canary(exc_text(info.value))
    assert len(hook.requests) == 1                          # never re-sent


def test_a_body_read_error_is_a_type_name_too() -> None:
    class Broken(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            raise httpx.ReadError(f"reset by {CANARY_URL}")

    def hook(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=Broken())

    with pytest.raises(ChannelError, match="^ReadError$") as info:
        WebhookNotifier(CANARY_URL, token=None, timeout_s=5,
                        client=mock_client(hook)).send(payload())
    no_canary(exc_text(info.value))


def test_library_log_records_naming_the_endpoint_are_dropped(
        caplog: pytest.LogCaptureFixture) -> None:
    hook = Hook()
    with caplog.at_level(logging.DEBUG):
        WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5,
                        client=mock_client(hook)).send(payload())
        logging.getLogger("httpcore.connection").debug(
            "connect_tcp.started host=%r port=443", "hooks.canaryendpoint.example")
        logging.getLogger("httpx").info("token %s", CANARY_TOKEN)
        logging.getLogger("httpx").info("HTTP Request: GET https://llm.example/v1")
    assert len(hook.requests) == 1
    no_canary(caplog.text)
    assert "https://llm.example/v1" in caplog.text           # other traffic still logged


def test_cookies_are_never_echoed() -> None:
    hook = Hook(headers={"Set-Cookie": "sid=CANARYCOOKIE; Path=/"})
    notifier = WebhookNotifier(CANARY_URL, token=None, timeout_s=5, client=mock_client(hook))
    notifier.send(payload())
    notifier.send(payload(event="runner_started"))
    assert "cookie" not in hook.requests[1].headers
    notifier.close()


# --- fan-out and dispatch_safely (I81) ------------------------------------------------------------


class Channel:
    def __init__(self, fail: int = 0, error: Exception | None = None,
                 on_send: Callable[[], None] | None = None,
                 order: list[str] | None = None, name: str = "webhook") -> None:
        self.fail = fail
        self.error = error or ConnectionError(f"down {CANARY_URL}")
        self.on_send = on_send
        self.order, self.name = order, name
        self.sent: list[dict[str, object]] = []
        self.calls = 0

    def send(self, payload: Mapping[str, object]) -> None:
        self.calls += 1
        if self.order is not None:
            self.order.append(self.name)
        if self.on_send is not None:
            self.on_send()
        if self.fail:
            self.fail -= 1
            raise self.error
        self.sent.append(dict(payload))


class SpyLog(LogNotifier):
    """A REAL log notifier (journald line through the ``notify`` logger) that also counts."""

    def __init__(self, fail: int = 0, order: list[str] | None = None) -> None:
        super().__init__()
        self.fail, self.order = fail, order
        self.calls = 0
        self.sent: list[dict[str, object]] = []

    def send(self, payload: Mapping[str, object]) -> None:
        self.calls += 1
        if self.order is not None:
            self.order.append("log")
        if self.fail:
            self.fail -= 1
            raise ConnectionError(f"journald down {CANARY_URL}")
        super().send(payload)
        self.sent.append(dict(payload))


def fan(*network: tuple[str, Any], log: LogNotifier | None = None) -> FanoutNotifier:
    return FanoutNotifier([("log", log if log is not None else SpyLog()), *network])


def test_the_fan_out_starts_with_the_log_notifier() -> None:
    for channels_ in ([], [("webhook", Channel())], [("webhook", Channel()), ("log", SpyLog())],
                      [("log", Channel())], [("log", SpyLog()), ("log", SpyLog())],
                      [("log", SpyLog()), ("webhook", Channel()), ("webhook", Channel())]):
        with pytest.raises(ValueError):
            FanoutNotifier(channels_)
    FanoutNotifier([("log", LogNotifier())])


def test_a_retry_reaches_only_the_failed_channel() -> None:
    log, hook = SpyLog(), Channel(fail=1)
    fan_ = fan(("webhook", hook), log=log)
    p = payload()
    assert dispatch_safely(fan_, p) == "webhook:ConnectionError"
    assert dispatch_safely(fan_, dict(p)) is None             # the retry: webhook only
    assert (log.calls, hook.calls) == (1, 2)
    assert dispatch_safely(fan_, p) is None                   # delivered everywhere: no send
    assert (log.calls, hook.calls) == (1, 2)
    assert dispatch_safely(fan_, payload(event="runner_started")) is None
    assert (log.calls, hook.calls) == (2, 3)


def test_every_channel_is_tried_and_every_failure_named() -> None:
    a, b, c = SpyLog(fail=1), Channel(), Channel(fail=1, error=ChannelError("ConnectTimeout"))
    fan_ = fan(("x", b), ("webhook", c), log=a)
    with pytest.raises(NotifyDeliveryError) as info:
        fan_.send(payload())
    assert info.value.failed == (("log", "ConnectionError"), ("webhook", "ConnectTimeout"))
    assert str(info.value) == "log:ConnectionError,webhook:ConnectTimeout"
    assert (a.calls, b.calls, c.calls) == (1, 1, 1)
    no_canary(exc_text(info.value))


def test_send_local_is_the_log_only_and_remembered() -> None:
    log, hook = SpyLog(), Channel()
    fan_ = fan(("webhook", hook), log=log)
    p = payload()
    assert dispatch_local(fan_, p) is None and (log.calls, hook.calls) == (1, 0)
    assert dispatch_local(fan_, p) is None and log.calls == 1    # not repeated
    fan_.send(p)
    assert (log.calls, hook.calls) == (1, 1)                     # send() skips the log
    broken = fan(("webhook", Channel()), log=SpyLog(fail=1))
    assert dispatch_local(broken, p) == "log:ConnectionError"
    with pytest.raises(NotifyDeliveryError) as info:
        fan(log=SpyLog(fail=1)).send_local(p)
    assert info.value.failed == (("log", "ConnectionError"),)
    no_canary(exc_text(info.value))
    plain = Channel()
    assert dispatch_local(plain, p) is None and plain.calls == 1  # not a fan-out: as is


def test_close_calls_every_closer_and_suppresses_errors() -> None:
    calls: list[str] = []

    def bad() -> None:
        calls.append("bad")
        raise OSError(CANARY_URL)

    fan_ = FanoutNotifier([("log", SpyLog())], closers=[bad, lambda: calls.append("ok")])
    close_notifier(fan_)
    assert calls == ["bad", "ok"]
    close_notifier(LogNotifier())                                # nothing to close
    close_notifier(Channel())


def test_a_channel_error_with_a_forged_message_falls_back_to_its_type() -> None:
    forged = ChannelError(f"leak {CANARY_URL}")
    error = dispatch_safely(fan(("webhook", Channel(fail=1, error=forged))), payload())
    assert error == "webhook:ChannelError"
    fan2 = fan(("webhook", Channel(fail=1, error=ChannelError("HTTP status 503"))))
    assert dispatch_safely(fan2, payload()) == "webhook:HTTP status 503"
    fan3 = fan(("webhook", Channel(fail=1, error=ChannelError("HTTP status 50x"))))
    assert dispatch_safely(fan3, payload()) == "webhook:ChannelError"


def test_the_delivery_memory_is_a_bounded_lru() -> None:
    log, hook = SpyLog(), Channel()
    fan_ = fan(("webhook", hook), log=log)
    log.logger = logging.getLogger("test.s45.quiet")
    log.logger.propagate = False
    first = payload(ts=0.0)
    fan_.send(first)
    for i in range(1, NOTIFY_DELIVERED_MAX // 2):
        fan_.send(payload(ts=float(i)))
    fan_.send(first)                                          # still remembered: refreshed
    assert log.calls == NOTIFY_DELIVERED_MAX // 2
    for i in range(NOTIFY_DELIVERED_MAX // 2, NOTIFY_DELIVERED_MAX // 2 + 400):
        fan_.send(payload(ts=float(i)))
    calls = log.calls
    fan_.send(first)                                          # refreshed => survived
    assert log.calls == calls
    assert len(fan_._delivered) <= NOTIFY_DELIVERED_MAX
    for i in range(10_000, 10_000 + NOTIFY_DELIVERED_MAX):
        fan_.send(payload(ts=float(i)))
    assert len(fan_._delivered) == NOTIFY_DELIVERED_MAX
    fan_.send(first)                                          # evicted: sent again
    assert log.calls == calls + NOTIFY_DELIVERED_MAX + 1


def test_dispatch_safely_on_a_real_webhook_timeout() -> None:
    hook = Hook(raises=httpx.ConnectTimeout(CANARY_URL))
    fan_ = FanoutNotifier([("log", LogNotifier()), ("webhook", WebhookNotifier(
        CANARY_URL, token=CANARY_TOKEN, timeout_s=5, client=mock_client(hook)))])
    assert dispatch_safely(fan_, payload()) == "webhook:ConnectTimeout"


# --- build_notifier -------------------------------------------------------------------------------


def _forbid_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*a: object, **k: object) -> None:
        raise AssertionError("a network client was built")

    monkeypatch.setattr(httpx.Client, "__init__", refuse)
    monkeypatch.setattr(smtplib.SMTP, "__init__", refuse)
    monkeypatch.setattr(smtplib.SMTP_SSL, "__init__", refuse)


def test_log_only_is_the_exact_log_notifier_and_builds_no_client(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = rig.config(["a.example"])
    _forbid_clients(monkeypatch)
    assert type(build_notifier(cfg, Untouchable())) is LogNotifier
    assert type(build_notifier(cfg)) is LogNotifier
    assert type(sup.default_deps(cfg).notifier) is LogNotifier


@pytest.mark.parametrize("order", [["log", "webhook"], ["webhook", "log"]])
def test_build_notifier_puts_log_first_whatever_the_configured_order(
        order: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (iii) channels: [webhook, log] => the journald line BEFORE the webhook call (spy order)
    rig = make_rig(tmp_path, monkeypatch)
    calls: list[str] = []
    hook = Hook(on_request=lambda r: calls.append("webhook"))
    built = install_factory(monkeypatch, hook)
    real_send = LogNotifier.send

    def log_send(self: LogNotifier, p: Mapping[str, object]) -> None:
        calls.append("log")
        real_send(self, p)

    monkeypatch.setattr(LogNotifier, "send", log_send)
    cfg = webhook_cfg(rig, channels_=order, token_env=TOKEN_ENV, timeout_s=2)
    fan_ = build_notifier(cfg, {URL_ENV: CANARY_URL, TOKEN_ENV: CANARY_TOKEN})
    assert type(fan_) is FanoutNotifier
    assert [name for name, _ in fan_._channels] == ["log", "webhook"]
    kinds = dict(fan_._channels)
    assert type(kinds["log"]) is LogNotifier and type(kinds["webhook"]) is WebhookNotifier
    assert len(built) == 1 and built[0]["timeout"] == httpx.Timeout(2.0)
    fan_.send(payload())
    assert calls == ["log", "webhook"]
    assert hook.requests[0].headers["authorization"] == f"Bearer {CANARY_TOKEN}"


def test_build_notifier_closes_the_webhook_through_its_closer(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    install_factory(monkeypatch, Hook())
    closed: list[object] = []
    monkeypatch.setattr(WebhookNotifier, "close", lambda self: closed.append(self))
    fan_ = build_notifier(webhook_cfg(rig), {URL_ENV: CANARY_URL})
    assert isinstance(fan_, FanoutNotifier)
    close_notifier(fan_)
    assert closed == [dict(fan_._channels)["webhook"]]


def test_a_client_that_cannot_be_built_is_a_config_error(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    ca = tmp_path / "CANARYCA.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nCANARYGARBAGE\n-----END CERTIFICATE-----\n")
    cfg = webhook_cfg(rig, ca_file=str(ca))
    with pytest.raises(RunnerConfigError,
                       match=r"^notify\.webhook: cannot build the client \(SSLError\)$") as info:
        build_notifier(cfg, {URL_ENV: CANARY_URL})
    assert info.value.__cause__ is None
    no_canary(exc_text(info.value))
    assert "CANARYCA" not in str(info.value)


# --- supervisor budget (I81, v1.22.6 §S4.16.15.A) ------------------------------------------------


def _supervisor(rig: Rig, notifier: Any) -> sup._Supervisor:
    deps = replace(rig.deps(), notifier=notifier)
    return sup._Supervisor(rig.config(["a.example"]), deps, rig.state)


def _notify_lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [json.loads(r.getMessage().removeprefix("notify "))
            for r in caplog.records if r.name == NOTIFY_LOGGER]


def test_no_network_send_is_started_after_the_budget_but_every_log_line_is_written(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    starts: list[float] = []

    def slow() -> None:
        starts.append(rig.clock.now)
        rig.clock.now += 4.0                                 # the webhook "lasts" 4 s

    hook = Channel(on_send=slow)
    s = _supervisor(rig, fan(("webhook", hook), log=LogNotifier()))
    events = [Event("child_error", float(i), target="a.example") for i in range(6)]
    t0 = rig.clock.now
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        s._notify(t0, events)
    assert [t - t0 for t in starts] == [0.0, 4.0, 8.0]        # nothing STARTED at >= 10 s
    assert [p["ts"] for p in _notify_lines(caplog)] == [float(i) for i in range(6)]
    assert [(p["ts"], tries) for p, tries, _ in s.retries] == [(3.0, 0), (4.0, 0), (5.0, 0)]
    assert rig.event_names() == []                            # a deferral is not a failure
    starts.clear()
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        s._notify(rig.clock.now, [])
    assert len(starts) == 3 and s.retries == [] and _notify_lines(caplog) == []
    assert [p["ts"] for p in hook.sent] == [float(i) for i in range(6)]


def test_budget_i_five_payloads_five_journald_lines_one_network_send(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture) -> None:
    # (i) the webhook advances the clock by NOTIFY_SEND_BUDGET_S at its first send
    rig = make_rig(tmp_path, monkeypatch)

    def once() -> None:
        if hook.calls == 1:
            rig.clock.now += NOTIFY_SEND_BUDGET_S

    hook = Channel(on_send=once)
    s = _supervisor(rig, fan(("webhook", hook), log=LogNotifier()))
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        s._notify(rig.clock.now, [Event("child_error", float(i)) for i in range(5)])
    assert len(_notify_lines(caplog)) == 5 and hook.calls == 1
    assert [tries for _, tries, _ in s.retries] == [0, 0, 0, 0]


def test_budget_iv_a_deferred_then_retried_payload_has_one_journald_line(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig(tmp_path, monkeypatch)

    def once() -> None:
        if hook.calls == 1:
            rig.clock.now += NOTIFY_SEND_BUDGET_S

    hook = Channel(on_send=once)
    s = _supervisor(rig, fan(("webhook", hook), log=LogNotifier()))
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        s._notify(rig.clock.now, [Event("child_error", 1.0), Event("child_error", 2.0)])
        assert len(s.retries) == 1
        s._notify(rig.clock.now, [])
    assert s.retries == [] and hook.calls == 2
    assert sorted(p["ts"] for p in _notify_lines(caplog)) == [1.0, 2.0]   # one line each


def test_a_payload_exactly_at_the_budget_is_deferred(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)

    def slow() -> None:
        rig.clock.now += NOTIFY_SEND_BUDGET_S / 2

    hook = Channel(on_send=slow)
    s = _supervisor(rig, fan(("webhook", hook)))
    s._notify(rig.clock.now, [Event("child_error", float(i)) for i in range(3)])
    assert hook.calls == 2 and len(s.retries) == 1


def test_a_non_fan_out_notifier_is_never_budgeted(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)

    def slow() -> None:
        rig.clock.now += NOTIFY_SEND_BUDGET_S

    plain = Channel(on_send=slow)
    s = _supervisor(rig, plain)
    s._notify(rig.clock.now, [Event("child_error", float(i)) for i in range(4)])
    assert plain.calls == 4 and s.retries == []


def test_a_failing_journald_line_under_budget_is_journaled_as_notify_failed(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)

    def once() -> None:
        if hook.calls == 1:
            rig.clock.now += NOTIFY_SEND_BUDGET_S

    hook = Channel(on_send=once)
    log = SpyLog(fail=5)
    s = _supervisor(rig, fan(("webhook", hook), log=log))
    s._notify(rig.clock.now, [Event("child_error", 1.0), Event("child_error", 2.0)])
    details = [e["detail"] for e in rig.events() if e["event"] == "notify_failed"]
    assert details == ["log:ConnectionError", "log:ConnectionError"]
    assert [tries for _, tries, _ in s.retries] == [1, 0]


def test_failures_retry_at_most_max_retries_without_resending_the_log(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    log = SpyLog()
    hook = Hook(raises=httpx.ConnectTimeout(CANARY_URL))
    web = WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5, client=mock_client(hook))
    s = _supervisor(rig, fan(("webhook", web), log=log))
    s._notify(rig.clock.now, [Event("child_error", 1.0, target="a.example")])
    for _ in range(NOTIFY_MAX_RETRIES + 3):
        s._notify(rig.clock.now, [])
    assert len(hook.requests) == 1 + NOTIFY_MAX_RETRIES and log.calls == 1
    failed = [e for e in rig.events() if e["event"] == "notify_failed"]
    assert len(failed) == 1 + NOTIFY_MAX_RETRIES
    assert {e["detail"] for e in failed} == {"webhook:ConnectTimeout"}
    no_canary(json.dumps(rig.events()))


# --- end to end with the runner (I80/I81) ---------------------------------------------------------


def _webhook_deps(rig: Rig, hook: Hook) -> sup.RunnerDeps:
    web = WebhookNotifier(CANARY_URL, token=CANARY_TOKEN, timeout_s=5, client=mock_client(hook))
    return replace(rig.deps(), notifier=FanoutNotifier([("log", LogNotifier()),
                                                        ("webhook", web)]))


def test_kill_is_persisted_before_the_webhook_and_a_hanging_webhook_blocks_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {}))
    make_campaign(rig.state, "a.example")
    seen: list[tuple[str, bool, list[int]]] = []

    def on_request(request: httpx.Request) -> None:
        event = json.loads(request.read())["event"]
        if event != "kill_engaged":
            return
        if not seen:
            seen.append((event, "kill_engaged" in rig.event_names(),
                         list(rig.spawner.children[0].signals)))
        rig.clock.now += 100.0                               # the kill's POST "hangs" 100 s
        raise httpx.ReadTimeout(CANARY_URL)

    hook = Hook(on_request=on_request)

    def kill(total: float) -> None:
        if total == 10.0:
            assert cli.main(["runner", "kill"]) == 0

    rig.sleep.hook = kill
    assert run_runner(rig.config(["a.example"]), _webhook_deps(rig, hook)) == 14
    assert seen == [("kill_engaged", True, [signal.SIGTERM])]    # persisted, children TERMed
    (child,) = rig.spawner.children
    assert child.signals == [signal.SIGTERM, signal.SIGKILL]     # the stop went on
    stopped = [e for e in rig.events() if e["event"] == "runner_stopped"]
    assert [e["exit"] for e in stopped] == [14]
    failed = [e["detail"] for e in rig.events() if e["event"] == "notify_failed"]
    assert failed and set(failed) == {"webhook:ReadTimeout"}
    no_canary(json.dumps(rig.events()))


def test_budget_ii_kill_and_stop_journald_lines_survive_a_hanging_webhook(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture) -> None:
    # (ii) every POST hangs 100 s: kill_engaged and runner_stopped still reach journald
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {}))
    make_campaign(rig.state, "a.example")

    def on_request(request: httpx.Request) -> None:
        rig.clock.now += 100.0
        raise httpx.ReadTimeout(CANARY_URL)

    hook = Hook(on_request=on_request)

    def kill(total: float) -> None:
        if total == 10.0:
            assert cli.main(["runner", "kill"]) == 0

    rig.sleep.hook = kill
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        assert run_runner(rig.config(["a.example"]), _webhook_deps(rig, hook)) == 14
    lines = [p["event"] for p in _notify_lines(caplog)]
    assert "kill_engaged" in lines and "runner_stopped" in lines
    assert lines.count("kill_engaged") == 1 and lines.count("runner_stopped") == 1
    no_canary(caplog.text + json.dumps(rig.events()))


def test_a_child_exiting_16_writes_halt_before_the_webhook(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 16, {}))
    make_campaign(rig.state, "a.example")
    seen: list[bool] = []

    def on_request(request: httpx.Request) -> None:
        if json.loads(request.read())["event"] == "budget_halted":
            seen.append((rig.runner_dir() / "HALT").is_file()
                        and "budget_halted" in rig.event_names())

    hook = Hook(on_request=on_request)
    rig.stop_after(50)
    assert run_runner(rig.config(["a.example"], error_backoff_s=[1]),
                      _webhook_deps(rig, hook)) == 0
    assert seen == [True] and rig.spawner.launches() == 1
    assert {tuple(sorted(p)) for p in hook.payloads()} == {tuple(sorted(PAYLOAD_KEYS))}


# --- v1.22.7 (§S4.16.15.E.2): signals, then persistence, then notification ---------------------


@pytest.mark.parametrize("how", ["kill", "stop_file", "drain"])
def test_pending_retries_never_delay_the_signals_nor_the_persistence(
        how: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # a webhook whose first POST hangs (clock advanced by the budget) leaves a retry pending;
    # then a global kill / STOP / SIGUSR1: the FIRST POST after it sees every live child
    # already signalled and (kill) kill_engaged already in events.jsonl
    def script(target: str, n: int) -> tuple[float | None, int, dict[int, int]]:
        if target == "a.example":
            return None, 0, {signal.SIGTERM: 130, signal.SIGUSR1: 130}
        return 5.0, 11, {}

    rig = make_rig(tmp_path, monkeypatch, script=script)
    make_campaign(rig.state, "a.example")
    make_campaign(rig.state, "b.example")
    posted: list[dict[str, Any]] = []
    state = {"event": False, "posts": 0}

    def on_request(request: httpx.Request) -> None:
        state["posts"] += 1
        body = json.loads(request.read())
        live = [c for c in rig.spawner.children if c.target == "a.example"]
        posted.append({"after": state["event"], "event": body["event"],
                       "signals": [list(c.signals) for c in live],
                       "kill_persisted": "kill_engaged" in rig.event_names(),
                       "stop_file": (rig.runner_dir() / "STOP").exists()})
        if state["event"]:
            return
        if state["posts"] == 1:
            rig.clock.now += NOTIFY_SEND_BUDGET_S         # the first POST hangs
        raise httpx.ReadTimeout(CANARY_URL)               # => a retry stays pending

    hook = Hook(on_request=on_request)

    def trigger(total: float) -> None:
        if total != 10.0:
            return
        state["event"] = True
        if how == "kill":
            assert cli.main(["runner", "kill"]) == 0
        elif how == "stop_file":
            assert cli.main(["runner", "stop", "--config", str(cfg.source)]) == 0
        else:
            rig.flags[-1].request_drain()

    rig.sleep.hook = trigger
    cfg = rig.config(["a.example", "b.example"], max_concurrent_campaigns=2)
    code = run_runner(cfg, _webhook_deps(rig, hook))
    assert code == (14 if how == "kill" else 0)
    first = next(p for p in posted if p["after"])
    expected = signal.SIGUSR1 if how == "drain" else signal.SIGTERM
    assert first["signals"] and all(expected in sig for sig in first["signals"]), first
    if how == "kill":
        assert first["kill_persisted"]
    if how == "stop_file":
        assert first["stop_file"]                          # STOP removed only after the wait
    after = [p["event"] for p in posted if p["after"]]
    assert "needs_human" in after                          # the tick's pending events too
    if how == "kill":
        assert "kill_engaged" in after


# --- cmd_runner_run (I80): start-up order, exit 2 with nothing written ---------------------------


def _scope(rig: Rig, target: str, assets: list[str]) -> None:
    path = rig.state / target / "scope.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"assets": assets, "exclusions": []}), encoding="utf-8")


def _cli_cfg(rig: Rig, **webhook: Any) -> str:
    return str(webhook_cfg(rig, **webhook).source)


def _spy_deps(monkeypatch: pytest.MonkeyPatch, rig: Rig, hook: Hook) -> list[RunnerConfig]:
    """``_runner_deps`` = the REAL ``build_notifier`` (client factory -> ``hook``) + the rig."""
    install_factory(monkeypatch, hook)
    calls: list[RunnerConfig] = []

    def deps(cfg: RunnerConfig) -> sup.RunnerDeps:
        calls.append(cfg)
        return replace(rig.deps(), notifier=build_notifier(cfg))

    monkeypatch.setattr(cli, "_runner_deps", deps)
    return calls


def test_runner_run_posts_only_payloads_to_exactly_the_url(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    hook = Hook()
    _spy_deps(monkeypatch, rig, hook)
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    monkeypatch.setenv(TOKEN_ENV, CANARY_TOKEN)
    with caplog.at_level(logging.DEBUG):
        assert cli.main(["runner", "run", "--config", _cli_cfg(rig, token_env=TOKEN_ENV),
                         "--once"]) == 0
    assert hook.events() == ["runner_started", "needs_human", "runner_stopped"]
    assert {str(r.url) for r in hook.requests} == {CANARY_URL}
    for body in hook.payloads():
        assert set(body) == set(PAYLOAD_KEYS) and "a.example" not in json.dumps(body)
    out = capsys.readouterr()
    no_canary(out.out + out.err + caplog.text + json.dumps(rig.events()))


def test_runner_run_with_a_failing_webhook_journals_type_names_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    hook = Hook(503)
    _spy_deps(monkeypatch, rig, hook)
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    assert cli.main(["runner", "run", "--config", _cli_cfg(rig), "--once"]) == 0
    failed = [e for e in rig.events() if e["event"] == "notify_failed"]
    assert failed and {e["detail"] for e in failed} == {"webhook:HTTP status 503"}
    out = capsys.readouterr()
    no_canary(out.out + out.err + json.dumps(rig.events()))


def _assert_exit_2_nothing_written(rig: Rig, argv: list[str], capsys: Any,
                                   deps_calls: list[RunnerConfig], match: str) -> str:
    before = tree(rig.tmp)
    assert cli.main(argv) == 2
    assert tree(rig.tmp) == before and not (rig.state / ".runner").exists()
    assert deps_calls == []
    err = capsys.readouterr().err
    assert match in err and "nothing written" in err
    no_canary(err)
    return err


@pytest.mark.parametrize(("env", "match"), [
    ({}, f"${URL_ENV} is not set"), ({URL_ENV: ""}, f"${URL_ENV} is not set"),
    ({URL_ENV: "http://hooks.canaryendpoint.example/CANARYURLPATH"}, "https"),
    ({URL_ENV: "http://8.8.4.4/CANARYURLPATH"}, "https"),
    ({URL_ENV: "https://u:CANARYTOKEN@hooks.canaryendpoint.example/"}, "userinfo"),
    ({URL_ENV: "https://hooks.canaryendpoint.example/#CANARYURLPATH"}, "fragment"),
    ({URL_ENV: "https://169.254.169.254/CANARYURLPATH"}, "link-local"),
    ({URL_ENV: "https://exämple.test/CANARYURLPATH"}, "must be ASCII"),
    ({URL_ENV: "https://2852039166/CANARYURLPATH"}, "non-canonical numeric host"),
    ({URL_ENV: "https://0xa9fea9fe/CANARYURLPATH"}, "non-canonical numeric host"),
    ({URL_ENV: "https://169.254.43518/CANARYURLPATH"}, "non-canonical numeric host"),
    ({URL_ENV: "https://hooks.canaryendpoint.example./h"}, "must not end with '.'"),
    ({URL_ENV: "https://[64:ff9b::a9fe:a9fe]/CANARYURLPATH"}, "link-local"),
])
def test_runner_run_refuses_a_bad_endpoint_with_nothing_written(
        env: dict[str, str], match: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    calls = _spy_deps(monkeypatch, rig, Hook())
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    _assert_exit_2_nothing_written(rig, ["runner", "run", "--config", _cli_cfg(rig)], capsys,
                                   calls, match)


@pytest.mark.parametrize(("assets", "url"), [
    (["a.example", "*.a.example"], "https://hooks.a.example/CANARYURLPATH"),
    (["a.example"], "https://a.example/CANARYURLPATH"),
    (["https://a.example/app"], "https://a.example/app/CANARYURLPATH"),
    (["127.0.0.1"], "http://127.0.0.1:8/CANARYURLPATH"),
    (["100.64.0.0/10"], "http://100.64.1.2/CANARYURLPATH"),
    (["fd7a:115c:a1e0::/48"], "http://[fd7a:115c:a1e0::5]/CANARYURLPATH"),
    (["https://100.64.1.2/"], "https://100.64.1.2/CANARYURLPATH"),
    # v1.22.7 (§S4.16.15.E.1): embedded IPv4, trailing dot, ambiguous encoding
    (["203.0.113.0/24"], "https://[::ffff:203.0.113.5]/CANARYURLPATH"),
    (["203.0.113.0/24"], "https://[64:ff9b::cb00:7105]/CANARYURLPATH"),
    (["203.0.113.0/24"], "https://[2002:cb00:7105::]/CANARYURLPATH"),
    (["203.0.113.5"], "https://[::ffff:cb00:7105]/CANARYURLPATH"),
    (["a.example"], "https://a.example/%2e%2e/CANARYURLPATH"),
])
def test_an_endpoint_inside_a_target_scope_exits_2(
        assets: list[str], url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    make_campaign(rig.state, "b.example")
    _scope(rig, "a.example", ["b-only.example"])               # the FIRST target is clean
    _scope(rig, "b.example", assets)
    calls = _spy_deps(monkeypatch, rig, Hook())
    monkeypatch.setenv(URL_ENV, url)
    cfg = str(webhook_cfg(rig, ("a.example", "b.example")).source)
    err = _assert_exit_2_nothing_written(rig, ["runner", "run", "--config", cfg], capsys, calls,
                                         "webhook endpoint is inside the scope of target t2")
    for piece in ("a.example", "100.64", "127.0.0.1", "fd7a", "b.example"):
        assert piece not in err.split("error: ", 1)[1], piece


@pytest.mark.parametrize(("assets", "url", "match"), [
    (["203.0.113.5"], "https://3405803781/CANARYURLPATH", "non-canonical numeric host"),
    (["203.0.113.0/24"], "https://0xcb.0.113.5/CANARYURLPATH", "non-canonical numeric host"),
    (["https://a.example/"], "https://a.example./CANARYURLPATH", "must not end with '.'"),
    (["intranet"], "https://intranet./CANARYURLPATH", "must not end with '.'"),
])
def test_non_canonical_forms_of_an_in_scope_host_exit_2(
        assets: list[str], url: str, match: str, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    _scope(rig, "a.example", assets)
    calls = _spy_deps(monkeypatch, rig, Hook())
    monkeypatch.setenv(URL_ENV, url)
    _assert_exit_2_nothing_written(rig, ["runner", "run", "--config", _cli_cfg(rig)], capsys,
                                   calls, match)


def test_the_endpoint_check_canonicalises_and_unwraps(tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    # the scope check itself (bypassing the URL rules): trailing dot and embedded IPv4
    from bughunter.runner.channels import ResolvedChannels as RC

    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    _scope(rig, "a.example", ["intranet", "203.0.113.0/24", "a.example"])
    cfg = webhook_cfg(rig)
    for url in ("https://intranet./h", "https://A.Example./h", "https://[::ffff:203.0.113.9]/h",
                "https://[64:ff9b::cb00:7109]/h", "https://[2002:cb00:7109::]/h",
                "https://a.example/%2e%2e/h"):
        with pytest.raises(RunnerConfigError, match="inside the scope of target t1"):
            cli._runner_check_endpoints(cfg, RC(url, None, None, None))
    for url in ("https://hooks.example.com/h", "https://198.51.100.7/h",
                "https://[2001:db8::1]/h", "https://[::ffff:198.51.100.7]/h"):
        cli._runner_check_endpoints(cfg, RC(url, None, None, None))


def test_an_endpoint_outside_every_scope_runs_and_unreadable_scopes_are_skipped(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    make_campaign(rig.state, "b.example")
    _scope(rig, "a.example", ["a.example", "*.a.example", "127.0.0.2", "100.64.0.0/16"])
    (rig.state / "b.example" / "scope.json").write_text("{torn", encoding="utf-8")
    hook = Hook()
    calls = _spy_deps(monkeypatch, rig, hook)
    urls = ("http://100.65.0.1/h", "http://127.0.0.1:8/h", "https://hooks.other.example/h",
            "https://hooks.example.com/h", "https://198.51.100.7/h", "https://[2001:db8::1]/h")
    for url in urls:
        monkeypatch.setenv(URL_ENV, url)
        cfg = str(webhook_cfg(rig, ("a.example", "b.example")).source)
        assert cli.main(["runner", "run", "--config", cfg, "--once"]) == 0, url
    assert len(calls) == len(urls) and {str(r.url) for r in hook.requests} == set(urls)


def test_a_client_build_failure_exits_2_before_the_runner(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    ca = tmp_path / "ca.pem"
    ca.write_text("not a certificate")
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    ran: list[object] = []
    monkeypatch.setattr(cli, "run_runner", lambda *a, **k: ran.append(a) or 0)
    cfg = _cli_cfg(rig, ca_file=str(ca))
    before = tree(rig.tmp)
    assert cli.main(["runner", "run", "--config", cfg]) == 2
    assert ran == [] and tree(rig.tmp) == before and not (rig.state / ".runner").exists()
    err = capsys.readouterr().err
    assert "notify.webhook: cannot build the client (SSLError); nothing written" in err
    no_canary(err)


# --- notifier life cycle in the CLI (v1.22.6, §S4.16.15.B) --------------------------------------


def _count_closes(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    closed: list[object] = []
    real = WebhookNotifier.close

    def close(self: WebhookNotifier) -> None:
        closed.append(self)
        real(self)

    monkeypatch.setattr(WebhookNotifier, "close", close)
    return closed


def test_runner_run_closes_the_webhook_once_on_return_and_on_error(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    _spy_deps(monkeypatch, rig, Hook())
    closed = _count_closes(monkeypatch)
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    cfg = _cli_cfg(rig)
    assert cli.main(["runner", "run", "--config", cfg, "--once"]) == 0
    assert len(closed) == 1

    def boom(*a: object, **k: object) -> int:
        raise RuntimeError("runner crashed")

    monkeypatch.setattr(cli, "run_runner", boom)
    with pytest.raises(RuntimeError):
        cli.main(["runner", "run", "--config", cfg, "--once"])
    assert len(closed) == 2 and closed[0] is not closed[1]


def _suspended_state(rig: Rig) -> None:
    from bughunter.runner.plan import TargetState
    from bughunter.runner.state import RunnerState, save_runner_state

    state = RunnerState()
    state.targets = {"a.example": TargetState(suspended="errors", consecutive_errors=5)}
    save_runner_state(rig.state, state)
    (rig.runner_dir() / "events.jsonl").write_text(
        json.dumps({"v": 1, "ts": 1.0, "event": "runner_started", "severity": "info"}) + "\n")
    (rig.runner_dir() / "HALT").write_text(json.dumps({"kind": "TOKEN_BUDGET", "ts": 1.0}))


@pytest.mark.parametrize("what", [["--budget"], ["--target", "a.example"]])
@pytest.mark.parametrize(("env", "match"), [
    ({}, f"${URL_ENV} is not set"),
    ({URL_ENV: "https://hooks.a.example/CANARYURLPATH"},
     "webhook endpoint is inside the scope of target t1"),
    ({URL_ENV: "https://exämple.test/CANARYURLPATH"}, "must be ASCII"),
])
def test_release_resolves_and_checks_before_any_persistence(
        what: list[str], env: dict[str, str], match: str, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    cfg = _cli_cfg(rig)
    _suspended_state(rig)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    capsys.readouterr()
    before = tree(rig.tmp)
    assert cli.main(["runner", "release", *what, "--config", cfg]) == 2
    assert tree(rig.tmp) == before                      # HALT, runner.json, events.jsonl
    assert (rig.runner_dir() / "HALT").is_file()
    err = capsys.readouterr().err
    assert match in err and "; nothing written" in err and "Traceback" not in err
    no_canary(err)
    assert "exämple" not in err


@pytest.mark.parametrize("what", [["--budget"], ["--target", "a.example"]])
def test_release_notifies_through_the_prebuilt_webhook_and_closes_it_once(
        what: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    cfg = _cli_cfg(rig)
    _suspended_state(rig)
    hook = Hook()
    built = install_factory(monkeypatch, hook)
    closed = _count_closes(monkeypatch)
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    assert cli.main(["runner", "release", *what, "--config", cfg]) == 0
    expected = "budget_released" if what == ["--budget"] else "target_released"
    assert hook.events() == [expected] and {str(r.url) for r in hook.requests} == {CANARY_URL}
    assert len(built) == 1 and len(closed) == 1           # ONE client, built once, closed once
    out = capsys.readouterr()
    no_canary(out.out + out.err + json.dumps(rig.events()))


def test_release_with_nothing_to_release_still_closes_and_log_only_is_unchanged(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    install_factory(monkeypatch, Hook())
    closed = _count_closes(monkeypatch)
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    assert cli.main(["runner", "release", "--budget", "--config", _cli_cfg(rig)]) == 0
    assert len(closed) == 1
    log_cfg = str(rig.config(["a.example"]).source)

    def no_scope(*a: object) -> None:
        raise AssertionError("scope.json read for a [log] config")

    monkeypatch.setattr(cli, "load_scope", no_scope)
    _forbid_clients(monkeypatch)
    before = tree(rig.tmp)
    assert cli.main(["runner", "release", "--budget", "--config", log_cfg]) == 0
    assert tree(rig.tmp) == before


def test_runner_notify_builds_nothing() -> None:
    tree_ = ast.parse((SRC / "cli.py").read_text(encoding="utf-8"))
    (fn,) = [n for n in tree_.body if isinstance(n, ast.FunctionDef)
             and n.name == "_runner_notify"]
    called = {ast.unparse(n.func) for n in ast.walk(fn) if isinstance(n, ast.Call)}
    assert not called & {"build_notifier", "_runner_deps", "default_deps", "resolve_channels"}
    assert [a.arg for a in fn.args.args] == ["cfg", "notifier", "event"]
    (release,) = [n for n in tree_.body if isinstance(n, ast.FunctionDef)
                  and n.name == "cmd_runner_release"]
    calls = sorted((n for n in ast.walk(release) if isinstance(n, ast.Call)),
                   key=lambda n: (n.lineno, n.col_offset))
    names = [ast.unparse(n.func) for n in calls]
    first_write = min(i for i, c in enumerate(names)
                      if c in {"os.unlink", "save_runner_state", "_runner_record", "state_lock"})
    assert names.index("build_notifier") < first_write
    assert names.index("resolve_channels") < names.index("_runner_check_endpoints") \
        < names.index("build_notifier")


def test_channels_without_log_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    monkeypatch.setenv(URL_ENV, CANARY_URL)
    path = rig.tmp / "etc" / "nolog.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["notify"] = {"channels": ["webhook"], "webhook": {"url_env": URL_ENV}}
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    before = tree(rig.tmp)
    assert cli.main(["runner", "run", "--config", str(path)]) == 2
    assert tree(rig.tmp) == before
    assert "notify.channels" in capsys.readouterr().err


def test_log_only_runner_run_reads_no_variable_no_scope_and_builds_no_client(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    cfg = str(rig.config(["a.example"]).source)
    notifiers: list[object] = []

    def deps(c: RunnerConfig) -> sup.RunnerDeps:
        notifiers.append(build_notifier(c))
        return rig.deps()

    def no_scope(*a: object) -> None:
        raise AssertionError("scope.json read for a [log] config")

    class Os:
        @property
        def environ(self) -> Mapping[str, str]:
            raise AssertionError("os.environ read by the channels module")

    monkeypatch.setattr(cli, "_runner_deps", deps)
    monkeypatch.setattr(cli, "load_scope", no_scope)
    monkeypatch.setattr(channels, "os", Os())
    _forbid_clients(monkeypatch)
    assert cli.main(["runner", "run", "--config", cfg, "--once"]) == 0
    assert [type(n) for n in notifiers] == [LogNotifier]


def test_cli_imports_resolve_channels_at_module_level_and_checks_in_the_frozen_order() -> None:
    tree_ = ast.parse((SRC / "cli.py").read_text(encoding="utf-8"))
    top = [n for n in tree_.body if isinstance(n, ast.ImportFrom)
           and n.module == "bughunter.runner.channels"]
    assert top and any(a.name == "resolve_channels" for a in top[0].names)
    (fn,) = [n for n in tree_.body if isinstance(n, ast.FunctionDef)
             and n.name == "cmd_runner_run"]
    nodes = sorted((n for n in ast.walk(fn) if isinstance(n, ast.Call)),
                   key=lambda n: (n.lineno, n.col_offset))
    calls = [ast.unparse(n.func) for n in nodes]
    order = [c for c in calls if c in {"config.load_dotenv", "_runner_config", "resolve_channels",
                                       "_runner_check_endpoints", "_runner_deps", "run_runner"}]
    assert order == ["config.load_dotenv", "_runner_config", "resolve_channels",
                     "_runner_check_endpoints", "_runner_deps", "run_runner"]


def test_status_review_requests_never_build_a_notifier(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = _cli_cfg(rig)                                      # webhook configured, NO variable

    def refuse(*a: object, **k: object) -> None:
        raise AssertionError("a notifier was built")

    monkeypatch.setattr(cli, "build_notifier", refuse)
    monkeypatch.setattr(cli, "resolve_channels", refuse)
    _forbid_clients(monkeypatch)
    before = tree(rig.tmp)
    for argv in (["status"], ["review"], ["requests"]):
        assert cli.main(["runner", *argv, "--config", cfg]) == 0, argv
    assert tree(rig.tmp) == before


def test_the_example_names_the_variables_never_a_value() -> None:
    text = EXAMPLE.read_text(encoding="utf-8")
    section = text.split("\nnotify:", 1)[1].split("\nlogs:", 1)[0]
    assert URL_ENV in section and TOKEN_ENV in section
    assert "https://" not in section and "http://" not in section
