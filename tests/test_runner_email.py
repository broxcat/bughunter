"""S4-7a — the SMTP e-mail notifier (PLAN « Incrément S4 » §S4.16.4 as re-read in v1.22.8,
§S4.16.17.B, I82, I81 for e-mail).

* config: exact ``notify.email`` keys and bounds, the channel <=> section rule, ``security:
  none`` never with credentials; values never echoed;
* start-up (``resolve_channels``): ``check_host_form`` on the SMTP host (numeric forms,
  trailing dot, IPv4-compatible / SIIT IPv6 refused), embedded link-local refused, ``none``
  only to a LITERAL loopback IP, credentials from ``*_env`` (missing / empty / non-printable
  => 2, the NAME only); the SMTP host inside a target's scope => 2;
* I82: STARTTLS failure => neither ``login`` nor ``send_message`` (no plaintext fallback);
  ``login`` never before TLS; EXACT headers, subject and body from validated payload tokens
  only (canaries absent); ``local_hostname == "localhost"``, ``debuglevel`` 0; ``quit`` in a
  ``finally``; credentials absent from every exception, ``events.jsonl``, stderr;
* I81 (e-mail): ``log`` first, a retry reaches only the failed channel, the 10 s budget
  defers the e-mail while every journald line is written.

Hermetic: a fake SMTP factory (no ``smtplib`` connection), sockets and processes refused,
fake clocks. Canary values only.
"""

from __future__ import annotations

import email.utils
import json
import logging
import smtplib
import ssl
import traceback
from collections.abc import Callable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from _runner_rig import Rig, make_campaign, make_rig, no_network, no_popen, tree
from bughunter import cli
from bughunter.runner import channels
from bughunter.runner import supervisor as sup
from bughunter.runner.channels import (
    EMAIL_MAX_BODY,
    MESSAGE_ID_DOMAIN,
    SMTP_LOCAL_HOSTNAME,
    ChannelError,
    EmailNotifier,
    ResolvedChannels,
    check_host_form,
    check_webhook_url,
    default_smtp,
    resolve_channels,
)
from bughunter.runner.config import (
    EmailConfig,
    RunnerConfig,
    RunnerConfigError,
    load_runner_config,
    parse_runner_config,
)
from bughunter.runner.events import Event
from bughunter.runner.notify import (
    NOTIFY_LOGGER,
    NOTIFY_SEND_BUDGET_S,
    PAYLOAD_KEYS,
    FanoutNotifier,
    LogNotifier,
    build_notifier,
    dispatch_safely,
    notification_payload,
)

EXAMPLE = Path(__file__).resolve().parents[1] / "configs" / "runner.example.yaml"
USER_ENV, PASS_ENV = "BUGHUNTER_SMTP_USER", "BUGHUNTER_SMTP_PASSWORD"
CANARY_USER = "CANARYUSER-smtp"
CANARY_PASS = "CANARYPASS-s3cr3t value"
CANARIES = ("CANARYUSER", "CANARYPASS", "s3cr3t")
SENDER, RECIPIENTS = "bughunter@notify.example", ("ops@notify.example", "oncall@notify.example")


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    no_network(monkeypatch)
    no_popen(monkeypatch)
    for var in (USER_ENV, PASS_ENV, "BUGHUNTER_WEBHOOK_URL"):
        monkeypatch.delenv(var, raising=False)

    def refuse(*a: object, **k: object) -> None:
        raise AssertionError("a real SMTP client was built")

    monkeypatch.setattr(smtplib.SMTP, "__init__", refuse)
    monkeypatch.setattr(smtplib.SMTP_SSL, "__init__", refuse)
    yield
    channels._SECRET_FILTER.secrets.clear()


# --- a fake SMTP server -----------------------------------------------------------------------


class FakeSMTP:
    """Records every call in ``log`` (shared with the factory); ``fail`` maps a step to the
    exception it raises."""

    def __init__(self, log: list[Any], fail: Mapping[str, BaseException]) -> None:
        self.log, self.fail = log, dict(fail)
        self.messages: list[Any] = []

    def _step(self, name: str, *args: Any) -> None:
        self.log.append((name, *args))
        if name in self.fail:
            raise self.fail[name]

    def ehlo(self) -> None:
        self._step("ehlo")

    def starttls(self, *, context: ssl.SSLContext) -> None:
        assert isinstance(context, ssl.SSLContext) and context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname
        self._step("starttls")

    def login(self, user: str, password: str) -> None:
        self._step("login", user, password)

    def send_message(self, msg: Any, *, from_addr: str, to_addrs: list[str]) -> None:
        self._step("send_message", from_addr, list(to_addrs))
        self.messages.append(msg)

    def quit(self) -> None:
        self._step("quit")

    def close(self) -> None:
        self._step("close")


class Server:
    """The factory (``SmtpFactory``) + everything the fakes recorded."""

    def __init__(self, fail: Mapping[str, BaseException] | None = None,
                 on_connect: Callable[[], None] | None = None) -> None:
        self.fail = dict(fail or {})
        self.on_connect = on_connect
        self.log: list[Any] = []
        self.clients: list[FakeSMTP] = []

    def __call__(self, cfg: EmailConfig) -> Any:
        self.log.append(("connect", cfg.host, cfg.port, cfg.security))
        if self.on_connect is not None:
            self.on_connect()
        if "connect" in self.fail:
            raise self.fail["connect"]
        client = FakeSMTP(self.log, self.fail)
        self.clients.append(client)
        return client

    def steps(self) -> list[str]:
        return [entry[0] for entry in self.log]

    def messages(self) -> list[Any]:
        return [m for c in self.clients for m in c.messages]


def ecfg(security: str = "starttls", host: str = "smtp.notify.example", **over: Any
         ) -> EmailConfig:
    base: dict[str, Any] = {"host": host, "port": 587, "security": security, "sender": SENDER,
                            "recipients": RECIPIENTS}
    if security != "none":
        base.update(username_env=USER_ENV, password_env=PASS_ENV)
    base.update(over)
    return EmailConfig(**base)


def payload(event: object = "kill_engaged", **over: Any) -> dict[str, object]:
    """A real payload; an ``event`` that is not an event type is forced in AFTER building."""
    from bughunter.runner.events import EVENT_TYPES

    real = event if isinstance(event, str) and event in EVENT_TYPES else "kill_engaged"
    p = notification_payload(Event(real, 1.5, target="secret-target.example",  # type: ignore[arg-type]
                                   campaign_id="cp_1", counts={"items": 2}, exit=14,
                                   detail="/state/secret-target.example/KILL"),
                             runner="vps-1", alias_of={"secret-target.example": "t1"})
    p["event"] = event
    p.update(over)
    return p


def notifier(server: Server, security: str = "starttls", *, creds: bool = True,
             **over: Any) -> EmailNotifier:
    cfg = ecfg(security, **over)
    with_creds = creds and security != "none"
    return EmailNotifier(cfg, username=CANARY_USER if with_creds else None,
                         password=CANARY_PASS if with_creds else None, runner="vps-1",
                         smtp_factory=server)


def no_canary(text: str) -> None:
    for canary in CANARIES:
        assert canary not in text, canary


def exc_text(exc: BaseException) -> str:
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


def email_section(**over: Any) -> dict[str, Any]:
    section: dict[str, Any] = {"host": "smtp.notify.example", "port": 587,
                               "security": "starttls", "username_env": USER_ENV,
                               "password_env": PASS_ENV, "sender": SENDER,
                               "recipients": list(RECIPIENTS)}
    section.update(over)
    return {k: v for k, v in section.items() if v is not None}


def email_cfg(rig: Rig, targets: tuple[str, ...] = ("a.example",), *,
              channels_: list[str] | None = None, webhook: dict[str, Any] | None = None,
              **over: Any) -> RunnerConfig:
    notify: dict[str, Any] = {"channels": channels_ or ["log", "email"],
                              "email": email_section(**over)}
    if webhook is not None:
        notify["webhook"] = webhook
    return rig.config(list(targets), notify=notify)


# --- config -------------------------------------------------------------------------------------


def _doc(notify: Any) -> dict[str, Any]:
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["notify"] = notify
    return dict(doc)


def test_the_email_section_parses_with_its_defaults() -> None:
    cfg = parse_runner_config(_doc({"channels": ["log", "email"], "email": {
        "host": "smtp.notify.example", "port": 587, "security": "starttls", "sender": SENDER,
        "recipients": [RECIPIENTS[0]]}}), source=EXAMPLE)
    assert cfg.notify.email == EmailConfig("smtp.notify.example", 587, "starttls", SENDER,
                                           (RECIPIENTS[0],), None, None, 5.0)
    full = parse_runner_config(_doc({"channels": ["email", "log"], "email": email_section(
        timeout_s=10, security="ssl", port=465)}), source=EXAMPLE)
    assert full.notify.email == EmailConfig("smtp.notify.example", 465, "ssl", SENDER,
                                            RECIPIENTS, USER_ENV, PASS_ENV, 10.0)
    for host in ("127.0.0.1", "::1", "SMTP.Example.NET", "a-b.example", "mx1"):
        local = parse_runner_config(_doc({"channels": ["log", "email"], "email": email_section(
            host=host, security="none", username_env=None, password_env=None)}),
            source=EXAMPLE)
        assert local.notify.email is not None and local.notify.email.host == host
    five = [f"o{i}@notify.example" for i in range(5)]
    assert parse_runner_config(_doc({"channels": ["log", "email"], "email": email_section(
        recipients=five)}), source=EXAMPLE).notify.email.recipients == tuple(five)  # type: ignore[union-attr]
    assert load_runner_config(EXAMPLE).notify.email is None              # off by default
    from bughunter import runner

    assert runner.EmailConfig is EmailConfig


def test_the_example_email_block_is_valid_once_uncommented() -> None:
    lines = []
    inside = False
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        inside = (inside or line.startswith("# E-mail (opt-in")) and not line.startswith("logs:")
        if line.startswith("  channels: [log]"):
            line = "  channels: [log, email]"
        elif inside and line.startswith("#  "):
            line = line[1:]
        lines.append(line)
    cfg = parse_runner_config(yaml.safe_load("\n".join(lines)), source=EXAMPLE)
    assert cfg.notify.email == EmailConfig("smtp.example.net", 587, "starttls",
                                           "bughunter@example.net", ("ops@example.net",),
                                           USER_ENV, PASS_ENV, 5.0)


@pytest.mark.parametrize(("over", "match"), [
    ({"host": None}, r"notify\.email\.host is required"),
    ({"port": None}, r"notify\.email\.port is required"),
    ({"security": None}, r"notify\.email\.security is required"),
    ({"sender": None}, r"notify\.email\.sender is required"),
    ({"recipients": None}, r"notify\.email\.recipients is required"),
    ({"host": ""}, "notify.email.host"), ({"host": 5}, "notify.email.host"),
    ({"host": "canary host.example"}, "notify.email.host"),
    ({"host": "canary.example\r\nX: y"}, "notify.email.host"),
    ({"host": "canäry.example"}, "notify.email.host"),
    ({"host": "c" * 254}, "notify.email.host"),
    ({"host": "[::203.0.113.5]"}, "notify.email.host"),
    ({"host": "canary_host.example"}, "notify.email.host"),
    ({"host": "canary.example:25"}, "notify.email.host"),
    ({"host": "canary..example"}, "notify.email.host"),
    ({"port": 0}, "notify.email.port"), ({"port": 65536}, "notify.email.port"),
    ({"port": True}, "notify.email.port"), ({"port": "587"}, "notify.email.port"),
    ({"port": 25.0}, "notify.email.port"),
    ({"security": "tls"}, "notify.email.security"), ({"security": "NONE"}, "notify.email.security"),
    ({"username_env": None}, "go together"), ({"password_env": None}, "go together"),
    ({"username_env": "canary"}, "username_env"), ({"password_env": "CANARY VAL"}, "password_env"),
    ({"security": "none", "host": "127.0.0.1"}, "none never carries credentials"),
    ({"sender": "canary"}, "notify.email.sender"),
    ({"sender": "a@b@canary.example"}, "notify.email.sender"),
    ({"sender": "<canary@notify.example>"}, "notify.email.sender"),
    ({"sender": "canary@notify.example\r\nBcc: x@y.example"}, "notify.email.sender"),
    ({"sender": "can ary@notify.example"}, "notify.email.sender"),
    ({"sender": "canary,b@notify.example"}, "notify.email.sender"),
    ({"sender": "cänary@notify.example"}, "notify.email.sender"),
    ({"sender": "c" * 65 + "@notify.example"}, "notify.email.sender"),
    ({"sender": "canary@notify_example"}, "notify.email.sender"),
    ({"sender": [SENDER]}, "notify.email.sender"),
    ({"recipients": []}, "notify.email.recipients"),
    ({"recipients": "canary@notify.example"}, "notify.email.recipients"),
    ({"recipients": [f"o{i}@notify.example" for i in range(6)]}, "notify.email.recipients"),
    ({"recipients": [RECIPIENTS[0], RECIPIENTS[0]]}, "distinct"),
    ({"recipients": ["canary@notify.example\nBcc: x@y.example"]}, "notify.email.recipients"),
    ({"timeout_s": 0}, "timeout_s"), ({"timeout_s": 0.5}, "timeout_s"),
    ({"timeout_s": 10.5}, "timeout_s"), ({"timeout_s": True}, "timeout_s"),
    ({"timeout_s": float("nan")}, "timeout_s"), ({"timeout_s": "5"}, "timeout_s"),
    ({"bogus": 1}, "unknown key"), ({"password": "canary"}, "secret"),
    ({"smtp_url": "smtp://canary"}, "secret"),
])
def test_invalid_email_sections_exit_2_naming_the_key(over: dict[str, Any], match: str) -> None:
    section = email_section()
    for key, value in over.items():
        if value is None:
            section.pop(key, None)
        else:
            section[key] = value
    with pytest.raises(RunnerConfigError, match=match) as info:
        parse_runner_config(_doc({"channels": ["log", "email"], "email": section}),
                            source=EXAMPLE)
    assert "canary" not in str(info.value).lower()


@pytest.mark.parametrize("notify", [
    {"channels": ["log", "email"]}, {"channels": ["log"], "email": email_section()},
    {"channels": ["email"], "email": email_section()},
    {"channels": ["log", "email", "email"], "email": email_section()},
    {"channels": ["log", "webhook", "email"], "email": email_section()},
])
def test_channel_and_section_go_together(notify: dict[str, Any]) -> None:
    with pytest.raises(RunnerConfigError, match="notify.channels"):
        parse_runner_config(_doc(notify), source=EXAMPLE)


# --- start-up checks: resolve_channels ----------------------------------------------------------


ENV = {USER_ENV: CANARY_USER, PASS_ENV: CANARY_PASS}


def test_resolve_reads_the_named_credentials(tmp_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = email_cfg(rig, host="SMTP.Notify.Example")
    resolved = resolve_channels(cfg, ENV)
    assert (resolved.smtp_user, resolved.smtp_password) == (CANARY_USER, CANARY_PASS)
    assert (resolved.webhook_url, resolved.webhook_token) == (None, None)
    assert resolved.endpoint_hosts(cfg) == (("smtp endpoint", "smtp.notify.example"),)
    no_canary(repr(resolved))
    monkeypatch.setenv(USER_ENV, CANARY_USER)
    monkeypatch.setenv(PASS_ENV, CANARY_PASS)
    assert resolve_channels(cfg) == resolved
    none = email_cfg(rig, host="127.0.0.1", security="none", username_env=None,
                     password_env=None)
    assert resolve_channels(none, {}) == ResolvedChannels(None, None, None, None)
    assert resolve_channels(none, {}).endpoint_hosts(none) == (("smtp endpoint", "127.0.0.1"),)


@pytest.mark.parametrize(("env", "match"), [
    ({}, rf"^notify\.email\.username_env: \${USER_ENV} is not set$"),
    ({USER_ENV: CANARY_USER}, rf"^notify\.email\.password_env: \${PASS_ENV} is not set$"),
    ({USER_ENV: CANARY_USER, PASS_ENV: ""}, rf"notify\.email\.password_env: \${PASS_ENV}"),
    ({USER_ENV: "", PASS_ENV: CANARY_PASS}, rf"notify\.email\.username_env: \${USER_ENV}"),
    ({USER_ENV: CANARY_USER, PASS_ENV: "CANARYPASS\r\nQUIT"}, "printable ASCII"),
    ({USER_ENV: "CANARYUSER\x00", PASS_ENV: CANARY_PASS}, "printable ASCII"),
    ({USER_ENV: CANARY_USER, PASS_ENV: "CANARYPASSé"}, "printable ASCII"),
    ({USER_ENV: CANARY_USER, PASS_ENV: "CANARYPASS" + "x" * 1015}, "printable ASCII"),
])
def test_credential_failures_name_the_variable_never_the_value(
        env: dict[str, str], match: str, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    with pytest.raises(RunnerConfigError, match=match) as info:
        resolve_channels(email_cfg(rig), env)
    no_canary(exc_text(info.value))


def test_credentials_up_to_1024_printable_characters(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    for value in (" ", "~" * 1024, "a b c"):
        assert resolve_channels(email_cfg(rig), {USER_ENV: value, PASS_ENV: value}
                                ).smtp_password == value


@pytest.mark.parametrize(("host", "match"), [
    ("2852039166", "non-canonical numeric host"), ("0xa9fea9fe", "non-canonical numeric host"),
    ("169.254.43518", "non-canonical numeric host"), ("smtp.notify.123", "numeric host"),
    ("smtp.0x7f", "numeric host"), ("smtp.example.", "must not end with '.'"),
    ("::203.0.113.5", "IPv6 form embedding an IPv4"),
    ("::ffff:0:203.0.113.5", "IPv6 form embedding an IPv4"),
    ("::ffff:0:7f00:1", "IPv6 form embedding an IPv4"),
    ("169.254.169.254", "link-local"), ("::ffff:169.254.169.254", "link-local"),
    ("64:ff9b::a9fe:a9fe", "link-local"), ("2002:a9fe:a9fe::", "link-local"),
    ("0.0.0.0", "link-local"), ("fe80::1", "link-local"), ("::", "link-local"),
])
def test_smtp_host_form_is_checked_at_start_up(host: str, match: str, tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    with pytest.raises(RunnerConfigError, match=match) as info:
        resolve_channels(email_cfg(rig, host=host), ENV)
    assert str(info.value).startswith("notify.email.host")
    assert host not in str(info.value)


@pytest.mark.parametrize(("host", "ok"), [
    ("127.0.0.1", True), ("127.9.8.7", True), ("::1", True),
    ("10.0.0.5", False), ("192.168.1.2", False), ("smtp.notify.example", False),
    ("localhost", False), ("::ffff:127.0.0.1", False), ("64:ff9b::7f00:1", False),
    ("2002:7f00:1::", False), ("100.64.1.2", False),
])
def test_security_none_only_to_a_literal_loopback_ip(host: str, ok: bool, tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = email_cfg(rig, host=host, security="none", username_env=None, password_env=None)
    if ok:
        assert resolve_channels(cfg, {}).smtp_user is None
    else:
        with pytest.raises(RunnerConfigError,
                           match=r"^notify\.email\.security: none only to a LITERAL loopback IP$"):
            resolve_channels(cfg, {})


@pytest.mark.parametrize("url", ["https://[::203.0.113.5]/h", "https://[::ffff:0:203.0.113.5]/h",
                                 "http://[::127.0.0.1]/h", "https://[::ffff:0:a9fe:a9fe]/h"])
def test_the_webhook_refuses_compat_and_siit_forms_too(url: str) -> None:
    with pytest.raises(RunnerConfigError, match="IPv6 form embedding an IPv4"):
        check_webhook_url(url)


def test_loopback_and_plain_ipv6_stay_accepted() -> None:
    assert check_webhook_url("http://[::1]/h") == "http://[::1]/h"
    assert check_webhook_url("https://[2001:db8::1]/h") == "https://[2001:db8::1]/h"
    assert check_host_form("::1", "x") is not None
    with pytest.raises(RunnerConfigError, match="link-local"):
        check_webhook_url("https://[::]/h")                  # :: stays refused (unspecified)


def test_literal_ip_is_public_and_cli_uses_it() -> None:
    import ast

    assert "literal_ip" in channels.__all__ and not hasattr(channels, "_literal_ip")
    tree_ = ast.parse((Path(cli.__file__)).read_text(encoding="utf-8"))
    names = {a.name for n in ast.walk(tree_) if isinstance(n, ast.ImportFrom)
             and n.module == "bughunter.runner.channels" for a in n.names}
    assert "literal_ip" in names and not any(n.startswith("_") for n in names)


def test_subject_token_patterns_match_the_config_patterns() -> None:
    from bughunter.runner import config as config_mod

    assert channels._RUNNER_LABEL.pattern == config_mod._LABEL.pattern
    assert channels._ALIAS_TOKEN.pattern == config_mod._ALIAS.pattern


# --- default_smtp ------------------------------------------------------------------------------


@pytest.mark.parametrize("security", ["starttls", "none", "ssl"])
def test_default_smtp_fixes_local_hostname_timeout_and_debuglevel(
        security: str, monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
    levels: list[int] = []

    def fake(kind: str) -> Any:
        def init(self: Any, *args: Any, **kwargs: Any) -> None:
            built.append((kind, args, kwargs))

        return init

    monkeypatch.setattr(smtplib.SMTP, "__init__", fake("SMTP"))
    monkeypatch.setattr(smtplib.SMTP_SSL, "__init__", fake("SMTP_SSL"))
    monkeypatch.setattr(smtplib.SMTP, "set_debuglevel", lambda self, n: levels.append(n))
    smtp = default_smtp(ecfg(security, host="127.0.0.1", timeout_s=3.0))
    ((kind, args, kwargs),) = built
    assert args == ("127.0.0.1", 587) and levels == [0]
    assert kwargs["local_hostname"] == SMTP_LOCAL_HOSTNAME == "localhost"
    assert kwargs["timeout"] == 3.0
    if security == "ssl":
        assert kind == "SMTP_SSL" and isinstance(smtp, smtplib.SMTP_SSL)
        ctx = kwargs["context"]
        assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname
    else:
        assert kind == "SMTP" and type(smtp) is smtplib.SMTP and "context" not in kwargs


# --- EmailNotifier (I82) -------------------------------------------------------------------------


def test_starttls_sequence_login_only_after_tls_and_quit_in_finally() -> None:
    server = Server()
    notifier(server).send(payload())
    assert server.log == [
        ("connect", "smtp.notify.example", 587, "starttls"), ("ehlo",), ("starttls",),
        ("ehlo",), ("login", CANARY_USER, CANARY_PASS),
        ("send_message", SENDER, list(RECIPIENTS)), ("quit",), ("close",)]


def test_ssl_and_none_sequences() -> None:
    server = Server()
    notifier(server, "ssl").send(payload())
    assert server.steps() == ["connect", "login", "send_message", "quit", "close"]
    local = Server()
    notifier(local, "none", host="127.0.0.1").send(payload())
    assert local.steps() == ["connect", "send_message", "quit", "close"]
    nocreds = Server()
    notifier(nocreds, creds=False).send(payload())
    assert nocreds.steps() == ["connect", "ehlo", "starttls", "ehlo", "send_message", "quit",
                               "close"]


@pytest.mark.parametrize(("step", "error"), [
    ("starttls", smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server.")),
    ("starttls", ssl.SSLError(1, "CANARYPASS handshake")),
    ("starttls", smtplib.SMTPResponseException(454, b"TLS not available")),
    ("ehlo", smtplib.SMTPServerDisconnected("CANARYUSER gone")),
])
def test_a_tls_failure_aborts_no_login_no_message(step: str, error: BaseException) -> None:
    server = Server(fail={step: error})
    with pytest.raises(ChannelError) as info:
        notifier(server).send(payload())
    assert str(info.value) == type(error).__name__
    steps = server.steps()
    assert "login" not in steps and "send_message" not in steps     # never a plaintext fallback
    assert steps[-2:] == ["quit", "close"]
    no_canary(exc_text(info.value))


@pytest.mark.parametrize(("step", "error"), [
    ("login", smtplib.SMTPAuthenticationError(535, f"bad {CANARY_USER} {CANARY_PASS}".encode())),
    ("send_message", smtplib.SMTPRecipientsRefused({RECIPIENTS[0]: (550, b"CANARYUSER")})),
    ("send_message", OSError(f"broken pipe {CANARY_PASS}")),
    ("send_message", TimeoutError("timed out")),
    ("connect", ConnectionRefusedError(111, "refused")),
    ("connect", smtplib.SMTPConnectError(421, b"busy CANARYPASS")),
    ("send_message", UnicodeEncodeError("ascii", "é", 0, 1, "CANARYPASS")),
])
def test_failures_are_channel_errors_with_the_type_name_only(step: str,
                                                             error: BaseException) -> None:
    server = Server(fail={step: error})
    with pytest.raises(ChannelError) as info:
        notifier(server).send(payload())
    assert str(info.value) == type(error).__name__
    assert info.value.__cause__ is None and info.value.__suppress_context__
    no_canary(exc_text(info.value))
    if step == "connect":
        assert server.steps() == ["connect"]                     # nothing to quit
    else:
        assert server.steps()[-2:] == ["quit", "close"]
    if step == "login":
        assert "send_message" not in server.steps()


def test_a_failing_quit_is_suppressed_and_close_still_runs() -> None:
    server = Server(fail={"quit": smtplib.SMTPServerDisconnected("gone")})
    notifier(server).send(payload())
    assert server.steps()[-3:] == ["send_message", "quit", "close"]
    both = Server(fail={"send_message": OSError("x"), "quit": OSError("y"), "close": OSError("z")})
    with pytest.raises(ChannelError, match="^OSError$"):
        notifier(both).send(payload())


def test_exact_headers_subject_and_body() -> None:
    server = Server()
    p = payload()
    notifier(server).send(p)
    (msg,) = server.messages()
    assert set(msg.keys()) == {"From", "To", "Subject", "Date", "Message-ID", "Content-Type",
                               "Content-Transfer-Encoding", "MIME-Version"}
    assert len(msg.keys()) == 8                               # each header exactly once
    assert msg["From"] == SENDER and msg["To"] == ", ".join(RECIPIENTS)
    assert msg["Subject"] == "[bughunter vps-1] kill_engaged critical t1"
    assert email.utils.parsedate_to_datetime(msg["Date"]).utcoffset().total_seconds() == 0
    assert msg["Message-ID"].startswith("<") and msg["Message-ID"].endswith(
        f"@{MESSAGE_ID_DOMAIN}>")
    assert msg.get_content_type() == "text/plain"
    assert msg.get_content_charset() == "us-ascii" and msg["Content-Transfer-Encoding"] == "7bit"
    body = json.dumps(p, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    assert msg.get_content() == body
    raw = msg.as_bytes()
    assert raw.isascii()
    for canary in ("secret-target", "/state", "KILL", *CANARIES):
        assert canary.encode() not in raw, canary
    assert set(json.loads(msg.get_content())) == set(PAYLOAD_KEYS)


def test_no_alias_gives_a_dash_and_non_ascii_values_are_escaped() -> None:
    server = Server()
    notifier(server).send(payload(event="runner_started", severity="info", alias=None,
                                  campaign_id="cp_é"))
    (msg,) = server.messages()
    assert msg["Subject"] == "[bughunter vps-1] runner_started info -"
    assert "\\u00e9" in msg.get_content() and msg.as_bytes().isascii()


@pytest.mark.parametrize("bad", [
    {k: v for k, v in payload().items() if k != "alias"},
    {**payload(), "target": "secret-target.example"},
    {**payload(), "detail": "/state/x/KILL"},
    payload(event="kill_engaged\r\nBcc: evil@attacker.example"),
    payload(event="not_an_event"), payload(event=None),
    payload(severity="urgent"), payload(severity="info\nX: y"),
    payload(runner="vps-2"), payload(runner="vps-1\r\nBcc: evil@attacker.example"),
    payload(runner=None),
    payload(alias="secret-target.example"), payload(alias="t1 x"), payload(alias="t1\r\nX: y"),
    payload(alias=7), payload(alias=""),
])
def test_only_validated_payload_tokens_reach_the_headers(bad: dict[str, object]) -> None:
    server = Server()
    with pytest.raises(ValueError):
        notifier(server).send(bad)
    assert server.log == []                                    # no connection at all


def test_a_body_over_4096_bytes_is_refused_never_truncated() -> None:
    server = Server()
    mailer = notifier(server)
    base = len(json.dumps(payload(counts={}), indent=2, sort_keys=True)) + 1
    # counts={"k…": 0} with indent=2 adds '\n    "k…": 0\n  ' inside the braces
    extra = len(json.dumps(payload(counts={"": 0}), indent=2, sort_keys=True)) + 1 - base
    fill = EMAIL_MAX_BODY - base - extra
    mailer.send(payload(counts={"k" * fill: 0}))
    assert len(server.messages()[0].get_content()) == EMAIL_MAX_BODY
    with pytest.raises(ValueError, match="4096"):
        mailer.send(payload(counts={"k" * (fill + 1): 0}))
    assert server.steps().count("connect") == 1


def test_construction_does_no_io_and_keeps_credentials_private() -> None:
    server = Server()
    mailer = notifier(server)
    assert server.log == []
    no_canary(repr(mailer) + str(mailer))
    with pytest.raises(ValueError):
        EmailNotifier(ecfg("none", host="127.0.0.1"), username=CANARY_USER,
                      password=CANARY_PASS, runner="vps-1", smtp_factory=server)
    with pytest.raises(ValueError):
        EmailNotifier(ecfg(), username=CANARY_USER, password=None, runner="vps-1")
    with pytest.raises(ValueError):
        EmailNotifier(ecfg(), username=None, password=None, runner="vps 1")
    assert EmailNotifier(ecfg(), username=None, password=None, runner="r")._factory \
        is default_smtp


def test_one_connection_per_notification() -> None:
    server = Server()
    mailer = notifier(server)
    mailer.send(payload())
    mailer.send(payload(event="runner_stopped", severity="info"))
    assert server.steps().count("connect") == 2 and len(server.clients) == 2


# --- fan-out, build_notifier, budget (I81 for e-mail) ---------------------------------------------


def _fake_default(monkeypatch: pytest.MonkeyPatch, server: Server) -> None:
    monkeypatch.setattr(channels, "default_smtp", server)


@pytest.mark.parametrize(("order", "expected"), [
    (["log", "email"], ["log", "email"]), (["email", "log"], ["log", "email"]),
    (["log", "webhook", "email"], ["log", "webhook", "email"]),
    (["email", "webhook", "log"], ["log", "email", "webhook"]),
])
def test_build_notifier_puts_log_first_and_email_in_its_place(
        order: list[str], expected: list[str], tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    rig = make_rig(tmp_path, monkeypatch)
    server = Server()
    _fake_default(monkeypatch, server)
    calls: list[str] = []
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(
        transport=httpx.MockTransport(lambda r: (calls.append("webhook"),
                                                 httpx.Response(204))[1]), **kw))
    real_log = LogNotifier.send
    monkeypatch.setattr(LogNotifier, "send",
                        lambda self, p: (calls.append("log"), real_log(self, p))[1])
    server.on_connect = lambda: calls.append("email")
    webhook = {"url_env": "BUGHUNTER_WEBHOOK_URL"} if "webhook" in order else None
    cfg = email_cfg(rig, channels_=order, webhook=webhook)
    env = {**ENV, "BUGHUNTER_WEBHOOK_URL": "https://hooks.notify.example/h"}
    fan = build_notifier(cfg, env)
    assert type(fan) is FanoutNotifier
    assert [n for n, _ in fan._channels] == expected
    assert type(dict(fan._channels)["email"]) is EmailNotifier
    assert len(fan._closers) == (1 if "webhook" in order else 0)   # e-mail: nothing to close
    fan.send(payload(runner="vps-test"))
    assert calls == expected                                   # log BEFORE any network channel
    assert server.steps()[4] == "login" and server.clients[0].messages


def test_a_retry_reaches_only_the_failed_email(tmp_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    server = Server(fail={"login": smtplib.SMTPAuthenticationError(535, CANARY_PASS.encode())})
    _fake_default(monkeypatch, server)
    fan = build_notifier(email_cfg(rig), ENV)
    sent: list[str] = []
    real_log = LogNotifier.send
    monkeypatch.setattr(LogNotifier, "send",
                        lambda self, p: (sent.append("log"), real_log(self, p))[1])
    p = payload(runner="vps-test")
    assert dispatch_safely(fan, p) == "email:SMTPAuthenticationError"
    server.fail.clear()
    assert dispatch_safely(fan, dict(p)) is None
    assert sent == ["log"] and server.steps().count("send_message") == 1


def test_a_client_that_cannot_be_built_is_a_config_error(tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)

    class Broken:
        def __init__(self, *a: object, **k: object) -> None:
            raise OSError(f"no {CANARY_PASS}")

    monkeypatch.setattr(channels, "EmailNotifier", Broken)
    with pytest.raises(RunnerConfigError,
                       match=r"^notify\.email: cannot build the client \(OSError\)$") as info:
        build_notifier(email_cfg(rig), ENV)
    no_canary(exc_text(info.value))


def test_the_budget_defers_the_email_but_writes_every_journald_line(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    server = Server()

    def slow() -> None:
        if server.steps().count("connect") == 1:
            rig.clock.now += NOTIFY_SEND_BUDGET_S          # the first SMTP session "lasts"

    server.on_connect = slow
    _fake_default(monkeypatch, server)
    fan = build_notifier(email_cfg(rig), ENV)
    deps = replace(rig.deps(), notifier=fan)
    s = sup._Supervisor(rig.config(["a.example"]), deps, rig.state)
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        s._notify(rig.clock.now, [Event("child_error", float(i)) for i in range(4)])
    lines = [r for r in caplog.records if r.name == NOTIFY_LOGGER]
    assert len(lines) == 4 and server.steps().count("connect") == 1
    assert [tries for _, tries, _ in s.retries] == [0, 0, 0]
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=NOTIFY_LOGGER):
        s._notify(rig.clock.now, [])
    assert [r for r in caplog.records if r.name == NOTIFY_LOGGER] == []
    assert server.steps().count("send_message") == 4 and s.retries == []


# --- the CLI: start-up checks, end to end -------------------------------------------------------


def _spy_deps(monkeypatch: pytest.MonkeyPatch, rig: Rig, server: Server) -> list[RunnerConfig]:
    _fake_default(monkeypatch, server)
    calls: list[RunnerConfig] = []

    def deps(cfg: RunnerConfig) -> sup.RunnerDeps:
        calls.append(cfg)
        return replace(rig.deps(), notifier=build_notifier(cfg))

    monkeypatch.setattr(cli, "_runner_deps", deps)
    return calls


def _scope(rig: Rig, target: str, assets: list[str]) -> None:
    path = rig.state / f"bughunter_{target}" / "scope.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"assets": assets, "exclusions": []}), encoding="utf-8")


def _exit_2(rig: Rig, cfg: str, capsys: Any, calls: list[RunnerConfig], match: str,
            verb: tuple[str, ...] = ("run",)) -> str:
    capsys.readouterr()
    before = tree(rig.tmp)
    assert cli.main(["runner", *verb, "--config", cfg]) == 2
    assert tree(rig.tmp) == before and not (rig.state / ".runner").exists()
    assert calls == []
    err = capsys.readouterr().err
    assert match in err and "nothing written" in err and "Traceback" not in err
    no_canary(err)
    return err


@pytest.mark.parametrize(("over", "env", "match"), [
    ({}, {}, f"${USER_ENV} is not set"),
    ({}, {USER_ENV: CANARY_USER, PASS_ENV: ""}, f"${PASS_ENV} is not set"),
    ({"host": "2852039166"}, ENV, "non-canonical numeric host"),
    ({"host": "smtp.example."}, ENV, "must not end with '.'"),
    ({"host": "::203.0.113.5"}, ENV, "IPv6 form embedding an IPv4"),
    ({"host": "[::203.0.113.5]"}, ENV, "notify.email.host"),
    ({"host": "169.254.169.254"}, ENV, "link-local"),
    ({"host": "10.0.0.5", "security": "none", "username_env": None, "password_env": None}, {},
     "none only to a LITERAL loopback IP"),
    ({"host": "127.0.0.1", "security": "none"}, ENV, "none never carries credentials"),
])
def test_runner_run_refuses_a_bad_email_setup_with_nothing_written(
        over: dict[str, Any], env: dict[str, str], match: str, tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    calls = _spy_deps(monkeypatch, rig, Server())
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    section = email_section(**over)
    path = rig.tmp / "etc" / "runner.yaml"
    doc = yaml.safe_load(rig.config(["a.example"]).source.read_text(encoding="utf-8"))
    doc["notify"] = {"channels": ["log", "email"], "email": section}
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    _exit_2(rig, str(path), capsys, calls, match)


@pytest.mark.parametrize(("assets", "host"), [
    (["a.example", "*.a.example"], "smtp.a.example"),
    (["a.example"], "A.Example"),
    (["203.0.113.0/24"], "203.0.113.9"),
    (["203.0.113.0/24"], "::ffff:203.0.113.9"),
    (["203.0.113.0/24"], "64:ff9b::cb00:7109"),
    (["127.0.0.1"], "127.0.0.1"),
])
@pytest.mark.parametrize("verb", [("run",), ("release", "--budget")])
def test_an_smtp_host_inside_a_target_scope_exits_2(
        assets: list[str], host: str, verb: tuple[str, ...], tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    _scope(rig, "a.example", assets)
    calls = _spy_deps(monkeypatch, rig, Server())
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    cfg = str(email_cfg(rig, host=host).source)
    _exit_2(rig, cfg, capsys, calls, "smtp endpoint is inside the scope of target t1", verb)


def test_runner_run_mails_only_payloads_and_never_a_credential(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    server = Server()
    _spy_deps(monkeypatch, rig, server)
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    with caplog.at_level(logging.DEBUG):
        assert cli.main(["runner", "run", "--config", str(email_cfg(rig).source),
                         "--once"]) == 0
    subjects = [m["Subject"] for m in server.messages()]
    assert subjects == ["[bughunter vps-test] runner_started info -",
                        "[bughunter vps-test] needs_human warn t1",
                        "[bughunter vps-test] runner_stopped info -"]
    for msg in server.messages():
        raw = msg.as_bytes()
        assert b"a.example" not in raw and b"CANARY" not in raw
    out = capsys.readouterr()
    no_canary(out.out + out.err + caplog.text + json.dumps(rig.events()))


def test_runner_run_with_a_failing_login_journals_the_type_name_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (5.0, 11, {}))
    make_campaign(rig.state, "a.example")
    server = Server(fail={"login": smtplib.SMTPAuthenticationError(
        535, f"5.7.8 {CANARY_USER} {CANARY_PASS} rejected".encode())})
    _spy_deps(monkeypatch, rig, server)
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    assert cli.main(["runner", "run", "--config", str(email_cfg(rig).source), "--once"]) == 0
    failed = [e for e in rig.events() if e["event"] == "notify_failed"]
    assert failed and {e["detail"] for e in failed} == {"email:SMTPAuthenticationError"}
    assert "send_message" not in server.steps()
    out = capsys.readouterr()
    no_canary(out.out + out.err + json.dumps(rig.events()))


def test_release_with_a_missing_smtp_variable_releases_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = str(email_cfg(rig).source)
    halt = rig.runner_dir() / "HALT"
    halt.parent.mkdir(parents=True)
    halt.write_text(json.dumps({"kind": "TOKEN_BUDGET", "ts": 1.0}))
    capsys.readouterr()
    before = tree(rig.tmp)
    assert cli.main(["runner", "release", "--budget", "--config", cfg]) == 2
    assert tree(rig.tmp) == before and halt.is_file()
    err = capsys.readouterr().err
    assert f"${USER_ENV} is not set" in err and "Traceback" not in err


def test_status_review_requests_read_no_smtp_variable(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    cfg = str(email_cfg(rig).source)
    before = tree(rig.tmp)
    for argv in (["status"], ["review"], ["requests"]):
        assert cli.main(["runner", *argv, "--config", cfg]) == 0, argv
    assert tree(rig.tmp) == before


def test_the_runbook_and_example_document_the_email_channel() -> None:
    runbook = (Path(__file__).resolve().parents[1] / "packaging" / "systemd" / "README.md"
               ).read_text(encoding="utf-8")
    for phrase in ("BUGHUNTER_SMTP_USER='", "BUGHUNTER_SMTP_PASSWORD='", "**E-mail (opt-in)**",
                   "starttls", "never a plaintext fallback", "LITERAL loopback IP",
                   "never with credentials", "email:<ExceptionType>"):
        assert phrase in runbook, phrase
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "opt-in e-mail" in readme
    example = EXAMPLE.read_text(encoding="utf-8")
    assert "BUGHUNTER_SMTP_PASSWORD" in example and "password:" not in example


# --- S4-7b (§S4.16.18.B.1): dot-atom addresses, total length <= 254 ---------------------------


@pytest.mark.parametrize("address", [
    "a(b@x.ex", "[a]@x.ex", "a@x..example", "a\x00@x.ex", "a\x1b@x.ex", ".a@x.ex", "a.@x.ex",
    "a@example", "a..b@x.ex", "a@-x.ex", "a@x-.ex", "a@x.ex.", "a@.x.ex", "a\x07@x.ex",
    "a@x_y.ex", "\"a\"@x.ex", "a@" + "x" * 64 + ".ex", "a" * 65 + "@x.ex",
    "a@" + ".".join(["x" * 60] * 5) + ".ex",                 # total 309 > 254
])
def test_s4_7b_malformed_addresses_exit_2(address: str) -> None:
    for where, section in (("notify.email.sender", email_section(sender=address)),
                           ("notify.email.recipients", email_section(recipients=[address]))):
        with pytest.raises(RunnerConfigError, match=where):
            parse_runner_config(_doc({"channels": ["log", "email"], "email": section}),
                                source=EXAMPLE)


@pytest.mark.parametrize("address", [
    SENDER, *RECIPIENTS, "o1@notify.example", "bughunter@example.net", "a.b+c@x-y.example",
    "!#$%&'*+/=?^_`{|}~-@x.ex", "a" * 64 + "@x.ex", "A1@X1.EX",
    "a@" + ".".join(["x" * 62] * 3) + ".exa",                 # total 2 + 194 = 196
])
def test_s4_7b_dot_atom_addresses_stay_accepted(address: str) -> None:
    cfg = parse_runner_config(_doc({"channels": ["log", "email"],
                                    "email": email_section(sender=address)}), source=EXAMPLE)
    assert cfg.notify.email is not None and cfg.notify.email.sender == address


def test_s4_7b_total_address_length_is_at_most_254() -> None:
    domain = ".".join(["x" * 63] * 3) + ".exam"               # 63*3 + 2 + 5 = 196 chars
    ok = "a" * (254 - 1 - len(domain)) + "@" + domain        # local part 57 <= 64
    assert len(ok) == 254
    parse_runner_config(_doc({"channels": ["log", "email"],
                              "email": email_section(sender=ok)}), source=EXAMPLE)
    too_long = "a" + ok                                       # 255, local part 58 <= 64
    with pytest.raises(RunnerConfigError, match="notify.email.sender"):
        parse_runner_config(_doc({"channels": ["log", "email"],
                                  "email": email_section(sender=too_long)}), source=EXAMPLE)
