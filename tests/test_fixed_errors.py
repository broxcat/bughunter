"""S4-10b — no value and no target name in error output (PLAN §S4.19.2, I113-I115).

Scope: ``runner *`` and ``campaign resume --unattended``.

* I113 — any invalid or unloadable runner config => 2 and a CLOSED text (known key or section,
  rule, exception type), nothing written, for every command that reads it, the unattended resume
  and MCP; a canary in EACH key, value and path is in neither stream.
* I114 — stderr carries only fixed text, closed vocabulary, types and generated ids, valid aliases,
  default global paths: a canary in the target, hosts, paths, cards, routing, ``scope.json``,
  ``campaign.json``, variables, argv and exception texts is on no stderr (nor on the stdout of an
  exit 1 of the unattended resume); what the operator asked for, on stdout, is unchanged.
* I115 — an unexpected exception => one fixed line, exit 1, for these commands only; ``Halt``,
  ``SystemExit`` and ``KeyboardInterrupt`` pass through; the attended commands keep their texts
  and their traceback.

Hermetic: everything under ``tmp_path``, no socket; the real processes of this file get their own
environment, ``RLIMIT_AS`` and a timeout, and are ended by their own handle.
"""

from __future__ import annotations

import argparse
import ast
import errno
import inspect
import io
import json
import logging
import os
import re
import resource
import socket
import subprocess
import sys
import textwrap
import traceback
import types
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

import _runner_rig
import _unattended_rig
import test_halt_engine
from bughunter import cli, config, diagnostics
from bughunter.campaign import CampaignConfig, CampaignStore, new_campaign
from bughunter.campaign import store as store_mod
from bughunter.config import safe_target_name
from bughunter.diagnostics import describe, error_kind, error_site, in_function
from bughunter.llm.budget import TokenizerUnavailable
from bughunter.runner import RunnerConfigUnloadable as exported_unloadable
from bughunter.runner import channels, supervisor
from bughunter.runner import config as rc
from bughunter.runner import egress as egress_mod
from bughunter.runner.channels import WebhookNotifier
from bughunter.runner.config import RunnerConfigError, load_runner_config
from bughunter.runner.events import Event, generated_id
from bughunter.runner.notify import NOTIFY_LOGGER, LogNotifier, notification_payload
from bughunter.runner.plan import TargetState
from bughunter.runner.state import RunnerLock, RunnerState, save_runner_state
from bughunter.security import Halt
from bughunter.security import halt as halt_mod
from bughunter.security.halt import flag_label
from test_cost_tariff import TARIFF
from test_runner_email import Server
from test_runner_email import notifier as mailer

MARK = "zqkestrelqz"                                   # a target, host, path, key, alias…
DIGITS = "7391582640"
TARGET = f"{MARK}.example"
TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src" / "bughunter"
SMOKE = TESTS / "fixtures" / "offline-card.yaml"
KILL_ENV, LLM_ENV = "BUGHUNTER_KILL_FILE", "BUGHUNTER_LLM_KILL_FILE"
UNLOADABLE = "the runner config cannot be loaded"
NW = "; nothing written"


def no_canary(text: str, *more: str) -> None:
    low = text.lower()
    for word in (MARK, DIGITS, "traceback", 'file "', *(m.lower() for m in more)):
        assert word not in low, (word, text)


@dataclass(frozen=True)
class Outcome:
    code: int
    out: str
    err: str


def outcome(capsys: pytest.CaptureFixture[str], argv: list[str]) -> Outcome:
    """What the process would show: an escaping exception is its traceback and 1."""
    capsys.readouterr()
    trace = ""
    try:
        code = cli.main(argv)
    except Exception:
        code, trace = 1, traceback.format_exc()
    seen = capsys.readouterr()
    return Outcome(code, seen.out, seen.err + trace)


def raiser(exc: BaseException) -> Callable[..., Any]:
    def boom(*_a: object, **_k: object) -> Any:
        raise exc.with_traceback(None)

    return boom


HELPERS = {SRC / "memory" / "durable.py", SRC / "security" / "capstore.py"}


def kind_of(exc: BaseException) -> str:
    """What an error text says of ``exc`` (the oracle of the tests)."""
    number = exc.errno if isinstance(exc, OSError) else None
    return type(exc).__name__ + (f", {errno.errorcode[number]}" if type(number) is int else "")


def site_of(exc: BaseException) -> str:
    """Where the code of bughunter was, from the traceback the caller kept."""
    inside = [f for f in traceback.extract_tb(exc.__traceback__)
              if Path(f.filename).is_relative_to(SRC) and Path(f.filename) not in HELPERS]
    return f"{Path(inside[-1].filename).name}:{inside[-1].lineno}"


def unexpected(exc: BaseException, tail: str = "") -> str:
    return f"error: unexpected error ({kind_of(exc)}, {site_of(exc)}){tail}\n"


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a fixed-errors test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    return path


def make_card(tmp: Path, name: str = f"{MARK}-card", **fields: str) -> Path:
    text = SMOKE.read_text(encoding="utf-8").replace("id: test-offline", f"id: {name}")
    text = text.replace("localhost:9", f"{MARK}-llm.example")
    if "tokenize_endpoint" in fields:  # the offline fixture is approx: make it a server card
        text = text.replace("tokenizer: approx", "tokenizer: server\ntokenize_endpoint: /tokenize")
    for key, value in fields.items():
        lines = [f"{key}: {value}" if line.startswith(f"{key}:") else line
                 for line in text.splitlines()]
        text = "\n".join(lines) + "\n"
    return write(tmp / f"{MARK}-cards" / f"{name}.yaml", text)


def make_config(tmp: Path, name: str = f"{MARK}-etc/{MARK}-runner.yaml", **over: Any) -> Path:
    target = {"target": TARGET, "alias": "t1", "model": str(make_card(tmp)),
              "requests_per_hour": 1200}
    target.update(over.pop("target", {}))
    doc: dict[str, Any] = {"version": 1, "runner_label": "test", "dispatch_reserve": 6,
                           "recon_reserve": 30,
                           "budget": {"tokens_per_24h": 100000, "llm_calls_per_24h": 100},
                           "targets": [target]}
    doc.update(over)
    return write(tmp / name, yaml.safe_dump(doc, sort_keys=True))


# === (1) the runner config (I113) =================================================================

# every key of the schema: its place in a complete, valid document
SKELETON: dict[str, Any] = {
    "version": "1", "runner_label": "r", "poll_interval_s": "10",
    "max_concurrent_campaigns": "1", "stop_grace_s": "5", "max_child_runtime_s": "60",
    "drain_grace_s": "60", "error_backoff_s": "[60]", "max_consecutive_errors": "5",
    "locked_backoff_s": "60", "dispatch_reserve": "6", "recon_reserve": "30",
    "budget": {"tokens_per_24h": "1000", "llm_calls_per_24h": "10", "cost_per_24h": '"5"',
               "cost_currency": "EUR"},
    "notify": {"channels": "[log, webhook, email]",
               "webhook": {"url_env": "HOOK", "token_env": "TOK", "timeout_s": "5",
                           "ca_file": "/ca.pem"},
               "email": {"host": "127.0.0.1", "port": "25", "security": "starttls",
                         "username_env": "U", "password_env": "P", "sender": "a@b.example",
                         "recipients": "[c@d.example]", "timeout_s": "5"}},
    "logs": {"events_max_bytes": "100000", "events_keep": "5", "requests_max_bytes": "100000",
             "requests_keep": "5"},
    "targets": {"target": "a.example", "alias": "t1", "model": "/card.yaml",
                "requests_per_hour": "1200"},
}


def places(node: dict[str, Any], prefix: str = "") -> Iterator[str]:
    for key, value in node.items():
        yield prefix + key
        if isinstance(value, dict):
            yield from places(value, f"{prefix}{key}.")


PLACES = list(places(SKELETON))


def render(node: dict[str, Any], spot: str | None, value: str, indent: int = 0) -> str:
    """The document, ``value`` (raw YAML) at ``spot``."""
    lines = []
    pad = " " * indent
    for key, sub in node.items():
        rest = spot[len(key) + 1:] if spot and spot.startswith(key + ".") else None
        if spot == key:
            lines.append(f"{pad}{key}: {value}")
        elif isinstance(sub, dict) and key == "targets":
            body = render(sub, rest, value, indent + 4)
            lines.append(f"{pad}{key}:\n{pad}  - " + body.lstrip(" ").rstrip("\n"))
        elif isinstance(sub, dict):
            lines.append(f"{pad}{key}:\n" + render(sub, rest, value, indent + 2).rstrip("\n"))
        else:
            lines.append(f"{pad}{key}: {sub}")
    return "\n".join(lines) + "\n"


# A raw YAML value no key accepts, whatever its type.
BAD_VALUES = {
    "int-tag": f"!!int {MARK}", "float-tag": f"!!float {MARK}", "bool-tag": f"!!bool {MARK}",
    "date": "7391-58-26", "timestamp-tag": f"!!timestamp {MARK}",
    "null-tag": f"!!null {MARK}",
    "huge-int": DIGITS * 500, "huge-hex": "0x" + "73915826" * 60,
    "huge-negative": "-0x" + "73915826" * 60, "base-60": ":".join(["59"] * 300),
    "huge-octal": "0" + "7" * 500, "huge-binary": "0b" + "1" * 2000,
    "unknown-tag": f"!{MARK} x", "python-tag": f"!!python/name:{MARK}",
    "binary": f"!!binary {MARK}=",
    "nested-map": f"{{{MARK}: {{{MARK}: 1}}}}", "unhashable-key": f"{{[{MARK}]: 1}}",
    "set": f"!!set {{{MARK}}}", "omap": f"!!omap [{MARK}]", "alias": f"*{MARK}",
    "unclosed": f"[{MARK}", "unprintable": f"\"{MARK}\x07\"", "bad-escape": f"\"\\q{MARK}\"",
    "deep": "[" * 400,
}


def test_the_skeleton_is_valid(tmp_path: Path) -> None:
    cfg = load_runner_config(write(tmp_path / "c.yaml", render(SKELETON, None, "")))
    assert cfg.budget.cost is not None and cfg.notify.email is not None
    known = {p.rsplit(".", 1)[-1] for p in PLACES}
    assert known | {"routing"} == rc._KNOWN_KEYS


@pytest.mark.parametrize("case", sorted(BAD_VALUES))
def test_a_bad_value_at_any_key_is_2_and_a_closed_text(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        case: str) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / f"{MARK}.yaml"
    for spot in PLACES:
        write(path, render(SKELETON, spot, BAD_VALUES[case]))
        seen = outcome(capsys, ["runner", "status", "--config", str(path)])
        assert seen.code == 2 and seen.out == "", (spot, seen)
        no_canary(seen.err, "73915826", "7391-58", "59:59", "7777", "1111111111")
        assert seen.err.endswith(NW + "\n") and seen.err.count("\n") == 1, (spot, seen.err)
        with pytest.raises(RunnerConfigError) as info:
            load_runner_config(path)
        assert info.value.__cause__ is None
    assert not (tmp_path / "state").exists()


UNCONVERTIBLE = ["int-tag", "float-tag", "bool-tag", "date", "timestamp-tag", "huge-int"]


@pytest.mark.parametrize("case", UNCONVERTIBLE)
def test_what_yaml_cannot_convert_is_the_fixed_subclass(tmp_path: Path, case: str) -> None:
    path = write(tmp_path / f"{MARK}.yaml", render(SKELETON, "poll_interval_s", BAD_VALUES[case]))
    with pytest.raises(rc.RunnerConfigUnloadable) as info:
        load_runner_config(path)
    assert str(info.value) == UNLOADABLE and info.value.args == (UNLOADABLE,)
    assert info.value.__cause__ is None and info.value.__suppress_context__
    assert MARK not in "".join(traceback.format_exception(info.value)).replace(str(path), "")


def test_the_subclass_is_a_usage_error_and_exported() -> None:
    assert issubclass(rc.RunnerConfigUnloadable, RunnerConfigError)
    assert exported_unloadable is rc.RunnerConfigUnloadable
    assert "RunnerConfigUnloadable" in rc.__all__
    assert not hasattr(rc, "_hint")


OTHER = [ValueError(MARK), OSError(errno.EIO, MARK, MARK), KeyError(MARK), RecursionError(MARK),
         MemoryError(MARK), UnicodeError(MARK), AssertionError(MARK), TypeError(MARK),
         StopIteration(MARK), yaml.YAMLError(MARK), OverflowError(MARK)]


@pytest.mark.parametrize("seam", ["read", "yaml", "validate"])
@pytest.mark.parametrize("exc", OTHER, ids=lambda e: type(e).__name__)
def test_any_exception_of_any_step_is_a_closed_text(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seam: str, exc: Exception) -> None:
    path = write(tmp_path / "c.yaml", render(SKELETON, None, ""))
    if seam == "read":
        monkeypatch.setattr(Path, "open", raiser(exc))
    elif seam == "yaml":
        monkeypatch.setattr(rc.yaml, "load", raiser(exc))
    else:
        monkeypatch.setattr(rc, "parse_runner_config", raiser(exc))
    with pytest.raises(RunnerConfigError) as info:
        load_runner_config(path)
    no_canary(str(info.value))
    assert info.value.__cause__ is None and info.value.__suppress_context__
    if seam == "validate":
        assert type(info.value) is rc.RunnerConfigUnloadable and str(info.value) == UNLOADABLE
    if seam == "read":
        expected = ("cannot read the runner config (OSError)" if isinstance(exc, OSError)
                    else UNLOADABLE)
        assert str(info.value) == expected


@pytest.mark.parametrize("seam", ["read", "yaml", "validate"])
@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(5)])
def test_an_interruption_of_the_load_passes_through(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seam: str, exc: BaseException) -> None:
    path = write(tmp_path / "c.yaml", render(SKELETON, None, ""))
    if seam == "read":
        monkeypatch.setattr(Path, "open", raiser(exc))
    elif seam == "yaml":
        monkeypatch.setattr(rc.yaml, "load", raiser(exc))
    else:
        monkeypatch.setattr(rc, "parse_runner_config", raiser(exc))
    with pytest.raises(type(exc)):
        load_runner_config(path)


SECRET_TEXT = ("a key names a secret: a secret never goes in the runner config (only the NAME of "
               "an environment variable, in a *_env key)")
#: content -> exact text
TEXTS: dict[str, tuple[bytes | str, str]] = {
    "too large": (b"#" + MARK.encode() * 7000,
                  "the runner config is larger than 65536 bytes"),
    "not utf-8": (MARK.encode() + b"\xe9", "the runner config is not UTF-8"),
    "unclosed": (f"a: [{MARK}", "the runner config is not valid YAML (ParserError)"),
    "tab": (f"a:\n\t{MARK}: 1", "the runner config is not valid YAML (ScannerError)"),
    "alias": (f"a: *{MARK}", "the runner config is not valid YAML (ComposerError)"),
    "deep": ("[" * 1000, "the runner config is not valid YAML (RecursionError)"),
    "tag": (f"a: !{MARK} 1", "the runner config: unsupported YAML construct"),
    "tag saying duplicate": (f"a: !<duplicate%20key%20{MARK}> 1",
                             "the runner config: unsupported YAML construct"),
    "unhashable": (f"[{MARK}]: 1", "the runner config: unsupported YAML construct"),
    "known duplicate": ("version: 1\nversion: 2", "the runner config: duplicate key 'version'"),
    "unknown duplicate": (f"{MARK}: 1\n{MARK}: 2", "the runner config: duplicate key"),
    "number duplicate": (f"{DIGITS}: 1\n{DIGITS}: 2", "the runner config: duplicate key"),
    "nested duplicate": (f"budget: {{{MARK}: 1, {MARK}: 2}}", "the runner config: duplicate key"),
    "unknown head": (f"version: 1\n{MARK}: 1", "runner config: unknown key"),
    "unknown number": (f"version: 1\n{DIGITS}: 1", "runner config: unknown key"),
    "unknown null": ("version: 1\n~: 1", "runner config: unknown key"),
    "unknown date": ("version: 1\n2024-01-01: 1", "runner config: unknown key"),
    "unknown budget": (f"version: 1\nbudget: {{{MARK}: 1}}", "budget: unknown key"),
    "unknown logs": (f"version: 1\nlogs: {{{MARK}: 1}}", "logs: unknown key"),
    "unknown notify": (f"version: 1\nnotify: {{{MARK}: 1}}", "notify: unknown key"),
    "unknown webhook": (f"version: 1\nnotify: {{channels: [log, webhook], webhook: {{{MARK}: 1}}}}",
                        "notify.webhook: unknown key"),
    "unknown email": (f"version: 1\nnotify: {{channels: [log, email], email: {{{MARK}: 1}}}}",
                      "notify.email: unknown key"),
    "unknown target": (f"version: 1\ntargets:\n  - {{target: a, {MARK}: 1}}",
                       "targets[0]: unknown key"),
    "a known key elsewhere": ("version: 1\nbudget: {alias: 1}", "budget: unknown key"),
    "secret head": (f"{MARK}_token: 1", SECRET_TEXT),
    "secret nested": (f"a: [{{b: {{{MARK}_url: 1}}}}]", SECRET_TEXT),
    "secret list": (f"- {{password: {MARK}}}", SECRET_TEXT),
    "not a mapping": (MARK, "runner config must be a mapping"),
    "date key": (f"7391-58-26: {MARK}", UNLOADABLE),
    "int key": (f"!!int {MARK}: 1", UNLOADABLE),
    "huge key": (f"? {DIGITS * 500}\n: 1", UNLOADABLE),
}
COMMANDS: dict[str, list[str]] = {
    "run": ["run"], "run-once": ["run", "--once"], "status": ["status"],
    "status-json": ["status", "--json"], "review": ["review"], "stop": ["stop"],
    "release-budget": ["release", "--budget"], "release-target": ["release", "--target", TARGET],
    "requests": ["requests"], "requests-target": ["requests", "--target", TARGET],
    "egress": ["egress", "--no-resolve"]}


def argv_of(command: str, path: str) -> list[str]:
    if command == "unattended":
        return ["--model", path, "campaign", "resume", TARGET, "--unattended",
                "--runner-config", path]
    return ["runner", *COMMANDS[command], "--config", path]


EVERY = [*COMMANDS, "unattended"]


@pytest.mark.parametrize("command", EVERY)
def test_the_texts_of_the_config_are_closed_for_every_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str) -> None:
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    path = tmp_path / MARK / f"{MARK}.yaml"
    for what, (content, text) in TEXTS.items():
        write(path, content)
        seen = outcome(capsys, argv_of(command, str(path)))
        assert (seen.code, seen.out, seen.err) == (2, "", f"error: {text}{NW}\n"), what
        with pytest.raises(RunnerConfigError) as info:
            load_runner_config(path)
        assert str(info.value) == text, what
    for case in UNCONVERTIBLE:
        for spot in ("version", "runner_label", "budget.tokens_per_24h", "targets.target"):
            write(path, render(SKELETON, spot, BAD_VALUES[case]))
            seen = outcome(capsys, argv_of(command, str(path)))
            assert seen == Outcome(2, "", f"error: {UNLOADABLE}{NW}\n"), (case, spot)
    assert not state.exists()


@pytest.mark.parametrize("command", EVERY)
@pytest.mark.parametrize("how", ["missing", "directory", "not-a-directory", "nul", "long",
                                 "variable"])
def test_a_config_path_is_never_shown(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        how: str, command: str) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    path, text = {
        "missing": (f"{tmp_path}/{MARK}", "cannot read the runner config (FileNotFoundError)"),
        "variable": (f"{tmp_path}/{MARK}", "cannot read the runner config (FileNotFoundError)"),
        "directory": (f"{tmp_path}/{MARK}-d", "cannot read the runner config (IsADirectoryError)"),
        "not-a-directory": (f"{tmp_path}/{MARK}-f/x",
                            "cannot read the runner config (NotADirectoryError)"),
        "nul": (f"{tmp_path}/{MARK}\0x", UNLOADABLE),
        "long": (f"{tmp_path}/{MARK}{'x' * 300}", "cannot read the runner config (OSError)"),
    }[how]
    (tmp_path / f"{MARK}-d").mkdir()
    write(tmp_path / f"{MARK}-f", "")
    argv = argv_of(command, path)
    if how == "variable" and command != "stop":          # `stop` reads a config only on a flag
        monkeypatch.setenv("BUGHUNTER_RUNNER_CONFIG", path)
        del argv[-2:]
    seen = outcome(capsys, argv)
    assert seen == Outcome(2, "", f"error: {text}{NW}\n")
    assert not (tmp_path / "state").exists()


@pytest.mark.parametrize("command", ["serve", "doctor"])
def test_mcp_keeps_its_prefixed_text_for_the_subclass_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / f"{MARK}.yaml"
    argv = ["mcp", command, "a.example", "--runner-config", str(path)]
    for what, (content, text) in TEXTS.items():
        write(path, content)
        prefix = "--runner-config: " if text == UNLOADABLE else ""
        assert outcome(capsys, argv) == Outcome(2, "", f"error: {prefix}{text}\n"), what
    write(path, render(SKELETON, "version", BAD_VALUES["int-tag"]))
    assert outcome(capsys, argv) == Outcome(2, "", f"error: --runner-config: {UNLOADABLE}\n")


INT_PLACES = ["max_consecutive_errors", "dispatch_reserve", "recon_reserve",
              "budget.tokens_per_24h", "budget.llm_calls_per_24h", "logs.events_max_bytes",
              "targets.requests_per_hour"]
SECOND_PLACES = ["poll_interval_s", "stop_grace_s", "max_child_runtime_s", "drain_grace_s",
                 "locked_backoff_s", "error_backoff_s"]


def key_text(spot: str) -> str:
    return spot.replace("targets.", "targets[0].")


@pytest.mark.parametrize("spot", [*INT_PLACES, *SECOND_PLACES])
@pytest.mark.parametrize("value", ["0x" + "F" * 900, "1" + "0" * 400, str(10**18 + 1),
                                   ":".join(["9"] * 60), str(2**64)])
def test_an_integer_without_its_own_maximum_is_bounded(tmp_path: Path, spot: str, value: str
                                                       ) -> None:
    raw = f"[{value}]" if spot == "error_backoff_s" else value
    path = write(tmp_path / "c.yaml", render(SKELETON, spot, raw))
    with pytest.raises(RunnerConfigError) as info:
        load_runner_config(path)
    assert str(info.value) == f"{key_text(spot)} must be at most 1000000000000000000"


@pytest.mark.parametrize("spot", [*INT_PLACES, *SECOND_PLACES])
def test_the_bound_itself_is_accepted(tmp_path: Path, spot: str) -> None:
    reserve = spot in ("dispatch_reserve", "recon_reserve")       # must fit in requests_per_hour
    value = str(10**18)
    text = render(SKELETON, spot, f"[{value}]" if spot == "error_backoff_s" else value)
    if reserve:
        text = text.replace("requests_per_hour: 1200", f"requests_per_hour: {value}")
    cfg = load_runner_config(write(tmp_path / "c.yaml", text))
    assert "1000000000000000000" in str(cfg) or 1e18 in (
        cfg.poll_interval_s, cfg.stop_grace_s, cfg.max_child_runtime_s, cfg.drain_grace_s,
        cfg.locked_backoff_s, *cfg.error_backoff_s)


@pytest.mark.parametrize(("spot", "text"), [
    ("max_concurrent_campaigns", "max_concurrent_campaigns must be at most 4"),
    ("logs.events_keep", "logs.events_keep must be at most 100"),
    ("logs.requests_keep", "logs.requests_keep must be at most 100"),
    ("logs.requests_max_bytes", "logs.requests_max_bytes must be at most 1073741824"),
    ("notify.email.port", "notify.email.port must be an integer in 1..65535"),
    ("notify.email.timeout_s", "notify.email.timeout_s must be a number of seconds in 1..10"),
    ("notify.webhook.timeout_s", "notify.webhook.timeout_s must be a number of seconds in 1..10"),
    ("version", "version must be 1")])
def test_an_own_maximum_keeps_its_text_whatever_the_integer(tmp_path: Path, spot: str, text: str
                                                            ) -> None:
    for value in ("0x" + "F" * 900, "1" + "0" * 400):
        path = write(tmp_path / "c.yaml", render(SKELETON, spot, value))
        with pytest.raises(RunnerConfigError) as info:
            load_runner_config(path)
        assert str(info.value) == text


@pytest.mark.parametrize("spot", SECOND_PLACES)
@pytest.mark.parametrize("value", ["-0x" + "F" * 900, "0", ".inf", ".nan", "-.inf", "true", "x"])
def test_the_other_seconds_keep_their_text(tmp_path: Path, spot: str, value: str) -> None:
    raw = f"[{value}]" if spot == "error_backoff_s" else value
    path = write(tmp_path / "c.yaml", render(SKELETON, spot, raw))
    with pytest.raises(RunnerConfigError) as info:
        load_runner_config(path)
    assert str(info.value) == f"{spot} must be a number of seconds > 0"


@pytest.mark.parametrize("spot", INT_PLACES)
@pytest.mark.parametrize("value", ["-0x" + "F" * 900, "0", "1.5", "true", "x"])
def test_the_other_integers_keep_their_text(tmp_path: Path, spot: str, value: str) -> None:
    path = write(tmp_path / "c.yaml", render(SKELETON, spot, value))
    with pytest.raises(RunnerConfigError) as info:
        load_runner_config(path)
    assert str(info.value) == f"{key_text(spot)} must be an integer > 0"


# === (3) the channels =============================================================================

DOCUMENTED = ["BUGHUNTER_WEBHOOK_URL", "BUGHUNTER_WEBHOOK_TOKEN", "BUGHUNTER_SMTP_USER",
              "BUGHUNTER_SMTP_PASSWORD"]
VAR = MARK.upper()
WEBHOOK = {"channels": ["log", "webhook"]}


def webhook_config(tmp: Path, url: str, token: str | None = None, **more: Any) -> Path:
    hook: dict[str, Any] = {"url_env": url, **more}
    if token is not None:
        hook["token_env"] = token
    return make_config(tmp, notify={"channels": ["log", "webhook"], "webhook": hook})


def email_config(tmp: Path, user: str, password: str, host: str = "127.0.0.1") -> Path:
    return make_config(tmp, notify={"channels": ["log", "email"], "email": {
        "host": host, "port": 25, "security": "starttls", "username_env": user,
        "password_env": password, "sender": f"{MARK}@x.example",
        "recipients": [f"{MARK}@y.example"]}})


CHANNEL_COMMANDS = ["run", "release-budget", "release-target", "egress"]
GOOD_URL = f"https://hooks.{MARK}.example/x"


@pytest.mark.parametrize("command", CHANNEL_COMMANDS)
@pytest.mark.parametrize(("case", "environ", "key", "name", "tail"), [
    ("url unset", {}, "notify.webhook.url_env", "url", " is not set"),
    ("url empty", {"url": ""}, "notify.webhook.url_env", "url", " is not set"),
    ("url http", {"url": f"http://{MARK}.example/"}, "notify.webhook.url_env", "url",
     ": the webhook URL must use https (http only to a LITERAL loopback or Tailscale IP)"),
    ("url invalid", {"url": f"https://[{MARK}"}, "notify.webhook.url_env", "url",
     ": the webhook URL is not a valid URL"),
    ("url space", {"url": f"https://{MARK}.example/ x"}, "notify.webhook.url_env", "url",
     ": the webhook URL must not contain a control character or a space"),
    ("token unset", {"url": GOOD_URL}, "notify.webhook.token_env", "token", " is not set"),
    ("token bad", {"url": GOOD_URL, "token": f"{MARK} x"}, "notify.webhook.token_env", "token",
     " must be 1..4096 visible ASCII characters"),
    ("user unset", {}, "notify.email.username_env", "user", " is not set"),
    ("password unset", {"user": MARK}, "notify.email.password_env", "password", " is not set"),
    ("password bad", {"user": MARK, "password": f"{MARK}\x07"}, "notify.email.password_env",
     "password", " must be 1..1024 printable ASCII characters")])
def test_only_a_documented_variable_is_named(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str, case: str, environ: dict[str, str], key: str, name: str, tail: str) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    mail = name in ("user", "password")
    order = ["url", "token", "user", "password"]
    for documented in (True, False):
        names = {k: DOCUMENTED[i] if documented else f"{VAR}_{k.upper()}"
                 for i, k in enumerate(order)}
        for k, variable in names.items():
            monkeypatch.delenv(variable, raising=False)
            if k in environ:
                monkeypatch.setenv(variable, environ[k])
        path = (email_config(tmp_path, names["user"], names["password"]) if mail
                else webhook_config(tmp_path, names["url"], names["token"]))
        shown = f"${names[name]}" if documented else "the variable it names"
        seen = outcome(capsys, argv_of(command, str(path)))
        assert seen == Outcome(2, "", f"error: {key}: {shown}{tail}{NW}\n"), case


def test_the_documented_variables_are_exactly_four() -> None:
    assert sorted(channels._DOCUMENTED_VARIABLES) == sorted(DOCUMENTED)
    for name in DOCUMENTED:
        for close in (name + "S", name.lower(), name[:-1], "X" + name):
            assert channels._variable(close) == "the variable it names"
        assert channels._variable(name) == f"${name}"


@pytest.mark.parametrize("command", CHANNEL_COMMANDS)
@pytest.mark.parametrize(("ca", "text"), [
    ("absent", "cannot inspect it (FileNotFoundError)"),
    ("nul", "cannot inspect it (ValueError)"),
    ("dir", "must be a regular file (not a link)")])
def test_a_ca_file_path_is_never_shown(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str, ca: str, text: str) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv(DOCUMENTED[0], GOOD_URL)
    (tmp_path / f"{MARK}-dir").mkdir()
    path = webhook_config(tmp_path, DOCUMENTED[0], ca_file={
        "absent": f"{tmp_path}/{MARK}", "nul": f"/{MARK}\0x", "dir": f"{tmp_path}/{MARK}-dir",
    }[ca])
    sep = " " if ca == "dir" else ": "
    seen = outcome(capsys, argv_of(command, str(path)))
    assert seen == Outcome(2, "", f"error: notify.webhook.ca_file{sep}{text}{NW}\n")


def test_an_endpoint_inside_a_scope_names_the_alias_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
        ) -> None:
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    monkeypatch.setenv(DOCUMENTED[0], f"https://{TARGET}/{MARK}")
    write(state / f"bughunter_{TARGET}" / "scope.json",
          json.dumps({"assets": [TARGET], "exclusions": []}))
    path = webhook_config(tmp_path, DOCUMENTED[0])
    for command in ("run", "release-budget", "release-target"):
        assert outcome(capsys, argv_of(command, str(path))) == Outcome(
            2, "", f"error: webhook endpoint is inside the scope of target t1{NW}\n")


# === (4) the supervisor ===========================================================================

@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _runner_rig.Rig:
    rig = _runner_rig.make_rig(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_runner_deps", lambda cfg: rig.deps())
    _runner_rig.make_campaign(rig.state, TARGET)
    return rig


def runner_root(rig: _runner_rig.Rig) -> Path:
    return rig.state / ".runner"


@pytest.mark.parametrize("extra", [[], ["--once"]])
@pytest.mark.parametrize("variable", [False, True])
def test_a_kill_at_start_names_no_path(
        runner: _runner_rig.Rig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], variable: bool, extra: list[str]) -> None:
    flag = runner.tmp / MARK / MARK if variable else runner_root(runner) / "KILL"
    write(flag, "")
    if variable:
        monkeypatch.setenv(KILL_ENV, str(flag))
    seen = outcome(capsys, ["runner", "run", *extra, "--config", str(make_config(runner.tmp))])
    assert seen == Outcome(14, "", "runner: kill-switch engaged; nothing launched\n")


@pytest.mark.parametrize(("exc", "shown"), [
    (PermissionError(errno.EACCES, "Permission denied"), "PermissionError: Permission denied"),
    (OSError(errno.EIO, "Input/output error", f"/{MARK}"), "OSError: Input/output error"),
    (OSError(MARK), "OSError: "), (OSError(), "OSError: ")])
def test_the_lock_failure_shows_its_strerror_never_its_text(
        runner: _runner_rig.Rig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], exc: OSError, shown: str) -> None:
    monkeypatch.setattr(RunnerLock, "acquire", classmethod(raiser(exc)))
    seen = outcome(capsys, argv_of("run", str(make_config(runner.tmp))))
    lock = runner_root(runner) / "runner.lock"
    assert seen == Outcome(1, "", f"runner: cannot take {lock} ({shown})\n")


@pytest.mark.parametrize("exc", OTHER, ids=lambda e: type(e).__name__)
def test_an_unexpected_error_of_the_loop_is_its_kind_and_site(
        runner: _runner_rig.Rig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], exc: Exception) -> None:
    monkeypatch.setattr(supervisor, "plan_tick", raiser(exc))
    seen = outcome(capsys, argv_of("run-once", str(make_config(runner.tmp))))
    assert seen == Outcome(1, "", (
        f"runner: unexpected error ({kind_of(exc)}, {site_of(exc)})\n"))
    assert site_of(exc).startswith("supervisor.py:")


def test_another_runner_is_13_and_the_global_lock_path(
        runner: _runner_rig.Rig, capsys: pytest.CaptureFixture[str]) -> None:
    held = RunnerLock.acquire(runner.state)
    assert held is not None
    try:
        seen = outcome(capsys, argv_of("run", str(make_config(runner.tmp))))
    finally:
        held.release()
    assert seen.code == 13 and str(runner_root(runner) / "runner.lock") in seen.err
    no_canary(seen.err)


def test_a_launch_failure_names_no_target(
        runner: _runner_rig.Rig, capsys: pytest.CaptureFixture[str]) -> None:
    runner.spawner.fail.add(TARGET)
    camp = CampaignStore(runner.state / f"bughunter_{TARGET}")
    meta = camp.load_meta()
    assert meta is not None
    seen = outcome(capsys, argv_of("run-once", str(make_config(runner.tmp))))
    assert seen.code == 0 and "cannot launch a child (OSError)" in seen.err
    no_canary(seen.err)


# === (5) the flag labels ==========================================================================

@dataclass(frozen=True)
class Label:
    path: str
    llm: bool
    kill_var: str | None
    llm_var: str | None
    expected: str


LABELS = {
    "default kill": Label("/r/.runner/KILL", False, None, None, "/r/.runner/KILL"),
    "default llm": Label("/r/.runner/KILL_LLM", True, None, None, "/r/.runner/KILL_LLM"),
    "default wins over its variable": Label("/r/.runner/KILL", False, "/r/.runner/KILL", None,
                                            "/r/.runner/KILL"),
    "default llm wins over its variable": Label(
        "/r/.runner/KILL_LLM", True, None, "/r/.runner/KILL_LLM", "/r/.runner/KILL_LLM"),
    "kill variable": Label(f"/{MARK}/K", False, f"/{MARK}/K", None, f"${KILL_ENV}"),
    "llm variable": Label(f"/{MARK}/K", True, None, f"/{MARK}/K", f"${LLM_ENV}"),
    "both variables, kill": Label("/x", False, "/x", "/x", f"${KILL_ENV}"),
    "both variables, llm": Label("/x", True, "/x", "/x", f"${LLM_ENV}"),
    "the other variable, kill": Label("/x", False, "/y", "/x", f"${LLM_ENV}"),
    "the other variable, llm": Label("/x", True, "/x", "/y", f"${KILL_ENV}"),
    "variable on the other default, kill": Label(
        "/r/.runner/KILL_LLM", False, "/r/.runner/KILL_LLM", None, f"${KILL_ENV}"),
    "variable on the other default, llm": Label(
        "/r/.runner/KILL", True, None, "/r/.runner/KILL", f"${LLM_ENV}"),
    "variable not normalised": Label("/x/y", False, "/x//./y", None, f"${KILL_ENV}"),
    "target kill": Label(f"/r/{MARK}/KILL", False, None, None, "target flag"),
    "target llm": Label(f"/r/{MARK}/KILL_LLM", True, None, None, "target flag"),
    "target, variables elsewhere": Label(f"/r/{MARK}/KILL", False, "/y", "/z", "target flag"),
    "empty variables": Label(f"/r/{MARK}/KILL", False, "", "", "target flag"),
    "dot and empty variables": Label(".", False, "", "", "target flag"),
    "another name of .runner": Label("/r/.runner/HALT", False, None, None, "target flag"),
    "another root": Label("/s/.runner/KILL", False, None, None, "target flag"),
}


def set_vars(monkeypatch: pytest.MonkeyPatch, kill: str | None, llm: str | None) -> None:
    for name, value in ((KILL_ENV, kill), (LLM_ENV, llm)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


@pytest.mark.parametrize("case", sorted(LABELS))
def test_flag_label(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    label = LABELS[case]
    set_vars(monkeypatch, label.kill_var, label.llm_var)
    assert flag_label(Path(label.path), state_root=Path("/r"),
                      llm=label.llm) == label.expected


def test_flag_label_of_a_relative_root(monkeypatch: pytest.MonkeyPatch) -> None:
    set_vars(monkeypatch, None, None)
    for llm, name in ((False, "KILL"), (True, "KILL_LLM")):
        assert flag_label(Path("state/.runner") / name, state_root=Path("state"), llm=llm) == (
            f"state/.runner/{name}")


class _Hostile:
    """A path whose comparison or text fails."""

    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def __eq__(self, other: object) -> bool:
        raise self.exc

    __hash__ = None  # type: ignore[assignment]

    def __str__(self) -> str:
        raise self.exc

    __fspath__ = __str__


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("exc", OTHER, ids=lambda e: type(e).__name__)
def test_flag_label_never_raises(monkeypatch: pytest.MonkeyPatch, exc: Exception, llm: bool
                                 ) -> None:
    set_vars(monkeypatch, "/x", "/y")
    hostile: Any = _Hostile(exc)
    assert flag_label(hostile, state_root=Path("/r"), llm=llm) == "target flag"
    assert flag_label(Path("/x"), state_root=hostile, llm=llm) == "target flag"
    monkeypatch.setattr(halt_mod, "os", types.SimpleNamespace(
        environ=types.SimpleNamespace(get=raiser(exc))))
    assert flag_label(Path("/q"), state_root=Path("/r"), llm=llm) == "target flag"


def test_flag_label_lets_an_interruption_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(halt_mod, "os", types.SimpleNamespace(
        environ=types.SimpleNamespace(get=raiser(KeyboardInterrupt()))))
    with pytest.raises(KeyboardInterrupt):
        flag_label(Path("/q"), state_root=Path("/r"), llm=False)


def test_flag_label_never_touches_the_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    set_vars(monkeypatch, "/nope/x", "/nope/y")
    touched: list[str] = []
    with monkeypatch.context() as mp:              # recorded, not raised: it would be swallowed
        for name in ("stat", "lstat", "open", "readlink", "listdir", "scandir", "access"):
            mp.setattr(os, name, lambda *a, n=name, **k: touched.append(n))
        mp.setattr(os.path, "realpath", lambda *a, **k: touched.append("realpath"))
        for label in LABELS.values():
            flag_label(Path(label.path), state_root=Path("/r"), llm=label.llm)
    assert touched == []


@pytest.mark.parametrize(("kind", "name", "head"), [
    ("KILL_SWITCH", "KILL", "kill-switch engaged"), ("LLM_STOP", "KILL_LLM", "LLM_STOP")])
def test_the_halt_message_is_fixed_on_request_only(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: Any, name: str, head: str) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    own, other = (LLM_ENV, KILL_ENV) if kind == "LLM_STOP" else (KILL_ENV, LLM_ENV)
    monkeypatch.setenv(own, f"/{MARK}/x")
    monkeypatch.setenv(other, f"/{MARK}/y")
    for path, label in ((str(tmp_path / ".runner" / name), str(tmp_path / ".runner" / name)),
                        (f"/{MARK}/x", f"${own}"), (f"/{MARK}/y", f"${other}"),
                        (str(tmp_path / MARK / name), "target flag")):
        halt = Halt(kind, path)
        assert cli._halt_message(halt) == f"halted: {head} ({path})"
        assert cli._halt_message(halt, fixed=True) == f"halted: {head} ({label})"


def test_the_other_halts_are_unchanged() -> None:
    for kind in halt_mod.HALT_KINDS:
        if kind not in ("KILL_SWITCH", "LLM_STOP"):
            for detail in ("", "outside authorised hours"):
                halt = Halt(kind, detail)
                assert cli._halt_message(halt, fixed=True) == cli._halt_message(halt)


# === (6) kill | unkill ============================================================================

def flags(llm: bool) -> tuple[str, str, str, list[str]]:
    """noun, flag name, its own variable, argv tail."""
    return (("LLM stop", "KILL_LLM", LLM_ENV, ["--llm"]) if llm
            else ("kill-switch", "KILL", KILL_ENV, []))


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    set_vars(monkeypatch, None, None)
    monkeypatch.chdir(tmp_path)
    state = tmp_path / "state"
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(state))
    return state


WHERE = ["global", "variable", "target"]


def at(root: Path, monkeypatch: pytest.MonkeyPatch, llm: bool, where: str) -> tuple[Path, str,
                                                                                  list[str]]:
    """The flag the test breaks, its label, the argv tail."""
    _noun, name, own, tail = flags(llm)
    if where == "global":
        return root / ".runner" / name, str(root / ".runner" / name), tail
    if where == "variable":
        path = root.parent / f"{MARK}-ops" / f"{MARK}-FLAG"
        monkeypatch.setenv(own, str(path))
        return path, f"${own}", tail
    return (root / f"bughunter_{safe_target_name(TARGET)}" / name, "target flag",
            [*tail, "--target", TARGET])


KILL_ERRORS = [OSError(errno.EIO, MARK, MARK), OSError(MARK), OSError(), ValueError(MARK),
               RecursionError(MARK), RuntimeError("")]
# an OSError of the check (lstat) lets the write decide (hyp. 328)
STEPS = [(step, exc) for step in ("lstat", "mkdir", "write") for exc in KILL_ERRORS
         if step != "lstat" or not isinstance(exc, OSError)]


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize(("step", "exc"), STEPS,
                         ids=[f"{s}-{type(e).__name__}-{len(e.args)}" for s, e in STEPS])
def test_a_failed_kill_path_is_its_label_and_type(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        llm: bool, where: str, step: str, exc: Exception) -> None:
    noun = flags(llm)[0]
    path, label, tail = at(root, monkeypatch, llm, where)
    write(root / f"bughunter_{TARGET}" / "scope.json", "{}")
    if step == "lstat":
        real = os.lstat

        def lstat(p: Any, *a: Any, **k: Any) -> Any:
            if str(p) == str(path):
                raise exc
            return real(p, *a, **k)

        monkeypatch.setattr(os, "lstat", lstat)
    elif step == "mkdir":
        real_mkdir = Path.mkdir

        def mkdir(self: Path, *a: Any, **k: Any) -> None:
            if self == path.parent:
                raise exc
            real_mkdir(self, *a, **k)

        monkeypatch.setattr(Path, "mkdir", mkdir)
    else:
        real_write = cli.atomic_write_text

        def atomic(p: Path, text: str) -> None:
            if p == path:
                raise exc
            real_write(p, text)

        monkeypatch.setattr(cli, "atomic_write_text", atomic)
    seen = outcome(capsys, ["runner", "kill", "--reason", MARK, *tail])
    assert seen.code == 1
    assert seen.err == f"error: cannot engage the {noun} at {label} ({kind_of(exc)})\n"
    if where == "variable":                                       # the other path is engaged
        assert (root / ".runner" / flags(llm)[1]).exists()


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("exc", [OSError(errno.EIO, MARK, MARK), ValueError(MARK), OSError()],
                         ids=repr)
def test_a_flag_found_after_an_exception(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        llm: bool, where: str, exc: Exception) -> None:
    noun = flags(llm)[0]
    path, label, tail = at(root, monkeypatch, llm, where)
    write(root / f"bughunter_{TARGET}" / "scope.json", "{}")
    real = cli.atomic_write_text

    def atomic(p: Path, text: str) -> None:
        real(p, text)
        if p == path:
            raise exc

    monkeypatch.setattr(cli, "atomic_write_text", atomic)
    seen = outcome(capsys, ["runner", "kill", *tail])
    assert (seen.code, seen.err) == (1, (
        f"error: {noun} flag engaged at {label}, but the directory fsync failed "
        f"({kind_of(exc)}): it may not survive a power loss\n"))


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("kind", ["dir", "fifo"])
def test_a_tmp_that_is_not_regular_is_a_fixed_text(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        llm: bool, where: str, kind: str) -> None:
    noun = flags(llm)[0]
    path, label, tail = at(root, monkeypatch, llm, where)
    write(root / f"bughunter_{TARGET}" / "scope.json", "{}")
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    (os.mkdir if kind == "dir" else os.mkfifo)(tmp)
    seen = outcome(capsys, ["runner", "kill", *tail])
    assert (seen.code, seen.err) == (1, (
        f"error: cannot engage the {noun} at {label}: its temporary file exists and is not a "
        "regular file\n"))


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("verb", ["kill", "unkill"])
def test_an_alias_is_its_variable(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        llm: bool, verb: str) -> None:
    noun, name, own, tail = flags(llm)
    _noun, other, _var, _tail = flags(not llm)
    monkeypatch.setenv(own, str(root / MARK / other))
    write(root / ".runner" / name, "")
    seen = outcome(capsys, ["runner", verb, *tail])
    if verb == "kill":
        assert seen.code == 1 and seen.err == (
            f"error: cannot engage the {noun} at ${own}: {cli._FLAG_ALIAS}\n")
        assert seen.out == f"{noun} already engaged: {root / '.runner' / name}\n"
    else:
        assert seen == Outcome(2, "", (
            f"error: cannot lift the {noun} at ${own}: {cli._FLAG_ALIAS}; nothing was lifted: fix "
            "the variable, or remove the flag by hand\n"))


@pytest.mark.parametrize("llm", [False, True])
def test_the_scope_warning_names_no_target(
        root: Path, capsys: pytest.CaptureFixture[str], llm: bool) -> None:
    noun, name, _own, tail = flags(llm)
    seen = outcome(capsys, ["runner", "kill", "--target", TARGET, *tail])
    assert seen.code == 0 and seen.err == (
        "warning: no scope.json for the given target: is it the right target name? engaging its "
        f"{noun} anyway\n")
    flag = root / f"bughunter_{TARGET}" / name
    assert seen.out.startswith(f"{noun} engaged: {flag}\n")   # stdout unchanged


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("exc", [OSError(errno.EIO, MARK, MARK), OSError(MARK)], ids=repr)
@pytest.mark.parametrize("step", ["lstat", "unlink"])
def test_a_failed_lift_is_its_label_and_type(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        llm: bool, where: str, step: str, exc: OSError) -> None:
    noun = flags(llm)[0]
    path, label, tail = at(root, monkeypatch, llm, where)
    write(path, "")
    real = getattr(os, step)

    def failing(p: Any, *a: Any, **k: Any) -> Any:
        if str(p) == str(path):
            raise exc
        return real(p, *a, **k)

    monkeypatch.setattr(os, step, failing)
    seen = outcome(capsys, ["runner", "unkill", *tail])
    what = "inspect" if step == "lstat" else "lift"
    assert (seen.code, seen.err) == (1, (
        f"error: cannot {what} the {noun} at {label} ({kind_of(exc)}); remove it by "
        "hand\n"))


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", ["variable", "target"])
def test_a_non_empty_flag_directory_names_no_path(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        llm: bool, where: str) -> None:
    noun = flags(llm)[0]
    path, label, tail = at(root, monkeypatch, llm, where)
    write(path / MARK, "")
    seen = outcome(capsys, ["runner", "unkill", *tail])
    assert (seen.code, seen.err) == (1, (
        f"error: cannot lift the {noun} at {label} (OSError, ENOTEMPTY); remove it by hand\n"))


@pytest.mark.parametrize("llm", [False, True])
def test_a_label_that_cannot_be_computed_prevents_no_path(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], llm: bool
        ) -> None:
    """The first path fails and its label cannot be computed: the variable's is still engaged."""
    _noun, name, own, tail = flags(llm)
    extra = root.parent / "ops" / "FLAG"
    monkeypatch.setenv(own, str(extra))
    write(root / ".runner", "not a directory")
    real = Path.__eq__
    armed = [False]

    def eq(self: Path, other: object) -> bool:
        if armed[0] and self.name == name:
            raise RecursionError(MARK)
        return real(self, other)

    real_label = halt_mod.flag_label

    def label(path: Path, **k: Any) -> str:
        armed[0] = True
        try:
            return real_label(path, **k)
        finally:
            armed[0] = False

    monkeypatch.setattr(Path, "__eq__", eq)
    monkeypatch.setattr(cli, "flag_label", label)
    seen = outcome(capsys, ["runner", "kill", *tail])
    assert seen.code == 1 and extra.exists()
    no_canary(seen.err)


def test_an_unusable_stdout_of_unkill_is_the_fixed_text(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    class Full(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(errno.ENOSPC, MARK)

    write(root / ".runner" / "KILL", "")
    monkeypatch.setattr(sys, "stdout", Full())
    seen = outcome(capsys, ["runner", "unkill"])
    assert seen.code == 1 and seen.err.startswith("error: unexpected error (OSError, ")
    no_canary(seen.err)


# === (6) stop, release, requests, egress ==========================================================

@pytest.mark.parametrize("exc", [OSError(errno.EIO, MARK, MARK), OSError(MARK)], ids=repr)
def test_a_stop_that_cannot_be_written(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        exc: OSError) -> None:
    monkeypatch.setattr(cli, "write_stop", raiser(exc))
    assert outcome(capsys, ["runner", "stop"]) == Outcome(
        1, "", f"error: cannot request the stop ({kind_of(exc)})\n")


def test_release_of_an_unknown_target(
        root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = make_config(root.parent, target={"target": "other.example"})
    for command in ("release-target", "requests-target"):
        assert outcome(capsys, argv_of(command, str(path))) == Outcome(
            2, "", "error: the given target is not a target of the runner config\n")


@pytest.mark.parametrize("content", [b"{", b"[]", b'{"v":"' + MARK.encode() + b'"}'])
def test_release_with_an_unreadable_runner_state(
        root: Path, capsys: pytest.CaptureFixture[str], content: bytes) -> None:
    path = write(root / ".runner" / "runner.json", content)
    assert outcome(capsys, argv_of("release-target", str(make_config(root.parent)))) == Outcome(
        1, "", f"error: unreadable {path}; the runner rebuilds it at its next tick, then retry\n")


@pytest.mark.parametrize("step", ["lstat", "unlink"])
@pytest.mark.parametrize("exc", [OSError(errno.EIO, MARK, MARK), OSError(MARK)], ids=repr)
def test_release_of_a_halt_that_cannot_be_removed(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        step: str, exc: OSError) -> None:
    halt = write(root / ".runner" / "HALT", "{}")
    real = getattr(os, step)

    def failing(p: Any, *a: Any, **k: Any) -> Any:
        if str(p) == str(halt):
            raise exc
        return real(p, *a, **k)

    monkeypatch.setattr(os, step, failing)
    text = (f"cannot inspect {halt} ({kind_of(exc)}); remove it by hand" if step == "lstat"
            else f"cannot release the budget halt {halt} ({kind_of(exc)})")
    assert outcome(capsys, argv_of("release-budget", str(make_config(root.parent)))) == Outcome(
        1, "", f"error: {text}\n")


@pytest.mark.parametrize("command", ["requests", "requests-target"])
def test_an_unreadable_request_journal_names_the_alias_only(
        root: Path, capsys: pytest.CaptureFixture[str], command: str) -> None:
    write(root / ".runner" / "requests" / f"{safe_target_name(TARGET)}.jsonl",
          f"{MARK}\n{{}}\n".encode())
    seen = outcome(capsys, argv_of(command, str(make_config(root.parent))))
    assert seen.code == 1 and seen.out == ""
    assert seen.err in {f"error: t1: unreadable request journal ({name})\n"
                        for name in ("ValueError", "JSONDecodeError", "CorruptLedger")}


def test_requests_last_is_a_fixed_text(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = [*argv_of("requests", str(make_config(root.parent))), "--last", DIGITS]
    assert outcome(capsys, argv) == Outcome(2, "", "error: --last must be in 1..1000\n")


@pytest.mark.parametrize(("field", "role"), [("endpoint", "llm endpoint #1"),
                                             ("tokenize_endpoint", "tokenizer endpoint #1")])
@pytest.mark.parametrize("url", [f"http://[{MARK}/v1", f"http://[{MARK}]/v1",
                                 f"http://x]{MARK}/v1", f"http://\u2100{MARK}.example/v1"])
def test_egress_of_a_card_without_a_valid_url(
        root: Path, capsys: pytest.CaptureFixture[str], field: str, role: str, url: str) -> None:
    card = make_card(root.parent, "bad", **{field: f'"{url}"'})
    path = make_config(root.parent, target={"model": str(card)})
    assert outcome(capsys, argv_of("egress", str(path))) == Outcome(
        2, "", f"error: {role}: not a valid URL\n")


@pytest.mark.parametrize(("content", "kind"), [
    (None, "FileNotFoundError"), (f"a: !{MARK} 1", "ConstructorError"), (MARK, "ModelCardError"),
    (f"a: !!int {MARK}", "ValueError"), (b"\xe9", "UnicodeDecodeError")])
def test_egress_of_an_unusable_card_is_the_alias_and_a_type(
        root: Path, capsys: pytest.CaptureFixture[str], content: str | bytes | None, kind: str
        ) -> None:
    card = root.parent / f"{MARK}-bad.yaml"
    if content is not None:
        write(card, content)
    path = make_config(root.parent, target={"model": str(card)})
    assert outcome(capsys, argv_of("egress", str(path))) == Outcome(
        2, "", f"error: target t1: cannot load its model card(s) ({kind})\n")


def test_egress_of_a_scope_names_the_alias_only(
        root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(root / f"bughunter_{TARGET}" / "scope.json",
          json.dumps({"assets": [TARGET, "169.254.0.0/16"], "exclusions": []}))
    seen = outcome(capsys, argv_of("egress", str(make_config(root.parent))))
    assert seen.code == 2 and seen.err.startswith("error: scope of t1: an asset overlaps")
    no_canary(seen.err)


# === stdout is what the operator asked for ========================================================

def test_the_lists_still_name_the_target_on_stdout(
        root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(root / ".runner" / "KILL", "")
    write(root / f"bughunter_{TARGET}" / "KILL", "")
    camp = _runner_rig.make_campaign(root, TARGET, pending=True)
    pending = camp.store.pending_checkpoint(camp.meta_id())
    assert pending is not None
    ck = pending.id
    state = RunnerState()
    state.targets = {TARGET: TargetState(suspended="errors", consecutive_errors=5)}
    save_runner_state(root, state)
    path = str(make_config(root.parent))
    status = outcome(capsys, argv_of("status", path))
    assert (status.code, status.err) == (0, "")
    assert status.out == (
        "runner test: no heartbeat (never ran here)\n"
        f"  kill-switch: {root / '.runner' / 'KILL'}\n"
        "  budget: not halted\n"
        "  meter (24 h): tokens 0/100000 calls 0/100 (estimated 0)\n"
        f"  t1 ({TARGET}): state=running headroom=1200/1200 pending={ck} suspended=errors "
        "target kill-switch engaged\n")
    full = json.loads(outcome(capsys, argv_of("status-json", path)).out)
    assert full["targets"][0]["target"] == TARGET
    assert full["targets"][0]["kill"] == str(root / f"bughunter_{TARGET}" / "KILL")
    review = outcome(capsys, argv_of("review", path))
    assert (review.code, review.err) == (0, "")
    assert f"  t1 ({TARGET}) campaign cp_" in review.out
    assert f"      bughunter campaign review {TARGET}\n" in review.out
    assert f"      bughunter runner release --config <runner.yaml> --target {TARGET}" in review.out
    requests = outcome(capsys, argv_of("requests", path))
    assert requests == Outcome(0, f"t1 ({TARGET}): 0 record(s)\n", "")
    released = outcome(capsys, argv_of("release-target", path))
    assert released.code == 0 and released.out == (
        f"{TARGET}: suspension (errors) released; the runner considers it again at its next "
        "tick\n")
    no_canary(released.err)                              # the notification carries the alias only
    again = outcome(capsys, argv_of("release-target", path))
    assert again == Outcome(0, f"{TARGET}: not suspended\n", "")


def test_an_unreadable_runner_state_on_stdout_is_fixed(
        root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(root / ".runner" / "runner.json", f'{{"v": "{MARK}"}}')
    seen = outcome(capsys, argv_of("status", str(make_config(root.parent))))
    assert seen.code == 0 and "runner.json unreadable (runner.json: unexpected content)" in seen.out


def test_kill_and_unkill_still_show_their_paths_on_stdout(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for llm in (False, True):
        for where in WHERE:
            path, _label, tail = at(root, monkeypatch, llm, where)
            noun = flags(llm)[0]
            assert f"{noun} engaged: {path}\n" in outcome(capsys, ["runner", "kill", *tail]).out
            assert f"{noun} already engaged: {path}\n" in outcome(
                capsys, ["runner", "kill", *tail]).out
            lifted = outcome(capsys, ["runner", "unkill", *tail])
            assert lifted.code == 0 and lifted.err == ""
            assert f"{noun} lifted: {path}\n" in lifted.out
            assert f"{noun} not engaged: {path}\n" in outcome(
                capsys, ["runner", "unkill", *tail]).out
            monkeypatch.delenv(flags(llm)[2], raising=False)


# === (6) campaign resume --unattended =============================================================

@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _unattended_rig.URig:
    """The unattended rig, its target and its card carrying the canary."""
    monkeypatch.setattr(_unattended_rig, "HOST", TARGET)
    made = _unattended_rig.make_rig(tmp_path, monkeypatch)
    # BH80 (PLAN §BH80.10): align the scripted model to the lead host. The shared Brain otherwise
    # writes ``shop.example`` while the lead is ``TARGET`` (a latent fixture bug: a host never in
    # scope) — under BH80 that deviation is object_mismatch (R2), which the probe reports to stderr.
    monkeypatch.setattr(test_halt_engine, "TEMPLATE", f"https://{TARGET}/c/{{id}}")
    monkeypatch.setattr(_unattended_rig, "CARD", str(make_card(tmp_path)))
    return made


def resume(rig: _unattended_rig.URig, cfg: Path, *extra: str, cards: list[str] | None = None
           ) -> list[str]:
    flags_ = ["--model", str(make_card(rig.tmp))] if cards is None else cards
    return [*flags_, "campaign", "resume", TARGET, "--unattended", "--runner-config", str(cfg),
            *extra]


def edit_campaign(rig: _unattended_rig.URig, **over: Any) -> None:
    path = rig.tdir / "campaign.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(over)
    write(path, json.dumps(data))


def cap_of(rig: _unattended_rig.URig) -> Path:
    return make_config(rig.tmp, budget={"tokens_per_24h": 10**6, "llm_calls_per_24h": 100,
                                        "cost_per_24h": "5", "cost_currency": "ZQK"})


CARDS_TEXT = ("error: the model card(s) or the routing file given are missing or cannot be used"
              f"{NW}\n")
SCOPE_TEXT = ("error: the target has no usable scope.json (a campaign needs an explicit one)"
              f"{NW}\n")
STORE_TEXT = f"error: the target has no campaign (a human starts one){NW}\n"
LOAD_TEXT = ("error: the target's campaign.json is unreadable, or its campaign was abandoned"
             f"{NW}\n")


def routing_file(rig: _unattended_rig.URig, **phases: str) -> Path:
    return write(rig.tmp / f"{MARK}-routing.yaml", yaml.safe_dump(
        {"kind": "routing", "version": 1, "default": str(make_card(rig.tmp)),
         **({"phases": phases} if phases else {})}))


Scenario = Callable[[_unattended_rig.URig, pytest.MonkeyPatch], list[str]]
SCENARIOS: dict[str, tuple[int, str, Scenario]] = {}


def scenario(name: str, code: int, err: str) -> Callable[[Scenario], Scenario]:
    def register(fn: Scenario) -> Scenario:
        SCENARIOS[name] = (code, err, fn)
        return fn

    return register


HUMAN = ("error: --unattended never extends nor reroutes a campaign (human decisions: `campaign "
         f"resume <target>` without --unattended){NW}\n")


@scenario("extend", 2, HUMAN)
def _extend(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), "--extend", "3")


@scenario("reroute", 2, HUMAN)
def _reroute(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), "--reroute")


@scenario("config flag", 2, "error: --unattended takes no campaign config flag (the config is "
          f"frozen): --families, --gates{NW}\n")
def _flag(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), "--gates", MARK, "--families", MARK)


@scenario("bad config flag", 2, "error: --unattended takes no campaign config flag (the config is "
          f"frozen){NW}\n")
def _bad_flag(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    mp.setattr(cli, "_split_csv", raiser(ValueError(MARK)))
    return resume(rig, make_config(rig.tmp), "--families", MARK)


@scenario("unknown target", 2,
          f"error: the given target is not a target of the runner config{NW}\n")
def _unknown(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp, target={"target": "other.example"}))


@scenario("no card", 2, CARDS_TEXT)
def _no_card(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), cards=[])


@scenario("card absent", 2, CARDS_TEXT)
def _card_absent(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), cards=["--model", f"{rig.tmp}/{MARK}"])


@scenario("card with a bad value", 2, CARDS_TEXT)
def _card_value(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    card = make_card(rig.tmp, "bad", context_window=f"!!int {MARK}")
    return resume(rig, make_config(rig.tmp), cards=["--model", str(card)])


@scenario("card with a bad tariff", 2, CARDS_TEXT)
def _card_tariff(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    card = make_card(rig.tmp, "bad")
    write(card, card.read_text(encoding="utf-8") + f"tariff: {{{MARK}: 1}}\n")
    return resume(rig, make_config(rig.tmp), cards=["--model", str(card)])


@scenario("empty routing", 2, CARDS_TEXT)
def _empty_routing(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), cards=["--routing", ""])


@scenario("routing absent", 2, CARDS_TEXT)
def _routing_absent(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), cards=["--routing", f"{rig.tmp}/{MARK}"])


@scenario("routing invalid", 2, CARDS_TEXT)
def _routing_bad(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    path = write(rig.tmp / f"{MARK}-r.yaml", f"kind: routing\nversion: !!int {MARK}\n")
    return resume(rig, make_config(rig.tmp), cards=["--routing", str(path)])


@scenario("phase card absent", 2, CARDS_TEXT)
def _phase_card(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp), cards=["--model-hunt", f"{rig.tmp}/{MARK}"])


@scenario("same id, other content", 2, CARDS_TEXT)
def _conflict(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    a, b = make_card(rig.tmp, "a"), make_card(rig.tmp, "b", id=f"{MARK}", top_p="0.5")
    write(a, a.read_text(encoding="utf-8").replace("id: a", f"id: {MARK}"))
    return resume(rig, make_config(rig.tmp), cards=["--model", str(a), "--model-hunt", str(b)])


@scenario("no tariff", 2, "error: budget.cost_per_24h is set: the model card(s) of surface, hunt, "
          "validate need a `tariff` in budget.cost_currency (a free model declares an "
          f"explicit \"0\"){NW}\n")
def _no_tariff(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, cap_of(rig))


@scenario("no tariff for one phase", 2, "error: budget.cost_per_24h is set: the model card(s) of "
          "validate need a `tariff` in budget.cost_currency (a free model declares an "
          f"explicit \"0\"){NW}\n")
def _one_tariff(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    good, bad = make_card(rig.tmp, "good"), make_card(rig.tmp, f"{MARK}-bad")
    write(good, good.read_text(encoding="utf-8") + TARIFF.replace("EUR", "ZQK"))
    return resume(rig, cap_of(rig), cards=["--model", str(good), "--model-validate", str(bad)])


@scenario("a tariff in another currency", 2, "error: budget.cost_per_24h is set: the model "
          "card(s) of surface, hunt, validate need a `tariff` in budget.cost_currency (a free "
          f"model declares an explicit \"0\"){NW}\n")
def _other_currency(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    card = make_card(rig.tmp, f"{MARK}-eur")
    write(card, card.read_text(encoding="utf-8") + TARIFF)
    return resume(rig, cap_of(rig), cards=["--model", str(card)])


@scenario("no scope", 2, SCOPE_TEXT)
def _no_scope(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    (rig.tdir / "scope.json").unlink()
    return resume(rig, make_config(rig.tmp))


for _name, _scope in {
        "not json": f"{{{MARK}", "a list": f'["{MARK}"]',
        "bad asset": json.dumps({"assets": [f"{MARK} {MARK}"], "exclusions": []}),
        "bad window": json.dumps({"assets": [TARGET], "exclusions": [],
                                  "time_windows": [{"start": MARK}]})}.items():
    @scenario(f"scope {_name}", 2, SCOPE_TEXT)
    def _bad_scope(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch, text: str = _scope
                   ) -> list[str]:
        write(rig.tdir / "scope.json", text)
        return resume(rig, make_config(rig.tmp))


@scenario("no campaign", 2, STORE_TEXT)
def _no_campaign(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    return resume(rig, make_config(rig.tmp))


for _name, _meta in {
        "not json": f"{{{MARK}", "a list": f'["{MARK}"]', "no key": f'{{"{MARK}": 1}}',
        "bad state": json.dumps({"state": MARK, "id": MARK}),
        "bad config": json.dumps({"state": "paused", "id": MARK, "target": TARGET,
                                  "created_ts": MARK, "config": {MARK: 1}}),
        "bad type": json.dumps({"state": "paused", "id": MARK, "last_exit": MARK}),
}.items():
    @scenario(f"campaign.json {_name}", 2, LOAD_TEXT)
    def _bad_meta(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch, text: str = _meta
                  ) -> list[str]:
        write(rig.tdir / "campaign.json", text)
        return resume(rig, make_config(rig.tmp))


@scenario("campaign abandoned", 2, LOAD_TEXT)
def _abandoned(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    edit_campaign(rig, state="abandoned")
    return resume(rig, make_config(rig.tmp))


@scenario("campaign locked", 13, "error: another campaign command holds the target's campaign "
          "lock (exit 13); nothing was written\n")
def _locked(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    mp.setattr(CampaignStore, "lock", raiser(store_mod.CampaignLocked(f"{MARK}")))
    return resume(rig, make_config(rig.tmp))


@scenario("no flock", 2, "error: campaign mode unavailable (RuntimeError)\n")
def _no_flock(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    mp.setattr(CampaignStore, "lock", raiser(RuntimeError(MARK)))
    return resume(rig, make_config(rig.tmp))


@scenario("missing gate", 2, "error: campaign <id> lacks the gate(s) after_recon: an unattended "
          "resume needs every human gate (after_recon,before_hunt,before_report); resume it by "
          f"hand (`campaign resume <target>`){NW}\n")
def _gate(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    assert rig.run(*_unattended_rig.RUN_FLAGS, "--gates", "before_hunt,before_report") == 10
    return resume(rig, make_config(rig.tmp))


@scenario("planted campaign id", 2, "error: campaign <unknown> lacks the gate(s) after_recon: an "
          "unattended resume needs every human gate (after_recon,before_hunt,before_report); "
          f"resume it by hand (`campaign resume <target>`){NW}\n")
def _planted_id(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    argv = _gate(rig, mp)
    edit_campaign(rig, id=f"cp_{MARK}")
    return argv


@scenario("frozen routing", 2, "error: campaign <id> runs a FROZEN model routing; the card(s) "
          "given differ for surface, hunt, validate: resume it by hand (`campaign resume "
          f"<target>`){NW}\n")
def _frozen(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    other = make_card(rig.tmp, f"{MARK}-other")
    return resume(rig, make_config(rig.tmp), cards=["--model", str(other)])


@scenario("frozen routing, one phase", 2, "error: campaign <id> runs a FROZEN model routing; the "
          "card(s) given differ for hunt: resume it by hand (`campaign resume <target>`)"
          f"{NW}\n")
def _frozen_one(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    other = make_card(rig.tmp, f"{MARK}-other")
    return resume(rig, make_config(rig.tmp), cards=["--model", str(make_card(rig.tmp)),
                                                    "--model-hunt", str(other)])


for _exc in (ValueError(MARK), OSError(errno.EIO, MARK, MARK), OSError(MARK),
             TokenizerUnavailable(MARK)):
    @scenario(f"runtime {kind_of(_exc)}", 2,
              f"error: cannot build the model runtime ({kind_of(_exc)})\n")
    def _runtime(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch, exc: Exception = _exc
                 ) -> list[str]:
        rig.ready_to_hunt()
        mp.setattr(cli, "make_counter", raiser(exc))
        return resume(rig, make_config(rig.tmp))


@scenario("journal", 18, "halted: JOURNAL_UNAVAILABLE (request journal unwritable "
          "(FileExistsError)) — the request journal cannot be written; nothing written under the "
          "target's directory\n")
def _journal(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    write(rig.state / ".runner" / "requests", "not a directory")
    return resume(rig, make_config(rig.tmp))


@scenario("a kill while the journal opens", 14, "halted: kill-switch engaged (target flag) — the "
          "request journal cannot be written; nothing written under the target's directory\n")
def _journal_kill(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    mp.setattr(cli.RequestJournal, "open", raiser(Halt("KILL_SWITCH", f"/{MARK}/KILL")))
    return resume(rig, make_config(rig.tmp))


PREFLIGHT = " — unattended pre-flight; nothing written\n"
for _llm in (False, True):
    for _where in WHERE:
        _head = "LLM_STOP" if _llm else "kill-switch engaged"
        _shown = {"global": "<state>/.runner/" + ("KILL_LLM" if _llm else "KILL"),
                  "variable": "$" + (LLM_ENV if _llm else KILL_ENV),
                  "target": "target flag"}[_where]

        @scenario(f"pre-flight {_head} {_where}", 19 if _llm else 14,
                  f"halted: {_head} ({_shown}){PREFLIGHT}")
        def _preflight(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch, llm: bool = _llm,
                       where: str = _where) -> list[str]:
            rig.ready_to_hunt()
            path, _label, _tail = at(rig.state, mp, llm, where)
            write(path, MARK)
            return resume(rig, make_config(rig.tmp))


@scenario("pre-flight window", 17, f"halted: OUTSIDE_WINDOW (outside authorised hours){PREFLIGHT}")
def _window(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    rig.scope([_unattended_rig.CLOSED_WINDOW])
    return resume(rig, make_config(rig.tmp))


@scenario("pre-flight budget", 16,
          f"halted: TOKEN_BUDGET (global token budget reached){PREFLIGHT}")
def _budget(rig: _unattended_rig.URig, mp: pytest.MonkeyPatch) -> list[str]:
    rig.ready_to_hunt()
    return resume(rig, make_config(rig.tmp, budget={"tokens_per_24h": 1}))


def shown(rig: _unattended_rig.URig, text: str) -> str:
    """The expected text: ``<state>`` is the root, ``<id>`` the campaign's generated id."""
    if "<id>" in text:
        text = text.replace("<id>", rig.meta().id)
    return text.replace("<state>", str(rig.state))


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_an_unattended_refusal_is_a_fixed_text(
        rig: _unattended_rig.URig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], name: str) -> None:
    code, err, prepare = SCENARIOS[name]
    argv = prepare(rig, monkeypatch)
    before = rig.tree()
    assert outcome(capsys, argv) == Outcome(code, "", shown(rig, err))
    no_canary(shown(rig, err))
    assert _unattended_rig.changed(before, rig.tree()) <= {f"bughunter_{TARGET}/.campaign.lock"}
    assert rig.target.seen == [] and rig.signals in ([], rig.restored)


def test_the_note_of_a_campaign_without_a_card_names_no_card(
        rig: _unattended_rig.URig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig.ready_to_hunt()
    edit_campaign(rig, card_id="")
    rig.brain.on_call = lambda n: write(rig.state / ".runner" / "KILL", "") and None
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.err.startswith(f"note: campaign {rig.meta().id} has no recorded model card; "
                               "resuming with the card(s) given\n")
    no_canary(seen.err)


def test_an_exit_1_has_the_target_on_neither_stream(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    rig.ready_to_hunt()
    rig.brain.on_call = raiser(ConnectionError(f"{MARK}:8080 refused"))
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code == 1
    assert ("  runtime error (state is consistent): fix it (LLM endpoint?) then "
            "`campaign resume <target>`\n") in seen.out
    assert seen.err == (f"note: campaign {rig.meta().id}: runtime error (ConnectionError); "
                        "state=error, resume possible\n")
    no_canary(seen.out + seen.err)


def test_a_report_of_an_exit_1_names_no_target(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    rig.ready_to_hunt()
    meta = rig.meta()
    paths = (rig.tdir / "reports" / f"{meta.id}-01.md", rig.tdir / "reports" / f"{meta.id}-01.json")

    def ran(env: Any, meta: Any) -> Any:
        return cli.CampaignResult(exit_code=code, state="error", iterations=1, counts={},
                                  pending_checkpoint=None, report_paths=paths)

    monkeypatch.setattr(cli, "run_campaign", ran)
    code = 1
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code == 1
    for path in paths:
        assert f"  report (local file, NOT submitted): <target>/reports/{path.name}\n" in seen.out
    no_canary(seen.out + seen.err)
    code = 0                                                 # any other code: unchanged
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    for path in paths:
        assert f"  report (local file, NOT submitted): {path}\n" in seen.out
    no_canary(seen.err)


def test_the_summaries_of_the_other_codes_still_name_the_target_on_stdout(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    rig.ready_to_hunt()
    codes = [11, 12, 14, 15, 16, 17, 18, 19, 20, 130]
    for code in codes:
        monkeypatch.setattr(cli, "run_campaign", lambda env, meta, c=code: cli.CampaignResult(
            exit_code=c, state="paused", iterations=1, counts={}, pending_checkpoint=None))
        seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
        assert seen.code == code and TARGET in seen.out, code
        no_canary(seen.err)


def test_a_pending_checkpoint_is_still_listed_on_stdout(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    assert rig.run(*_unattended_rig.RUN_FLAGS) == 10
    ck = rig.store().pending_checkpoint(rig.meta().id)
    assert ck is not None
    assert outcome(capsys, resume(rig, make_config(rig.tmp))) == Outcome(10, (
        f"campaign {rig.meta().id}: checkpoint {ck.id} (before_hunt, {len(ck.item_ids)} item(s)) "
        f"waits for a human; nothing written\n  next: bughunter campaign review {TARGET}\n"), "")


def test_the_card_flags_of_the_unattended_hints_are_a_placeholder(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A routing file given unattended is not repeated (attended: it still is)."""
    other = make_card(rig.tmp, f"{MARK}-two")
    routing = routing_file(rig, hunt=str(other))
    cards = ["--routing", str(routing)]
    assert cli.main([*cards, "campaign", "run", TARGET, *_unattended_rig.RUN_FLAGS]) == 10
    rig.approve_pending()
    monkeypatch.setattr(cli, "run_campaign", lambda env, meta: cli.CampaignResult(
        exit_code=12, state="capped", iterations=1, counts={}, pending_checkpoint=None))
    seen = outcome(capsys, resume(rig, make_config(rig.tmp), cards=cards))
    assert seen.code == 12
    assert (f"  max_iterations reached: bughunter --model <card.yaml> campaign resume {TARGET} "
            "--extend N\n") in seen.out
    attended = outcome(capsys, [*cards, "campaign", "resume", TARGET])
    assert f"bughunter --routing {routing} campaign resume {TARGET} --extend N" in attended.out


def test_the_engine_notes_stay_on_stderr_unattended(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    """The engine is never muted; what it notes is fixed (files by name, types, kinds)."""
    rig.ready_to_hunt()
    for name in ("campaign.jsonl", "endpoints.jsonl"):
        with (rig.tdir / name).open("a", encoding="utf-8") as fh:
            fh.write(f'{{"id": "{MARK}')
    rig.brain.on_call = lambda n: write(rig.state / ".runner" / "KILL", "") and None
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code == 14
    for name in ("campaign.jsonl", "endpoints.jsonl"):
        assert f"note: {name}: torn last line (interrupted append) skipped\n" in seen.err
    assert (f"note: campaign {rig.meta().id}: halted (KILL_SWITCH); state=paused, resume once "
            "lifted\n") in seen.err
    no_canary(seen.err)


def test_a_planted_campaign_id_is_not_in_the_engine_notes(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    rig.ready_to_hunt()
    planted = f"cp_{MARK}"
    for path in rig.tdir.glob("c*.json*"):
        write(path, path.read_text(encoding="utf-8").replace(rig.meta().id, planted)
              if path.name != "campaign.json" else path.read_bytes())
    edit_campaign(rig, id=planted)
    rig.brain.on_call = raiser(ConnectionError(MARK))
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code == 1
    assert ("note: campaign <unknown>: runtime error (ConnectionError); state=error, resume "
            "possible\n") in seen.err
    no_canary(seen.err)


def test_the_shadowed_model_warning_is_not_shown_unattended(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    """A helper that SUCCEEDS with a warning (card path and id) is muted as well."""
    rig.ready_to_hunt()
    shadowed = make_card(rig.tmp, "shadowed", top_p="0.5")
    write(shadowed, shadowed.read_text(encoding="utf-8").replace("id: shadowed",
                                                                 f"id: {MARK}-card"))
    write(rig.state / ".runner" / "KILL", "")
    seen = outcome(capsys, resume(rig, make_config(rig.tmp), cards=[
        "--model", str(shadowed), "--routing", str(routing_file(rig))]))
    assert seen.code == 14 and seen.err.startswith("halted: kill-switch engaged (")
    no_canary(seen.err)


def test_an_unattended_hunt_with_canaries_everywhere(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    rig.ready_to_hunt()
    write(rig.tdir / "accounts.json", json.dumps({
        "attacker": "alice", "victim": "bob",
        "identities": {"alice": {"X-T": MARK}, "bob": {f"X-{MARK}": MARK}},
        "model_hunt_identities": {who: [f"https://{_unattended_rig.HOST}"]
                                  for who in ("alice", "bob")},
        "id_map": {"/c/{id}": [1, 2]}}))
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code in (0, 10, 11)
    no_canary(seen.err)


# === attended: no byte changed ====================================================================

def test_the_attended_texts_are_unchanged(
        rig: _unattended_rig.URig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    card = str(make_card(rig.tmp))
    argv = ["--model", card, "campaign", "resume", TARGET]
    assert outcome(capsys, argv) == Outcome(2, "", (
        f"error: no campaign for '{TARGET}'. Start one with:\n"
        f"       bughunter --model <card.yaml> campaign run {TARGET}\n"))
    absent = outcome(capsys, ["--model", f"{rig.tmp}/{MARK}", "campaign", "resume", TARGET])
    assert absent.err == (f"error: cannot load model card {rig.tmp}/{MARK}: [Errno 2] No such "
                          f"file or directory: '{rig.tmp}/{MARK}'\n")
    rig.ready_to_hunt()
    meta = rig.meta()
    other = make_card(rig.tmp, f"{MARK}-other")
    frozen = outcome(capsys, ["--model", str(other), "campaign", "resume", TARGET])
    assert frozen.code == 2 and frozen.err == (
        f"error: campaign {meta.id} runs a FROZEN model routing; the cards given differ (resume "
        "never changes it silently):\n"
        + "".join(f"       {p}: frozen {MARK}-card, given {MARK}-other   <- differs\n"
                  for p in ("surface", "hunt", "validate"))
        + f"       resume with the frozen cards: bughunter --model {card} campaign resume "
          f"{TARGET}\n"
          "       or accept the new routing (human decision, recorded): add --reroute\n")
    with monkeypatch.context() as mp:
        mp.setattr(CampaignStore, "lock", raiser(store_mod.CampaignLocked("x")))
        assert outcome(capsys, argv).err == (
            f"error: another campaign command holds {rig.tdir / '.campaign.lock'} (exit 13); "
            "nothing was written\n")
        mp.setattr(CampaignStore, "lock", raiser(RuntimeError(MARK)))
        assert outcome(capsys, argv).err == f"error: campaign mode unavailable: {MARK}\n"
    with monkeypatch.context() as mp:
        mp.setattr(cli, "make_counter", raiser(ValueError(MARK)))
        assert outcome(capsys, argv).err == (
            f"error: cannot build the model runtime: ValueError: {MARK}\n")
    rig.brain.on_call = raiser(ConnectionError(MARK))
    failed = outcome(capsys, argv)
    assert failed.code == 1 and f"then `campaign resume {TARGET}`\n" in failed.out
    good = (rig.tdir / "campaign.json").read_bytes()
    write(rig.tdir / "campaign.json", "{")
    broken = outcome(capsys, argv)
    assert broken.code == 2 and broken.err.startswith(
        f"error: unreadable {rig.tdir / 'campaign.json'}: ") and "`mv " in broken.err
    write(rig.tdir / "campaign.json", good)
    flag = write(rig.tdir / "KILL", "")
    killed = outcome(capsys, ["--model", card, "hunt", TARGET])
    assert killed.code == 14 and f"halted: kill-switch engaged ({flag})\n" in killed.err
    flag.unlink()
    (rig.tdir / "scope.json").unlink()
    assert outcome(capsys, argv).err == (
        f"error: a campaign needs an explicit scope: create {rig.tdir / 'scope.json'}\n"
        f"       (e.g. `bughunter recon {TARGET}` derives it, or write it).\n")


# === (7) the unexpected (I115) ====================================================================

RUNNER_FUNCS = sorted(name for name, _ in inspect.getmembers(cli, inspect.isfunction)
                      if name.startswith("cmd_runner_"))
RUNNER_ARGV = {
    "cmd_runner_egress": ["runner", "egress"], "cmd_runner_kill": ["runner", "kill"],
    "cmd_runner_release": ["runner", "release", "--budget"],
    "cmd_runner_requests": ["runner", "requests"], "cmd_runner_review": ["runner", "review"],
    "cmd_runner_run": ["runner", "run"], "cmd_runner_status": ["runner", "status"],
    "cmd_runner_stop": ["runner", "stop"], "cmd_runner_unkill": ["runner", "unkill"]}
UNATTENDED = ["campaign", "resume", TARGET, "--unattended"]
FIXED = {**RUNNER_ARGV, "cmd_campaign_resume": UNATTENDED}
ATTENDED = {
    "cmd_campaign_resume": ["campaign", "resume", TARGET],
    "cmd_campaign_run": ["campaign", "run", TARGET],
    "cmd_campaign_status": ["campaign", "status", TARGET],
    "cmd_campaign_review": ["campaign", "review", TARGET],
    "cmd_campaign_report": ["campaign", "report", TARGET],
    "cmd_status": ["status"], "cmd_recon": ["recon", TARGET], "cmd_hunt": ["hunt", TARGET],
    "cmd_surface": ["surface", TARGET], "cmd_validate": ["validate", TARGET],
    "cmd_report": ["report", TARGET], "cmd_mcp_serve": ["mcp", "serve", TARGET],
    "cmd_mcp_doctor": ["mcp", "doctor", TARGET], "cmd_bench": ["bench"],
    "cmd_burp_doctor": ["burp", "doctor"]}


class ZqError(Exception):
    """A type of the test (its NAME is shown, never its text)."""

    def __str__(self) -> str:
        raise RuntimeError("the text of an exception is never asked for")


UNEXPECTED = [*OTHER, ZqError(MARK), OSError(errno.ENOENT, MARK, f"/{MARK}"),
              UnicodeDecodeError("utf-8", MARK.encode(), 0, 1, MARK),
              ConnectionError(MARK), ZeroDivisionError(), SystemError(MARK)]


def test_every_runner_command_is_covered() -> None:
    assert sorted(RUNNER_ARGV) == RUNNER_FUNCS
    parser = cli.build_parser()
    for name, argv in {**FIXED, **ATTENDED}.items():
        assert parser.parse_args(argv).func is getattr(cli, name), name


@pytest.mark.parametrize("name", sorted(FIXED))
@pytest.mark.parametrize("exc", UNEXPECTED, ids=lambda e: type(e).__name__)
def test_an_unexpected_exception_is_one_fixed_line_and_1(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str,
        exc: Exception) -> None:
    monkeypatch.setattr(cli, name, raiser(exc))
    seen = outcome(capsys, FIXED[name])
    assert seen == Outcome(1, "", unexpected(exc))
    assert site_of(exc).startswith("cli.py:")             # main: nothing of bughunter deeper


@pytest.mark.parametrize("name", sorted(FIXED))
@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(7), GeneratorExit()],
                         ids=lambda e: type(e).__name__)
def test_an_interruption_crosses_the_command(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str,
        exc: BaseException) -> None:
    monkeypatch.setattr(cli, name, raiser(exc))
    with pytest.raises(type(exc)) as info:
        cli.main(FIXED[name])
    assert info.value is exc and capsys.readouterr().err == ""


@pytest.mark.parametrize("name", sorted(FIXED))
def test_a_halt_keeps_its_code_and_hides_its_path(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str) -> None:
    set_vars(monkeypatch, None, f"/{MARK}")
    monkeypatch.setattr(cli, name, raiser(Halt("KILL_SWITCH", f"/{MARK}/KILL")))
    assert outcome(capsys, FIXED[name]) == Outcome(
        14, "", "halted: kill-switch engaged (target flag)\n")
    monkeypatch.setattr(cli, name, raiser(Halt("LLM_STOP", f"/{MARK}")))
    assert outcome(capsys, FIXED[name]) == Outcome(19, "", f"halted: LLM_STOP (${LLM_ENV})\n")
    monkeypatch.setattr(cli, name, raiser(Halt("RATE_CAP", "x")))
    assert outcome(capsys, FIXED[name]) == Outcome(15, "", "halted: RATE_CAP (x)\n")


@pytest.mark.parametrize("name", sorted(ATTENDED))
@pytest.mark.parametrize("exc", [
    ValueError(MARK), OSError(errno.EIO, MARK), RecursionError(MARK), KeyboardInterrupt(),
    SystemExit(3)], ids=lambda e: type(e).__name__)
def test_an_attended_command_keeps_its_exception_and_its_frames(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str,
        exc: BaseException) -> None:
    monkeypatch.setattr(cli, name, raiser(exc))
    with pytest.raises(type(exc)) as info:
        cli.main(ATTENDED[name])
    assert info.value is exc and exc.__cause__ is None and exc.__context__ is None
    frames = [f.name for f in traceback.extract_tb(exc.__traceback__)][1:]
    assert frames == ["main", "boom"]
    assert capsys.readouterr().err == ""
    monkeypatch.setattr(cli, name, raiser(Halt("KILL_SWITCH", f"/{MARK}/KILL")))
    assert outcome(capsys, ATTENDED[name]) == Outcome(
        14, "", f"halted: kill-switch engaged (/{MARK}/KILL)\n")


@pytest.mark.parametrize("failure", ["full", "closed", "none"])
def test_an_unusable_stderr_is_still_1_and_raises_nothing(
        monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    class Full(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(errno.ENOSPC, MARK)

    stream: Any = {"full": Full(), "closed": io.StringIO(), "none": None}[failure]
    if failure == "closed":
        stream.close()
    monkeypatch.setattr(cli, "cmd_runner_status", raiser(ValueError(MARK)))
    monkeypatch.setattr(sys, "stderr", stream)
    assert cli.main(["runner", "status"]) == 1


def test_the_fixed_line_goes_through_display(monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[list[tuple[bool, str]]] = []
    monkeypatch.setattr(cli, "_display", lambda messages: said.append(messages) or True)
    monkeypatch.setattr(cli, "cmd_runner_status", raiser(ValueError(MARK)))
    assert cli.main(["runner", "status"]) == 1
    ((on_stderr, text),), = said
    assert on_stderr is True and text.startswith("error: unexpected error (ValueError, ")


def test_the_catch_checks_no_kill_and_no_stop(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
        ) -> None:
    """A bug outside any subtask under a kill stays 1 (the exemption of §S4.19.1)."""
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    write(tmp_path / ".runner" / "KILL", "")
    monkeypatch.setattr(cli, "cmd_campaign_resume", raiser(ValueError(MARK)))
    assert outcome(capsys, UNATTENDED).code == 1


SEAMS: list[tuple[str, str, str]] = [   # (command, module attribute, exit)
    ("run", "resolve_channels", "x"), ("run", "_runner_deps", "x"), ("run", "run_runner", "x"),
    ("run", "_runner_check_endpoints", "x"),
    ("status", "read_view", "x"), ("status", "_runner_status_payload", "x"),
    ("review", "review_queue", "x"), ("stop", "write_stop", "x"),
    ("release-budget", "build_notifier", "x"), ("release-target", "state_lock", "x"),
    ("requests", "_requests_entry", "x"), ("egress", "load_scope", "x"),
    ("egress", "resolve_channels", "x"), ("egress", "_runner_egress_endpoints", "x")]


@pytest.mark.parametrize(("command", "seam", "_x"), SEAMS)
@pytest.mark.parametrize("exc", [RecursionError(MARK), KeyError(MARK), MemoryError(MARK)],
                         ids=lambda e: type(e).__name__)
def test_an_exception_inside_a_command_is_the_fixed_line(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
        command: str, seam: str, _x: str, exc: Exception) -> None:
    write(root / ".runner" / "runner.json", "{}")
    path = make_config(root.parent)
    monkeypatch.setattr(cli, seam, raiser(exc))
    seen = outcome(capsys, argv_of(command, str(path)))
    assert seen == Outcome(1, "", unexpected(exc))


UNATTENDED_SEAMS = ["_config_overrides", "_campaign_routing", "_untariffed", "_campaign_scope",
                    "_unattended_preflight", "_campaign_store", "_load_campaign",
                    "effective_routing", "_install_unattended_signals", "_campaign_env",
                    "RequestJournal", "_card_use", "run_campaign", "_print_campaign_result"]


@pytest.mark.parametrize("seam", UNATTENDED_SEAMS)
@pytest.mark.parametrize("exc", [RecursionError(MARK), ZqError(MARK)],
                         ids=lambda e: type(e).__name__)
def test_an_exception_inside_the_unattended_resume_is_the_fixed_line(
        rig: _unattended_rig.URig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], seam: str, exc: Exception) -> None:
    rig.ready_to_hunt()
    cfg = make_config(rig.tmp)
    if seam == "_untariffed":
        cfg = cap_of(rig)
    argv = resume(rig, cfg)
    monkeypatch.setattr(cli, seam, raiser(exc))
    stderr = sys.stderr
    seen = outcome(capsys, argv)
    assert sys.stderr is stderr                                       # restored
    assert seen == Outcome(1, "", unexpected(exc))


@pytest.mark.parametrize("seam", ["_campaign_routing", "_campaign_scope", "_campaign_store",
                                  "_load_campaign"])
@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(4), Halt("RATE_CAP", "x")],
                         ids=lambda e: type(e).__name__)
def test_a_muted_helper_lets_an_interruption_through(
        rig: _unattended_rig.URig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], seam: str, exc: BaseException) -> None:
    rig.ready_to_hunt()
    argv = resume(rig, make_config(rig.tmp))
    monkeypatch.setattr(cli, seam, raiser(exc))
    stderr = sys.stderr
    if isinstance(exc, Halt):
        assert outcome(capsys, argv) == Outcome(15, "", "halted: RATE_CAP (x)\n")
    else:
        with pytest.raises(type(exc)):
            cli.main(argv)
    assert sys.stderr is stderr


def test_a_deep_campaign_json_is_the_fixed_line(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str]) -> None:
    write(rig.tdir / "campaign.json", f'{{"{MARK}":' + "[" * 100000)
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code == 1 and seen.err.startswith("error: unexpected error (RecursionError, ")
    assert seen.err.count("\n") == 1 and seen.out == ""
    no_canary(seen.err)


@pytest.mark.parametrize("command", EVERY)
def test_a_broken_dotenv_is_the_fixed_line(
        root: Path, capsys: pytest.CaptureFixture[str], command: str) -> None:
    write(root.parent / ".env", f"{MARK}=1\n".encode() + b"\xe9")
    seen = outcome(capsys, argv_of(command, str(make_config(root.parent))))
    assert (seen.code, seen.out) == (1, "")
    assert re.fullmatch(r"error: unexpected error \(UnicodeDecodeError, config\.py:\d+\); check "
                        r"\.env\n", seen.err), seen.err
    no_canary(seen.err)


# === structure ====================================================================================

CLI_TREE = ast.parse((SRC / "cli.py").read_text(encoding="utf-8"))
MUTED = {"_campaign_routing", "_campaign_scope", "_campaign_store", "_load_campaign"}


def function(name: str) -> ast.FunctionDef:
    return next(n for n in ast.walk(CLI_TREE) if isinstance(n, ast.FunctionDef) and n.name == name)


def calls(node: ast.AST) -> list[str]:
    return [n.func.id for n in ast.walk(node)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]


def test_only_the_four_helpers_are_muted_and_only_unattended() -> None:
    """Never the engine, never a write: one assignment from one helper per ``with``."""
    muted = []
    for node in ast.walk(CLI_TREE):
        if isinstance(node, ast.With) and "_quiet_stderr" in calls(node.items[0].context_expr):
            assert len(node.items) == 1 and len(node.body) == 1
            (statement,) = node.body
            assert isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
            (called,) = calls(statement)
            muted.append(called)
    assert sorted(muted) == sorted(MUTED)
    unattended = function("_cmd_campaign_resume_unattended")
    assert calls(unattended).count("_quiet_stderr") == 4 == calls(CLI_TREE).count("_quiet_stderr")
    for name in MUTED:
        assert calls(unattended).count(name) == 1


def test_no_exception_text_is_formatted_where_it_could_be_shown() -> None:
    """No ``{exc}`` / ``str(exc)`` in the runner commands and the unattended resume, but the closed
    texts of ``RunnerConfigError`` / ``EgressError`` (and the one of ``status``, on stdout)."""
    names = [*RUNNER_FUNCS, "_cmd_campaign_resume_unattended", "_runner_config", "_untariffed",
             "_runner_egress_endpoints", "main", "_display"]
    allowed = {"RunnerConfigError", "EgressError", "RunnerConfigUnloadable"}
    for name in names:
        for handler in (n for n in ast.walk(function(name)) if isinstance(n, ast.ExceptHandler)):
            if handler.name is None:
                continue
            caught = {n.id for n in ast.walk(handler.type or ast.Constant(0))
                      if isinstance(n, ast.Name)}
            for node in ast.walk(handler):
                shown_ = (isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Name)
                          and node.value.id == handler.name)
                text = (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id in ("str", "repr")
                        and any(isinstance(a, ast.Name) and a.id == handler.name
                                for a in node.args))
                assert not (shown_ or text) or caught <= allowed, (name, node.lineno)


def test_no_traceback_is_printed_by_the_cli() -> None:
    text = (SRC / "cli.py").read_text(encoding="utf-8")
    for word in ("print_exc", "format_exc", "format_exception", "import traceback"):
        assert word not in text


# === real processes ===============================================================================

def child_env(tmp: Path, **more: str) -> dict[str, str]:
    (tmp / "home").mkdir(exist_ok=True)
    return {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp / "home"),
            "TMPDIR": str(tmp / "home"), "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8",
            "PYTHONPATH": str(SRC.parent),                # the tree under test, also in a copy
            "BUGHUNTER_STATE_DIR": str(tmp / "state"), "BUGHUNTER_USER_AGENT": "t/1.0", **more}


def process(tmp: Path, argv: list[str], *, stderr: Any = subprocess.PIPE, **env: str
            ) -> tuple[int, str, str]:
    def limit() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))

    proc = subprocess.Popen([sys.executable, "-B", "-m", "bughunter", *argv], cwd=tmp,
                            env=child_env(tmp, **env), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=stderr, preexec_fn=limit)
    try:
        out, err = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    return proc.returncode, out.decode(), (err or b"").decode()


@pytest.mark.parametrize("command", EVERY)
@pytest.mark.parametrize("case", ["int-tag", "huge-int", "huge-hex"])
def test_a_bad_config_in_a_real_process(tmp_path: Path, command: str, case: str) -> None:
    spot = "budget.tokens_per_24h"
    path = write(tmp_path / f"{MARK}.yaml", render(SKELETON, spot, BAD_VALUES[case]))
    code, out, err = process(tmp_path, argv_of(command, str(path)))
    text = (f"{spot} must be at most 1000000000000000000" if case == "huge-hex" else UNLOADABLE)
    assert (code, out, err) == (2, "", f"error: {text}{NW}\n")
    assert not (tmp_path / "state").exists()


REAL: dict[str, tuple[list[str], int, str]] = {
    "unattended, unknown target": (["unattended"], 2, "error: the given target is not"),
    "unattended, no scope": (["unattended"], 2, "error: the target has no usable scope.json"),
    "unattended, dotenv": (["unattended"], 1, "error: unexpected error (UnicodeDecodeError, "
                           "config.py:"),
    "unattended, deep campaign": (["unattended"], 1, "error: unexpected error (RecursionError, "
                                  "store.py:"),
    "unattended, killed": (["unattended"], 14, "halted: kill-switch engaged (target flag) — "),
    "status, dotenv": (["status"], 1,
                       "error: unexpected error (UnicodeDecodeError, config.py:"),
    "requests, unreadable": (["requests"], 1, "error: t1: unreadable request journal ("),
    "release, unknown": (["release-target"], 2, "error: the given target is not a target"),
    "run, variable": (["run"], 2, "error: notify.webhook.url_env: the variable it names is not"),
    "run, killed": (["run"], 14, "runner: kill-switch engaged; nothing launched\n"),
    "egress, url": (["egress"], 2, "error: llm endpoint #1: not a valid URL\n"),
}


@pytest.mark.parametrize("name", sorted(REAL))
def test_the_canaries_are_on_no_stderr_of_a_real_process(tmp_path: Path, name: str) -> None:
    (command,), code, head = REAL[name]
    state, cfg = tmp_path / "state", make_config(tmp_path)
    env: dict[str, str] = {}
    write(state / f"bughunter_{TARGET}" / "scope.json",
          json.dumps({"assets": [TARGET], "exclusions": []}))
    if "unknown" in name:
        cfg = make_config(tmp_path, target={"target": "other.example"})
    elif name.endswith("no scope"):
        (state / f"bughunter_{TARGET}" / "scope.json").unlink()
    elif name.endswith("dotenv"):
        write(tmp_path / ".env", f"{MARK}=".encode() + b"\xe9")
    elif "deep" in name:
        write(state / f"bughunter_{TARGET}" / "campaign.json", f'{{"{MARK}":' + "[" * 100000)
    elif name == "unattended, killed":
        write(state / f"bughunter_{TARGET}" / "KILL", MARK)
    elif name == "run, killed":
        env[KILL_ENV] = str(write(tmp_path / MARK, ""))
    elif name == "run, variable":
        cfg = webhook_config(tmp_path, f"{VAR}_HOOK")
    elif name.startswith("requests"):
        write(state / ".runner" / "requests" / f"{TARGET}.jsonl", f"{MARK}\n{{}}\n")
    elif name.startswith("egress"):
        cfg = make_config(tmp_path, target={"model": str(
            make_card(tmp_path, "bad", endpoint=f'"http://[{MARK}/v1"'))})
    argv = argv_of(command, str(cfg))
    if command == "unattended":
        argv[1] = str(make_card(tmp_path))
    got, out, err = process(tmp_path, argv, **env)
    assert (got, out) == (code, "") and head in err, err
    assert err.startswith(head) or name == "run, killed"        # the notification comes first
    no_canary(err)


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("target", [False, True])
def test_kill_and_unkill_in_a_real_process(tmp_path: Path, target: bool, llm: bool) -> None:
    """Every path fails (its directory is a file): a label and a type only."""
    noun, name, own, tail = flags(llm)
    env = {} if target else {own: f"{tmp_path}/{MARK}-file/{MARK}"}
    write(tmp_path / f"{MARK}-file", "")
    write(tmp_path / "state" / (f"bughunter_{TARGET}" if target else ".runner"), "not a directory")
    more = ["--target", TARGET] if target else []
    code, out, err = process(tmp_path, ["runner", "kill", "--reason", MARK, *tail, *more], **env)
    warning = ("warning: no scope.json for the given target: is it the right target name? "
               f"engaging its {noun} anyway\n")
    labels = ["target flag"] if target else [f"{tmp_path}/state/.runner/{name}", f"${own}"]
    assert (code, out) == (1, "")
    assert err == (warning if target else "") + "".join(
        f"error: cannot engage the {noun} at {label} (FileExistsError, EEXIST)\n"
        for label in labels)
    no_canary(err)
    code, _out, err = process(tmp_path, ["runner", "unkill", *tail, *more], **env)
    assert code == 0 and err == ""


def test_the_runner_and_its_real_child_show_no_canary(tmp_path: Path) -> None:
    """``runner run --once`` in a real process, launching a real unattended child whose card
    cannot be loaded (2): both write to the same stderr (journald)."""
    state = tmp_path / "state"
    (state / f"bughunter_{TARGET}").mkdir(parents=True)
    write(state / f"bughunter_{TARGET}" / "scope.json",
          json.dumps({"assets": [TARGET], "exclusions": []}))
    store = CampaignStore(state / f"bughunter_{TARGET}")
    with store.lock():
        new_campaign(store, TARGET, CampaignConfig(surface=False), card_id=f"{MARK}-card")
    card = make_card(tmp_path, "bad", context_window=f"!!int {MARK}")
    cfg = make_config(tmp_path, poll_interval_s=0.2, target={"model": str(card)})
    code, out, err = process(tmp_path, argv_of("run-once", str(cfg)))
    assert code == 0 and out == ""
    assert CARDS_TEXT in err and '"event": "target_suspended"' in err
    no_canary(err)


def test_a_full_stderr_in_a_real_process_is_not_a_success(tmp_path: Path) -> None:
    write(tmp_path / ".env", f"{MARK}=".encode() + b"\xe9")
    with open("/dev/full", "wb") as full:
        code, out, _err = process(tmp_path, ["runner", "status"], stderr=full)
    assert code != 0 and out == ""


def test_the_attended_traceback_is_still_there_in_a_real_process(tmp_path: Path) -> None:
    write(tmp_path / ".env", b"A=\xe9")
    for argv in (["recon", "a.example"], ["campaign", "run", "a.example"],
                 ["campaign", "resume", "a.example"]):
        code, out, err = process(tmp_path, argv)
        assert (code, out) == (1, "") and err.startswith("Traceback (most recent call last):")


def test_an_interruption_of_a_real_command_is_not_caught(tmp_path: Path) -> None:
    script = write(tmp_path / "go.py", textwrap.dedent("""
        import sys
        from bughunter import cli

        def stop(args):
            raise KeyboardInterrupt

        cli.cmd_runner_status = stop
        sys.exit(cli.main(["runner", "status"]))
        """))
    proc = subprocess.run([sys.executable, "-B", str(script)], cwd=tmp_path,
                          env=child_env(tmp_path), capture_output=True, timeout=60, check=False)
    assert proc.returncode == -2 and b"KeyboardInterrupt" in proc.stderr
    assert b"unexpected error" not in proc.stderr


# === leftovers: the closed vocabulary of the modules that print ===================================

def test_the_egress_errors_name_roles_and_aliases_only() -> None:
    """Every ``EgressError`` of the renderer interpolates a role, an alias or the mode only."""
    tree = ast.parse(Path(egress_mod.__file__).read_text(encoding="utf-8"))
    seen: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and (
                isinstance(node.exc.func, ast.Name) and node.exc.func.id == "EgressError"):
            seen |= {ast.unparse(v.value) for v in ast.walk(node.exc)
                     if isinstance(v, ast.FormattedValue)}
    assert seen == {"role", "alias", "endpoint.role", "mode"}


def test_the_fixed_texts_hold_no_placeholder_by_mistake() -> None:
    for text in (CARDS_TEXT, SCOPE_TEXT, STORE_TEXT, LOAD_TEXT):
        assert "{" not in text and text.endswith("\n")
    assert replace(LABELS["target kill"], llm=True).expected == "target flag"
    assert config.safe_target_name(TARGET) == TARGET


DOCS = {
    "packaging/systemd/README.md": [
        "**Error output carries no data**", "`the runner config cannot be loaded`",
        "only when it is one of the documented names", "`bh runner status` / `bh runner review`",
        "by hand without `--unattended`", "the target reads `<target>`",
        "the known key or the section at fault", "or `target flag`"],
    "README.md": ["carries no data", "summary of an unattended exit 1 says `<target>`",
                  "without `--unattended`"],
    "configs/runner.example.yaml": ["never a value, an unknown key nor the path of this file",
                                    "1000000000000000000"],
}


@pytest.mark.parametrize("name", sorted(DOCS))
def test_the_docs_say_so(name: str) -> None:
    text = " ".join((TESTS.parent / name).read_text(encoding="utf-8").split()).replace("# ", "")
    for phrase in DOCS[name]:
        assert phrase in text, phrase
    assert "the message names the variable, never its value" not in text


# === (11) where it happened: diagnostics ==========================================================

Frame = tuple[str, str]                                # (file name, function name)


def raised(frames: list[Frame | str], exc: Exception) -> Exception:
    """``exc`` raised through functions whose code claims those files, the k-th frame on line
    ``10 * k + 2`` (its ``def`` on line ``10 * k + 1``); the frame of this helper removed."""
    call: Callable[[], Any] = raiser(exc)
    for k, frame in reversed(list(enumerate(frames, start=1))):
        name, func = frame if isinstance(frame, tuple) else (frame, "step")
        last = k == len(frames)
        body = "raise exc" if last else "return call()"
        source = "\n" * (10 * k) + f"def {func}():\n    {body}\n"
        space: dict[str, Any] = {"call": call, "exc": exc}
        exec(compile(source, name, "exec"), space)     # noqa: S102 - a frame of a chosen file
        call = space[func]
    with pytest.raises(type(exc)):
        call()
    tb = exc.__traceback__
    assert tb is not None
    return exc.with_traceback(tb.tb_next)


def inside(*parts: str) -> str:
    return str(SRC.joinpath(*parts))


PACKAGE = os.path.realpath(SRC)
SITES: dict[str, tuple[list[Frame | str], str]] = {
    "package only": ([inside("cli.py"), inside("runner", "state.py")], "state.py:22"),
    "one frame": ([inside("cli.py")], "cli.py:12"),
    "a library below": ([inside("cli.py"), inside("config.py"), "/usr/lib/python3/pathlib.py"],
                        "config.py:22"),
    "site-packages below": ([inside("cli.py"), "/opt/x/site-packages/yaml/reader.py"], "cli.py:12"),
    "a library between": ([inside("cli.py"), "/usr/lib/contextlib.py", inside("doctor.py")],
                          "doctor.py:32"),
    "frozen codecs": ([inside("cli.py"), inside("config.py"), "<frozen codecs>"], "config.py:22"),
    "exec": ([inside("cli.py"), "<string>", "<stdin>"], "cli.py:12"),
    "frozen alone": (["<frozen codecs>"], "?"),
    "exec after a library": (["/usr/lib/x.py", "<string>"], "x.py:12"),
    "a notebook after a library": (["/usr/lib/x.py", "<ipython-input-1>"], "x.py:12"),
    "frozen after a library": (["/usr/lib/x.py", "<frozen codecs>"], "x.py:12"),
    "outside only": (["/tmp/a.py", "/tmp/b.py"], "b.py:22"),
    "durable": ([inside("cli.py"), inside("runner", "events.py"), inside("memory", "durable.py")],
                "events.py:22"),
    "durable twice": ([inside("runner", "state.py"), inside("memory", "durable.py"),
                       inside("memory", "durable.py")], "state.py:12"),
    "capstore": ([inside("runner", "state.py"), inside("security", "capstore.py")],
                 "state.py:12"),
    "both helpers": ([inside("security", "halt.py"), inside("security", "capstore.py"),
                      inside("memory", "durable.py")], "halt.py:12"),
    "helpers alone": ([inside("security", "capstore.py"), inside("memory", "durable.py")],
                      "durable.py:22"),
    "a helper and a library": ([inside("security", "capstore.py"), "/usr/lib/pathlib.py"],
                               "capstore.py:12"),
    "another durable": ([inside("cli.py"), inside("llm", "durable.py")], "durable.py:22"),
    "another capstore": ([inside("cli.py"), inside("capstore.py")], "capstore.py:22"),
    "a sibling of the package": ([inside("cli.py"), PACKAGE + "_x/state.py"], "cli.py:12"),
    "a sibling, alone": ([PACKAGE + "_x/state.py"], "state.py:12"),
    "dots": ([inside("cli.py"), inside("runner", "..", "config.py")], "config.py:22"),
    "dots to a helper": ([inside("cli.py"), inside("runner", "..", "memory", "durable.py")],
                         "cli.py:12"),
    "a canary directory": ([f"/{MARK}/x.py"], "x.py:12"),
    "dash": ([inside("a-b.py")], "?"), "space": ([inside("a b.py")], "?"),
    "not python": ([inside("state.txt")], "?"), "no suffix": ([inside("state")], "?"),
    "newline": ([inside("state.py\n")], "?"), "accent": ([inside("\u00e9.py")], "?"),
    "dot": ([inside("a.b.py")], "?"), "only .py": ([inside(".py")], "?"),
    "64": ([inside("a" * 64 + ".py")], "a" * 64 + ".py:12"),
    "65": ([inside("a" * 65 + ".py")], "?"),
}


@pytest.mark.parametrize("case", sorted(SITES))
def test_the_site_of_an_error(case: str) -> None:
    frames, expected = SITES[case]
    exc = raised(frames, ValueError(MARK))
    assert error_site(exc) == expected
    assert describe(exc) == f"ValueError, {expected}"


def test_the_package_is_found_through_a_link(tmp_path: Path) -> None:
    link = tmp_path / MARK
    link.symlink_to(SRC)
    assert error_site(raised([inside("cli.py"), f"{link}/runner/state.py"], ValueError())) == (
        "state.py:22")
    assert error_site(raised([inside("cli.py"), f"{link}/memory/durable.py"], ValueError())) == (
        "cli.py:12")
    # a module of the package reached through a file link is the real one
    other = tmp_path / "other.py"
    other.symlink_to(SRC / "runner" / "state.py")
    assert error_site(raised([inside("cli.py"), str(other)], ValueError())) == "state.py:22"


def test_the_package_may_itself_be_loaded_through_a_link(tmp_path: Path) -> None:
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "bughunter").symlink_to(SRC)
    code = ("import bughunter.diagnostics as d\n"
            "import bughunter.config as c\n"
            "try:\n    c.load_dotenv(3.5)\n"
            "except Exception as e:\n    print(d.error_site(e), d.in_function(e, 'load_dotenv'))\n")
    proc = subprocess.run([sys.executable, "-B", "-c", code], cwd=tmp_path, check=True,
                          env=child_env(tmp_path, PYTHONPATH=str(tmp_path / "lib")),
                          capture_output=True, timeout=60)
    assert re.fullmatch(rb"config\.py:\d+ True\n", proc.stdout), proc.stdout


def test_no_traceback_is_a_question_mark() -> None:
    exc = ValueError(MARK)
    assert (error_site(exc), describe(exc)) == ("?", "ValueError, ?")
    assert not in_function(exc, "load_dotenv")


def test_the_cause_and_the_context_are_not_followed() -> None:
    cause = raised([inside("runner", "state.py")], OSError(errno.EIO, MARK))
    exc = raised([inside("cli.py")], ValueError(MARK))
    exc.__cause__, exc.__context__ = cause, cause
    assert describe(exc) == "ValueError, cli.py:12"
    bare = KeyError(MARK)
    bare.__cause__ = bare.__context__ = cause
    assert describe(bare) == "KeyError, ?"


def test_a_deep_recursion_has_a_site() -> None:
    space: dict[str, Any] = {}
    exec(compile("\n\ndef dive():\n    return dive()\n", inside("campaign", "store.py"), "exec"),
         space)                                        # noqa: S102
    with pytest.raises(RecursionError) as info:
        space["dive"]()
    assert describe(info.value) == "RecursionError, store.py:4"


ERRNOS: list[tuple[BaseException, str]] = [
    (OSError(errno.ENOSPC, MARK, MARK), "OSError, ENOSPC"),
    (PermissionError(errno.EACCES, MARK), "PermissionError, EACCES"),
    (OSError(errno.EISDIR, MARK), "IsADirectoryError, EISDIR"),
    (OSError(MARK), "OSError"), (OSError(), "OSError"),
    (OSError(987654, MARK), "OSError"), (OSError(0, MARK), "OSError"),
    (OSError(-1, MARK), "OSError"),
    (OSError(True, MARK), "PermissionError"),          # (its errno is a bool)
    (OSError("EIO", MARK), "OSError"),
    (OSError(MARK, MARK), "OSError"), (OSError(5.0, MARK), "OSError"),
    (ValueError(errno.EIO, MARK), "ValueError"), (KeyboardInterrupt(), "KeyboardInterrupt"),
    (UnicodeDecodeError("utf-8", MARK.encode(), 0, 1, MARK), "UnicodeDecodeError"),
]


@pytest.mark.parametrize(("exc", "expected"), ERRNOS, ids=[repr(e) for e, _ in ERRNOS])
def test_the_kind_of_an_error(exc: BaseException, expected: str) -> None:
    assert error_kind(exc) == expected
    assert describe(exc) == f"{expected}, ?"


def test_an_errno_attribute_counts_on_an_oserror_only() -> None:
    plain = ValueError(MARK)
    plain.errno = errno.EIO                            # type: ignore[attr-defined]
    assert error_kind(plain) == "ValueError"

    class Sub(int):
        pass

    for value in (Sub(errno.EIO), None, True, f"{MARK}", [errno.EIO], 10**6):
        strange = OSError(errno.EACCES, MARK)
        strange.errno = value                          # type: ignore[assignment]
        assert error_kind(strange) == "PermissionError", value


class _Hostile2(OSError):
    """Everything that could be asked of an exception fails, or is a canary."""

    def __str__(self) -> str:
        raise RuntimeError(MARK)

    __repr__ = __str__

    @property
    def errno(self) -> int:                            # type: ignore[override]
        raise RuntimeError(MARK)

    @property
    def filename(self) -> str:                         # type: ignore[override]
        raise RuntimeError(MARK)

    @property
    def strerror(self) -> str:                         # type: ignore[override]
        raise RuntimeError(MARK)


def test_nothing_of_the_exception_but_its_type_and_errno() -> None:
    hostile = raised([inside("runner", "state.py")], _Hostile2(errno.EIO, MARK, MARK))
    assert describe(hostile) == "_Hostile2, state.py:12"
    assert not in_function(hostile, "load_dotenv")

    class NoTraceback(Exception):
        @property
        def __traceback__(self) -> Any:                # type: ignore[override]
            raise RuntimeError(MARK)

    assert describe(NoTraceback()) == "NoTraceback, ?"
    assert in_function(NoTraceback(), "load_dotenv") is False


def test_a_realpath_that_fails_is_a_question_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    exc = raised([inside("config.py")], ValueError(MARK))
    for failure in (OSError(MARK), ValueError(MARK), RecursionError(MARK)):
        with monkeypatch.context() as mp:
            mp.setattr(diagnostics.os.path, "realpath", raiser(failure))
            got = (error_site(exc), describe(exc), in_function(exc, "step"))
        assert got == ("?", "ValueError, ?", False)


def test_the_locals_of_the_frames_are_never_read() -> None:
    class Trap:
        def __repr__(self) -> str:
            raise AssertionError("read")

        __str__ = __repr__

        def __eq__(self, other: object) -> bool:
            raise AssertionError("read")

        __hash__ = None  # type: ignore[assignment]

    space: dict[str, Any] = {"Trap": Trap}
    exec(compile(f"def f():\n    {MARK} = Trap()\n    co_name = tb = name = {MARK}\n    raise "
                 f"ValueError('{MARK}')\n", inside("config.py"), "exec"), space)   # noqa: S102
    with pytest.raises(ValueError) as info:
        space["f"]()
    assert describe(info.value) == "ValueError, config.py:4"
    source = inspect.getsource(diagnostics)
    for word in ("f_locals", "f_globals", "__cause__", "__context__", "str(exc", "repr(", ".args"):
        assert word not in source.split('"""', 2)[2], word


@pytest.mark.parametrize(("frames", "expected"), [
    ([(inside("config.py"), "load_dotenv")], True),
    ([inside("cli.py"), (inside("config.py"), "load_dotenv"), "<frozen codecs>"], True),
    ([(inside("config.py"), "load_dotenv"), inside("cli.py")], True),
    ([inside("cli.py"), ("/usr/lib/dotenv.py", "load_dotenv")], False),
    ([(PACKAGE + "_x/config.py", "load_dotenv")], False),
    ([("<string>", "load_dotenv")], False),
    ([(inside("config.py"), "try_load_dotenv")], False),
    ([(inside("config.py"), "load_dotenv_x")], False),
    ([inside("config.py")], False)])
def test_in_function(frames: list[Frame | str], expected: bool) -> None:
    assert in_function(raised(frames, ValueError(MARK)), "load_dotenv") is expected


def test_diagnostics_is_pure() -> None:
    tree = ast.parse(Path(diagnostics.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
    assert imported <= {"__future__", "errno", "os", "re", "types"}
    used = {n.func.attr for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert not used & {"open", "print", "stat", "write", "getenv"}


def test_diagnostics_is_used_by_the_fixed_errors_only() -> None:
    """Neither in the MCP handlers nor in an attended command."""
    users: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
            for name in {"error_kind", "error_site", "describe", "in_function"} & set(calls(fn)):
                users.setdefault(f"{path.relative_to(SRC).as_posix()}:{fn.name}", set()).add(name)
    users = {k: v for k, v in users.items() if not k.startswith("diagnostics.py:")}
    assert users == {
        "cli.py:cmd_runner_kill": {"error_kind"}, "cli.py:cmd_runner_unkill": {"error_kind"},
        "cli.py:cmd_runner_stop": {"error_kind"}, "cli.py:cmd_runner_release": {"error_kind"},
        "cli.py:cmd_runner_requests": {"error_kind"},
        "cli.py:_cmd_campaign_resume_unattended": {"error_kind"}, "cli.py:body": {"error_kind"},
        "cli.py:_unexpected": {"describe", "in_function"},
        "runner/supervisor.py:run_runner": {"describe"}}


# --- which file: the three files of the runner, each its own place ------------------------------

STATE_FILES = ["events.jsonl", "state.lock", "runner.json"]
CODES = [errno.EACCES, errno.ENOSPC, errno.EISDIR]


def refuse_file(monkeypatch: pytest.MonkeyPatch, name: str, code: int) -> list[BaseException]:
    """Opening ``name`` (or its atomic temporary) to write fails with ``code``."""
    seen: list[BaseException] = []

    def wrap(real: Callable[..., Any]) -> Callable[..., Any]:
        def opened(path: Any, mode: Any = "r", *a: Any, **k: Any) -> Any:
            hit = isinstance(path, str | os.PathLike) and Path(os.fspath(path)).name in (
                name, f".{name}.tmp")
            if hit and mode not in ("r", "rb"):
                exc = OSError(code, MARK, f"/{MARK}")
                seen.append(exc)
                raise exc
            return real(path, mode, *a, **k)

        return opened

    monkeypatch.setattr(io, "open", wrap(io.open))
    monkeypatch.setattr(os, "open", wrap(os.open))
    return seen


def line_of(file: str, function_name: str) -> range:
    tree = ast.parse((SRC / file).read_text(encoding="utf-8"))
    (fn,) = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
             and n.name == function_name]
    assert fn.end_lineno is not None
    return range(fn.lineno + 1, fn.end_lineno + 1)


PLACES_OF = {"events.jsonl": ("runner/events.py", "append"),
             "state.lock": ("runner/state.py", "state_lock"),
             "runner.json": ("runner/state.py", "save_runner_state")}


@pytest.mark.parametrize("code", CODES, ids=[errno.errorcode[c] for c in CODES])
@pytest.mark.parametrize("command", ["run-once", "release-target"])
def test_each_file_of_the_runner_has_its_own_place(
        runner: _runner_rig.Rig, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], command: str, code: int) -> None:
    path = make_config(runner.tmp)
    state = RunnerState()
    state.targets = {TARGET: TargetState(suspended="errors", consecutive_errors=5)}
    kind = type(OSError(code, "")).__name__ + f", {errno.errorcode[code]}"
    head = "runner: " if command == "run-once" else "error: "
    places_: set[str] = set()
    for name in STATE_FILES:
        save_runner_state(runner.state, state)
        with monkeypatch.context() as mp:
            seen = refuse_file(mp, name, code)
            got = outcome(capsys, argv_of(command, str(path)))
        assert seen and (got.code, got.out) == (1, ""), (name, got)
        found = re.fullmatch(rf"{head}unexpected error \({kind}, ([a-z]+\.py):(\d+)\)\n", got.err)
        assert found, (name, got.err)
        file, fn = PLACES_OF[name]
        assert found[1] == Path(file).name and int(found[2]) in line_of(file, fn), (name, got.err)
        no_canary(got.err)
        places_.add(found[0])
    assert len(places_) == 3


@pytest.mark.parametrize(("name", "place"), [
    ("events.jsonl", "events"), ("state.lock", "state"), ("runner.json", "state")])
def test_a_directory_in_place_of_a_file_in_a_real_process(tmp_path: Path, name: str, place: str
                                                          ) -> None:
    (tmp_path / "state" / ".runner" / name).mkdir(parents=True)
    code, out, err = process(tmp_path, argv_of("run-once", str(make_config(tmp_path))))
    line = rf"runner: unexpected error \(IsADirectoryError, EISDIR, {place}\.py:\d+\)\n"
    assert (code, out) == (1, "") and re.fullmatch(line, err), err


def test_the_hint_is_for_the_dotenv_only(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "_runner_config", raiser(UnicodeDecodeError("utf-8", b"x", 0, 1, "")))
    seen = outcome(capsys, ["runner", "status"])
    assert seen.code == 1 and seen.err.endswith(")\n") and ".env" not in seen.err
    for exc in (OSError(errno.EACCES, MARK, MARK), OSError(errno.EISDIR, MARK), ValueError(MARK)):
        with monkeypatch.context() as mp:
            mp.setattr(Path, "exists", raiser(exc))
            seen = outcome(capsys, ["runner", "status"])
        assert seen == Outcome(1, "", unexpected(exc, "; check .env"))
        assert site_of(exc).startswith("config.py:")


def test_a_boom_inside_a_library_is_told_at_the_caller(
        root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """``json`` (a library) fails in ``runner status``: the line of bughunter that called it."""
    monkeypatch.setattr(cli.json, "dumps", raiser(RuntimeError(MARK)))
    seen = outcome(capsys, argv_of("status-json", str(make_config(root.parent))))
    found = re.fullmatch(r"error: unexpected error \(RuntimeError, cli\.py:(\d+)\)\n", seen.err)
    assert found and int(found[1]) in line_of("cli.py", "cmd_runner_status"), seen.err


# === (12) the ids of the notifications ============================================================

HEX = "0123456789abcdef01234567"
GENERATED = {"cp": f"cp_{HEX}", "ck": f"ck_{HEX}"}
FORGED: list[Any] = [
    f"cp_{MARK}.example", f"cp_{HEX}.{MARK}", f"cp_{HEX}{MARK}", f"cp_{HEX}\n", f"cp_{HEX}\n{MARK}",
    f"{MARK}cp_{HEX}", f" cp_{HEX}", f"CP_{HEX}", f"cp_{HEX.upper()}", f"cp_{HEX[:-1]}",
    f"cp_{HEX}0", f"cp-{HEX}", f"xx_{HEX}", f"_{HEX}", HEX, "cp_", "", MARK,
    "cp_" + "\u0661" * 24, f"cp_{'g' * 24}", f"cpck_{HEX}"]


def test_a_generated_id_is_kept() -> None:
    for prefix, value in GENERATED.items():
        assert generated_id(value, prefix) == value
        other = "ck" if prefix == "cp" else "cp"
        assert generated_id(value, other) is None
    store_id = re.fullmatch(r"[a-z]+_[0-9a-f]{24}", CampaignStore.new_id(
        argparse.Namespace(_clock=lambda: 1_700_000_000.0), "cp"))          # type: ignore[arg-type]
    assert store_id and generated_id(store_id[0], "cp") == store_id[0]


@pytest.mark.parametrize("value", [
    *FORGED, None, 5, True, 1.5, GENERATED["cp"].encode(), [GENERATED["cp"]],
    {"id": GENERATED["cp"]}, (GENERATED["cp"],)], ids=repr)
def test_anything_else_is_none(value: Any) -> None:
    assert generated_id(value, "cp") is None
    if isinstance(value, str):
        assert generated_id(value.replace("cp", "ck"), "ck") is None


@pytest.fixture
def journald() -> Iterator[None]:
    """The notification line on stderr, as without any logging configuration (pytest has one)."""
    logger, handler = logging.getLogger(NOTIFY_LOGGER), logging.lastResort
    assert handler is not None
    logger.addHandler(handler)
    yield
    logger.removeHandler(handler)


def test_the_text_of_an_object_is_not_an_id() -> None:
    class Text:
        def __str__(self) -> str:
            return GENERATED["cp"]

    assert generated_id(Text(), "cp") is None


def forged_payload(campaign: Any, checkpoint: Any) -> dict[str, object]:
    return notification_payload(
        Event("checkpoint_pending", 1.5, target=TARGET, campaign_id=campaign,
              checkpoint_id=checkpoint, gate="after_recon", counts={"items": 1},
              dedup=f"ck:{checkpoint}"), runner="vps-1", alias_of={TARGET: "t1"})


def delivered(payload: dict[str, object], capsys: pytest.CaptureFixture[str]) -> dict[str, str]:
    """What each of the three channels really sends."""
    capsys.readouterr()
    LogNotifier().send(payload)                        # (the fixture `journald`)
    bodies: list[bytes] = []

    def endpoint(request: httpx.Request) -> httpx.Response:
        bodies.append(request.read())
        return httpx.Response(200)

    client = httpx.Client(transport=httpx.MockTransport(endpoint), trust_env=False)
    WebhookNotifier("https://hooks.notify.example/x", token=None, timeout_s=1.0,
                    client=client).send(payload)
    server = Server()
    mailer(server).send(payload)
    (message,) = server.messages()
    return {"webhook": bodies[0].decode(), "email": message.get_content(),
            "subject": str(message["Subject"]), "log": capsys.readouterr().err}


@pytest.mark.parametrize("value", FORGED, ids=repr)
def test_a_forged_id_reaches_no_channel(
        capsys: pytest.CaptureFixture[str], journald: None, value: str) -> None:
    checkpoint = value.replace("cp", "ck")
    payload = forged_payload(value, checkpoint)
    assert payload["campaign_id"] is None and payload["checkpoint_id"] is None
    sent = delivered(payload, capsys)
    for channel in ("webhook", "email"):
        doc = json.loads(sent[channel])
        assert doc["campaign_id"] is None and doc["checkpoint_id"] is None
    assert '"campaign_id": null, "checkpoint_id": null' in sent["log"]
    assert sent["subject"] == "[bughunter vps-1] checkpoint_pending info t1"
    no_canary("".join(sent.values()))
    assert HEX not in "".join(sent.values()).lower()


def test_the_prefixes_are_not_interchangeable() -> None:
    payload = forged_payload(GENERATED["ck"], GENERATED["cp"])
    assert payload["campaign_id"] is None and payload["checkpoint_id"] is None


def test_a_generated_id_reaches_every_channel(
        capsys: pytest.CaptureFixture[str], journald: None) -> None:
    sent = delivered(forged_payload(GENERATED["cp"], GENERATED["ck"]), capsys)
    for channel in ("webhook", "email", "log"):
        assert GENERATED["cp"] in sent[channel] and GENERATED["ck"] in sent[channel]
    absent = forged_payload(None, None)
    assert absent["campaign_id"] is None and absent["checkpoint_id"] is None


def forge_ids(rig: _runner_rig.Rig, campaign: Any, checkpoints: list[Any]) -> tuple[str, list[str]]:
    """Rewrite the ids of the campaign's files; what they become once loaded (``str()``)."""
    tdir = rig.state / f"bughunter_{TARGET}"
    meta = json.loads((tdir / "campaign.json").read_text(encoding="utf-8"))
    shown_id = str(campaign)
    meta["id"] = campaign
    write(tdir / "campaign.json", json.dumps(meta))
    lines = [json.loads(x) for x in (tdir / "checkpoints.jsonl").read_text("utf-8").splitlines()]
    out = []
    for ck in checkpoints:
        out.append(json.dumps({**lines[-1], "id": ck, "campaign_id": shown_id}))
    write(tdir / "checkpoints.jsonl", "\n".join(out) + "\n")
    items = [json.loads(x) for x in (tdir / "campaign.jsonl").read_text("utf-8").splitlines()]
    write(tdir / "campaign.jsonl",
          "".join(json.dumps({**i, "campaign_id": shown_id}) + "\n" for i in items))
    return shown_id, [str(ck) for ck in checkpoints]


@pytest.fixture
def waiting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, journald: None
            ) -> _runner_rig.Rig:
    """The runner rig with the REAL log channel, a campaign with a pending checkpoint."""
    rig = _runner_rig.make_rig(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_runner_deps",
                        lambda cfg: replace(rig.deps(), notifier=LogNotifier()))
    _runner_rig.make_campaign(rig.state, TARGET, pending=True)
    return rig


def test_a_campaign_as_the_code_makes_it_is_notified_with_its_ids(
        waiting: _runner_rig.Rig, capsys: pytest.CaptureFixture[str]) -> None:
    store = CampaignStore(waiting.state / f"bughunter_{TARGET}")
    meta = store.load_meta()
    assert meta is not None
    ck = store.pending_checkpoint(meta.id)
    assert ck is not None
    seen = outcome(capsys, argv_of("run-once", str(make_config(waiting.tmp))))
    assert seen.code == 0 and f'"campaign_id": "{meta.id}", "checkpoint_id": "{ck.id}"' in seen.err


@pytest.mark.parametrize(("campaign", "checkpoint"), [
    (f"cp_{TARGET}", f"ck_{TARGET}"), (f"cp_{HEX}.{MARK}", f"ck_{HEX}.{MARK}"),
    (f"cp_{HEX}\n", f"ck_{HEX}\n"), ([MARK], [MARK]), ({MARK: 1}, {MARK: 1})], ids=repr)
def test_forged_files_end_to_end(
        waiting: _runner_rig.Rig, capsys: pytest.CaptureFixture[str], campaign: Any,
        checkpoint: Any) -> None:
    shown_cp, (shown_ck,) = forge_ids(waiting, campaign, [checkpoint])
    path = str(make_config(waiting.tmp))
    seen = outcome(capsys, argv_of("run-once", path))
    (line,) = [x for x in seen.err.splitlines() if "checkpoint_pending" in x]
    doc = json.loads(line.removeprefix("notify "))
    assert doc["campaign_id"] is None and doc["checkpoint_id"] is None and doc["alias"] == "t1"
    no_canary(seen.err)
    assert HEX not in seen.err
    # the local files and the operator's list keep the raw ids
    (event,) = [e for e in waiting.events() if e["event"] == "checkpoint_pending"]
    assert (event["campaign_id"], event["checkpoint_id"]) == (shown_cp, shown_ck)
    assert waiting.runner_json()["notified"] == [f"ck:{shown_ck}"]
    review = json.loads(outcome(capsys, [*argv_of("review", path), "--json"]).out)["queue"]
    assert [(e["campaign_id"], e["checkpoint_id"]) for e in review] == [(shown_cp, shown_ck)]


def test_two_forged_checkpoints_are_two_notifications(
        waiting: _runner_rig.Rig, capsys: pytest.CaptureFixture[str]) -> None:
    """The de-duplication is on the RAW id (filtered, both would be ``null``)."""
    forge_ids(waiting, f"cp_{MARK}", [f"ck_{MARK}1", f"ck_{MARK}2"])
    path = str(make_config(waiting.tmp))
    seen = outcome(capsys, argv_of("run-once", path))
    assert seen.err.count('"event": "checkpoint_pending"') == 2
    assert waiting.runner_json()["notified"] == [f"ck:ck_{MARK}1", f"ck:ck_{MARK}2"]
    again = outcome(capsys, argv_of("run-once", path))
    assert "checkpoint_pending" not in again.err            # and each only once
    no_canary(seen.err + again.err)


@pytest.mark.parametrize("planted", [f"cp_{HEX}.{MARK}", f"cp_{HEX}{MARK}", f"cp_{HEX}\n",
                                     f"ck_{HEX}", f"cp_{HEX.upper()}", f"cp_{HEX}0"], ids=repr)
def test_only_a_generated_campaign_id_is_on_stderr(
        rig: _unattended_rig.URig, capsys: pytest.CaptureFixture[str], planted: str) -> None:
    """L2: in the texts of the resume and in the notes of the engine."""
    assert rig.run(*_unattended_rig.RUN_FLAGS, "--gates", "before_hunt,before_report") == 10
    edit_campaign(rig, id=planted)
    seen = outcome(capsys, resume(rig, make_config(rig.tmp)))
    assert seen.code == 2 and seen.err.startswith("error: campaign <unknown> lacks the gate(s) ")
    no_canary(seen.err)
    assert HEX not in seen.err.lower() and seen.err.count("\n") == 1
    note = cli._UnattendedNotes(planted).format(logging.LogRecord(
        "bughunter.campaign", logging.INFO, "x", 1, "campaign %s: halted (%s)",
        (planted, "KILL_SWITCH"), None))
    assert note == "note: campaign <unknown>: halted (KILL_SWITCH)"
    assert cli._shown_id(planted) == "<unknown>" and cli._shown_id(GENERATED["cp"]) == (
        GENERATED["cp"])


DOCS_11 = {
    "packaging/systemd/README.md": [
        "`error: unexpected error (<Type>[, <ERRNO>], <file>.py:<line>)`",
        "`runner: unexpected error (…)`", "`events.py` = `events.jsonl`",
        "`state.py` = `runner.json`, `runner.lock`, `state.lock` or `STOP`", "`; check .env`",
        "**neutral aliases**", "neutral state root", "`ls -la`", "`df`"],
    "configs/runner.example.yaml": ["neutral", "BUGHUNTER_STATE_DIR"],
    "README.md": ["its type, its errno and the `file.py:line` of bughunter"],
}


@pytest.mark.parametrize("name", sorted(DOCS_11))
def test_the_docs_of_the_diagnostics(name: str) -> None:
    text = " ".join((TESTS.parent / name).read_text(encoding="utf-8").split()).replace("# ", "")
    for phrase in DOCS_11[name]:
        assert phrase in text, phrase
