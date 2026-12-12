"""S9-B.7 — harness E2E smoke for Pi, OpenCode and Qwen Code (PLAN §S9-B.3, S9-B.7; I223, I224,
I229).

None of the three harness binaries is installed (F4): what is proved is the REAL server, launched
with exactly the argv / env each shipped manifest produces under that harness's documented
expansion rules (hyp. 467), not the harness itself:

- I224 ``load_launch(harness, host_env)``: Pi expands ``${NAME}`` in ``env`` values only (an
  unknown one => ``""``, or kept literal: both variants, hyp. 469) and nothing but a leading
  ``~/`` in ``command`` / ``args``; OpenCode expands ``{env:NAME}`` in every string (unknown =>
  ``""``, ``$NAME`` literal), argv = ``command``; Qwen Code expands ``$NAME`` / ``${NAME}`` in
  every string, an unknown one kept as is (hyp. 470), argv = ``[command, *args]``.
- I229 ``argv[0]`` is replaced by the venv's real ``bughunter`` entry point (absent => FAIL), run
  as a real subprocess speaking newline-delimited JSON-RPC on stdio, child env = an isolated base
  {PATH, HOME / XDG_* in tmp, LANG} plus the manifest's expanded env and NOTHING else from the
  host (hyp. 468), CWD = a temporary workspace, bounded waits, killed at teardown. Two local
  listeners record every connection and ``User-Agent``: ``127.0.0.1:<p1>`` (the scope) and
  ``127.0.0.2:<p2>`` (out of scope, must see zero connection). No other address is ever used;
  the manifests' ``burp`` entry is never read by the launcher, hence never contacted.
- I223 the manifests themselves: strict JSON, ASCII, LF, final newline, object == §S9-B.3, no
  model / mutation string, UA == the Claude packaging literal, Burp on loopback over the
  harness's own HTTP transport, README.md and instructions.md present and non-empty.
"""

from __future__ import annotations

import json
import queue
import re
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import IO, Any, Literal

import pytest

from bughunter import config
from bughunter.cli import MCP_TARGET_MISSING

REPO = Path(__file__).resolve().parents[1]
PACKAGING = REPO / "packaging"
ENTRY = Path(sys.executable).parent / "bughunter"        # the venv's console-script
HARNESSES = ("pi", "opencode", "qwencode")
MANIFEST = {"pi": "mcp.json", "opencode": "opencode.json", "qwencode": "settings.json"}
TARGET_ENV = "BUGHUNTER_" + "TARGET"
UA_ENV = "BUGHUNTER_" + "USER_AGENT"
UA = "bughunter-research/1.0 (authorized testing)"
BURP = "http://127.0.0.1:9876/mcp"
EXPECTED: dict[str, dict[str, Any]] = {          # PLAN §S9-B.3, retyped ON PURPOSE
    "pi": {"$schema": "https://pi.dev/schemas/mcp.schema.json", "mcpServers": {
        "bughunter": {"command": "bughunter", "args": ["mcp", "serve"],
                      "env": {TARGET_ENV: "${BUGHUNTER_TARGET}", UA_ENV: UA}},
        "burp": {"type": "http", "url": BURP}}},
    "opencode": {"$schema": "https://opencode.ai/config.json", "mcp": {"servers": {
        "bughunter": {"type": "local",
                      "command": ["bughunter", "mcp", "serve", "{env:BUGHUNTER_TARGET}"],
                      "environment": {UA_ENV: UA}},
        "burp": {"type": "remote", "url": BURP, "oauth": False}}}},
    "qwencode": {"mcpServers": {
        "bughunter": {"command": "bughunter", "args": ["mcp", "serve", "${BUGHUNTER_TARGET}"],
                      "env": {UA_ENV: UA}},
        "burp": {"httpUrl": BURP}}},
}
TARGET = "127.0.0.1"                 # itself an asset: a create=True slip would derive a scope
WORKSPACE = (f"{config.WORKSPACES_DIR_NAME}/"   # S10-WS default, no BUGHUNTER_STATE_DIR
             f"{config.WORKSPACE_PREFIX}{config.safe_target_name(TARGET)}")
SCOPE_UA = "smoke-scope-ua/4.2 (+S4)"
CANARY = "UACANARY9z"
BAD_UA = f"{CANARY}\r\nX-Injected: 1"
NO_SCOPE = "error: mcp serve refuses to start without a loaded scope.\n"
UA_ENV_LINE = ("error: invalid config file $BUGHUNTER_USER_AGENT: environment variable must be "
               "1 to 256 printable ASCII characters\n")
WAIT = 20.0                          # seconds: per JSON-RPC reply and per process exit

Env = dict[str, str]
PiUnknown = Literal["empty", "literal"]


# --- the loader (I224) ------------------------------------------------------------------------

_PI_VAR = re.compile(r"\$\{(\w+)\}")
_OPENCODE_VAR = re.compile(r"\{env:([^}]+)\}")
_QWEN_VAR = re.compile(r"\$(?:(\w+)|\{([^}]+)\})")


def _pi_tilde(value: str, host_env: Mapping[str, str]) -> str:
    return host_env.get("HOME", "") + value[1:] if value.startswith("~/") else value


def _pi(entry: Mapping[str, Any], host_env: Mapping[str, str],
        unknown: PiUnknown) -> tuple[list[str], Env]:
    def var(m: re.Match[str]) -> str:
        if m.group(1) in host_env:
            return host_env[m.group(1)]
        return "" if unknown == "empty" else m.group(0)

    argv = [_pi_tilde(s, host_env) for s in [entry["command"], *entry.get("args", [])]]
    return argv, {k: _PI_VAR.sub(var, v) for k, v in entry.get("env", {}).items()}


def _opencode(entry: Mapping[str, Any], host_env: Mapping[str, str]) -> tuple[list[str], Env]:
    def sub(value: str) -> str:
        return _OPENCODE_VAR.sub(lambda m: host_env.get(m.group(1), ""), value)

    return ([sub(s) for s in entry["command"]],
            {k: sub(v) for k, v in entry.get("environment", {}).items()})


def _qwen(entry: Mapping[str, Any], host_env: Mapping[str, str]) -> tuple[list[str], Env]:
    def sub(value: str) -> str:
        return _QWEN_VAR.sub(
            lambda m: host_env.get(m.group(1) or m.group(2), m.group(0)), value)

    return ([sub(s) for s in [entry["command"], *entry.get("args", [])]],
            {k: sub(v) for k, v in entry.get("env", {}).items()})


def launch_of(harness: str, manifest: Mapping[str, Any], host_env: Mapping[str, str], *,
              pi_unknown: PiUnknown = "empty") -> tuple[list[str], Env]:
    """``(argv, env)`` the harness derives from the ``bughunter`` entry of ``manifest`` (the
    ``burp`` entry is never read)."""
    if harness == "pi":
        return _pi(manifest["mcpServers"]["bughunter"], host_env, pi_unknown)
    if harness == "opencode":
        return _opencode(manifest["mcp"]["servers"]["bughunter"], host_env)
    assert harness == "qwencode", harness
    return _qwen(manifest["mcpServers"]["bughunter"], host_env)


def manifest_path(harness: str) -> Path:
    return PACKAGING / harness / MANIFEST[harness]


def load_launch(harness: str, host_env: Mapping[str, str], *,
                pi_unknown: PiUnknown = "empty") -> tuple[list[str], Env]:
    manifest = json.loads(manifest_path(harness).read_text(encoding="utf-8"))
    return launch_of(harness, manifest, host_env, pi_unknown=pi_unknown)


def test_i224_pi_expands_env_values_only_and_a_leading_tilde() -> None:
    manifest = {"mcpServers": {"bughunter": {
        "command": "~/bin/bughunter", "args": ["${X}", "$X", "~/w", "a~/b", "~x/y", "~"],
        "env": {"A": "${X}", "B": "pre-${X}-${NOPE}", "C": "$X", "D": "{env:X}", "E": "~/e"}}}}
    host = {"X": "ex", "HOME": "/home/h"}
    argv, env = launch_of("pi", manifest, host)
    assert argv == ["/home/h/bin/bughunter", "${X}", "$X", "/home/h/w", "a~/b", "~x/y", "~"]
    assert env == {"A": "ex", "B": "pre-ex-", "C": "$X", "D": "{env:X}", "E": "~/e"}
    assert launch_of("pi", manifest, host, pi_unknown="literal")[1]["B"] == "pre-ex-${NOPE}"


def test_i224_opencode_expands_env_braces_everywhere_unknown_empty() -> None:
    manifest = {"mcp": {"servers": {"bughunter": {
        "command": ["{env:X}", "{env:NOPE}", "$X", "${X}", "a{env:X}b", "~/c"],
        "environment": {"A": "{env:X}", "B": "{env:NOPE}", "C": "$X"}}}}}
    argv, env = launch_of("opencode", manifest, {"X": "ex", "HOME": "/home/h"})
    assert argv == ["ex", "", "$X", "${X}", "aexb", "~/c"]
    assert env == {"A": "ex", "B": "", "C": "$X"}


def test_i224_qwen_expands_dollar_forms_everywhere_unknown_literal() -> None:
    manifest = {"mcpServers": {"bughunter": {
        "command": "$CMD", "args": ["$X", "${X}", "${NOPE}", "$NOPE", "{env:X}", "a${X}b"],
        "env": {"A": "${X}", "B": "$NOPE", "C": "{env:X}"}}}}
    argv, env = launch_of("qwencode", manifest, {"X": "ex", "CMD": "bh"})
    assert argv == ["bh", "ex", "ex", "${NOPE}", "$NOPE", "{env:X}", "aexb"]
    assert env == {"A": "ex", "B": "$NOPE", "C": "{env:X}"}


@pytest.mark.parametrize("harness", HARNESSES)
def test_i224_the_shipped_manifests_launch_as_documented(harness: str) -> None:
    with_target = load_launch(harness, {TARGET_ENV: "lab", "HOME": "/home/h"})
    without = load_launch(harness, {"HOME": "/home/h"})
    expected = {
        "pi": ((["bughunter", "mcp", "serve"], {TARGET_ENV: "lab", UA_ENV: UA}),
               (["bughunter", "mcp", "serve"], {TARGET_ENV: "", UA_ENV: UA})),
        "opencode": ((["bughunter", "mcp", "serve", "lab"], {UA_ENV: UA}),
                     (["bughunter", "mcp", "serve", ""], {UA_ENV: UA})),
        "qwencode": ((["bughunter", "mcp", "serve", "lab"], {UA_ENV: UA}),
                     (["bughunter", "mcp", "serve", "${BUGHUNTER_TARGET}"], {UA_ENV: UA})),
    }[harness]
    assert (with_target, without) == expected
    if harness == "pi":
        assert load_launch(harness, {}, pi_unknown="literal")[1][TARGET_ENV] == (
            "${BUGHUNTER_TARGET}")


# --- the manifests (I223) ---------------------------------------------------------------------

def _strict(text: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in items]
        assert len(keys) == len(set(keys)), f"duplicate key in {keys}"
        return dict(items)

    def constant(name: str) -> Any:
        raise AssertionError(f"non-JSON constant {name}")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def _claude_ua() -> str:
    claude = json.loads((PACKAGING / "claude" / ".mcp.json").read_text(encoding="utf-8"))
    value = claude["mcpServers"]["bughunter"]["env"][UA_ENV]
    assert isinstance(value, str)
    return value


@pytest.mark.parametrize("harness", HARNESSES)
def test_i223_the_manifest_is_the_frozen_one(harness: str) -> None:
    raw = manifest_path(harness).read_bytes()
    assert raw.isascii() and b"\r" not in raw and raw.endswith(b"\n")
    text = raw.decode("ascii")
    obj = _strict(text)
    assert obj == EXPECTED[harness]
    for banned in ("--model", ".yaml", "model_card", "--enable-mutation"):
        assert banned not in text, banned
    servers = obj["mcp"]["servers"] if harness == "opencode" else obj["mcpServers"]
    assert set(servers) == {"bughunter", "burp"}
    bughunter, burp = servers["bughunter"], servers["burp"]
    env = bughunter["environment" if harness == "opencode" else "env"]
    assert env[UA_ENV] == _claude_ua() == UA
    assert {"pi": {"type": "http", "url": BURP},
            "opencode": {"type": "remote", "url": BURP, "oauth": False},
            "qwencode": {"httpUrl": BURP}}[harness] == burp
    assert BURP.startswith("http://127.0.0.1:")
    for doc in ("README.md", "instructions.md"):
        assert (PACKAGING / harness / doc).read_text(encoding="utf-8").strip(), doc


# --- the rig (I229) ---------------------------------------------------------------------------

class Listener:
    """A local HTTP server recording each accepted connection and each request's UA."""

    def __init__(self, host: str) -> None:
        assert host in ("127.0.0.1", "127.0.0.2"), host       # loopback ONLY, never a target
        self.connections = 0
        self.agents: list[str | None] = []
        outer = self

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def verify_request(self, request: Any, client_address: Any) -> bool:
                outer.connections += 1
                return True

        class Handler(BaseHTTPRequestHandler):
            def _answer(self) -> None:
                outer.agents.append(self.headers.get("User-Agent"))
                body = b"<html><head><title>smoke</title></head></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _answer

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib name
                return

        self.server = Server((host, 0), Handler)
        self.port = int(self.server.server_address[1])
        self.url = f"http://{host}:{self.port}/"
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(WAIT)


@dataclass
class Rig:
    home: Path
    cwd: Path
    inside: Listener
    outside: Listener

    def host_env(self, *, target: bool = True) -> Env:
        """The harness's own environment, used ONLY to expand the manifest."""
        return {"HOME": str(self.home), **({TARGET_ENV: TARGET} if target else {})}

    def child(self, harness: str, *, target: bool = True, pi_unknown: PiUnknown = "empty",
              ua: str | None = None) -> tuple[list[str], Env]:
        argv, manifest_env = load_launch(harness, self.host_env(target=target),
                                         pi_unknown=pi_unknown)
        assert argv[0] == "bughunter", argv
        assert ENTRY.is_file(), f"venv entry point missing: {ENTRY}"     # FAIL, never skip
        if harness == "pi":                       # the target comes from the env: the S9-B.4 glue
            assert argv[1:] == ["mcp", "serve"] and TARGET_ENV in manifest_env
        if ua is not None:
            manifest_env[UA_ENV] = ua
        base = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "LANG": "C.UTF-8",
                **{f"XDG_{k}_HOME": str(self.home / f"xdg-{k.lower()}")
                   for k in ("CONFIG", "STATE", "DATA", "CACHE")}}
        env = {**base, **manifest_env}
        assert set(env) == set(base) | set(manifest_env)
        assert not [k for k in env if "proxy" in k.lower()]
        assert not [k for k in env if k.startswith("BUGHUNTER_")
                    and k not in (TARGET_ENV, UA_ENV)]
        return [str(ENTRY), *argv[1:]], env

    def write_scope(self, *, user_agent: str | None = None) -> None:
        body: dict[str, object] = {"assets": [self.inside.url], "exclusions": []}
        if user_agent is not None:
            body["user_agent"] = user_agent
        path = self.cwd / WORKSPACE / "scope.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(body), encoding="utf-8")

    def refused(self, argv: list[str], env: Env) -> tuple[int, str, str]:
        """Run to completion, an ``initialize`` offered on stdin (it must never be answered)."""
        done = subprocess.run(argv, env=env, cwd=self.cwd, input=_line(_init(1)),
                              capture_output=True, text=True, encoding="utf-8", timeout=WAIT)
        return done.returncode, done.stdout, done.stderr


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    home, cwd = tmp_path / "home", tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    inside, outside = Listener("127.0.0.1"), Listener("127.0.0.2")
    try:
        yield Rig(home, cwd, inside, outside)
    finally:
        inside.close()
        outside.close()


def _line(message: Mapping[str, Any]) -> str:
    return json.dumps(message) + "\n"


def _init(rid: int) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "s9b-smoke", "version": "0"}}}


class Session:
    """One live ``bughunter mcp serve``: a request, then its reply line within :data:`WAIT`."""

    def __init__(self, argv: list[str], env: Env, cwd: Path) -> None:
        self.proc = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, encoding="utf-8")
        self.replies: queue.Queue[str | None] = queue.Queue()
        self.err: list[str] = []
        assert self.proc.stdout is not None and self.proc.stderr is not None
        self.pumps = [threading.Thread(target=self._pump, args=(self.proc.stdout,), daemon=True),
                      threading.Thread(target=self._drain, args=(self.proc.stderr,), daemon=True)]
        for pump in self.pumps:
            pump.start()

    def _pump(self, stream: IO[str]) -> None:
        for line in stream:
            self.replies.put(line)
        self.replies.put(None)

    def _drain(self, stream: IO[str]) -> None:
        self.err.extend(stream)

    def send(self, message: Mapping[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(_line(message))
        self.proc.stdin.flush()

    def request(self, rid: int, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": dict(params)})
        try:
            line = self.replies.get(timeout=WAIT)
        except queue.Empty:
            raise AssertionError(f"no reply to {method} within {WAIT}s") from None
        assert line is not None, f"server exited: {''.join(self.err)}"
        reply: dict[str, Any] = json.loads(line)
        assert reply.get("id") == rid and "error" not in reply, reply
        return reply

    def call(self, rid: int, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = self.request(
            rid, "tools/call", {"name": tool, "arguments": dict(arguments)})["result"]
        return result

    def finish(self) -> tuple[int, str]:
        """EOF on stdin => the server stops; ``(returncode, stderr)``; no stray stdout."""
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        code = self.proc.wait(timeout=WAIT)
        for pump in self.pumps:
            pump.join(WAIT)
        assert self.replies.get(timeout=WAIT) is None
        return code, "".join(self.err)

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=WAIT)


@contextmanager
def serving(argv: list[str], env: Env, cwd: Path) -> Iterator[Session]:
    session = Session(argv, env, cwd)
    try:
        yield session
    finally:
        session.kill()


def _text(result: Mapping[str, Any]) -> str:
    return "".join(str(c.get("text", "")) for c in result.get("content", []))


# --- (S1)-(S6) per harness (I229) -------------------------------------------------------------

@pytest.mark.parametrize("harness", HARNESSES)
def test_s1_no_scope_or_no_target_refuses_and_creates_nothing(rig: Rig, harness: str) -> None:
    code, out, err = rig.refused(*rig.child(harness))
    assert (code, out) == (2, "") and err.startswith(NO_SCOPE)
    assert list(rig.cwd.iterdir()) == []

    code, out, err = rig.refused(*rig.child(harness, target=False))
    assert (code, out) == (2, "")
    if harness == "qwencode":     # the literal ${BUGHUNTER_TARGET} names an absent workspace
        assert err.startswith(NO_SCOPE)
    else:                         # Pi: env "" ; OpenCode: positional "" => the S9-B.4 glue
        assert err == MCP_TARGET_MISSING + "\n"
    if harness == "pi":                          # hyp. 469: an unknown ${VAR} kept literal
        code, out, err = rig.refused(*rig.child(harness, target=False, pi_unknown="literal"))
        assert (code, out) == (2, "") and err.startswith(NO_SCOPE)
    assert list(rig.cwd.iterdir()) == []
    assert (rig.inside.connections, rig.outside.connections) == (0, 0)


@pytest.mark.parametrize("harness", HARNESSES)
def test_s2_s3_s5_serves_lists_probes_with_the_manifest_ua_and_refuses_out_of_scope(
        rig: Rig, harness: str) -> None:
    rig.write_scope()
    with serving(*rig.child(harness), rig.cwd) as session:
        init = session.request(1, "initialize", _init(1)["params"])["result"]
        assert init["serverInfo"]["name"] == "bughunter"
        session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = session.request(2, "tools/list", {})["result"]["tools"]
        names = {t["name"] for t in tools}
        assert {"status", "recon", "http_probe", "idor_probe"} <= names       # (S2)
        assert "auth_login" not in names

        inside = session.call(3, "http_probe", {"url": rig.inside.url})       # (S3)
        assert inside.get("isError") is False, inside
        assert "200" in _text(inside)
        assert rig.inside.agents == [UA]

        outside = session.call(4, "http_probe", {"url": rig.outside.url})     # (S5)
        assert outside.get("isError") is True and "OUT_OF_SCOPE" in _text(outside), outside
        code, err = session.finish()
    assert code == 0, err
    assert f"bughunter mcp: target={TARGET} " in err
    assert (rig.outside.connections, rig.outside.agents) == (0, [])
    assert (rig.inside.connections, rig.inside.agents) == (1, [UA])


@pytest.mark.parametrize("harness", HARNESSES)
def test_s4_a_scope_user_agent_beats_the_manifest_one(rig: Rig, harness: str) -> None:
    rig.write_scope(user_agent=SCOPE_UA)
    with serving(*rig.child(harness), rig.cwd) as session:
        session.request(1, "initialize", _init(1)["params"])
        result = session.call(2, "http_probe", {"url": rig.inside.url})
        assert result.get("isError") is False, result
        code, err = session.finish()
    assert code == 0, err
    assert rig.inside.agents == [SCOPE_UA]
    assert rig.outside.connections == 0


@pytest.mark.parametrize("harness", HARNESSES)
def test_s6_an_injected_env_ua_refuses_to_start_without_echoing_it(
        rig: Rig, harness: str) -> None:
    rig.write_scope()
    started = time.monotonic()
    assert rig.refused(*rig.child(harness, ua=BAD_UA)) == (2, "", UA_ENV_LINE)
    assert time.monotonic() - started < WAIT
    assert (rig.inside.connections, rig.outside.connections) == (0, 0)
    assert CANARY not in "".join(p.read_text(encoding="utf-8", errors="replace")
                                 for p in (rig.cwd / WORKSPACE).rglob("*") if p.is_file())
