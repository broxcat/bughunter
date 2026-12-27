"""RE1 — every emitted finding carries a TYPED proof, replayable or declared not replayable
(PLAN §RE1, invariants I799–I814).

Offline and deterministic: one in-process vulnerable server on ``httpx.MockTransport``, a REAL
guard and a REAL ``HttpClient``, a virtual clock for every elapsed time, no network, no model
(a scripted provider drives the real tool loop). ``Server.fixed`` turns every flaw off while
every status stays what it was: a replay must then answer ``not_reproduced``.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import itertools
import json
import re
import subprocess
import time
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode

import httpx
import pytest

import bughunter.tools.http as http_mod
import bughunter.tools.proof as proof_mod
import bughunter.tools.replay as replay_mod
from bughunter.campaign.transitions import transition
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.mcp import McpServer
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory, ValidatorVerdict
from bughunter.memory.ledger import identity_param, solo_dedup_key
from bughunter.memory.replay import (
    MODEL_KINDS,
    PROBE_KINDS,
    REASONS,
    REPLAY_SCHEMA,
    STATE_KINDS,
    InjectedParam,
    ReplayProof,
    ReplayStep,
    proven_location,
    proven_param,
)
from bughunter.memory.views import group_findings
from bughunter.orchestrator.autohunt import _DECIDE_HUNT, build_probe, synth_point
from bughunter.orchestrator.pipeline import (
    CsrfPoint,
    JwtPoint,
    SqliPoint,
    SqliSetter,
    hunt_csrf_one,
    hunt_idor_one,
    hunt_jwt_one,
)
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.security import Halt, HaltSource, KillSwitch, ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import (
    Exchange,
    Identity,
    RunCtx,
    SentRequest,
    SessionStore,
    ToolResult,
    whitespace_token_count,
)
from bughunter.tools.emit_finding import EmitFinding, _proven_url
from bughunter.tools.http import HttpClient
from bughunter.tools.proof import (
    MANY_INPUTS,
    NOT_RECORDED,
    OTHER_TARGET,
    OTHER_TRIAL,
    Sent,
    build_proof,
    carries_secret,
    differing_param,
    masked_url,
    model_proof,
    record_exchange,
    sensitive_url,
    unsent_proof,
)
from bughunter.tools.recon.http_fetch import HttpFetch
from bughunter.tools.recon.http_probe import HttpProbe
from bughunter.tools.replay import CONTROL_ROLES, EVALUATORS, replay_proof
from bughunter.tools.vuln import (
    cmdi_probe,
    cors_probe,
    nosqli_probe,
    open_redirect_probe,
    path_traversal_probe,
    sqli_probe,
    ssti_probe,
    xss_probe,
)
from bughunter.tools.vuln.idor_probe import IdorProbe
from bughunter.tools.vuln.jwt_probe import JwtProbe, build_variants
from bughunter.tools.vuln.sqli_probe import SqliProbe
from test_campaign_transitions import _item
from test_hunter_toolbelt import E2E_TARGET, OBS_PREFIX, first_line_handle, run_free_hunt
from test_mcp_server import _call as mcp_call
from test_mcp_server import _runtime as mcp_runtime
from test_pipeline import _deps

REPO = Path(__file__).resolve().parents[1]
BASE = "https://t.test"
UA = "re1-test/1.0"
MARK = "bhxMARK1"
AWS = "AKIAABCDEFGHIJKLMNOP"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
OPAQUE = "hunter2SECRET"
BOB = "bobtoken123"
CONFIRMED = ValidatorVerdict(verdict="CONFIRMED", independent=True, model_id="v",
                             evidence_ref="raw/verdict")


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BUGHUNTER_KILL_FILE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))


# === rig ======================================================================================

@dataclass
class Got:
    """One request RECEIVED by the server, and what it answered."""

    method: str
    url: str
    body: bytes
    headers: dict[str, str]
    status: int = 0
    reply: bytes = b""

    def key(self) -> tuple[object, ...]:
        return self.method, self.url, self.body, tuple(sorted(self.headers.items()))


@dataclass
class Server:
    """Every flaw the probes look for, each with a FILTER that makes the first variant lose."""

    now: float = 1024.0      # seconds; tests add binary fractions, so no rounding
    fixed: bool = False
    stored: str = ""
    log: list[Got] = field(default_factory=list)
    lag: dict[str, float] = field(default_factory=dict)      # url substring -> extra seconds
    status: dict[str, int] = field(default_factory=dict)     # url / body substring -> status
    raises: type[httpx.TransportError] | None = None
    echo: tuple[str, ...] = ()                               # more paths that answer like /echo

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if self.raises is not None:
            raise self.raises("down")
        seen = str(req.url) + "\n" + req.content.decode("utf-8", errors="replace")
        self.now += sum(s for needle, s in self.lag.items() if needle in unquote(seen))
        status = next((s for needle, s in self.status.items() if needle in unquote(seen)), None)
        resp = self._answer(req) if status is None else httpx.Response(status, text="x")
        self.log.append(Got(req.method, str(req.url), req.content, dict(req.headers),
                            resp.status_code, resp.content))
        return resp

    def _answer(self, req: httpx.Request) -> httpx.Response:
        path, flawed = req.url.path, not self.fixed
        fields: dict[str, Any] = dict(parse_qsl(req.url.query.decode(), keep_blank_values=True))
        if req.method != "GET":
            text = req.content.decode()
            fields |= (json.loads(text) if "json" in req.headers.get("content-type", "")
                       else dict(parse_qsl(text, keep_blank_values=True)))
        value = next((fields[k] for k in ("q", "password", "password2") if k in fields),
                     "")
        text = value if isinstance(value, str) else json.dumps(value)

        def html(body: str, code: int = 200, **headers: str) -> httpx.Response:
            return httpx.Response(code, headers={"content-type": "text/html", **headers},
                                  text=body)

        if path == "/cmdi":
            ran = flawed and "|" in text
            return html("out " + " ".join(cmdi_probe.compute_markers(text) if ran else []))
        if path == "/ssti":
            ran = flawed and "${" in text
            return html("out " + " ".join(ssti_probe.evaluate_template(text) if ran else []))
        if path == "/xss" or path in {unquote(p[4]) for p in SECRET_PLACES}:
            shown = text.replace("<", "&lt;") if text.startswith("<") else text
            return html(f"<p>{shown}</p>" if flawed else "<p>ok</p>")
        if path == "/sqle":
            return html("You have an error in your SQL syntax" if flawed and "'" in text
                        else "row")
        if path == "/sqlb":
            # the single-quote variant is filtered (both of its sides answer the base page)
            none = flawed and "1=2" in text
            return html("none" if none else "row " * 50)
        if path == "/sqlt":
            self.now += 2.0 if flawed and "SLEEP(2)" in text else 0.0
            return html("x")
        if path == "/store":
            self.stored = text
            return html("saved")
        if path == "/reader":
            wide = flawed and "'1'='1" in self.stored
            return html("<li>row</li>" * 9 if wide else "<p>nothing</p>")
        if path == "/reader-err":
            return html("You have an error in your SQL syntax" if flawed and "'" in self.stored
                        else "fine")
        if path == "/redir":
            follows = flawed and not text.startswith("https:")
            return httpx.Response(302, headers={"location": text if follows else "/home"})
        if path == "/robots.txt":
            return html("User-agent: *")
        if path == "/file":
            return html("User-agent: *" if flawed and text == "../../robots.txt" else "absent")
        if path == "/nosql":
            wide = flawed and ("q[$ne]" in fields or "password[$ne]" in fields or '"$ne"' in text)
            return html("item " * 20 if wide else "")
        if path == "/cors":
            origin = req.headers.get("origin")
            return html("c", **({"access-control-allow-origin": origin,
                                 "access-control-allow-credentials": "true"}
                                if origin and flawed else {}))
        if path.startswith("/obj/"):
            auth = req.headers.get("authorization", "")
            mine = {"/obj/1": JWT, "/obj/2": BOB}[path] in auth
            if not auth:
                return html("", 401)
            return html("object " + path) if flawed or mine else html("", 403)
        if path == "/jwt":
            auth = req.headers.get("authorization", "").removeprefix("Bearer ")
            lax = flawed and auth.startswith(JWT.split(".")[0] + ".")   # alg:none is refused
            return html("me") if lax or auth == JWT else html("", 401)
        if path == "/csrf":
            return html("CHANGED" if "email" in fields else
                        '<input name="email" value="victim@x.test">'
                        f'<input type="hidden" name="csrf_token" value="{OPAQUE}">')
        if path == "/toggle":
            return html("T" * 40 if text == "on" else "F" * 10)
        if path == "/echo" or path in self.echo:
            return html(unquote(str(req.url)) + req.content.decode())
        if path == "/typed":               # ``a`` sent as TEXT, or an injected ``b``
            leaf = fields["u"]
            hit = isinstance(leaf["a"], str) or leaf["b"] == "1 or 1"
            return html("Y" * 40 if flawed and hit else "n")
        if path == "/gate":                # echoes ``q`` only when ``z`` is 1
            return html(text if fields.get("z") == "1" else "closed")
        if path == "/slow":
            self.now += 0.5 if flawed and text == "zz" else 0.0
            return html("x")
        return html("missing", 404)


class Rig:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.server = Server()
        monkeypatch.setattr(http_mod, "time", SimpleNamespace(monotonic=lambda: self.server.now))
        self.guard = self.make_guard("t.test")
        self.http = self.client(self.guard)
        self.sessions = SessionStore()
        self.sessions.set(Identity("alice", {"Authorization": f"Bearer {JWT}",
                                             "Cookie": f"sid={OPAQUE}"}))
        self.sessions.set(Identity("bob", {"Authorization": f"Bearer {BOB}"}))
        self.tmp = tmp_path
        self.memory = Memory(tmp_path / "ws")
        self.ctx = self.new_ctx()

    @staticmethod
    def make_guard(host: str, *, halts: HaltSource | None = None) -> ScopeGuard:
        return ScopeGuard([detect_scope_asset(host)],
                          ExecutionPolicy(required_user_agent=UA, requests_per_second=100_000),
                          halts=halts)

    def client(self, guard: ScopeGuard) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=httpx.MockTransport(self.server)),
                          sleep=lambda _s: None)

    def new_ctx(self) -> RunCtx:
        return RunCtx("t", self.tmp / "ws" / "raw", 4000, whitespace_token_count)

    def replay(self, proof: ReplayProof | None, **over: Any) -> replay_mod.ReplayOutcome:
        guard = over.get("guard", self.guard)
        return replay_proof(proof, over.get("http", self.http), guard, self.new_ctx(),
                            over.get("sessions", self.sessions))

    def findings(self) -> list[Finding]:
        """Read back from the DISK, by a fresh reader."""
        return Memory(self.tmp / "ws").findings()

    # -- model path, tools called directly ---------------------------------------------------
    def fetch(self, url: str, body: dict[str, Any] | None = None, ctype: str = "form") -> str:
        args: dict[str, Any] = {"url": url}
        if body is not None:
            args |= {"method": "POST", "content_type": ctype, "body": body}
        res = HttpFetch(self.http).run(args, self.guard, self.ctx)
        assert res.raw_ref, res.summary
        return str(res.facts["evidence_ref"])

    def emit(self, url: str, signal: dict[str, Any], *, ctx: RunCtx | None = None,
             **args: Any) -> ToolResult:
        return EmitFinding(self.memory).run(
            {"title": "Reflected marker", "url": url, "family": "xss", "signal": signal, **args},
            self.guard, ctx or self.ctx)

    def reflected(self, query: str = "q", *, path: str = "/xss", marker: str = MARK,
                  extra: str = "", **args: Any) -> ToolResult:
        """Fetch baseline + marker on ``?<query>=…`` then emit."""
        base, test = (f"{BASE}{path}?{query}={v}{extra}" for v in ("a", marker))
        sig = marker_signal(self.fetch(test), self.fetch(base), marker)
        return self.emit(args.pop("url", BASE + path), sig, **args)

    def found(self, result: ToolResult) -> Finding:
        return {f.id: f for f in self.findings()}[result.facts["finding_id"]]

    def ledger_bytes(self) -> str:
        return "".join(p.read_text("utf-8") for p in (self.tmp / "ws").glob("*.jsonl"))

    def validate(self, finding: Finding) -> Finding:
        return self.memory.add_finding(
            replace(finding, ts="", status="validated", validator=CONFIRMED))


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path, monkeypatch)


def marker_signal(response: str, baseline: str, marker: str = MARK) -> dict[str, Any]:
    return {"kind": "marker_raw_reflection", "marker": marker, "response_ref": response,
            "baseline_ref": baseline}


def proof_of(finding: Finding) -> ReplayProof:
    assert finding.evidence.replay is not None
    return finding.evidence.replay


class Script:
    """A provider that plays fixed tool calls, then ``final``."""

    def __init__(self, *calls: tuple[str, dict[str, Any]]) -> None:
        self.calls = list(calls)

    def complete(self, req: CompletionRequest) -> CompletionResult:
        del req
        tool, args = self.calls.pop(0) if self.calls else ("final", {"summary": "done"})
        return CompletionResult(text=json.dumps({"action": {"tool": tool, "args": args}}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


# === the probe table of §RE1.4, one row per transport ==========================================

@dataclass(frozen=True)
class Case:
    id: str
    family: str
    path: str
    kind: str
    roles: tuple[str, ...]
    param: tuple[str, str]             # (name, location)
    expect: frozenset[str] = frozenset()
    via: str = "query"                 # query | form | body
    identity: str | None = None
    args: Mapping[str, Any] = field(default_factory=dict)


TWO = ("baseline", "test")
FIVE = ("baseline", "true", "false", "true", "false")
_FAMILIES: list[tuple[str, str, str, tuple[str, ...], frozenset[str]]] = [
    ("cmdi", "/cmdi", "computed_marker", TWO, frozenset({"marker"})),
    ("ssti", "/ssti", "computed_marker", TWO, frozenset({"marker"})),
    ("xss", "/xss", "markup_reflection", TWO, frozenset({"needle"})),
    ("sqli", "/sqle", "sql_error", TWO, frozenset({"engine"})),
    ("sqli", "/sqlb", "sql_boolean", FIVE,
     frozenset({"base_value", "true_value", "false_value"})),
    ("open_redirect", "/redir", "offsite_redirect", TWO, frozenset({"host"})),
    ("path_traversal", "/file", "file_equality", ("reference", *TWO), frozenset()),
    ("nosqli", "/nosql", "operator_differential", FIVE, frozenset()),
]
CASES = [
    Case(f"{kind}-{via}", family, path, kind, roles,
         ("q", {"query": "query", "form": "form", "body": "json"}[via]), expect, via,
         identity="alice" if via == "query" else None)
    for family, path, kind, roles, expect in _FAMILIES
    for via in ("query", "form", "body")
    if not (family == "nosqli" and via == "form")     # the probe has no form mode
] + [
    Case("sql_timing", "sqli", "/sqlt", "sql_timing", ("baseline", "control", "slow"),
         ("q", "query"), frozenset({"sleep_seconds"}), args={"enable_timing": True}),
    Case("cors_reflection", "cors", "/cors", "cors_reflection",
         ("baseline", "origin_1", "origin_2"), ("Origin", "header"), identity="alice"),
    Case("cross_user_read", "idor", "/obj/{id}", "cross_user_read",
         ("self_own", "self_other", "other_own", "anon_other"), ("id", "path")),
    Case("jwt_unverified", "jwt", "/jwt", "jwt_unverified", ("valid", "no_token", "broken"),
         ("Authorization", "header"), identity="alice"),
]
CASE_IDS = [c.id for c in CASES]
BY_ID = {c.id: c for c in CASES}


def probe_of(rig: Rig, case: Case) -> tuple[Any, dict[str, Any]]:
    if case.family == "idor":
        return IdorProbe(rig.http, rig.sessions), {
            "url_template": BASE + case.path, "id_self": 1, "id_other": 2,
            "identity_self": "alice", "identity_other": "bob"}
    args: dict[str, Any] = {"url": BASE + case.path, "param": "q", "identity": case.identity,
                            **case.args}
    if case.family == "jwt":
        return JwtProbe(rig.http, rig.sessions), args
    if case.via != "query":
        args["method"] = "POST"
        args["json_body"] = case.via == "body"
    if case.family == "nosqli" and case.via == "body":
        args["body"] = '{"size": 5}'
    if case.family == "path_traversal":
        args["known_file"] = "/robots.txt"
    if case.kind == "sql_timing":
        return SqliProbe(rig.http, rig.sessions, sleep_seconds=2,
                         monotonic=lambda: rig.server.now), args
    return build_probe(case.family, rig.http, rig.sessions), args  # type: ignore[arg-type]


def run_probe(rig: Rig, case: Case, **over: Any) -> ToolResult:
    probe, args = probe_of(rig, case)
    result = probe.run({**args, **over}, rig.guard, rig.ctx)
    assert isinstance(result, ToolResult)
    return result


def model_deps(rig: Rig, *calls: tuple[str, dict[str, Any]]) -> Any:
    deps, _, _, http = _deps(rig.tmp)
    http.close()
    tools, specs = build_runtime_tools(rig.http, rig.sessions, include_csrf=True,
                                       include_jwt=True)
    return replace(deps, provider=Script(*calls), guard=rig.guard, ctx=rig.ctx,
                   memory=rig.memory, tools=tools, tool_specs=specs)


def endpoint(rig: Rig, case: Case) -> Endpoint:
    return rig.memory.add_endpoint(Endpoint(
        id=rig.memory.new_id("ep"), ts="", method="GET" if case.via == "query" else "POST",
        url=BASE + case.path, host="t.test", path=case.path, source="test"))


def hunt(rig: Rig, case: Case) -> Finding | None:
    """The finding the REAL pipeline tail records for ``case`` (``None`` on a negative)."""
    ep = endpoint(rig, case)
    if case.family in ("idor", "jwt"):
        _, args = probe_of(rig, case)
        deps = model_deps(rig, (f"{case.family}_probe", args))
        with deps.logger:
            if case.family == "idor":
                return hunt_idor_one(deps, ep, attacker="alice", victim="bob",
                                     id_pair=(1, 2)).finding
            return hunt_jwt_one(deps, ep, JwtPoint(case.path, "alice"),
                                identity="alice").finding
    point = synth_point(case.family, path=case.path, param="q",  # type: ignore[arg-type]
                        resolved_in=case.via)
    facts = run_probe(rig, case).facts_with_proof()
    outcome = _DECIDE_HUNT[case.family](rig.memory, "m", ep, point, facts)  # type: ignore[index]
    finding: Finding | None = outcome.finding
    return finding


def hunt_second_order(rig: Rig, reader: str, param: str = "q") -> Finding:
    probe = SqliProbe(rig.http, rig.sessions)
    result = probe.run({"url": BASE + reader, "param": "unused", "identity": "alice",
                        "setter": {"url": BASE + "/store", "param": param}},
                       rig.guard, rig.ctx)
    ep = rig.memory.add_endpoint(Endpoint(rig.memory.new_id("ep"), "", "GET", BASE + reader,
                                          "t.test", reader, source="test"))
    point = SqliPoint(reader, "unused", setter=SqliSetter("/store", param))
    finding = _DECIDE_HUNT["sqli"](rig.memory, "m", ep, point, result.facts_with_proof()).finding
    assert isinstance(finding, Finding)
    return finding


def hunt_csrf(rig: Rig, url: str = BASE + "/csrf") -> Finding:
    ep = rig.memory.add_endpoint(Endpoint(rig.memory.new_id("ep"), "", "POST", url, "t.test",
                                          "/csrf", source="test"))
    deps = model_deps(rig, ("csrf_probe", {
        "url": url, "method": "POST", "identity": "alice", "success": "CHANGED",
        "fields": {"email": "new@x.test"}}))
    with deps.logger:
        finding = hunt_csrf_one(deps, ep, CsrfPoint("/csrf", "POST", {"email": "new@x.test"},
                                                    "CHANGED"), identity="alice").finding
    assert finding is not None
    return finding


def wire_url(url: str) -> str:
    """As the server sees it (httpx normalises a few characters)."""
    return str(httpx.URL(url))


# === I799 round trip ===========================================================================

def _full(kind: str) -> ReplayProof:
    return ReplayProof(
        kind,
        (ReplayStep("baseline", "POST", BASE + "/x?a=1", {"Content-Type": "application/json"},
                    body="", identity="alice", token="alg-none", ref="raw/http_fetch/f.http",
                    status=200, length=0, sha256="ab", elapsed_ms=0),
         ReplayStep("test", "GET", BASE + "/x")),
        InjectedParam("q", "query", "é<b>"),
        {"marker": "m", "n": 3, "f": 0.5, "b": False}, False, "state_change")


@pytest.mark.parametrize("kind", sorted(MODEL_KINDS | PROBE_KINDS | STATE_KINDS))
def test_i799_round_trip_is_exact_for_every_kind(kind: str) -> None:
    for proof in (_full(kind), ReplayProof(kind),
                  ReplayProof(kind, replayable=False, reason="too_large")):
        record = json.loads(json.dumps(proof.to_record()))
        assert ReplayProof.from_record(record) == proof
        assert list(proof.to_record()) == [
            "schema", "kind", "replayable", "reason", "param", "expect", "steps"]
        assert record["schema"] == REPLAY_SCHEMA


def test_i799_a_step_writes_only_what_is_set_and_keeps_an_empty_body() -> None:
    assert ReplayStep("test", "GET", "u").to_record() == {
        "role": "test", "method": "GET", "url": "u"}
    kept = ReplayStep("test", "POST", "u", body="", length=0, elapsed_ms=0).to_record()
    assert kept == {"role": "test", "method": "POST", "url": "u", "body": "", "length": 0,
                    "elapsed_ms": 0}
    assert ReplayStep.from_record(kept).body == ""
    assert ReplayStep.from_record({"role": "r", "method": "GET", "url": "u"}).body is None


_OK = ReplayProof("sql_error", (ReplayStep("test", "GET", "u"),)).to_record()


@pytest.mark.parametrize("record", [
    None, "", 0, [], {}, {**_OK, "schema": "bughunter/replay@2"}, {**_OK, "schema": None},
    {k: v for k, v in _OK.items() if k != "schema"}, {k: v for k, v in _OK.items() if k != "kind"},
    {k: v for k, v in _OK.items() if k != "steps"}, {**_OK, "steps": None}, {**_OK, "steps": 3},
    {**_OK, "steps": "abc"}, {**_OK, "steps": [None]}, {**_OK, "steps": [{}]},
    {**_OK, "steps": [{"role": "r", "method": "m"}]}, {**_OK, "param": "q"}, {**_OK, "param": {}},
    {**_OK, "expect": "abc"}, {**_OK, "expect": 7},
    {**_OK, "steps": [{"role": "r", "method": "m", "url": "u", "headers": "abc"}]},
], ids=lambda r: str(r)[:40])
def test_i799_an_absent_foreign_or_malformed_record_is_none_never_an_exception(
        record: object) -> None:
    assert ReplayProof.from_record(record) is None
    assert Evidence.from_record({"request_ref": "a", "replay": record}).replay is None


def test_i799_replayable_is_never_assumed() -> None:
    for value in (None, 1, "true", False):
        loaded = ReplayProof.from_record({**_OK, "replayable": value})
        assert loaded is not None and loaded.replayable is False


# === I800 the proof of each probe ==============================================================

def assert_step_was_received(step: ReplayStep, log: list[Got]) -> None:
    """``step`` is ONE received request: method, URL, body, recordable headers, and response."""
    matches = [g for g in log if (g.method, g.url, g.body) == (
        step.method, wire_url(step.url), (step.body or "").encode())
        and all(g.headers.get(k.lower()) == v for k, v in step.headers.items())
        and ("authorization" in g.headers) == (step.identity is not None)
        and (g.status, len(g.reply), hashlib.sha256(g.reply).hexdigest()) == (
            step.status, step.length, step.sha256)]
    assert matches, step


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_i800_a_positive_carries_the_proof_of_the_table(case: Case, rig: Rig) -> None:
    result = run_probe(rig, case)
    proof = result.replay
    assert proof is not None, result.facts["diff"]
    assert (proof.kind, proof.replayable, proof.reason) == (case.kind, True, "")
    assert tuple(s.role for s in proof.steps) == case.roles
    assert proof.param is not None
    assert (proof.param.name, proof.param.location) == case.param
    assert set(proof.expect) == case.expect
    log = rig.server.log
    for step in proof.steps:
        assert_step_was_received(step, log)
        assert (step.elapsed_ms is not None) == (case.kind == "sql_timing")
        assert step.ref == ""
        if case.family != "cors":
            assert set(step.headers) == ({"Content-Type"} if step.body is not None else set())
    # the WINNING attempt: the decisive step is the last request sent, after losing ones
    assert_step_was_received(proof.steps[-1], log[-1:])
    assert len(log) > len(proof.steps) or case.kind in (
        "sql_error", "operator_differential", "cors_reflection", "cross_user_read", "sql_timing")
    # the injected value is the one the decisive request carried
    sent = unquote(log[-1].url.replace("+", " ")) + unquote(
        log[-1].body.decode().replace("+", " ")) + str(log[-1].headers)
    if case.kind == "jwt_unverified":
        assert proof.param.value == proof.steps[-1].token == "sig-stripped"
    elif case.kind == "sql_boolean":
        assert proof.param.value == proof.expect["true_value"]
    elif case.kind == "cors_reflection":
        assert proof.param.value == cors_probe.ORIGIN_1
        assert [s.headers.get("Origin") for s in proof.steps] == [
            None, cors_probe.ORIGIN_1, cors_probe.ORIGIN_2]
    else:
        assert proof.param.value in (json.loads(log[-1].body).values()
                                     if case.via == "body" and case.family != "nosqli" else sent)


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_i800_a_negative_carries_no_proof(case: Case, rig: Rig) -> None:
    rig.server.fixed = True
    result = run_probe(rig, case)
    assert result.replay is None and result.facts_with_proof() is result.facts
    assert hunt(rig, case) is None and rig.findings() == []


def test_i800_an_idor_id_in_the_query_is_located_there(rig: Rig) -> None:
    rig.server.status = {"id=1": 200, "id=2": 200}
    responses = iter([(200, "one"), (200, "two"), (200, "two"), (401, "")])

    def serve(_req: httpx.Request) -> httpx.Response:
        code, text = next(responses)
        return httpx.Response(code, text=text)

    http = HttpClient(rig.guard, client=httpx.Client(transport=httpx.MockTransport(serve)))
    result = IdorProbe(http, rig.sessions).run(
        {"url_template": BASE + "/o?id={id}", "id_self": 1, "id_other": 2,
         "identity_self": "alice", "identity_other": "bob"}, rig.guard, rig.ctx)
    assert result.replay is not None
    assert result.replay.param == InjectedParam("id", "query", "2")


# === I801 replay ===============================================================================

@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_i801_a_stored_proof_replays_the_same_requests_and_the_same_signal(
        case: Case, rig: Rig) -> None:
    assert hunt(rig, case) is not None
    (finding,) = rig.findings()
    proof, original = proof_of(finding), list(rig.server.log)
    rig.server.log.clear()
    outcome = rig.replay(proof)
    assert (outcome.status, outcome.reason) == ("reproduced", "")
    again = rig.server.log
    assert len(again) == len(proof.steps)
    known = {g.key() for g in original}
    assert all(g.key() in known for g in again)              # headers and identities included
    assert all(g.headers["user-agent"] == UA for g in again)
    dump = Path(outcome.evidence_ref)
    assert dump.is_file() and dump.parent.name == "replay"
    rig.server.fixed = True
    assert rig.replay(proof).status == "not_reproduced"


def test_i801_the_replay_dump_is_scrubbed(rig: Rig) -> None:
    proof = proof_of(hunt(rig, BY_ID["cross_user_read"]))  # type: ignore[arg-type]

    def leaky(req: httpx.Request) -> httpx.Response:
        resp = rig.server(req)
        resp.headers["set-cookie"] = f"sid={OPAQUE}"
        return resp

    http = HttpClient(rig.guard, client=httpx.Client(transport=httpx.MockTransport(leaky)))
    outcome = rig.replay(proof, http=http)
    assert outcome.status == "reproduced"
    assert OPAQUE not in Path(outcome.evidence_ref).read_text("utf-8")


def test_i801_the_decisions_are_those_of_the_probes() -> None:
    """One function per decision: the probe module defines (or imports) the one replayed."""
    for module, name in [(cmdi_probe, "computed_marker"), (ssti_probe, "computed_marker"),
                         (xss_probe, "markup_reflected"), (cors_probe, "reflected_origins"),
                         (nosqli_probe, "operator_widened"), (sqli_probe, "boolean_trial"),
                         (sqli_probe, "error_signal"), (sqli_probe, "timing_signal"),
                         (open_redirect_probe, "offsite_vector")]:
        assert getattr(replay_mod, name) is getattr(module, name), name
        source = Path(str(module.__file__)).read_text("utf-8")
        assert len(re.findall(rf"\b{name}\b", source)) >= 2, name
    assert set(EVALUATORS) == PROBE_KINDS
    assert {"baseline", "reference", "self_own", "other_own", "valid"} == CONTROL_ROLES


# === I801_b one negative per conjunct of each decision =========================================

Answer = tuple[int, str, dict[str, str]]            # status, body, headers


def _html(body: str, code: int = 200) -> Answer:
    return code, body, {"content-type": "text/html"}


def _to(location: str) -> Answer:
    return 302, "", {"location": location}


def _cors(origin: str, credentials: str = "true") -> Answer:
    return 200, "c", {"access-control-allow-origin": origin,
                      "access-control-allow-credentials": credentials}


SQL_ERROR, ROWS = "You have an error in your SQL syntax", _html("row " * 50)
NONE, EVIL = _html("none"), "//" + open_redirect_probe.FOREIGN_HOST + "/"
ORIGINS = (cors_probe.ORIGIN_1, cors_probe.ORIGIN_2)
GOOD: dict[str, list[Answer]] = {          # the answers of the flawed target, one per step
    "computed_marker-query": [_html("x"), _html("= @M@")],
    "markup_reflection-query": [_html("x"), _html("<p>@N@</p>")],
    "sql_error-query": [_html("row"), _html(SQL_ERROR)],
    "sql_boolean-query": [ROWS, ROWS, NONE, ROWS, NONE],
    "operator_differential-query": [_html(""), _html("items"), _html(""), _html("items"),
                                    _html("")],
    "offsite_redirect-query": [_to("/home"), _to(EVIL)],
    "file_equality-query": [_html("User-agent"), _html("absent"), _html("User-agent")],
    "cors_reflection": [_html("c"), _cors(ORIGINS[0]), _cors(ORIGINS[1])],
    "cross_user_read": [_html("one"), _html("two"), _html("two"), _html("", 401)],
    "jwt_unverified": [_html("me"), _html("", 401), _html("me")],
}
# (case, the broken conjunct, {step: the answer that breaks it and nothing else})
BROKEN: list[tuple[str, str, dict[int, Answer]]] = [
    ("computed_marker-query", "marker-absent", {1: _html("= ")}),
    ("computed_marker-query", "marker-in-baseline", {0: _html("= @M@")}),
    ("markup_reflection-query", "escaped", {1: _html("<p>&lt;@N@</p>".replace("@N@", "bhx"))}),
    ("markup_reflection-query", "in-baseline", {0: _html("<p>@N@</p>")}),
    ("markup_reflection-query", "not-html",
     {1: (200, "<p>@N@</p>", {"content-type": "application/json"})}),
    ("sql_error-query", "no-error", {1: _html("row")}),
    ("sql_error-query", "error-in-baseline", {0: _html(SQL_ERROR)}),
    ("sql_error-query", "other-engine",
     {1: _html("ERROR: unterminated quoted string at or near")}),
    ("sql_boolean-query", "first-trial-only", {4: ROWS}),
    ("sql_boolean-query", "second-trial-only", {2: ROWS}),
    ("operator_differential-query", "first-trial-only", {4: _html("items")}),
    ("operator_differential-query", "second-trial-only", {2: _html("items")}),
    ("operator_differential-query", "false-is-longer",
     {2: _html("items and more"), 4: _html("items and more")}),
    ("offsite_redirect-query", "local", {1: _to("/home")}),
    ("offsite_redirect-query", "baseline-already-offsite", {0: _to(EVIL)}),
    ("file_equality-query", "not-the-reference", {2: _html("User-agent 2")}),
    ("file_equality-query", "baseline-is-the-reference", {1: _html("User-agent")}),
    ("cors_reflection", "second-origin-only", {1: _cors("https://t.test")}),
    ("cors_reflection", "first-origin-only", {2: _cors(ORIGINS[0])}),
    ("cors_reflection", "no-credentials", {1: _cors(ORIGINS[0], "false")}),
    ("cross_user_read", "anonymous-reads-it", {3: _html("two")}),
    ("cross_user_read", "other-is-forbidden", {1: _html("two", 403)}),
    ("cross_user_read", "not-the-view-of-the-owner", {1: _html("three")}),
    ("cross_user_read", "same-object-for-all", {0: _html("two")}),
    ("jwt_unverified", "public-page", {1: _html("me")}),
    ("jwt_unverified", "broken-token-refused", {2: _html("", 401)}),
]


def scripted(rig: Rig, proof: ReplayProof, answers: list[Answer]) -> replay_mod.ReplayOutcome:
    """Replay ``proof`` against a target giving exactly ``answers``; ``@M@`` / ``@N@`` stand for
    the recorded marker / needle."""
    queue = iter(answers)

    def serve(_req: httpx.Request) -> httpx.Response:
        code, body, headers = next(queue)
        for tag, key in (("@M@", "marker"), ("@N@", "needle")):
            body = body.replace(tag, str(proof.expect.get(key)))
        return httpx.Response(code, text=body, headers=headers)

    http = HttpClient(rig.guard, client=httpx.Client(transport=httpx.MockTransport(serve)))
    outcome = rig.replay(proof, http=http)
    assert next(queue, None) is None                                 # every answer was served
    return outcome


def stored_proof(rig: Rig, case_id: str) -> ReplayProof:
    assert hunt(rig, BY_ID[case_id]) is not None
    return proof_of(rig.findings()[-1])


@pytest.mark.parametrize(("case_id", "answers"), [
    (case_id, broken) for case_id, _, broken in BROKEN],
    ids=[f"{case_id}-{name}" for case_id, name, _ in BROKEN])
def test_i801_b_each_conjunct_of_a_decision_is_needed(
        case_id: str, answers: dict[int, Answer], rig: Rig) -> None:
    proof, good = stored_proof(rig, case_id), GOOD[case_id]
    assert scripted(rig, proof, good).status == "reproduced"         # the control
    outcome = scripted(rig, proof, [answers.get(n, a) for n, a in enumerate(good)])
    assert (outcome.status, outcome.reason) == ("not_reproduced", "")


def test_i801_b_a_marker_already_in_the_payload_is_not_computed() -> None:
    assert proof_mod.computed_marker("= 49", "x", "49", "7*7") is True
    assert proof_mod.computed_marker("= 49", "x", "49", "49") is False


def test_i801_b_a_replay_whose_payload_holds_the_marker_proves_nothing(rig: Rig) -> None:
    proof, good = stored_proof(rig, "computed_marker-query"), GOOD["computed_marker-query"]
    assert proof.param is not None
    echoed = replace(proof, param=replace(proof.param, value=f"say {proof.expect['marker']}"))
    assert scripted(rig, proof, good).status == "reproduced"
    assert scripted(rig, echoed, good).status == "not_reproduced"


def test_i801_b_every_decision_has_its_negatives() -> None:
    covered = {BY_ID[c].kind for c, _, _ in BROKEN}
    assert covered == PROBE_KINDS - {"sql_timing"}                    # I811_sql_timing_noise
    assert set(GOOD) == {c for c, _, _ in BROKEN}


# === I802 model path, the real loop ============================================================

class Brain:
    """Sends ``calls`` (http_fetch args), then emits ``signal`` with the handles it was SHOWN."""

    def __init__(self, url: str, calls: list[dict[str, Any]], signal: dict[str, Any],
                 refs: list[str]) -> None:
        self.url, self.calls, self.signal, self.refs = url, calls, signal, refs
        self.handles: list[str] = []
        self.observations: list[str] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        obs = [m.content.removeprefix(OBS_PREFIX) for m in req.messages
               if m.role == "user" and m.content.startswith(OBS_PREFIX)]
        self.observations = obs
        action: dict[str, Any] = {"tool": "final", "args": {"summary": "done"}}
        if len(obs) < len(self.calls):
            action = {"tool": "http_fetch", "args": self.calls[len(obs)]}
        elif len(obs) == len(self.calls):
            self.handles = [first_line_handle(o) for o in obs]
            action = {"tool": "emit_finding", "args": {
                "title": "A signal", "url": self.url, "family": "xss",
                "signal": {**self.signal, **dict(zip(self.refs, self.handles, strict=True))}}}
        return CompletionResult(text=json.dumps({"thought": "t", "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


SITE = f"https://{E2E_TARGET}"


def _call(path: str, value: object, via: str) -> dict[str, Any]:
    if via == "query":
        return {"url": f"{SITE}{path}?z=1&q={value}"}
    return {"url": SITE + path, "method": "POST", "body": {"z": "1", "q": value},
            "content_type": "json" if via == "json" else "form"}


MODEL_CASES = [
    ("marker_raw_reflection", "/xss", ("a", MARK), ("baseline_ref", "response_ref"), TWO,
     {"marker": MARK}, {"marker": MARK}),
    ("boolean_differential", "/toggle", ("off", "on", "off", "on"),
     ("false_ref", "true_ref", "false_ref_2", "true_ref_2"), ("false", "true", "false", "true"),
     {}, {}),
    ("timing_differential", "/slow", ("a", "zz", "a", "zz"),
     ("fast_ref", "slow_ref", "fast_ref_2", "slow_ref_2"), ("fast", "slow", "fast", "slow"),
     {"min_delta_ms": 300}, {"min_delta_ms": 300}),
]


@pytest.mark.parametrize("via", ["query", "form", "json"])
@pytest.mark.parametrize("row", MODEL_CASES, ids=[r[0] for r in MODEL_CASES])
def test_i802_the_real_loop_records_a_replayable_proof(
        row: Any, via: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rig: Rig) -> None:
    kind, path, values, refs, roles, signal, expect = row
    brain = Brain(SITE + path, [_call(path, v, via) for v in values], {"kind": kind, **signal},
                  list(refs))
    run = run_free_hunt(tmp_path, monkeypatch, brain=brain, handler=rig.server,
                        max_steps=len(values) + 2)
    assert run.code == 0
    assert brain.observations[len(values)].endswith("(proof replayable)")
    (finding,) = run.memory.findings()
    proof = proof_of(finding)
    assert (proof.kind, proof.replayable, proof.reason) == (kind, True, "")
    assert proof.param == InjectedParam("q", via, values[1])
    assert dict(proof.expect) == expect
    assert tuple(s.role for s in proof.steps) == roles
    assert [s.ref for s in proof.steps] == brain.handles          # the refs the model cited
    for step, got, value in zip(proof.steps, rig.server.log, values, strict=True):
        assert (step.method, wire_url(step.url), (step.body or "").encode()) == (
            got.method, got.url, got.body)
        assert value in (step.url if via == "query" else step.body or "")
        assert step.status == 200 and step.length == len(got.reply)
        assert step.sha256 == hashlib.sha256(got.reply).hexdigest()
        assert (step.elapsed_ms is not None) == (kind == "timing_differential")
    (ep,) = [e for e in run.memory.endpoints() if e.source == "emit_finding"]
    assert ep.url == SITE + path
    # and it replays, through a guarded client of its own
    guard = rig.make_guard(E2E_TARGET)
    over = {"guard": guard, "http": rig.client(guard)}
    assert rig.replay(proof, **over).status == "reproduced"
    rig.server.fixed = True
    if kind != "boolean_differential":
        assert rig.replay(proof, **over).status == "not_reproduced"


def test_i802_a_boolean_that_flips_its_direction_is_not_reproduced(rig: Rig) -> None:
    def run(value: str) -> str:
        return rig.fetch(f"{BASE}/toggle?q={value}")

    rig.emit(BASE + "/toggle", {"kind": "boolean_differential", "true_ref": run("on"),
                                "false_ref": run("off"), "true_ref_2": run("on"),
                                "false_ref_2": run("off")})
    proof = proof_of(rig.findings()[0])
    assert rig.replay(proof).status == "reproduced"
    first, second, *rest = proof.steps       # the recorded direction was the opposite one
    flipped = replace(proof, steps=(replace(first, length=second.length),
                                    replace(second, length=first.length), *rest))
    assert rig.replay(flipped).status == "not_reproduced"


def typed(rig: Rig, base: dict[str, Any], test: dict[str, Any]) -> ToolResult:
    """A boolean differential between two JSON bodies ``{"u": ...}`` (hyp. N2 of the review)."""
    refs = [rig.fetch(BASE + "/typed", {"u": leaf}, "json") for leaf in (base, test) * 2]
    return rig.emit(BASE + "/typed", {"kind": "boolean_differential", **dict(zip(
        ("false_ref", "true_ref", "false_ref_2", "true_ref_2"), refs, strict=True))})


def test_i802_a_type_change_is_a_difference(rig: Rig) -> None:
    """Review N2: ``1`` -> ``"1"`` was invisible, so the signal was credited to ``b``."""
    first = rig.found(typed(rig, {"a": 1, "b": "x"}, {"a": "1", "b": "y"}))
    assert proof_of(first).param is None and proof_of(first).replayable
    assert rig.replay(proof_of(first)).status == "reproduced"
    first = rig.validate(first)
    genuine = typed(rig, {"a": 1, "b": "x"}, {"a": 1, "b": "1 or 1"})    # really on ``b``
    assert "already" not in genuine.facts
    assert proof_of(rig.found(genuine)).param == InjectedParam('["u","b"]', "json", "1 or 1")
    alone = typed(rig, {"a": 1, "b": "x"}, {"a": "1", "b": "x"})         # the type and nothing else
    assert proof_of(rig.found(alone)).param == InjectedParam('["u","a"]', "json", "1")
    found = rig.findings()
    assert len(found) == 3 and found[0] == first


def test_i802_http_probe_artefacts_are_recorded_too(rig: Rig) -> None:
    probe = HttpFetch.with_evidence_ref(HttpProbe(rig.http))
    base = probe.run({"url": BASE + "/xss?q=a"}, rig.guard, rig.ctx).facts["evidence_ref"]
    rig.emit(BASE + "/xss", marker_signal(rig.fetch(f"{BASE}/xss?q={MARK}"), base))
    proof = proof_of(rig.findings()[0])
    assert proof.replayable and proof.steps[0].ref.startswith("raw/http_probe/")
    assert rig.replay(proof).status == "reproduced"


def test_i802_raw_artefacts_carry_nothing_new(rig: Rig) -> None:
    ref = rig.fetch(f"{BASE}/xss?q={MARK}")
    raw = (rig.ctx.raw_dir.parent / ref).read_bytes()
    assert b"/xss" not in raw and raw.startswith(b"HTTP 200 OK\r\nX-Bughunter-Elapsed-Ms: 0\r\n")


# === I803 attribution, missing exchanges, the proven URL =======================================

def direct_proof(rig: Rig, signal: dict[str, Any], ctx: RunCtx | None = None) -> ReplayProof:
    """``model_proof`` on its own (VA1 refuses the signal before it is asked for a proof)."""
    return model_proof({k: str(rig.ctx.raw_dir.parent / v) if k.endswith(("_ref", "_ref_2"))
                        else v for k, v in signal.items()}, ctx or rig.ctx)


def assert_refused(rig: Rig, result: ToolResult, reason: str, ledger: str = "") -> None:
    """VA1 (PLAN §VA1.4): refused for THAT reason, the ledger left as it was."""
    assert result.facts["accepted"] is False and result.facts["reason"] == reason
    assert result.summary == f"emit_finding: REFUSED — {reason}"
    assert rig.ledger_bytes() == ledger


def test_i803_an_artefact_of_another_run_is_refused(rig: Rig) -> None:
    signal = marker_signal(rig.fetch(f"{BASE}/xss?q={MARK}"), rig.fetch(BASE + "/xss?q=a"))
    other = rig.new_ctx()
    assert_refused(rig, rig.emit(BASE + "/xss?keep=1", signal, ctx=other), NOT_RECORDED)
    proof = direct_proof(rig, signal, other)
    assert proof == ReplayProof("marker_raw_reflection", replayable=False,
                                reason="request_not_recorded")
    assert _proven_url(BASE + "/xss?keep=1", proof) == BASE + "/xss?keep=1"  # nothing proves better


@pytest.mark.parametrize("row", MODEL_CASES, ids=[r[0] for r in MODEL_CASES])
def test_i803_any_missing_exchange_is_refused_whatever_its_place(row: Any, rig: Rig) -> None:
    kind, path, values, names, _, signal, _ = row
    refs = [rig.fetch(f"{BASE}{path}?q={v}") for v in values]
    full = {"kind": kind, **signal, **dict(zip(names, refs, strict=True))}
    assert rig.emit(BASE + path, full).summary.endswith("(proof replayable)")
    before = rig.ledger_bytes()
    subsets = [c for size in range(1, len(refs)) for c in itertools.combinations(refs, size)]
    for n, missing in enumerate(subsets):                             # one alone, then several
        ctx = rig.new_ctx()
        gone = {str((rig.ctx.raw_dir.parent / ref).resolve()) for ref in missing}
        ctx.exchanges.update({k: v for k, v in rig.ctx.exchanges.items() if k not in gone})
        assert len(ctx.exchanges) == len(refs) - len(missing)
        assert_refused(rig, rig.emit(BASE + path, full, ctx=ctx, title=f"t{n}"), NOT_RECORDED,
                       before)
        assert direct_proof(rig, full, ctx) == ReplayProof(kind, replayable=False,
                                                           reason="request_not_recorded")


def _sent(url: str, body: bytes | None = None, ctype: str = "", method: str = "") -> SentRequest:
    return SentRequest(method or ("GET" if body is None else "POST"), BASE + url,
                       {"Content-Type": ctype} if ctype else {}, body)


FORM, JSON = "application/x-www-form-urlencoded", "application/json"


def _json(value: object) -> SentRequest:
    return _sent("/a", json.dumps(value).encode(), JSON)


OPERATORS = ("$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$regex", "$exists", "$not")


@pytest.mark.parametrize(("name", "param"), [
    *((f"q[{op}]", "q") for op in OPERATORS), ("q[$not][$regex]", "q"), ("a[b][$ne]", "a[b]"),
    *((n, n) for n in ("user[name]", "user[email]", "ids[0]", "ids[1]", "ids[]", "q[$or]",
                       "q[$where]", "q[$filter]", "$filter", "$select", "[$ne]", "a.b",
                       "q[$ne][x]"))])
def test_i803_a_bracket_name_is_exact_but_for_the_comparison_operators(
        name: str, param: str) -> None:
    assert proof_mod.base_name(name) == param
    for base, test, location in (
            (_sent(f"/a?z=1&{name}=1"), _sent(f"/a?z=1&{name}=x"), "query"),
            (_sent("/a", f"{name}=1".encode(), FORM), _sent("/a", f"{name}=x".encode(), FORM),
             "form")):
        assert differing_param(base, test) == InjectedParam(param, location, "x")


@pytest.mark.parametrize(("base", "test", "param"), [
    ({"q": "1"}, {"q": "x"}, "q"),
    ({"user": {"name": "a", "email": "b"}}, {"user": {"name": "x", "email": "b"}},
     '["user","name"]'),
    ({"user": {"name": "a", "email": "b"}}, {"user": {"name": "a", "email": "x"}},
     '["user","email"]'),
    ({"a": ["1", "2"]}, {"a": ["x", "2"]}, '["a",0]'),
    ({"a": {"0": "1"}}, {"a": {"0": "x"}}, '["a","0"]'),
    ({"a.b": "1"}, {"a.b": "x"}, "a.b"), ({"a": {"b": "1"}}, {"a": {"b": "x"}}, '["a","b"]'),
    ({"[k": "1"}, {"[k": "x"}, '["[k"]'), ({"é": {"b": "1"}}, {"é": {"b": "x"}}, '["é","b"]'),
    *(({"q": "1"}, {"q": {op: "x"}}, "q") for op in OPERATORS),
    ({"u": {"q": "1"}}, {"u": {"q": {"$not": {"$regex": "x"}}}}, '["u","q"]'),
    ({"q": {"$where": "1"}}, {"q": {"$where": "x"}}, '["q","$where"]'),
    ({"$or": "1"}, {"$or": "x"}, "$or"), ({"$ne": "1"}, {"$ne": "x"}, "$ne"),
    ({"z": 1}, {"z": 1, "q": "x"}, "q"),
    ({"a": "1", "b": "2"}, {"a": "x", "b": "x"}, None),              # two leaves
    ({"a": ["1", "2"]}, {"a": ["x", "x"]}, None),
    ({"q": "1"}, {"q": {"k": "x"}}, None),                           # a scalar became a container
    ({"q": "1"}, {"q": ["x"]}, None), ({"a": {"b": "1", "c": "2"}}, {"a": "x"}, None),
], ids=itertools.count())
def test_i803_a_json_param_is_the_path_of_the_leaf(
        base: object, test: object, param: str | None) -> None:
    expected = None if param is None else InjectedParam(param, "json", "x")
    assert differing_param(_json(base), _json(test)) == expected


@pytest.mark.parametrize(("one", "other", "value"), [
    (1, "1", "1"), ("1", 1, "1"), (True, "true", "true"), (None, "null", "null"), (1, True, "true"),
    (True, 1, "1"), (0, False, "false"), (1, 1.0, "1.0"), (1.0, 1, "1"), ("", None, "null"),
    ({}, "{}", "{}"), ([], "[]", "[]")], ids=itertools.count())
def test_i803_json_values_are_compared_with_their_type(
        one: object, other: object, value: str) -> None:
    for wrap, name in ((lambda v: {"q": v, "z": 1}, "q"),
                       (lambda v: {"u": {"q": [v]}}, '["u","q",0]')):
        assert differing_param(_json(wrap(one)), _json(wrap(other))) == (
            InjectedParam(name, "json", value))
        assert differing_param(_json(wrap(one)), _json(wrap(one))) is None
    both = differing_param(_json({"a": one, "b": "x"}), _json({"a": other, "b": "y"}))
    assert both is None
    # an operator around the SAME value is still the param, the type still counts inside it
    folded = InjectedParam("q", "json", value)
    assert differing_param(_json({"q": other}), _json({"q": {"$ne": other}})) == folded
    assert differing_param(_json({"q": {"$ne": one}}), _json({"q": {"$ne": other}})) == folded


def test_i803_the_first_changed_value_of_a_repeated_param_is_the_recorded_one() -> None:
    for base, test in ((_sent("/a?q=1&q=2"), _sent("/a?q=x&q=y")),
                       (_sent("/a?q=1&q=2&q=3"), _sent("/a?q=1&q=x&q=y"))):
        assert differing_param(base, test) == InjectedParam("q", "query", "x")


def test_i803_an_empty_container_is_a_leaf() -> None:
    for empty, text in (({}, "{}"), ([], "[]")):
        assert differing_param(_json({"u": {"q": "1"}}), _json({"u": {"q": empty}})) == (
            InjectedParam('["u","q"]', "json", text))


@pytest.mark.parametrize(("base", "test", "expected"), [
    (_sent("/a?q=1&z=2"), _sent("/a?q=x&z=2"), InjectedParam("q", "query", "x")),
    (_sent("/a?z=2"), _sent("/a?z=2&q=x"), InjectedParam("q", "query", "x")),
    (_sent("/a?q=1"), _sent("/a?q[$ne]=1"), InjectedParam("q", "query", "1")),
    (_sent("/a?q=1&q=2"), _sent("/a?q=1&q=3"), InjectedParam("q", "query", "3")),
    (_sent("/a", b"q=1&z=2", FORM), _sent("/a", b"q=x&z=2", FORM),
     InjectedParam("q", "form", "x")),
    (_sent("/a", b'{"q":1,"z":[2]}', JSON), _sent("/a", b'{"q":{"$ne":1},"z":[2]}', JSON),
     InjectedParam("q", "json", "1")),
    (_sent("/a?q=1&z=2"), _sent("/a?q=x&z=y"), None),                 # two inputs differ
    (_sent("/a?q=1"), _sent("/a?q=1"), None),                         # none differs
    (_sent("/a?q=1&z=2"), _sent("/a?z=2"), None),                     # removed, not injected
    (_sent("/a?q=1"), _sent("/b?q=x"), None),                         # another path
    (_sent("/a", b"q=1", FORM), _sent("/a", b"q=x", FORM, "PUT"), None),
    (_sent("/a", b"q=1", FORM), _sent("/a", b'{"q":"x"}', JSON), None),
    (_sent("/a?q=1", b"q=1", FORM), _sent("/a?q=2", b"q=2", FORM), None),   # q twice
    (_sent("/a", b"[1]", JSON), _sent("/a", b"[2]", JSON), None),
    (_sent("/a", b"{", JSON), _sent("/a", b"{}", JSON), None),
    (_sent("/a", b"[" * 100_000, JSON), _sent("/a", b"{}", JSON), None),
], ids=range(16))
def test_i803_the_param_is_the_single_differing_input(
        base: SentRequest, test: SentRequest, expected: InjectedParam | None) -> None:
    assert differing_param(base, test) == expected


def test_i803_two_differing_inputs_are_refused(rig: Rig) -> None:
    signal = marker_signal(rig.fetch(f"{BASE}/xss?q={MARK}&z={MARK}"),
                           rig.fetch(BASE + "/xss?q=a&z=b"))
    assert_refused(rig, rig.emit(BASE + "/xss", signal), MANY_INPUTS)
    proof = direct_proof(rig, signal)
    assert proof.replayable and proof.param is None
    assert rig.replay(proof).status == "reproduced"


def test_i803_a_marker_is_attributed_to_the_input_that_carries_it(rig: Rig) -> None:
    # only ``z`` differs, but the marker travels in ``q``: same page, then another page
    rig.emit(BASE + "/gate", marker_signal(rig.fetch(f"{BASE}/gate?q={MARK}&z=1"),
                                           rig.fetch(f"{BASE}/gate?q={MARK}&z=2")))
    assert proof_of(rig.findings()[0]).param == InjectedParam("q", "query", MARK)
    # the differing input does not carry it and two others do: the param is not named
    rig.emit(BASE + "/gate", marker_signal(rig.fetch(f"{BASE}/gate?q={MARK}&y={MARK}&z=1"),
                                           rig.fetch(f"{BASE}/gate?q={MARK}&y={MARK}&z=2")))
    assert len(rig.findings()) == 2 and proof_of(rig.findings()[-1]).param is None
    # a baseline taken on ANOTHER page compares nothing, whoever carries the marker
    before = rig.ledger_bytes()
    for query, param in ((f"q={MARK}", InjectedParam("q", "query", MARK)),
                         (f"q={MARK}&y={MARK}", None)):
        signal = marker_signal(rig.fetch(f"{BASE}/xss?{query}&z=1"),
                               rig.fetch(f"{BASE}/toggle?{query}&z=2"))
        assert_refused(rig, rig.emit(BASE + "/xss", signal), OTHER_TARGET, before)
        assert direct_proof(rig, signal).param == param


def test_i803_trials_injecting_different_params_are_refused(rig: Rig) -> None:
    def run(query: str) -> str:
        return rig.fetch(f"{BASE}/toggle?{query}")

    signal = {
        "kind": "boolean_differential", "false_ref": run("q=off&z=1"),
        "true_ref": run("q=on&z=1"), "false_ref_2": run("password=off&z=1"),
        "true_ref_2": run("password=on&z=1")}
    assert_refused(rig, rig.emit(BASE + "/toggle", signal), OTHER_TRIAL)
    assert direct_proof(rig, signal).param is None


@pytest.mark.parametrize(("declared", "recorded"), [
    (BASE + "/xss", BASE + "/xss"), (BASE + "/xss?note=1", BASE + "/xss?note=1"),
    (BASE + ":443/xss", BASE + ":443/xss"),
    (BASE + "/other", BASE + "/xss"), ("https://u.test/xss", BASE + "/xss"),
    ("http://t.test/xss", BASE + "/xss"), ("/xss", BASE + "/xss"), ("http://[", BASE + "/xss"),
])
def test_i803_the_endpoint_is_where_the_proof_is(declared: str, recorded: str, rig: Rig) -> None:
    assert rig.reflected(url=declared).facts["accepted"] is True
    (ep,) = rig.memory.endpoints()
    assert (ep.url, ep.path, ep.host) == (recorded, "/xss", "t.test")


# === a proof that cannot be built never costs the finding ======================================

def _boom(*_a: object, **_k: object) -> Any:
    raise RuntimeError("boom")


@pytest.mark.parametrize("broken", ["redact_observation_text", "safe_observation_url",
                                    "parse_qsl"])
def test_i803_a_failing_capture_loses_neither_the_verdict_nor_the_finding(
        broken: str, rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    case = BY_ID["markup_reflection-query"]
    monkeypatch.setattr(proof_mod, broken, _boom)
    result = run_probe(rig, case)
    assert result.facts["reflected_unescaped"] is True
    assert result.replay == ReplayProof(case.kind, replayable=False,
                                        reason="request_not_recorded")
    assert hunt(rig, case) is not None


def test_i803_a_lone_surrogate_or_a_deep_body_never_costs_the_finding(rig: Rig) -> None:
    for n, body in enumerate(({"q": MARK, "z": {"\ud800": "\ud800"}},
                              {"q": MARK, "z": json.loads("[" * 400 + "]" * 400)})):
        base = {**body, "q": "a"}
        result = rig.emit(BASE + "/xss", marker_signal(
            rig.fetch(BASE + "/xss", body, "json"), rig.fetch(BASE + "/xss", base, "json")),
            title=f"t{n}")
        assert result.facts["accepted"] is True
        assert rig.findings()[-1].title == f"t{n}"
    exchange = Exchange(_sent("/a", b"[" * 100_000, JSON), 200, 1, "x", 1)
    proof = build_proof("sql_error", [Sent("baseline", exchange)], param=None)
    assert proof.replayable is False
    # what the ledger could not encode is refused HERE, never on the append
    for param in (InjectedParam("\ud800", "query", "x"), InjectedParam("q", "query", "\ud800")):
        proof = build_proof("sql_error", [Sent("baseline", replace(
            exchange, sent=_sent("/a")))], param=param)
        assert proof == ReplayProof("sql_error", replayable=False, reason="request_not_recorded")


def test_i803_a_response_without_its_request_records_nothing(rig: Rig) -> None:
    bare = http_mod.HttpResponse(200, "OK", {}, b"", BASE, None, 1)
    record_exchange(rig.ctx, "raw/x", bare)
    assert rig.ctx.exchanges == {}
    proof = build_proof("computed_marker", [Sent("baseline", bare)], param=None)
    assert (proof.replayable, proof.reason) == (False, "request_not_recorded")


# === I804 no secret ============================================================================

J, F = "json", "form"
PLAIN = "zo" + "rglub"                 # no shape of its own: only its PLACE gives it away
LONG = "abcdefghij" + "klmnopqrs7"     # 20 letters and digits
MIXED = "aB3dEfGh" + "JkLmNopQ"        # 16, lower + upper + digit
DASHED = "abcdefghijklmnop-" + "ABC1defGHI-jklMNO"   # 32 with ``-``; its 1st run is lower case
DIGITS = "zorg" + "77"
NUMBERED = ["password1", "password2", "passwd1", "pwd2", "pass1", "secret1", "token2", "session2",
            "jwt2", "apikey2", "csrf2", "newPassword2", "user_password_2", "api2key", "PASSWORD3",
            "password2Confirm", "user[password2]", "code2", "key_1", "cvv2", "sess1", "pass1new"]
COMPOUNDS = ["authcode", "AuthCode", "reset_code", "resetCode", "RESET-CODE", "resetcode",
             "verification_code", "verificationCode2", "access.code", "accesscode", "app_key",
             "X-App-Key", "appkey", "subscription_key", "Ocp-Subscription-Key", "login_ticket",
             "loginTicket", "client_assertion", "clientassertion", "userpass", "passwordconfirm",
             "PasswordConfirm", "passwordconfirm1", "new_reset_code_value", "card_cvv", "awsCred",
             "db_creds", "php_sess", "sessId", "ReSeTcOdE", "new_resetcode",
             "APIResetCode"]
PREFIXES = ["gh" + "p_", "github" + "_pat_", "xox" + "b-", "xapp" + "-", "glpat" + "-", "npm" + "_",
            "pypi" + "-", "hf" + "_", "sk" + "-", "sk" + "_live_", "whsec" + "_", "AI" + "za",
            "ya29" + ".", "SG" + "."]
# (id, http_fetch query suffix / body added to BOTH requests, content type, path)
SECRET_PLACES: list[tuple[str, str, dict[str, Any] | None, str, str]] = [
    ("query-value-aws", f"&z={AWS}", None, "", "/xss"),
    ("query-value-jwt", f"&z={JWT}", None, "", "/xss"),
    ("query-value-bearer", f"&z=Bearer%20{OPAQUE}", None, "", "/xss"),
    ("query-value-encoded-twice", f"&z=token%253D{OPAQUE}", None, "", "/xss"),
    ("query-value-url-query", f"&z=https%3A%2F%2Fu.test%2F%3Ftoken%3D{OPAQUE}", None, "", "/xss"),
    ("query-value-url-path", f"&z=https%3A%2F%2Fu.test%2Freset%2Ftoken%2F{OPAQUE}", None, "",
     "/xss"),
    ("query-value-userinfo", f"&z=ftp%3A%2F%2Fbob%3A{OPAQUE}%40u.test%2F", None, "", "/xss"),
    ("query-name-denotes", f"&access_token={OPAQUE}", None, "", "/xss"),
    ("query-name-carries", f"&{JWT}=1", None, "", "/xss"),
    ("path-after-token", "", None, "", "/t/token/" + OPAQUE),
    ("path-aws", "", None, "", f"/{AWS}/x"),
    ("path-matrix", "", None, "", f"/a;jsessionid={OPAQUE}"),
    ("form-value", "", {"z": AWS}, F, "/xss"),
    ("form-name-denotes", "", {"password": OPAQUE}, F, "/xss"),
    ("form-name-carries", "", {JWT: "1"}, F, "/xss"),
    ("form-bracket-name", "", {"user[password]": OPAQUE}, F, "/xss"),
    ("json-value", "", {"z": AWS}, J, "/xss"),
    ("json-key-denotes", "", {"user": {"deep": [{"password": OPAQUE}]}}, J, "/xss"),
    ("json-key-carries", "", {"user": {AWS: 1}}, J, "/xss"),
    ("json-header-pair", "", {"h": ["Authorization", OPAQUE]}, J, "/xss"),
    ("json-embedded-json", "", {"z": json.dumps({"password": OPAQUE})}, J, "/xss"),
    ("json-dsn", "", {"dsn": f"postgres://admin:{OPAQUE}@db/x"}, J, "/xss"),
    ("json-number-key", "", {"otp": 123456789}, J, "/xss"),
    ("json-encoded", "", {"z": f"password%3D{OPAQUE}"}, J, "/xss"),
    # -- the local rule of proof.py
    *((f"name-{n}", f"&{n}={PLAIN}", None, "", "/xss") for n in (
        "code", "key", "state", "sig", "tok", "pin", "nonce", "ticket", "assertion", "hmac",
        "user[code]", "CODE", "co%2564e", "X-Amz-Signature", "userPin", "sms_otp", "otp2",
        "OTPCode", "OAuth2Value", "mfaValue", "sso_id", "oauth2", "tok_1", "hmacValue", "XSig")),
    # review N1: numbered names, then the compounds of §RE1.4
    *((f"name-{n}", f"&{n}={PLAIN}", None, "", "/xss") for n in NUMBERED + COMPOUNDS),
    *((f"json-{n}", "", {"u": {n: PLAIN}}, J, "/xss") for n in ("password2", "resetCode")),
    *((f"form-{n}", "", {n: PLAIN}, F, "/xss") for n in ("password2", "APP-KEY")),
    ("pair-numbered", "", {"z": f"a=1;password2={PLAIN}"}, J, "/xss"),
    ("named-numbered", "", {"name": "newPassword2", "value": PLAIN}, J, "/xss"),
    ("xml-numbered", "", {"z": f"<password2>{PLAIN}</password2>"}, F, "/xss"),
    ("xml-cdata", "", {"z": f"<r><password><![CDATA[{PLAIN}]]></password></r>"}, F, "/xss"),
    ("xml-cdata-spaced", "", {"z": f"<pin a='1'> \n<![CDATA[{PLAIN}]]></pin>"}, J, "/xss"),
    ("pair-url-absolute", f"&z=https%3A%2F%2Fu.test%2Fcb%3Fcode%3D{PLAIN}", None, "", "/xss"),
    ("pair-url-relative", f"&next=%2Fcb%3Fa%3D1%26code%3D{PLAIN}", None, "", "/xss"),
    ("pair-encoded-twice", f"&next=%252Fcb%253Fstate%253D{PLAIN}", None, "", "/xss"),
    ("pair-alone", "", {"z": f"a=1; pin={PLAIN}"}, F, "/xss"),
    ("xml", "", {"z": f"<r><password>{PLAIN}</password></r>"}, F, "/xss"),
    ("xml-attribute", "", {"z": f'<ns:pin a="1">{PLAIN}</ns:pin>'}, J, "/xss"),
    ("named-json", "", {"f": [{"name": "password", "value": PLAIN}]}, J, "/xss"),
    ("named-json-data", "", {"id": "userPin", "data": PLAIN}, J, "/xss"),
    ("named-form", "", {"field": "password", "val": PLAIN}, F, "/xss"),
    ("named-query", f"&name=password&content={PLAIN}", None, "", "/xss"),
    ("json-pair-local", "", {"h": ["pin", PLAIN]}, J, "/xss"),
    ("json-embedded-local", "", {"z": json.dumps({"a": [{"code": PLAIN}]})}, J, "/xss"),
    ("query-embedded-local", f"&z=%7B%22code%22%3A%22{PLAIN}%22%7D", None, "", "/xss"),
    *((f"prefix-{prefix}", "", {"z": f"x {prefix}{PLAIN}-{PLAIN}"}, F, "/xss")
      for prefix in PREFIXES),
    ("pem", "", {"z": "-----" + f"BEGIN PRIVATE KEY-----\n{PLAIN}"}, J, "/xss"),
    ("opaque-letters-digits", f"&z={LONG}", None, "", "/xss"),
    ("opaque-mixed", "", {"z": MIXED}, J, "/xss"),
    ("opaque-base64url", "", {"z": DASHED}, F, "/xss"),
    ("base64", "", {"z": base64.b64encode(f"bob:{OPAQUE}9".encode()).decode()}, F, "/xss"),
    *((f"path-{word}", "", None, "", f"/{word}/{PLAIN}") for word in (
        "otp", "totp", "pin", "tok", "sig", "signature", "jwt", "apikey", "api-key", "accesskey",
        "secretkey", "privatekey", "passwd", "pwd", "passcode", "sid", "sessionid", "ticket",
        "credentials")),
    ("path-encoded-word", "", None, "", f"/t%6Fken/{PLAIN}"),
    ("path-capability-digit", "", None, "", f"/shared-link/{DIGITS}"),
    ("encoded-beyond-the-bound", f"&z=%252525252541{PLAIN}", None, "", "/xss"),
]
SEEDS = (AWS, JWT, OPAQUE, "123456789", PLAIN, LONG, MIXED, DASHED, DIGITS,
         base64.b64encode(f"bob:{OPAQUE}9".encode()).decode())


def assert_clean(text: str) -> None:
    for _ in range(3):
        for seed in SEEDS:
            assert seed not in text, seed
        text = unquote(text)


@pytest.mark.parametrize("place", SECRET_PLACES, ids=[p[0] for p in SECRET_PLACES])
def test_i804_a_secret_in_the_request_is_never_written(place: Any, rig: Rig) -> None:
    _, extra, body, ctype, path = place
    if body is None:
        result = rig.reflected(path=path, extra=extra, url=f"{BASE}{path}?q={MARK}{extra}")
        sent = [f"q={MARK}" in g.url for g in rig.server.log]
        assert any(seed in unquote(unquote(g.url)) for g in rig.server.log for seed in SEEDS)
    else:
        refs = [rig.fetch(BASE + path, {**body, "q": v}, ctype) for v in (MARK, "a")]
        result = rig.emit(BASE + path, marker_signal(*refs))
        sent = [MARK.encode() in g.body for g in rig.server.log]
    assert sent == [True, False]                                     # the secret WAS on the wire
    assert result.summary.endswith("(proof not replayable: sensitive_value)")
    proof = proof_of(rig.findings()[0])
    assert (proof.replayable, proof.reason) == (False, "sensitive_value")
    assert [s.role for s in proof.steps] == ["baseline", "test"]     # the rest is still there
    assert proof.param is not None and proof.param.name == "q"
    assert_clean(rig.ledger_bytes())
    assert_clean(result.summary)
    assert rig.replay(proof).status == "not_replayable"


@pytest.mark.parametrize("ctype", [F, J])
def test_i804_a_profile_form_never_leaks_its_numbered_passwords(ctype: str, rig: Rig) -> None:
    """Review N1: ``password1`` / ``password2`` reached findings.jsonl in clear."""
    rig.server.echo = ("/profile",)
    fields = {"username": "a", "email": "a@b.test", "password1": OPAQUE[:7], "password2": PLAIN}
    for declared in (BASE + "/profile", f"{BASE}/profile?password2={PLAIN}"):
        refs = [rig.fetch(BASE + "/profile", {**fields, "username": v}, ctype)
                for v in (MARK, "a")]
        result = rig.emit(declared, marker_signal(*refs))
        assert PLAIN.encode() in rig.server.log[-1].body              # it WAS on the wire
        proof = proof_of(rig.found(result))
        assert (proof.replayable, proof.reason) == (False, "sensitive_value")
        assert proof.param is not None and proof.param.name == "username"
    assert rig.memory.endpoints()[-1].url == BASE + "/profile"
    for secret in (PLAIN, OPAQUE[:7]):
        assert secret not in rig.ledger_bytes()


@pytest.mark.parametrize("via", ["query", "form", "body"])
def test_i804_a_numbered_password_beside_a_probe_param_is_not_recorded(
        via: str, rig: Rig) -> None:
    case = BY_ID[f"markup_reflection-{via}"]
    ep, point = endpoint(rig, case), synth_point("xss", path=case.path, param="q", resolved_in=via)
    result = run_probe(rig, case, extra_params={"password2": PLAIN})
    assert result.replay is not None and result.replay.reason == "sensitive_value"
    assert _DECIDE_HUNT["xss"](rig.memory, "m", ep, point,
                               result.facts_with_proof()).finding is not None
    assert PLAIN not in rig.ledger_bytes()
    # the probe's OWN numbered field stays replayable
    probe, args = probe_of(rig, case)
    own = probe.run({**args, "param": "password2"}, rig.guard, rig.ctx).replay
    assert own is not None and own.replayable and own.param is not None
    assert own.param.name == "password2" and own.param.value != "[REDACTED]"


@pytest.mark.parametrize(("body", "ctype", "name"), [
    ({"user": {"code": "@"}}, J, '["user","code"]'), ({"user": {"password": "@"}}, J,
                                                     '["user","password"]'),
    ({"code": "@"}, J, "code"), ({"code": "@"}, F, "code"), ({"user[pin]": "@"}, F, "user[pin]"),
    ({"name": "password", "value": "@"}, F, "value"),
    ({"f": {"name": "password", "value": "@"}}, J, '["f","value"]'),
    ({"a": ["pin", "@"]}, J, '["a",1]'), ({"z": "1", "password": "x", "n": "@"}, F, "n"),
    ({"pin": {"n": "@"}}, J, '["pin","n"]'),            # a pair of KEYS is not a name + value
], ids=range(10))
def test_i804_a_model_value_under_a_secret_name_is_not_written_beside_the_request(
        body: dict[str, Any], ctype: str, name: str, rig: Rig) -> None:
    """Dropping the body is not enough: ``param.value`` and ``expect.marker`` repeat the value,
    and nothing in the value itself gives it away."""
    refs = [rig.fetch(BASE + "/any", json.loads(json.dumps(body).replace("@", v)), ctype)
            for v in (PLAIN, "a")]
    for ref, text in zip(refs, (PLAIN, "a"), strict=True):      # any page echoing the value
        path = rig.ctx.raw_dir.parent / ref
        path.write_bytes(path.read_bytes().split(b"\r\n\r\n")[0] + b"\r\n\r\n" + text.encode())
    result = rig.emit(BASE + "/any", marker_signal(*refs, PLAIN))
    proof = proof_of(rig.findings()[0])
    assert proof.reason == "sensitive_value"
    assert proof.param is not None and proof.param.name == name      # the identity is kept
    assert proof.param.value == proof.expect["marker"] == "[REDACTED]"
    assert PLAIN not in rig.ledger_bytes() and PLAIN not in result.summary


def test_i804_a_json_key_that_looks_like_a_json_name_does_not_cost_the_proof() -> None:
    proof = _proof(_json({"[k": "x"}), InjectedParam("[k", "json", "x"))
    assert proof.replayable and proof.param == InjectedParam("[k", "json", "x")


def test_i804_a_secret_is_the_reason_even_under_another_method() -> None:
    for probe in (True, False):
        sent = _sent(f"/a?password={OPAQUE}", b"", FORM, "PUT")
        proof = _proof(sent, InjectedParam("q", "query", "x"), probe=probe)
        assert (proof.reason, proof.steps[0].url) == ("sensitive_value", BASE + "/a")
    assert _proof(_sent("/a", b"", FORM, "PUT")).reason == "state_change"


def test_i804_a_body_is_masked_as_a_block() -> None:
    for sent in (_json({"a": "keep-me", "password": PLAIN}),
                 _sent("/a", f"a=keep-me&code={PLAIN}".encode(), FORM)):
        assert _proof(sent).steps[0].body == "[REDACTED]"
    assert _proof(_sent(f"/a?a=keep-me&code={PLAIN}")).steps[0].url == BASE + "/a"


def test_i804_the_scrub_is_total_and_bounded_near_the_caps() -> None:
    """No exception, no pathological regex: every unit repeated up to the size caps."""
    units = ["a", "a&", "a=b&", "=", "<a ", "<a>", "<a> ", "//", "//a", "%25", "%2525", "%", "+",
             "/", "/a", "a-", "A+_", "a1B-", "'\"", "\\", "{", "[", '{"', "http://a", "/otp/",
             "eyJ", "Bearer ", "password:", "a:b,", " ", "\n", "-----BEGIN ", "sk-", "a.b@", "&#",
             "\x00", "q[", "[$ne]", "\ud800", "É"]
    started = time.monotonic()
    for unit in units:
        text = (unit * 16300)[:16300]
        raw = text.encode("utf-8", errors="surrogatepass")
        for sent in (_sent("/a", raw, FORM), _sent("/a", raw, JSON), _sent("/a?q=" + text[:8000]),
                     _sent("/" + text[:8000]), _json({"q": [text[:8000]]})):
            for probe in (True, False):
                assert isinstance(_proof(sent, InjectedParam("q", "query", text), probe=probe),
                                  ReplayProof)
            differing_param(sent, sent)
        assert masked_url(BASE + "/" + text * 20).startswith("http")  # a declared URL has no cap
        sensitive_url(BASE + "/" + text * 20)
    deep: object = {"z": "a+b%2541"}
    for _ in range(9):
        deep = {"q": json.dumps(deep)}                                # quotes double at each level
    _proof(_json(deep))
    assert time.monotonic() - started < 60                            # ~4 s; a quadratic: minutes


def test_i804_a_secret_marker_param_title_or_declared_url_is_never_written(rig: Rig) -> None:
    # the marker itself (param value, expect and the request)
    assert rig.reflected(marker=JWT).facts["accepted"] is True
    proof = proof_of(rig.findings()[-1])
    assert proof.reason == "sensitive_value" and proof.param is not None
    assert proof.param.value == proof.expect["marker"] == "[REDACTED]"
    # a MODEL param whose NAME denotes a credential: no probe exemption
    rig.reflected("password", title="second")
    proof = proof_of(rig.findings()[-1])
    assert proof.reason == "sensitive_value" and proof.param is not None
    assert (proof.param.name, proof.param.value) == ("password", "[REDACTED]")
    assert MARK not in json.dumps([s.to_record() for s in proof.steps])
    # title, steps
    rig.reflected(title=f"XSS password={OPAQUE}", repro_steps=[f"curl -H 'Cookie: a={OPAQUE}'"])
    # the declared URL: same path => kept but masked, fragment and userinfo included
    for n, declared in enumerate((f"{BASE}/xss?token={OPAQUE}", f"{BASE}/xss#access_token={OPAQUE}",
                                  f"https://bob:{OPAQUE}@t.test/xss", f"{BASE}/xss#{JWT}",
                                  f"https://u.test/{AWS}", f"{BASE}/xss?{JWT}")):
        result = rig.reflected(url=declared, title=f"d{n}")
        assert rig.memory.endpoints()[-1].path == "/xss"
        assert proof_of(rig.found(result)).replayable is True
    assert_clean(rig.ledger_bytes())


def test_i804_a_param_name_that_is_a_secret_is_dropped(rig: Rig) -> None:
    exchange = Exchange(_sent(f"/a?{AWS}=x"), 200, 1, "x", 1)
    for probe in (True, False):
        proof = build_proof("marker_raw_reflection", [Sent("test", exchange)], probe=probe,
                            param=InjectedParam(AWS, "query", "x"))
        assert (proof.param, proof.reason) == (None, "sensitive_value")
        assert proof.steps[0].url == BASE + "/a"
        assert_clean(json.dumps(proof.to_record()))
    del rig


def _proof(sent: SentRequest, param: InjectedParam | None = None, kind: str = "sql_error",
           **kw: Any) -> ReplayProof:
    return build_proof(kind, [Sent("baseline", Exchange(sent, 200, 1, "x", 1))], param=param,
                       **kw)


def test_i804_only_three_headers_are_recorded_and_only_when_clean() -> None:
    sent = SentRequest("GET", BASE + "/a", {
        "Authorization": OPAQUE, "Cookie": OPAQUE, "X-Api-Key": OPAQUE, "X-Custom": OPAQUE,
        "Origin": "https://o.test", "referer": BASE + "/", "Content-Type": "text/plain"}, None)
    proof = _proof(sent)
    assert proof.replayable and dict(proof.steps[0].headers) == {
        "Origin": "https://o.test", "referer": BASE + "/", "Content-Type": "text/plain"}
    for name in ("Origin", "referer", "Content-Type"):
        dirty = _proof(replace(sent, headers={name: f"{BASE}/?token={OPAQUE}"}))
        assert (dirty.steps[0].headers, dirty.reason) == ({}, "sensitive_value")


@pytest.mark.parametrize(("sent", "reason"), [
    (_sent("/a?q=" + "b" * 8193), "too_large"),
    (_sent(f"/{AWS}/" + "b" * 8193), "too_large"),
    (_sent("/a", b"q=" + b"b" * 16384, FORM), "too_large"),
    (_sent("/a", b"\xff" + OPAQUE.encode(), FORM), "sensitive_value"),
    (_sent("/a", OPAQUE.encode() + b"{", JSON), "sensitive_value"),
    (_sent("/a", b'{"password": "' + OPAQUE.encode() + b'"', JSON), "sensitive_value"),
], ids=range(6))
def test_i804_an_oversized_or_unreadable_request_is_dropped(
        sent: SentRequest, reason: str) -> None:
    proof = _proof(sent)
    assert (proof.replayable, proof.reason) == (False, reason)
    record = json.dumps(proof.to_record())
    assert len(record) < 9000 and "b" * 8193 not in record
    assert_clean(record)


def test_i804_the_exact_size_bounds_are_still_replayable() -> None:
    assert _proof(_sent("/a?q=" + "b" * (8192 - len(BASE) - 5))).replayable
    assert _proof(_sent("/a", b"q=" + b"b" * 16382, FORM)).replayable


OWN = InjectedParam("password", "query", "bhx")


@pytest.mark.parametrize(("sent", "param", "kind", "replayable"), [
    (_sent("/a?password=bhx"), OWN, "sql_error", True),
    (_sent("/a?password[$ne]=bhx"), OWN, "operator_differential", True),
    (_sent("/a", b"password=bhx", FORM), replace(OWN, location="form"), "sql_error", True),
    (_sent("/a", b'{"password": "bhx"}', JSON), replace(OWN, location="json"), "sql_error", True),
    # the exemption is the probe's OWN field, at its OWN place: never a sibling
    (_sent("/a?password=hunter2SECRET", b"password=bhx", FORM), replace(OWN, location="form"),
     "sql_error", False),
    (_sent("/a?user=bhx&user[password]=hunter2SECRET"), replace(OWN, name="user"),
     "sql_error", False),
    (_sent("/a", b'{"user": {"password": "hunter2SECRET"}}', JSON),
     InjectedParam("user", "json", "bhx"), "sql_error", False),
    (_sent("/a", b'{"password": "bhx", "a": {"password": "hunter2SECRET"}}', JSON),
     replace(OWN, location="json"), "sql_error", False),
    (_sent("/a?Authorization=hunter2SECRET"), InjectedParam("Authorization", "header", "alg-none"),
     "jwt_unverified", False),
    (_sent("/a?password=hunter2SECRET"), OWN, "sql_second_order", False),
], ids=range(10))
def test_i804_a_probe_may_test_a_password_field_but_never_records_another_one(
        sent: SentRequest, param: InjectedParam, kind: str, replayable: bool) -> None:
    proof = _proof(sent, param, kind)
    assert proof.replayable is replayable
    assert_clean(json.dumps(proof.to_record()))
    if replayable:
        assert proof.steps[0].url == sent.url
        assert _proof(sent, param, kind, probe=False).reason == "sensitive_value"   # the model


@pytest.mark.parametrize("via", ["query", "form", "body"])
def test_i804_a_probe_on_a_password_param_stays_replayable(via: str, rig: Rig) -> None:
    for case_id in (f"markup_reflection-{via}", f"operator_differential-{via}"):
        if case_id == "operator_differential-form":
            continue
        case = BY_ID[case_id]
        probe, args = probe_of(rig, case)
        result = probe.run({**args, "param": "password"}, rig.guard, rig.ctx)
        assert result.replay is not None and result.replay.replayable is True, case_id
        assert rig.replay(result.replay).status == "reproduced"


@pytest.mark.parametrize("case", [c for c in CASES if c.family not in ("idor", "jwt", "cors")
                                  and (c.family, c.via) != ("nosqli", "body")],
                         ids=lambda c: c.id)
def test_i804_a_sensitive_co_field_makes_the_probe_proof_not_replayable(
        case: Case, rig: Rig) -> None:
    result = run_probe(rig, case, extra_params={"api_key": OPAQUE})
    assert result.replay is not None
    assert (result.replay.replayable, result.replay.reason) == (False, "sensitive_value")
    assert_clean(json.dumps(result.replay.to_record()))
    # the probe's own marker is inert: kept, for whoever reads the finding
    assert result.replay.param is not None and result.replay.param.value != "[REDACTED]"


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_i804_an_identity_is_written_by_name_only(case: Case, rig: Rig) -> None:
    assert hunt(rig, case) is not None
    text = rig.ledger_bytes()
    assert_clean(text)
    assert BOB not in text
    proof = proof_of(rig.findings()[0])
    names = {"alice", "bob"} if case.family == "idor" else {case.identity} - {None}
    assert {s.identity for s in proof.steps} - {None} == names


def test_i804_control_no_probe_payload_is_ever_judged_sensitive() -> None:
    nonce = "bhx1234abcd"
    values = [v for _, p, n in xss_probe.build_variants(nonce) for v in (p, n, nonce)]
    values += [p for _, p in ssti_probe.build_variants()] + [ssti_probe._BASE_VALUE]
    values += [v for s in (*sqli_probe.build_variants(), *sqli_probe.build_widening_variants())
               for v in (s.true_payload, s.false_payload)]
    values += [*sqli_probe._ERROR_PAYLOADS, *sqli_probe._SO_ERROR_PAYLOADS,
               "1' AND SLEEP(2)-- -", "1' AND SLEEP(0)-- -"]
    values += [p for _, p in open_redirect_probe.build_variants()]
    values += [p for _, p in path_traversal_probe.build_variants("robots.txt")]
    values += [build(cmd(1234, 5678)) for _, build in cmdi_probe._ALL_SEPARATORS
               for cmd in (cmdi_probe._cmd_arith, cmdi_probe._cmd_expr,
                           cmdi_probe._cmd_expr_split)]
    values += [nosqli_probe._MARKER, nosqli_probe._BASE_VALUE, cors_probe.ORIGIN_1,
               cors_probe.ORIGIN_2]
    assert len(values) > 50 and [v for v in values if carries_secret(v)] == []
    # nor as a JSON leaf beside a ``value`` / ``content`` field, nor as a form value
    for value in values:
        for sent in (_json({"content": "x", "q": value}), _json({"q": {"$ne": value}}),
                     _sent("/a?" + urlencode({"q": value, "data": "1"}))):
            assert _proof(sent).replayable, value


def test_i804_control_ordinary_names_values_and_paths_stay_replayable() -> None:
    uuid, oid = "550e8400-e29b-41d4-a716-446655440000", "507f1f77bcf86cd799439011"
    for value in (uuid, oid, "how-to-build-a-2024-web-app-in-ten-steps", "2024-01-01T00:00:00Z",
                  "<code>x</code>", "a=1&b=2", "/next?page=2", "12345678901234567890123",
                  "ABCDEFGHIJK12345", "AbCdEfGhIjKlMnOp", "a%252520b"):      # 3 layers: readable
        assert carries_secret(value) is False, value
        assert _proof(_json({"z": value})).replayable, value
    for name in ("country_code", "sort_key", "author", "design", "spinner", "opinion", "signal",
                 "topic", "statecode", "keyword", "ids[]", "user[name]", "page2", "address1",
                 "line2", "passenger1", "author2", "postcode", "status1", "spine", "success",
                 "assess", "possession", "assessment2", "credit", "credit_limit", "incredible",
                 "compass2", "app_keyword", "app_name", "reset", "barcode", "promo_code", "key_id2",
                 "subscription", "access_level", "login", "x1", "1", "", "2024", "md5", "utf8"):
        assert proof_mod.secret_name(name) is False, name
    assert proof_mod.secret_name("%252525252561") and carries_secret("%252525252561")  # 4: not
    assert sensitive_url(BASE + "/" + "a/" * 4500) is True            # over the cap: not judged
    for path in ("/auth/login", "/api/key/list", f"/users/{uuid}", f"/items/{oid}",
                 "/blog/10-tips-for-2024", "/api/v2/keys"):
        assert sensitive_url(BASE + path) is False, path


@pytest.mark.parametrize("url", [
    BASE, BASE + "/", BASE + "/a/b?q=1&author=bob&sort_key=2#top", BASE + "/a%20b?x=%3Cb%3E",
    BASE + "/é", BASE + "//x/../y", BASE + "/a%3Fb%23c%0Ad", "/relative?q=1", "t.test/x"])
def test_i804_control_an_ordinary_url_is_not_sensitive(url: str) -> None:
    assert sensitive_url(url) is False


def test_i804_the_value_of_a_probe_param_is_judged_too() -> None:
    for value in (AWS, "b" * 16385):
        proof = _proof(_sent("/a?q=1"), InjectedParam("q", "query", value))
        assert proof.param == InjectedParam("q", "query", "[REDACTED]")
        assert (proof.replayable, proof.reason) == (False, "sensitive_value")
    proof = _proof(_sent("/a?q=1"), expect={"needle": AWS, "n": 2, "engine": "MySQL"})
    assert dict(proof.expect) == {"needle": "[REDACTED]", "n": 2, "engine": "MySQL"}
    assert proof.reason == "sensitive_value"


def test_i804_masking_is_stable_and_total() -> None:
    assert masked_url(BASE + "/a?z=" + "b" * 9000) == BASE + "/a"     # only the PATH is capped
    assert masked_url(BASE + "/" + "b/" * 9000) == BASE + "/[REDACTED]"
    for url in (f"{BASE}/{AWS}/x?q=1", f"{BASE}/a?{JWT}=1", f"https://u:{OPAQUE}@t.test/a",
                f"{BASE}/o%2574p/{PLAIN}", f"{BASE}/x/otp/{PLAIN}#{PLAIN}", f"{BASE}/a?z={PLAIN}",
                f"{BASE}/a;sid={OPAQUE}", f"{BASE}/a%3Bsid%3D{OPAQUE}", "http://[", "nothing"):
        masked = masked_url(url)
        assert_clean(masked)
        assert masked_url(masked) == masked


# === I805 the proof stays out of ``facts`` =====================================================

@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_i805_facts_never_hold_the_proof(case: Case, rig: Rig) -> None:
    result = run_probe(rig, case)
    assert "replay" not in result.facts and result.replay is not None
    assert result.facts_with_proof() == {**result.facts, "replay": result.replay}
    json.dumps(result.facts)


def test_i805_the_captured_request_is_the_callers_before_identify(rig: Rig) -> None:
    headers = {"X-Own": "1"}
    resp = rig.http.request("GET", BASE + "/xss?q=a", "PASSIVE_RECON", headers=headers)
    assert rig.server.log[-1].headers["user-agent"] == UA  # identify ran, on the wire
    assert resp.sent == SentRequest("GET", BASE + "/xss?q=a", {"X-Own": "1"}, None)
    headers["X-Own"] = "2"                                 # a copy, not the caller's object
    assert resp.sent is not None and resp.sent.headers == {"X-Own": "1"}
    assert "X-Own" not in repr(resp.sent)


def test_i805_the_mcp_output_of_idor_probe_is_unchanged(tmp_path: Path) -> None:
    workspace = tmp_path / "state" / "bughunter_shop.test"
    workspace.mkdir(parents=True)
    (workspace / "accounts.json").write_text(json.dumps({"identities": {
        "A": {"Authorization": "Bearer tokA"}, "B": {"Authorization": "Bearer tokB"}},
        "model_hunt_identities": {"A": ["https://shop.test"], "B": ["https://shop.test"]}}))
    with mcp_runtime() as runtime:
        result = mcp_call(McpServer(runtime), "idor_probe", {
            "url_template": "https://shop.test/rest/basket/{id}", "id_self": 1, "id_other": 2,
            "identity_self": "A", "identity_other": "B"})
    facts = result["structuredContent"]["facts"]  # type: ignore[index]
    assert facts["cross_user_access"] is True
    assert '"replay"' not in json.dumps(result) and "replayable" not in json.dumps(result)


# === I806 hyp. 962: the proven param is part of the identity ===================================

def test_i806_two_params_of_one_endpoint_are_two_findings(rig: Rig) -> None:
    rig.reflected("q", title="XSS")
    rig.reflected("password", title="XSS")       # masked value, proven NAME
    rig.emit(BASE + "/xss", marker_signal(rig.fetch(BASE + "/xss", {"q": MARK}),
                                          rig.fetch(BASE + "/xss", {"q": "a"})), title="XSS")
    found = rig.findings()
    assert len(found) == 3                        # q, password, and q of the POST
    assert len({f.dedup_key for f in found[:2]}) == 2
    assert found[0].dedup_key == found[2].dedup_key      # same class, another instance (method)


def test_i806_one_param_is_one_finding_whatever_the_title(rig: Rig) -> None:
    rig.reflected("q", title="XSS")
    rig.reflected("q", title="other words")
    rig.reflected("q", title="XSS on the page [nope]")     # a WRONG suffix loses to the proof
    (finding,) = rig.findings()
    assert finding.title == "XSS on the page [nope]"
    rig.reflected("password", title="XSS [q]")
    assert len(rig.findings()) == 2


def test_i806_the_proven_param_wins_only_for_the_model_kinds() -> None:
    for kind in MODEL_KINDS:
        proof = ReplayProof(kind, param=InjectedParam("q", "query", "x"))
        assert proven_location(proof) == "query" and proven_location(
            replace(proof, param=None)) == ""
        assert proven_param(proof) == "q" and identity_param("t [z]", proof) == "q"
        assert proven_param(replace(proof, param=None)) == ""
    for kind in PROBE_KINDS | STATE_KINDS:
        proof = ReplayProof(kind, param=InjectedParam("id", "path", "2"))
        assert proven_param(proof) == "" and identity_param("t [z]", proof) == "z"
        assert proven_location(proof) == ""
    assert proven_location(None) == ""
    assert proven_param(None) == "" and identity_param("t", None) == ""


def test_i806_a_raw_line_with_the_same_key_but_another_param_is_not_merged(rig: Rig) -> None:
    rig.reflected("q")
    (line,) = [json.loads(x) for x in rig.memory.findings_path.read_text("utf-8").splitlines()]
    line["evidence"]["replay"]["param"]["name"] = "other"
    rig.memory.findings_path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    rig.reflected("q")
    first, second = rig.findings()
    assert first.id != second.id and first.dedup_key == second.dedup_key


SIBLINGS = [("query", "user[name]", "user[email]"), ("form", "user[name]", "user[email]"),
            ("json", '["user","name"]', '["user","email"]'), ("query", "ids[0]", "ids[1]"),
            ("query", "$filter", "$select")]


def inject(rig: Rig, via: str, names: tuple[str, str], target: str, **args: Any) -> ToolResult:
    """Baseline and marker on ``target``, its sibling keeping its value."""
    def send(value: str) -> str:
        fields = {n: value if n == target else "b" for n in names}
        if via == "query":
            return rig.fetch(f"{BASE}/echo?{urlencode(fields)}")
        if via == "json":
            return rig.fetch(BASE + "/echo", {"user": {json.loads(n)[1]: v
                                                       for n, v in fields.items()}}, "json")
        return rig.fetch(BASE + "/echo", fields)

    return rig.emit(BASE + "/echo", marker_signal(send(MARK), send("a")),
                    **{"title": "Reflected input", **args})


@pytest.mark.parametrize("validated", [False, True], ids=["draft", "validated"])
@pytest.mark.parametrize(("via", "one", "two"), SIBLINGS, ids=[f"{v}-{a}" for v, a, _ in SIBLINGS])
def test_i806_two_nested_params_are_two_findings(
        via: str, one: str, two: str, validated: bool, rig: Rig) -> None:
    """Review B1: the second finding was merged, or LOST when the first one was validated."""
    first = rig.found(inject(rig, via, (one, two), one))
    if validated:
        first = rig.validate(first)
    second = inject(rig, via, (one, two), two)
    assert "already" not in second.facts
    found = rig.findings()
    assert len(found) == 2 and found[0] == first and found[1].status == "draft"
    assert [proof_of(f).param for f in found] == [InjectedParam(n, via, MARK) for n in (one, two)]
    assert len({f.dedup_key for f in found}) == 2
    inject(rig, via, (one, two), two, title="again")                  # a re-run still merges
    assert len(rig.findings()) == 2


def test_i806_one_post_field_name_at_two_places_is_two_records_of_one_class(rig: Rig) -> None:
    def at(query: str, form: str) -> str:
        return rig.fetch(f"{BASE}/echo?q={query}", {"q": form})

    for _ in range(2):                                                # the re-run merges each
        rig.emit(BASE + "/echo", marker_signal(at(MARK, "b"), at("a", "b")), title="XSS")
        rig.emit(BASE + "/echo", marker_signal(at("b", MARK), at("b", "a")), title="XSS")
    found = rig.findings()
    assert [proof_of(f).param for f in found] == [
        InjectedParam("q", "query", MARK), InjectedParam("q", "form", MARK)]
    assert found[0].dedup_key == found[1].dedup_key
    assert [len(g.members) for g in groups(rig)] == [2]


def test_i806_a_proven_get_and_an_unproven_one_titled_alike_are_one_record(rig: Rig) -> None:
    rig.reflected()
    signal = marker_signal(rig.fetch(f"{BASE}/xss?q={MARK}"), rig.fetch(BASE + "/xss?q=a"))
    rig.emit(BASE + "/xss", signal, ctx=rig.new_ctx(), title="XSS [q]")
    assert len(rig.findings()) == 1


def groups(rig: Rig) -> list[Any]:
    memory = Memory(rig.tmp / "ws")
    return group_findings(memory.findings(), {h.id: h for h in memory.hypotheses()},
                          {e.id: e for e in memory.endpoints()})


# === I806_b two URLs masked alike are not proven to be one =====================================

MASKED_PAIRS = [
    ("/blog/how-to-configure-your-brand-new-home-router-in-ten-steps",
     "/blog/why-our-summer-catalogue-is-the-best-one-we-have-made-yet"),
    ("/code/python", "/code/rust"), ("/session/agenda", "/session/notes")]


@pytest.mark.parametrize("validated", [False, True], ids=["draft", "validated"])
@pytest.mark.parametrize("pair", MASKED_PAIRS, ids=["slug", "code", "session"])
def test_i806_b_two_masked_paths_are_never_merged(
        pair: tuple[str, str], validated: bool, rig: Rig) -> None:
    """Review B2: both endpoints read ``…/[REDACTED]``: the second finding was lost."""
    rig.server.echo = pair
    first = rig.found(rig.reflected(path=pair[0], title="XSS [q]"))
    if validated:
        first = rig.validate(first)
    second = rig.reflected(path=pair[1], title="XSS [q]")
    assert "already" not in second.facts
    (one, two) = rig.findings()
    assert one == first and two.id == second.facts["finding_id"]
    urls = {e.url for e in rig.memory.endpoints()}
    assert len(urls) == 1 and "[REDACTED]" in urls.pop()              # indistinguishable on disk
    assert [f.dedup_key for f in (one, two)] == [solo_dedup_key(f.id) for f in (one, two)]
    assert one.origin == two.origin == BASE                           # the origin stays known
    assert [len(g.members) for g in groups(rig)] == [1, 1]
    rig.reflected(path=pair[0], title="XSS [q]")                      # a re-run: one more record
    found = rig.findings()
    assert len(found) == 3 and found[0] == first


def test_i806_b_a_masked_endpoint_of_a_probe_merges_as_before(rig: Rig) -> None:
    masked = "/session/[REDACTED]"
    for path in (masked, "/session/%5BREDACTED%5D"):
        first = probe_emission(rig.memory, f"a{path}", PROBE_PROOF, path=path)
        assert first.dedup_key != solo_dedup_key(first.id)
        assert probe_emission(rig.memory, f"b{path}", PROBE_PROOF, path=path).id == first.id
        model = [probe_emission(rig.memory, f"{n}{path}", None, path=path, source="emit_finding")
                 for n in "cd"]
        assert [m.dedup_key for m in model] == [solo_dedup_key(m.id) for m in model]
        assert len({m.id for m in model}) == 2
        # on its own, the instance is not provable either (a foreign line may carry any key)
        eps = {e.id: e.to_record() for e in rig.memory.endpoints()}
        hyps = {h.id: h.to_record() for h in rig.memory.hypotheses()}
        assert Memory._instance_of(f"hyc{path}", "t [q]", None, hyps, eps) is None
        assert Memory._instance_of(f"hya{path}", "t [q]", None, hyps, eps) == (path, "GET", "q", "")


# === I807–I809 hyp. 966: what a re-emission does to a validated record =========================

def test_i807_a_model_re_emission_leaves_a_validated_record_byte_for_byte(rig: Rig) -> None:
    rig.reflected()
    validated = rig.validate(rig.findings()[0])
    before = rig.memory.findings_path.read_bytes()
    again = rig.reflected(title="again")
    assert again.summary == (
        f"emit_finding: signal verified, but finding {validated.id} is ALREADY validated: "
        "it was left unchanged and no draft was recorded")
    assert again.facts["already"] == "validated" and again.facts["accepted"] is True
    assert again.facts["finding_id"] == validated.id
    # VA1 (PLAN §VA1.7): from another run it is not even a verified signal
    signal = marker_signal(rig.fetch(f"{BASE}/xss?q={MARK}"), rig.fetch(BASE + "/xss?q=a"))
    ledger = rig.ledger_bytes()
    assert_refused(rig, rig.emit(BASE + "/xss", signal, ctx=rig.new_ctx(), title="XSS [q]"),
                   NOT_RECORDED, ledger)
    assert rig.memory.findings_path.read_bytes() == before
    assert rig.findings() == [validated]


def test_i807_an_older_validated_does_not_swallow_a_model_emission_on_a_draft(rig: Rig) -> None:
    anchor = rig.validate(probe_emission(rig.memory, 1, None))
    assert probe_emission(rig.memory, 2, None).id == "fd2"
    model = ReplayProof("marker_raw_reflection", param=InjectedParam("q", "query", "x"))
    for n, proof in ((3, model), (4, replace(model, replayable=False, reason="too_large"))):
        saved = probe_emission(rig.memory, n, proof, source="emit_finding")
        assert (saved.id, saved.status, saved.hypothesis_id) == ("fd2", "draft", f"hy{n}")
        assert rig.findings() == [anchor, saved]                      # WRITTEN, not just returned
        assert proof_of(rig.findings()[1]) == proof


def test_i807_a_retracted_record_is_revived_by_the_model(rig: Rig) -> None:
    rig.reflected()
    (draft,) = rig.findings()
    rig.memory.add_finding(replace(draft, ts="", status="retracted"))
    assert rig.reflected().summary.endswith("(proof replayable)")
    (again,) = rig.findings()
    assert (again.id, again.status) == (draft.id, "draft")


UNREPLAYABLE = [None, ReplayProof("markup_reflection", replayable=False, reason="sensitive_value"),
                ReplayProof("csrf_state_change", replayable=False, reason="state_change")]


def probe_emission(memory: Memory, n: int | str, proof: ReplayProof | None, *,
                   path: str = "/s", source: str = "xss_autohunt") -> Finding:
    memory.add_endpoint(Endpoint(f"ep{n}", "", "GET", BASE + path, "t.test", path,
                                 source=source))
    memory.add_hypothesis(Hypothesis(f"hy{n}", "", f"ep{n}", "xss"))
    return memory.add_finding(Finding(
        f"fd{n}", "", f"hy{n}", "Reflected XSS on /s [q]", "LOW", [], [], [],
        Evidence("raw/a", "raw/b", "", True, proof), None, "draft"))


@pytest.mark.parametrize("proof", UNREPLAYABLE, ids=["absent", "sensitive", "state"])
def test_i808_an_unreplayable_probe_emission_never_demotes_the_anchor(
        proof: ReplayProof | None, rig: Rig) -> None:
    first = probe_emission(rig.memory, 0, proof)
    anchor = rig.validate(first)
    for n in range(1, 5):
        saved = probe_emission(rig.memory, n, proof)
        assert (saved.status, saved.id) == ("draft", f"fd{n}")
        # the campaign gets a draft it can take
        item = transition(_item("to_hunt"), "HUNT_POSITIVE", actor="engine", step=1,
                          finding=saved)
        assert (item.status, item.finding_id) == ("to_validate", f"fd{n}")
        assert probe_emission(rig.memory, n + 100, proof).id == f"fd{n}"
        found = {f.id: f for f in rig.findings()}
        assert len(found) == n + 1 and found["fd0"] == anchor
        assert [f.status for f in found.values()] == ["validated"] * n + ["draft"]
        rig.validate(saved)                                          # both validated, next cycle


@pytest.mark.parametrize("proof", UNREPLAYABLE, ids=["absent", "sensitive", "state"])
def test_i808_the_twin_is_kept_once_validated(proof: ReplayProof | None, rig: Rig) -> None:
    """Review B3, its 5 steps: the 3rd emission demoted the 2nd, VALIDATED record."""
    rig.validate(probe_emission(rig.memory, 1, PROBE_PROOF))          # 1, 2
    twin = rig.validate(probe_emission(rig.memory, 2, proof))         # 3, 4
    before = rig.memory.findings_path.read_text("utf-8").splitlines()
    assert probe_emission(rig.memory, 3, proof).id not in {"fd1", twin.id}        # 5
    after = rig.memory.findings_path.read_text("utf-8").splitlines()
    assert after[:-1] == before
    assert [f.status for f in rig.findings()] == ["validated", "validated", "draft"]


def _sequences(length: int) -> Iterator[str]:
    """Every order of R(eplayable) / N(on-replayable) / 0 (no proof) emissions, V(alidate) and
    X (retract) of the last touched record; V and X never open nor follow one another."""
    for n in range(2, length + 1):
        for ops in itertools.product("RN0VX", repeat=n):
            if ops[0] not in "VX" and not any(
                    a in "VX" and b in "VX" for a, b in itertools.pairwise(ops)):
                yield "".join(ops)


@pytest.mark.parametrize("source", ["xss_autohunt", "emit_finding"])
def test_i808_no_order_of_events_lets_an_unreplayable_emission_touch_a_validated(
        source: str, tmp_path: Path) -> None:
    model = source == "emit_finding"
    good = (ReplayProof("marker_raw_reflection", param=InjectedParam("q", "query", "x"))
            if model else PROBE_PROOF)
    proofs = {"R": good, "N": replace(good, replayable=False, reason="sensitive_value"), "0": None}
    sequences = list(_sequences(5))
    assert len(sequences) == 15 + 63 + 279 + 1215
    for ops in sequences:
        memory = Memory(tmp_path / ops)
        for n, op in enumerate(ops):
            held = {f.id: f for f in memory.findings() if f.status == "validated"}
            if op in proofs:
                last = probe_emission(memory, n, proofs[op], source=source)
                now = {f.id: f for f in memory.findings()}
                if op != "R" or model:                                # the invariant
                    assert {i: now[i] for i in held} == held, (ops, n)
                assert last.status == "draft" or (model and last == held[last.id]), (ops, n)
            else:
                last = memory.add_finding(replace(
                    last, ts="", status="validated" if op == "V" else "retracted",
                    validator=CONFIRMED if op == "V" else None))


def test_i808_an_unreplayable_emission_on_a_draft_refreshes_it(rig: Rig) -> None:
    probe_emission(rig.memory, 0, PROBE_PROOF)
    assert probe_emission(rig.memory, 1, None).id == "fd0"
    (only,) = rig.findings()
    assert only.evidence.replay is None


PROBE_PROOF = ReplayProof("markup_reflection")


def test_i809_a_replayable_probe_emission_reopens_the_same_record(rig: Rig) -> None:
    rig.validate(probe_emission(rig.memory, 0, PROBE_PROOF))
    for n in range(1, 4):
        saved = probe_emission(rig.memory, n, PROBE_PROOF)
        assert (saved.id, saved.status, saved.validator) == ("fd0", "draft", None)
        assert len(rig.findings()) == 1
        rig.validate(saved)


def test_i809_through_the_real_probe(rig: Rig) -> None:
    case = BY_ID["markup_reflection-query"]
    first = hunt(rig, case)
    assert first is not None
    rig.validate(first)
    again = hunt(rig, case)
    assert again is not None and (again.id, again.status) == (first.id, "draft")
    assert len(rig.findings()) == 1


# === I810 state kinds are never replayed =======================================================

NOT_REPLAYED = replay_mod.ReplayOutcome("not_replayable", "state_change")

@pytest.mark.parametrize(("reader", "signal", "roles"), [
    ("/reader-err", "error", ("baseline", "setter", "test")),
    ("/reader", "boolean", ("baseline", "setter", "true", "false", "true", "false")),
])
def test_i810_second_order_records_the_winning_setter(
        reader: str, signal: str, roles: tuple[str, ...], rig: Rig) -> None:
    proof = proof_of(hunt_second_order(rig, reader))
    assert (proof.kind, proof.replayable, proof.reason) == (
        "sql_second_order", False, "state_change")
    assert tuple(s.role for s in proof.steps) == roles, signal
    for step in proof.steps:
        assert_step_was_received(step, rig.server.log)
        assert step.url == BASE + ("/store" if step.role == "setter" else reader)
    setter = proof.steps[1]
    assert setter.method == "POST" and proof.param is not None
    # the param of the SETTER, carrying the payload that won
    assert (proof.param.name, proof.param.location) == ("q", "form")
    assert dict(parse_qsl(setter.body or ""))["q"] == proof.param.value
    won = {"error": sqli_probe._SO_ERROR_PAYLOADS[0],
           "boolean": sqli_probe.build_widening_variants()[0].true_payload}[signal]
    assert proof.param.value == won
    assert_clean(rig.ledger_bytes())
    rig.server.log.clear()
    for candidate in (proof, replace(proof, replayable=True, reason="")):   # even if forged
        assert rig.replay(candidate) == NOT_REPLAYED
    assert rig.server.log == []


def test_i810_a_password_setter_is_masked(rig: Rig) -> None:
    proof = proof_of(hunt_second_order(rig, "/reader-err", "password"))
    assert proof.reason == "state_change" and proof.param is not None
    assert proof.param.name == "password"


def test_i810_csrf_is_described_never_replayed(rig: Rig) -> None:
    finding = hunt_csrf(rig)
    proof = proof_of(finding)
    assert proof == ReplayProof(
        "csrf_state_change", (ReplayStep("test", "POST", BASE + "/csrf", identity="alice"),),
        replayable=False, reason="state_change")
    text = json.dumps(proof.to_record())
    assert "email" not in text and "x.test" not in text and "csrf_token" not in text
    assert_clean(rig.ledger_bytes())
    rig.server.log.clear()
    for candidate in (proof, replace(proof, replayable=True, reason="")):
        assert rig.replay(candidate) == NOT_REPLAYED
    assert rig.server.log == []
    masked = unsent_proof("csrf_state_change", "GET", f"{BASE}/csrf?csrf_token={OPAQUE}", None)
    assert_clean(json.dumps(masked.to_record()))


# === I811 inconclusive, never a refutation =====================================================

@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
@pytest.mark.parametrize("code", [500, 429, 503])
def test_i811_a_control_that_no_longer_answers_the_same_is_inconclusive(
        code: int, case: Case, rig: Rig) -> None:
    proof = proof_of(hunt(rig, case))  # type: ignore[arg-type]
    rig.server.fixed = True
    controls = [n for n, s in enumerate(proof.steps) if s.role in CONTROL_ROLES]
    assert controls
    every = range(len(proof.steps)) if code != 500 else controls
    for broken in every:
        count = iter(range(99))

        def answer(req: httpx.Request, broken: int = broken, count: Any = count
                   ) -> httpx.Response:
            return (httpx.Response(code) if next(count) == broken else rig.server(req))

        http = HttpClient(rig.guard, client=httpx.Client(transport=httpx.MockTransport(answer)),
                          sleep=lambda _s: None)
        outcome = rig.replay(proof, http=http)
        assert (outcome.status, outcome.reason) == ("inconclusive", "control_changed"), broken
        assert Path(outcome.evidence_ref).is_file()


@pytest.mark.parametrize("code", [500, 429, 503])
def test_i811_the_same_rule_holds_on_the_model_path(code: int, rig: Rig) -> None:
    rig.reflected()
    proof = proof_of(rig.findings()[0])
    rig.server.status = {"q=a": code}
    assert rig.replay(proof).reason == "control_changed"
    rig.server.status = {"q=" + MARK: code}
    outcome = rig.replay(proof)
    assert (outcome.status, outcome.reason) == (
        ("not_reproduced", "marker not present raw in the response body") if code == 500
        else ("inconclusive", "control_changed"))


def model_differential(rig: Rig, kind: str) -> ReplayProof:
    path, values, names = {
        "boolean_differential": ("/toggle", ("off", "on") * 2,
                                 ("false_ref", "true_ref", "false_ref_2", "true_ref_2")),
        "timing_differential": ("/slow", ("a", "zz") * 2,
                                ("fast_ref", "slow_ref", "fast_ref_2", "slow_ref_2"))}[kind]
    refs = [rig.fetch(f"{BASE}{path}?q={v}") for v in values]
    extra = {"min_delta_ms": 250} if kind == "timing_differential" else {}
    rig.emit(BASE + path, {"kind": kind, **extra, **dict(zip(names, refs, strict=True))})
    proof = proof_of(rig.findings()[-1])
    assert proof.replayable and rig.replay(proof).status == "reproduced"
    return proof


@pytest.mark.parametrize("code", [500, 403, 302])
@pytest.mark.parametrize("kind", ["boolean_differential", "timing_differential"])
def test_i811_a_dead_application_never_refutes_a_model_differential(
        kind: str, code: int, rig: Rig) -> None:
    proof = model_differential(rig, kind)
    rig.server.status = {BASE: code}
    outcome = rig.replay(proof)
    assert (outcome.status, outcome.reason) == ("inconclusive", "control_changed")


@pytest.mark.parametrize("code", [500, 403])
@pytest.mark.parametrize("kind", ["boolean_differential", "timing_differential"])
def test_i811_each_side_of_a_model_differential_keeps_its_status(
        kind: str, code: int, rig: Rig) -> None:
    """A TRUE side now blocked, whose error page is longer than FALSE, is not the signal."""
    proof = model_differential(rig, kind)
    for n, step in enumerate(proof.steps):
        count = iter(range(99))

        def answer(req: httpx.Request, n: int = n, count: Any = count) -> httpx.Response:
            return (httpx.Response(code, text="blocked " * 5) if next(count) == n
                    else rig.server(req))

        http = HttpClient(rig.guard, client=httpx.Client(transport=httpx.MockTransport(answer)))
        outcome = rig.replay(proof, http=http)
        if step.role == "slow":                    # not a control: the verifier decides
            assert outcome.status == "not_reproduced"
        else:
            assert (outcome.status, outcome.reason) == ("inconclusive", "control_changed"), n


def test_i811_a_slow_side_that_times_out_at_the_gateway_is_still_slow(rig: Rig) -> None:
    proof = model_differential(rig, "timing_differential")
    rig.server.fixed, rig.server.status, rig.server.lag = True, {"q=zz": 504}, {"q=zz": 1.0}
    assert rig.replay(proof).status == "reproduced"


def test_i811_the_sides_of_a_probe_differential_are_not_controls(rig: Rig) -> None:
    """A fix by validation answers 400 to the payload: refuted, not inconclusive."""
    for case_id in ("operator_differential-query", "sql_boolean-query"):
        proof = stored_proof(rig, case_id)
        answers = [_html("row " * 50), *[_html("bad", 400)] * 4]
        if case_id == "operator_differential-query":
            answers[0] = _html("")
        assert scripted(rig, proof, answers).status == "not_reproduced"


def test_i811_another_status_of_the_same_class_is_not_a_change(rig: Rig) -> None:
    probe = stored_proof(rig, "computed_marker-query")
    rig.reflected()
    model = proof_of(rig.findings()[-1])
    for proof in (probe, model):
        assert proof.steps[0].status == 200
        assert scripted(rig, proof, [(204, "", {}), _html("= @M@")]).status == "reproduced"
        assert scripted(rig, proof, [(204, "", {}), _html("= ")]).status == "not_reproduced"


def test_i811_a_429_already_recorded_is_not_a_change(rig: Rig) -> None:
    rig.server.status = {"q=a": 429}
    rig.reflected()
    proof = proof_of(rig.findings()[0])
    assert proof.steps[0].status == 429 and rig.replay(proof).status == "reproduced"


@pytest.mark.parametrize(("needle", "lag", "status", "reason"), [
    ("/sqlt?q=1\n", 1.0, "inconclusive", "timing_noise"),             # baseline: half the sleep
    ("SLEEP(0)", 1.0, "inconclusive", "timing_noise"),                # control
    ("/sqlt?q=1\n", 0.999, "not_reproduced", ""),
    ("SLEEP(2)", 1.0, "not_reproduced", ""),                          # only the slow step moved
])
def test_i811_sql_timing_noise(needle: str, lag: float, status: str, reason: str,
                               rig: Rig) -> None:
    proof = proof_of(hunt(rig, BY_ID["sql_timing"]))  # type: ignore[arg-type]
    assert [s.elapsed_ms for s in proof.steps] == [0, 0, 2000]
    rig.server.fixed, rig.server.lag = True, {needle: lag}
    outcome = rig.replay(proof)
    assert (outcome.status, outcome.reason) == (status, reason)


@pytest.mark.parametrize(("needle", "lag", "status", "reason"), [
    ("q=a", 0.375, "inconclusive", "timing_noise"),      # fast >= 125 (recorded maximum) + 250
    ("q=a", 0.3125, "not_reproduced", "slow-fast below 250 ms in at least one trial"),
    ("q=zz", 0.125, "not_reproduced", "slow-fast below 250 ms in at least one trial"),
    ("q=zz", 0.375, "reproduced", ""),
])
def test_i811_model_timing_noise(needle: str, lag: float, status: str, reason: str,
                                 rig: Rig) -> None:
    def run(value: str, extra: float = 0.0) -> str:
        rig.server.lag = {"q=" + value: extra}
        return rig.fetch(f"{BASE}/slow?q={value}")

    result = rig.emit(BASE + "/slow", {
        "kind": "timing_differential", "min_delta_ms": 250, "fast_ref": run("a"),
        "slow_ref": run("zz"), "fast_ref_2": run("a", 0.125), "slow_ref_2": run("zz")})
    assert result.summary.endswith("(proof replayable)")
    proof = proof_of(rig.findings()[0])
    assert [s.elapsed_ms for s in proof.steps] == [0, 500, 125, 500]
    rig.server.fixed, rig.server.lag = True, {needle: lag}
    outcome = rig.replay(proof)
    assert (outcome.status, outcome.reason) == (status, reason)


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ReadTimeout])
def test_i811_a_transport_error_is_inconclusive(
        error: type[httpx.TransportError], rig: Rig) -> None:
    rig.reflected()
    proofs = [proof_of(rig.findings()[0]),
              proof_of(hunt(rig, BY_ID["sql_error-form"]))]  # type: ignore[arg-type]
    rig.server.raises = error
    for proof in proofs:
        outcome = rig.replay(proof)
        assert (outcome.status, outcome.reason) == (
            "inconclusive", f"transport:{error.__name__}")


@pytest.mark.parametrize("case_id", ["cross_user_read", "jwt_unverified", "cors_reflection",
                                     "sql_error-query"])
def test_i811_a_missing_session_is_inconclusive_and_sends_nothing(
        case_id: str, rig: Rig) -> None:
    proof = proof_of(hunt(rig, BY_ID[case_id]))  # type: ignore[arg-type]
    rig.server.log.clear()
    only_bob, no_jwt = SessionStore(), SessionStore()
    only_bob.set(Identity("bob", {"Authorization": f"Bearer {BOB}"}))
    stores: list[SessionStore | None] = [None, only_bob]
    if case_id == "jwt_unverified":
        no_jwt.set(Identity("alice", {"Cookie": "a=b"}))
        stores.append(no_jwt)
    for sessions in stores:
        outcome = rig.replay(proof, sessions=sessions)
        assert (outcome.status, outcome.reason) == ("inconclusive", "identity_unavailable")
    assert rig.server.log == []


def test_i811_a_renewed_session_replays_with_its_own_token(rig: Rig) -> None:
    proof = proof_of(hunt(rig, BY_ID["jwt_unverified"]))  # type: ignore[arg-type]
    fresh = JWT.split(".")[0] + ".eyJuIjoyfQ.bmV3"
    rig.sessions.set(Identity("alice", {"Authorization": f"Bearer {fresh}"}))
    rig.server.log.clear()
    assert rig.replay(proof).status == "reproduced"
    tokens = [g.headers.get("authorization") for g in rig.server.log]
    variants = dict(build_variants(*fresh.split(".")))
    assert tokens == [f"Bearer {fresh}", None, f"Bearer {variants['sig-stripped']}"]


# === I812 the guard decides; what is not replayable sends nothing ==============================

def test_i812_a_target_that_left_the_scope_is_refused(rig: Rig) -> None:
    rig.reflected()
    proofs = [proof_of(rig.findings()[0]),
              proof_of(hunt(rig, BY_ID["sql_boolean-body"]))]  # type: ignore[arg-type]
    rig.server.log.clear()
    guard = rig.make_guard("elsewhere.test")
    for proof in proofs:
        outcome = rig.replay(proof, guard=guard, http=rig.client(guard))
        assert (outcome.status, outcome.reason) == ("inconclusive", "refused:OUT_OF_SCOPE")
    assert rig.server.log == []


def test_i812_the_waiver_is_the_one_of_the_probes(rig: Rig) -> None:
    """An action-shaped URL: idor and the ``reference`` read get no waiver, the others do."""
    def moved(proof: ReplayProof, role: str) -> ReplayProof:
        return replace(proof, steps=tuple(
            replace(s, url=BASE + "/account/delete") if s.role == role else s
            for s in proof.steps))

    found = {name: proof_of(hunt(rig, BY_ID[name])) for name in (  # type: ignore[arg-type]
        "cross_user_read", "file_equality-query", "sql_error-query")}
    for name, role in (("cross_user_read", "self_own"), ("file_equality-query", "reference")):
        assert rig.replay(moved(found[name], role)).reason == "refused:UNSAFE_ACTION"
    for name in ("file_equality-query", "sql_error-query"):
        assert rig.replay(moved(found[name], "baseline")).reason == "control_changed"  # sent


def test_i812_a_mutating_post_of_the_model_is_refused_unsent(rig: Rig) -> None:
    rig.emit(BASE + "/xss", marker_signal(rig.fetch(BASE + "/xss", {"q": MARK}),
                                          rig.fetch(BASE + "/xss", {"q": "a"})))
    proof = proof_of(rig.findings()[0])
    rig.server.log.clear()
    login = replace(proof, steps=tuple(replace(s, url=BASE + "/login") for s in proof.steps))
    outcome = rig.replay(login)
    assert (outcome.status, outcome.reason) == ("inconclusive", "refused:mutating")
    assert rig.server.log == []


@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH", "get", "HEAD"])
def test_i812_a_forged_method_is_refused_at_any_step_before_the_first(
        method: str, rig: Rig) -> None:
    proofs = [stored_proof(rig, c) for c in (
        "computed_marker-query", "sql_boolean-form", "cross_user_read", "jwt_unverified")]
    rig.reflected()
    proofs.append(proof_of(rig.findings()[-1]))
    rig.server.log.clear()
    for proof in proofs:
        for n in range(len(proof.steps)):
            steps = tuple(replace(s, method=method) if i == n else s
                          for i, s in enumerate(proof.steps))
            assert rig.replay(replace(proof, steps=steps)) == replay_mod.ReplayOutcome(
                "not_replayable", "malformed_proof")
    assert rig.server.log == []


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_i812_a_probe_configured_with_another_method_declares_state_change(
        method: str, rig: Rig) -> None:
    case = BY_ID["markup_reflection-body"]
    result = run_probe(rig, case, method=method)
    assert {g.method for g in rig.server.log} == {method}
    assert result.replay is not None
    assert (result.replay.replayable, result.replay.reason) == (False, "state_change")
    ep = endpoint(rig, case)
    point = synth_point("xss", path=case.path, param="q", resolved_in="body")
    outcome = _DECIDE_HUNT["xss"](rig.memory, "m", ep, point, result.facts_with_proof())
    assert outcome.finding is not None                               # the finding is NOT lost
    rig.server.log.clear()
    assert rig.replay(proof_of(rig.findings()[0])) == NOT_REPLAYED
    assert rig.server.log == []


def test_i812_the_kill_switch_propagates(rig: Rig, tmp_path: Path) -> None:
    rig.reflected()
    proofs = [proof_of(rig.findings()[0]),
              proof_of(hunt(rig, BY_ID["sql_error-query"]))]  # type: ignore[arg-type]
    kill = tmp_path / "KILL"
    guard = rig.make_guard("t.test", halts=HaltSource(kill=KillSwitch((kill,))))
    http = rig.client(guard)
    assert [rig.replay(p, guard=guard, http=http).status for p in proofs] == ["reproduced"] * 2
    kill.touch()
    rig.server.log.clear()
    for proof in proofs:
        with pytest.raises(Halt):
            rig.replay(proof, guard=guard, http=http)
    assert rig.server.log == []


def test_i812_an_absent_declared_or_malformed_proof_sends_nothing(rig: Rig) -> None:
    rig.reflected()
    model = proof_of(rig.findings()[0])
    probe = proof_of(hunt(rig, BY_ID["sql_timing"]))  # type: ignore[arg-type]
    jwt = proof_of(hunt(rig, BY_ID["jwt_unverified"]))  # type: ignore[arg-type]
    rig.server.log.clear()
    assert rig.replay(None) == replay_mod.ReplayOutcome("not_replayable", "no_proof")
    for reason in sorted(REASONS):
        for proof in (model, probe):
            declared = replace(proof, replayable=False, reason=reason)
            assert rig.replay(declared) == replay_mod.ReplayOutcome("not_replayable", reason)
    last = jwt.steps[-1]
    for broken in (
        replace(model, kind="unknown"), replace(model, steps=()), replace(probe, steps=()),
        replace(model, steps=model.steps[:1]), replace(probe, steps=probe.steps[::-1]),
        replace(model, expect={}), replace(probe, expect={}), replace(model, expect={"marker": 3}),
        replace(model, expect={"marker": ""}), replace(probe, expect={"sleep_seconds": "x"}),
        replace(probe, expect={"sleep_seconds": True}), replace(probe, expect={"sleep_seconds": 0}),
        replace(model, steps=(model.steps[0], replace(model.steps[1], method="PUT"))),
        replace(model, steps=(model.steps[0], replace(
            model.steps[1], method="POST", body="{", headers={"Content-Type": JSON}))),
        replace(jwt, steps=(*jwt.steps[:-1], replace(last, token="nope"))),
    ):
        assert rig.replay(broken) == replay_mod.ReplayOutcome("not_replayable", "malformed_proof")
    assert rig.server.log == []


# === I813 compatibility ========================================================================

V1 = {"id": "fd_1", "ts": "2024-01-01T00:00:00.000Z", "hypothesis_id": "hy_1", "title": "XSS [q]",
      "severity": "LOW", "cwe": [], "wstg": [], "repro_steps": ["é"],
      "evidence": {"request_ref": "a", "response_ref": "b", "diff": "d", "captured": True},
      "validator": None, "status": "draft"}


def test_i813_older_ledgers_load_and_are_written_back_byte_for_byte(rig: Rig) -> None:
    # a v2 record exactly as the base wrote it
    memory = Memory(rig.tmp / "old")
    memory.add_endpoint(Endpoint("ep0", "", "GET", BASE + "/s", "t.test", "/s", source="x"))
    memory.add_hypothesis(Hypothesis("hy_1", "", "ep0", "xss"))
    memory.add_finding(Finding.from_record(V1))
    line = memory.findings_path.read_bytes()
    record = json.loads(line)
    assert record["schema"] == "bughunter/finding@2" and "replay" not in record["evidence"]
    memory.add_finding(memory.findings()[0])
    assert memory.findings_path.read_bytes() == line * 2
    # v1: no schema, no origin, no dedup_key
    path = rig.tmp / "v1"
    path.mkdir()
    (path / "findings.jsonl").write_text(json.dumps(V1) + "\n", encoding="utf-8")
    (old,) = Memory(path).findings()
    assert old.evidence.replay is None and old.to_record()["evidence"] == V1["evidence"]
    assert list(Evidence("a", "b").to_record()) == [
        "request_ref", "response_ref", "diff", "captured"]


def test_i813_a_proof_this_version_cannot_read_does_not_hide_the_finding(rig: Rig) -> None:
    rig.reflected()
    path = rig.memory.findings_path
    for bad in ('"bughunter/replay@2"', "null"):
        text = path.read_text("utf-8").replace(f'"{REPLAY_SCHEMA}"', bad)
        path.write_text(text, encoding="utf-8")
        (finding,) = rig.findings()
        assert finding.status == "draft" and finding.evidence.replay is None


# === I814 perimeter (24993be..work) ============================================================

RE1_BASE = "24993be"
# GUIDE1 (PLAN §GUIDE1.7): I814 compares RE1_BASE..RE1_HEAD, the delivered RE1 state; the working
# tree is taken over by the GUIDE1 tranche (its own perimeter guard, test_hunt_guidance.py). This
# freezes RE1 exactly as RE1 froze CC1 via CC1_HEAD/_need_head.
RE1_HEAD = "cfa1bc2"
MARK_RE1 = "RE1 (PLAN §RE1.9)"
NEW_TEST = "tests/test_replayable_evidence.py"
V = "src/bughunter/tools/vuln/"
TEN = [f"{V}{name}_probe.py" for name in (
    "cmdi", "cors", "idor", "jwt", "nosqli", "open_redirect", "path_traversal", "sqli", "ssti",
    "xss")]
REPLAY, PROOF, RUNNER = (f"src/bughunter/{p}" for p in (
    "memory/replay.py", "tools/proof.py", "tools/replay.py"))
TOOL_BASE, HTTP = "src/bughunter/tools/base.py", "src/bughunter/tools/http.py"
FETCH, PROBE = (f"src/bughunter/tools/recon/http_{n}.py" for n in ("fetch", "probe"))
LEDGER, PIPELINE, AUTOHUNT, EMIT = (f"src/bughunter/{p}" for p in (
    "memory/ledger.py", "orchestrator/pipeline.py", "orchestrator/autohunt.py",
    "tools/emit_finding.py"))
NEW_SRC = [REPLAY, PROOF, RUNNER]
FIFTEEN = [*NEW_SRC, TOOL_BASE, PROBE, *TEN]
GOLDENS = [f"tests/golden/{n}.json" for n in (
    "burp_off", "pipeline_idor_orchestration", "routing_single_card")]
Touch = tuple[set[str], set[str]]          # (AMENDED definitions, ADDED definitions)
FAMILIES = ("cmdi", "cors", "nosqli", "open_redirect", "path_traversal", "sqli", "ssti", "xss")
SRC_TOUCHES: dict[str, Touch] = {
    LEDGER: ({"Evidence", "Memory", "derive_identity"}, {"_unprovable_path", "identity_param"}),
    TOOL_BASE: ({"RunCtx", "ToolResult"}, {"SentRequest", "Exchange"}),
    HTTP: ({"HttpResponse", "HttpClient"}, set()),
    EMIT: ({"EmitFinding"}, {"_proven_url"}),
    FETCH: ({"HttpFetch"}, set()),
    PROBE: ({"HttpProbe"}, set()),
    PIPELINE: ({"_last_facts", "hunt_idor_one", "hunt_jwt_one", "hunt_csrf_one",
                *(f"decide_hunt_{f}" for f in FAMILIES)}, {"_evidence"}),
    AUTOHUNT: ({"run_autohunt"}, set()),
    V + "cmdi_probe.py": ({"CmdiProbe"}, set()),
    V + "ssti_probe.py": ({"SstiProbe"}, set()),
    V + "sqli_probe.py": ({"SqliProbe"}, set()),
    V + "path_traversal_probe.py": ({"PathTraversalProbe"}, set()),
    V + "idor_probe.py": ({"IdorProbe"}, {"cross_user_read"}),
    V + "xss_probe.py": ({"XssProbe"}, {"markup_reflected"}),
    V + "open_redirect_probe.py": ({"OpenRedirectProbe"}, {"offsite_vector"}),
    V + "nosqli_probe.py": ({"NosqliProbe"}, {"operator_widened"}),
    V + "cors_probe.py": ({"CorsProbe"}, {"reflected_origins"}),
    V + "jwt_probe.py": ({"JwtProbe"}, {"signature_ignored"}),
}
TEST_TOUCHES: dict[str, Touch] = {
    "tests/test_availability_breaker.py": (
        {"test_i654_b_pins_match_git_show_of_the_base_and_frozen_paths",
         "test_i659_b_csrf_probe_is_the_base_plus_the_frozen_edit"}, set()),
    "tests/test_escalation_availability.py": (
        {"FROZEN_PATHS", "_stripped_http",
         "test_i629_d_http_py_is_the_base_plus_the_three_additions",
         "test_i636_pins_match_git_show_of_the_base_and_frozen_paths"}, {"SENT_FIELD"}),
    "tests/test_escalation_notebook.py": ({"FROZEN_PATHS"}, set()),
    "tests/test_escalation_wiring.py": (
        {"test_i611_autohunt_is_untouched"}, {"AUTOHUNT_SHA256_RE1", "RE1_BASE"}),
    "tests/test_hunter_toolbelt.py": (
        {"test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set",
         "test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched",
         "test_i683_escalation_and_vuln_trees_are_untouched_since_base",
         "test_i683_no_new_source_file_since_base"}, set()),
    "tests/test_scope_identity.py": (
        {"test_i688_only_scope_and_config_changed_under_src"}, set()),
    "tests/test_cost_control.py": (
        {"test_i798_perimeter_definitions_and_imports_are_exact",
         "test_i798_every_test_touch_is_marked_and_the_excludes_are_exact"},
        {"CC1_HEAD", "_need_head"}),
    "tests/test_multihost_fanout.py": ({"test_i714_b_finding_schema_is_unchanged"}, set()),
    "tests/test_finding_idempotency.py": (
        {"_emission",
         "test_i748_status_policy_draft_refresh_validated_reconfirm_retracted_revive",
         "test_i751_legacy_and_polluted_ledgers_load_and_are_never_rewritten",
         "test_i757_distinct_instances_stay_separate_and_a_sibling_retraction_"
         "keeps_the_true_positive"},
        {"PROOF"}),
}
EXCLUDES: dict[str, list[str]] = {  # the exact MULTISET of added pathspecs
    # csrf_probe.py is NOT a new exclusion: its line only gains the separator of the next one
    "tests/test_availability_breaker.py": [*FIFTEEN, *TEN, V + "csrf_probe.py"],
    "tests/test_escalation_availability.py": [*FIFTEEN, *TEN, V + "csrf_probe.py"],
    "tests/test_escalation_notebook.py": FIFTEEN,
    "tests/test_hunter_toolbelt.py": [*TEN, PROBE, *TEN, *TEN],
}
_REPLAY_IMPORT = "bughunter.memory.replay."
IMPORTS: dict[str, list[str]] = {  # every imported name added, as ``_imports`` writes it
    LEDGER: ["urllib.parse.unquote", ".replay.ReplayProof", ".replay.proven_location",
             ".replay.proven_param"],
    TOOL_BASE: ["collections.abc.Mapping", "dataclasses.field", _REPLAY_IMPORT + "ReplayProof"],
    HTTP: [".base.SentRequest"],
    EMIT: ["bughunter.memory.ledger.finding_origin", _REPLAY_IMPORT + "ReplayProof",
           ".proof.masked_url", ".proof.model_proof", ".proof.sensitive_url"],
    FETCH: ["..proof.record_exchange"],
    PROBE: ["..proof.record_exchange"],
    PIPELINE: [_REPLAY_IMPORT + "ReplayProof", "bughunter.tools.proof.unsent_proof"],
    AUTOHUNT: [],
    **{path: [_REPLAY_IMPORT + "InjectedParam", "..proof.Sent", "..proof.build_proof"]
       for path in TEN},
    "tests/test_finding_idempotency.py": [_REPLAY_IMPORT + "ReplayProof"],
}
for _path in ("cmdi", "ssti", "xss", "sqli", "open_redirect", "path_traversal"):
    IMPORTS[f"{V}{_path}_probe.py"].append("..proof.param_location")
for _path in ("cmdi", "ssti"):
    IMPORTS[f"{V}{_path}_probe.py"].append("..proof.computed_marker")
IMPORTS[V + "sqli_probe.py"].append(_REPLAY_IMPORT + "Scalar")


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=REPO, capture_output=True, timeout=60,
                              check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _need_base() -> None:
    probe = _git("cat-file", "-e", f"{RE1_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {RE1_BASE} is absent")


def _need_head() -> None:
    probe = _git("cat-file", "-e", f"{RE1_HEAD}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip(f"git history unavailable: {RE1_HEAD} is absent")


def _out(*argv: str) -> str:
    out = _git(*argv)
    assert out is not None and out.returncode == 0, argv
    return out.stdout.decode("utf-8")


def _definition_hashes(source: str) -> dict[str, str]:
    """sha256 of every module-level def / class / assignment (the I798 helper, copied)."""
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
        out |= dict.fromkeys(names, hashlib.sha256(segment.encode("utf-8")).hexdigest())
    return out


def _imports(source: str) -> Counter[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
    return Counter(out)


def test_i814_perimeter_definitions_and_imports_are_exact() -> None:
    _need_base()
    _need_head()
    # GUIDE1 (PLAN §GUIDE1.7): RE1_BASE..RE1_HEAD (the delivered RE1 state), not the working tree.
    changed = set(_out("diff", "--name-only", RE1_BASE, RE1_HEAD).splitlines())
    assert changed | {"PLAN.md"} == {
        "PLAN.md", NEW_TEST, *NEW_SRC, *SRC_TOUCHES, *TEST_TOUCHES, *GOLDENS}   # never stale
    assert len(NEW_SRC) + len(SRC_TOUCHES) == 21
    assert V + "csrf_probe.py" not in changed
    for rel, (amended, added) in {**SRC_TOUCHES, **TEST_TOUCHES}.items():
        base_src, now_src = _out("show", f"{RE1_BASE}:{rel}"), _out("show", f"{RE1_HEAD}:{rel}")
        base, now = _definition_hashes(base_src), _definition_hashes(now_src)
        assert set(now) - set(base) == added and set(base) <= set(now), rel
        assert {k for k in base if now[k] != base[k]} == amended, rel
        before, after = _imports(base_src), _imports(now_src)
        assert not before - after and after - before == Counter(IMPORTS.get(rel, [])), rel


def test_i814_every_test_touch_is_marked_and_the_excludes_are_exact() -> None:
    _need_base()
    _need_head()
    for rel in TEST_TOUCHES:
        added = [ln for ln in _out("diff", "-U0", RE1_BASE, RE1_HEAD, "--", rel).splitlines()
                 if ln.startswith("+") and not ln.startswith("+++")]
        assert any(MARK_RE1 in ln for ln in added), rel
        found = re.findall(r":\(exclude\)([^\"]*)", "\n".join(added))
        assert Counter(found) == Counter(EXCLUDES.get(rel, [])), rel


def _without_replay(node: Any) -> Any:
    """``node`` minus the ``replay`` key of every ``evidence``, also inside embedded JSON text."""
    if isinstance(node, dict):
        out = {k: _without_replay(v) for k, v in node.items()}
        if isinstance(out.get("evidence"), dict):
            out["evidence"].pop("replay", None)
        return out
    if isinstance(node, list):
        return [_without_replay(v) for v in node]
    if isinstance(node, str) and '"replay"' in node:
        lines = node.split("\n")
        return "\n".join(
            json.dumps(_without_replay(json.loads(ln)), ensure_ascii=False, sort_keys=True)
            if '"replay"' in ln else ln for ln in lines)
    return node


@pytest.mark.parametrize("rel", GOLDENS)
def test_i814_a_golden_changed_by_the_replay_key_only(rel: str) -> None:
    _need_base()
    _need_head()
    # GUIDE1 (PLAN §GUIDE1.7): RE1_HEAD, not the working tree (the GUIDE1 tranche owns it now).
    base, now = json.loads(_out("show", f"{RE1_BASE}:{rel}")), json.loads(
        _out("show", f"{RE1_HEAD}:{rel}"))
    assert base != now and _without_replay(now) == base


def test_i814_the_new_modules_reach_the_network_through_the_guard_only() -> None:
    for rel in NEW_SRC:
        source = (REPO / rel).read_text("utf-8")
        assert not {i.split(".")[0] for i in _imports(source)} & {
            "socket", "subprocess", "urllib3", "requests", "os"}, rel
        assert "httpx.Client" not in source and "mutating=True" not in source, rel
