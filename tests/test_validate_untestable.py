"""BH77 (PLAN §BH77.7): a draft whose re-test could not carry its identity is not retracted.

``validate`` retracted a REAL draft when the identity of the re-test was unusable: the request
went out without its session, the flaw was not seen, and "not testable" was written as "refuted".
Such a draft now stays ``draft``, marked ``INCONCLUSIVE:<reason>``. The other half matters as
much: with healthy identities, a draft whose flaw is gone is retracted exactly as before.

The commands are the real ones (CLI, MCP, campaign), against a loopback server that has the
eleven flaws behind a login, and can be repaired.

Mutants killed (PLAN §BH77.7): M1 ``defect`` never set; M2-M6 one reason left out; M7 the ordinary
headers not looked up; M8 the unwrapped ``headers`` taken for a defect; M9 an empty or unlikely
header beside an able one taken for a defect; M10 the first label's reason, whatever it is; M11 the
victim of idor not looked at; M12 always marked; M13 marked though confirmed; M14 withdrawn by
BH83, which consults the proof; M15 not consulted when no file is; M16 marked without a label in the
proof; M17 the model called for nothing; M18 retracted, yet ``INCONCLUSIVE``; M19 a label or a
value in the verdict; M20 ``probed``; M21 ``scope_refused`` left out; M22 no ``stop_on_withheld``;
M23 the gate not handed over (CLI, MCP); M24 the sessionless names not looked up; M25 an unlikely
name taken for able; M26 any dropped key taken for a loss; M27 a dropped credential, M28 a dropped
``headers`` with one, forgotten beside an able header; M29 a ``headers`` without one, M30 a
``null`` credential, taken for a loss; M31 an unknown name taken for unable; M32 the model not
called for an unsendable header; M33 a refusal of the scope erased.

BH83 (PLAN §BH83.4): a draft whose proof names an identity is refuted only by a re-test that gave
facts AND carried each label of that proof; otherwise it is marked ``INCONCLUSIVE:no_result`` or
``INCONCLUSIVE:identity_not_carried``. A draft proven by nobody is judged as before. Mutants
killed: M1 ``identity_not_carried`` never said; M2 every draft proven with an identity marked; M3
the configured label read, not the carried one; M4 one label in common is enough; M5 no reason
without facts; M6 idor carries its labels without facts; M7 ``captured`` ignored; M8 an unusable
label carried; M9 the first call, not the last; M10 before the reason of BH77; M11 equality, not
inclusion; M12 one of the eleven sites left out; M13 marked though confirmed; M14 nothing sent when
the vertical names nobody; M15 a label or a value in the mark; M21 a draft proven by nobody marked
without facts; M22 one reason for both; M23 the proof of csrf names the configured label; M24 the
last call read, though it gave no facts. (M16 to M20 went with the rule they tested.)
"""

from __future__ import annotations

import ast
import html
import json
import os
import re
import subprocess
import sys
import threading
import types
from collections.abc import Callable, Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final, get_args

import httpx
import pytest

import test_accounts_identity_shape as shape
import test_cli_idor as idor_cli
import test_model_hunt_identity as bh73
import test_replayable_evidence as evidence
from bughunter import assets, cli, config
from bughunter.llm import CompletionRequest, CompletionResult, ToolCall, get_template
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory
from bughunter.memory.replay import ReplayProof, ReplayStep
from bughunter.orchestrator import pipeline
from bughunter.orchestrator.react import StepResult
from bughunter.orchestrator.tools_registry import build_runtime_tools
from bughunter.tools import identity_carrier
from bughunter.tools.base import Identity, ToolResult
from bughunter.tools.http import HttpResponse
from bughunter.tools.identity_carrier import IdentityGate, identity_gate, parse_identities
from bughunter.tools.vuln.sqli_probe import SqliProbe

_REPO: Final = Path(__file__).resolve().parents[1]
_SRC: Final = _REPO / "src" / "bughunter"
_BASE: Final = "734c3b0"
TARGET: Final = shape.TARGET
SECRET: Final = shape.SECRET
REASONS: Final = frozenset({
    "identity_missing", "identity_withheld", "identity_unsendable", "identity_incomplete",
    "identity_no_session"})
NOT_SENT: Final = frozenset({"identity_missing", "identity_withheld"})
MARK: Final = re.compile(
    r"INCONCLUSIVE:identity_(missing|withheld|unsendable|incomplete|no_session)")
FAMILIES: Final = tuple(name.removesuffix("_probe") for name in bh73.PROBES)
A: Final[dict[str, object]] = {
    "Cookie": shape.COOKIE, "Authorization": f"Bearer {bh73._JWT}"}
B: Final[dict[str, object]] = {"Cookie": shape.OTHER}
HEALTHY: Final[dict[str, object]] = {"opA": A, "opB": B}
API_KEY: Final = "opA-key-DO-NOT-LEAK"  # the site takes it in X-Api-Key, as a login too

# === the server, the model, the workspace =====================================================


class Flaws(shape.Site):
    """The flaws of ``bh73.Shop`` behind a login. ``fixed``: all are repaired, the pages still
    answer. ``public``: nobody has to log in. ``dead``: it hangs up without an answer, noted as
    status 0. It is not closed: the freed port could go to the site of a parallel test."""

    def __init__(self) -> None:
        self.asked: list[shape.Asked] = []
        self.stderr = str
        self.fixed = self.public = self.dead = False
        # BH84: (requests already received, this one) -> the code it gets instead, None to go on
        self.fault: Callable[[int, httpx.Request], int | None] = lambda _n, _sent: None
        # the same, for the code alone: the page stays (a flaw may show on a 403)
        self.coded: Callable[[int, httpx.Request], int | None] = lambda _n, _sent: None
        site, flawed = self, bh73.Shop()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                sent = httpx.Request(
                    self.command, site.origin + self.path, headers=dict(self.headers),
                    content=self.rfile.read(int(self.headers.get("content-length", 0))))
                status, body, headers = (0, "", []) if site.dead else site.page(sent, flawed)
                status = site.coded(len(site.asked), sent) or status
                site.asked.append(shape.Asked(
                    self.path, {k.lower(): v for k, v in self.headers.items()}, status,
                    site.stderr()))
                if site.dead:
                    self.close_connection = True
                    return
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())

            do_POST = do_GET

            def log_message(self, *_a: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def page(self, sent: httpx.Request, flawed: bh73.Shop
             ) -> tuple[int, str, list[tuple[str, str]]]:
        if (code := self.fault(len(self.asked), sent)) is not None:
            return code, "error", []
        path, bearer = sent.url.path, sent.headers.get("authorization", "")
        who = {shape.COOKIE: 1, shape.OTHER: 2}.get(sent.headers.get("cookie", ""), 0)
        if bh73._CLAIMS in bearer and (not self.fixed or bearer == A["Authorization"]):
            who = who or 1
        if sent.headers.get("x-api-key") == API_KEY:
            who = who or 1
        if not who and not self.public:
            return 401, "login first", []
        if path.startswith("/o/"):
            mine = not self.fixed or path == f"/o/{who}"
            return (200, f"object {path}", []) if mine else (403, "not yours", [])
        if self.fixed and path != "/robots.txt":
            asked = html.escape(sent.url.params.get("q", ""))
            return 200, f"<p>{asked}</p>", [("content-type", "text/html")]
        return flawed._page(sent)


class Model:
    """Stand-in LLM: probes what its task names, with the identity its task names, then ends.
    ``turned`` replaces arguments: a model that does NOT do as it is told. ``anonymous``: it tries
    again after its first result, without the identity."""

    def __init__(self, site: Flaws, *, anonymous: bool = False, **turned: object) -> None:
        self.site, self.anonymous, self.turned, self.calls = site, anonymous, turned, 0

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        said = [m.content for m in req.messages if m.role == "user"]
        action: dict[str, object] = {"tool": "final", "args": {}}
        tried = sum(text.startswith("OBSERVATION:") for text in said)
        if tried <= self.anonymous:
            told = next(t for t in said if "STATE SLICE:" in t or "CLAIM:" in t)
            task = (idor_cli._balanced(told, "STATE SLICE:")
                    or idor_cli._balanced(told, "CLAIM:") or {})
            tool = f"{task['family']}_probe"
            args = bh73._aim(tool, self.site.origin)
            for key in ("identity", "identity_self", "identity_other"):
                if key in args and (task[key] is None or tried):
                    del args[key]
                elif key in args:
                    args[key] = task[key]
            action = {"tool": tool, "args": {**args, **self.turned}}
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}), prompt_tokens=5,
            completion_tokens=5, finish_reason="stop", tool_calls=None)


def _vertical(family: str, label: str | None) -> dict[str, object]:
    path, args, _ = bh73.PROBES[f"{family}_probe"]
    if family == "idor":
        return {"attacker": label, "victim": "opB", "id_map": {path: [1, 2]}}
    named = {} if label is None else {"identity": label}
    point = {"endpoint": path, "method": "GET",
             **{k: v for k, v in args.items() if k != "identity"}}
    if family == "jwt":
        return {"jwt": {"points": [{**point, **named}]}}
    return {family: {"points": [point], **named}}


class Bench(shape.Lab):
    site: Flaws

    def config(self, *families: str, ids: object = HEALTHY, label: str | None = "opA",
               declared: object = None, **more: object) -> None:
        """accounts.json: ``ids``, and each family naming ``label``. Every label declares the
        site, unless ``declared`` says otherwise."""
        doc: dict[str, object] = {"identities": ids, "model_hunt_identities": {
            one: [self.site.origin] for one in (*HEALTHY, "opZ")}, **more}
        if declared is not None:
            doc["model_hunt_identities"] = declared
        for family in families:
            doc.update(_vertical(family, label))
        self.file(json.dumps(doc))

    def go(self, command: str, model: Model | None = None) -> tuple[shape.Ran, Model]:
        """``hunt``, ``validate``, ``mcp`` (its validate) or ``campaign``."""
        model = model or Model(self.site)
        if command == "mcp":
            call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "validate", "arguments": {}}}
            return self.run("mcp", "serve", TARGET, brain=model,
                            stdin=json.dumps(call) + "\n"), model
        if command == "campaign":
            return self.run("campaign", "run", TARGET, "--skip-recon", "--no-surface", "--gates",
                            "none", brain=model), model
        return self.run(command, TARGET, "--enable-mutation", brain=model), model

    def drafted(self, *families: str, ids: object = HEALTHY, label: str | None = "opA") -> None:
        """One REAL draft for each family, found by ``hunt`` with a usable identity."""
        self.config(*families, ids=ids, label=label)
        ran, _ = self.go("hunt")
        assert ran.code == 0 and self.findings() == ["draft"] * len(families), ran

    def verdicts(self) -> dict[str, tuple[str, str | None]]:
        """family -> (status, verdict) of its one finding."""
        family = {h["id"]: h["family"] for h in self.rows("hypotheses.jsonl")}
        last = {f["id"]: f for f in self.rows("findings.jsonl")}.values()
        assert len({family[f["hypothesis_id"]] for f in last}) == len(last)
        return {family[f["hypothesis_id"]]: (f["status"], (f["validator"] or {}).get("verdict"))
                for f in last}

    def ledger(self) -> bytes:
        return (self.folder / "findings.jsonl").read_bytes()

    def leads(self, family: str = "xss") -> None:
        """What makes ``validate`` automatic, once accounts.json cannot be read."""
        path = bh73.PROBES[f"{family}_probe"][0]
        (self.folder / "leads.json").write_text(json.dumps({
            "schema": "bughunter/leads@1", "leads": [{
                "target": {"host": TARGET, "path": path, "param": "q"}, "vuln_class": family,
                "signal": "reflected-param", "source": "endpoints.jsonl", "confidence": "high",
                "endpoint_ids": []}]}), "utf-8")

    def items(self) -> list[tuple[str, str, str | None]]:
        """(status, event, reason) of each work item of the campaign."""
        found: dict[str, tuple[str, str, str | None]] = {}
        for path in sorted(self.folder.rglob("*.jsonl")):
            for row in self.rows(str(path.relative_to(self.folder))):
                if isinstance(last := row.get("last"), dict):
                    found[row["id"]] = (row["status"], last["event"], last.get("reason"))
        return list(found.values())


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Bench]:
    for name in list(os.environ):
        if name.startswith("BUGHUNTER_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    monkeypatch.chdir(tmp_path)  # no .env of the developer
    site = Flaws()
    yield Bench(site, monkeypatch)
    site.close()


def _marked(reason: str) -> tuple[str, str]:
    return "draft", f"INCONCLUSIVE:{reason}"


CONFIRMED: Final = ("validated", "CONFIRMED")
REJECTED: Final = ("retracted", "REJECTED")
ANSWERS: Final = {"session_expired", "rate_limited", "unavailable", "server_error"}  # BH84

# --- the shapes of an identity: what the operator wrote -> the reason, "" when it is carried ----

_ABSENT: Final = object()
_COOKIE: Final = {"Cookie": shape.COOKIE}
SHAPES: Final[dict[str, tuple[str, object]]] = {
    "no such label": ("identity_missing", _ABSENT),
    "not an object": ("identity_missing", "x"),
    "newline": ("identity_unsendable", {"Cookie": shape.COOKIE + "\n"}),
    "non ascii": ("identity_unsendable", {"Cookie": shape.COOKIE + "\u00e9"}),
    "bad name": ("identity_unsendable", {"Cookie:": shape.COOKIE}),
    "bad name, no value": ("identity_unsendable", {"Cookie:": ""}),
    "bad name after a list": ("identity_unsendable", {"X-A": ["v"], "Cookie:": shape.COOKIE}),
    "bad name before a list": ("identity_unsendable", {"Cookie:": shape.COOKIE, "X-A": ["v"]}),
    "a list": ("identity_incomplete", {"Cookie": [shape.COOKIE]}),
    "an object": ("identity_incomplete", {"Authorization": {"Bearer": SECRET}}),
    "headers is not alone": ("identity_incomplete", {"headers": A, "role": "x"}),
    "headers is a text": ("identity_incomplete", {"headers": "x"}),
    "nothing": ("identity_no_session", {}),
    "null": ("identity_no_session", {"Cookie": None}),
    "nothing in headers": ("identity_no_session", {"headers": {}}),
    "empty value": ("identity_no_session", {"Cookie": ""}),
    "cookie without a value": ("identity_no_session", {"Cookie": "sid="}),
    "empty values, one unlikely": ("identity_no_session", {"Cookie": "", "bearer": ""}),
    "cookies": ("identity_no_session", {"cookies": shape.COOKIE}),
    "the name of a cookie": ("identity_no_session", {"__Host-sid": SECRET}),
    "unlikely, and an empty one": ("identity_no_session", {"Cookie": "", "bearer": SECRET}),
}
# one of each reason, for what is slow; ``None``: not declared for the site
ONE_EACH: Final[dict[str, object]] = {
    "identity_missing": _ABSENT, "identity_withheld": None,
    **{reason: next(s for r, s in SHAPES.values() if r == reason) for reason in (
        "identity_unsendable", "identity_incomplete", "identity_no_session")}}


def _with(shaped: object, label: str = "opA") -> dict[str, object]:
    """HEALTHY, but for ``label``."""
    others = {k: v for k, v in HEALTHY.items() if k != label}
    return others if shaped is _ABSENT else {**others, label: shaped}


def _break(lab: Bench, *families: str, shaped: object, label: str = "opA") -> None:
    if shaped is None:
        lab.config(*families, declared={
            one: [lab.site.origin] for one in HEALTHY if one != label})
    else:
        lab.config(*families, ids=_with(shaped, label))


# === I1104 (a) carried, the flaw is there =====================================================


@pytest.mark.parametrize("command", ["validate", "mcp", "campaign"])
def test_i1104_a_real_draft_with_its_identity_is_validated(command: str, lab: Bench) -> None:
    lab.drafted("idor")
    ran, _ = lab.go(command)
    assert ran.code == 0 and lab.verdicts() == {"idor": CONFIRMED}
    assert "INCONCLUSIVE" not in ran.out


def test_i1104_the_eleven_families_are_validated(lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == dict.fromkeys(FAMILIES, CONFIRMED)


# === I1105 (b, d) carried, the flaw is gone: the FROZEN records ===============================

# family -> (dedup_key, the fact that is its signal). WRITTEN here from a run of 734c3b0, as are
# the two texts below. Never to be recomputed with newer code.
FROZEN: Final = {
    "idor": ("738e7a2c4a71322f7cade670", "cross_user_access"),
    "cmdi": ("eb2267aa02e32c8d7e5508c9", "executed"),
    "xss": ("459bb840041b7bb33fe96955", "reflected_unescaped"),
    "sqli": ("cc13221e2140f986f8509b6a", "confirmed"),
    "ssti": ("bb57912c9df8289b03548b46", "evaluated"),
    "open_redirect": ("ffabefb26d4554a97fdd6c83", "redirected_offsite"),
    "cors": ("02b3d343c2e4e53e7587e875", "reflected_with_credentials"),
    "path_traversal": ("482c62c98b6af6d44f19bf6c", "traversed"),
    "nosqli": ("2ae7b999531c5b3a945fa40e", "confirmed"),
    "jwt": ("d8fbc45743ed333e767af0fa", "accepted"),
    "csrf": ("60f76c49a2a8f921709921c0", "confirmed"),
}
FROZEN_LINE: Final = (
    '{"cwe": ["CWE-1"], "dedup_key": "bh24:<KEY>", "evidence": {"captured": true, "diff": "d", '
    '"request_ref": "rq", "response_ref": "rs"}, "hypothesis_id": "hy_1", "id": "fd_1", '
    '"origin": "https://h.test", "repro_steps": ["step"], "schema": "bughunter/finding@2", '
    '"severity": "HIGH", "status": "<STATUS>", "title": "<FAMILY> draft", '
    '"ts": "2023-11-14T22:13:20.000Z", "validator": {"evidence_ref": "<REF>", '
    '"independent": true, "model_id": "card-x", "verdict": "<VERDICT>"}, "wstg": ["W"]}\n')
FROZEN_FINDING: Final = (
    "Finding(id='fd_1', ts='2023-11-14T22:13:20.000Z', hypothesis_id='hy_1', "
    "title='<FAMILY> draft', severity='HIGH', cwe=['CWE-1'], wstg=['W'], repro_steps=['step'], "
    "evidence=Evidence(request_ref='rq', response_ref='rs', diff='d', captured=True, "
    "replay=None, verifier=None), validator=ValidatorVerdict(verdict='<VERDICT>', "
    "independent=True, model_id='card-x', evidence_ref='<REF>'), status='<STATUS>', "
    "origin='https://h.test', dedup_key='bh24:<KEY>')")
FROZEN_OUTCOME: Final = (
    "ValidateOutcome(finding_id='fd_1', family='<FAMILY>', probed=<PROBED>, "
    "confirmed=<CONFIRMED>, finding=<FINDING>, digest=FactsDigest(family='<FAMILY>', "
    "probed=<PROBED>, signal=<SIGNAL>, fields=<FIELDS>), step_budget_exhausted=False, "
    "scope_refused=False, partial_refused=False)")
# facts -> (<STATUS>, <VERDICT>, <REF>, <PROBED>, <CONFIRMED>, <SIGNAL>, <FIELDS>)
FROZEN_CASES: Final = {
    "negative": ("retracted", "REJECTED", "rs2", "True", "False", "False",
                 "(('<SIGNAL_KEY>', 'false'),)"),
    "positive": ("validated", "CONFIRMED", "rs2", "True", "True", "True",
                 "(('<SIGNAL_KEY>', 'true'),)"),
    "uncaptured": ("retracted", "REJECTED", "rs2", "True", "False", "True",
                   "(('<SIGNAL_KEY>', 'true'),)"),
    "none": ("retracted", "REJECTED", "", "False", "False", "False", "()"),
}
CASES: Final = [(family, facts, persist) for family in FROZEN for facts in FROZEN_CASES
                for persist in (True, False)]


def _frozen(family: str, facts: str, persist: bool) -> tuple[str, str]:
    key, signal_key = FROZEN[family]
    status, verdict, ref, probed, confirmed, signal, fields = FROZEN_CASES[facts]
    written = facts != "none" or persist
    line, outcome = FROZEN_LINE if written else "", FROZEN_OUTCOME
    for name, value in (("FINDING", FROZEN_FINDING if written else "None"), ("KEY", key),
                        ("FAMILY", family), ("STATUS", status), ("VERDICT", verdict),
                        ("REF", ref), ("PROBED", probed), ("CONFIRMED", confirmed),
                        ("SIGNAL", signal), ("FIELDS", fields), ("SIGNAL_KEY", signal_key)):
        line, outcome = (text.replace(f"<{name}>", value) for text in (line, outcome))
    return line, outcome


POINTS: Final = {
    "cmdi": ("CmdiPoint", ("/p", "q")), "xss": ("XssPoint", ("/p", "q")),
    "sqli": ("SqliPoint", ("/p", "q")), "ssti": ("SstiPoint", ("/p", "q")),
    "open_redirect": ("OpenRedirectPoint", ("/p", "q")), "cors": ("CorsPoint", ("/p",)),
    "path_traversal": ("PathTraversalPoint", ("/p", "q", "/robots.txt")),
    "nosqli": ("NosqliPoint", ("/p", "q")), "jwt": ("JwtPoint", ("/p", "opA")),
    "csrf": ("CsrfPoint", ("/p", "GET", {"a": "b"}, "ok", {"a": "c"})),
}


def _proof(*labels: str | None) -> ReplayProof:
    return ReplayProof("markup_reflection", tuple(
        ReplayStep("test", "GET", "https://h.test/p", identity=label) for label in labels))


def _judge(module: Any, family: str, facts: str, persist: bool, folder: Path,
           mp: pytest.MonkeyPatch, gate: IdentityGate | None, proof: ReplayProof | None = None,
           failed: str = "tool_error", args: dict[str, Any] | None = None,
           max_steps: int | None = None) -> tuple[str, Any, int]:
    """``validate_<family>_one`` of ``module`` on fixed facts, clock and ids: the line it wrote,
    its outcome, and how many times the model's loop was entered. ``args``: those of its call."""
    signal, entered = FROZEN[family][1], []
    memory = Memory(folder, clock=lambda: 1_700_000_000.0)
    ep = memory.add_endpoint(Endpoint("ep_1", "", "GET", "https://h.test/p", "h.test", "/p"))
    memory.add_hypothesis(Hypothesis("hy_1", "", "ep_1", family))
    draft = memory.add_finding(Finding(
        "fd_1", "", "hy_1", f"{family} draft", "HIGH", ["CWE-1"], ["W"], ["step"],
        Evidence("rq", "rs", "d", True, proof), None, "draft"))
    before = (folder / "findings.jsonl").read_text("utf-8")
    seen = None if facts == "none" else ToolResult(
        tool=f"{family}_probe", summary="s", raw_ref="rs2", truncated=False, facts={
            signal: facts != "negative", "captured": facts != "uncaptured",
            "request_ref": "rq2", "response_ref": "rs2", "diff": "x"})

    def run_react(*_a: object, **_kw: object) -> list[StepResult]:
        entered.append(1)
        return [StepResult(1, ToolCall(f"{family}_probe", args or {}), seen, None, False,
                           outcome="observed" if seen else failed)]

    mp.setattr(module, "run_react", run_react)
    with_gate = {} if gate is None else {"identities": gate}
    deps = module.RuntimeDeps(
        card=types.SimpleNamespace(id="card-x", reasoning="never"), provider=None,
        template=get_template("generic"), budget=None, guard=None, ctx=None, memory=memory,
        logger=None, tools={}, tool_specs=[], pkg_root=_SRC, skills_root=assets.skills_root(),
        **with_gate)
    named: dict[str, Any] = ({"attacker": "opA", "victim": "opB", "id_pair": (1, 2)}
                             if family == "idor" else {"identity": "opA"})
    point = [] if family == "idor" else [
        getattr(module, POINTS[family][0])(*POINTS[family][1])]
    outcome = getattr(module, f"validate_{family}_one")(
        deps, draft, ep, *point, persist_unprobed=persist, max_steps=max_steps, **named)
    after = (folder / "findings.jsonl").read_text("utf-8")
    assert after.startswith(before)
    return after[len(before):], outcome, len(entered)


def _gate(ids: object = HEALTHY, declared: object = None) -> IdentityGate:
    return identity_gate({"identities": ids, "model_hunt_identities": {
        "opA": ["https://h.test"], "opB": ["https://h.test"]} if declared is None else declared},
        bh73._guard("https://h.test/"))


def test_i1105_with_healthy_identities_the_records_are_those_of_before(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gate = _gate()
    assert [gate.unusable(one, "https://h.test/p") for one in ("opA", "opB")] == ["", ""]
    assert len(CASES) == 88 and set(FROZEN) == set(get_args(pipeline.Family))
    for n, case in enumerate(CASES):
        line, outcome, entered = _judge(pipeline, *case, tmp_path / str(n), monkeypatch, gate)
        assert (line, repr(outcome)) == _frozen(*case), case
        assert entered == 1


def test_i1105_the_frozen_values_are_those_of_the_base_commit(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = _git("show", f"{_BASE}:src/bughunter/orchestrator/pipeline.py")
    if out is None or out.returncode != 0:
        pytest.skip("git history unavailable")
    before = types.ModuleType("bughunter.orchestrator._pipeline_734c3b0")
    before.__package__, before.__file__ = "bughunter.orchestrator", pipeline.__file__
    monkeypatch.setitem(sys.modules, before.__name__, before)  # dataclasses look it up
    exec(compile(out.stdout, before.__name__, "exec"), before.__dict__)
    assert not hasattr(before, "_settle") and hasattr(pipeline, "_settle")
    for n, case in enumerate(CASES):
        line, outcome, _ = _judge(before, *case, tmp_path / str(n), monkeypatch, None)
        assert (line, repr(outcome)) == _frozen(*case), case


# === I1106 a batch of real false positives ====================================================


def test_i1106_eleven_false_positives_are_all_retracted(lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    lab.site.fixed = True
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == dict.fromkeys(FAMILIES, REJECTED)
    assert "INCONCLUSIVE" not in ran.out
    assert shape.COOKIE in shape._cookies(ran)  # it was a re-test, not a refusal


@pytest.mark.parametrize("shaped", [{}, "x", {"Cookie": ["v"]}, {"Cookie:": "v"}],
                         ids=["empty", "missing", "incomplete", "unsendable"])
def test_i1106_a_broken_identity_nobody_names_keeps_no_false_positive(
        shaped: object, lab: Bench) -> None:
    families = [f for f in FAMILIES if f not in ("idor", "jwt")]  # these two require one
    lab.site.public = True
    lab.drafted(*families, label=None)  # nobody is in the proof either (BH83)
    lab.site.fixed = True
    lab.config(*families, ids={"opA": shaped, "opB": shaped}, label=None)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == dict.fromkeys(families, REJECTED)


# === I1107 (c) not testable ===================================================================


@pytest.mark.parametrize("name", SHAPES)
def test_i1107_the_reason_is_noted_while_parsing(name: str) -> None:
    reason, shaped = SHAPES[name]
    gate = _gate(_with(shaped))
    assert gate.unusable("opA", "https://h.test/p") == reason
    assert gate.unusable("opB", "https://h.test/p") == ""
    if reason != "identity_missing":
        (one,) = [i for i in parse_identities({"identities": _with(shaped)})[0]
                  if i.label == "opA"]
        assert one.defect == reason
        assert one == Identity("opA", one.headers)  # what it is does not depend on it


def test_i1107_the_gate_judges_in_a_fixed_order() -> None:
    page = "https://h.test/p"
    broken = _gate({"opA": {"Cookie:": "v"}}, declared={})
    assert broken.unusable("opA", page) == "identity_withheld"
    assert broken.unusable("opZ", page) == "identity_missing"
    # out of scope: not the identity's fault, the client refuses it in its own words
    assert _gate(declared={}).unusable("opA", "https://other.test/p") == ""
    # the origin is what counts, port and scheme included
    assert _gate(declared={"opA": ["https://h.test:8443"]}).unusable(
        "opA", page) == "identity_withheld"
    assert {reason for reason, _ in SHAPES.values()} | {"identity_withheld"} == REASONS


def test_i1107_what_was_not_sent_wins_whichever_label_comes_first() -> None:
    """M10, without a command: the reasons of two labels, in both orders."""
    ep = Endpoint("ep_1", "", "GET", "https://h.test/p", "h.test", "/p")
    gate = _gate({"empty": {}, "bad": {"Cookie:": "v"}, "far": A, "opA": A},
                 {one: ["https://h.test"] for one in ("empty", "bad", "opA")})
    for labels, reason in (
            (("empty", "nobody"), "identity_missing"), (("nobody", "empty"), "identity_missing"),
            (("bad", "far"), "identity_withheld"), (("far", "bad"), "identity_withheld"),
            (("opA", "empty"), "identity_no_session"), (("empty", None), "identity_no_session"),
            (("empty", "bad"), "identity_no_session"), (("bad", "empty"), "identity_unsendable"),
            (("opA", "opA"), ""), ((None, None), "")):
        deps: Any = types.SimpleNamespace(identities=gate)
        assert pipeline._untestable(deps, ep, labels) == reason, labels
    nothing: Any = types.SimpleNamespace(identities=None)
    assert pipeline._untestable(nothing, ep, ("nobody",)) == ""


@pytest.mark.parametrize("family", ["idor", "xss"])
@pytest.mark.parametrize("name", [*SHAPES, "not declared"])
def test_i1107_a_real_draft_outlives_a_broken_identity(
        name: str, family: str, lab: Bench) -> None:
    reason, shaped = SHAPES.get(name, ("identity_withheld", None))
    lab.drafted(family)
    before = lab.ledger()
    _break(lab, family, shaped=shaped)
    ran, model = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == {family: _marked(reason)}
    assert f"-> INCONCLUSIVE:{reason} (status=draft)" in ran.out
    assert lab.ledger().startswith(before) and lab.ledger().count(b"\n") == 2
    if reason in NOT_SENT:
        assert (ran.asked, model.calls) == ([], 0)  # M17
    else:
        assert model.calls  # M32
        assert (ran.asked == []) == (reason == "identity_unsendable")


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("reason", ONE_EACH)
def test_i1107_once_repaired_it_is_settled(reason: str, fixed: bool, lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.fixed = fixed
    for _ in range(2):  # the draft is taken up again each time
        _break(lab, "xss", shaped=ONE_EACH[reason])
        lab.go("validate")
        assert lab.verdicts() == {"xss": _marked(reason)}
    lab.config("xss")
    lab.go("validate")
    assert lab.verdicts() == {"xss": REJECTED if fixed else CONFIRMED}


@pytest.mark.parametrize("reason", [
    "identity_no_session", "identity_missing", "identity_withheld"])
def test_i1107_the_eleven_families_ask_the_same_question(reason: str, lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    _break(lab, *FAMILIES, shaped=ONE_EACH[reason])
    ran, model = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == dict.fromkeys(FAMILIES, _marked(reason))
    assert (model.calls == 0) == (reason in NOT_SENT) == (ran.asked == [])


@pytest.mark.parametrize("label", HEALTHY)
@pytest.mark.parametrize("reason", ONE_EACH)
@pytest.mark.parametrize("command", ["validate", "mcp", "campaign"])
def test_i1107_either_side_of_idor_by_every_command(
        command: str, reason: str, label: str, lab: Bench) -> None:
    lab.drafted("idor")
    _break(lab, "idor", shaped=ONE_EACH[reason], label=label)
    ran, model = lab.go(command)
    assert lab.verdicts() == {"idor": _marked(reason)}  # M11, M23
    if reason in NOT_SENT:
        assert (ran.asked, model.calls) == ([], 0)
    else:
        assert model.calls
    if reason == "identity_unsendable" and command != "campaign":  # M32: what goes, goes
        assert len(ran.asked) == (0 if label == "opA" else 2)
    if command == "mcp":
        answer = json.loads(ran.out)["result"]
        assert answer["isError"] is False
        assert f"INCONCLUSIVE:{reason} (status=draft)" in answer["content"][0]["text"]
    if command == "campaign":
        assert ran.code == 11
        ((status, _event, cause),) = lab.items()
        assert (status, cause) == ("needs_human", "EXHAUSTED_SCOPE_REFUSED"
                                   if reason == "identity_withheld" else "EXHAUSTED_UNPROBED")
        events = [row["last"]["event"] for path in lab.folder.rglob("*.jsonl")
                  for row in lab.rows(str(path.relative_to(lab.folder)))
                  if isinstance(row.get("last"), dict)]
        assert "VALIDATE_UNPROBED" in events and "VALIDATE_REJECTED" not in events
    else:
        assert ran.code == 0


@pytest.mark.parametrize("empty", HEALTHY)
def test_i1107_what_was_not_sent_wins_over_the_other_side(empty: str, lab: Bench) -> None:
    lab.drafted("idor")
    lab.config("idor", ids={empty: {}})  # and the other label is missing
    ran, model = lab.go("validate")
    assert lab.verdicts() == {"idor": _marked("identity_missing")}  # M10
    assert (ran.asked, model.calls) == ([], 0)


@pytest.mark.parametrize("content", [None, '{"identities": {', "", "[]"],
                         ids=["absent", "cut", "blank", "a list"])
def test_i1107_the_automatic_validate_without_a_readable_file(
        content: str | None, lab: Bench) -> None:
    lab.drafted("xss")
    lab.leads()
    lab.file(content)
    ran, model = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == {"xss": _marked("identity_missing")}  # M15
    assert ran.asked and model.calls == 0
    lab.config("xss")
    lab.go("validate")
    assert lab.verdicts() == {"xss": CONFIRMED}


@pytest.mark.parametrize("facts", ["negative", "uncaptured", "none", "positive"])
@pytest.mark.parametrize("reason", ONE_EACH)
def test_i1107_the_outcome_of_each_family(
        reason: str, facts: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shaped = ONE_EACH[reason]
    gate = _gate(declared={"opB": ["https://h.test"]}) if shaped is None else _gate(_with(shaped))
    for n, (family, persist) in enumerate((f, p) for f in FROZEN for p in (True, False)):
        line, out, entered = _judge(
            pipeline, family, facts, persist, tmp_path / str(n), monkeypatch, gate)
        assert entered == (reason not in NOT_SENT)
        if facts == "positive" and entered:  # M13: confirmed all the same
            assert (line, repr(out)) == _frozen(family, facts, persist)
            continue
        said = json.loads(line)  # written even with persist_unprobed=False
        assert (said["status"], said["validator"]["verdict"]) == _marked(reason)
        assert said["validator"]["evidence_ref"] == (
            "rs2" if entered and facts != "none" else "")
        assert (out.probed, out.confirmed, out.finding.status) == (False, False, "draft")
        assert (out.scope_refused, out.partial_refused, out.step_budget_exhausted) == (
            reason == "identity_withheld", False, False)


@pytest.mark.parametrize("reason", ["identity_no_session", "identity_unsendable"])
def test_i1107_what_the_scope_refused_is_still_said(
        reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """M33: the flags of the re-test go through a mark untouched."""
    gate = _gate(_with(ONE_EACH[reason]))
    for n, (family, failed) in enumerate(
            (f, x) for f in FROZEN for x in ("scope_denied", "partial_refused", "tool_error")):
        line, out, _ = _judge(pipeline, family, "none", False, tmp_path / str(n), monkeypatch,
                              gate, failed=failed)
        assert _marked(reason)[1] in line and out.probed is False
        assert (out.scope_refused, out.partial_refused) == (
            failed == "scope_denied", failed == "partial_refused")


# === I1108 the other drafts go on =============================================================


@pytest.mark.parametrize("shaped", [_ABSENT, None], ids=["missing", "withheld"])
@pytest.mark.parametrize("broken", ["xss", "ssti"])  # validate takes xss first
def test_i1108_one_is_marked_the_other_is_settled(
        broken: str, shaped: object, lab: Bench) -> None:
    whose = {"xss": "opA", "ssti": "opB"}
    more = {**_vertical("xss", "opA"), **_vertical("ssti", "opB")}
    lab.config(**more)
    assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft", "draft"]
    label = whose[broken]
    if shaped is None:
        lab.config(declared={o: [lab.site.origin] for o in HEALTHY if o != label}, **more)
    else:
        lab.config(ids=_with(shaped, label), **more)
    ran, _ = lab.go("validate")
    reason = "identity_withheld" if shaped is None else "identity_missing"
    other = next(f for f in whose if f != broken)
    assert ran.code == 0 and not any("aborted" in line for line in ran.err)
    assert lab.verdicts() == {broken: _marked(reason), other: CONFIRMED}


# BH80 (PLAN §BH80.10): re-pointed to a NON-idor family (xss). MCP ``validate`` is idor-only (xss
# is off the MCP surface), so the ``mcp`` command is dropped here; for idor a deviated URL is now
# object_mismatch (soft) — covered end-to-end, incl. MCP, in test_idor_attribution.py
# (test_i1117_a_deviation_to_another_origin_is_inconclusive).
@pytest.mark.parametrize("command", ["validate"])
def test_i1108_a_probe_the_model_turns_elsewhere_still_stops(command: str, lab: Bench) -> None:
    """The net of BH73 (M22): the CONFIGURED identity is healthy, nothing is concluded. On xss,
    where the model picks the URL, a probe turned to an undeclared origin is HARD-STOPPED."""
    lab.drafted("xss")
    before, other = lab.ledger(), Flaws()
    try:
        config.scope_path(TARGET).write_text(json.dumps({
            "assets": [lab.site.origin + "/", other.origin + "/"], "exclusions": []}), "utf-8")
        ran, model = lab.go(command, Model(lab.site, url=other.origin + "/echo"))
        assert model.calls == 1 and other.asked == [] == ran.asked
    finally:
        other.close()
    assert lab.ledger() == before
    _stopped(command, ran)


def _stopped(command: str, ran: shape.Ran) -> None:
    if command == "mcp":
        answer = json.loads(ran.out)["result"]
        assert answer["isError"] is True
        assert answer["content"][0]["text"] == f"validate stopped: {bh73.WITHHELD}"
    else:
        assert ran.code == 1
        assert f"error: validate aborted: IdentityNotDeclared: {bh73.WITHHELD}" in ran.err


@pytest.mark.parametrize("command", ["validate", "mcp"])
def test_i1108_a_label_the_model_picks_instead_is_never_used(command: str, lab: Bench) -> None:
    """BH78 (PLAN §BH78.6): who asks comes from the configuration. ``far`` is loaded, not declared
    for the site: the draft is settled with the configured identities."""
    far = "sid=far-value-DO-NOT-LEAK"
    lab.drafted("idor")
    lab.config("idor", ids={**HEALTHY, "far": {"Cookie": far}},
               declared={one: [lab.site.origin] for one in HEALTHY})
    ran, _ = lab.go(command, Model(lab.site, identity_self="far"))
    assert ran.code == 0 and lab.verdicts() == {"idor": CONFIRMED}
    assert shape._cookies(ran) == [shape.COOKIE, shape.COOKIE, shape.OTHER, None]
    assert far not in str(ran.asked)


@pytest.mark.parametrize("family", ["xss", "jwt"])
def test_i1108_a_label_the_model_invents_still_stops(family: str, lab: Bench) -> None:
    lab.drafted(family)
    before = lab.ledger()
    ran, _ = lab.go("validate", Model(lab.site, identity="nobody"))
    assert (ran.code, ran.asked, lab.ledger()) == (1, [], before)


# === I1109 no immunity ========================================================================


def test_i1109_an_anonymous_retest_the_operator_asked_for_concludes(lab: Bench) -> None:
    """A healthy file whose vertical names nobody, a draft proven by nobody (BH83)."""
    lab.site.public = True
    lab.drafted("xss", label=None)
    lab.site.fixed = True
    lab.config("xss", label=None)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == {"xss": REJECTED}


def test_i1109_a_label_in_the_proof_protects_nothing(
        lab: Bench, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The label of the proof is carried: it is an ordinary refutation (BH83)."""
    lab.drafted("xss")
    lab.site.fixed = True
    lab.go("validate")
    assert lab.verdicts() == {"xss": REJECTED}
    for n, family in enumerate(FROZEN):
        line, _, _ = _judge(pipeline, family, "negative", True, tmp_path / str(n), monkeypatch,
                            _gate(), _proof("opA", None), args={"identity": "opA"})
        assert '"verdict": "REJECTED"' in line and '"status": "retracted"' in line


def test_i1109_the_automatic_path_reads_the_typed_proof_and_nothing_else(
        lab: Bench, tmp_path: Path) -> None:
    lab.site.public = True
    lab.drafted("xss", label=None)  # nobody is named: an ordinary finding
    lab.site.fixed = True
    lab.leads()
    lab.file(None)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == {"xss": REJECTED}  # M16
    # neither a title nor a step of reproduction names an identity
    told = Finding("fd_1", "", "hy_1", "XSS as opA", "HIGH", ["CWE-1"], ["W"],
                   ["identity=opA"], Evidence("rq", "rs", "opA", True), None, "draft")
    assert pipeline.proven_labels(told) == ()


@pytest.mark.parametrize("labels,proven", [
    ((), ()), ((None, None), ()), (("",), ()), ((None, "opA"), ("opA",)),
    (("opA", "opB", "opA"), ("opA", "opB"))])
def test_i1109_proven_labels(labels: tuple[str | None, ...], proven: tuple[str, ...]) -> None:
    draft = Finding("fd_1", "", "hy_1", "t", "HIGH", [], [], [],
                    Evidence("rq", "rs", "d", True, _proof(*labels)), None, "draft")
    assert pipeline.proven_labels(draft) == proven


def test_i1109_a_draft_of_the_free_hunt_names_no_identity(lab: Bench) -> None:
    """Even under ``--as``: the model cannot buy its draft a protection. Hyp. 1416."""
    lab.config()
    page, marker = lab.site.origin + "/echo", "<bh77-zz>"
    brain = evidence.Brain(page, [{"url": f"{page}?q=a"}, {"url": f"{page}?q={marker}"}],
                           {"kind": "marker_raw_reflection", "marker": marker},
                           ["baseline_ref", "response_ref"])
    ran = lab.run("hunt", TARGET, "--as", "opA", "--goal", "look", "--max-steps", "5",
                  brain=brain)
    assert ran.code == 0 and shape.COOKIE in shape._cookies(ran)
    (draft,) = cli._memory(TARGET).findings()
    assert draft.status == "draft" and draft.evidence.replay is not None
    assert [step.identity for step in draft.evidence.replay.steps] == [None, None]
    assert pipeline.proven_labels(draft) == ()


@pytest.mark.parametrize("reason", ["identity_incomplete", "identity_no_session"])
def test_i1109_confirmed_wins_over_a_reason(reason: str, lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.public = True
    _break(lab, "xss", shaped=ONE_EACH[reason])
    lab.go("validate")
    assert lab.verdicts() == {"xss": CONFIRMED}  # M13


def test_i1109_an_anonymous_confirmation_of_the_automatic_path(lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.public = True
    lab.leads()
    lab.file(None)
    lab.go("validate")
    assert lab.verdicts() == {"xss": CONFIRMED}


@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize("label", HEALTHY)
def test_i1109_idor_with_an_empty_side_is_never_confirmed(
        label: str, public: bool, lab: Bench) -> None:
    lab.drafted("idor")
    lab.site.public = public
    _break(lab, "idor", shaped={}, label=label)
    ran, _ = lab.go("validate")
    assert ran.asked and lab.verdicts() == {"idor": _marked("identity_no_session")}


# === I1110 (e) no secret in what is said or written ===========================================

NAMED: Final = "X-opA-name-DO-NOT-LEAK"
LABEL: Final = "opA-label-DO-NOT-LEAK"
SECRETIVE: Final[dict[str, tuple[str, object]]] = {
    "missing": ("identity_missing", _ABSENT),
    "withheld": ("identity_withheld", None),
    "bad name": ("identity_unsendable", {f"{NAMED}:": SECRET}),
    "bad value": ("identity_unsendable", {NAMED: SECRET + "\n"}),
    "bad letter": ("identity_unsendable", {NAMED: SECRET + "\u00e9"}),
    "dropped": ("identity_incomplete", {
        NAMED: [SECRET], f"{NAMED}2": {SECRET: SECRET}, "headers": SECRET}),
    "in headers": ("identity_incomplete", {"headers": {NAMED: SECRET}, "note": SECRET}),
    "no value": ("identity_no_session", {NAMED: ""}),
    "unlikely": ("identity_no_session", {f"__Host-{NAMED}": SECRET, "password": SECRET}),
}


def _spilt(lab: Bench, ran: shape.Ran) -> list[str]:
    """Where a secret can be read: what the command said, what it wrote, and the verdicts."""
    verdicts = [json.dumps(row["validator"]) for row in lab.rows("findings.jsonl")]
    places = {"stdout": ran.out, "stderr": "\n".join(ran.err), "files": lab.written(),
              "verdict": "\n".join(verdicts)}
    found = [f"{place}: {what}" for place, text in places.items()
             for what in (SECRET, NAMED, bh73._CLAIMS) if what.lower() in text.lower()]
    # a label is public (hyp. 1394), but has no place in the mark nor in the line that shows it
    return found + [f"{place}: label" for place in ("verdict", "stdout")
                    if LABEL in places[place]]


@pytest.mark.parametrize("command", ["validate", "mcp", "campaign"])
@pytest.mark.parametrize("name", SECRETIVE)
def test_i1110_nothing_secret_is_said_nor_written(
        name: str, command: str, lab: Bench) -> None:
    origins = {one: [lab.site.origin] for one in (LABEL, "opB")}
    lab.config("idor", ids={LABEL: A, "opB": B}, label=LABEL, declared=origins)
    assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft"]
    reason, shaped = SECRETIVE[name]
    ids = {"opB": B} if shaped is _ABSENT else {LABEL: A if shaped is None else shaped, "opB": B}
    lab.config("idor", ids=ids, label=LABEL,
               declared={"opB": origins["opB"]} if shaped is None else origins)
    ran, _ = lab.go(command)
    marks = [row["validator"]["verdict"] for row in lab.rows("findings.jsonl")
             if row["validator"]]
    assert marks and set(marks) == {f"INCONCLUSIVE:{reason}"}
    assert all(MARK.fullmatch(mark) for mark in marks)  # M19
    assert "trajectories.jsonl" in {p.name for p in lab.folder.rglob("*")}
    assert _spilt(lab, ran) == []


@pytest.mark.parametrize("leak", [SECRET, NAMED, LABEL])
def test_i1110_witness_a_verdict_that_quotes_one_is_seen(
        leak: str, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    lab.drafted("xss")
    monkeypatch.setattr(IdentityGate, "unusable", lambda *_a: f"identity_no_session {leak}")
    lab.site.fixed = True
    ran, _ = lab.go("validate")
    ((_, verdict),) = lab.verdicts().values()
    assert verdict and not MARK.fullmatch(verdict)
    assert {"verdict", "stdout"} <= {place.split(":")[0] for place in _spilt(lab, ran)}


# === I1112 the truth table of PLAN §BH77.2 ====================================================

CARRIED: Final = ("", CONFIRMED, REJECTED)
NO_SESSION: Final = ("identity_no_session",) + (_marked("identity_no_session"),) * 2
INCOMPLETE: Final = ("identity_incomplete",) + (_marked("identity_incomplete"),) * 2
UNSENDABLE: Final = ("identity_unsendable",) + (_marked("identity_unsendable"),) * 2
# no reason beforehand, but the site answers 401: hyp. 1412, 1424, 1428, closed by BH84
REFUSED: Final = ("",) + (_marked("session_expired"),) * 2
_BEARER: Final = {"Authorization": A["Authorization"]}
_UA: Final = {"User-Agent": "M"}
# what is written -> (its reason, the draft when the flaw is there, when it is gone)
TRUTH: Final[dict[str, tuple[object, tuple[str, Any, Any]]]] = {
    "good": (A, CARRIED),
    "good in headers": ({"headers": A}, CARRIED),
    "good, User-Agent": ({**A, **_UA}, CARRIED),
    "good, email": ({**A, "email": "a@b.test"}, CARRIED),
    "X-Api-Key": ({"X-Api-Key": API_KEY}, CARRIED),
    "good, note null": ({**A, "note": None}, CARRIED),
    "good, meta object": ({**A, "meta": {"a": 1}}, CARRIED),
    "good, roles list": ({**A, "roles": ["admin"]}, CARRIED),
    "good, session object": ({**A, "session": {"expires": 1}}, CARRIED),
    "good, X-Auth-Token empty": ({**A, "X-Auth-Token": ""}, CARRIED),
    "good, X-Api-Key null": ({**A, "X-Api-Key": None}, CARRIED),
    "Cookie, Authorization empty": ({**_COOKIE, "Authorization": ""}, CARRIED),
    "Cookie, Authorization null": ({**_COOKIE, "Authorization": None}, CARRIED),
    "good, headers {}": ({**A, "headers": {}}, CARRIED),
    "good, headers without a session": ({**A, "headers": _UA}, CARRIED),
    "good, X-Api-Key list": ({**A, "X-Api-Key": ["k"]},
                             ("identity_incomplete", CONFIRMED, INCOMPLETE[2])),
    "headers good, role": ({"headers": A, "role": "x"}, INCOMPLETE),
    "headers good, X-Tenant": ({"headers": A, "X-Tenant": "a"}, INCOMPLETE),
    "Cookie list": ({"Cookie": [shape.COOKIE]}, INCOMPLETE),
    "Cookie list, X-Tenant": ({"Cookie": [shape.COOKIE], "X-Tenant": "a"}, INCOMPLETE),
    "roles list alone": ({"roles": ["admin"]}, INCOMPLETE),
    "{}": ({}, NO_SESSION),
    "Cookie null": ({"Cookie": None}, NO_SESSION),
    "User-Agent alone": (_UA, NO_SESSION),
    "X-CSRF-Token alone": ({"X-CSRF-Token": "t"}, NO_SESSION),
    "Cookie empty, User-Agent": ({"Cookie": "", **_UA}, NO_SESSION),
    "Cookie sid=, Accept": ({"Cookie": "sid=", "Accept": "*/*"}, NO_SESSION),
    "Authorization empty, X-Requested-With": (
        {"Authorization": "", "X-Requested-With": "XMLHttpRequest"}, NO_SESSION),
    "cookies, User-Agent": ({"cookies": shape.COOKIE, **_UA}, NO_SESSION),
    "email, password": ({"email": "a@b.test", "password": "p"}, NO_SESSION),
    "username, password": ({"username": "a", "password": "p"}, NO_SESSION),
    "name, value": ({"name": "sid", "value": SECRET}, INCOMPLETE),
    "Cookie newline": ({"Cookie": shape.COOKIE + "\n"}, UNSENDABLE),
    "Cookie, Authorization non ascii": (
        {**_COOKIE, "Authorization": f"{A['Authorization']}\u00e9"}, UNSENDABLE),
    "good, bad name": ({**A, "X-Bad:": "v"}, UNSENDABLE),
    "good, bad value": ({**A, "X-Note": "caf\u00e9"}, UNSENDABLE),
    "Cookie empty, X-Tenant": ({"Cookie": "", "X-Tenant": "a"}, REFUSED),
    "Cookie false": ({"Cookie": False}, REFUSED),
    "Bearer without a token": ({"Authorization": "Bearer"}, REFUSED),
    "expired": ({"Cookie": "sid=expired"}, REFUSED),
}


@pytest.mark.parametrize("name", TRUTH)
def test_i1112_each_row_by_the_command(name: str, lab: Bench) -> None:
    shaped, (reason, there, gone) = TRUTH[name]
    assert _gate(_with(shaped)).unusable("opA", "https://h.test/p") == reason
    for fixed, wanted in ((False, there), (True, gone)):
        lab.forget()
        lab.site.fixed = False
        lab.drafted("xss")
        lab.site.fixed = fixed
        _break(lab, "xss", shaped=shaped)
        ran, _ = lab.go("validate")
        assert ran.code == 0 and lab.verdicts() == {"xss": wanted}, fixed


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("name", [
    "Cookie empty, User-Agent", "good, note null", "headers good, role", "good, bad name"])
def test_i1112_the_eleven_families(name: str, fixed: bool, lab: Bench) -> None:
    shaped, (reason, there, gone) = TRUTH[name]
    lab.drafted(*FAMILIES)
    lab.site.fixed = fixed
    _break(lab, *FAMILIES, shaped=shaped)
    ran, model = lab.go("validate")
    wanted = dict.fromkeys(FAMILIES, gone if fixed else there)
    if reason == "identity_unsendable":  # only the token goes, and the other ten send nothing
        assert {a.path for a in ran.asked} == {bh73.PROBES["jwt_probe"][0]}
        if not fixed:
            wanted["jwt"] = CONFIRMED
    assert ran.code == 0 and model.calls and lab.verdicts() == wanted


@pytest.mark.parametrize("kept", [True, False], ids=["empty Cookie", "note null"])
@pytest.mark.parametrize("label", HEALTHY)
@pytest.mark.parametrize("command", ["mcp", "campaign"])
def test_i1112_by_mcp_and_campaign(command: str, label: str, kept: bool, lab: Bench) -> None:
    """The flaw is gone. An empty session refutes nothing; a note beside a good one does not
    keep the false positive."""
    mine: Any = HEALTHY[label]
    lab.drafted("idor")
    lab.site.fixed = True
    _break(lab, "idor", label=label,
           shaped={"Cookie": "", **_UA} if kept else {**mine, "note": None})
    lab.go(command)
    assert lab.verdicts() == {"idor": _marked("identity_no_session") if kept else REJECTED}
    if command == "campaign":
        ((status, _, _),) = lab.items()
        assert status == ("needs_human" if kept else "discarded")


def test_i1112_a_header_that_cannot_be_sent_stops_nobody_else(lab: Bench) -> None:
    more = {**_vertical("xss", "opA"), **_vertical("ssti", "opB")}
    lab.config(**more)
    assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft", "draft"]
    lab.config(ids=_with({**A, "X-Bad:": "v"}), **more)
    ran, _ = lab.go("validate")
    assert ran.code == 0
    assert lab.verdicts() == {"xss": _marked("identity_unsendable"), "ssti": CONFIRMED}


@pytest.mark.parametrize("family", ["xss", "csrf"])
def test_i1112_an_anonymous_second_try_refutes_nothing(family: str, lab: Bench) -> None:
    lab.drafted(family)
    _break(lab, family, shaped={**A, "X-Bad:": "v"})
    ran, model = lab.go("validate", Model(lab.site, anonymous=True))
    assert model.calls == 3 and ran.asked and set(shape._cookies(ran)) == {None}
    assert lab.verdicts() == {family: _marked("identity_unsendable")}


def test_i1112_a_campaign_keeps_the_cause_of_a_refusal(lab: Bench) -> None:
    """M33: the draft is marked for ITS config reason AND the item says the scope refused. On a
    NON-idor family (xss), the probe runs and hits the out-of-scope URL, so both points hold. For
    idor a deviated URL is object_mismatch (probe not called) -> EXHAUSTED_UNPROBED (BH80, PLAN
    §BH80.10, hyp. 1459)."""
    lab.drafted("xss")
    _break(lab, "xss", shaped={})
    ran, model = lab.go("campaign", Model(
        lab.site, url="http://out-of-scope.invalid/echo"))
    assert model.calls and (ran.code, ran.asked) == (11, [])
    assert lab.verdicts() == {"xss": _marked("identity_no_session")}
    ((status, _, cause),) = lab.items()
    assert (status, cause) == ("needs_human", "EXHAUSTED_SCOPE_REFUSED")


# the closed lists, as PLAN §BH77.2 writes them
SESSIONLESS: Final = (
    "comment", "csrf-token", "description", "email", "id", "label", "login", "name", "note",
    "pass", "passwd", "pwd", "role", "type", "user", "username", "x-csrf-token", "x-csrftoken",
    "x-xsrf-token")
CREDENTIAL: Final = (
    "api-key", "apikey", "authorization", "cookie", "x-access-token", "x-api-key", "x-auth-token")


def _reason(shaped: object) -> str:
    return _gate({"opA": shaped}).unusable("opA", "https://h.test/p")


def test_i1112_the_names_are_the_closed_lists() -> None:
    assert (set(SESSIONLESS), set(CREDENTIAL)) == (
        identity_carrier._SESSIONLESS, identity_carrier._CREDENTIAL)
    unable = (*SESSIONLESS, *identity_carrier._UNLIKELY, "__Host-sid", "__Secure-sid", "Accept",
              "Accept-Language", "Referer", "Sec-Fetch-Mode", "Origin", "User-Agent")
    for name in (n for one in unable for n in (one, one.upper(), one.title())):
        assert _reason({name: "v"}) == "identity_no_session", name
        assert _reason({name: "v", "Cookie": "sid=1"}) == "", name
        assert _reason({name: ["v"]}) == "identity_incomplete", name
        assert _reason({name: ["v"], "Cookie": "sid=1"}) == "", name
        assert _reason({"headers": {name: "v"}, "Cookie": "sid=1"}) == "", name
    for name in (n for one in CREDENTIAL for n in (one, one.upper(), one.title())):
        assert _reason({name: "v"}) == "", name
        assert _reason({name: ["v"], "X-Tenant": "a"}) == "identity_incomplete", name  # M27
        assert _reason({"X-Tenant": "a", name: {"k": "v"}}) == "identity_incomplete", name
        for nothing in (None, [], {}):  # M30
            assert _reason({name: nothing, "X-Tenant": "a"}) == "", name
            assert _reason({name: nothing}) == "identity_no_session", name
    for name in ("token", "session", "sid", "X-Tenant", "X-Session-Key", "X-Email", "Cookie2",
                 "Tenant", "Origin-Key"):  # whole names: these only BEGIN like ordinary ones
        assert _reason({name: "v"}) == "", name  # M31
        assert _reason({name: ["v"], "X-Other": "v"}) == "", name  # M26, hyp. 1425
        assert _reason({"headers": {name: "v"}, "X-Other": "v"}) == "identity_incomplete"  # M28


@pytest.mark.parametrize("inner,reason", [
    ({}, ""), (None, ""), ([], ""), ("", ""), ({"Cookie": ""}, ""), ({"Cookie": "sid="}, ""),
    ({"Cookie": None}, ""), ({"role": "x", "User-Agent": "M"}, ""), ("text", ""),
    (_COOKIE, "identity_incomplete"), ({"role": "x", **_BEARER}, "identity_incomplete"),
    ({"Cookie": "x\n"}, "identity_incomplete")])  # lost, though it could not have been sent
def test_i1112_a_headers_key_beside_an_able_header(inner: object, reason: str) -> None:
    for name in ("headers", "Headers"):
        assert _reason({name: inner, "X-Tenant": "a"}) == reason  # M28, M29
        assert _reason({"X-Tenant": "a", name: inner}) == reason


def test_i1112_every_dropped_key_counts_in_any_order() -> None:
    key, note, inner = {"X-Api-Key": ["k"]}, {"note": ["n"]}, {"headers": _COOKIE}
    for shaped, reason in (
            ({**key, **note}, "identity_incomplete"), ({**inner, **note}, "identity_incomplete"),
            ({**key, "headers": _UA}, "identity_incomplete"), ({**note}, "")):
        for one in ({**shaped, "X-Tenant": "a"}, {"X-Tenant": "a", **shaped},
                    dict(reversed([*shaped.items(), ("X-Tenant", "a")]))):
            assert _reason(one) == reason, one
    # nothing able is left: either a key that held something was dropped, or none was
    for full, empty in (({"roles": ["a"]}, {"note": None}), ({"roles": ["a"]}, {"headers": {}}),
                        ({"headers": _UA}, {"note": None}), ({"headers": _UA}, {"meta": {}})):
        assert _reason({**full, **empty}) == "identity_incomplete"
        assert _reason({**empty, **full}) == "identity_incomplete"
        assert _reason({**empty, "role": "x"}) == "identity_no_session"


# === BH83 (PLAN §BH83): a draft proven with an identity is refuted only under that identity =====

NOT_CARRIED: Final = _marked("identity_not_carried")
NO_RESULT: Final = _marked("no_result")
NINE: Final = tuple(f for f in FAMILIES if f not in ("idor", "jwt"))  # these two require a label
RENAMED: Final[dict[str, object]] = {"opZ": A, "opB": B}  # opA is gone, opZ has its session


def _events(lab: Bench) -> list[str]:
    return [row["last"]["event"] for path in lab.folder.rglob("*.jsonl")
            for row in lab.rows(str(path.relative_to(lab.folder)))
            if isinstance(row.get("last"), dict)]


def _unanswered(ran: shape.Ran) -> bool:
    return {a.status for a in ran.asked} == {0}


# --- I1123 (a) proven with an identity, the vertical names nobody any more ---------------------


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
def test_i1123_a_draft_outlives_the_identity_it_was_proven_with(fixed: bool, lab: Bench) -> None:
    lab.drafted(*NINE)
    drafts, before = lab.rows("findings.jsonl"), lab.ledger()
    assert all(any(step.get("identity") == "opA" for step in d["evidence"]["replay"]["steps"])
               for d in drafts)
    lab.site.fixed = fixed
    lab.config(*NINE, label=None)
    ran, model = lab.go("validate")
    assert (ran.code, ran.err) == (0, []) and lab.verdicts() == dict.fromkeys(NINE, NOT_CARRIED)
    assert ran.out.count("-> INCONCLUSIVE:identity_not_carried (status=draft)") == len(NINE)
    # it was re-tested, and nobody's session was in it
    assert model.calls and {bh73.PROBES[f"{f}_probe"][0] for f in NINE} <= {
        a.path.split("?")[0] for a in ran.asked}
    assert set(shape._cookies(ran)) == {None}
    assert not any("authorization" in a.headers for a in ran.asked)
    # one line more for each, and the proof is still the one of the hunt
    assert lab.ledger().startswith(before)
    marked = lab.rows("findings.jsonl")[len(drafts):]
    assert {d["id"]: d["evidence"] for d in drafts} == {m["id"]: m["evidence"] for m in marked}
    assert len(marked) == len(drafts) == len(NINE)
    # the label is named again: the draft is settled, either way
    lab.config(*NINE)
    lab.go("validate")
    assert lab.verdicts() == dict.fromkeys(NINE, REJECTED if fixed else CONFIRMED)


def test_i1123_a_server_that_does_not_answer_refutes_nothing(lab: Bench) -> None:
    lab.drafted(*NINE)
    lab.config(*NINE, label=None)
    lab.site.dead = True
    ran, _ = lab.go("validate")
    assert ran.code == 0 and _unanswered(ran) and set(shape._cookies(ran)) == {None}
    assert lab.verdicts() == dict.fromkeys(NINE, NO_RESULT)


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
def test_i1123_by_a_campaign(fixed: bool, lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.fixed = fixed
    lab.config("xss", label=None)
    ran, _ = lab.go("campaign")
    assert ran.code == 11 and ran.asked and lab.verdicts() == {"xss": NOT_CARRIED}
    ((status, _event, cause),) = lab.items()
    assert (status, cause) == ("needs_human", "EXHAUSTED_UNPROBED")
    assert "VALIDATE_UNPROBED" in _events(lab) and "VALIDATE_REJECTED" not in _events(lab)


# --- I1124 (a) the identity of the proof is not carried for another reason --------------------


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
def test_i1124_another_label_refutes_nothing_but_can_confirm(fixed: bool, lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    lab.site.fixed = fixed
    lab.config(*FAMILIES, ids=RENAMED, label="opZ")
    ran, _ = lab.go("validate")
    assert ran.code == 0 and shape.COOKIE in shape._cookies(ran)
    assert lab.verdicts() == dict.fromkeys(FAMILIES, NOT_CARRIED if fixed else CONFIRMED)


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("side", ["attacker", "victim"])
@pytest.mark.parametrize("command", ["validate", "mcp", "mcp, asked by the caller", "campaign"])
def test_i1124_either_label_of_idor_is_enough(
        command: str, side: str, fixed: bool, lab: Bench) -> None:
    """The other side is the one of the proof: ONE label in common does not make the condition."""
    lab.drafted("idor")
    lab.site.fixed = fixed
    who = {"attacker": "opA", "victim": "opB", side: "opZ"}
    ids = {**HEALTHY, "opZ": A if side == "attacker" else B}
    id_map = {bh73.PROBES["idor_probe"][0]: [1, 2]}
    if command in ("validate", "mcp", "campaign"):
        lab.config(ids=ids, id_map=id_map, **who)
        ran, _ = lab.go(command)
    else:  # the file still names the labels of the proof, the caller names others
        lab.config("idor", ids=ids)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "validate", "arguments": {**who, "id_map": id_map}}}
        ran = lab.run("mcp", "serve", TARGET, brain=Model(lab.site), stdin=json.dumps(call) + "\n")
    assert ran.asked and lab.verdicts() == {"idor": NOT_CARRIED if fixed else CONFIRMED}
    if command.startswith("mcp"):
        answer = json.loads(ran.out)["result"]
        assert answer["isError"] is False
        assert (NOT_CARRIED[1] in answer["content"][0]["text"]) == fixed


def test_i1124_a_more_precise_reason_comes_first(lab: Bench) -> None:
    """Another label AND a reason of BH77 (it holds nothing) or of BH78 (it holds the session of
    the victim): those tell the operator what to repair. M10."""
    lab.drafted(*FAMILIES)
    lab.config(*FAMILIES, ids={**HEALTHY, "opZ": {}}, label="opZ")
    lab.go("validate")
    assert lab.verdicts() == dict.fromkeys(FAMILIES, _marked("identity_no_session"))
    lab.config("idor", ids={**HEALTHY, "opZ": B}, label="opZ")
    lab.go("validate")
    assert lab.verdicts()["idor"] == _marked("identity_shared")


def test_i1124_the_model_leaves_the_identity_out(lab: Bench) -> None:
    lab.drafted(*NINE)  # the flaws are there, the vertical names opA
    ran, _ = lab.go("validate", Model(lab.site, identity=None))
    assert ran.asked and set(shape._cookies(ran)) == {None}
    assert lab.verdicts() == dict.fromkeys(NINE, NOT_CARRIED)


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("command", ["validate", "campaign"])
def test_i1124_jwt_without_its_identity_never_ran(command: str, fixed: bool, lab: Bench) -> None:
    """The model leaves it out, the probe raises: no request, no facts, nothing refuted."""
    lab.drafted("jwt")
    before = lab.ledger()
    lab.site.fixed = fixed
    ran, model = lab.go(command, Model(lab.site, identity=None))
    assert model.calls and ran.asked == [] and lab.verdicts() == {"jwt": NO_RESULT}
    assert lab.ledger().startswith(before)
    assert lab.ledger().count(b"\n") == (3 if command == "campaign" else 2)  # it tries twice
    if command == "campaign":
        assert ran.code == 11
        assert "VALIDATE_UNPROBED" in _events(lab) and "VALIDATE_REJECTED" not in _events(lab)
    else:
        assert (ran.code, ran.err) == (0, [])
    lab.config("jwt")
    lab.go("validate")  # the model does as it is told: settled
    assert lab.verdicts() == {"jwt": REJECTED if fixed else CONFIRMED}


def test_i1124_the_call_that_decides() -> None:
    """The label of the LAST call that gave facts, whatever failed around it."""
    ep = Endpoint("ep_1", "", "GET", "https://h.test/p", "h.test", "/p")
    deps: Any = types.SimpleNamespace(identities=_gate({**HEALTHY, "empty": {}}, {
        one: ["https://h.test"] for one in ("opA", "opB", "empty")}))

    def step(label: object, facts: dict[str, Any] | None) -> StepResult:
        seen = None if facts is None else ToolResult(
            tool="xss_probe", summary="s", raw_ref="r", truncated=False, facts=facts)
        return StepResult(1, ToolCall("xss_probe", {} if label is None else {"identity": label}),
                          seen, None, False, outcome="observed" if seen else "tool_error")

    yes, no = {"captured": True}, {"captured": False}
    other = replace(step("opA", yes), action=ToolCall("http_probe", {"identity": "opA"}))
    table: list[tuple[list[StepResult], tuple[str, ...] | None]] = [
        ([], None), ([step("opA", None)], None), ([other], None),
        ([step("opA", yes)], ("opA",)), ([step(None, yes)], ()), ([step("", yes)], ()),
        ([step("empty", yes)], ()), ([step("opA", no)], ()),
        ([step("opA", yes), step(None, None)], ("opA",)),
        ([step(None, yes), step("opA", None)], ()),
        ([step("opA", yes), step("opB", yes)], ("opB",)),
        ([step("opA", yes), other], ("opA",))]
    for steps, carried in table:
        facts = pipeline._last_facts(steps, "xss_probe")
        assert pipeline._carried(deps, ep, steps, "xss_probe", facts) == carried, steps


@pytest.mark.parametrize("proven,carried,reason", [
    ((), None, ""), ((), (), ""), ((), ("opA",), ""), ((None, None), None, ""),
    (("opA",), None, "no_result"), (("opA",), (), "identity_not_carried"),
    (("opA",), ("opB",), "identity_not_carried"), (("opA", None), ("opA",), ""),
    (("opA",), ("opA", "opB"), ""),  # M11: more than the proof needs is enough
    (("opA", "opB"), ("opA",), "identity_not_carried"),
    (("opA", "opB"), ("opB", "opA"), "")])
def test_i1124_what_the_proof_requires(
        proven: tuple[str | None, ...], carried: tuple[str, ...] | None, reason: str) -> None:
    draft = Finding("fd_1", "", "hy_1", "t", "HIGH", [], [], [],
                    Evidence("rq", "rs", "d", True, _proof(*proven)), None, "draft")
    assert pipeline._unproven(draft, carried) == reason


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
def test_i1124_the_model_ends_without_the_identity(fixed: bool, lab: Bench) -> None:
    """The last call decides, as its facts do."""
    lab.drafted("xss")
    lab.site.fixed = fixed
    ran, _ = lab.go("validate", Model(lab.site, anonymous=True))
    assert shape._cookies(ran)[0] == shape.COOKIE and shape._cookies(ran)[-1] is None
    assert lab.verdicts() == {"xss": NOT_CARRIED}


@pytest.mark.parametrize("shaped", [{}, _UA], ids=["nothing", "User-Agent"])
def test_i1124_a_label_that_holds_no_session_is_not_carried(shaped: object, lab: Bench) -> None:
    """The vertical names nobody; the model names the label of the proof, now empty."""
    lab.drafted("xss")
    lab.config("xss", ids=_with(shaped), label=None)
    ran, _ = lab.go("validate", Model(lab.site, identity="opA"))
    assert ran.asked and set(shape._cookies(ran)) == {None}
    assert lab.verdicts() == {"xss": NOT_CARRIED}


def test_i1124_jwt_whose_identity_lost_its_token(lab: Bench) -> None:
    lab.drafted("jwt")
    lab.config("jwt", ids=_with(_COOKIE))
    ran, model = lab.go("validate")
    assert (ran.code, ran.asked) == (0, []) and model.calls
    assert lab.verdicts() == {"jwt": NOT_CARRIED}


def test_i1124_what_is_seen_by_nobody_is_confirmed(lab: Bench) -> None:
    lab.drafted(*NINE)
    lab.site.public = True
    lab.config(*NINE, label=None)
    ran, _ = lab.go("validate")
    assert set(shape._cookies(ran)) == {None}
    assert lab.verdicts() == dict.fromkeys(NINE, CONFIRMED)


@pytest.mark.parametrize("facts", ["negative", "uncaptured", "none", "positive"])
def test_i1124_the_outcome_of_each_family(
        facts: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The proof names a label more than the re-test, which carried those of the configuration."""
    proof = _proof(None, "opA", "opB", "opZ")
    for n, (family, persist) in enumerate((f, p) for f in FROZEN for p in (True, False)):
        line, out, entered = _judge(pipeline, family, facts, persist, tmp_path / str(n),
                                    monkeypatch, _gate(), proof, args={"identity": "opA"})
        said = json.loads(line)  # written even with persist_unprobed=False
        assert entered == 1 and len(said["evidence"]["replay"]["steps"]) == 4
        if facts == "positive":
            assert (said["status"], said["validator"]["verdict"]) == CONFIRMED
            assert (out.probed, out.confirmed) == (True, True)
            continue
        assert (said["status"], said["validator"]["verdict"]) == (
            NO_RESULT if facts == "none" else NOT_CARRIED), family
        assert said["validator"]["evidence_ref"] == ("" if facts == "none" else "rs2")
        assert (out.probed, out.confirmed, out.finding.status) == (False, False, "draft")
        assert (out.scope_refused, out.partial_refused, out.step_budget_exhausted) == (
            False, False, False)


# --- I1125 (b, c) the condition of the proof is met, the flaw is gone: refuted ----------------


def test_i1125_under_the_identity_of_the_proof(lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    lab.site.fixed = True
    ran, _ = lab.go("validate")
    assert ran.code == 0 and "INCONCLUSIVE" not in ran.out
    assert {a.path.split("?")[0] for a in ran.asked if a.headers.get("cookie") == shape.COOKIE} >= {
        bh73.PROBES[f"{f}_probe"][0] for f in NINE}
    assert lab.verdicts() == dict.fromkeys(FAMILIES, REJECTED)


@pytest.mark.parametrize("label", [None, "opA"], ids=["by nobody", "by opA"])
@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
def test_i1125_proven_by_nobody(fixed: bool, label: str | None, lab: Bench) -> None:
    """A public page: re-tested by nobody, or with an identity the proof did not need."""
    lab.site.public = True
    lab.drafted(*NINE, label=None)
    lab.site.fixed = fixed
    lab.config(*NINE, label=label)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and set(shape._cookies(ran)) == {shape.COOKIE if label else None}
    assert lab.verdicts() == dict.fromkeys(NINE, REJECTED if fixed else CONFIRMED)


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
def test_i1125_the_model_carries_what_the_vertical_does_not_name(fixed: bool, lab: Bench) -> None:
    lab.drafted(*NINE)
    lab.site.fixed = fixed
    lab.config(*NINE, label=None)
    ran, _ = lab.go("validate", Model(lab.site, identity="opA"))
    assert set(shape._cookies(ran)) == {shape.COOKIE}
    assert lab.verdicts() == dict.fromkeys(NINE, REJECTED if fixed else CONFIRMED)


def test_i1125_a_draft_without_a_typed_proof(lab: Bench) -> None:
    """Written before RE1: whom it was proven with is not known, and is not supposed."""
    lab.drafted(*NINE)
    rows = lab.rows("findings.jsonl")
    for row in rows:
        assert row["evidence"].pop("replay")
        row["title"], row["repro_steps"] = "found as opA", ["identity=opA"]
    (lab.folder / "findings.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), "utf-8")
    lab.site.fixed = True
    lab.config(*NINE, label=None)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == dict.fromkeys(NINE, REJECTED)


# --- I1126 no secret in the new marks ---------------------------------------------------------


@pytest.mark.parametrize("command,family,named", [
    ("validate", "xss", None), ("campaign", "xss", None),  # the vertical names nobody
    ("validate", "idor", "opZ"), ("mcp", "idor", "opZ"), ("campaign", "idor", "opZ"),
    ("validate", "idor", LABEL), ("mcp", "idor", LABEL), ("campaign", "idor", LABEL),
    ("validate", "xss", LABEL)])  # the label of the proof, and a server that does not answer
def test_i1126_nothing_secret_is_said_nor_written(
        command: str, family: str, named: str | None, lab: Bench) -> None:
    """The proof itself holds the label, in a workspace of its own; the mark and stdout do not."""
    origins = {one: [lab.site.origin] for one in (LABEL, "opB", "opZ")}
    mine = {**A, NAMED: SECRET}  # a secret in a value, in the name of a header, in the label
    ids = {LABEL: mine, "opB": B, "opZ": mine}
    lab.config(family, ids=ids, label=LABEL, declared=origins)
    assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft"]
    (draft,) = cli._memory(TARGET).findings()
    assert LABEL in pipeline.proven_labels(draft)
    lab.site.fixed = True
    lab.config(family, ids=ids, label=named, declared=origins)
    lab.site.dead = named == LABEL
    ran, _ = lab.go(command)
    marks = [row["validator"]["verdict"] for row in lab.rows("findings.jsonl")
             if row["validator"]]
    assert marks and set(marks) == {
        "INCONCLUSIVE:no_result" if named == LABEL else "INCONCLUSIVE:identity_not_carried"}
    assert ran.asked and _unanswered(ran) == (named == LABEL)
    assert _spilt(lab, ran) == []


# --- I1127 no result refutes nothing, whatever stopped the probe ------------------------------


class Silent(Model):
    """It ends at once: no probe is ever called."""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        return replace(super().complete(req), text=json.dumps(
            {"thought": "t", "action": {"tool": "final", "args": {}}}))


@pytest.mark.parametrize("by", [None, "opA"], ids=["by nobody", "by opA"])
@pytest.mark.parametrize("silent", [False, True], ids=["no answer", "never called"])
def test_i1127_no_result_and_who_proved_it(silent: bool, by: str | None, lab: Bench) -> None:
    """The proof names an identity: kept. It names none: as before (hyp. 1414)."""
    families = FAMILIES if by else NINE
    lab.site.public = by is None
    lab.drafted(*families, label=by)
    lab.site.dead = True
    ran, _ = lab.go("validate", Silent(lab.site) if silent else None)
    assert ran.code == 0 and (ran.asked == [] if silent else _unanswered(ran))
    assert lab.verdicts() == dict.fromkeys(families, NO_RESULT if by else REJECTED)


def test_i1127_a_family_without_a_vertical_is_not_touched(lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    lab.config(*NINE, label=None)  # idor and jwt cannot be configured without a label
    ran, model = lab.go("validate", Silent(lab.site))
    assert (ran.code, ran.asked) == (0, []) and model.calls == len(NINE)
    assert lab.verdicts() == {f: NO_RESULT if f in NINE else ("draft", None) for f in FAMILIES}


@pytest.mark.parametrize("given", [None, "opA"])
@pytest.mark.parametrize("configured", [None, "opA"])
def test_i1127_whoever_was_named(
        configured: str | None, given: str | None, lab: Bench) -> None:
    lab.drafted(*NINE)
    lab.config(*NINE, label=configured)
    lab.site.dead = True
    ran, _ = lab.go("validate", Model(lab.site, identity=given))
    assert ran.code == 0 and _unanswered(ran)
    assert set(shape._cookies(ran)) == {shape.COOKIE if given else None}
    assert lab.verdicts() == dict.fromkeys(NINE, NO_RESULT)


FLAGS: Final = ("scope_refused", "partial_refused", "step_budget_exhausted")


@pytest.mark.parametrize("outcome,flag", [
    ("scope_denied", FLAGS[0]), ("partial_refused", FLAGS[1]), ("tool_error", FLAGS[2])])
@pytest.mark.parametrize("proof", [_proof("opA"), _proof(None)], ids=["by opA", "by nobody"])
def test_i1127_the_cause_is_kept(proof: ReplayProof, outcome: str, flag: str, tmp_path: Path,
                                 monkeypatch: pytest.MonkeyPatch) -> None:
    for n, (family, persist) in enumerate((f, p) for f in FROZEN for p in (True, False)):
        line, out, _ = _judge(pipeline, family, "none", persist, tmp_path / str(n), monkeypatch,
                              _gate(), proof, failed=outcome,
                              max_steps=1 if outcome == "tool_error" else None)
        assert {f: getattr(out, f) for f in FLAGS} == {f: f == flag for f in FLAGS}
        assert out.probed is False and out.confirmed is False
        if proof.steps[0].identity:
            assert NO_RESULT[1] in line and out.finding.status == "draft"
        else:
            assert bool(line) == persist and ("REJECTED" in line) == persist


def test_i1127_by_a_campaign(lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.dead = True
    ran, _ = lab.go("campaign")
    assert ran.code == 11 and _unanswered(ran) and lab.verdicts() == {"xss": NO_RESULT}
    ((status, _event, cause),) = lab.items()
    assert (status, cause) == ("needs_human", "EXHAUSTED_UNPROBED")


def test_i1127_by_mcp(lab: Bench) -> None:
    lab.drafted("idor")
    lab.site.dead = True
    ran, _ = lab.go("mcp")
    assert _unanswered(ran)
    assert json.loads(ran.out)["result"]["isError"] is False
    assert lab.verdicts() == {"idor": NO_RESULT}


# --- I1128 the proof names who the probe carried, csrf included -------------------------------


@pytest.mark.parametrize("family,configured,given", [
    (family, configured, given) for family in (*NINE, "jwt")
    for configured, given in ((None, "opA"), ("opA", None), ("opZ", "opA"), ("opA", "opA"))
    if family != "jwt" or (configured and given)])  # jwt requires both
def test_i1128_the_proof_names_the_label_the_probe_was_given(
        family: str, configured: str | None, given: str | None, lab: Bench) -> None:
    lab.site.public = given is None
    lab.config(family, ids={**HEALTHY, "opZ": A if family == "jwt" else B}, label=configured)
    ran, _ = lab.go("hunt", Model(lab.site, identity=given))
    assert ran.code == 0 and lab.findings() == ["draft"]
    (row,) = lab.rows("findings.jsonl")
    named = {step.get("identity") for step in row["evidence"]["replay"]["steps"]}
    assert named - ({None} if given else set()) == {given}
    if family != "jwt":
        assert set(shape._cookies(ran)) == {shape.COOKIE if given else None}
    if family == "csrf":
        assert row["repro_steps"][0].startswith(f"Authenticate as {given or 'the test user'} ")


def test_i1128_the_proof_of_idor_names_the_configured_pair(lab: Bench) -> None:
    """What the model writes is overwritten before the probe, and so in the proof (BH78)."""
    lab.config("idor", ids={**HEALTHY, "opZ": A})
    ran, _ = lab.go("hunt", Model(lab.site, identity_self="opZ", identity_other="opZ"))
    assert ran.code == 0
    (draft,) = cli._memory(TARGET).findings()
    assert set(pipeline.proven_labels(draft)) == {"opA", "opB"}


def test_i1128_a_real_csrf_proven_under_a_label_of_the_model(lab: Bench) -> None:
    lab.config("csrf", label=None)
    lab.go("hunt", Model(lab.site, identity="opA"))
    lab.go("validate")
    assert lab.verdicts() == {"csrf": NOT_CARRIED}


def test_i1128_a_false_csrf_nobody_proved_is_refuted(lab: Bench) -> None:
    lab.site.public = True
    lab.config("csrf")
    lab.go("hunt", Model(lab.site, identity=None))
    lab.site.fixed = True
    lab.config("csrf", label=None)
    lab.go("validate")
    assert lab.verdicts() == {"csrf": REJECTED}


# === I1129 (BH84) an error is no refutation ====================================================

NINE: Final = tuple(f for f in FAMILIES if f not in ("idor", "jwt"))  # these two require a label
CODES: Final = {500: "server_error", 520: "server_error", 503: "unavailable", 429: "rate_limited"}
# the first request of each family that carries its attack, and how many there are without a signal
ATTACK: Final = {**dict.fromkeys(FAMILIES, 1), "path_traversal": 2, "jwt": 2}


def _by_opa(sent: httpx.Request) -> bool:
    return (sent.headers.get("cookie") == shape.COOKIE
            or bh73._CLAIMS in sent.headers.get("authorization", ""))


def _attacks(family: str, n: int) -> bool:
    return n == 1 if family == "idor" else n >= ATTACK[family]


@pytest.mark.parametrize("label", ["opA", None])
@pytest.mark.parametrize("code", CODES)
def test_i1129_an_error_refutes_nothing(
        code: int, label: str | None, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_AVAIL_BREAKER", "0")  # with it: I1131
    families = FAMILIES if label else NINE
    lab.site.public = label is None
    lab.drafted(*families, label=label)
    drafts, before = lab.rows("findings.jsonl"), lab.ledger()
    lab.site.fault = lambda _n, _sent: code
    ran, _ = lab.go("validate")
    assert ran.code == 0 and ran.asked and lab.verdicts() == dict.fromkeys(
        families, _marked(CODES[code]))
    assert lab.ledger().startswith(before)
    marked = lab.rows("findings.jsonl")[len(drafts):]
    assert [m["evidence"] for m in marked] == [d["evidence"] for d in drafts]
    lab.site.fault = lambda _n, _sent: None  # the server is back
    lab.go("validate")
    assert lab.verdicts() == dict.fromkeys(families, CONFIRMED)


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("code", [401, 403])
def test_i1129_an_expired_session_refutes_nothing(code: int, fixed: bool, lab: Bench) -> None:
    lab.drafted(*FAMILIES)
    lab.site.fixed = fixed
    lab.site.fault = lambda _n, sent: code if _by_opa(sent) else None
    ran, _ = lab.go("validate")
    assert ran.code == 0
    assert lab.verdicts() == dict.fromkeys(FAMILIES, _marked("session_expired"))
    lab.site.fault = lambda _n, _sent: None  # a new session under the same label
    lab.go("validate")
    assert lab.verdicts() == dict.fromkeys(FAMILIES, REJECTED if fixed else CONFIRMED)


def test_i1129_the_session_of_the_victim_counts_too(lab: Bench) -> None:
    lab.drafted("idor")
    lab.site.fault = lambda _n, sent: 401 if sent.headers.get("cookie") == shape.OTHER else None
    ran, _ = lab.go("validate")
    assert [a.status for a in ran.asked] == [200, 200, 401, 401]
    assert lab.verdicts() == {"idor": _marked("session_expired")}


# the families whose flaw may show on a 401 or a 403, or under a control that gets one
EIGHT: Final = tuple(f for f in NINE if f != "csrf")  # csrf: its proof holds no code


def _payload(family: str, n: int, sent: httpx.Request) -> bool:
    """sqli probes several times in one hunt: told by what is sent, not by its rank."""
    return "'" in sent.url.params.get("q", "") if family == "sqli" else _attacks(family, n)


@pytest.mark.parametrize("code", [401, 403])
@pytest.mark.parametrize("family", EIGHT)
def test_i1129_the_code_of_the_attack_excuses_no_control(
        family: str, code: int, lab: Bench) -> None:
    """The flaw showed on a 403 page, the baseline was a 200: a 403 to the baseline is news."""
    lab.site.coded = lambda n, sent: code if _payload(family, n, sent) else None
    lab.drafted(family)
    lab.site.fault = lambda _n, sent: code if _by_opa(sent) else None
    lab.go("validate")
    assert lab.verdicts() == {family: _marked("session_expired")}


@pytest.mark.parametrize("at", [0, 1], ids=["reference", "baseline"])
@pytest.mark.parametrize("code", [401, 403])
def test_i1129_nor_does_another_control(code: int, at: int, lab: Bench) -> None:
    """path_traversal has two: the one that always got the code says nothing of the other."""
    lab.site.coded = lambda n, _sent: code if n == at else None
    lab.drafted("path_traversal")
    draft = lab.ledger()
    lab.site.fault = lambda _n, sent: code if _by_opa(sent) else None
    lab.go("validate")
    assert lab.verdicts() == {"path_traversal": _marked("session_expired")}
    (lab.folder / "findings.jsonl").write_bytes(draft)
    lab.site.fixed = True  # repaired, the session is healthy: that control still gets its code
    lab.site.fault = lambda _n, _sent: None
    lab.go("validate")
    assert lab.verdicts() == {"path_traversal": REJECTED}


@pytest.mark.parametrize("family", FAMILIES)
def test_i1129_one_error_among_normal_answers_is_enough(family: str, lab: Bench) -> None:
    """Whichever request it hits: it may be the one that would have shown the flaw."""
    lab.drafted(family)
    draft = lab.ledger()
    lab.site.fixed = True
    count = len(lab.go("validate")[0].asked)
    for at in range(count):
        (lab.folder / "findings.jsonl").write_bytes(draft)
        lab.site.fault = lambda n, _sent, at=at: 429 if n == at else None
        lab.go("validate")
        # the anonymous request of jwt: any answer but a 2xx is the one it waits for
        assert lab.verdicts() == {family: REJECTED if (family, at) == ("jwt", 1)
                                  else _marked("rate_limited")}, at


# === I1130 (BH84) a normal answer still refutes ================================================


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("code", [403, 404, 422])
def test_i1130_what_a_healthy_server_says_to_the_attack_refutes(
        code: int, family: str, lab: Bench) -> None:
    lab.drafted(family)
    lab.site.fixed = True
    lab.site.fault = lambda n, _sent: code if _attacks(family, n) else None
    ran, _ = lab.go("validate")
    assert code in [a.status for a in ran.asked] and lab.verdicts() == {family: REJECTED}


@pytest.mark.parametrize("family", FAMILIES)
def test_i1130_a_401_to_the_attack_alone(family: str, lab: Bench) -> None:
    """To what is FORGED it is the answer of a healthy server; to a mere parameter it is not: the
    session went in the course of the test."""
    lab.drafted(family)
    lab.site.fixed = True
    lab.site.fault = lambda n, _sent: 401 if _attacks(family, n) else None
    lab.go("validate")
    assert lab.verdicts() == {family: REJECTED if family in ("idor", "jwt", "csrf")
                              else _marked("session_expired")}


@pytest.mark.parametrize("code", [401, 403])
@pytest.mark.parametrize("family", EIGHT)
def test_i1130_what_the_control_always_got_refutes(family: str, code: int, lab: Bench) -> None:
    """A login form: 401 to any wrong pair, 200 to the attack. Repaired, it says 401 to all."""
    lab.site.coded = lambda n, sent: None if _payload(family, n, sent) else code
    lab.drafted(family)
    lab.site.fixed = True
    lab.site.fault = lambda _n, sent: code if _by_opa(sent) else None
    lab.go("validate")
    assert lab.verdicts() == {family: REJECTED}


@pytest.mark.parametrize("family", EIGHT)
def test_i1130_the_401_the_attack_always_got_refutes(family: str, lab: Bench) -> None:
    lab.site.coded = lambda n, sent: 401 if _payload(family, n, sent) else None
    lab.drafted(family)
    lab.site.fixed = True
    lab.go("validate")
    assert lab.verdicts() == {family: REJECTED}


@pytest.mark.parametrize("code", [404, 410, 302, 200])
def test_i1130_any_other_code_everywhere_refutes(code: int, lab: Bench) -> None:
    """The object is gone (404). LIMIT (hyp. 1481): a session that expires in a 302 or a 200."""
    lab.drafted(*FAMILIES)
    lab.site.fixed = True
    lab.site.fault = lambda _n, sent: code if _by_opa(sent) else None
    lab.go("validate")
    wanted = dict.fromkeys(FAMILIES, REJECTED)
    if code == 200:  # hyp. 1482, older than this card
        wanted["jwt"] = CONFIRMED
    assert lab.verdicts() == wanted


@pytest.mark.parametrize("code", [401, 403])
def test_i1130_without_an_identity_in_the_proof_it_refutes(code: int, lab: Bench) -> None:
    lab.site.public = True
    lab.drafted(*NINE, label=None)
    lab.site.fault = lambda _n, _sent: code
    lab.go("validate")
    assert lab.verdicts() == dict.fromkeys(NINE, REJECTED)


def _facts_of(tool: str, tmp_path: Path, answer: Callable[[str], int],
              **more: object) -> dict[str, Any]:
    """The facts of one call of a probe under opA; ``answer``: url -> code. No client, no pace."""
    def request(_method: str, url: str, *_a: Any, **_kw: Any) -> HttpResponse:
        return HttpResponse(answer(url), "", {}, b"x", url, None, 1)

    http: Any = types.SimpleNamespace(request=request)
    tools, _ = build_runtime_tools(http, bh73._bare(), **bh73.FLAGS)
    args = {"url": "https://h.test/p", "param": "q", "identity": "opA", **more}
    unused: Any = None
    return dict(tools[tool].run(args, unused, bh73._ctx(tmp_path)).facts)


def _seen(*steps: tuple[str | None, int | None], role: str = "test") -> Finding:
    """A draft whose proof got these codes under these labels: its baseline, then its ``role``."""
    proof = ReplayProof("k", tuple(
        ReplayStep(role if n else "baseline", "GET", "https://h.test/p", identity=who, status=code)
        for n, (who, code) in enumerate(steps)))
    return Finding("fd_1", "", "hy_1", "t", "HIGH", [], [], [],
                   Evidence("rq", "rs", "d", True, proof), None, "draft")


def test_i1130_a_code_the_proof_already_saw_is_no_expiry(tmp_path: Path) -> None:
    facts = _facts_of("nosqli_probe", tmp_path, lambda _r: 401)  # a login form
    for proof, reason in ((_seen(("opA", 401), ("opA", 200)), ""),  # repaired
                          (_seen(("opA", 200), ("opA", 401)), "session_expired"),
                          (_seen(("opA", 200)), "session_expired"),
                          (_seen(("opA", 403)), "session_expired"),
                          (_seen(("opA", None)), "session_expired"),
                          (_seen((None, 401), ("opA", 200)), "session_expired"),
                          (_seen((None, 200)), "")):
        assert pipeline._no_answer(proof, facts) == reason
    # an error is one whatever the proof saw: a SQL error is often a 500
    assert pipeline._no_answer(_seen(("opA", 500)), {"answers": [("test", 500)]}) == "server_error"


def test_i1130_a_form_posted_bare_has_no_token_either(tmp_path: Path) -> None:
    def said(method: str, code: int) -> str:
        return pipeline._no_answer(_seen(("opA", None)), _facts_of(
            "csrf_probe", tmp_path, lambda _r: code, method=method, fields={"pw": "n"},
            success="Changed"))
    assert said("POST", 403) == "" and said("POST", 401) == "session_expired"
    assert said("GET", 403) == said("GET", 401) == "session_expired"  # LIMIT, hyp. 1485


def test_i1130_the_setter_of_a_second_order_sqli_counts(tmp_path: Path) -> None:
    def said(setter: int, reader: int = 200, proven: int = 200) -> str:
        proof = _seen(("opA", 200), ("opA", proven), role="setter")
        return pipeline._no_answer(proof, _facts_of(
            "sqli_probe", tmp_path, lambda url: setter if url.endswith("/set") else reader,
            setter={"url": "https://h.test/set", "param": "q"}))
    assert (said(500), said(401), said(403), said(302)) == (
        "server_error", "session_expired", "session_expired", "")
    # the setter that always got this code is excused; the reader, a control, is not
    for code in (401, 403):
        assert said(code, proven=code) == ""
        assert said(code, code, proven=code) == said(200, code, proven=code) == "session_expired"


class SecondOrder:
    """A write that asks who you are, a page anyone may read, and a flaw between the two.
    ``written``: what is written -> the code of that write, which is done all the same."""

    def __init__(self, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
        self.lab, self.stored = lab, "1"
        self.written: Callable[[str], int] = lambda _value: 200
        monkeypatch.setattr(lab.site, "page", self.page)
        lab.config("sqli")
        doc = json.loads((lab.folder / "accounts.json").read_text("utf-8"))
        doc["sqli"]["points"][0]["setter"] = {"endpoint": "/save", "param": "q"}
        lab.file(json.dumps(doc))

    def page(self, sent: httpx.Request, _flawed: object) -> tuple[int, str, list[object]]:
        if sent.method == "GET":
            shown = "You have an error in your SQL syntax; MySQL" if (
                "'" in self.stored and not self.lab.site.fixed) else "<p>hello</p>"
            return 200, shown, []
        if (code := self.lab.site.fault(0, sent)) is not None:
            return code, "refused", []
        self.stored = dict(httpx.QueryParams(sent.content.decode()))["q"]
        return self.written(self.stored), "saved", []

    def go(self, command: str) -> list[int]:
        """The codes of the writes."""
        self.lab.site.asked.clear()
        model = Model(self.lab.site, setter={"url": self.lab.site.origin + "/save", "param": "q"})
        ran = self.lab.run(command, TARGET, "--enable-mutation", "--enable-second-order",
                           brain=model)
        assert ran.code == 0
        return [a.status for a in ran.asked if a.path == "/save"]


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("code", [401, 403])
def test_i1129_a_write_behind_a_login_and_a_public_page(
        code: int, fixed: bool, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    site = SecondOrder(lab, monkeypatch)
    assert set(site.go("hunt")) == {200} and lab.findings() == ["draft"]
    lab.site.fixed = fixed
    lab.site.fault = lambda _n, _sent: code
    assert set(site.go("validate")) == {code}
    assert lab.verdicts() == {"sqli": _marked("session_expired")}
    lab.site.fault = lambda _n, _sent: None
    site.go("validate")
    assert lab.verdicts() == {"sqli": REJECTED if fixed else CONFIRMED}


@pytest.mark.parametrize("code", [401, 403])
@pytest.mark.parametrize("case", ["healthy", "always", "filter", "attack", "harmless"])
def test_i1130_a_repaired_second_order_sqli(
        case: str, code: int, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    """The write got that code from the start (``always``); a filter refuses the attacks. LIMIT
    (hyp. 1490): the proof keeps the write of the ATTACK. When it alone got the code, it excuses a
    session that expires with it; when the harmless write alone did, nothing excuses it."""
    def refused(value: str) -> int:
        return code if ("'" in value) != (case == "harmless") else 200

    site = SecondOrder(lab, monkeypatch)
    if case in ("attack", "harmless"):
        site.written = refused
    if case == "always":
        site.written = lambda _value: code
    site.go("hunt")
    assert lab.findings() == ["draft"]
    lab.site.fixed = case != "attack"
    if case == "filter":
        site.written = refused
    if case == "attack":
        lab.site.fault = lambda _n, _sent: code
    assert (code in site.go("validate")) is (case != "healthy")
    kept = case == "harmless" or (case, code) == ("filter", 401)  # §BH84.3, 2
    assert lab.verdicts() == {"sqli": _marked("session_expired") if kept else REJECTED}


# === I1131 (BH84) the quarantine, and the other ways to validate ================================


@pytest.mark.parametrize("code", [429, 503])
@pytest.mark.parametrize("label", ["opA", None])
def test_i1131_a_quarantine_refutes_nothing(label: str | None, code: int, lab: Bench) -> None:
    """Eight answers, then nothing is sent for the drafts that follow."""
    families = [f for f in NINE if f != "xss"]
    lab.site.public = label is None
    lab.drafted(*families, label=label)
    lab.site.fault = lambda n, _sent: code if n < 8 else None
    ran, _ = lab.go("validate")
    assert (ran.code, len(ran.asked)) == (0, 8)
    assert lab.verdicts() == dict.fromkeys(families, _marked("unavailable"))
    lab.site.fault = lambda _n, _sent: None
    lab.go("validate")
    assert lab.verdicts() == dict.fromkeys(families, CONFIRMED)


def test_i1131_what_a_quarantine_is() -> None:
    """Our own limit or scope says nothing of the server; a result, once there, is what counts."""
    def step(error: str | None) -> StepResult:
        return StepResult(1, ToolCall("xss_probe", {}), None, error, False)
    cut = step("ORIGIN_QUARANTINED")
    other = [step("RATE_LIMITED"), step("OUT_OF_SCOPE"), step(None)]
    assert pipeline._quarantined([*other, cut], None) == "unavailable"
    assert pipeline._quarantined([cut, *other], None) == "unavailable"
    assert pipeline._quarantined(other, None) == pipeline._quarantined([], None) == ""
    assert pipeline._quarantined([cut], {"captured": True}) == ""


@pytest.mark.parametrize("command", ["mcp", "campaign"])
@pytest.mark.parametrize("code", [500, 429, 503, 401])
def test_i1131_by_mcp_and_campaign(code: int, command: str, lab: Bench) -> None:
    lab.drafted("idor")
    lab.site.fault = lambda _n, sent: code if code != 401 or _by_opa(sent) else None
    ran, _ = lab.go(command)
    reason = {**CODES, 401: "session_expired"}[code]
    assert lab.verdicts() == {"idor": _marked(reason)}
    if command == "mcp":
        said = json.loads(ran.out)["result"]["content"][0]["text"]
        assert f"INCONCLUSIVE:{reason} (status=draft)" in said
    else:
        assert ran.code == 11
        assert lab.items() == [("needs_human", "VALIDATE_UNPROBED", "EXHAUSTED_UNPROBED")]


@pytest.mark.parametrize("code", [500, 429, 503, 401, 200])
def test_i1131_by_the_automatic_validate(code: int, lab: Bench) -> None:
    lab.site.public = True
    lab.drafted("xss", label=None)
    lab.leads()
    lab.file(None)
    lab.site.fault = lambda _n, _sent: code
    ran, model = lab.go("validate")
    assert ran.asked and model.calls == 0
    assert lab.verdicts() == {"xss": _marked(CODES[code]) if code in CODES else REJECTED}


# === I1132 (BH84) order, confirmation, no secret ================================================


@pytest.mark.parametrize("codes,reason", [
    ((500, 503, 429, 401), "session_expired"), ((500, 503, 429), "rate_limited"),
    ((500, 503), "unavailable"), ((200, 500), "server_error"), ((200, 404, 302), ""),
    ((599,), "server_error"), ((499,), ""), ((600,), ""), ((408, 425), "")])
def test_i1132_the_order_of_the_reasons(codes: tuple[int, ...], reason: str) -> None:
    for some in (codes, codes[::-1]):
        facts = {"answers": [("baseline", code) for code in some]}
        assert pipeline._no_answer(_seen(("opA", 200)), facts) == reason


def test_i1132_another_reason_comes_first(lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.fault = lambda _n, _sent: 500
    lab.config("xss", label=None)
    lab.go("validate")
    assert lab.verdicts() == {"xss": _marked("identity_not_carried")}
    lab.config("xss", ids=_with({}))
    lab.go("validate")
    assert lab.verdicts() == {"xss": _marked("identity_no_session")}


@pytest.mark.parametrize("code", [500, 429, 401])
def test_i1132_what_is_seen_is_confirmed(code: int, lab: Bench) -> None:
    lab.drafted("xss")
    lab.site.fault = lambda n, _sent: code if n == 0 else None
    lab.go("validate")
    assert lab.verdicts() == {"xss": CONFIRMED}


@pytest.mark.parametrize("code", [500, 429, 401])
@pytest.mark.parametrize("command", ["validate", "mcp", "campaign"])
def test_i1132_nothing_secret_is_said_nor_written(command: str, code: int, lab: Bench) -> None:
    origins = {one: [lab.site.origin] for one in (LABEL, "opB")}
    lab.config("idor", ids={LABEL: A, "opB": B}, label=LABEL, declared=origins)
    assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft"]
    lab.site.fault = lambda _n, sent: code if code != 401 or _by_opa(sent) else None
    ran, _ = lab.go(command)
    marks = {row["validator"]["verdict"] for row in lab.rows("findings.jsonl") if row["validator"]}
    assert marks == {f"INCONCLUSIVE:{ {**CODES, 401: 'session_expired'}[code]}"}
    assert _spilt(lab, ran) == []


# === I1133 (BH84) each probe reports what it was answered ======================================


@pytest.mark.parametrize("fixed", [False, True], ids=["there", "gone"])
@pytest.mark.parametrize("family", FAMILIES)
def test_i1133_one_answer_for_each_request(
        family: str, fixed: bool, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    """In order, each with its own code. Left out: the anonymous request of jwt, the restore of
    csrf. idor says it in the keys it already had."""
    told: list[dict[str, Any]] = []
    settle = pipeline._settle

    def spy(*args: Any, **kw: Any) -> Any:
        told.append(args[4])
        return settle(*args, **kw)

    monkeypatch.setattr(pipeline, "_settle", spy)
    lab.drafted(family)
    lab.site.fixed = fixed
    lab.site.fault = lambda n, _sent: None if not fixed else 210 + n
    ran, _ = lab.go("validate")
    (facts,), sent = told, [a.status for a in ran.asked]
    if family == "idor":
        roles = ("self_own", "self_other", "other_own", "anon_other")
        assert "answers" not in facts
        assert [facts[f"status_{role}"] for role in roles] == sent
        return
    if family == "jwt":
        del sent[1]
    if family == "csrf" and not fixed:
        assert facts["restore_attempted"] and sent.pop() == 200
    assert [code for _, code in facts["answers"]] == sent
    roles = [role for role, _ in facts["answers"]]
    control = {"path_traversal": ["reference", "baseline"], "jwt": ["valid"]}.get(
        family, ["baseline"])
    attack = "forged" if family in ("jwt", "csrf") else "test"
    assert roles == control + [attack] * (len(sent) - len(control))
    assert set(control) <= pipeline._SIGNED_IN and attack not in pipeline._SIGNED_IN


rig = evidence.rig  # the fixture


@pytest.mark.parametrize("case", evidence.CASES, ids=evidence.CASE_IDS)
def test_i1133_a_control_has_one_name(case: evidence.Case, rig: evidence.Rig) -> None:
    """In the answers and in the proof, once in each: else its usual 401 would never be known."""
    ran = evidence.run_probe(rig, case)
    _same_controls(ran.facts, ran.replay)


@pytest.mark.parametrize("reader", ["/reader-err", "/reader"])
def test_i1133_a_control_has_one_name_second_order(reader: str, rig: evidence.Rig) -> None:
    ran = SqliProbe(rig.http, rig.sessions).run(
        {"url": evidence.BASE + reader, "param": "unused", "identity": "alice",
         "setter": {"url": evidence.BASE + "/store", "param": "q"}}, rig.guard, rig.ctx)
    _same_controls(ran.facts, ran.replay)
    # by an error or by a boolean, the first write alone is harmless
    assert ran.facts["signal_type"] == ("error" if reader == "/reader-err" else "boolean")
    roles = [role for role, _ in ran.facts["answers"]]
    assert roles == ["setter", "baseline"] + ["test"] * (len(roles) - 2) and len(roles) > 2


def _same_controls(facts: dict[str, Any], proof: ReplayProof | None) -> None:
    said = [role for role, _ in facts.get("answers", ())] or [
        key.removeprefix("status_") for key in facts if key.startswith("status_")]
    assert proof is not None
    control, proven = (sorted(r for r in roles if r in pipeline._SIGNED_IN)
                       for roles in (said, [s.role for s in proof.steps]))
    assert control == proven and control and len(set(control)) == len(control)


_BODY: Final = {"method": "POST", "json_body": True}
_JSON: Final = {"method": "POST", "body": '{"q": "a", "r": "b"}'}


@pytest.mark.parametrize("tool,more", [
    *((f"{one}_probe", {**how, "known_file": "/robots.txt"})
      for one in ("cmdi", "xss", "ssti", "open_redirect", "path_traversal", "sqli")
      for how in ({"method": "POST"}, _BODY)),
    ("sqli_probe", {"enable_timing": True}), ("sqli_probe", {**_BODY, "enable_timing": True}),
    ("sqli_probe", {"setter": {"url": "https://h.test/set", "param": "q"}}),
    ("nosqli_probe", _JSON), ("nosqli_probe", {**_JSON, "group_params": ["q", "r"]}),
    ("csrf_probe", {"method": "POST", "fields": {"pw": "n"}, "success": "Changed"})])
def test_i1133_whatever_the_way_it_is_sent(
        tool: str, more: dict[str, object], tmp_path: Path) -> None:
    """The branches the site of these tests does not reach: a body, a delay, a setter, a group."""
    sent: list[int] = []

    def answer(_url: str) -> int:
        sent.append(210 + len(sent))
        return sent[-1]

    facts = _facts_of(tool, tmp_path, answer, **more)
    assert [code for _, code in facts["answers"]] == sent and len(sent) > 2
    assert facts.get("timing_attempted", False) is bool(more.get("enable_timing"))
    assert facts.get("second_order", False) is ("setter" in more)
    assert facts.get("group", False) is ("group_params" in more)
    assert {role for role, _ in facts["answers"]} <= pipeline._SIGNED_IN | {"test", "forged"}


# === I1111 one point, and the perimeter =======================================================


def test_i1111_there_is_one_decision_point() -> None:
    naming: set[str] = set()
    callers: dict[str, set[str]] = {}
    for where, node in shape._functions():
        if any(isinstance(n, ast.Constant) and n.value == "retracted" for n in ast.walk(node)):
            naming.add(where)
        for name in shape._called(node):
            callers.setdefault(name, set()).add(where)
    assert naming == {
        "orchestrator/pipeline.py:_settle",  # the only one that writes it
        # these read the status of a finding: a NEW name here is to be looked at
        "campaign/engine.py:reconcile",
        "campaign/transitions.py:transition",
        "memory/views.py:group_findings",
        "training/export.py:label_episode",
        "training/export.py:ledger_status",
        "training/export.py:status"}
    whole = (_SRC / "orchestrator" / "pipeline.py").read_text("utf-8")
    assert whole.count('"retracted"') == 1
    families = {f"orchestrator/pipeline.py:decide_validate_{f}" for f in FAMILIES}
    ones = {f"orchestrator/pipeline.py:validate_{f}_one" for f in FAMILIES}
    direct = {f"orchestrator/pipeline.py:validate_{f}_one" for f in ("idor", "jwt", "csrf")}
    settling = {w for w in callers["_settle"] if w.startswith("orchestrator/")}
    assert settling == direct | {f for f in families if f.split("validate_")[1] not in (
        "idor", "jwt", "csrf")} and len(settling) == 11
    assert callers["_untestable"] == ones | {"orchestrator/pipeline.py:_carried"}
    assert callers["proven_labels"] == {
        "orchestrator/pipeline.py:_settle", "orchestrator/pipeline.py:_unproven",
        "orchestrator/pipeline.py:_no_answer"}
    assert callers["_no_answer"] == {  # BH84: all paths; BH94: the hunt asks it too
        "orchestrator/pipeline.py:_settle", "orchestrator/pipeline.py:_spared"}
    assert callers["_quarantined"] == ones
    assert callers["_unproven"] == ones  # BH83, M12: none of the eleven is left out
    assert callers["_carried"] == ones - {"orchestrator/pipeline.py:validate_idor_one"}
    assert callers["_given"] == {f"orchestrator/pipeline.py:{f}" for f in (
        "_carried", "hunt_csrf_one", "_spared")}  # BH94: who proved it
    assert callers["unusable"] == {"orchestrator/pipeline.py:_untestable"}
    # who has NO identity loaded, and when
    assert callers["run_autovalidate"] == {"cli.py:_run_pure_autovalidate"}
    assert callers["_run_pure_autovalidate"] == {"cli.py:cmd_validate"}


def test_i1111_the_automatic_validate_runs_only_without_a_file() -> None:
    command = next(n for w, n in shape._functions() if w == "cli.py:cmd_validate")
    around = [n for n in ast.walk(command) if isinstance(n, ast.If)
              and any("_run_pure_autovalidate" in shape._called(s) for s in n.body)]
    assert [ast.unparse(n.test) for n in around] == [
        "accounts is None and load_leads(args.target)"]


def test_i1111_the_reasons_are_the_closed_list() -> None:
    said = {n.value for where, node in shape._functions() for n in ast.walk(node)
            if where in ("tools/identity_carrier.py:parse_identities",
                         "tools/identity_carrier.py:unusable",
                         "orchestrator/pipeline.py:_settle",
                         "orchestrator/pipeline.py:_unproven")
            and isinstance(n, ast.Constant) and isinstance(n.value, str)
            and (n.value.startswith("identity_") or n.value == "no_result")}
    assert said == REASONS | {"identity_not_carried", "no_result"}
    gives = {where: {r.value for n in ast.walk(node) if isinstance(n, ast.Return) and n.value
                     for r in ast.walk(n.value) if isinstance(r, ast.Constant) and r.value
                     and isinstance(r.value, str)}
             for where, node in shape._functions()
             if where.endswith((":_no_answer", ":_quarantined"))}
    assert gives == {
        "orchestrator/pipeline.py:_no_answer": ANSWERS,
        "orchestrator/pipeline.py:_quarantined": {"unavailable"}}
    assert NOT_SENT == pipeline._NOT_SENT


_CLOSE_SET: Final = {
    "src/bughunter/tools/base.py",
    "src/bughunter/tools/identity_carrier.py",
    "src/bughunter/orchestrator/pipeline.py",
    "src/bughunter/cli.py",
    "src/bughunter/mcp/runtime.py",
    "tests/test_validate_untestable.py",
    "tests/test_model_hunt_identity.py",
    "tests/test_escalation_availability.py",
    "tests/test_hunter_toolbelt.py",
}
_FROZEN_ZONE: Final = tuple(f"src/bughunter/{name}" for name in (
    "tools/http.py", "tools/proof.py", "tools/emit_finding.py", "tools/replay.py",
    "tools/safety.py", "memory/ledger.py", "memory/replay.py", "orchestrator/autohunt.py",
    "campaign", "tools/vuln"))


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=_REPO, capture_output=True, check=False)
    except OSError:
        return None


def _lines(out: subprocess.CompletedProcess[bytes] | None) -> list[str]:
    assert out is not None and out.returncode == 0
    return [line for line in out.stdout.decode("utf-8").splitlines() if line.strip()]


def test_i1111_changed_files_are_exactly_the_close_set() -> None:
    probe = _git("cat-file", "-e", f"{_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable")
    added = _lines(_git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--",
                        "tests/test_validate_untestable.py"))
    rev = added[-1:]
    changed = set(_lines(_git("diff", "--name-only", "--no-renames", _BASE, *rev)))
    if not rev:  # working tree: git diff omits untracked new files
        changed |= set(_lines(_git("ls-files", "--others", "--exclude-standard", "--",
                                   "src", "tests")))
    assert changed - {"PLAN.md"} == _CLOSE_SET
    for path in _FROZEN_ZONE:
        assert (_REPO / path).exists(), path
        assert _lines(_git("diff", "--name-only", _BASE, *rev, "--", path)) == [], path
