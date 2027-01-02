"""BH94 (PLAN §BH94): at ``hunt``, a flaw PROVEN by one call outlives the error of a later one.

A hunt was decided on the facts of its last call, where a 429, a 500, a 503 or an expired session
read as a refusal: the hypothesis was rejected, the draft never written, and the endpoint marked
tested, so that no later hunt took it up. The proof is now kept, in a draft marked
``INCONCLUSIVE:<reason>``, and (BH97, hyp. 1562) the endpoint is marked tested: a kept proof is a
real probe result, so a later hunt does not re-open it and no campaign omits the confirmed flaw.
The judge of what an error is is the
one of ``validate`` (BH84): I1187 holds the two side by side. The other half matters as much: what
no proof precedes, and what a real answer refutes, is as it was at 3cf40e8 (I1185, I1186).

The commands are the real ones, against the loopback server of BH77 and its eleven flaws.

Mutants killed (PLAN §BH94.5, BH97): M184 no such rule; M185 the spared confirmation leaves the
endpoint untested (the old ``if held is None`` guard kept), so a later hunt re-drafts
it (hyp. 1562); M186 the draft
not marked; M187 marked as it is written, so each later hunt adds a twin; M188 a refutation taken
for an error; M189 the last call alone read; M190 ``captured``, M191 ``unproven`` ignored; M192 the
``url``, the ``param`` or the ``method`` of the proof not compared; M193 idor: ``_certain``, or the
URL of the error, ignored; M194 the reason of the first error; M195 ``evidence_ref`` of the proof;
M196 ``independent``; M197 no label for csrf, whose expired session is then not seen; M198 the
endpoint marked tested when no probe ran (the ``facts is None`` branch), so a transient no-facts
error (scope/rate-limit/hang-up) suppresses re-testing forever (BH97, hyp. 1488/1563).
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import httpx
import pytest

import test_cli_idor as idor_cli
import test_idor_attribution as bh78
import test_model_hunt_identity as bh73
import test_validate_untestable as bh77
from bughunter import cli
from bughunter.llm import CompletionRequest, CompletionResult, ToolCall
from bughunter.memory import Endpoint, Finding, ValidatorVerdict
from bughunter.orchestrator import pipeline
from bughunter.orchestrator.react import StepResult
from bughunter.tools.base import ToolResult
from test_validate_untestable import CONFIRMED, FAMILIES, REJECTED, Bench, Flaws, _marked
from test_validate_untestable import lab as lab

_BASE: Final = "3cf40e8"
TEN: Final = tuple(f for f in FAMILIES if f != "idor")
# the server during ONE call of the probe: "C" has the flaw, "D" is repaired, "H" hangs up, a code
# is its answer to all, "S401" its answer to whoever shows the session of opA. Or (repaired?, rank,
# code): that code to the request of that rank in the call, and to no other. "." ends the subtask.
Mood = str | int | tuple[bool, int, int]
Turn = Mood | tuple[Mood, dict[str, object]]  # and the arguments the model changes


class Calls(bh77.Model):
    """One call of the probe by turn, then it ends. It counts its OWN calls: the context of sqli is
    trimmed, the observations are not all in it. ``raw``: the evidence on disk before each."""

    def __init__(self, lab: Bench, *turns: Turn) -> None:
        super().__init__(lab.site)
        self.lab, self.turns, self.raw = lab, turns, list[set[Path]]()

    def _set_up(self, mood: Mood) -> None:
        site, start = self.site, len(self.site.asked)
        site.fixed = mood == "D" or (isinstance(mood, tuple) and mood[0])
        site.dead = mood == "H"

        def answer(n: int, sent: httpx.Request) -> int | None:
            if isinstance(mood, tuple):
                return mood[2] if n - start == mood[1] else None
            if isinstance(mood, str) and mood.startswith("S"):
                return int(mood[1:]) if bh77._by_opa(sent) else None
            return mood if isinstance(mood, int) else None

        site.fault = site.coded = answer  # the second for a ``page`` that does not ask the first

    def complete(self, req: CompletionRequest) -> CompletionResult:
        turn = self.turns[self.calls] if self.calls < len(self.turns) else "."
        self.calls += 1
        self.raw.append({p for p in (self.lab.folder / "raw").rglob("*") if p.is_file()})
        mood, changed = turn if isinstance(turn, tuple) and len(turn) == 2 else (turn, {})
        action: dict[str, object] = {"tool": "final", "args": {}}
        if mood != ".":
            self._set_up(mood)
            said = [m.content for m in req.messages if m.role == "user"]
            told = next(t for t in said if "STATE SLICE:" in t or "CLAIM:" in t)
            task = (idor_cli._balanced(told, "STATE SLICE:")
                    or idor_cli._balanced(told, "CLAIM:") or {})
            tool = f"{task['family']}_probe"
            args = bh73._aim(tool, self.site.origin)
            args.update({k: task[k] for k in args if k.startswith("identity")})
            action = {"tool": tool, "args": {**args, **changed}}
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}), prompt_tokens=5,
            completion_tokens=5, finish_reason="stop", tool_calls=None)


@pytest.fixture
def bench(lab: Bench, monkeypatch: pytest.MonkeyPatch) -> Bench:
    monkeypatch.setenv("BUGHUNTER_AVAIL_BREAKER", "0")  # it cuts the call: no facts, no error
    handler: Any = lab.site.server.RequestHandlerClass
    handler.disable_nagle_algorithm = True  # or each answer waits 40 ms for an ACK
    return lab


def _hunt(lab: Bench, *turns: Turn, command: str = "hunt") -> tuple[Any, Calls]:
    model = Calls(lab, *turns)
    ran, _ = lab.go(command, model)
    assert ran.code == 0, ran
    return ran, model


def _after(lab: Bench) -> tuple[list[str], list[tuple[str, str | None]], list[str]]:
    """What the ledgers hold: the state of each hypothesis, each finding, the families tested."""
    last = {f["id"]: f for f in _rows(lab, "findings.jsonl")}.values()
    return ([h["state"] for h in _rows(lab, "hypotheses.jsonl")],
            [(f["status"], (f["validator"] or {}).get("verdict")) for f in last], lab.tested())


def _rows(lab: Bench, name: str) -> list[dict[str, Any]]:
    return lab.rows(name) if (lab.folder / name).exists() else []


def _told(ran: Any, family: str) -> list[str]:
    return [line for line in ran.err if line.startswith(f"{family}:")]


def _line(family: str, reason: str) -> str:
    return (f"{family}: INCONCLUSIVE:{reason} : faille prouvée, puis une erreur qui ne la réfute "
            "pas ; draft gardé, endpoint marqué testé")


# === I1183 kept ===============================================================================

ERRORS: Final[dict[Mood, str]] = {**bh77.CODES, "S401": "session_expired",
                                  "S403": "session_expired"}


@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("family", FAMILIES)
def test_i1183_a_proven_flaw_outlives_an_error(family: str, error: Mood, bench: Bench) -> None:
    bench.config(family)
    ran, model = _hunt(bench, "C", error)
    assert _after(bench) == (["confirmed"], [_marked(ERRORS[error])], [family])
    assert _told(ran, family) == [_line(family, ERRORS[error])]
    first, last = bench.rows("findings.jsonl")
    assert first["validator"] is None and last["id"] == first["id"]
    assert last["evidence"] == first["evidence"]  # the proof, and it was seen before the error
    shown, marked = Path(last["evidence"]["response_ref"]), last["validator"]
    assert shown in model.raw[1] and shown not in model.raw[0]
    assert Path(marked["evidence_ref"]) in model.raw[2] - model.raw[1]
    assert marked == {"verdict": f"INCONCLUSIVE:{ERRORS[error]}", "independent": False,
                      "model_id": bench.rows("hypotheses.jsonl")[0]["model_id"],
                      "evidence_ref": marked["evidence_ref"]}


@pytest.mark.parametrize("turns,reason", [
    (["C", 500, 429], "rate_limited"), (["C", 429, 500], "server_error"),  # M194
    (["D", "C", 500], "server_error"), ([500, "C", "S401"], "session_expired"),
    (["C", "H", 503], "unavailable"), (["C", 503, "H"], "unavailable"),
    (["C", "C", 500], "server_error")], ids=str)
def test_i1183_the_last_proof_and_the_last_error(
        turns: list[Turn], reason: str, bench: Bench) -> None:
    bench.config("idor", "sqli")
    for family in ("idor", "sqli"):
        bench.forget()
        bench.config(family)
        ran, model = _hunt(bench, *turns)
        assert _after(bench) == (["confirmed"], [_marked(reason)], [family])
        assert _told(ran, family) == [_line(family, reason)]
        last = bench.rows("findings.jsonl")[-1]
        proof = max(n for n, mood in enumerate(turns) if mood == "C")
        assert Path(last["evidence"]["response_ref"]) in model.raw[proof + 1] - model.raw[proof]


# === I1184 the kept proof marks the endpoint tested (BH97, hyp. 1562) =========================


@pytest.mark.parametrize("family", FAMILIES)
def test_i1184_the_next_hunt_concludes(family: str, bench: Bench) -> None:
    """BH97: a proof kept despite a trailing error marks the endpoint tested, so a later hunt does
    not re-open it — the INCONCLUSIVE draft is not re-drafted and no twin appears (M185, M187)."""
    bench.config(family)
    _hunt(bench, "C", 500)  # a proof, then an error: the draft is kept INCONCLUSIVE...
    (one,) = {f["id"] for f in bench.rows("findings.jsonl")}
    assert _after(bench) == (["confirmed"], [_marked("server_error")], [family])
    kept = bench.ledger()
    _hunt(bench, "C")  # ...and the endpoint is tested: a later hunt, healthy server, skips it
    assert {f["id"] for f in bench.rows("findings.jsonl")} == {one}  # no twin (M187)
    assert bench.ledger() == kept  # nothing re-drafted nor overwritten (M185)
    assert _after(bench) == (["confirmed"], [_marked("server_error")], [family])


@pytest.mark.parametrize("family", FAMILIES)
def test_i1184_validate_takes_the_marked_draft(family: str, bench: Bench) -> None:
    bench.config(family)
    _hunt(bench, "C", 503)
    held = bench.ledger()
    for mood, wanted in (("C", CONFIRMED), ("D", REJECTED), (500, _marked("server_error"))):
        (bench.folder / "findings.jsonl").write_bytes(held)
        _hunt(bench, mood, command="validate")
        assert bench.verdicts() == {family: wanted}


@pytest.mark.parametrize("family", [f for f in FAMILIES if f != "csrf"])
def test_i1184_a_new_campaign_goes_through(family: str, bench: Bench) -> None:
    """Not csrf: it changes a state, and a campaign without a human gate refuses to."""
    bench.config(family)
    _hunt(bench, "C", 500, ".", "C", command="campaign")
    assert bench.verdicts() == {family: CONFIRMED}


# === I1189 a hunt that never probes leaves the endpoint open (BH97 mutant M198) ===============


@pytest.mark.parametrize("family", FAMILIES)
def test_i1189_no_facts_leaves_the_endpoint_open(family: str, bench: Bench) -> None:
    """M198: the model finishes without a probe, so the hunt has no facts (``_deciding_facts``
    yields None). The endpoint is NOT marked tested — nothing is confirmed, drafted or frozen —
    and a later proof-then-error hunt on the SAME endpoint still drafts, is kept INCONCLUSIVE, and
    only THEN marks it tested: the no-proof error case stays genuinely re-openable (BH97)."""
    bench.config(family)
    _hunt(bench, ".")  # straight to final: no probe is ever called -> facts is None
    assert _after(bench) == ([], [], [])  # no hypothesis, no finding, endpoint still untested
    _hunt(bench, "C", 500)  # the same endpoint is still open: a kept proof now marks it tested
    assert _after(bench) == (["confirmed"], [_marked("server_error")], [family])


# === I1185 nothing is kept without a proof, nor after a refutation ============================

REFUTED: Final = (["rejected"], [], True)
DRAFTED: Final = (["confirmed"], [("draft", None)], True)
# as at 3cf40e8: the hypotheses, the findings, is the endpoint tested?
AS_BEFORE: Final[dict[str, tuple[list[Turn], tuple[list[str], list[Any], bool]]]] = {
    "429": ([429], REFUTED), "500": ([500], REFUTED), "503": ([503], REFUTED),  # hyp. 1488
    "S401": (["S401"], REFUTED), "D": (["D"], REFUTED), "D500": (["D", 500], REFUTED),
    "CD": (["C", "D"], REFUTED), "CD500": (["C", "D", 500], REFUTED),  # M189
    "C500D": (["C", 500, "D"], REFUTED),  # M188
    "C": (["C"], DRAFTED), "CH": (["C", "H"], DRAFTED), "500C": ([500, "C"], DRAFTED),
    "C500C": (["C", 500, "C"], DRAFTED)}


@pytest.mark.parametrize("case", AS_BEFORE)
@pytest.mark.parametrize("family", FAMILIES)
def test_i1185_everything_else_is_as_before(family: str, case: str, bench: Bench) -> None:
    turns, (states, found, tested) = AS_BEFORE[case]
    bench.config(family)
    ran, _ = _hunt(bench, *turns)
    assert _after(bench) == (states, found, [family] if tested else [])
    assert _told(ran, family) == []


# === I1186 the proof is the one of the target =================================================


def _any_way_in(site: Flaws) -> None:
    """The same flaws by ``POST`` as by ``GET``, and for the parameter ``z`` as for ``q``."""
    page = site.page

    def either(sent: httpx.Request, flawed: bh73.Shop) -> tuple[int, str, list[tuple[str, str]]]:
        url = str(sent.url)
        if sent.content:
            url += ("&" if "?" in url else "?") + sent.content.decode()
        url = re.sub(r"(?<=[?&])z(?==|\[|%5B)", "q", url)
        return page(httpx.Request("GET", url, headers=sent.headers), flawed)

    site.page = either  # type: ignore[method-assign]


@pytest.mark.parametrize("family,name", [
    (family, name) for family in TEN for name in ("url", "param", "method")
    if name != "param" or family not in ("cors", "jwt", "csrf")])
def test_i1186_a_proof_of_something_else_is_not_kept(
        family: str, name: str, bench: Bench) -> None:
    """M192. It is a proof: alone it gives its draft, as before. The error is on the target."""
    _any_way_in(bench.site)
    bench.config(family)
    other = {"url": bench.site.origin + bh73.PROBES[f"{family}_probe"][0] + "?x=1",
             "param": "z", "method": "POST"}[name]
    _hunt(bench, ("C", {name: other}))
    assert _after(bench) == (["confirmed"], [("draft", None)], [family])
    bench.forget()
    ran, _ = _hunt(bench, ("C", {name: other}), 500)
    assert _after(bench) == (["rejected"], [], [family]) and _told(ran, family) == []
    bench.forget()
    _hunt(bench, "C", (500, {name: other}))  # it is the proof that must be the one of the target
    assert _after(bench) == (["confirmed"], [_marked("server_error")], [family])


@pytest.mark.parametrize("family", TEN)
def test_i1186_a_method_in_lower_case_is_the_same_request(family: str, bench: Bench) -> None:
    bench.config(family)
    _hunt(bench, ("C", {"method": "get"}), 500)
    assert _after(bench) == (["confirmed"], [_marked("server_error")], [family])


_ORDERS: Final = "/users/5/orders/{id}"
_KEPT: Final = (["confirmed"], [_marked("server_error")], True)  # BH97: the kept proof marks tested
_ASIDE: Final[tuple[list[str], list[Any], bool]] = ([], [], False)  # object_mismatch decides
# key of id_map, url of the record when it is another, the calls, what is left. A URL that does not
# begin with ``/`` is asked as it is written.
AIMED: Final[dict[str, tuple[str, str | None, list[tuple[Mood, str]], Any]]] = {
    "a hole, error at the right one": (  # M193
        bh78._TWO_NAMES, None, [("C", bh78._WRONG), (500, _ORDERS)], REFUTED),
    "a hole, two errors": (
        bh78._TWO_NAMES, None, [("C", bh78._WRONG), (500, _ORDERS), (500, bh78._WRONG)], REFUTED),
    "a hole, same url": (
        bh78._TWO_NAMES, None, [("C", bh78._WRONG), (500, bh78._WRONG)], _KEPT),  # hyp. 1565
    "a hole, read again": (
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), ("C", bh78._AGAIN), (500, bh78._WRONG)], _ASIDE),  # M208
    "a hole, read again between two errors": (
        bh78._TWO_NAMES, None, [("C", bh78._WRONG), (500, bh78._WRONG), ("C", bh78._AGAIN),
                                ("C", "/lib/{id}"), (500, bh78._WRONG)], _ASIDE),
    "a hole, read again, error at the right one": (  # LIMIT: as without it (hyp. 1488)
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), ("C", bh78._AGAIN), (500, _ORDERS)], REFUTED),
    "a hole, read again, refuted": (
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), ("C", bh78._AGAIN), ("D", _ORDERS)], REFUTED),
    "a hole, read again last": (
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), (500, bh78._WRONG), ("C", bh78._AGAIN)], _ASIDE),
    "a hole, another page": (
        bh78._TWO_NAMES, None, [("C", bh78._WRONG), ("C", "/lib/{id}"), (500, bh78._WRONG)], _KEPT),
    "the lead, set aside, error": (
        bh78._O, None, [("C", bh78._O), ("C", "/lib/{id}"), (500, bh78._O)], _KEPT),
    "the lead, error, set aside": (
        bh78._O, None, [("C", bh78._O), (500, bh78._O), ("C", "/lib/{id}")], _KEPT),
    "the very lead, read again": (  # M193
        bh78._VIEWS, None,
        [("C", bh78._VIEWS), ("C", bh78._MOVED), (500, bh78._VIEWS)], _KEPT),
    "the very key, read again": (
        "/shops/1/items/{id}", "/shops/1/items/7",
        [("C", "/shops/1/items/{id}"), ("C", "/shops/{id}/items/7"),
         (500, "/shops/1/items/{id}")], _KEPT),
    # BH96 (PLAN §BH96.2), M199: read again by a relative URL, or on another host
    "a hole, read again relative": (
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), ("C", bh78._AGAIN[1:]), (500, bh78._WRONG)], _ASIDE),  # M208
    "a hole, read again relative last": (
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), (500, bh78._WRONG), ("C", bh78._AGAIN[1:])], _ASIDE),
    "a hole, read again on localhost": (
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), (500, bh78._WRONG), ("C", "http://localhost" + _ORDERS)], _ASIDE),
    "a hole, same url relative": (  # M203
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), (500, bh78._WRONG), ("C", bh78._WRONG[1:])], _KEPT),
    "a hole, another page on localhost": (  # M206
        bh78._TWO_NAMES, None,
        [("C", bh78._WRONG), ("C", "http://localhost/lib/{id}"), (500, bh78._WRONG)], _KEPT),
    "the very lead, read again on localhost": (
        bh78._O, None,
        [("C", bh78._O), (500, bh78._O), ("C", "http://localhost" + bh78._O)], _KEPT),
}


@pytest.mark.parametrize("case", AIMED)
def test_i1186_the_url_of_an_idor(case: str, bench: Bench) -> None:
    key, record, calls, (states, found, tested) = AIMED[case]
    if record is not None:
        memory = cli._memory(bh77.TARGET)
        memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=bench.site.origin + record,
            host=bh77.TARGET, path=key, auth=True, source="config"))
    bench.config(id_map={key: [1, 2]}, attacker="opA", victim="opB")
    bh78._shop(bench.site, flawed=key != bh78._TWO_NAMES)
    ran, _ = _hunt(bench, *(
        (mood, {"url_template": bench.site.origin + url if url.startswith("/") else url})
        for mood, url in calls))
    assert _after(bench) == (states, found, ["idor"] if tested else [])
    assert _told(ran, "idor") == ([_line("idor", "server_error")] if found else
                                  [] if tested else [bh78._line("object_mismatch")])


# === I1187 one judge for both commands ========================================================


@pytest.mark.parametrize("code", [200, 401, 403, 404, 422, 429, 500, 503])
@pytest.mark.parametrize("family", FAMILIES)
def test_i1187_hunt_keeps_what_validate_marks(family: str, code: int, bench: Bench) -> None:
    """The same answers to the second call, whichever request the code hits, on a repaired server
    and on one that still has the flaw: the same reason of BH84, or none."""
    bench.config(family)
    _hunt(bench, "C")
    ledgers = {name: (bench.folder / name).read_bytes() for name in (
        "findings.jsonl", "hypotheses.jsonl", "endpoints.jsonl")}

    def drafted() -> None:
        for name, content in ledgers.items():
            (bench.folder / name).write_bytes(content)

    def reason(command: str, *turns: Turn) -> str | None:
        _hunt(bench, *turns, command=command)
        _, verdict = bench.verdicts().get(family, ("", None))
        said = (verdict or "").removeprefix("INCONCLUSIVE:")
        return said if said in bh77.ANSWERS else None

    seen = set()
    for repaired in (True, False):
        drafted()
        count = len(_hunt(bench, "D" if repaired else "C", command="validate")[0].asked)
        for at in range(count):
            second: Mood = (repaired, at, code)
            drafted()
            judged = reason("validate", second)
            bench.forget()
            assert reason("hunt", "C", second) == judged, (repaired, at)
            seen.add(judged)
    assert seen - {None} == ({bh77.CODES[code]} if code in bh77.CODES else
                             {"session_expired"} if code in (401, 403) else set())


# === I1188 the function alone, and the perimeter ==============================================

_STATE: Final[dict[str, Any]] = {
    "endpoint": {"path": "/o/{id}"}, "url": "http://h.test/p", "method": "GET", "param": "q"}
_LEAD: Final = "http://h.test/o/{id}"
_REFS: Final = {"captured": True, "request_ref": "rq", "response_ref": "rs"}


def _said(family: str, *facts: dict[str, Any] | None, state: dict[str, Any] | None = None,
          **args: object) -> tuple[int, ValidatorVerdict | None]:
    """How many steps ``_spared`` leaves of these, and its mark; each call is on the target."""
    lead = {"url_template": _LEAD} if family == "idor" else {}
    wrote = {**({"url": "http://h.test/p", "param": "q"} if family != "idor" else lead), **args}
    steps = [StepResult(n, ToolCall(f"{family}_probe", dict(wrote)), None if f is None else
                        ToolResult(tool="t", summary="", facts={"response_ref": f"rs{n}", **f},
                                   raw_ref="", truncated=False), None, False)
             for n, f in enumerate(facts)]
    left, mark = pipeline._spared(
        steps, family, {**_STATE, **lead, **(state or {})}, "card-x")  # type: ignore[arg-type]
    assert left == steps[:len(left)] and (mark is not None or left is steps)
    return len(left), mark


@pytest.mark.parametrize("family", FAMILIES)
def test_i1188_the_function_alone(family: str) -> None:
    signal = pipeline._DIGEST_FIELDS[family][0]  # type: ignore[index]
    proof = {**_REFS, signal: True}
    error = {**_REFS, signal: False, "answers": [("test", 500)], "response_ref": "rs-e"}
    refused = {**error, "answers": [("test", 200)]}
    aside = {signal: False, "captured": False, "unproven": "object_mismatch"}
    mark = ValidatorVerdict("INCONCLUSIVE:server_error", False, "card-x", "rs-e")
    busy = {**error, "answers": [("test", 429)], "response_ref": "rs-b"}
    for facts, wanted in (
            ([], (0, None)), ([None], (1, None)), ([proof], (1, None)), ([error], (1, None)),
            ([proof, None], (2, None)), ([proof, aside], (2, None)),
            ([proof, error], (1, mark)), ([refused, proof, None, error, None], (2, mark)),
            ([proof, proof, error], (2, mark)), ([proof, busy, error], (1, mark)),
            ([proof, aside, error, aside], (1, mark)),
            ([proof, refused], (2, None)), ([proof, refused, error], (3, None)),
            ([proof, error, refused], (3, None)), ([proof, error, proof], (3, None)),
            # M190, M191: what was seen is no proof
            ([{**proof, "captured": False}, error], (2, None)),
            ([{**proof, "unproven": "identity_shared"}, error], (2, None)),
            # another doubt is no error, whatever the codes
            ([proof, {**error, "unproven": "identity_shared"}], (2, None)),
            ([proof, {**error, "unproven": "identity_shared"}, error], (3, None))):
        assert _said(family, *facts) == wanted, facts
    if family != "idor":
        assert _said(family, proof, error, method="GET")[1] == mark
        assert _said(family, proof, error, state={"method": "POST"})[1] is None
        assert _said(family, proof, error, state={"method": "POST"}, method="POST")[1] == mark


@pytest.mark.parametrize("proven,then", [("opA", "opB"), ("opB", "opA")])
def test_i1188_a_csrf_names_who_proved_it(proven: str, then: str, bench: Bench) -> None:
    bench.config("csrf")
    _hunt(bench, ("C", {"identity": proven}), (500, {"identity": then}))
    assert _after(bench) == (["confirmed"], [_marked("server_error")], ["csrf"])
    (draft,) = cli._memory(bh77.TARGET).findings()
    assert pipeline.proven_labels(draft) == (proven,)
    assert draft.repro_steps[0].startswith(f"Authenticate as {proven} ")


def test_i1188_a_csrf_nobody_proved_has_no_session_to_lose(bench: Bench) -> None:
    """The label of the error is not the one of the proof: a 401 refutes, as in ``validate``."""
    bench.site.public = True
    bench.config("csrf")
    _hunt(bench, ("C", {"identity": None}), "S401")
    assert _after(bench) == (["rejected"], [], ["csrf"])


def test_i1188_a_validated_finding_given_back_is_not_marked(
        capsys: pytest.CaptureFixture[str]) -> None:
    """BH25 may return the finding it already holds (RE1): it is left intact."""
    written: list[Finding] = []

    class Held:
        def add_finding(self, finding: Finding) -> Finding:
            written.append(finding)
            return replace(finding, id="fd_0", status="validated")

    memory: Any = Held()
    draft = bh77._seen(("opA", 200))
    saved = pipeline._save_draft(memory, "xss", draft, ValidatorVerdict("x", False, "m", "r"))
    assert (saved.id, saved.status, written) == ("fd_0", "validated", [draft])
    assert capsys.readouterr().err == ""


_PIPELINE: Final = "src/bughunter/orchestrator/pipeline.py"
_CLOSE_SET: Final = {
    _PIPELINE, "tests/test_hunt_proof_then_error.py", "tests/test_idor_attribution.py",
    "tests/test_validate_untestable.py", "tests/test_hunter_toolbelt.py"}


def _range() -> list[str]:
    """The base and the commit that adds this file, or the base alone before there is one."""
    probe = bh77._git("cat-file", "-e", f"{_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable")
    return [_BASE, *bh77._lines(bh77._git(
        "log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--",
        "tests/test_hunt_proof_then_error.py"))[-1:]]


def test_i1188_changed_files_are_exactly_the_close_set() -> None:
    """The frozen zone is not in it: zero delta."""
    ends = _range()
    changed = set(bh77._lines(bh77._git("diff", "--name-only", "--no-renames", *ends)))
    if len(ends) == 1:  # git diff omits an untracked new file
        changed.add("tests/test_hunt_proof_then_error.py")
    assert changed - {"PLAN.md"} == _CLOSE_SET


def test_i1188_the_decisions_of_validate_are_those_of_before() -> None:
    def functions(source: str) -> dict[str, str]:
        return {node.name: ast.unparse(node) for node in ast.parse(source).body
                if isinstance(node, ast.FunctionDef)}

    def read(rev: str) -> str:
        shown = bh77._git("show", f"{rev}:{_PIPELINE}")
        assert shown is not None and shown.returncode == 0
        return shown.stdout.decode("utf-8")

    ends = _range()
    before = functions(read(ends[0]))
    after = functions(read(ends[1]) if len(ends) > 1
                      else (bh77._REPO / _PIPELINE).read_text("utf-8"))
    names = {"_no_answer", "_settle", "_deciding_facts", "_last_facts", "_given", "_certain",
             "_reads_lead", *(f"validate_{family}_one" for family in FAMILIES)}
    assert len(names) == 18 and {n: before[n] for n in names} == {n: after[n] for n in names}
    changed = {n for n in {*before, *after} if before.get(n) != after.get(n)}
    assert changed == {"_spared", "_save_draft", *(f"hunt_{family}_one" for family in FAMILIES), *(
        f"decide_hunt_{family}" for family in FAMILIES if family not in ("idor", "jwt", "csrf"))}
