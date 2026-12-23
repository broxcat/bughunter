"""VA1 — attribution and comparability of a model signal, for EVERY method (PLAN §VA1, I831–I838).

Judged on the requests as SENT (before the secrets scrub) and stored in the evidence. Offline:
a real ``HttpClient`` on ``httpx.MockTransport`` for the end-to-end cases; elsewhere hand-written
artefacts whose exchange is recorded as ``http_fetch`` does. ``shot`` writes GET-shaped artefacts
even for a POST, so the older POST-only rule stays inactive and VA1 is judged alone.
"""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode

import httpx
import pytest

import bughunter.tools.emit_finding as emit_mod
from bughunter.memory import Endpoint, Evidence, Finding, Memory, ValidatorVerdict
from bughunter.memory.ledger import SignalVerdict
from bughunter.memory.replay import ReplayProof
from bughunter.orchestrator.autohunt import _DECIDE_HUNT, build_probe, synth_point
from bughunter.orchestrator.pipeline import decide_validate_ssti, decide_validate_xss
from bughunter.tools.base import Exchange, SentRequest, SessionStore, ToolResult
from bughunter.tools.proof import (
    ATTRIBUTED,
    COINCIDENTAL,
    MANY_INPUTS,
    NO_INPUT,
    NOT_RECORDED,
    OTHER_INPUTS,
    OTHER_TARGET,
    OTHER_TRIAL,
    STORED,
    UNREADABLE,
    signal_verdict,
)
from bughunter.tools.recon.http_fetch import HttpFetch
from bughunter.tools.vuln.ssti_probe import evaluate_template
from test_hunter_toolbelt import TARGET, base_args, hunt_env, make_client, make_guard, write_art

REPO = Path(__file__).resolve().parents[1]
VA1_BASE = "13da3eb"
VA1_HEAD = "b1f76c6"  # BH52 (PLAN §BH52.6): the committed VA1 delta, frozen
MARK = 'zqx"zqx'                        # a quote: its JSON text is not its value
EFFECT = "HTTP status:"                 # an EFFECT of the payload: no input ever carries it
ALLOWED, INTERNAL = "partner.test", "10.9.8.7"
BYPASS = f"http://{ALLOWED}@{INTERNAL}/"
FORM, JSON = "application/x-www-form-urlencoded", "application/json"
CONFIRMED = ValidatorVerdict(verdict="CONFIRMED", independent=True, model_id="v",
                             evidence_ref="raw/verdict")
GOOD = {"attributable": True, "comparable": True, "marker_source": "input", "reason": ATTRIBUTED}
LABELS = {
    ATTRIBUTED: "only the injected input differs between baseline and test",
    NOT_RECORDED: "attribution not checkable: a cited request was not sent in this run; fetch the "
                  "baseline and the test again with http_fetch, then cite the new evidence_ref "
                  "handles",
    OTHER_TARGET: "not comparable: baseline and test differ by method, origin, path or content "
                  "type",
    UNREADABLE: "not comparable: the inputs of a cited request cannot be read",
    NO_INPUT: "no injected input: the test request carries no value its baseline does not",
    OTHER_INPUTS: "not comparable: baseline and test do not send the same inputs; keep every "
                  "input in the baseline, with a harmless value in the injected one",
    MANY_INPUTS: "not comparable: more than one input differs between baseline and test",
    OTHER_TRIAL: "not attributable: the two trials do not inject the same input",
    COINCIDENTAL: "coincidental marker: a request of this run without the injected value shows it "
                  "too",
}
Inputs = dict[str, Any]
REFS = {"marker_raw_reflection": ("baseline_ref", "response_ref"),
        "boolean_differential": ("false_ref", "true_ref", "false_ref_2", "true_ref_2"),
        "timing_differential": ("fast_ref", "slow_ref", "fast_ref_2", "slow_ref_2")}


def get(query: str, path: str = "/p", origin: str = TARGET) -> SentRequest:
    return SentRequest("GET", f"{origin}{path}{query and '?' + query}", {}, None)


def post(body: str, ctype: str = FORM, query: str = "", path: str = "/p",
         method: str = "POST") -> SentRequest:
    return SentRequest(method, f"{TARGET}{path}{query and '?' + query}", {"Content-Type": ctype},
                       body.encode())


class Env:
    """One run: its context, its ledger, the simulated server and what was sent to it."""

    def __init__(self, tmp_path: Path, answer: Callable[[Inputs], str] = lambda _f: "") -> None:
        self.ctx, self.memory, self.tool = hunt_env(tmp_path)
        self.answer = answer
        self.client, self.sent = make_client(self._serve)
        self.shots = 0

    def _serve(self, req: httpx.Request) -> httpx.Response:
        fields: Inputs = dict(parse_qsl(req.url.query.decode(), keep_blank_values=True))
        if req.content:
            fields |= (json.loads(req.content) if "json" in req.headers["content-type"]
                       else dict(parse_qsl(req.content.decode(), keep_blank_values=True)))
        return httpx.Response(200, headers={"content-type": "text/html"},
                              text=self.answer(fields))

    def fetch(self, inputs: Inputs, via: str = "query", path: str = "/p") -> str:
        args: dict[str, Any] = {"url": TARGET + path, "method": "POST", "content_type": via,
                                "body": inputs}
        if via == "query":
            args = {"url": f"{TARGET}{path}?{urlencode(inputs)}"}
        res = HttpFetch(self.client).run(args, make_guard(), self.ctx)
        return str(res.facts["evidence_ref"])

    def shot(self, sent: SentRequest, body: str = "clean", elapsed: int = 1) -> str:
        """An artefact + its exchange, in sending order."""
        self.shots += 1
        name, data = f"{self.shots}.http", body.encode()
        path = write_art(self.ctx.raw_dir / "http_fetch", name, data, elapsed=elapsed)
        self.ctx.exchanges[str(Path(path).resolve())] = Exchange(
            sent, 200, len(data), hashlib.sha256(data).hexdigest(), elapsed)
        return f"raw/http_fetch/{name}"

    def path(self, ref: str) -> Path:
        return self.ctx.raw_dir.parent / ref

    def emit(self, signal: dict[str, Any], **over: Any) -> ToolResult:
        return self.tool.run(base_args(**{"url": TARGET + "/p", "signal": signal, **over}),
                             make_guard(), self.ctx)

    def verdict(self, signal: dict[str, Any]) -> SignalVerdict:
        return signal_verdict({k: str(self.path(v)) if k.endswith(("_ref", "_ref_2")) else v
                               for k, v in signal.items()}, self.ctx)

    def records(self) -> list[dict[str, Any]]:
        """The finding lines as they are ON DISK."""
        return [json.loads(ln) for ln in
                self.memory.findings_path.read_text("utf-8").splitlines()]

    def ledger(self) -> str:
        return "".join(p.read_text("utf-8") for p in self.ctx.raw_dir.parent.glob("*.jsonl"))

    def assert_refused(self, signal: dict[str, Any], reason: str) -> None:
        """Refused for THAT reason, and not one ledger file was written."""
        res = self.emit(signal)
        assert res.facts == {"accepted": False, "kind": signal["kind"], "reason": reason}
        assert res.summary == f"emit_finding: REFUSED — {reason}" and res.raw_ref == ""
        assert not list(self.ctx.raw_dir.parent.glob("*.jsonl"))

    def assert_accepted(self, signal: dict[str, Any], **over: Any) -> dict[str, Any]:
        res = self.emit(signal, **over)
        assert res.facts["accepted"] is True, res.summary
        evidence = self.records()[-1]["evidence"]
        assert evidence["verifier"] == GOOD and list(evidence["verifier"]) == list(GOOD)
        assert isinstance(evidence, dict)
        return evidence


def marker(response: str, baseline: str, text: str = MARK) -> dict[str, Any]:
    return {"kind": "marker_raw_reflection", "marker": text, "response_ref": response,
            "baseline_ref": baseline}


def trials(kind: str, refs: Sequence[str]) -> dict[str, Any]:
    """``refs``: (baseline, test) of each trial."""
    extra = {"min_delta_ms": 300} if kind == "timing_differential" else {}
    return {"kind": kind, **extra, **dict(zip(REFS[kind], refs, strict=True))}


def shoot(env: Env, kind: str, sent: Sequence[SentRequest]) -> dict[str, Any]:
    """The signal of ``kind`` that HOLDS on artefacts sent as ``sent`` ((baseline, test) ...)."""
    if kind == "marker_raw_reflection":
        base, test = env.shot(sent[0]), env.shot(sent[1], EFFECT)
        return marker(test, base, EFFECT)
    return trials(kind, [env.shot(s, "long body" if n % 2 else "short", 900 if n % 2 else 1)
                         for n, s in enumerate(sent)])


# === I831 the tranche invariant ===============================================================

@pytest.mark.parametrize("via", ["query", "form", "json"])
def test_i831_every_method_is_judged_before_the_scrub_and_the_verdict_is_stored(
        via: str, tmp_path: Path) -> None:
    env = Env(tmp_path, lambda f: f"<p>{f['q']}</p>" + f["z"] * (f["z"] != "1"))
    payload = f"http://u:pw@h.test/{MARK}"               # masked as a whole, the marker with it
    base, test = (env.fetch({"q": v, "z": "1"}, via) for v in ("a", payload))
    evidence = env.assert_accepted(marker(test, base))
    assert evidence["replay"]["param"] == {
        "name": "q", "location": via, "value": "[REDACTED]"}            # masked, not absent
    assert evidence["replay"]["replayable"] is False
    assert MARK not in env.ledger() and "u:pw" not in env.ledger()
    # the same marker, the same method, no longer comparable
    other = env.fetch({"q": "a", "z": "2"}, via)
    res = env.emit(marker(test, other))
    assert res.facts["accepted"] is False and len(env.records()) == 1
    if via == "query":                          # a POST is refused earlier, by the older rule
        assert res.facts["reason"] == MANY_INPUTS


def test_i831_the_verdict_never_comes_from_the_scrubbed_proof(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = Env(tmp_path)
    unproven = ReplayProof("marker_raw_reflection", replayable=False, reason="sensitive_value")
    monkeypatch.setattr(emit_mod, "model_proof", lambda *_a: unproven)
    env.assert_accepted(shoot(env, "marker_raw_reflection", [get("q=a"), get("q=b")]))


# === I832 the reference: an allowlist bypass, the marker is its EFFECT ==========================

def link_check(fields: Inputs) -> str:
    """Refuses any host but the allowed one, which it looks for at the START of the authority."""
    url = str(fields["url"])
    if not url.startswith(f"http://{ALLOWED}"):
        return "URL host is not on the partner allowlist"
    return f"{EFFECT} 404 page of {INTERNAL}" if "@" in url or "token=" in url else "fetched: ok"


def reference(env: Env, payload: str = BYPASS) -> dict[str, Any]:
    base = env.fetch({"url": f"http://{INTERNAL}/"}, path="/link-check")
    return marker(env.fetch({"url": payload}, path="/link-check"), base, EFFECT)


def test_i832_the_reference_is_accepted_although_its_payload_is_scrubbed(tmp_path: Path) -> None:
    env = Env(tmp_path, link_check)
    evidence = env.assert_accepted(reference(env), url=TARGET + "/link-check")
    proof = evidence["replay"]
    assert (proof["replayable"], proof["reason"], proof["param"]) == (
        False, "sensitive_value", None)
    for piece in (ALLOWED, "%40"):               # in the payload, not in the baseline
        assert piece not in env.ledger()
    assert all(method == "GET" for method, _, _ in env.sent) and len(env.sent) == 2
    (finding,) = Memory(env.ctx.raw_dir.parent).findings()             # a fresh reader
    assert finding.status == "draft"
    assert finding.evidence.verifier == SignalVerdict(True, True, "input", ATTRIBUTED)


def test_i832_another_working_payload_of_the_same_run_refutes_nothing(tmp_path: Path) -> None:
    env = Env(tmp_path, link_check)
    env.fetch({"url": f"http://{ALLOWED}:x@{INTERNAL}/"}, path="/link-check")
    signal = reference(env)
    env.fetch({"url": f"http://{ALLOWED}:y@{INTERNAL}/a"}, path="/link-check")
    env.assert_accepted(signal)


def test_i832_a_value_masked_for_another_reason_is_accepted_too(tmp_path: Path) -> None:
    env = Env(tmp_path, link_check)
    evidence = env.assert_accepted(
        reference(env, f"http://{ALLOWED}/?token=hunter2secret"))
    assert evidence["replay"]["reason"] == "sensitive_value"
    assert "hunter2secret" not in env.ledger()


# === I833 / I835 the decision table, one pair at a time =======================================

REFUSED: list[tuple[str, SentRequest, SentRequest, str]] = [
    ("method", get("q=a"), SentRequest("HEAD", f"{TARGET}/p?q=b", {}, None), OTHER_TARGET),
    ("host", get("q=a"), get("q=b", origin="https://host-b.test"), OTHER_TARGET),
    ("scheme", get("q=a"), get("q=b", origin=TARGET.replace("https", "http")), OTHER_TARGET),
    ("port", get("q=a"), get("q=b", origin=TARGET + ":8443"), OTHER_TARGET),
    ("path", get("q=a"), get("q=b", "/other"), OTHER_TARGET),
    ("payload in the path", get("", "/files/a"), get("", "/files/b"), OTHER_TARGET),
    ("content type", post("q=a"), post('{"q":"b"}', JSON), OTHER_TARGET),
    ("another path, nothing injected", get("q=a"), get("q=a", "/other"), OTHER_TARGET),
    ("another path, unreadable", post("[1]", JSON), post("[2]", JSON, path="/o"), OTHER_TARGET),
    ("unreadable", post("[1]", JSON), post("[2]", JSON), UNREADABLE),
    ("unreadable baseline", post("{", JSON), post('{"q":1}', JSON), UNREADABLE),
    ("unreadable test", post('{"q":1}', JSON), post("{", JSON), UNREADABLE),
    ("no url", get("q=a"), SentRequest("GET", "http://[", {}, None), UNREADABLE),
    ("identical", get("q=a&z=1"), get("q=a&z=1"), NO_INPUT),
    ("no input at all", get(""), get(""), NO_INPUT),
    ("identical post", post("q=a"), post("q=a"), NO_INPUT),
    ("removed", get("q=a&z=1"), get("z=1"), NO_INPUT),
    ("reordered", get("q=1&q=2"), get("q=2&q=1"), NO_INPUT),
    ("repeated", get("q=1"), get("q=1&q=1"), NO_INPUT),
    ("fragment", get("q=a"), get("q=a#b"), NO_INPUT),
    ("bare baseline", get(""), get("q=b"), OTHER_INPUTS),
    ("input missing from the baseline", get("z=1"), get("z=1&q=b"), OTHER_INPUTS),
    ("empty input added", get("z=1"), get("z=1&q="), OTHER_INPUTS),
    ("renamed", get("q=a"), get("r=a"), OTHER_INPUTS),
    ("changed and removed", get("q=a&z=1"), get("q=b"), OTHER_INPUTS),
    ("moved to the body", post("z=1", query="q=a"), post("z=1&q=b"), OTHER_INPUTS),
    ("two changed, one added", get("q=a&z=1"), get("q=b&z=2&y=3"), OTHER_INPUTS),
    ("two", get("q=a&z=1"), get("q=b&z=2"), MANY_INPUTS),
    ("same name, two places", post("q=a", query="q=a"), post("q=b", query="q=b"), MANY_INPUTS),
    ("changed and reordered", get("q=a&z=1&z=2"), get("q=b&z=2&z=1"), MANY_INPUTS),
    ("two json fields", post('{"q":1,"u":{"a":1}}', JSON), post('{"q":2,"u":{"a":2}}', JSON),
     MANY_INPUTS),
]
OK = [get("q=ok-a"), get("q=ok-b")]
IDS = [row[0].replace(" ", "-") for row in REFUSED]


@pytest.mark.parametrize("row", REFUSED, ids=IDS)
def test_i833_i835_each_row_of_the_table_is_refused_for_its_reason(
        row: tuple[str, SentRequest, SentRequest, str], tmp_path: Path) -> None:
    _, base, test, reason = row
    cases: list[tuple[str, list[SentRequest]]] = [("marker_raw_reflection", [base, test])]
    for kind in ("boolean_differential", "timing_differential"):
        cases += [(kind, [base, test, *OK]), (kind, [*OK, base, test]),
                  (kind, [base, test, base, test])]
    for n, (kind, sent) in enumerate(cases):
        env = Env(tmp_path / str(n))
        signal = shoot(env, kind, sent)
        assert env.verdict(signal) == SignalVerdict(False, reason == NO_INPUT, "", reason)
        env.assert_refused(signal, reason)


def test_i833_the_first_row_of_the_table_wins_whatever_the_trial(tmp_path: Path) -> None:
    by_reason = {reason: [base, test] for _, base, test, reason in reversed(REFUSED)}
    order = [OTHER_TARGET, UNREADABLE, NO_INPUT, OTHER_INPUTS, MANY_INPUTS]
    for n, first in enumerate(order):
        for later in order[n + 1:]:
            for m, pair in enumerate(([first, later], [later, first])):
                env = Env(tmp_path / f"{n}-{order.index(later)}-{m}")
                env.assert_refused(shoot(env, "boolean_differential", [
                    s for reason in pair for s in by_reason[reason]]), first)
    # one unreadable side is the row of its OWN trial: it does not hide an earlier row
    for m, half in enumerate([(post("{", JSON), post("{}", JSON)),
                              (post("{}", JSON), post("{", JSON))]):
        env = Env(tmp_path / f"half-{m}")
        env.assert_refused(shoot(env, "boolean_differential", [
            *half, *by_reason[OTHER_TARGET]]), OTHER_TARGET)


TRIALS = [
    ("input", [get("q=a&z=1"), get("q=b&z=1"), get("q=a&z=1"), get("q=a&z=2")]),
    ("path", [get("q=a"), get("q=b"), get("q=a", "/o"), get("q=b", "/o")]),
    ("place", [post("q=a", query="q=a"), post("q=b", query="q=a"),
               post("q=a", query="q=a"), post("q=a", query="q=b")]),
    ("method", [get("q=a"), get("q=b"), replace(get("q=a"), method="HEAD"),
                replace(get("q=b"), method="HEAD")]),
]


@pytest.mark.parametrize("kind", ["boolean_differential", "timing_differential"])
@pytest.mark.parametrize("row", TRIALS, ids=[r[0] for r in TRIALS])
def test_i833_two_trials_on_different_inputs_or_endpoints_reproduce_nothing(
        row: tuple[str, list[SentRequest]], kind: str, tmp_path: Path) -> None:
    env = Env(tmp_path)
    signal = shoot(env, kind, row[1])
    assert env.verdict(signal) == SignalVerdict(False, True, "", OTHER_TRIAL)
    env.assert_refused(signal, OTHER_TRIAL)


@pytest.mark.parametrize(("base", "test"), [
    (get("q=a&z=1"), get("q=b&z=1")),
    (get("q=a&z=1"), get("z=1&q=b")),                                    # order of the fields
    (get("q=a"), get("q[$ne]=a")),                                       # the operator IS the value
    (get("q=1&q=2"), get("q=1&q=3")),
    (get("[q=a"), get("[q=b")),                                          # no JSON name: a query
    (get("q="), get("q=b")),
    (post("q=a&z=1"), post("q=b&z=1")),
    (post("q=a", query="q=a"), post("q=b", query="q=a")),
    (post("q=a", method="PUT"), post("q=b", method="PUT")),
    (post('{"q":"a","z":1}', JSON), post('{"q":"b","z":1}', JSON)),
    (post('{"q":1}', JSON), post('{"q":"1"}', JSON)),                    # the type is a value
    (post('{"q":"a"}', JSON), post('{"q":{"$ne":"a"}}', JSON)),
    (post('{"u":{"a":1,"b":1},"z":1}', JSON), post('{"u":{"a":2,"b":2},"z":1}', JSON)),
    (post('{"u":"a"}', JSON), post('{"u":{"a":["b"]}}', JSON)),          # still the field ``u``
    (post('{"[u":{"a":1,"b":1}}', JSON), post('{"[u":{"a":2,"b":2}}', JSON)),
], ids=range(15))
def test_i833_one_differing_field_is_accepted_at_the_grain_of_the_field(
        base: SentRequest, test: SentRequest, tmp_path: Path) -> None:
    for kind, refs in REFS.items():
        env = Env(tmp_path / kind)
        env.assert_accepted(shoot(env, kind, [base, test] * (len(refs) // 2)))


def test_i833_a_fallacious_get_is_refused_through_the_real_tools(tmp_path: Path) -> None:
    """The text comes from ``lang``, the claim is about ``q``: accepted before VA1."""
    env = Env(tmp_path, lambda f: "Bienvenue" if f["lang"] == "fr" else "Welcome")
    base, test = (env.fetch(f) for f in ({"q": "a", "lang": "en"}, {"q": "b", "lang": "fr"}))
    env.assert_refused(marker(test, base, "Bienvenue"), MANY_INPUTS)


def test_i833_the_reason_is_a_fixed_label_without_the_word_that_adds_the_ref_hint() -> None:
    assert len(LABELS) == 9
    for label, frozen in LABELS.items():
        assert label == frozen and "raw_dir" not in label


# === I834 coincidence =========================================================================

BASE_REQ, TEST_REQ = get("q=a&z=1"), get("q=b&z=1")
CARRIES = get("q=" + MARK.replace('"', "%22") + "&z=1")
# (id, marker, injected request, [before the pair], [after the pair], coincidental?)
CONTROLS: list[tuple[str, str, SentRequest, list[SentRequest], list[SentRequest], bool]] = [
    ("baseline again, before", EFFECT, TEST_REQ, [BASE_REQ], [], True),
    ("baseline again, after", EFFECT, TEST_REQ, [], [BASE_REQ], True),
    ("fields in another order", EFFECT, TEST_REQ, [], [get("z=1&q=a")], True),
    ("without the input, before", EFFECT, TEST_REQ, [get("z=1")], [], True),
    ("without the input, after", EFFECT, TEST_REQ, [], [get("z=1")], True),
    ("after another control", EFFECT, TEST_REQ, [get("z=2"), get("z=1")], [], True),
    ("another value", EFFECT, TEST_REQ, [get("q=c&z=1")], [get("q=d&z=1")], False),
    ("an input less, not the injected one", EFFECT, TEST_REQ, [get("q=a")], [get("")], False),
    ("an input more", EFFECT, TEST_REQ, [get("q=a&z=1&y=1")], [get("z=1&y=1")], False),
    ("another endpoint", EFFECT, TEST_REQ, [get("q=a&z=1", "/o")], [get("z=1", "/o")], False),
    ("another origin", EFFECT, TEST_REQ, [get("q=a&z=1", origin="http://host-a.test")], [], False),
    ("another method", EFFECT, TEST_REQ, [replace(BASE_REQ, method="HEAD")], [], False),
    ("unreadable", EFFECT, TEST_REQ, [post("[1]", JSON)], [post("{", JSON)], False),
    ("unreadable does not stop", EFFECT, TEST_REQ, [post("[1]", JSON), BASE_REQ], [], True),
    ("stored: seen again after its sending", MARK, CARRIES, [], [BASE_REQ, get("z=1")], False),
    ("stored inside a longer value", MARK, get("q=see+" + MARK.replace('"', "%22") + "+here&z=1"),
     [], [BASE_REQ], False),
    ("seen before its sending", MARK, CARRIES, [BASE_REQ], [], True),
    ("sent before, elsewhere", MARK, CARRIES,
     [post(json.dumps({"c": {"d": MARK}}), JSON, path="/store"), BASE_REQ], [], False),
]


@pytest.mark.parametrize("row", CONTROLS, ids=[r[0].replace(" ", "-") for r in CONTROLS])
def test_i834_a_marker_shown_without_the_payload_is_a_coincidence(
        row: tuple[str, str, SentRequest, list[SentRequest], list[SentRequest], bool],
        tmp_path: Path) -> None:
    _, text, injected, before, after, coincidental = row
    env = Env(tmp_path)
    for sent in before:
        env.shot(sent, f"<p>{text}</p>")
    base, test = env.shot(BASE_REQ), env.shot(injected, f"<p>{text}</p>")
    for sent in after:
        env.shot(sent, f"<p>{text}</p>")
    signal = marker(test, base, text)
    if not coincidental:
        env.assert_accepted(signal)
        return
    assert env.verdict(signal) == SignalVerdict(True, True, "coincidental", COINCIDENTAL)
    env.assert_refused(signal, COINCIDENTAL)


def test_i834_a_control_that_carries_the_marker_is_examined_before_it_stops_the_search(
        tmp_path: Path) -> None:
    """``z`` carries the text in every request, injected or not: shown once without the payload,
    it is a coincidence; after that first sending it may be stored, and proves nothing."""
    quoted = MARK.replace('"', "%22")
    base_req, test_req = get(f"q=a&z={quoted}"), get(f"q=b&z={quoted}")
    for n, first_body in enumerate((MARK, "clean")):
        env = Env(tmp_path / str(n))
        env.shot(base_req, first_body)
        env.shot(base_req, MARK)
        signal = marker(env.shot(test_req, MARK), env.shot(base_req), MARK)
        if n == 0:
            env.assert_refused(signal, COINCIDENTAL)
        else:
            env.assert_accepted(signal)


def test_i834_only_the_body_of_a_control_counts(tmp_path: Path) -> None:
    env = Env(tmp_path)
    signal = shoot(env, "marker_raw_reflection", [BASE_REQ, TEST_REQ])
    control = env.path(env.shot(BASE_REQ))
    control.write_bytes(f"HTTP 200 OK\r\nx-note: {EFFECT}\r\n\r\nclean".encode())
    env.assert_accepted(signal)


def test_i834_a_control_never_judges_a_differential(tmp_path: Path) -> None:
    """Both trials repeat the baseline and the marker of ANOTHER kind is ignored."""
    for kind in ("boolean_differential", "timing_differential"):
        env = Env(tmp_path / kind)
        signal = shoot(env, kind, [BASE_REQ, TEST_REQ] * 2)
        env.shot(BASE_REQ, EFFECT)
        env.assert_accepted({**signal, "marker": EFFECT})


def test_i834_through_the_real_tools_a_changing_page_is_a_coincidence(tmp_path: Path) -> None:
    """The text comes and goes by itself: the third fetch shows it without the payload."""
    pages = iter(["quiet", f"{EFFECT} up", f"{EFFECT} up"])
    env = Env(tmp_path, lambda _f: next(pages))
    base, test, _again = (env.fetch({"q": v}) for v in ("a", "b", "a"))
    env.assert_refused(marker(test, base, EFFECT), COINCIDENTAL)
    assert len(env.sent) == 3                     # judging it sent nothing


# === I835 absent, masked, not recorded ========================================================

@pytest.mark.parametrize("kind", REFS)
def test_i835_a_cited_request_that_was_not_recorded_is_not_checkable(
        kind: str, tmp_path: Path) -> None:
    for n in range(len(REFS[kind])):
        env = Env(tmp_path / str(n))
        # the OTHER pair is refusable too: what cannot be checked comes first
        signal = shoot(env, kind, [BASE_REQ, get("y=1")] * (len(REFS[kind]) // 2))
        del env.ctx.exchanges[str(env.path(signal[REFS[kind][n]]).resolve())]
        assert env.verdict(signal) == SignalVerdict(False, False, "", NOT_RECORDED)
        env.assert_refused(signal, NOT_RECORDED)


def test_i835_absent_masked_and_unrecorded_are_three_outcomes(tmp_path: Path) -> None:
    absent = Env(tmp_path / "absent")
    absent.assert_refused(shoot(absent, "marker_raw_reflection", [get("q=a"), get("q=a")]),
                          NO_INPUT)
    masked = Env(tmp_path / "masked", link_check)
    assert masked.assert_accepted(reference(masked))["replay"]["reason"] == "sensitive_value"
    foreign = Env(tmp_path / "foreign")
    signal = shoot(foreign, "marker_raw_reflection", [get("q=a"), get("q=b")])
    foreign.ctx.exchanges.clear()
    foreign.assert_refused(signal, NOT_RECORDED)


def test_i835_what_cannot_be_judged_is_refused(tmp_path: Path) -> None:
    env = Env(tmp_path)
    signal = shoot(env, "marker_raw_reflection", [BASE_REQ, TEST_REQ])
    closed = SignalVerdict(False, False, "", UNREADABLE)
    for broken in ({**signal, "kind": "other"}, {"kind": "marker_raw_reflection"},
                   {k: v for k, v in signal.items() if k != "marker"}, {}):
        assert env.verdict(broken) == closed
    env.path(env.shot(BASE_REQ)).unlink()                      # a control that cannot be read
    assert env.verdict(signal) == closed
    env.assert_refused(signal, UNREADABLE)


# === I836 persistence =========================================================================

def test_i836_accepted_needs_the_two_flags_and_an_input_marker() -> None:
    for attributable in (True, False):
        for comparable in (True, False):
            for source in ("input", "coincidental", ""):
                verdict = SignalVerdict(attributable, comparable, source, "r")
                assert verdict.accepted is (
                    (attributable, comparable, source) == (True, True, "input"))
                assert SignalVerdict.from_record(
                    json.loads(json.dumps(verdict.to_record()))) == verdict


@pytest.mark.parametrize("record", [
    None, "x", 3, [], [GOOD], {}, {**GOOD, "marker_source": "other"},
    {**GOOD, "marker_source": None}, {**GOOD, "marker_source": ["input"]},
    {**GOOD, "reason": None}, {**GOOD, "reason": 3},
    {k: v for k, v in GOOD.items() if k != "reason"},
    {k: v for k, v in GOOD.items() if k != "marker_source"}], ids=range(13))
def test_i836_a_malformed_verdict_is_none_and_the_finding_stays_readable(
        record: object, tmp_path: Path) -> None:
    assert SignalVerdict.from_record(record) is None
    env = Env(tmp_path)
    env.assert_accepted(shoot(env, "marker_raw_reflection", [get("q=a"), get("q=b")]))
    (line,) = env.records()
    line["evidence"]["verifier"] = record
    env.memory.findings_path.write_text(json.dumps(line) + "\n", "utf-8")
    (finding,) = Memory(env.ctx.raw_dir.parent).findings()
    assert finding.id == line["id"] and finding.evidence.verifier is None


@pytest.mark.parametrize("flag", ["attributable", "comparable"])
def test_i836_a_flag_is_true_only_when_it_is_true(flag: str) -> None:
    for value in (1, "true", [1], None, False):
        read = SignalVerdict.from_record({**GOOD, flag: value})
        assert read is not None and getattr(read, flag) is False and not read.accepted
    assert SignalVerdict.from_record({k: v for k, v in GOOD.items() if k != flag}) == (
        SignalVerdict(flag != "attributable", flag != "comparable", "input", ATTRIBUTED))


def test_i836_a_record_without_the_key_is_rewritten_as_it_was(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.assert_accepted(shoot(env, "marker_raw_reflection", [get("q=a"), get("q=b")]))
    (record,) = env.records()
    assert list(Finding.from_record(record).evidence.to_record()) == [
        "request_ref", "response_ref", "diff", "captured", "replay", "verifier"]
    del record["evidence"]["verifier"]
    old = Finding.from_record(record)
    assert old.evidence.verifier is None
    assert json.dumps(old.to_record(), sort_keys=True) == json.dumps(record, sort_keys=True)
    assert "verifier" not in Evidence("a", "b").to_record()


def test_i836_the_verdict_lives_and_dies_with_its_evidence(tmp_path: Path) -> None:
    env = Env(tmp_path)

    def emission() -> dict[str, Any]:
        return env.assert_accepted(
            shoot(env, "marker_raw_reflection", [get("q=a"), get("q=b")]), title="XSS [q]")

    first, second = emission(), emission()
    (draft,) = env.memory.findings()
    assert first["response_ref"] != second["response_ref"] == draft.evidence.response_ref
    # an emission without a verdict replaces the whole evidence: nothing is grafted onto it
    bare = replace(draft, id="find_bare", ts="", evidence=Evidence(
        "raw/r", "raw/r", draft.evidence.diff, True, draft.evidence.replay))
    assert env.memory.add_finding(bare).id == draft.id
    assert "verifier" not in env.records()[-1]["evidence"]
    emission()
    (draft,) = env.memory.findings()
    env.memory.add_finding(replace(draft, ts="", status="validated", validator=CONFIRMED))
    record = env.records()[-1]
    assert record["status"] == "validated" and record["evidence"]["verifier"] == GOOD
    # RE1: a validated record is given back intact
    assert env.emit(shoot(env, "marker_raw_reflection", [get("q=a"), get("q=b")]),
                    title="XSS [q]").facts["already"] == "validated"
    assert env.records()[-1] == record


def test_i836_the_stored_verdict_names_no_input_no_value_and_no_url(tmp_path: Path) -> None:
    env = Env(tmp_path, link_check)
    verdict = env.assert_accepted(reference(env))["verifier"]
    assert set(verdict) == {"attributable", "comparable", "marker_source", "reason"}
    assert verdict["reason"] in LABELS and "url" not in json.dumps(verdict)


# === I837 the deterministic probes and the attributable signals ================================

@pytest.mark.parametrize("family", ["ssti", "xss"])
def test_i837_a_probe_finding_is_drafted_then_validated_without_a_verdict(
        family: Any, tmp_path: Path) -> None:
    env = Env(tmp_path, lambda f: " ".join(evaluate_template(f["msg"])) if family == "ssti"
              else f"<p>{f['msg']}</p>")
    ep = env.memory.add_endpoint(Endpoint(env.memory.new_id("ep"), "", "GET", TARGET + "/p",
                                          "host-a.test", "/p", source="test"))
    point = synth_point(family, path="/p", param="msg")

    def probe() -> dict[str, Any]:
        result = build_probe(family, env.client, SessionStore()).run(
            {"url": TARGET + "/p", "param": "msg"}, make_guard(), env.ctx)
        return dict(result.facts_with_proof())

    draft = _DECIDE_HUNT[family](  # type: ignore[index]
        env.memory, "m", ep, point, probe()).finding
    assert isinstance(draft, Finding) and draft.status == "draft"
    decide: Any = decide_validate_ssti if family == "ssti" else decide_validate_xss
    assert decide(env.memory, "m", draft, ep, point, probe()).confirmed is True
    first, last = env.records()[0], env.records()[-1]
    assert (first["status"], last["status"]) == ("draft", "validated")
    for record in (first, last):
        assert "verifier" not in record["evidence"]
        assert record["evidence"]["replay"]["param"]["name"] == "msg"


@pytest.mark.parametrize("via", ["form", "json"])
def test_i837_an_attributable_post_is_still_accepted(via: str, tmp_path: Path) -> None:
    env = Env(tmp_path, lambda f: f"<p>{f['q']}</p>")
    base, test = (env.fetch({"q": v, "z": "1"}, via) for v in ("a", MARK))
    evidence = env.assert_accepted(marker(test, base))
    assert evidence["diff"].endswith("; request attributable (same POST, one input field differs)")


def test_i837_the_post_rule_still_requires_the_field_to_carry_the_marker(tmp_path: Path) -> None:
    """hyp. 1040: an EFFECT marker passes for a GET, not for a POST (VA1 adds, never relaxes)."""
    for via, accepted in (("query", True), ("form", False)):
        env = Env(tmp_path / via, lambda f: EFFECT if f["q"] == "b" else "x")
        base, test = (env.fetch({"q": v}, via) for v in ("a", "b"))
        assert env.emit(marker(test, base, EFFECT)).facts["accepted"] is accepted


def test_i837_a_get_boolean_and_a_get_timing_are_still_accepted(tmp_path: Path) -> None:
    env = Env(tmp_path, lambda f: "T" * 40 if f["q"] == "1 or 1=1" else "F")
    refs = [env.fetch({"q": v, "z": "1"}) for v in ("1 or 1=2", "1 or 1=1") * 2]
    env.assert_accepted(trials("boolean_differential", refs))
    env.assert_accepted(shoot(env, "timing_differential", [BASE_REQ, TEST_REQ] * 2))


# === I838 perimeter ===========================================================================

def _git(*args: str) -> str:
    done = subprocess.run(["git", *args], cwd=REPO, capture_output=True, check=False, timeout=60)
    if done.returncode != 0:
        pytest.skip("git history unavailable")
    return done.stdout.decode("utf-8")


def _definitions(source: str) -> dict[str, str]:
    """Every top-level definition AND constant of a module, by name."""
    out: dict[str, str] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            out[node.name] = ast.dump(node)
        elif isinstance(node, ast.Assign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            out.update({ast.unparse(t): ast.dump(node) for t in targets})
    return out


def test_i838_the_pure_verifier_the_replay_and_the_scrub_are_those_of_the_base() -> None:
    for name in ("safety", "finding_verifier", "replay"):
        rel = f"src/bughunter/tools/{name}.py"
        assert (REPO / rel).read_text("utf-8") == _git("show", f"{VA1_BASE}:{rel}"), rel
    rel = "src/bughunter/tools/proof.py"
    base = _definitions(_git("show", f"{VA1_BASE}:{rel}"))
    now = _definitions((REPO / rel).read_text("utf-8"))
    assert {"_assemble", "carries_secret", "_SECRET_NAMES"} <= set(base) <= set(now)
    assert {name for name in base if now[name] != base[name]} == {"differing_param"}


def test_i838_only_the_three_declared_source_files_changed() -> None:
    # BH52 (PLAN §BH52.6): bounded to VA1_BASE..VA1_HEAD (skip if absent); untracked -> I845
    changed = set(_git("diff", "--name-only", VA1_BASE, VA1_HEAD, "--", "src/").split())
    assert changed == {"src/bughunter/memory/ledger.py", "src/bughunter/tools/proof.py",
                       "src/bughunter/tools/emit_finding.py"}


# === BH58 stored / second-order attribution (PLAN §BH58, I894–I901) ===========================

BH58_BASE = "2152df2"                               # the base this tranche is cut from
WRITER = post(json.dumps({"note": MARK}), JSON, path="/store")   # carries MARK as an input VALUE
MARK58 = "qzxmark58qzx"                              # a quote-free marker: shows raw in a URL too
STORED_GOOD = {"attributable": True, "comparable": True, "marker_source": "input", "reason": STORED}


def read_back(env: Env, text: str = MARK, inputs: str = "q=1"
              ) -> tuple[dict[str, Any], SentRequest]:
    """A baseline GET and a test GET with IDENTICAL inputs (so ``_injected`` => NO_INPUT): the
    reader carries no injection of its OWN. The test response shows ``text`` (read back), the
    baseline does not. Returns the signal + the reader request."""
    base_req, test_req = get(inputs), get(inputs)    # distinct objects, equal content
    base = env.shot(base_req)                        # body "clean": no marker
    test = env.shot(test_req, text)                  # body carries the stored marker
    return marker(test, base, text), test_req


def test_i894_a_stored_marker_of_this_run_is_attributed_the_rest_unchanged(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.shot(WRITER)                                 # request A: writes the marker as an input
    signal, _reader = read_back(env)                 # baseline + test (reads it back): NO_INPUT
    assert env.verdict(signal) == SignalVerdict(True, True, "input", STORED)
    # no request of this run ever sent the marker as an input => the NO_INPUT refusal is untouched
    none = Env(tmp_path / "none")
    orphan, _ = read_back(none)
    assert none.verdict(orphan) == SignalVerdict(False, True, "", NO_INPUT)


def test_i895_a_stored_marker_written_earlier_is_accepted_end_to_end(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.shot(WRITER)                                 # POST writes the marker (request A)
    signal, _ = read_back(env)                       # GET baseline (absent) + GET test (present)
    res = env.emit(signal)
    assert res.facts["accepted"] is True, res.summary
    evidence = env.records()[-1]["evidence"]
    assert evidence["verifier"] == STORED_GOOD and list(evidence["verifier"]) == list(STORED_GOOD)
    # re-read off disk by a fresh reader: the verdict persists intact
    (finding,) = Memory(env.ctx.raw_dir.parent).findings()
    assert finding.evidence.verifier == SignalVerdict(True, True, "input", STORED)


def test_i896_a_marker_from_another_run_or_never_sent_is_refused(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.shot(post(json.dumps({"note": "another-run-value"}), JSON, path="/store"))
    signal, _ = read_back(env)                       # MARK read back, never sent this run
    assert env.verdict(signal) == SignalVerdict(False, True, "", NO_INPUT)
    env.assert_refused(signal, NO_INPUT)             # and not one ledger file is written


def test_i897_a_marker_only_in_a_name_or_a_path_segment_is_refused(tmp_path: Path) -> None:
    for n, writer in enumerate((get(f"{MARK58}=1"),                 # the marker is a param NAME
                                get("", path=f"/view/{MARK58}"))):  # ... or a URL path SEGMENT
        env = Env(tmp_path / str(n))
        env.shot(writer)                             # the marker travels, but never as a VALUE
        signal, _ = read_back(env, text=MARK58)
        assert env.verdict(signal) == SignalVerdict(False, True, "", NO_INPUT)
        env.assert_refused(signal, NO_INPUT)


def test_i898_an_origin_sent_after_the_reader_is_not_an_origin(tmp_path: Path) -> None:
    env = Env(tmp_path)
    signal, _reader = read_back(env)                 # baseline + test shot FIRST
    env.shot(WRITER)                                 # the marker is written only AFTER the read
    assert env.verdict(signal) == SignalVerdict(False, True, "", NO_INPUT)
    env.assert_refused(signal, NO_INPUT)


def test_i899_a_stored_marker_reread_in_a_later_control_stays_accepted(tmp_path: Path) -> None:
    env = Env(tmp_path)
    env.shot(WRITER)                                 # the write
    signal, _ = read_back(env)                       # baseline + test
    env.shot(get("q=9"), MARK)                       # a control read AFTER the write shows MARK too
    # a _coincidental-style control would wrongly refuse this; the STORED branch runs none
    assert env.verdict(signal) == SignalVerdict(True, True, "input", STORED)
    res = env.emit(signal)
    assert res.facts["accepted"] is True, res.summary
    assert env.records()[-1]["evidence"]["verifier"] == STORED_GOOD
    # the branch is marker-only: a differential whose exchanges hold the write never becomes STORED
    bench = Env(tmp_path / "bool")
    bench.shot(WRITER)
    bsig = shoot(bench, "boolean_differential", [get("q=1"), get("q=1")] * 2)
    assert bench.verdict(bsig).reason != STORED


def test_i900_va1_reflected_coincidental_boolean_timing_are_unchanged(tmp_path: Path) -> None:
    # reflected: the test injects the marker as a NEW value (not NO_INPUT) -> ATTRIBUTED, not STORED
    refl = Env(tmp_path / "refl", lambda f: f"<p>{f['q']}</p>")
    base, test = (refl.fetch({"q": v, "z": "1"}) for v in ("a", MARK))
    assert refl.verdict(marker(test, base)) == SignalVerdict(True, True, "input", ATTRIBUTED)
    refl.assert_accepted(marker(test, base))
    # coincidental: a run request without the injected value shows the marker -> COINCIDENTAL
    coin = Env(tmp_path / "coin")
    coin.shot(BASE_REQ, f"<p>{EFFECT}</p>")          # a control shows the marker, no payload
    sig = marker(coin.shot(TEST_REQ, f"<p>{EFFECT}</p>"), coin.shot(BASE_REQ), EFFECT)
    assert coin.verdict(sig) == SignalVerdict(True, True, "coincidental", COINCIDENTAL)
    # boolean + timing still accepted
    bt = Env(tmp_path / "bt")
    bt.assert_accepted(shoot(bt, "boolean_differential", [BASE_REQ, TEST_REQ] * 2))
    bt.assert_accepted(shoot(bt, "timing_differential", [BASE_REQ, TEST_REQ] * 2))
    # a deterministic probe (xss) still drafts WITHOUT a verifier key (it never reaches VA1)
    det = Env(tmp_path / "xss", lambda f: f"<p>{f['msg']}</p>")
    ep = det.memory.add_endpoint(Endpoint(det.memory.new_id("ep"), "", "GET", TARGET + "/p",
                                          "host-a.test", "/p", source="test"))
    point = synth_point("xss", path="/p", param="msg")
    probe = build_probe("xss", det.client, SessionStore()).run(
        {"url": TARGET + "/p", "param": "msg"}, make_guard(), det.ctx)
    draft = _DECIDE_HUNT["xss"](  # type: ignore[index]
        det.memory, "m", ep, point, dict(probe.facts_with_proof())).finding
    assert isinstance(draft, Finding) and draft.status == "draft"
    assert "verifier" not in det.records()[-1]["evidence"]


def test_i901_bh58_perimeter_only_proof_py_changed() -> None:
    # No head SHA yet (cf I838): the next tranche touching proof.py re-bounds to 2152df2..BH58_HEAD.
    for name in ("safety", "finding_verifier", "replay"):
        rel = f"src/bughunter/tools/{name}.py"
        assert (REPO / rel).read_text("utf-8") == _git("show", f"{VA1_BASE}:{rel}"), rel
    for rel in ("src/bughunter/memory/ledger.py", "src/bughunter/tools/emit_finding.py"):
        assert (REPO / rel).read_text("utf-8") == _git("show", f"{BH58_BASE}:{rel}"), rel
    rel = "src/bughunter/tools/proof.py"
    base = _definitions(_git("show", f"{BH58_BASE}:{rel}"))
    now = _definitions((REPO / rel).read_text("utf-8"))
    assert set(now) - set(base) == {"STORED", "_stored_origin"}
    assert {name for name in base if now[name] != base[name]} == {"_signal_verdict"}
