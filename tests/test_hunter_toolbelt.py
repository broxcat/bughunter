"""S19-HUNTER-TOOLBELT — the model-path (free ReAct fallback of ``cmd_hunt``) hunter gains two
DETERMINISTIC tools: ``http_fetch`` ("the eyes": a BENIGN GET that RETURNS the bounded, scrubbed
response body and writes the full evidence) and ``emit_finding`` (the ANTI-FP barrier: a NON-AI
verifier re-checks a DECLARED, machine-re-verifiable signal against the captured artefacts + a
baseline; it writes a draft ONLY if the signal HOLDS, else REFUSES and writes nothing).

Invariants I661–I669 (PLAN §S19.10), binary accept/refuse. The ACCEPT/REFUSE duo of
``verify_finding_signal`` / ``emit_finding`` is the central, non-foldable anti-FP guard: a
hallucinated finding (marker not actually raw in the response, or marker also in the baseline) is
REJECTED — the agent provides the proof, the non-AI code verifies it.

Fast, OFFLINE, no network, no model: a REAL ``HttpClient`` on ``httpx.MockTransport`` for any
egress; raw artefacts written into a ``tmp_path`` raw_dir for the verifier / emit tests; the
free-hunt wiring and the MCP-surface preservation checked by AST + (when git is available) by
``ast.dump`` / ``git diff`` against the tranche base acc3c0d.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import os
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest

from bughunter.memory.ledger import Memory
from bughunter.orchestrator.tools_registry import (
    _HTTP_PROBE,
    all_tool_specs,
    build_runtime_tools,
    build_tools,
    hunter_tool_specs,
    tool_specs,
)
from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import (
    Exchange,
    RunCtx,
    ScopeViolation,
    SentRequest,
    SessionStore,
    whitespace_token_count,
)
from bughunter.tools.emit_finding import EmitFinding
from bughunter.tools.finding_verifier import MARKER_MAX, VerifyResult, verify_finding_signal
from bughunter.tools.http import HttpClient, OriginQuarantined
from bughunter.tools.recon.http_fetch import ELAPSED_HEADER, FETCH_BODY_MAX, HttpFetch

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
CLI_PY = SRC / "cli.py"
REGISTRY_PY = SRC / "orchestrator" / "tools_registry.py"
BASE = "acc3c0d"  # the S19 tranche base (pre-wiring)

HOST = "host-a.test"
TARGET = f"https://{HOST}"
MARKER = 'zqx"zqx<zqx>'  # the agent's INERT marker: a quote + angle brackets, benign by shape
AWS = "AKIAABCDEFGHIJKLMNOP"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
SECRETS = (AWS, "hunter2secret", JWT, "supersecretcookie")


@pytest.fixture(autouse=True)
def _hermetic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No developer ``BUGHUNTER_*`` (the breaker default is ARMED), isolated HOME/XDG, cwd under
    ``tmp_path``: a hermetic, network-free, model-free run."""
    for var in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)


# === rig: a REAL guard + a REAL HttpClient on httpx.MockTransport =============================

def make_guard(assets: tuple[str, ...] = (HOST,), *, rps: float = 1000.0,
               clock: Callable[[], float] | None = None) -> ScopeGuard:
    policy = ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=rps)
    return ScopeGuard([detect_scope_asset(a) for a in assets], policy, clock=clock)


Sent = tuple[str, str, bytes]


def make_client(handler: Callable[[httpx.Request], httpx.Response], *,
                assets: tuple[str, ...] = (HOST,), armed: bool = False, rps: float = 1000.0,
                guard: ScopeGuard | None = None,
                clock: Callable[[], float] | None = None) -> tuple[HttpClient, list[Sent]]:
    g = guard if guard is not None else make_guard(assets, rps=rps)
    sent: list[Sent] = []

    def capture(req: httpx.Request) -> httpx.Response:
        sent.append((req.method, str(req.url), req.content))
        return handler(req)

    inner = httpx.Client(transport=httpx.MockTransport(capture), follow_redirects=False)
    client = HttpClient(g, client=inner, sleep=lambda _dt: None,
                        clock=clock or (lambda: 5.0))
    if armed:
        assert client.arm_availability_breaker() is True
    return client, sent


def make_ctx(tmp_path: Path, *, max_tokens: int = 10**9) -> RunCtx:
    raw = tmp_path / "ws" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    return RunCtx(target=TARGET, raw_dir=raw, tool_output_max_tokens=max_tokens,
                  count_tokens=whitespace_token_count)


def body_response(body: bytes, *, status: int = 200,
                  headers: dict[str, str] | None = None) -> Callable[[httpx.Request],
                                                                     httpx.Response]:
    hdrs = {"content-type": "text/html"}
    hdrs.update(headers or {})

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers=hdrs, content=body)

    return handler


def write_art(raw_dir: Path, name: str, body: bytes, *, elapsed: int | None = None) -> str:
    """Write a raw artefact in the http_probe / http_fetch on-disk format (head + ``\\r\\n\\r\\n``
    + body). With ``elapsed`` the synthetic ``X-Bughunter-Elapsed-Ms`` HEAD line is present (an
    http_fetch artefact); without it, an http_probe-shaped artefact (no timing)."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    lines = ["HTTP 200 OK"]
    if elapsed is not None:
        lines.append(f"{ELAPSED_HEADER}: {elapsed}")
    lines.append("content-type: text/html")
    data = "\r\n".join(lines).encode("utf-8") + b"\r\n\r\n" + body
    path = raw_dir / name
    path.write_bytes(data)
    return str(path)


def refs_of(signal: dict[str, Any]) -> list[str]:
    """The cited refs, in the order of the signal: (test, baseline) of each trial."""
    return [v for k, v in signal.items() if k.endswith(("_ref", "_ref_2"))]


def record_pair(ctx: RunCtx, url: str, *refs: str, values: tuple[str, str] = ("b", "a"),
                json_body: bool = False) -> None:
    """VA1: the exchanges of hand-written artefacts, as ``http_fetch`` records them. ``refs``
    alternate (test, baseline) and take ``values`` in turn in the ONE input ``q``. The default
    test value does not carry the marker: the proof then names no param (BH24 / BH25 identities
    stay those of the title)."""
    url = url.split("?", 1)[0]
    for ref, value in zip(refs, itertools.cycle(values), strict=False):
        sent = (SentRequest("POST", url, {"Content-Type": "application/json"},
                            json.dumps({"q": value}).encode()) if json_body
                else SentRequest("GET", f"{url}?{urlencode({'q': value})}", {}, None))
        path = ctx.raw_dir / ref.removeprefix("raw/")     # an absolute ref stays itself
        body = path.read_bytes().split(b"\r\n\r\n", 1)[1]
        ctx.exchanges[str(path.resolve())] = Exchange(
            sent, 200, len(body), hashlib.sha256(body).hexdigest(), 1)


# === I661 http_fetch: benign, bounded, scrubbed, scope-guarded ================================

def test_i661_a_contract_shape() -> None:
    ft = HttpFetch(make_client(body_response(b"ok"))[0])
    assert ft.name == "http_fetch" and ft.category == "ACTIVE_SCANNING"
    assert callable(ft.run)


def test_i661_b_returns_the_body_unlike_http_probe(tmp_path: Path) -> None:
    body = b"<html><body>landing zone zqx&quot;zqx&lt;zqx&gt;</body></html>"
    client, _ = make_client(body_response(body))
    ctx = make_ctx(tmp_path)
    res = HttpFetch(client).run({"url": f"{TARGET}/p?q={MARKER}"}, make_guard(), ctx)
    assert "landing zone" in res.summary  # http_fetch RENDERS the body; http_probe never does
    assert res.facts["bytes"] == len(body) and res.facts["body_truncated"] is False


def test_i661_c_body_over_64_kib_is_truncated_but_the_raw_is_complete(tmp_path: Path) -> None:
    body = b"A" * (FETCH_BODY_MAX + 4096)
    client, _ = make_client(body_response(body))
    ctx = make_ctx(tmp_path)
    res = HttpFetch(client).run({"url": f"{TARGET}/big"}, make_guard(), ctx)
    assert res.truncated is True and res.facts["body_truncated"] is True
    rendered_body = res.summary.split("\n\nbody:\n", 1)[1]
    assert len(rendered_body) <= FETCH_BODY_MAX  # bounded at the byte level before the token cap
    assert Path(res.raw_ref).read_bytes().split(b"\r\n\r\n", 1)[1] == body  # raw stays COMPLETE


def test_i661_d_secrets_in_the_body_are_scrubbed_in_the_summary(tmp_path: Path) -> None:
    body = (f"<p>key {AWS} here</p><p>password=hunter2secret</p>"
            f"<p>jwt {JWT}</p>").encode()
    client, _ = make_client(body_response(body, headers={"set-cookie": "SID=supersecretcookie"}))
    ctx = make_ctx(tmp_path)
    res = HttpFetch(client).run({"url": f"{TARGET}/leak"}, make_guard(), ctx)
    for seed in SECRETS:
        assert seed not in res.summary, seed


def test_i661_e_out_of_scope_and_action_shaped_urls_are_refused_by_the_guard(
        tmp_path: Path) -> None:
    client, sent = make_client(body_response(b"ok"))
    ctx = make_ctx(tmp_path)
    with pytest.raises(ScopeViolation) as oos:
        HttpFetch(client).run({"url": "https://evil.test/x"}, make_guard(), ctx)
    assert oos.value.decision.reason == "OUT_OF_SCOPE"
    with pytest.raises(ScopeViolation) as act:
        HttpFetch(client).run({"url": f"{TARGET}/delete"}, make_guard(), ctx)
    assert act.value.decision.reason == "UNSAFE_ACTION"
    assert sent == []  # nothing left this client: the guard refused before the transport


def test_i661_e_quarantined_origin_raises_origin_quarantined(tmp_path: Path) -> None:
    client, sent = make_client(body_response(b"ok", status=429), armed=True)
    ctx = make_ctx(tmp_path)
    ft = HttpFetch(client)
    for _ in range(8):  # 8 of 8 responses are 429: the origin crosses the S18-D threshold
        assert ft.run({"url": f"{TARGET}/p"}, make_guard(), ctx).facts["status"] == 429
    with pytest.raises(OriginQuarantined):
        ft.run({"url": f"{TARGET}/p"}, make_guard(), ctx)
    assert len(sent) == 8  # the quarantined request was never sent


def test_i661_f_the_rps_budget_governs_http_fetch_like_http_probe(tmp_path: Path) -> None:
    # frozen guard clock => the guard's limiter saturates after the budget; the client's own
    # pacer never blocks (its clock advances), so the 6th presents and the guard DENIES it.
    counter = iter(range(1, 10**6))
    guard = make_guard(rps=5, clock=lambda: 1000.0)
    client, _ = make_client(body_response(b"ok"), guard=guard, clock=lambda: next(counter))
    ctx = make_ctx(tmp_path)
    ft = HttpFetch(client)
    for _ in range(5):
        assert ft.run({"url": f"{TARGET}/p"}, guard, ctx).facts["status"] == 200
    with pytest.raises(ScopeViolation) as rl:
        ft.run({"url": f"{TARGET}/p"}, guard, ctx)
    assert rl.value.decision.reason == "RATE_LIMITED"


def test_i661_g_get_only_benign_no_request_body_and_elapsed_header_on_disk(
        tmp_path: Path) -> None:
    client, sent = make_client(body_response(b"<html>ok</html>"))
    ctx = make_ctx(tmp_path)
    res = HttpFetch(client).run({"url": f"{TARGET}/p?q={MARKER}"}, make_guard(), ctx)
    assert sent and all(method == "GET" and content == b"" for method, _url, content in sent)
    raw = Path(res.raw_ref).read_bytes()
    head = raw.split(b"\r\n\r\n", 1)[0]
    assert f"{ELAPSED_HEADER}:".encode() in head  # timing verifier can re-read the elapsed line


# === I662 / I663 verify_finding_signal: the central ACCEPT / REFUSE anti-FP duo ===============

def _refl_signal(raw: Path, *, resp_body: bytes, base_body: bytes,
                 marker: str = MARKER) -> dict[str, Any]:
    return {"kind": "marker_raw_reflection", "marker": marker,
            "response_ref": write_art(raw, "resp.http", resp_body),
            "baseline_ref": write_art(raw, "base.http", base_body)}


def test_i662_marker_accept_when_raw_in_response_and_absent_from_baseline(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = _refl_signal(raw, resp_body=f"<a title={MARKER}>x</a>".encode(),
                       base_body=b"<a title=clean>x</a>")
    vr = verify_finding_signal(sig, raw)
    assert vr.ok is True and vr.request_ref == vr.response_ref
    assert Path(vr.response_ref).resolve().is_relative_to(raw.resolve())
    assert MARKER not in vr.diff and all(s not in vr.diff for s in SECRETS)  # basenames only


def test_i663_marker_refuse_when_also_in_baseline_the_hallucination_guard(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = _refl_signal(raw, resp_body=f"<a title={MARKER}>x</a>".encode(),
                       base_body=f"<a>{MARKER} was already here</a>".encode())
    vr = verify_finding_signal(sig, raw)
    assert vr.ok is False and "baseline" in vr.reason  # attacker did NOT introduce it


def test_i663_marker_refuse_when_absent_from_response(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = _refl_signal(raw, resp_body=b"<a>escaped zqx&quot;zqx</a>", base_body=b"clean")
    vr = verify_finding_signal(sig, raw)
    assert vr.ok is False and "not present" in vr.reason


@pytest.mark.parametrize("marker", ["", "z" * (MARKER_MAX + 1)], ids=["empty", "too-long"])
def test_i663_marker_refuse_on_empty_or_oversized_marker(marker: str, tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = _refl_signal(raw, resp_body=marker.encode() + b"x", base_body=b"clean", marker=marker)
    assert verify_finding_signal(sig, raw).ok is False


@pytest.mark.parametrize("ref", ["response_ref", "baseline_ref"])
def test_i663_marker_refuse_on_ref_missing_non_file_or_path_escape(
        ref: str, tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    good = _refl_signal(raw, resp_body=f"<a title={MARKER}>x</a>".encode(), base_body=b"clean")
    outside = tmp_path / "outside.http"  # a real file OUTSIDE raw_dir (anti path-escape)
    write_art(tmp_path, "outside.http", f"{MARKER}".encode())
    for bad in (None, str(raw), "/etc/passwd", "../../etc/passwd", str(outside)):
        sig = {**good, ref: bad}
        vr = verify_finding_signal(sig, raw)
        assert vr.ok is False, (ref, bad)  # str(raw) is a dir => not a file; others escape/absent


def _bool_signal(raw: Path, lengths: tuple[int, int, int, int]) -> dict[str, Any]:
    t1, f1, t2, f2 = lengths
    return {"kind": "boolean_differential",
            "true_ref": write_art(raw, "t1.http", b"T" * t1),
            "false_ref": write_art(raw, "f1.http", b"F" * f1),
            "true_ref_2": write_art(raw, "t2.http", b"T" * t2),
            "false_ref_2": write_art(raw, "f2.http", b"F" * f2)}


def test_i662_boolean_accept_when_both_trials_differ_with_consistent_sign(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    vr = verify_finding_signal(_bool_signal(raw, (30, 10, 40, 12)), raw)  # TRUE longer in both
    assert vr.ok is True and "dir=+" in vr.diff


def test_i663_boolean_refuse_when_a_trial_collapses(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = {"kind": "boolean_differential",  # trial 1: TRUE body == FALSE body byte for byte
           "true_ref": write_art(raw, "t1.http", b"SAME" * 5),
           "false_ref": write_art(raw, "f1.http", b"SAME" * 5),
           "true_ref_2": write_art(raw, "t2.http", b"T" * 40),
           "false_ref_2": write_art(raw, "f2.http", b"F" * 12)}
    vr = verify_finding_signal(sig, raw)
    assert vr.ok is False and "collapsed" in vr.reason


def test_i663_boolean_refuse_when_delta_sign_is_zero(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    # same length, different content so neither trial collapses, but the len-delta sign is 0
    sig = {"kind": "boolean_differential",
           "true_ref": write_art(raw, "t1.http", b"AB"),
           "false_ref": write_art(raw, "f1.http", b"CD"),
           "true_ref_2": write_art(raw, "t2.http", b"ABCD"),
           "false_ref_2": write_art(raw, "f2.http", b"WXYZ")}
    vr = verify_finding_signal(sig, raw)
    assert vr.ok is False and "zero" in vr.reason


def test_i663_boolean_refuse_when_directions_disagree(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    vr = verify_finding_signal(_bool_signal(raw, (30, 10, 10, 30)), raw)  # + then -
    assert vr.ok is False and "inconsistent" in vr.reason


def test_i663_boolean_refuse_when_a_ref_is_missing_or_outside(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = {**_bool_signal(raw, (30, 10, 40, 12)), "true_ref_2": "/etc/passwd"}
    assert verify_finding_signal(sig, raw).ok is False


def _timing_signal(raw: Path, deltas: tuple[int, int, int, int],
                   min_delta: Any = 500) -> dict[str, Any]:
    s1, f1, s2, f2 = deltas
    return {"kind": "timing_differential", "min_delta_ms": min_delta,
            "slow_ref": write_art(raw, "s1.http", b"x", elapsed=s1),
            "fast_ref": write_art(raw, "q1.http", b"x", elapsed=f1),
            "slow_ref_2": write_art(raw, "s2.http", b"x", elapsed=s2),
            "fast_ref_2": write_art(raw, "q2.http", b"x", elapsed=f2)}


def test_i662_timing_accept_when_slow_minus_fast_meets_threshold_in_both(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    vr = verify_finding_signal(_timing_signal(raw, (700, 50, 900, 120), 500), raw)
    assert vr.ok is True and "500 ms" in vr.diff


def test_i663_timing_refuse_when_an_artifact_lacks_the_elapsed_header(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    sig = _timing_signal(raw, (700, 50, 900, 120), 500)
    sig["fast_ref"] = write_art(raw, "probe.http", b"x")  # http_probe artefact: no elapsed line
    vr = verify_finding_signal(sig, raw)
    assert vr.ok is False and "elapsed" in vr.reason


def test_i663_timing_refuse_when_delta_below_threshold(tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    vr = verify_finding_signal(_timing_signal(raw, (700, 50, 300, 120), 500), raw)  # trial 2 < 500
    assert vr.ok is False and "below" in vr.reason


@pytest.mark.parametrize("min_delta", [0, -5, True, 1.5], ids=["zero", "neg", "bool", "float"])
def test_i663_timing_refuse_on_non_positive_or_non_int_threshold(
        min_delta: Any, tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    vr = verify_finding_signal(_timing_signal(raw, (700, 50, 900, 120), min_delta), raw)
    assert vr.ok is False and "positive int" in vr.reason


@pytest.mark.parametrize("signal", [
    {"kind": "sqli_oracle"}, {"kind": None}, {}, {"kind": "marker_raw_reflection"}],
    ids=["unknown", "none", "missing", "no-fields"])
def test_i663_unknown_or_malformed_kind_refuses_with_a_reason(
        signal: dict[str, Any], tmp_path: Path) -> None:
    raw = make_ctx(tmp_path).raw_dir
    vr = verify_finding_signal(signal, raw)
    assert isinstance(vr, VerifyResult) and vr.ok is False and vr.reason


# === I662 / I663 / I664 emit_finding: ACCEPT draft vs REFUSE / self-confirm never =============

def emit_env(tmp_path: Path) -> tuple[EmitFinding, Memory, ScopeGuard, RunCtx]:
    ws = tmp_path / "ws"
    memory = Memory(ws)
    ctx = RunCtx(target=TARGET, raw_dir=ws / "raw", tool_output_max_tokens=10**9,
                 count_tokens=whitespace_token_count)
    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    return EmitFinding(memory), memory, make_guard(), ctx


def base_args(**over: Any) -> dict[str, Any]:
    args: dict[str, Any] = {"title": "Reflected marker survives raw in attribute context",
                            "url": f"{TARGET}/page", "family": "xss", "severity": "MEDIUM",
                            "wstg": ["WSTG-INPV-01"], "cwe": ["CWE-79"],
                            "repro_steps": ["http_fetch the url with the inert marker"]}
    args.update(over)
    return args


def test_i662_emit_accepts_a_verified_marker_and_writes_exactly_one_draft(
        tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    sig = _refl_signal(ctx.raw_dir, resp_body=f"<a title={MARKER}>x</a>".encode(),
                       base_body=b"clean")
    record_pair(ctx, f"{TARGET}/page", *refs_of(sig))
    # a DISTINCT, recognizable agent-supplied title: it must NEVER leak into evidence.diff
    title = "ZZTITLEMARK agent supplied prose"
    res = emit.run(base_args(title=title, signal=sig), guard, ctx)
    assert res.facts["accepted"] is True
    (finding,) = memory.findings()
    assert finding.status == "draft" and finding.validator is None  # NEVER self-confirmed
    assert finding.evidence.captured is True
    primary = finding.evidence.request_ref
    assert primary == finding.evidence.response_ref == res.raw_ref == sig["response_ref"]
    (hyp,) = memory.hypotheses()
    (ep,) = memory.endpoints()
    assert hyp.state == "open" and finding.hypothesis_id == hyp.id and hyp.endpoint_id == ep.id
    # I662(d) — evidence.diff is the VERIFIER's deterministic output, NOT any agent-supplied
    # field (kills M4c: evidence.diff=redact(title) instead of redact(vr.diff)): it carries the
    # verifier's kind label + the cited artefact basenames, and never the agent's title.
    diff = finding.evidence.diff
    assert diff.startswith("marker_raw_reflection:")
    assert Path(sig["response_ref"]).name in diff and Path(sig["baseline_ref"]).name in diff
    assert "ZZTITLEMARK" not in diff and finding.title != diff
    assert diff == res.facts["diff"]  # the summary/facts echo the same verifier text


@pytest.mark.parametrize("kind", ["marker_raw_reflection", "boolean_differential",
                                  "timing_differential"])
def test_i662_emit_accepts_each_verified_signal_kind(kind: str, tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    raw = ctx.raw_dir
    if kind == "marker_raw_reflection":
        sig = _refl_signal(raw, resp_body=f"<a title={MARKER}>x</a>".encode(), base_body=b"clean")
    elif kind == "boolean_differential":
        sig = _bool_signal(raw, (30, 10, 40, 12))
    else:
        sig = _timing_signal(raw, (700, 50, 900, 120), 500)
    record_pair(ctx, f"{TARGET}/page", *refs_of(sig))
    assert emit.run(base_args(signal=sig), guard, ctx).facts["accepted"] is True
    assert len(memory.findings()) == 1


def test_i663_emit_refuses_a_hallucinated_finding_and_writes_nothing(tmp_path: Path) -> None:
    """The central FP test: the marker is NOT raw in the response (only escaped), so the
    deterministic verifier REFUSES and NO draft is written — the hunter cannot assert."""
    emit, memory, guard, ctx = emit_env(tmp_path)
    sig = _refl_signal(ctx.raw_dir, resp_body=b"<a>escaped &quot;&lt;</a>", base_body=b"clean")
    res = emit.run(base_args(signal=sig), guard, ctx)
    assert res.facts["accepted"] is False and res.raw_ref == "" and res.facts["reason"]
    assert memory.findings() == [] and not memory.findings_path.exists()


def test_i663_emit_refuses_when_marker_is_in_the_baseline(tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    sig = _refl_signal(ctx.raw_dir, resp_body=f"<a title={MARKER}>x</a>".encode(),
                       base_body=f"{MARKER} pre-existing".encode())
    assert emit.run(base_args(signal=sig), guard, ctx).facts["accepted"] is False
    assert memory.findings() == []


@pytest.mark.parametrize("over", [
    {"title": ""}, {"title": "   "}, {"url": ""}, {"url": "   "}],
    ids=["blank-title", "ws-title", "blank-url", "ws-url"])
def test_i664_emit_raises_valueerror_on_missing_or_malformed_structure(
        over: dict[str, Any], tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    with pytest.raises(ValueError):
        emit.run(base_args(**over), guard, ctx)
    assert memory.findings() == []  # structural refusal => no draft


# S19-FIX-EVIDENCE-HANDLE (PLAN v1.78.1, I672): the 4 malformed-`signal` cases formerly RAISED
# (their guidance was cut to 160 chars by react's _ERROR_EXCERPT); they now return a REFUSED
# result carrying the full guidance — still NO draft, NO ledger write.
@pytest.mark.parametrize("over", [
    {"signal": {"kind": "nope"}}, {"signal": {}}, {"signal": "notamapping"}, {"signal": 5}],
    ids=["bad-kind", "no-kind", "signal-str", "signal-int"])
def test_i664_emit_refuses_on_malformed_signal_and_writes_no_draft(
        over: dict[str, Any], tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    res = emit.run(base_args(**over), guard, ctx)
    assert res.facts["accepted"] is False and res.raw_ref == "" and res.facts["reason"]
    assert memory.findings() == [] and not memory.findings_path.exists()


def test_i664_emit_scrubs_secrets_in_title_and_repro_steps(tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    sig = _refl_signal(ctx.raw_dir, resp_body=f"<a title={MARKER}>x</a>".encode(),
                       base_body=b"clean")
    record_pair(ctx, f"{TARGET}/page", *refs_of(sig))
    args = base_args(title=f"leak {AWS}", repro_steps=[f"send password=hunter2secret and {JWT}"],
                     signal=sig)
    assert emit.run(args, guard, ctx).facts["accepted"] is True
    persisted = memory.findings_path.read_text(encoding="utf-8")
    for seed in SECRETS:
        assert seed not in persisted, seed


# === I665 MCP surface OCTET POUR OCTET ========================================================

def _names(specs: list[Any]) -> list[str]:
    return [s.name for s in specs]


def test_i665_catalogs_and_runtime_tools_keep_the_mcp_surface() -> None:
    assert _names(tool_specs()) == ["http_probe"] and tool_specs() == [_HTTP_PROBE]
    assert _names(hunter_tool_specs()) == ["http_probe", "http_fetch", "emit_finding"]
    assert {"http_fetch", "emit_finding"}.isdisjoint(_names(all_tool_specs()))
    client, _ = make_client(body_response(b"ok"))
    tools, specs = build_runtime_tools(client, SessionStore())  # positional, like mcp/runtime.py
    for advertised in (tools, _names(specs)):
        assert "http_fetch" not in advertised and "emit_finding" not in advertised
    p0_tools = build_tools(client)
    assert "http_fetch" not in p0_tools and "emit_finding" not in p0_tools


def _git_show(ref: str, rel: str) -> str | None:
    try:
        r = subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=REPO, capture_output=True,
                           timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.decode("utf-8") if r.returncode == 0 else None


def _top_def(source: str, name: str) -> ast.AST:
    (node,) = [n for n in ast.parse(source).body
               if isinstance(n, ast.FunctionDef | ast.ClassDef) and n.name == name]
    return node


def test_i665_registry_frozen_functions_are_ast_identical_to_the_base() -> None:
    base_src = _git_show(BASE, "src/bughunter/orchestrator/tools_registry.py")
    if base_src is None:
        pytest.skip("git history unavailable: the content checks above are the guard")
    now_src = REGISTRY_PY.read_text(encoding="utf-8")
    # BH73 (PLAN §BH73.13): the 11 probes are built by the local ``probe``, which confines them;
    # everything else is still AST-identical, and their number is exact (behaviour: I1075).
    (local,) = [n for n in ast.walk(ast.parse(now_src))
                if isinstance(n, ast.FunctionDef) and n.name == "probe"]
    lines = now_src.splitlines(keepends=True)
    now_src = "".join(lines[:local.lineno - 1] + lines[local.end_lineno:])
    now_src, probes = re.subn(r"\bprobe\((\w+Probe)\)", r"\1(http, sessions)", now_src)
    assert probes == 11
    for name in ("tool_specs", "all_tool_specs", "build_runtime_tools", "build_tools"):
        assert ast.dump(_top_def(now_src, name)) == ast.dump(_top_def(base_src, name)), name


def test_i665_mcp_and_xbow_untouched() -> None:
    if _git_show(BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    diff = subprocess.run(["git", "diff", "--quiet", BASE, "--", "src/bughunter/mcp",
                           # BH38 (PLAN §BH38.7): per-FILE, compensated by I1023
                           # BH73 (PLAN §BH73.13): xbow_solver.py too, compensated by I1082
                           ":(exclude)src/bughunter/mcp/runtime.py"],  # CC1 (PLAN §CC1.8): I798
                          cwd=REPO, capture_output=True, check=False)
    assert diff.returncode == 0


# === I666 free-hunt wiring (seam inspection; no live model) ===================================

def _run_react_call_in_cmd_hunt() -> ast.Call:
    cmd_hunt = _top_def(CLI_PY.read_text(encoding="utf-8"), "cmd_hunt")
    calls = [n for n in ast.walk(cmd_hunt)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id == "run_react"]
    (call,) = calls  # the single free-fallback run_react call (verticals/auto never reach here)
    return call


def test_i666_free_fallback_serves_both_tools_and_advertises_hunter_catalog() -> None:
    call = _run_react_call_in_cmd_hunt()
    kw = {k.arg: k.value for k in call.keywords}
    # the advertised catalog is hunter_tool_specs()
    specs = kw["tool_specs"]
    assert isinstance(specs, ast.Call) and isinstance(specs.func, ast.Name)
    assert specs.func.id == "hunter_tool_specs"
    # BH73 (PLAN §BH73.7): the two http eyes are now built by ``model_hunt_eyes`` (so the opted
    # identity can be carried), **-unpacked into the tools dict; the ONLY literal key left is
    # emit_finding -> EmitFinding. The model_hunt_eyes call pins the exact eye wiring
    # (http, deps.tools['http_probe'], carrier); no capability is removed.
    tools = kw["tools"]
    assert isinstance(tools, ast.Dict)
    served = {ast.literal_eval(k): v for k, v in zip(tools.keys, tools.values, strict=True)
              if isinstance(k, ast.Constant)}
    ctors = {name: v.func.id for name, v in served.items()
             if isinstance(v, ast.Call) and isinstance(v.func, ast.Name)}
    assert ctors == {"emit_finding": "EmitFinding"}  # the only literal-keyed tool
    assert len(tools.keys) == 2  # BH73 (PLAN §BH73.13): no ``**deps.tools`` any more
    # the eyes come from a single **-unpack of model_hunt_eyes(http, deps.tools['http_probe'],
    # carrier); the ** entries are the dict values whose key is None.
    unpacked = [v for k, v in zip(tools.keys, tools.values, strict=True) if k is None]
    eyes = [v for v in unpacked
            if isinstance(v, ast.Call) and isinstance(v.func, ast.Name)
            and v.func.id == "model_hunt_eyes"]
    assert len(eyes) == 1
    assert [ast.unparse(a) for a in eyes[0].args] == [
        "http", "deps.tools['http_probe']", "carrier"]


def _all_imports(source: str) -> list[str]:
    out: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            out += [f"{'.' * node.level}{node.module or ''}.{a.name}" for a in node.names]
        elif isinstance(node, ast.Import):
            out += [a.name for a in node.names]
    return out


def test_i666_cli_imports_the_tools_and_drops_the_bare_tool_specs() -> None:
    imports = _all_imports(CLI_PY.read_text(encoding="utf-8"))
    # BH73 (PLAN §BH73.7): the eyes are built by model_hunt_eyes, so cli.py imports it (+ its
    # opt-in resolver / sentinel / error) instead of HttpFetch directly (HttpFetch now lives
    # only inside identity_carrier.model_hunt_eyes, §BH73.5).
    assert "bughunter.tools.identity_carrier.model_hunt_eyes" in imports
    assert "bughunter.tools.identity_carrier.resolve_identity_carrier" in imports
    assert "bughunter.tools.identity_carrier.NO_IDENTITY" in imports
    assert "bughunter.tools.identity_carrier.IdentityOptInError" in imports
    assert "bughunter.tools.emit_finding.EmitFinding" in imports
    assert "bughunter.orchestrator.tools_registry.hunter_tool_specs" in imports
    assert "bughunter.orchestrator.tools_registry.tool_specs" not in imports  # free hunt only


# === I667 regression: the deterministic auto-hunt path is INTACT ==============================

def test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base() -> None:
    if _git_show(BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    paths = [f"src/bughunter/orchestrator/{m}.py"
             for m in ("autohunt", "pipeline", "react", "verticals")]
    paths += ["tests/golden", "tests/fixtures", "tests/conftest.py",
              # MH1 (PLAN §MH1.8): per-FILE, compensated by I715
              ":(exclude)src/bughunter/orchestrator/autohunt.py",
              # PC1 (PLAN §PC1.7): per-FILE, compensated by I783
              ":(exclude)src/bughunter/orchestrator/react.py",
              # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
              ":(exclude)src/bughunter/orchestrator/pipeline.py",
              # GUIDE1 (PLAN §GUIDE1.7): per-FILE, compensated by I824 (2nd-account IDOR synthesis)
              ":(exclude)src/bughunter/orchestrator/verticals.py",
              # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
              ":(exclude)tests/golden/routing_single_card.json",
              ":(exclude)tests/golden/burp_off.json",
              ":(exclude)tests/golden/pipeline_idor_orchestration.json",
              ":(exclude)tests/golden/campaign_report.md",
              ":(exclude)tests/golden/campaign_report.json",
              # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
              ":(exclude)tests/golden/s4_state_files.json"]
    diff = subprocess.run(["git", "diff", "--quiet", BASE, "--", *paths], cwd=REPO,
                          capture_output=True, check=False)
    assert diff.returncode == 0


def test_i667_auto_path_runtime_tools_never_advertise_the_toolbelt() -> None:
    # build_runtime_tools is the auto / vertical tool factory; it must never carry the two tools
    client, _ = make_client(body_response(b"ok"))
    for kwargs in ({}, dict.fromkeys(
            ("include_cmdi", "include_csrf", "include_xss", "include_sqli", "include_ssti",
             "include_open_redirect", "include_cors", "include_path_traversal",
             "include_nosqli", "include_jwt"), True)):
        tools, specs = build_runtime_tools(client, SessionStore(), **kwargs)
        assert {"http_fetch", "emit_finding"}.isdisjoint(set(tools) | set(_names(specs)))


# === I668 escalation reuse (@1 intact) / I661 benign quarantine already covered ===============

def test_i668_escalation_package_untouched() -> None:
    if _git_show(BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    diff = subprocess.run(["git", "diff", "--quiet", BASE, "--", "src/bughunter/escalation"],
                          cwd=REPO, capture_output=True, check=False)
    assert diff.returncode == 0


# === I669 static form and perimeter ===========================================================

NEW_FILES = ("tools/recon/http_fetch.py", "tools/finding_verifier.py", "tools/emit_finding.py")


def test_i669_new_files_have_no_escalation_coupling_nor_vuln_import() -> None:
    for rel in NEW_FILES:
        text = (SRC / rel).read_text(encoding="utf-8")
        assert "escalat" not in text, rel  # no import, no reason_code, no emitter reference
        assert "bughunter.escalation" not in text and "bughunter.tools.vuln" not in text, rel


def test_i669_registry_adds_no_new_escalat_substring() -> None:
    # the SOLE occurrence of "escalat" is the PRE-EXISTING "depth-escalating" of path_traversal.
    text = REGISTRY_PY.read_text(encoding="utf-8")
    assert text.count("escalat") == 1 and "depth-escalating" in text


def test_i669_tools_vuln_is_untouched_and_diff_stat_is_the_declared_set() -> None:
    if _git_show(BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    vuln = subprocess.run(["git", "diff", "--quiet", BASE, "--", "src/bughunter/tools/vuln",
                           # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
                           ":(exclude)src/bughunter/tools/vuln/cmdi_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/cors_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/idor_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/jwt_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/nosqli_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/open_redirect_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/path_traversal_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/sqli_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/ssti_probe.py",
                           ":(exclude)src/bughunter/tools/vuln/xss_probe.py",
                           # BH84 (PLAN §BH84.5): per-FILE, compensated by I1133
                           ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
                           ],
                          cwd=REPO, capture_output=True, check=False)
    assert vuln.returncode == 0
    names = subprocess.run(["git", "diff", "--name-only", BASE], cwd=REPO, capture_output=True,
                           check=False)
    changed = set(names.stdout.decode("utf-8").split())
    allowed = {
        "PLAN.md", "src/bughunter/tools/recon/http_fetch.py", "src/bughunter/tools/emit_finding.py",
        "src/bughunter/tools/finding_verifier.py", "src/bughunter/orchestrator/tools_registry.py",
        "src/bughunter/cli.py", "tests/test_hunter_toolbelt.py",
        "tests/test_escalation_notebook.py", "tests/test_escalation_availability.py",
        "tests/test_availability_breaker.py", "src/bughunter/AGENTS.md",
        # S19-B-BENIGN-POST (PLAN §S19B.7): cmd_hunt's lazy escalation imports made I601 (the
        # escalation-caller enumeration in test_escalation_emit.py) stale; the eval-engineer
        # updated it to add cmd_hunt (set stays exact). Ripple un-enumerated in §S19B.9.
        "tests/test_escalation_emit.py",
        # T1 (PLAN §T1.6): per-FILE, compensated by I688
        "src/bughunter/security/scope.py", "src/bughunter/config.py",
        "tests/test_scope_identity.py",
        # T1.10 (PLAN §T1.10(E)): README.md compensated by I688 (exact block)
        "README.md",
        # T2 (PLAN §T2.8): per-FILE, compensated by I701
        "tests/test_scope_asset_types.py",
        # MH1 (PLAN §MH1.8): per-FILE, compensated by I715
        "src/bughunter/tools/recon/external.py", "src/bughunter/orchestrator/recon_pipeline.py",
        "src/bughunter/orchestrator/autohunt.py", "tests/test_multihost_fanout.py",
        "tests/test_recon_orchestration.py", "tests/test_escalation_wiring.py",
        # RF1 (PLAN §RF1.8): per-FILE, compensated by I729
        "tests/test_recon_follow_redirects.py", "tests/test_recon_signals_e2e.py",
        # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
        "src/bughunter/memory/ledger.py", "src/bughunter/memory/views.py",
        "src/bughunter/campaign/report.py", "tests/test_multihost_dedup.py",
        "tests/test_notebook.py", "tests/golden/routing_single_card.json",
        "tests/golden/burp_off.json", "tests/golden/pipeline_idor_orchestration.json",
        "tests/golden/campaign_report.md", "tests/golden/campaign_report.json",
        # BH25 (PLAN §BH25.9): per-FILE, compensated by I755
        "tests/test_finding_idempotency.py", "tests/test_equiv_cmdi.py",
        "tests/test_equiv_csrf.py", "tests/test_equiv_sqli.py", "tests/test_equiv_xss.py",
        "tests/test_kill_late.py", "tests/test_llm_stop.py",
        # HL1 (PLAN §HL1.6): per-FILE, compensated by I770
        "tests/test_recon_httpx_accept.py", "tests/test_recon_httpx_signals.py",
        "tests/test_recon_isolation.py", "tests/test_recon_s6_2_tooling.py",
        # PC1 (PLAN §PC1.7): per-FILE, compensated by I783
        "src/bughunter/eval/logger.py", "src/bughunter/llm/anthropic_provider.py",
        "src/bughunter/llm/provider.py", "src/bughunter/orchestrator/react.py",
        "tests/test_prompt_caching.py",
        # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
        "src/bughunter/llm/cost.py", "src/bughunter/llm/halting.py",
        "src/bughunter/llm/model_card.py", "src/bughunter/orchestrator/pipeline.py",
        "src/bughunter/orchestrator/run_control.py", "src/bughunter/training/export.py",
        *(f"{d}/claude-{n}.yaml" for d in ("models", "src/bughunter/models")
          for n in ("haiku", "opus", "sonnet")),
        "packaging/systemd/README.md", "tests/test_partial_refused.py",
        "tests/test_cost_control.py",
        # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
        "src/bughunter/memory/replay.py",
        "src/bughunter/tools/proof.py",
        "src/bughunter/tools/replay.py",
        "src/bughunter/tools/base.py",
        "src/bughunter/tools/recon/http_probe.py",
        "src/bughunter/tools/vuln/cmdi_probe.py",
        "src/bughunter/tools/vuln/cors_probe.py",
        "src/bughunter/tools/vuln/idor_probe.py",
        "src/bughunter/tools/vuln/jwt_probe.py",
        "src/bughunter/tools/vuln/nosqli_probe.py",
        "src/bughunter/tools/vuln/open_redirect_probe.py",
        "src/bughunter/tools/vuln/path_traversal_probe.py",
        "src/bughunter/tools/vuln/sqli_probe.py",
        "src/bughunter/tools/vuln/ssti_probe.py",
        "src/bughunter/tools/vuln/xss_probe.py",
        "src/bughunter/tools/http.py",
        "tests/test_replayable_evidence.py",
        # GUIDE1 (PLAN §GUIDE1.7/.8): operator context + lead prioritisation + 2nd-account IDOR.
        "src/bughunter/orchestrator/context.py", "src/bughunter/orchestrator/verticals.py",
        "src/bughunter/notebook/scoring.py", "src/bughunter/agents/base.py",
        "tests/test_hunt_guidance.py", "tests/test_step_budget.py",
        # VA1 (PLAN §VA1.7), compensated by I838
        "tests/test_verifier_attribution.py",
        # BH52 (PLAN §BH52.6): per-FILE, compensated by I845
        "tests/test_recon_katana_accept.py", "tests/test_recon_katana_jsonl.py",
        # BH61 (PLAN §BH61.6): the NEW auto-hunt JSON-body-variant test; autohunt.py and
        # ledger.py are already allowed (MH1/BH24). test_availability_breaker.py is listed above.
        "tests/test_autohunt_json_body_variant.py",
        # BH62 (PLAN §BH62.6): the NEW nosqli-group test; nosqli_probe.py/autohunt.py/pipeline.py/
        # verticals.py and test_escalation_wiring.py/test_availability_breaker.py already allowed.
        "tests/test_nosqli_group.py",
        # BH63 (PLAN §BH63.6): the NEW body-candidate-params test; autohunt.py and
        # test_escalation_wiring.py/test_availability_breaker.py already allowed.
        "tests/test_nosqli_body_candidates.py",
        # BH65 (PLAN §BH65.6): the NEW surface-triage test, and the importer (compensated by I892)
        "src/bughunter/integrations/burp_mcp/importer.py",
        "tests/test_recon_surface_triage.py",
        # BH26 (PLAN §BH26.6): per-FILE, compensated by I929
        "src/bughunter/notebook/leads.py", "tests/test_notebook_leads.py",
        # BH68 (PLAN §BH68.7): per-FILE, compensated by I943
        "src/bughunter/security/scope_guard.py", "src/bughunter/notebook/writer.py",
        "tests/test_scope_port_exclusion.py",
        # BH69 (PLAN §BH69.3): the parallel gate (dev dependency + check.sh), compensated by I946
        "pyproject.toml", "uv.lock", "scripts/check.sh",
        # BH60 (PLAN §BH60.6): per-FILE, compensated by I957
        "tests/test_recon_ffuf_accept.py", "tests/test_recon_nmap_ffuf.py",
        # BH70 (PLAN §BH70.6): per-FILE, compensated by I964
        "tests/test_recon_ffuf_calibration.py",
        # BH67 (PLAN §BH67.6): per-FILE, compensated by I975
        "tests/test_scope_ip_cidr.py", "tests/test_scope_ipv6.py",
        # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
        "tests/test_campaign_recon_parity.py", "tests/test_campaign_routing.py",
        "tests/test_burp_off_golden.py", "tests/test_routing_single_card_golden.py",
        "tests/test_cli_routing.py", "tests/test_s4_disk_footprint.py",
        "tests/golden/s4_state_files.json",
        # BH38 (PLAN §BH38.7): per-FILE, compensated by I1023
        "src/bughunter/mcp/runtime.py", "tests/test_recon_time_cap.py",
        # BH31 (PLAN §BH31.5): per-FILE, compensated by I1033
        "tests/test_scope_dropped_visibility.py",
        # BH72 (PLAN §BH72.6): per-FILE, compensated by I1044
        "tests/test_http_total_time.py",
        # BH72 (PLAN §BH72.15): per-FILE, compensated by I1053
        "tests/test_http_tls_trust.py", "tests/test_http_sent_count.py",
        # BH73 (PLAN §BH73.7): the two NEW files; http_fetch.py/http_probe.py/cli.py/README.md
        # are already allowed above. The identity carrier adds no vuln/escalation coupling.
        "src/bughunter/tools/identity_carrier.py", "tests/test_model_hunt_identity.py",
        # BH73 (PLAN §BH73.13): per-FILE, compensated by I1063 (exact list) and I1075-I1087
        "src/bughunter/eval/xbow_solver.py", "tests/_unattended_rig.py", "SHAKEDOWN.md",
        "tests/test_cli_cmdi.py", "tests/test_cli_cors.py", "tests/test_cli_csrf.py",
        "tests/test_cli_idor.py", "tests/test_cli_jwt.py", "tests/test_cli_nosqli.py",
        "tests/test_cli_open_redirect.py", "tests/test_cli_path_traversal.py",
        "tests/test_cli_sqli.py", "tests/test_cli_sqli_second_order.py",
        "tests/test_cli_ssti.py", "tests/test_cli_xss.py", "tests/test_fixed_errors.py",
        "tests/test_halt_engine.py", "tests/test_mcp_server.py", "tests/test_request_journal.py",
        # BH75 (PLAN §BH75.6): per-FILE, compensated by I1099 (exact list)
        "tests/test_accounts_identity_shape.py",
        # BH77 (PLAN §BH77.6): per-FILE, compensated by I1111 (exact list)
        "tests/test_validate_untestable.py",
        # BH78 (PLAN §BH78.6): per-FILE, compensated by I1118 (exact list)
        "tests/test_idor_attribution.py",
        # BH80 (PLAN §BH80.10): per-FILE, compensated by I1118 (exact list)
        "tests/test_scope_refused.py",
        # BH83 (PLAN §BH83.5): per-FILE, the golden's own test
        "tests/test_pipeline_item_equivalence.py",
        # BH84 (PLAN §BH84.5): per-FILE, compensated by I1133
        "src/bughunter/tools/vuln/csrf_probe.py",
        # BH85 (PLAN §BH85.2): the NEW WSTG-lanes package, the 3 lane skills + manifest, the
        # two cli.py additions (cli.py already allowed above), and the tranche's own test.
        "src/bughunter/orchestrator/lanes/__init__.py",
        "src/bughunter/orchestrator/lanes/schema.py",
        "src/bughunter/orchestrator/lanes/registry.py",
        "src/bughunter/orchestrator/lanes/router.py",
        "src/bughunter/orchestrator/lanes/specialist.py",
        "src/bughunter/orchestrator/lanes/dispatcher.py",
        "src/bughunter/orchestrator/lanes/coverage.py",
        "src/bughunter/skills/lanes/_lanes_manifest.json",
        "src/bughunter/skills/lanes/INPV-01/SKILL.md",
        "src/bughunter/skills/lanes/INPV-05/SKILL.md",
        "src/bughunter/skills/lanes/AUTHZ-04/SKILL.md",
        "tests/test_wstg_lanes.py", "tests/test_vuln_class_skills.py",
        # BH90 (PLAN §BH90.x): the 4 NEW lane skills + manifest (manifest already listed above)
        "src/bughunter/skills/lanes/INPV-12/SKILL.md",
        "src/bughunter/skills/lanes/INPV-18/SKILL.md",
        "src/bughunter/skills/lanes/CLNT-07/SKILL.md",
        "src/bughunter/skills/lanes/INPV-05.6/SKILL.md",
        # BH94 (PLAN §BH94.4): per-FILE, compensated by I1188
        "tests/test_hunt_proof_then_error.py",
        # BH97 (PLAN §BH97.4): the NEW facts-None unit assert; pipeline.py/
        # test_hunt_proof_then_error.py/test_idor_attribution.py already allowed above
        "tests/test_pipeline_decide.py",
        # BH92 (PLAN §AGENTS): per-FILE, compensated by I1198
        ".claude/agents/verifier.md", "tests/test_agent_roster.py",
    }
    assert changed <= allowed, changed - allowed


def _iter_src() -> Iterator[Path]:
    for path in SRC.rglob("*.py"):
        if "__pycache__" not in path.parts:
            yield path


def test_i669_toolbelt_symbols_are_defined_in_exactly_one_place() -> None:
    def files_defining(token: str) -> set[str]:
        return {p.relative_to(SRC).as_posix() for p in _iter_src()
                if f"def {token}" in p.read_text(encoding="utf-8")
                or f"class {token}" in p.read_text(encoding="utf-8")}

    assert files_defining("verify_finding_signal") == {"tools/finding_verifier.py"}
    assert files_defining("VerifyResult") == {"tools/finding_verifier.py"}
    assert files_defining("hunter_tool_specs") == {"orchestrator/tools_registry.py"}
    # class HttpFetch / EmitFinding live each in their own module
    assert files_defining("HttpFetch") == {"tools/recon/http_fetch.py"}
    assert files_defining("EmitFinding") == {"tools/emit_finding.py"}


# === S19-FIX-EVIDENCE-HANDLE (PLAN v1.78.1, I670–I674) ========================================
# Field evidence: the agent only sees ToolResult.summary (react feeds it alone into history), so it
# had no valid ref to cite; and a JSON-string `signal` raised. The handle is now the FIRST summary
# line, emit_finding maps it under raw_dir and accepts a JSON-string signal; the UNCHANGED
# verifier stays the authority (these tests never weaken a refusal).

import re  # noqa: E402 - appended tranche section keeps its own imports local

from bughunter.orchestrator.react import _observation  # noqa: E402
from bughunter.tools.base import ToolResult  # noqa: E402
from bughunter.tools.emit_finding import FIELDS_HINT, REF_HINT  # noqa: E402
from bughunter.tools.recon.http_fetch import (  # noqa: E402
    EVIDENCE_REF_PREFIX,
    EvidenceRefTool,
    evidence_handle,
)
from bughunter.tools.recon.http_probe import HttpProbe  # noqa: E402

HANDLE_RE = re.compile(r"^raw/(http_fetch|http_probe)/\d+_\d{6}-[0-9a-f]{8}\.http$")


def reflecting(req: httpx.Request) -> httpx.Response:
    """Reflect the ``q`` query value RAW into an attribute (the field case), else a clean page."""
    q = req.url.params.get("q", "")
    return httpx.Response(200, headers={"content-type": "text/html"},
                          content=f"<html><a title={q}>x</a></html>".encode())


def first_line_handle(observation: str) -> str:
    first, _, _ = observation.partition("\n")
    assert first.startswith(EVIDENCE_REF_PREFIX), first
    return first[len(EVIDENCE_REF_PREFIX):]


def _runner(tool: str, client: HttpClient) -> HttpFetch | EvidenceRefTool:
    """http_fetch, or http_probe wrapped exactly as the free-hunt wiring does."""
    return HttpFetch(client) if tool == "fetch" else HttpFetch.with_evidence_ref(HttpProbe(client))


def hunt_env(tmp_path: Path, *, max_tokens: int = 4096) -> tuple[RunCtx, Memory, EmitFinding]:
    ws = tmp_path / "bughunter_t"
    ctx = RunCtx(target=TARGET, raw_dir=ws / "raw", tool_output_max_tokens=max_tokens,
                 count_tokens=whitespace_token_count)
    ctx.raw_dir.mkdir(parents=True, exist_ok=True)
    memory = Memory(ws)
    return ctx, memory, EmitFinding(memory)


def test_i670_evidence_handle_is_workspace_relative_posix(tmp_path: Path) -> None:
    raw = tmp_path / "bughunter_t" / "raw"
    ref = str(raw / "http_fetch" / "1734_123456-ab12cd34.http")
    assert evidence_handle(ref, raw) == "raw/http_fetch/1734_123456-ab12cd34.http"
    with pytest.raises(ValueError):
        evidence_handle(str(tmp_path / "elsewhere.http"), raw)


@pytest.mark.parametrize("tool", ["fetch", "probe"])
def test_i670_handle_is_first_observation_line_and_resolves_via_emit_finding(
        tool: str, tmp_path: Path) -> None:
    """The exact handle the AGENT sees (first line of the summary AFTER react's _observation gate)
    is cited in emit_finding and resolves to the captured raw file — for http_fetch and for the
    free-hunt-wrapped http_probe alike."""
    ctx, memory, emit = hunt_env(tmp_path)
    client, _ = make_client(reflecting)
    runner = _runner(tool, client)
    name = "http_fetch" if tool == "fetch" else "http_probe"
    hit = runner.run({"url": f"{TARGET}/p?q={MARKER}"}, make_guard(), ctx)
    base = runner.run({"url": f"{TARGET}/p?q=clean"}, make_guard(), ctx)
    handles = []
    for res in (hit, base):
        obs = _observation(res.summary, ctx)
        handle = first_line_handle(obs)
        assert HANDLE_RE.match(handle) and handle.startswith(f"raw/{name}/"), handle
        assert handle == res.facts["evidence_ref"] == evidence_handle(res.raw_ref, ctx.raw_dir)
        assert obs.split("\n", 1)[0] == res.summary.split("\n", 1)[0]  # byte-identical line
        handles.append(handle)
    out = emit.run(base_args(signal={"kind": "marker_raw_reflection", "marker": MARKER,
                                     "response_ref": handles[0], "baseline_ref": handles[1]}),
                   make_guard(), ctx)
    assert out.facts["accepted"] is True, out.facts
    (finding,) = memory.findings()
    resolved = str(Path(hit.raw_ref).resolve())
    assert finding.evidence.response_ref == resolved == hit.raw_ref == out.raw_ref
    if tool == "fetch":
        assert hit.facts["raw_ref"] == hit.raw_ref  # facts.raw_ref kept


@pytest.mark.parametrize("tool", ["fetch", "probe"])
def test_i670_huge_body_never_cuts_the_handle_line(tool: str, tmp_path: Path) -> None:
    ctx, _, _ = hunt_env(tmp_path, max_tokens=64)
    body = b"word " * (FETCH_BODY_MAX // 2)  # > 64 KiB and far over the 64-token cap
    client, _ = make_client(body_response(body, headers={"server": "x " * 500}))
    runner = _runner(tool, client)
    res = runner.run({"url": f"{TARGET}/big"}, make_guard(), ctx)
    obs = _observation(res.summary, ctx)
    assert first_line_handle(obs) == res.facts["evidence_ref"]
    assert Path(ctx.raw_dir.parent, res.facts["evidence_ref"]).is_file()


@pytest.mark.parametrize("handle", [
    "raw/http_fetch/1734000000_123456-ab12cd34.http",
    "raw/http_fetch/1734000000_000000-deadbeef.http",
    "raw/http_probe/9999999999_999999-0000aaaa.http",
    "raw/http_fetch/1_000001-abcdef01.http",
])
def test_i670_redaction_net_leaves_any_handle_shape_byte_identical(handle: str,
                                                                   tmp_path: Path) -> None:
    ctx = make_ctx(tmp_path, max_tokens=32)
    text = f"{EVIDENCE_REF_PREFIX}{handle}\nHTTP 200 OK\n" + "body " * 200
    assert _observation(text, ctx).split("\n", 1)[0] == f"{EVIDENCE_REF_PREFIX}{handle}"


def test_i671_wrapper_is_transparent_and_adds_nothing_without_raw(tmp_path: Path) -> None:
    ctx = make_ctx(tmp_path)

    class NoRaw:
        name = "http_probe"
        category = "ACTIVE_SCANNING"
        result = ToolResult(tool="http_probe", summary="s", facts={"a": 1}, raw_ref="",
                            truncated=False)

        def run(self, args: dict[str, Any], guard: ScopeGuard, c: RunCtx) -> ToolResult:
            return self.result

    inner = NoRaw()
    wrapped = HttpFetch.with_evidence_ref(inner)  # type: ignore[arg-type]
    assert isinstance(wrapped, EvidenceRefTool)
    assert wrapped.name == "http_probe" and wrapped.category == "ACTIVE_SCANNING"
    assert wrapped.run({}, make_guard(), ctx) is inner.result
    # the MCP / runtime factories still serve the BARE HttpProbe (never the wrapper)
    client, _ = make_client(body_response(b"ok"))
    tools, _ = build_runtime_tools(client, SessionStore())
    assert type(tools["http_probe"]) is HttpProbe
    assert type(build_tools(client)["http_probe"]) is HttpProbe


def _art(ctx: RunCtx, name: str, body: bytes) -> str:
    write_art(ctx.raw_dir / "http_fetch", name, body, elapsed=10)
    return f"raw/http_fetch/{name}"


def _strip_ids(res: ToolResult) -> tuple[dict[str, Any], str]:
    facts = {k: v for k, v in res.facts.items()
             if k not in ("finding_id", "hypothesis_id", "endpoint_id")}
    summary = res.summary.replace(str(res.facts.get("finding_id", "")), "<id>")
    return facts, summary


@pytest.mark.parametrize("accept", [True, False], ids=["accept", "refuse"])
def test_i672_signal_object_and_json_string_give_identical_results(accept: bool,
                                                                    tmp_path: Path) -> None:
    ctx, memory, emit = hunt_env(tmp_path)
    resp = _art(ctx, "resp.http", f"<a title={MARKER}>x</a>".encode() if accept else b"escaped")
    sig = {"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": resp,
           "baseline_ref": _art(ctx, "base.http", b"clean")}
    record_pair(ctx, f"{TARGET}/page", *refs_of(sig))
    as_obj = emit.run(base_args(signal=dict(sig)), make_guard(), ctx)
    as_str = emit.run(base_args(signal=json.dumps(sig)), make_guard(), ctx)
    assert as_obj.facts["accepted"] is accept and as_str.facts["accepted"] is accept
    assert _strip_ids(as_obj) == _strip_ids(as_str) and as_obj.raw_ref == as_str.raw_ref
    findings = memory.findings()
    assert len(findings) == (2 if accept else 0)
    if accept:
        assert findings[0].evidence == findings[1].evidence


def test_i672_relative_and_absolute_refs_map_under_raw_dir_not_cwd(tmp_path: Path) -> None:
    ctx, memory, emit = hunt_env(tmp_path)
    resp, base = _art(ctx, "r.http", f"<a title={MARKER}>".encode()), _art(ctx, "b.http", b"c")
    record_pair(ctx, f"{TARGET}/page", resp, base)
    for r, b in ((resp, base),                                            # raw/<tool>/<file>
                 (resp.removeprefix("raw/"), base.removeprefix("raw/")),  # relative to raw_dir
                 (str(ctx.raw_dir / resp.removeprefix("raw/")),           # absolute (S19 compat)
                  str(ctx.raw_dir / base.removeprefix("raw/")))):
        sig = {"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": r,
               "baseline_ref": b}
        assert emit.run(base_args(signal=sig), make_guard(), ctx).facts["accepted"] is True
    # a CWD decoy (cwd == tmp_path) at the same relative path is NEVER what a handle names
    (tmp_path / "raw" / "http_fetch").mkdir(parents=True)
    (tmp_path / "raw" / "http_fetch" / "decoy.http").write_bytes(b"H\r\n\r\n" + MARKER.encode())
    sig = {"kind": "marker_raw_reflection", "marker": MARKER,
           "response_ref": "raw/http_fetch/decoy.http", "baseline_ref": base}
    assert emit.run(base_args(signal=sig), make_guard(), ctx).facts["accepted"] is False
    assert len(memory.findings()) == 3


def _escape_refs(tmp_path: Path, ctx: RunCtx) -> list[str]:
    outside = tmp_path / "bughunter_t" / "outside.http"
    outside.write_bytes(b"H\r\n\r\n" + MARKER.encode())
    link = ctx.raw_dir / "http_fetch" / "link.http"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside)
    return ["raw/../outside.http", "raw/../../bughunter_t/outside.http", "../outside.http",
            str(outside), "raw/http_fetch/link.http", "raw/../../../../../../etc/passwd",
            "raw//etc/passwd", "raw/", "raw/http_fetch"]


def test_i673_handles_never_widen_the_verifier_escape_still_refused(tmp_path: Path) -> None:
    ctx, memory, emit = hunt_env(tmp_path)
    base = _art(ctx, "base.http", b"clean")
    for ref in _escape_refs(tmp_path, ctx):
        sig = {"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": ref,
               "baseline_ref": base}
        res = emit.run(base_args(signal=json.dumps(sig)), make_guard(), ctx)
        assert res.facts["accepted"] is False, ref
        assert res.facts["reason"].startswith("response_ref missing, not a file, or outside")
        assert res.facts["reason"].endswith(REF_HINT), ref  # verifier reason + handle hint
    assert memory.findings() == [] and not memory.findings_path.exists()


def test_i673_verifier_non_ref_refusals_carry_no_handle_hint(tmp_path: Path) -> None:
    ctx, _, emit = hunt_env(tmp_path)
    sig = {"kind": "marker_raw_reflection", "marker": MARKER,
           "response_ref": _art(ctx, "r.http", b"escaped"),
           "baseline_ref": _art(ctx, "b.http", b"c")}
    res = emit.run(base_args(signal=sig), make_guard(), ctx)
    assert res.facts["reason"] == "marker not present raw in the response body"


@pytest.mark.parametrize(("signal", "needles"), [
    ('{"kind": "marker_raw_reflection", ', ["not valid JSON", FIELDS_HINT, REF_HINT]),
    ("[1, 2]", [FIELDS_HINT, REF_HINT]),
    ('"marker_raw_reflection"', [FIELDS_HINT, REF_HINT]),
    ("null", [FIELDS_HINT, REF_HINT]),
    (5, [FIELDS_HINT, REF_HINT]),
    ({"kind": "nope"}, ["unknown or missing signal kind", FIELDS_HINT, REF_HINT]),
    ({"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": "raw/http_fetch/a.http"},
     ["missing baseline_ref", "marker_raw_reflection = kind, marker, response_ref, baseline_ref",
      REF_HINT]),
    ({"kind": "boolean_differential", "true_ref": "raw/x"},
     ["missing false_ref, true_ref_2, false_ref_2",
      "boolean_differential = kind, true_ref, false_ref, true_ref_2, false_ref_2"]),
    ({"kind": "timing_differential", "slow_ref": "a", "fast_ref": "b", "slow_ref_2": "c",
      "fast_ref_2": "d"},
     ["missing min_delta_ms",
      "timing_differential = kind, slow_ref, fast_ref, slow_ref_2, fast_ref_2, min_delta_ms"]),
    ({"kind": "marker_raw_reflection", "marker": MARKER,
      "response_ref": f"{TARGET}/p?q=x", "baseline_ref": "raw/http_fetch/b.http"},
     ["response_ref is a URL", REF_HINT]),
    ({"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": "raw/http_fetch/a.http",
      "baseline_ref": 7}, ["baseline_ref must be a non-empty string", REF_HINT]),
    ({"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": "  ",
      "baseline_ref": "raw/b"}, ["response_ref must be a non-empty string", REF_HINT]),
], ids=["bad-json", "json-list", "json-str", "json-null", "int", "bad-kind", "missing-baseline",
        "bool-missing", "timing-missing", "url-ref", "nonstr-ref", "blank-ref"])
def test_i674_contract_failures_refuse_with_full_untruncated_guidance(
        signal: object, needles: list[str], tmp_path: Path) -> None:
    ctx, memory, emit = hunt_env(tmp_path)
    for given in ([signal, json.dumps(signal)] if isinstance(signal, dict) else [signal]):
        res = emit.run(base_args(signal=given), make_guard(), ctx)
        assert res.facts["accepted"] is False and res.raw_ref == "" and res.truncated is False
        reason = res.facts["reason"]
        for needle in needles:
            assert needle in reason, (needle, reason)
        # the full guidance survives react's observation gate (no 160-char exception excerpt)
        assert reason in _observation(res.summary, ctx)
    assert memory.findings() == [] and not memory.findings_path.exists()


def test_i674_guidance_names_the_handle_shape_and_forbids_urls() -> None:
    assert "evidence_ref" in REF_HINT and "raw/http_fetch/<file>.http" in REF_HINT
    assert "http_probe" in REF_HINT and "NOT URLs" in REF_HINT and "://" not in REF_HINT
    specs = {s.name: s for s in hunter_tool_specs()}
    assert "evidence_ref: raw/http_fetch/" in specs["http_fetch"].description
    sig_doc = specs["emit_finding"].parameters["signal"]
    assert "JSON string" in sig_doc and "evidence_ref" in sig_doc and "NOT a URL" in sig_doc
    assert specs["http_probe"] == _HTTP_PROBE and tool_specs() == [_HTTP_PROBE]


FIX_BASE = "7b9358b"  # the S19-FIX-EVIDENCE-HANDLE base (S19-HUNTER-TOOLBELT as delivered)


def test_i673_fix_perimeter_verifier_probe_react_mcp_vuln_untouched() -> None:
    """HttpProbe (shared with MCP), react's observation gate, the MCP surface, tools/vuln and the
    escalation/security packages are byte-identical to the fix base. finding_verifier.py is NO
    LONGER frozen here: Step-1b (PLAN §S19B.4) makes the PURE verifier request-aware (head readers
    + conditional POST attributability), so it is excluded per-FILE exactly like §S19.13(2) excludes
    it from the S19 import perimeter; its Step-1b additions are proven by I678 above."""
    if _git_show(FIX_BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    frozen = ["src/bughunter/tools/recon/http_probe.py",
              "src/bughunter/orchestrator/react.py", "src/bughunter/orchestrator/autohunt.py",
              "src/bughunter/orchestrator/pipeline.py", "src/bughunter/orchestrator/verticals.py",
              "src/bughunter/mcp", "src/bughunter/tools/vuln", "src/bughunter/escalation",
              "src/bughunter/security", "tests/golden", "tests/fixtures", "tests/conftest.py",
              # T1 (PLAN §T1.6): per-FILE, compensated by I688
              ":(exclude)src/bughunter/security/scope.py",
              # BH68 (PLAN §BH68.7): per-FILE, compensated by I943
              ":(exclude)src/bughunter/security/scope_guard.py",
              # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
              ":(exclude)src/bughunter/tools/recon/http_probe.py",
              ":(exclude)src/bughunter/tools/vuln/cmdi_probe.py",
              ":(exclude)src/bughunter/tools/vuln/cors_probe.py",
              ":(exclude)src/bughunter/tools/vuln/idor_probe.py",
              ":(exclude)src/bughunter/tools/vuln/jwt_probe.py",
              ":(exclude)src/bughunter/tools/vuln/nosqli_probe.py",
              ":(exclude)src/bughunter/tools/vuln/open_redirect_probe.py",
              ":(exclude)src/bughunter/tools/vuln/path_traversal_probe.py",
              ":(exclude)src/bughunter/tools/vuln/sqli_probe.py",
              ":(exclude)src/bughunter/tools/vuln/ssti_probe.py",
              ":(exclude)src/bughunter/tools/vuln/xss_probe.py",
              # BH84 (PLAN §BH84.5): per-FILE, compensated by I1133
              ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
              # MH1 (PLAN §MH1.8): per-FILE, compensated by I715
              ":(exclude)src/bughunter/orchestrator/autohunt.py",
              # PC1 (PLAN §PC1.7): per-FILE, compensated by I783
              ":(exclude)src/bughunter/orchestrator/react.py",
              # CC1 (PLAN §CC1.8): per-FILE, compensated by I798
              ":(exclude)src/bughunter/orchestrator/pipeline.py",
              # GUIDE1 (PLAN §GUIDE1.7): per-FILE, compensated by I824 (2nd-account IDOR synthesis)
              ":(exclude)src/bughunter/orchestrator/verticals.py",
              # BH24 (PLAN §BH24.9): per-FILE, compensated by I743
              ":(exclude)tests/golden/routing_single_card.json",
              ":(exclude)tests/golden/burp_off.json",
              ":(exclude)tests/golden/pipeline_idor_orchestration.json",
              ":(exclude)tests/golden/campaign_report.md",
              ":(exclude)tests/golden/campaign_report.json",
              # BH33 (PLAN §BH33.6): per-FILE, compensated by I985
              ":(exclude)tests/golden/s4_state_files.json",
              # BH38 (PLAN §BH38.7): per-FILE, compensated by I1023
              ":(exclude)src/bughunter/mcp/runtime.py"]
    diff = subprocess.run(["git", "diff", "--quiet", FIX_BASE, "--", *frozen], cwd=REPO,
                          capture_output=True, check=False)
    assert diff.returncode == 0


# === S19-FIX-EVIDENCE-HANDLE — eval-engineer (PLAN §S19F.7): END TO END on the model path =====
# The REAL `bughunter hunt <t> --goal …` free fallback (cmd_hunt -> run_react with the live
# tools dict: wrapped http_probe + HttpFetch + EmitFinding), a scripted provider that knows ONLY
# what the model is shown (the OBSERVATION blocks of its request messages) and a REAL HttpClient
# on httpx.MockTransport. Step 1 fetches the inert marker (reflected RAW in an attribute), step 2
# fetches a baseline, step 3 emit_finding cites the two handles PARSED from those observations,
# with `signal` sent as a JSON STRING (the field model's shape). Then `final`. No network, no
# model, no weight: the anti-FP verdict is the unchanged deterministic verifier's.

import html as _html  # noqa: E402
import socket as _socket  # noqa: E402

from bughunter import cli as _cli  # noqa: E402
from bughunter import config as _config  # noqa: E402
from bughunter.llm import CompletionRequest, CompletionResult  # noqa: E402

E2E_TARGET = "shop.example"
E2E_PAGE = f"https://{E2E_TARGET}/item"
E2E_CARD = str(REPO / "tests" / "fixtures" / "offline-card.yaml")
OBS_PREFIX = "OBSERVATION:\n"

SignalBuilder = Callable[[list[str]], dict[str, Any]]


def _marker_signal(handles: list[str]) -> dict[str, Any]:
    return {"kind": "marker_raw_reflection", "marker": MARKER,
            "response_ref": handles[0], "baseline_ref": handles[1]}


class HandleReadingBrain:
    """A scripted model that sees ONLY its request messages. The number of OBSERVATION blocks
    picks the step; at the emit step the refs are the ``evidence_ref`` handles parsed from the
    FIRST line of the two previous observations (never facts, never raw_ref)."""

    def __init__(self, *, baseline_tool: str = "http_fetch",
                 build_signal: SignalBuilder = _marker_signal) -> None:
        self.baseline_tool = baseline_tool
        self.build_signal = build_signal
        self.observations: list[str] = []
        self.handles: list[str] = []
        self.emitted_signal: str = ""

    def complete(self, req: CompletionRequest) -> CompletionResult:
        obs = [m.content.removeprefix(OBS_PREFIX) for m in req.messages
               if m.role == "user" and m.content.startswith(OBS_PREFIX)]
        self.observations = obs
        action: dict[str, Any]
        if len(obs) == 0:
            action = {"tool": "http_fetch", "args": {"url": f"{E2E_PAGE}?q={MARKER}"}}
        elif len(obs) == 1:
            action = {"tool": self.baseline_tool, "args": {"url": f"{E2E_PAGE}?q=baseline"}}
        elif len(obs) == 2:
            self.handles = [first_line_handle(o) for o in obs]
            self.emitted_signal = json.dumps(self.build_signal(self.handles))
            action = {"tool": "emit_finding", "args": base_args(
                url=E2E_PAGE, signal=self.emitted_signal)}
        else:
            action = {"tool": "final", "args": {"summary": "done"}}
        return CompletionResult(text=json.dumps({"thought": "t", "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


class _E2ETokens:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


def attr_target(mode: str) -> Callable[[httpx.Request], httpx.Response]:
    """``q`` lands in an ATTRIBUTE value. ``raw``: reflected RAW (the true positive);
    ``escaped``: HTML-escaped (marker never raw); ``sticky``: raw, AND the page always already
    carries the marker (the baseline has it too: not attacker-introduced)."""

    def handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("q", "")
        value = _html.escape(q, quote=True) if mode == "escaped" else q
        extra = f"<p>{MARKER}</p>" if mode == "sticky" else ""
        body = f'<html><body>{extra}<input name="q" value="{value}"></body></html>'
        return httpx.Response(200, headers={"content-type": "text/html"}, content=body.encode())

    return handler


class E2ERun:
    def __init__(self, code: int, brain: HandleReadingBrain, served: list[str],
                 shared_tools: list[dict[str, Any]]) -> None:
        self.code, self.brain, self.served, self.shared_tools = code, brain, served, shared_tools
        self.tdir = _config.target_dir(E2E_TARGET)
        self.memory = Memory(self.tdir)
        lines = _config.trajectories_path(E2E_TARGET).read_text(encoding="utf-8").splitlines()
        self.records = [json.loads(line) for line in lines]

    @property
    def emit_observation(self) -> str:
        return self.brain.observations[2]


def run_free_hunt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, mode: str = "raw",
                  brain: Any | None = None,
                  handler: Callable[[httpx.Request], httpx.Response] | None = None,
                  max_steps: int = 5) -> E2ERun:
    """``bughunter --model <offline card> hunt shop.example --goal …`` — the real CLI path.
    ``handler``/``max_steps`` (additive; defaults keep the S19-FIX callers byte-identical) let a
    S19B test drive a POST brain against a bespoke mock server over more steps."""
    def no_net(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in an S19-FIX end-to-end test")

    monkeypatch.setattr(_socket.socket, "connect", no_net)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    brain = brain or HandleReadingBrain()
    served: list[str] = []
    the_handler = handler or attr_target(mode)

    def capture(req: httpx.Request) -> httpx.Response:
        served.append(str(req.url))
        return the_handler(req)

    transport = httpx.MockTransport(capture)
    shared_tools: list[dict[str, Any]] = []
    real_build = build_runtime_tools  # the very function cli imported

    def spy_build(*a: Any, **k: Any) -> Any:
        tools, specs = real_build(*a, **k)
        shared_tools.append(tools)
        return tools, specs

    monkeypatch.setattr(_cli, "build_runtime_tools", spy_build)
    monkeypatch.setattr(_cli, "make_provider", lambda card: brain)
    monkeypatch.setattr(_cli, "make_counter", lambda card, provider=None: _E2ETokens())
    monkeypatch.setattr(_cli, "HttpClient", lambda guard, **_k: HttpClient(
        guard, client=httpx.Client(transport=transport, follow_redirects=False)))
    monkeypatch.setattr(_config, "build_guard", lambda scope, target: ScopeGuard(
        scope.assets, ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=1000)))
    tdir = _config.target_dir(E2E_TARGET)
    tdir.mkdir(parents=True)
    (tdir / "scope.json").write_text(json.dumps({"assets": [E2E_TARGET], "exclusions": []}),
                                     encoding="utf-8")
    code = _cli.main(["--model", E2E_CARD, "hunt", E2E_TARGET, "--goal",
                      "find a reflected XSS on /item", "--max-steps", str(max_steps)])
    return E2ERun(code, brain, served, shared_tools)


@pytest.mark.parametrize("baseline_tool", ["http_fetch", "http_probe"])
def test_i670_e2e_free_hunt_handles_from_observations_yield_exactly_one_draft(
        baseline_tool: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The field trajectory, fixed: http_fetch(marker) -> baseline (http_fetch, or the
    free-hunt-WRAPPED http_probe) -> emit_finding(signal = JSON STRING citing the two handles
    read in the observations) => the verifier ACCEPTS => exactly ONE draft, never confirmed,
    whose evidence is the step-1 raw file."""
    run = run_free_hunt(tmp_path, monkeypatch, brain=HandleReadingBrain(
        baseline_tool=baseline_tool))
    assert run.code == 0
    assert [r["action"]["tool"] for r in run.records] == [
        "http_fetch", baseline_tool, "emit_finding", "final"]
    assert [r["outcome"] for r in run.records] == ["observed", "observed", "observed", "done"]
    assert len(run.served) == 2  # two GETs, emit_finding sent nothing
    # the handles came from what the model was SHOWN, and name the two captured raw files
    resp_h, base_h = run.brain.handles
    assert resp_h.startswith("raw/http_fetch/") and base_h.startswith(f"raw/{baseline_tool}/")
    assert HANDLE_RE.match(resp_h) and HANDLE_RE.match(base_h)
    step1_raw, step2_raw = (r["observation_raw_ref"] for r in run.records[:2])
    assert (run.tdir / resp_h).resolve() == Path(step1_raw).resolve()
    assert (run.tdir / base_h).resolve() == Path(step2_raw).resolve()
    assert isinstance(json.loads(run.brain.emitted_signal), dict)  # sent as a JSON STRING
    assert run.emit_observation.startswith("emit_finding: ACCEPTED draft ")
    (finding,) = run.memory.findings()
    assert finding.status == "draft" and finding.validator is None  # NEVER self-confirmed
    assert finding.evidence.captured is True
    assert finding.evidence.response_ref == finding.evidence.request_ref
    assert finding.evidence.response_ref == str(Path(step1_raw).resolve())
    assert MARKER.encode() in Path(finding.evidence.response_ref).read_bytes()
    assert run.records[2]["observation_raw_ref"] == finding.evidence.response_ref
    # the shared deps.tools (verticals / auto / MCP) still hold the BARE HttpProbe (I671)
    (shared,) = run.shared_tools
    assert type(shared["http_probe"]) is HttpProbe


def _assert_refused_no_draft(run: E2ERun, *needles: str) -> None:
    assert run.code == 0
    assert [r["action"]["tool"] for r in run.records][2] == "emit_finding"
    assert run.records[2]["observation_raw_ref"] == ""
    assert run.emit_observation.startswith("emit_finding: REFUSED — ")
    for needle in needles:
        assert needle in run.emit_observation, (needle, run.emit_observation)
    assert run.memory.findings() == [] and not run.memory.findings_path.exists()
    assert run.memory.hypotheses() == []


@pytest.mark.parametrize(("mode", "reason"), [
    ("sticky", "marker already present in the baseline"),
    ("escaped", "marker not present raw in the response body"),
], ids=["marker-in-baseline", "marker-not-raw"])
def test_i663_e2e_free_hunt_hallucinated_reflection_is_refused_without_draft(
        mode: str, reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Same flow, same VALID handles — but the reflection is not attacker-introduced (the marker
    is in the baseline too) or never raw (escaped): the verifier REFUSES, nothing is written."""
    run = run_free_hunt(tmp_path, monkeypatch, mode=mode)
    assert all(HANDLE_RE.match(h) for h in run.brain.handles)  # the plumbing worked
    _assert_refused_no_draft(run, reason)
    assert REF_HINT not in run.emit_observation  # a proof refusal, not a handle problem


OTHER_TARGET = "other.example"
OTHER_FILE = "1734000000_000000-0badc0de.http"


def _other_ws_artefact() -> Path:
    """A REAL raw file (marker raw inside) in ANOTHER workspace's raw dir."""
    path = _config.raw_dir(OTHER_TARGET) / "http_fetch" / OTHER_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"HTTP 200 OK\r\ncontent-type: text/html\r\n\r\n" + MARKER.encode())
    return path


def _bad_response_ref(kind: str) -> Callable[[list[str]], str]:
    def bad(_handles: list[str]) -> str:
        if kind == "nonexistent":
            return "raw/http_fetch/1734000000_000000-deadbeef.http"
        if kind == "etc-passwd":
            return "raw/../../etc/passwd"
        if kind == "deep-escape":
            return "raw/../../../../../../../../etc/passwd"
        if kind == "url":
            return f"{E2E_PAGE}?q={MARKER}"
        other = _other_ws_artefact()
        if kind == "other-ws-handle":
            return f"raw/http_fetch/{OTHER_FILE}"  # valid SHAPE, but not this workspace's
        if kind == "other-ws-abs":
            return str(other)
        rel = os.path.relpath(other, _config.raw_dir(E2E_TARGET))
        return "raw/" + Path(rel).as_posix()  # other-ws-traversal: raw/../../bughunter_o…/…
    return bad


@pytest.mark.parametrize("kind", ["nonexistent", "etc-passwd", "deep-escape", "url",
                                  "other-ws-handle", "other-ws-abs", "other-ws-traversal"])
def test_i673_e2e_free_hunt_invalid_handle_is_refused_without_draft(
        kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A TRUE reflection was captured, but the model cites a ref that is not this run's
    evidence: a missing file, a path escape, a URL, or another workspace's artefact (which DOES
    carry the marker raw). The barrier is not widened: REFUSED, no draft."""
    bad = _bad_response_ref(kind)

    def build(handles: list[str]) -> dict[str, Any]:
        return {**_marker_signal(handles), "response_ref": bad(handles)}

    run = run_free_hunt(tmp_path, monkeypatch, brain=HandleReadingBrain(build_signal=build))
    if kind == "url":
        _assert_refused_no_draft(run, "response_ref is a URL", REF_HINT)
    else:
        _assert_refused_no_draft(run, "response_ref missing, not a file, or outside raw_dir",
                                 REF_HINT)
    if kind.startswith("other-ws"):
        assert MARKER.encode() in _other_ws_artefact().read_bytes()  # the decoy was real


def test_i673_e2e_baseline_ref_reusing_the_response_is_refused(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The model cites the marker response as its own baseline: the marker IS in the
    'baseline', so it cannot be attacker-introduced — REFUSED (no self-baselining)."""
    def build(handles: list[str]) -> dict[str, Any]:
        return {**_marker_signal(handles), "baseline_ref": handles[0]}

    run = run_free_hunt(tmp_path, monkeypatch, brain=HandleReadingBrain(build_signal=build))
    _assert_refused_no_draft(run, "marker already present in the baseline")


# --- (e) the deterministic / MCP observation is byte-identical: no handle line, ever ----------

def test_i671_runtime_http_probe_summary_has_no_handle_and_wrapper_only_prepends(
        tmp_path: Path) -> None:
    """``build_runtime_tools`` / ``build_tools`` serve the bare HttpProbe: its summary and facts
    carry NO ``evidence_ref`` (MCP / auto / verticals observation unchanged); the free-hunt
    wrapper's summary is EXACTLY ``evidence_ref: <handle>\\n`` + that same bare summary."""
    ctx = make_ctx(tmp_path)
    client, _ = make_client(attr_target("raw"))
    url = f"{TARGET}/item?q={MARKER}"
    rt_tools, _ = build_runtime_tools(client, SessionStore())
    bare_results = [rt_tools["http_probe"].run({"url": url}, make_guard(), ctx),
                    build_tools(client)["http_probe"].run({"url": url}, make_guard(), ctx),
                    HttpProbe(client).run({"url": url}, make_guard(), ctx)]
    for res in bare_results:
        assert "evidence_ref" not in res.summary and "evidence_ref" not in res.facts
        assert not res.summary.startswith(EVIDENCE_REF_PREFIX)
        assert res.summary == bare_results[0].summary  # byte-identical across factories
    wrapped = HttpFetch.with_evidence_ref(HttpProbe(client)).run({"url": url}, make_guard(), ctx)
    head, sep, rest = wrapped.summary.partition("\n")
    assert sep and head == f"{EVIDENCE_REF_PREFIX}{wrapped.facts['evidence_ref']}"
    assert rest == bare_results[0].summary
    assert {k: v for k, v in wrapped.facts.items() if k != "evidence_ref"} == \
        bare_results[0].facts


def test_i664_emit_scrubs_the_verifier_diff_even_when_a_cited_basename_is_secret_shaped(
        tmp_path: Path) -> None:
    """Kills M7c (``evidence.diff = vr.diff`` unscrubbed): the verifier accepts ANY regular file
    under raw_dir, and its diff quotes the cited basenames. A secret-shaped basename (AWS key /
    JWT) must never reach the ledger, the facts or the agent-visible summary."""
    ctx, memory, emit = hunt_env(tmp_path)
    resp = _art(ctx, f"{AWS}.http", f"<a title={MARKER}>x</a>".encode())
    base = _art(ctx, f"{JWT}.http", b"clean")
    sig = {"kind": "marker_raw_reflection", "marker": MARKER, "response_ref": resp,
           "baseline_ref": base}
    record_pair(ctx, f"{TARGET}/page", resp, base)
    res = emit.run(base_args(signal=json.dumps(sig)), make_guard(), ctx)
    assert res.facts["accepted"] is True
    (finding,) = memory.findings()
    (hyp,) = memory.hypotheses()
    (record,) = [json.loads(line) for line in
                 memory.findings_path.read_text(encoding="utf-8").splitlines()]
    # the refs are the artefact PATHS (by design, unscrubbed); the verifier PROSE is scrubbed
    for text in (finding.evidence.diff, record["evidence"]["diff"], hyp.rationale,
                 res.facts["diff"], res.summary):
        assert AWS not in text and JWT not in text, text
    assert finding.evidence.diff.startswith("marker_raw_reflection:")


# --- S19-FIX gate follow-ups (reviewer BLOCK: G1, G2, G9, G10a, G10b) -------------------------

import copy as _copy  # noqa: E402

from bughunter.tools.base import cap_summary as _cap_summary  # noqa: E402


def _h(ctx: RunCtx, name: str, body: bytes, elapsed: int | None = None) -> str:
    """Write an artefact under raw_dir/http_fetch and return its ``raw/http_fetch/<f>`` HANDLE."""
    write_art(ctx.raw_dir / "http_fetch", name, body, elapsed=elapsed)
    return f"raw/http_fetch/{name}"


@pytest.mark.parametrize("kind", ["boolean_differential", "timing_differential"])
def test_i672_boolean_and_timing_accept_with_all_four_refs_as_handles(
        kind: str, tmp_path: Path) -> None:
    """Kills G10a / G10b: EVERY ref of the kind (``*_ref_2`` included) is a ``raw/…`` HANDLE,
    so each one must be mapped under raw_dir — an unmapped ``*_ref_2`` resolves against the CWD
    and the verifier refuses."""
    ctx, memory, emit = hunt_env(tmp_path)
    sig: dict[str, Any]
    if kind == "boolean_differential":
        sig = {"kind": kind,
               "true_ref": _h(ctx, "t1.http", b"T" * 30), "false_ref": _h(ctx, "f1.http", b"F"),
               "true_ref_2": _h(ctx, "t2.http", b"T" * 40),
               "false_ref_2": _h(ctx, "f2.http", b"F" * 2)}
    else:  # http_fetch-shaped artefacts: the X-Bughunter-Elapsed-Ms head line is present
        sig = {"kind": kind, "min_delta_ms": 500,
               "slow_ref": _h(ctx, "s1.http", b"x", 900), "fast_ref": _h(ctx, "q1.http", b"x", 10),
               "slow_ref_2": _h(ctx, "s2.http", b"x", 950),
               "fast_ref_2": _h(ctx, "q2.http", b"x", 20)}
    assert all(v.startswith("raw/http_fetch/") for k, v in sig.items() if k.endswith(
        ("_ref", "_ref_2")))
    # VA1: such a proof NAMES its input, so one page would be one instance (BH25): one page each
    for page, given in ((f"{TARGET}/object", sig), (f"{TARGET}/string", json.dumps(sig))):
        record_pair(ctx, page, *refs_of(sig))
        res = emit.run(base_args(signal=given, url=page), make_guard(), ctx)
        assert res.facts["accepted"] is True, res.facts
    assert len(memory.findings()) == 2


@pytest.mark.parametrize("accept", [True, False], ids=["accept", "refuse"])
def test_i672_object_signal_is_never_normalized_in_place(accept: bool, tmp_path: Path) -> None:
    """Kills G1: refs are mapped on a COPY. react logs ``redact_args(call.args)`` AFTER
    ``tool.run``, so an in-place rewrite would leak absolute host paths into the trajectory."""
    ctx, memory, emit = hunt_env(tmp_path)
    sig = {"kind": "marker_raw_reflection", "marker": MARKER,
           "response_ref": _h(ctx, "r.http",
                              f"<a title={MARKER}>".encode() if accept else b"escaped"),
           "baseline_ref": _h(ctx, "b.http", b"clean")}
    record_pair(ctx, f"{TARGET}/page", *refs_of(sig))
    args = base_args(signal=sig)
    before = _copy.deepcopy(args)
    res = emit.run(args, make_guard(), ctx)
    assert res.facts["accepted"] is accept
    assert args == before and args["signal"] is sig and sig == before["signal"]
    assert str(ctx.raw_dir) not in json.dumps(args)
    assert len(memory.findings()) == (1 if accept else 0)


def test_i674_json_list_wrapping_a_valid_signal_is_refused(tmp_path: Path) -> None:
    """Kills G2: a list (JSON string or raw) is NOT unwrapped to its first element, even when
    that element is a fully valid, verifiable signal."""
    ctx, memory, emit = hunt_env(tmp_path)
    sig = {"kind": "marker_raw_reflection", "marker": MARKER,
           "response_ref": _h(ctx, "r.http", f"<a title={MARKER}>".encode()),
           "baseline_ref": _h(ctx, "b.http", b"clean")}
    record_pair(ctx, f"{TARGET}/page", *refs_of(sig))
    assert emit.run(base_args(signal=sig), make_guard(), ctx).facts["accepted"] is True
    memory.findings_path.unlink()  # the control accepted; now the wrapped forms must not
    for given in (json.dumps([sig]), [sig]):
        res = emit.run(base_args(signal=given), make_guard(), ctx)
        assert res.facts["accepted"] is False and res.raw_ref == "", given
        assert FIELDS_HINT in res.facts["reason"] and REF_HINT in res.facts["reason"]
    assert memory.findings() == [] and not memory.findings_path.exists()


def test_i671_wrapper_recaps_and_keeps_the_handle_first(tmp_path: Path) -> None:
    """Kills G9: the inner summary is already AT the cap; prepending the handle line must be
    re-capped (never over ``tool_output_max_tokens``) and the handle stays the FIRST line."""
    ctx = make_ctx(tmp_path, max_tokens=20)
    raw = write_art(ctx.raw_dir / "http_probe", "1_000001-abcdef01.http", b"x")

    class AtCap:
        name = "http_probe"
        category = "ACTIVE_SCANNING"

        def run(self, args: dict[str, Any], guard: ScopeGuard, c: RunCtx) -> ToolResult:
            s, t = _cap_summary("w " * 500, c)
            return ToolResult(tool="http_probe", summary=s, facts={}, raw_ref=raw, truncated=t)

    inner = AtCap()
    assert ctx.count_tokens(inner.run({}, make_guard(), ctx).summary) <= 20
    res = HttpFetch.with_evidence_ref(inner).run({}, make_guard(), ctx)  # type: ignore[arg-type]
    assert ctx.count_tokens(res.summary) <= ctx.tool_output_max_tokens
    assert first_line_handle(res.summary) == "raw/http_probe/1_000001-abcdef01.http"
    assert first_line_handle(_observation(res.summary, ctx)) == res.facts["evidence_ref"]
    assert res.truncated is True


# === S19-B-BENIGN-POST (Step-1b, PLAN §S19B, invariants I675–I683) ============================
# http_fetch gains a BENIGN POST (form/json) reaching inputs behind a POST / a JSON API; the pure
# verifier becomes "request-aware" CONDITIONALLY (POST only) by re-reading the synthetic
# X-Bughunter-Req-* head lines and proving the differential is attributable to ONE injected field;
# a manifestly mutating POST is REFUSED unsent and recorded for human review by cmd_hunt. GET stays
# v1.78.1 byte-exact (the attributability branch is INACTIVE without the metadata lines).

from bughunter.escalation.record import (  # noqa: E402
    ReasonCode as _ReasonCode,
)
from bughunter.escalation.record import (  # noqa: E402
    Subject as _Subject,
)
from bughunter.escalation.record import (  # noqa: E402
    Trigger as _Trigger,
)
from bughunter.escalation.record import (  # noqa: E402
    TriggerSource as _TriggerSource,
)
from bughunter.escalation.record import (  # noqa: E402
    make_record as _make_record,
)
from bughunter.escalation.store import load as _load_escalations  # noqa: E402
from bughunter.escalation.store import upsert_many as _upsert_many  # noqa: E402
from bughunter.tools import finding_verifier as _fv  # noqa: E402
from bughunter.tools.finding_verifier import (  # noqa: E402
    request_content_type,
    request_inputs,
    request_method,
)
from bughunter.tools.recon import http_fetch as _hf  # noqa: E402

SEARCH = f"{TARGET}/search"  # a benign (non-action, non-auth) in-scope path for POST probes


def write_post_art(raw_dir: Path, name: str, body: bytes, *, content_type: str,
                   inputs: dict[str, Any] | str, method: str = "POST",
                   elapsed: int | None = 7) -> str:
    """Write a raw artefact EXACTLY as http_fetch writes a POST artefact: the elapsed line, then
    the three synthetic X-Bughunter-Req-* head lines, a response header, ONE ``\\r\\n\\r\\n`` and
    the FULL body. ``inputs`` is a dict (serialized compact ASCII, as http_fetch does) or the
    literal string ``"(truncated)"``. ``method="GET"`` / ``content_type=""`` are used to forge
    a NON-POST head for the inactive-branch regression."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    lines = ["HTTP 200 OK"]
    if elapsed is not None:
        lines.append(f"{ELAPSED_HEADER}: {elapsed}")
    lines.append(f"{_hf.REQ_METHOD_HEADER}: {method}")
    lines.append(f"{_hf.REQ_CTYPE_HEADER}: {content_type}")
    inputs_line = inputs if isinstance(inputs, str) else json.dumps(
        inputs, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    lines.append(f"{_hf.REQ_INPUTS_HEADER}: {inputs_line}")
    lines.append("content-type: text/html")
    data = "\r\n".join(lines).encode("utf-8") + b"\r\n\r\n" + body
    path = raw_dir / name
    path.write_bytes(data)
    return str(path)


# --- shared-contract: the verifier's MIRRORED head names equal http_fetch's constants ---------

def test_s19b_mirrored_head_names_equal_http_fetch_constants() -> None:
    """I631(f) precedent: finding_verifier MIRRORS the three head NAMES as literals (no import of
    http_fetch, to keep its import surface); this test — the ONLY place that imports http_fetch's
    constants — proves the mirror is faithful, so a drift on either side turns this RED."""
    assert _fv._REQ_METHOD_HEADER == _hf.REQ_METHOD_HEADER
    assert _fv._REQ_CTYPE_HEADER == _hf.REQ_CTYPE_HEADER
    assert _fv._REQ_INPUTS_HEADER == _hf.REQ_INPUTS_HEADER
    # the truncation sentinel the writer emits is the exact literal the reader treats as None
    assert _fv._INPUTS_TRUNCATED == "(truncated)"


# --- head readers (request_method / request_content_type / request_inputs), PLAN §S19B.4 ------

def test_s19b_request_method_defaults_get_when_absent(tmp_path: Path) -> None:
    get_art = write_art(tmp_path / "r", "g.http", b"x", elapsed=7)  # no X-Bughunter-Req-* lines
    assert request_method(Path(get_art)) == "GET"
    assert request_content_type(Path(get_art)) is None
    assert request_inputs(Path(get_art)) is None


def test_s19b_request_method_reads_post_metadata(tmp_path: Path) -> None:
    post = write_post_art(tmp_path / "r", "p.http", b"x", content_type="json",
                          inputs={"b:q": "v"})
    assert request_method(Path(post)) == "POST"
    assert request_content_type(Path(post)) == "json"
    assert request_inputs(Path(post)) == {"b:q": "v"}


def test_s19b_request_inputs_truncated_and_unparsable_are_none(tmp_path: Path) -> None:
    trunc = write_post_art(tmp_path / "r", "t.http", b"x", content_type="form",
                           inputs="(truncated)")
    assert request_inputs(Path(trunc)) is None
    bad = write_post_art(tmp_path / "r", "b.http", b"x", content_type="form", inputs="not json{")
    assert request_inputs(Path(bad)) is None
    # a JSON value that is NOT an object at the root -> None (defensive)
    arr = write_post_art(tmp_path / "r", "a.http", b"x", content_type="json", inputs="[1,2,3]")
    assert request_inputs(Path(arr)) is None


def test_s19b_request_inputs_parses_a_json_value_bearing_colons(tmp_path: Path) -> None:
    """The inputs line's JSON value contains ``:`` (e.g. a nested ``$ne`` operator); the reader
    partitions only on the FIRST ``:`` so the whole JSON object is returned."""
    post = write_post_art(tmp_path / "r", "n.http", b"x", content_type="json",
                          inputs={"b:name": {"$ne": "zzz"}})
    assert request_inputs(Path(post)) == {"b:name": {"$ne": "zzz"}}


# --- I675 http_fetch benign POST: argument contract, transport shape, mutating=False ----------

def _fetch_rig(tmp_path: Path,
               handler: Callable[[httpx.Request], httpx.Response] | None = None,
               *, assets: tuple[str, ...] = (HOST,)
               ) -> tuple[HttpFetch, RunCtx, list[httpx.Request], list[bool | None]]:
    reqs: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        reqs.append(req)
        return (handler(req) if handler is not None
                else httpx.Response(200, headers={"content-type": "text/html"},
                                    content=b"<html>ok</html>"))

    client, _ = make_client(h, assets=assets)
    muts: list[bool | None] = []
    orig = client.request

    def spy(method: str, url: str, category: Any, **kw: Any) -> Any:
        muts.append(kw.get("mutating"))
        return orig(method, url, category, **kw)

    client.request = spy  # type: ignore[method-assign]
    return HttpFetch(client), make_ctx(tmp_path), reqs, muts


@pytest.mark.parametrize("method", ["PUT", "delete", "", 3, "get"])
def test_i675_a_bad_method_raises_valueerror(method: Any, tmp_path: Path) -> None:
    fetch, ctx, _reqs, _muts = _fetch_rig(tmp_path)
    with pytest.raises(ValueError, match="method"):
        fetch.run({"url": SEARCH, "method": method}, make_guard(), ctx)


def test_i675_a_get_rejects_only_nonempty_body_or_content_type(tmp_path: Path) -> None:
    # HF1 I825/I826 (FLIP of test_i675_a_get_with_body_or_content_type_raises): a GET tolerates
    # EMPTY body/content_type (the natural model args that capped run .126), and rejects ONLY a
    # NON-empty value — with an AUTO-CORRECTIVE message that names the fix so the model stops
    # looping. Empty/absent => valid GET, request goes out, no body sent.
    fetch, ctx, reqs, muts = _fetch_rig(tmp_path)
    res_empty = fetch.run({"url": SEARCH, "body": "", "content_type": ""}, make_guard(), ctx)
    assert isinstance(res_empty, ToolResult)
    res_ct = fetch.run({"url": SEARCH, "content_type": ""}, make_guard(), ctx)
    assert isinstance(res_ct, ToolResult)
    assert [r.method for r in reqs] == ["GET", "GET"] and muts == [False, False]
    # NON-empty body / content_type on a body-less method is STILL refused, auto-correctively.
    for bad in ({"url": SEARCH, "body": {"q": "1"}}, {"url": SEARCH, "content_type": "json"}):
        with pytest.raises(ValueError, match="a GET sends no body"):
            fetch.run(bad, make_guard(), ctx)
    # the refusal names BOTH corrective actions (omit the args, OR method=POST)
    try:
        fetch.run({"url": SEARCH, "body": {"q": "1"}}, make_guard(), ctx)
    except ValueError as exc:
        msg = str(exc)
        assert "omit 'body'/'content_type'" in msg and "method=POST" in msg


def test_i827_empty_body_get_artefact_is_byte_identical_to_a_clean_get(tmp_path: Path) -> None:
    # HF1 I827: a GET carrying EMPTY body/content_type sends NO body and writes the SAME raw
    # artefact as a clean GET (no body/content_type keys) — modulo the synthetic elapsed line —
    # with no synthetic request-head lines. Nothing about the network request changes.
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"},
                              content=b"<html>ok</html>")

    fetch, ctx, reqs, muts = _fetch_rig(tmp_path, handler)
    clean = fetch.run({"url": f"{TARGET}/x"}, make_guard(), ctx)
    empty = fetch.run({"url": f"{TARGET}/x", "body": "", "content_type": ""}, make_guard(), ctx)
    elapsed = re.compile(rb"^X-Bughunter-Elapsed-Ms:.*$", re.MULTILINE)
    raw_clean = elapsed.sub(b"", Path(clean.raw_ref).read_bytes())
    raw_empty = elapsed.sub(b"", Path(empty.raw_ref).read_bytes())
    assert raw_empty == raw_clean  # byte-identical artefact (sans the timing line)
    assert _hf.REQ_METHOD_HEADER.encode() not in raw_empty  # no synthetic request-head lines
    assert [r.method for r in reqs] == ["GET", "GET"] and muts == [False, False]
    assert reqs[1].content == b""  # the empty-arg GET sent NO body


def test_i829_dot126_empty_body_get_sequence_progresses(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # HF1 I829: replay the run .126 pattern that used to tool_error on (almost) every first call
    # — a natural GET carrying EMPTY body/content_type. It now runs cleanly (no error loop).
    get_empty = {"tool": "http_fetch",
                 "args": {"url": f"https://{E2E_TARGET}/item", "method": "GET",
                          "body": "", "content_type": ""}}
    brain = _PostBrain([get_empty])
    run = run_free_hunt(tmp_path, monkeypatch, brain=brain,
                        handler=lambda req: httpx.Response(
                            200, headers={"content-type": "text/html"},
                            content=b"<html>ok</html>"),
                        max_steps=3)
    assert run.code == 0
    first = run.records[0]
    assert first["action"]["tool"] == "http_fetch"
    assert first["outcome"] == "observed"  # no longer "error"
    assert len(run.served) == 1  # the GET actually went out on the wire
    assert "require method=POST" not in brain.observations[0]  # not the old guard error
    assert "a GET sends no body" not in brain.observations[0]  # not the new guard error either


def test_i675_a_get_only_artefact_has_no_request_head_lines(tmp_path: Path) -> None:
    fetch, ctx, reqs, muts = _fetch_rig(tmp_path)
    res = fetch.run({"url": f"{TARGET}/x"}, make_guard(), ctx)
    raw = Path(res.raw_ref).read_bytes()
    assert _hf.REQ_METHOD_HEADER.encode() not in raw
    assert _hf.REQ_CTYPE_HEADER.encode() not in raw
    assert _hf.REQ_INPUTS_HEADER.encode() not in raw
    assert reqs[0].method == "GET" and muts == [False]
    assert request_method(Path(res.raw_ref)) == "GET"  # the reader agrees: GET


def test_i675_b_post_form_sends_urlencoded_with_the_right_content_type(tmp_path: Path) -> None:
    fetch, ctx, reqs, muts = _fetch_rig(tmp_path)
    res = fetch.run({"url": SEARCH, "method": "POST", "content_type": "form",
                     "body": {"b": "2", "a": "1"}}, make_guard(), ctx)
    assert reqs[0].method == "POST"
    assert reqs[0].headers["content-type"] == "application/x-www-form-urlencoded"
    assert reqs[0].content == b"a=1&b=2"  # sorted, urlencoded
    assert muts == [False]  # I675(c): every POST sent is mutating=False
    assert res.facts["method"] == "POST" and res.facts["request_content_type"] == "form"


def test_i675_b_post_json_sends_compact_json_with_the_right_content_type(tmp_path: Path) -> None:
    fetch, ctx, reqs, muts = _fetch_rig(tmp_path)
    fetch.run({"url": SEARCH, "method": "POST", "content_type": "json",
               "body": {"name": {"$ne": "zzz"}}}, make_guard(), ctx)
    assert reqs[0].headers["content-type"] == "application/json"
    assert reqs[0].content == b'{"name":{"$ne":"zzz"}}'
    assert muts == [False]


def test_i675_b_post_accepts_a_json_string_body(tmp_path: Path) -> None:
    fetch, ctx, reqs, _muts = _fetch_rig(tmp_path)
    fetch.run({"url": SEARCH, "method": "POST", "content_type": "json",
               "body": '{"q": "v"}'}, make_guard(), ctx)
    assert reqs[0].content == b'{"q":"v"}'


def test_i675_b_form_rejects_nested_values(tmp_path: Path) -> None:
    fetch, ctx, _reqs, _muts = _fetch_rig(tmp_path)
    with pytest.raises(ValueError, match="form"):
        fetch.run({"url": SEARCH, "method": "POST", "content_type": "form",
                   "body": {"q": {"$ne": "x"}}}, make_guard(), ctx)


def test_i675_d_post_body_bounded_and_scrubbed_raw_complete(tmp_path: Path) -> None:
    big = (b"A" * (FETCH_BODY_MAX + 500)) + AWS.encode()

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, content=big)

    fetch, ctx, _reqs, _muts = _fetch_rig(tmp_path, handler)
    res = fetch.run({"url": SEARCH, "method": "POST", "content_type": "json",
                     "body": {"q": "v"}}, make_guard(), ctx)
    assert res.truncated is True
    assert AWS not in res.summary  # scrubbed out of the RENDERED body
    assert len(_fv._response_body(Path(res.raw_ref))) == len(big)  # raw body COMPLETE
    assert first_line_handle(res.summary).startswith("raw/http_fetch/")


def test_i675_e_post_out_of_scope_is_refused_by_the_guard(tmp_path: Path) -> None:
    fetch, ctx, reqs, _muts = _fetch_rig(tmp_path)
    with pytest.raises(ScopeViolation):
        fetch.run({"url": "https://evil.test/search", "method": "POST",
                   "content_type": "json", "body": {"q": "v"}}, make_guard(), ctx)
    assert reqs == []  # scope refusal: nothing reached the transport


# --- I676 request head lines: contract shape, single separator, truncation --------------------

def test_i676_post_artefact_carries_exactly_the_three_head_lines(tmp_path: Path) -> None:
    fetch, ctx, _reqs, _muts = _fetch_rig(tmp_path)
    res = fetch.run({"url": f"{SEARCH}?page=2", "method": "POST", "content_type": "json",
                     "body": {"name": "v"}}, make_guard(), ctx)
    raw = Path(res.raw_ref).read_bytes()
    assert raw.count(_hf.REQ_METHOD_HEADER.encode()) == 1
    assert raw.count(b"\r\n\r\n") == 1  # exactly ONE head/body separator preserved
    assert request_method(Path(res.raw_ref)) == "POST"
    assert request_content_type(Path(res.raw_ref)) == "json"
    # inputs mix query (q:) and body (b:) prefixes
    assert request_inputs(Path(res.raw_ref)) == {"q:page": "2", "b:name": "v"}
    assert _fv._elapsed_ms(Path(res.raw_ref)) is not None  # timing still readable


def test_i676_oversized_inputs_line_is_truncated_and_reads_as_none(tmp_path: Path) -> None:
    fetch, ctx, _reqs, _muts = _fetch_rig(tmp_path)
    res = fetch.run({"url": SEARCH, "method": "POST", "content_type": "json",
                     "body": {"q": "Z" * (_hf.REQ_INPUTS_MAX + 100)}}, make_guard(), ctx)
    raw = Path(res.raw_ref).read_text(encoding="utf-8", errors="replace")
    assert f"{_hf.REQ_INPUTS_HEADER}: (truncated)" in raw
    assert request_inputs(Path(res.raw_ref)) is None


def test_i676_a_crlf_bearing_body_value_does_not_break_the_separator(tmp_path: Path) -> None:
    fetch, ctx, _reqs, _muts = _fetch_rig(tmp_path)
    res = fetch.run({"url": SEARCH, "method": "POST", "content_type": "json",
                     "body": {"q": "a\r\n\r\nb"}}, make_guard(), ctx)
    raw = Path(res.raw_ref).read_bytes()
    # ensure_ascii escapes the CRLFs in the inputs JSON => still ONE real separator in the HEAD
    head = raw.split(b"\r\n\r\n", 1)[0]
    assert _hf.REQ_INPUTS_HEADER.encode() in head
    assert request_inputs(Path(res.raw_ref)) == {"b:q": "a\r\n\r\nb"}


# --- I677 (DUO) manifestly mutating POST REFUSED unsent + classified --------------------------

@pytest.mark.parametrize(("path", "body", "kind"), [
    ("/login", {"user": "x", "password": "y"}, "destructive"),
    ("/account/delete", {"id": "1"}, "destructive"),
    ("/items", {"action": "delete", "id": "1"}, "destructive"),
    ("/checkout", {"amount": "10"}, "financial"),
    ("/cart", {"action": "pay", "amount": "5"}, "financial"),
], ids=["auth-login", "destructive-path", "destructive-body", "financial-path", "financial-body"])
def test_i677_mutating_post_is_refused_unsent_and_classified(
        path: str, body: dict[str, Any], kind: str, tmp_path: Path) -> None:
    fetch, ctx, reqs, muts = _fetch_rig(tmp_path)
    res = fetch.run({"url": f"{TARGET}{path}", "method": "POST", "content_type": "form",
                     "body": body}, make_guard(), ctx)
    assert reqs == [] and muts == []  # NOTHING reached the transport (never mutating=True)
    assert res.facts["mutating_refused"] is True
    assert res.facts["mutating_kind"] == kind
    assert res.facts["origin"] == HOST  # netloc ONLY, no path/param/body
    assert res.raw_ref == ""
    assert "refused" in res.summary and "not sent" in res.summary


def test_i677_http_fetch_source_has_no_escalation_coupling() -> None:
    src = (SRC / "tools" / "recon" / "http_fetch.py").read_text(encoding="utf-8")
    assert "escalat" not in src  # no escalat* substring anywhere (summary, names, comments)
    assert "bughunter.escalation" not in src


# --- I678 (DUO) verifier request-aware (POST attributability), CONDITIONAL --------------------

def _marker_sig(resp: str, base: str) -> dict[str, Any]:
    return {"kind": "marker_raw_reflection", "marker": MARKER,
            "response_ref": resp, "baseline_ref": base}


def _reflecting_body(marker: str = "") -> bytes:
    return f'<html><input value="{marker}"></html>'.encode()


# MANDATORY case 1: marker injected in the POST BODY, reflected RAW -> attributable ACCEPT.
def test_i678_mandatory_case1_marker_in_post_body_attributable_accept(tmp_path: Path) -> None:
    r = tmp_path / "raw"
    base = write_post_art(r, "base.http", _reflecting_body(), content_type="json",
                          inputs={"b:q": "baseline"})
    resp = write_post_art(r, "resp.http", _reflecting_body(MARKER), content_type="json",
                          inputs={"b:q": MARKER})
    vr = verify_finding_signal(_marker_sig(resp, base), r)
    assert vr.ok is True
    assert vr.diff.endswith("; request attributable (same POST, one input field differs)")
    assert MARKER not in vr.diff and "b:q" not in vr.diff  # anti-leak: no field name/value


@pytest.mark.parametrize(("variant", "reason"), [
    ("two_fields", "the marker is not carried by the single differing POST field"),
    ("ctype", "content-type differs between the two POST artefacts"),
    ("truncated", "POST inputs missing or unattributable (truncated/unparsable)"),
    ("fieldset", "POST requests differ in their field set, not in one injected field"),
    ("not_carried", "the marker is not carried by the single differing POST field"),
], ids=["two-fields", "content-type", "truncated", "field-set", "marker-not-in-field"])
def test_i678_mandatory_case1_non_attributable_post_marker_refused(
        variant: str, reason: str, tmp_path: Path) -> None:
    r = tmp_path / "raw"
    # the RAW reflection always holds (v1.78.1 checks pass); the refusal is attributability.
    resp_body = _reflecting_body(MARKER)
    if variant == "two_fields":
        base_in, resp_in, ctype = {"b:q": "base", "b:x": "s"}, {"b:q": MARKER, "b:x": "t"}, "json"
    elif variant == "ctype":
        base_in, resp_in, ctype = {"b:q": "base"}, {"b:q": MARKER}, "form"  # base json, resp form
    elif variant == "truncated":
        base_in, resp_in, ctype = {"b:q": "base"}, "(truncated)", "json"
    elif variant == "fieldset":
        base_in, resp_in, ctype = {"b:q": "base"}, {"b:z": MARKER}, "json"
    else:  # not_carried: the single differing field does NOT carry the marker (another does)
        resp_body = f'<html><p>{MARKER}</p><input value="x"></html>'.encode()
        base_in, resp_in, ctype = {"b:q": "base"}, {"b:q": "other"}, "json"
    base = write_post_art(r, "base.http", _reflecting_body(), content_type="json", inputs=base_in)
    resp = write_post_art(r, "resp.http", resp_body, content_type=ctype, inputs=resp_in)
    vr = verify_finding_signal(_marker_sig(resp, base), r)
    assert vr.ok is False and vr.reason == reason


def test_i678_zero_differing_fields_in_a_post_pair_is_refused(tmp_path: Path) -> None:
    """A POST pair with IDENTICAL inputs (0 fields differ) but the marker raw in the response and
    absent from the baseline: the differential is attributable to NO injected field => REFUSE
    (number of differing fields must be EXACTLY one, not zero)."""
    r = tmp_path / "raw"
    base = write_post_art(r, "base.http", _reflecting_body(), content_type="json",
                          inputs={"b:q": "same"})
    resp = write_post_art(r, "resp.http", _reflecting_body(MARKER), content_type="json",
                          inputs={"b:q": "same"})
    vr = verify_finding_signal(_marker_sig(resp, base), r)
    assert vr.ok is False
    assert vr.reason == "the marker is not carried by the single differing POST field"


def _bool_sig(t1: str, f1: str, t2: str, f2: str) -> dict[str, Any]:
    return {"kind": "boolean_differential", "true_ref": t1, "false_ref": f1,
            "true_ref_2": t2, "false_ref_2": f2}


# MANDATORY case 2: boolean differential on a POST body FIELD.
def test_i678_mandatory_case2_boolean_on_post_field_attributable_accept(tmp_path: Path) -> None:
    r = tmp_path / "raw"
    long_b, short_b = b"<ul><li>a</li><li>b</li></ul>", b"<ul></ul>"
    t1 = write_post_art(r, "t1.http", long_b, content_type="json", inputs={"b:q": "TRUE"})
    f1 = write_post_art(r, "f1.http", short_b, content_type="json", inputs={"b:q": "FALSE"})
    t2 = write_post_art(r, "t2.http", long_b, content_type="json", inputs={"b:q": "TRUE"})
    f2 = write_post_art(r, "f2.http", short_b, content_type="json", inputs={"b:q": "FALSE"})
    vr = verify_finding_signal(_bool_sig(t1, f1, t2, f2), r)
    assert vr.ok is True
    assert vr.diff.endswith("; request attributable (same POST, one input field differs)")


def test_i678_mandatory_case2_boolean_extra_field_refused(tmp_path: Path) -> None:
    r = tmp_path / "raw"
    long_b, short_b = b"<ul><li>a</li><li>b</li></ul>", b"<ul></ul>"
    t1 = write_post_art(r, "t1.http", long_b, content_type="json", inputs={"b:q": "TRUE"})
    f1 = write_post_art(r, "f1.http", short_b, content_type="json", inputs={"b:q": "FALSE"})
    # the SECOND trial's TRUE/FALSE differ in TWO fields (q AND an extra z) -> not attributable
    t2 = write_post_art(r, "t2.http", long_b, content_type="json",
                        inputs={"b:q": "TRUE", "b:z": "p"})
    f2 = write_post_art(r, "f2.http", short_b, content_type="json",
                        inputs={"b:q": "FALSE", "b:z": "r"})
    vr = verify_finding_signal(_bool_sig(t1, f1, t2, f2), r)
    assert vr.ok is False
    assert vr.reason == (
        "a trial's TRUE/FALSE POST requests are not attributable to one injected field")


def test_i678_d_get_regression_branch_inactive_byte_exact(tmp_path: Path) -> None:
    """A marker / boolean signal over GET (no metadata) artefacts behaves EXACTLY as v1.78.1: the
    attributability branch is INACTIVE and the diff carries NO suffix."""
    r = tmp_path / "raw"
    base = write_art(r, "base.http", b"<html>clean</html>", elapsed=7)
    resp = write_art(r, "resp.http", _reflecting_body(MARKER), elapsed=7)
    vr = verify_finding_signal(_marker_sig(resp, base), r)
    assert vr.ok is True
    assert "request attributable" not in vr.diff  # INACTIVE: v1.78.1 diff, no suffix


def test_i678_d_one_post_one_get_is_inactive(tmp_path: Path) -> None:
    """EITHER artefact not POST => INACTIVE (v1.78.1). A POST response vs a GET baseline accepts
    with NO suffix even though their field sets are incomparable."""
    r = tmp_path / "raw"
    base = write_art(r, "base.http", b"<html>clean</html>", elapsed=7)  # GET, no metadata
    resp = write_post_art(r, "resp.http", _reflecting_body(MARKER), content_type="json",
                          inputs={"b:q": MARKER})
    vr = verify_finding_signal(_marker_sig(resp, base), r)
    assert vr.ok is True and "request attributable" not in vr.diff


def test_i678_e_verifier_stays_pure_no_read_outside_raw_dir(tmp_path: Path) -> None:
    """The POST readers never widen the anti-exfil guard: a ref outside raw_dir is still refused
    before any head is read."""
    r = tmp_path / "raw"
    r.mkdir()
    outside = tmp_path / "secret.http"
    outside.write_bytes(b"HTTP 200 OK\r\n\r\n" + MARKER.encode())
    base = write_post_art(r, "base.http", _reflecting_body(), content_type="json",
                          inputs={"b:q": "base"})
    vr = verify_finding_signal(_marker_sig(str(outside), base), r)
    assert vr.ok is False and "raw_dir" in vr.reason


# --- I679 emit_finding records the real Endpoint.method -----------------------------------------

def test_i679_emit_records_post_method_from_a_post_artefact(tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    base = write_post_art(ctx.raw_dir, "base.http", _reflecting_body(), content_type="json",
                          inputs={"b:q": "base"})
    resp = write_post_art(ctx.raw_dir, "resp.http", _reflecting_body(MARKER), content_type="json",
                          inputs={"b:q": MARKER})
    record_pair(ctx, SEARCH, resp, base, values=(MARKER, "base"), json_body=True)
    res = emit.run(base_args(url=SEARCH, signal=_marker_sig(resp, base)), guard, ctx)
    assert res.facts["accepted"] is True
    (ep,) = memory.endpoints()
    assert ep.method == "POST"


def test_i679_emit_records_get_method_from_a_get_artefact(tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    base = write_art(ctx.raw_dir, "base.http", b"clean", elapsed=7)
    resp = write_art(ctx.raw_dir, "resp.http", _reflecting_body(MARKER), elapsed=7)
    record_pair(ctx, SEARCH, resp, base)
    emit.run(base_args(url=SEARCH, signal=_marker_sig(resp, base)), guard, ctx)
    (ep,) = memory.endpoints()
    assert ep.method == "GET"  # v1.78.1 byte-exact


# --- I680 MCP surface / catalogue unchanged; _HTTP_FETCH params enriched ----------------------

def test_i680_http_fetch_spec_params_and_surface() -> None:
    (fetch_spec,) = [s for s in hunter_tool_specs() if s.name == "http_fetch"]
    assert set(fetch_spec.parameters) == {"url", "method", "body", "content_type"}
    assert _names(tool_specs()) == ["http_probe"]  # MCP surface unchanged
    assert "http_fetch" not in _names(all_tool_specs())
    assert _names(hunter_tool_specs()) == ["http_probe", "http_fetch", "emit_finding"]


# --- I681 / MANDATORY case 4 (part 2): cmd_hunt escalates a refused mutating POST -------------

class _PostBrain:
    """A scripted model whose steps are an explicit list of actions (one per step), ending in
    final. It only reads how many OBSERVATION blocks it has seen to pick the next action."""

    def __init__(self, actions: list[dict[str, Any]]) -> None:
        self.actions = actions
        self.observations: list[str] = []

    def complete(self, req: CompletionRequest) -> CompletionResult:
        obs = [m.content.removeprefix(OBS_PREFIX) for m in req.messages
               if m.role == "user" and m.content.startswith(OBS_PREFIX)]
        self.observations = obs
        action = (self.actions[len(obs)] if len(obs) < len(self.actions)
                  else {"tool": "final", "args": {"summary": "done"}})
        return CompletionResult(text=json.dumps({"thought": "t", "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


def _post_action(path: str, body: dict[str, Any], *, content_type: str = "form") -> dict[str, Any]:
    return {"tool": "http_fetch", "args": {"url": f"https://{E2E_TARGET}{path}",
                                           "method": "POST", "content_type": content_type,
                                           "body": body}}


def test_i681_mandatory_case4_mutating_posts_are_escalated_for_human_review(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    brain = _PostBrain([
        _post_action("/checkout", {"amount": "10"}),        # financial -> refused unsent
        _post_action("/account/delete", {"id": "1"}),       # destructive -> refused unsent
    ])
    run = run_free_hunt(tmp_path, monkeypatch, brain=brain,
                        handler=lambda req: httpx.Response(200, content=b"never"), max_steps=4)
    assert run.code == 0
    assert run.served == []  # BOTH mutating POSTs refused before any network call
    # cmd_hunt recorded exactly two human-review escalations on the EXISTING S18 reason codes
    records = _load_escalations(run.tdir)
    assert len(records) == 2
    by_kind = {r.reason_code: r for r in records.values()}
    assert set(by_kind) == {_ReasonCode.RISK_FINANCIAL_TRANSACTION,
                            _ReasonCode.RISK_DESTRUCTIVE_OR_SHARED_WRITE}
    for kind, rec in (("financial", by_kind[_ReasonCode.RISK_FINANCIAL_TRANSACTION]),
                      ("destructive", by_kind[_ReasonCode.RISK_DESTRUCTIVE_OR_SHARED_WRITE])):
        assert rec.subject.origin == E2E_TARGET  # netloc ONLY
        assert rec.subject.host is None and rec.subject.endpoint_id is None  # no path/param
        assert rec.dedup_key == f"mutpost:{rec.target}:{E2E_TARGET}:{kind}"
        assert rec.pending_behavior.value == "SKIP_LEAD"
    # idempotent on re-run: the SAME dedup_keys upsert to nothing new
    again = [_make_record(r.reason_code, target=r.target,
                          subject=_Subject(origin=r.subject.origin),
                          trigger=_Trigger(source=_TriggerSource.probe),
                          dedup_key=r.dedup_key, ts=r.ts) for r in records.values()]
    assert _upsert_many(run.tdir, again) == (0, 2)


def test_i681_no_record_when_no_mutating_post(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A plain benign GET hunt writes NO escalation (no clock, no store, no file)."""
    run = run_free_hunt(tmp_path, monkeypatch)  # the marker HandleReadingBrain, benign GETs
    assert run.code == 0
    assert not (run.tdir / "escalations.jsonl").exists()
    assert _load_escalations(run.tdir) == {}


# --- I682 / MANDATORY case 3: NoSQLi $ne/$eq DETECTION end-to-end via run_react ---------------

def _nosqli_server(req: httpx.Request) -> httpx.Response:
    """A filter that returns MANY rows for a non-matching ``$ne`` (TRUE widens the set) and NONE
    for an equality to the reserved marker (FALSE empties it). DETECTION only: the server merely
    honours the operator — nothing is extracted."""
    widened = b'"$ne"' in req.content
    body = (b"<ul><li>a</li><li>b</li><li>c</li></ul>" if widened else b"<ul></ul>")
    return httpx.Response(200, headers={"content-type": "text/html"}, content=body)


class _NoSqliBrain:
    """Drives http_fetch POST(json) {name:{$ne:marker}} (TRUE) vs {name:marker} (FALSE) twice,
    then emit_finding(boolean_differential) citing the four handles — CWE-943 by overlap."""

    def __init__(self) -> None:
        self.observations: list[str] = []
        self.handles: list[str] = []
        self.emitted_signal = ""
        self.field = "name"

    def _probe(self, true: bool) -> dict[str, Any]:
        value: Any = {"$ne": MARKER} if true else MARKER
        return {"tool": "http_fetch", "args": {
            "url": f"https://{E2E_TARGET}/search", "method": "POST", "content_type": "json",
            "body": {self.field: value}}}

    def complete(self, req: CompletionRequest) -> CompletionResult:
        obs = [m.content.removeprefix(OBS_PREFIX) for m in req.messages
               if m.role == "user" and m.content.startswith(OBS_PREFIX)]
        self.observations = obs
        if len(obs) in (0, 2):
            action: dict[str, Any] = self._probe(True)
        elif len(obs) in (1, 3):
            action = self._probe(False)
        elif len(obs) == 4:
            self.handles = [first_line_handle(o) for o in obs]
            sig = _bool_sig(self.handles[0], self.handles[1], self.handles[2], self.handles[3])
            self.emitted_signal = json.dumps(sig)
            action = {"tool": "emit_finding", "args": base_args(
                url=f"https://{E2E_TARGET}/search", title="NoSQL operator injection",
                family="nosqli", severity="HIGH", cwe=["CWE-943"], wstg=["WSTG-INPV-05"],
                signal=self.emitted_signal)}
        else:
            action = {"tool": "final", "args": {"summary": "done"}}
        return CompletionResult(text=json.dumps({"thought": "t", "action": action}),
                                prompt_tokens=5, completion_tokens=5, finish_reason="stop",
                                tool_calls=None)


def test_i682_mandatory_case3_nosqli_detection_yields_one_draft(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    brain = _NoSqliBrain()
    run = run_free_hunt(tmp_path, monkeypatch, brain=brain, handler=_nosqli_server, max_steps=7)
    assert run.code == 0
    assert [r["action"]["tool"] for r in run.records] == [
        "http_fetch", "http_fetch", "http_fetch", "http_fetch", "emit_finding", "final"]
    assert len(run.served) == 4  # four POSTs; emit_finding sent nothing
    (finding,) = run.memory.findings()
    assert finding.status == "draft" and finding.validator is None
    assert finding.cwe == ["CWE-943"]
    assert finding.evidence.diff.endswith(
        "; request attributable (same POST, one input field differs)")
    # DETECTION only: every sent request varied ONLY the operator on the single field (b:name),
    # no projection / $where / regex dump. Re-read the four artefacts' recorded inputs.
    tdir = run.tdir
    for rec in run.records[:4]:
        inputs = request_inputs(Path(rec["observation_raw_ref"]))
        assert inputs is not None and set(inputs) == {"b:name"}
    assert request_method(Path(run.records[0]["observation_raw_ref"])) == "POST"
    assert tdir.exists()


# --- I683 perimeter / re-pin: escalation + tools/vuln intact, no stray src file ---------------
# Step-1b's own base is 084e7a9 (acc3c0d is the wider S19 base); Step-1b edits only existing src
# files and must add NONE.
STEP1B_BASE = "084e7a9"


def _git_ok() -> bool:
    try:
        return subprocess.run(["git", "rev-parse", "--verify", STEP1B_BASE], cwd=REPO,
                              capture_output=True, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def test_i683_escalation_and_vuln_trees_are_untouched_since_base() -> None:
    if not _git_ok():
        pytest.skip("git base unavailable")
    for tree in (("src/bughunter/escalation",), ("src/bughunter/tools/vuln",
                 # RE1 (PLAN §RE1.9): per-FILE, compensated by I814
                  ":(exclude)src/bughunter/tools/vuln/cmdi_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/cors_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/idor_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/jwt_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/nosqli_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/open_redirect_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/path_traversal_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/sqli_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/ssti_probe.py",
                  ":(exclude)src/bughunter/tools/vuln/xss_probe.py",
                  # BH84 (PLAN §BH84.5): per-FILE, compensated by I1133
                  ":(exclude)src/bughunter/tools/vuln/csrf_probe.py",
                  ),
                 # T1 (PLAN §T1.6): per-FILE, compensated by I688
                 ("src/bughunter/security", ":(exclude)src/bughunter/security/scope.py",
                  # BH68 (PLAN §BH68.7): per-FILE, compensated by I943
                  ":(exclude)src/bughunter/security/scope_guard.py")):
        res = subprocess.run(["git", "diff", "--quiet", STEP1B_BASE, "--", *tree], cwd=REPO,
                             capture_output=True, check=False)
        assert res.returncode == 0, f"{tree} changed since {STEP1B_BASE}"


def test_i683_no_new_source_file_since_base() -> None:
    if not _git_ok():
        pytest.skip("git base unavailable")
    out = subprocess.run(["git", "diff", "--name-status", "--diff-filter=A", STEP1B_BASE, "--",
                          "src/bughunter"], cwd=REPO, capture_output=True, check=False)
    added = [ln for ln in out.stdout.decode().splitlines() if ln.strip()]
    # CC1 (PLAN §CC1.8): run_control.py is the ONLY admitted addition, compensated by I798
    # (absent from this list as long as it is untracked)
    # RE1 (PLAN §RE1.9): + exactly three modules, compensated by I814
    # BH73 (PLAN §BH73.7): + the NEW identity-carrier module (the free-hunt eyes' opt-in carrier)
    assert set(added) <= {"A\tsrc/bughunter/orchestrator/run_control.py",
                          "A\tsrc/bughunter/memory/replay.py",
                          "A\tsrc/bughunter/tools/proof.py",
                          "A\tsrc/bughunter/tools/replay.py",
                          "A\tsrc/bughunter/tools/identity_carrier.py",
                          # BH85 (PLAN §BH85.2): the NEW lanes package + 3 lane skills + manifest
                          "A\tsrc/bughunter/orchestrator/lanes/__init__.py",
                          "A\tsrc/bughunter/orchestrator/lanes/schema.py",
                          "A\tsrc/bughunter/orchestrator/lanes/registry.py",
                          "A\tsrc/bughunter/orchestrator/lanes/router.py",
                          "A\tsrc/bughunter/orchestrator/lanes/specialist.py",
                          "A\tsrc/bughunter/orchestrator/lanes/dispatcher.py",
                          "A\tsrc/bughunter/orchestrator/lanes/coverage.py",
                          "A\tsrc/bughunter/skills/lanes/_lanes_manifest.json",
                          "A\tsrc/bughunter/skills/lanes/INPV-01/SKILL.md",
                          "A\tsrc/bughunter/skills/lanes/INPV-05/SKILL.md",
                          "A\tsrc/bughunter/skills/lanes/AUTHZ-04/SKILL.md",
                          # BH90 (PLAN §BH90.x): the 4 NEW lane skills + manifest
                          "A\tsrc/bughunter/skills/lanes/INPV-12/SKILL.md",
                          "A\tsrc/bughunter/skills/lanes/INPV-18/SKILL.md",
                          "A\tsrc/bughunter/skills/lanes/CLNT-07/SKILL.md",
                          "A\tsrc/bughunter/skills/lanes/INPV-05.6/SKILL.md"}, (
        f"unexpected new src files: {added}")
