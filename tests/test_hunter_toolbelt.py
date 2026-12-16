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
import os
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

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
from bughunter.tools.base import RunCtx, ScopeViolation, SessionStore, whitespace_token_count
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
    {"title": ""}, {"title": "   "}, {"url": ""}, {"url": "   "},
    {"signal": {"kind": "nope"}}, {"signal": {}}, {"signal": "notamapping"}, {"signal": 5}],
    ids=["blank-title", "ws-title", "blank-url", "ws-url", "bad-kind", "no-kind",
         "signal-str", "signal-int"])
def test_i664_emit_raises_valueerror_on_missing_or_malformed_structure(
        over: dict[str, Any], tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    with pytest.raises(ValueError):
        emit.run(base_args(**over), guard, ctx)
    assert memory.findings() == []  # structural refusal => no draft


def test_i664_emit_scrubs_secrets_in_title_and_repro_steps(tmp_path: Path) -> None:
    emit, memory, guard, ctx = emit_env(tmp_path)
    sig = _refl_signal(ctx.raw_dir, resp_body=f"<a title={MARKER}>x</a>".encode(),
                       base_body=b"clean")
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
    for name in ("tool_specs", "all_tool_specs", "build_runtime_tools", "build_tools"):
        assert ast.dump(_top_def(now_src, name)) == ast.dump(_top_def(base_src, name)), name


def test_i665_mcp_and_xbow_untouched() -> None:
    if _git_show(BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    diff = subprocess.run(["git", "diff", "--quiet", BASE, "--", "src/bughunter/mcp",
                           "src/bughunter/eval/xbow_solver.py", "src/bughunter/training/export.py"],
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
    # the served tools dict carries http_fetch (HttpFetch) + emit_finding (EmitFinding)
    tools = kw["tools"]
    assert isinstance(tools, ast.Dict)
    served = {ast.literal_eval(k): v for k, v in zip(tools.keys, tools.values, strict=True)
              if isinstance(k, ast.Constant)}
    assert set(served) == {"http_fetch", "emit_finding"}
    ctors = {name: v.func.id for name, v in served.items()
             if isinstance(v, ast.Call) and isinstance(v.func, ast.Name)}
    assert ctors == {"http_fetch": "HttpFetch", "emit_finding": "EmitFinding"}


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
    assert "bughunter.tools.recon.http_fetch.HttpFetch" in imports
    assert "bughunter.tools.emit_finding.EmitFinding" in imports
    assert "bughunter.orchestrator.tools_registry.hunter_tool_specs" in imports
    assert "bughunter.orchestrator.tools_registry.tool_specs" not in imports  # free hunt only


# === I667 regression: the deterministic auto-hunt path is INTACT ==============================

def test_i667_auto_hunt_deterministic_path_is_byte_for_byte_the_base() -> None:
    if _git_show(BASE, "src/bughunter/cli.py") is None:
        pytest.skip("git history unavailable")
    paths = [f"src/bughunter/orchestrator/{m}.py"
             for m in ("autohunt", "pipeline", "react", "verticals")]
    paths += ["tests/golden", "tests/fixtures", "tests/conftest.py"]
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
    vuln = subprocess.run(["git", "diff", "--quiet", BASE, "--", "src/bughunter/tools/vuln"],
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
