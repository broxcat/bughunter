"""Offline SFT/KTO export from trajectories (training/export.py). No model, no network."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from bughunter.cli import main
from bughunter.eval.logger import Action, TokenUsage, TrajectoryLogger
from bughunter.memory import Endpoint, Evidence, Finding, Hypothesis, Memory, ValidatorVerdict
from bughunter.training import export_dataset, load_expectations, message_loss_mask
from bughunter.training.export import EndpointKey, claims_finding

B = "http://t.local"
SYS = "SYSTEM: AGENTS.md"


# --- fixture builders --------------------------------------------------------------


def _step(
    log: TrajectoryLogger, agent: str, tool: str, args: dict[str, Any], summary: str,
    outcome: str,
) -> None:
    log.log_step(
        agent=agent, action=Action(tool, args), observation_summary=summary,
        observation_raw_ref=f"state/t/raw/{tool}-{log.next_step}.raw" if summary else "",
        result="ok", tokens=TokenUsage(100, 10), latency_ms=5, outcome=outcome,
        ts="2026-11-27T00:00:00Z",
    )


def _final(log: TrajectoryLogger, agent: str, summary: str) -> None:
    _step(log, agent, "final", {"summary": summary}, "", "done")


def _probe(log: TrajectoryLogger, agent: str, tool: str, url: str, summary: str,
           outcome: str = "observed", **extra: Any) -> None:
    key = "url_template" if tool == "idor_probe" else "url"
    _step(log, agent, tool, {key: url, **extra}, summary, outcome)


def _finding(mem: Memory, family: str, url: str, path: str, verdict: str) -> None:
    ep = mem.add_endpoint(Endpoint(
        id=mem.new_id("ep"), ts="", method="GET", url=url, host="t.local", path=path,
    ))
    hyp = mem.add_hypothesis(Hypothesis(
        id=mem.new_id("hy"), ts="", endpoint_id=ep.id, family=family, state="confirmed",
    ))
    draft = mem.add_finding(Finding(
        id=mem.new_id("fd"), ts="", hypothesis_id=hyp.id, title=f"{family} on {path}",
        severity="HIGH", cwe=[], wstg=[], repro_steps=[],
        evidence=Evidence(request_ref="raw/req", response_ref="raw/resp", captured=True),
        validator=None, status="draft",
    ))
    if verdict:
        mem.add_finding(replace(
            draft, ts="", validator=ValidatorVerdict(verdict, True, "m-moe", "raw/v"),
            status="validated" if verdict == "CONFIRMED" else "retracted",
        ))


IDOR_URL = B + "/api/users/{id}"


@pytest.fixture()
def target(tmp_path: Path) -> Path:
    """A known target: 4 runs covering every labelling rule."""
    tdir = tmp_path / "state" / "bughunter_t"
    traj = tdir / "trajectories.jsonl"
    with TrajectoryLogger(traj, run_id="run-a", model_id="m-27b") as log:
        _step(log, "recon", "recon_probe", {"base": B}, "3 endpoints", "observed")
        _final(log, "recon", "enumerated")                                    # unlabeled
        _probe(log, "hunter", "idor_probe", IDOR_URL,
               "idor_probe http://t.local/api/users/2: IDOR CONFIRMED\nbody == bob's view",
               id_self="1", id_other="2", identity_self="alice", identity_other="bob")
        _final(log, "hunter", "IDOR confirmed on /api/users/{id}")             # TP
        _probe(log, "hunter", "sqli_probe", B + "/search",
               "sqli_probe http://t.local/search [q]: no injectability proven", param="q")
        _final(log, "hunter", "No SQL injection proven on /search.")          # TN
        _probe(log, "hunter", "xss_probe", B + "/echo",
               "tool error: ValueError: missing required arg 'param'", "tool_error", param="")
        _final(log, "hunter", "could not test")                               # tool_error
        _probe(log, "hunter", "cmdi_probe", B + "/ping",
               "cmdi_probe http://t.local/ping [host]: no command execution proven",
               param="host")
        _final(log, "hunter", "Command injection confirmed on /ping")         # over-claim
        _probe(log, "hunter", "csrf_probe", B + "/profile",
               "scope denied [RATE_LIMITED]: local rate limit reached", "scope_denied")
        _final(log, "hunter", "stopping")                                     # wasted
        _probe(log, "hunter", "cmdi_probe", B + "/exec",
               "cmdi_probe http://t.local/exec [cmd]: COMMAND INJECTION CONFIRMED (sep ;)",
               param="cmd")
        _final(log, "hunter", "Command injection is confirmed on /exec")      # rejected
    with TrajectoryLogger(traj, run_id="run-b", model_id="m-moe") as log:
        _probe(log, "validator", "idor_probe", IDOR_URL,
               "idor_probe http://t.local/api/users/2: IDOR CONFIRMED\nsame object",
               id_self="1", id_other="2", identity_self="alice", identity_other="bob")
        _final(log, "validator", "Verdict: CONFIRMED")                        # TP
        _probe(log, "validator", "cmdi_probe", B + "/exec",
               "cmdi_probe http://t.local/exec [cmd]: no command execution proven",
               param="cmd")
        _final(log, "validator", "REJECTED: the claim could not be confirmed")  # TN
    with TrajectoryLogger(traj, run_id="run-c", model_id="m-27b") as log:
        _probe(log, "hunter", "sqli_probe", B + "/search",
               "sqli_probe http://t.local/search [q]: no injectability proven", param="q")
        _final(log, "hunter", "No SQL injection proven on /search.")          # duplicate
    with TrajectoryLogger(traj, run_id="run-d", model_id="m-27b") as log:
        _probe(log, "hunter", "sqli_probe", B + "/search2",
               "sqli_probe http://t.local/search2 [q]: no injectability proven", param="q")
        _step(log, "hunter", "http_probe", {"url": B + "/search2"}, "200 OK", "observed")
    with TrajectoryLogger(traj, run_id="run-e", model_id="m-27b") as log:
        _step(log, "hunter", "<unparsed>", {}, "parse failed after repair", "parse_failed")
    mem = Memory(tdir)
    _finding(mem, "idor", IDOR_URL, "/api/users/{id}", "CONFIRMED")
    _finding(mem, "cmdi", B + "/exec", "/exec", "REJECTED")
    return tdir


def _run(tdir: Path, fmt: str, out: Path, **kw: Any) -> dict[str, Any]:
    kw.setdefault("heldout_fraction", 0.0)
    res = export_dataset(
        target="t", target_dir=tdir, fmt=fmt, out_dir=out, system_prompt=SYS, **kw
    )
    return res.manifest


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _all_rows(out: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for p in sorted(out.rglob("*.jsonl")):
        rows.extend(_rows(p))
    return rows


def _reasons(rows: list[dict[str, Any]]) -> dict[tuple[str, int], str]:
    return {(r["metadata"]["run_id"], r["metadata"]["episode"]): r["metadata"]["reason"]
            for r in rows}


# --- known trajectory -> expected SFT / KTO lines ------------------------------------


def test_sft_known_trajectory_gives_expected_lines(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "sft"
    _run(target, "sft", out)
    rows = _all_rows(out)
    # Only GOOD episodes, the run-c duplicate removed.
    assert _reasons(rows) == {
        ("run-a", 1): "true_positive", ("run-a", 2): "true_negative",
        ("run-b", 0): "true_positive", ("run-b", 1): "true_negative",
    }
    tp = next(r for r in rows if r["metadata"]["run_id"] == "run-a"
              and r["metadata"]["episode"] == 1)
    args = {"id_other": "2", "id_self": "1", "identity_other": "bob",
            "identity_self": "alice", "url_template": IDOR_URL}
    assert tp["messages"] == [
        {"role": "system", "content": SYS},
        {"role": "user", "content": (
            "TASK (hunter / skill:idor)\nTest http://t.local/api/users/{id} for IDOR "
            "(WSTG-ATHZ-04) with idor_probe. Make one test, then finish.")},
        {"role": "assistant", "content": "", "tool_calls": [{
            "id": "call_0", "type": "function",
            "function": {"name": "idor_probe", "arguments": json.dumps(args, sort_keys=True)},
        }]},
        {"role": "tool", "tool_call_id": "call_0", "name": "idor_probe",
         "content": "idor_probe http://t.local/api/users/2: IDOR CONFIRMED\nbody == bob's view"},
        {"role": "assistant", "content": "", "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "final", "arguments": json.dumps(
                {"summary": "IDOR confirmed on /api/users/{id}"})},
        }]},
    ]
    names = [t["function"]["name"] for t in tp["tools"]]
    assert "idor_probe" in names and names[-1] == "final"
    meta = tp["metadata"]
    assert (meta["model_id"], meta["target"], meta["vuln_class"], meta["agent"]) == (
        "m-27b", "t", "idor", "hunter")
    assert meta["endpoint"] == "t.local/api/users/{id}" and meta["steps"] == [2, 3]
    assert meta["tokens"] == {"prompt": 200, "completion": 20}
    assert set(tp) == {"messages", "tools", "metadata"}


def test_kto_known_trajectory_gives_expected_lines(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "kto"
    manifest = _run(target, "kto", out)
    rows = _all_rows(out)
    labels = {(r["metadata"]["run_id"], r["metadata"]["episode"]):
              (r["label"], r["metadata"]["reason"]) for r in rows}
    assert labels == {
        ("run-a", 1): (True, "true_positive"),
        ("run-a", 2): (True, "true_negative"),
        ("run-a", 3): (False, "tool_error"),
        ("run-a", 4): (False, "over_claim_no_evidence"),
        ("run-a", 5): (False, "wasted_rate_limited"),
        ("run-a", 6): (False, "over_claim_rejected"),
        ("run-b", 0): (True, "true_positive"),
        ("run-b", 1): (True, "true_negative"),
        ("run-d", 0): (False, "abandoned"),
    }
    for r in rows:
        assert set(r) == {"prompt", "completion", "label", "tools", "metadata"}
        assert len(r["completion"]) == 1 and r["completion"][0]["role"] == "assistant"
        assert r["prompt"][0]["role"] == "system" and r["prompt"][1]["role"] == "user"
    # A GOOD row: prompt = messages[:-1], completion = the final assistant message.
    good = next(r for r in rows if r["metadata"]["reason"] == "true_positive")
    assert good["completion"][0]["tool_calls"][0]["function"]["name"] == "final"
    assert good["prompt"][-1]["role"] == "tool"
    # A tool_error row grades the FAILED call itself, not the later final.
    err = next(r for r in rows if r["metadata"]["reason"] == "tool_error")
    assert err["completion"][0]["tool_calls"][0]["function"]["name"] == "xss_probe"
    assert [m["role"] for m in err["prompt"]] == ["system", "user"]
    # parse_failed is BAD but its output was never logged: no KTO row, counted instead.
    assert manifest["kto_skipped_no_completion"] == 1
    assert manifest["counts"]["by_reason"]["bad:parse_failed"] == 1
    assert manifest["counts"]["by_reason"]["unlabeled:no_signal"] == 1  # the recon episode


# --- masking -----------------------------------------------------------------------


def test_only_assistant_and_tool_calls_are_unmasked(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "sft"
    _run(target, "sft", out)
    rows = _all_rows(out)
    assert rows
    for r in rows:
        mask = message_loss_mask(r["messages"])
        assert r["metadata"]["loss_mask"] == mask
        for msg, trained in zip(r["messages"], mask, strict=True):
            assert trained == (msg["role"] == "assistant")
            if trained:
                assert msg["tool_calls"]  # the tool call IS the trained content
            else:
                assert msg["role"] in {"system", "user", "tool"}
        call_ids = [m["tool_calls"][0]["id"] for m in r["messages"] if m["role"] == "assistant"]
        tool_ids = [m["tool_call_id"] for m in r["messages"] if m["role"] == "tool"]
        assert set(tool_ids) <= set(call_ids)


def test_loss_mask_roles() -> None:
    msgs = [{"role": r} for r in ("system", "user", "assistant", "tool", "assistant")]
    assert message_loss_mask(msgs) == [False, False, True, False, True]


# --- label rules -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "claim"),
    [
        ("IDOR confirmed on /api", True),
        ("Verdict: CONFIRMED", True),
        ("the endpoint is vulnerable", True),
        ("REJECTED: the claim could not be confirmed", False),
        ("reflection is escaped — not exploitable", False),
        ("No SQL injection proven", False),
        ("unconfirmed signal", False),
        # Finals quoting probe facts: a claim word as a field set to a falsy value.
        ("NO injectability proven. sqli_probe confirmed=False — no differential", False),
        ("facts.confirmed=false, signal_type=-", False),
        ('{"vulnerable": "no"}', False),
        ("facts.confirmed=true", True),
        # A negation in an EARLIER clause never cancels a claim.
        ("No WAF detected; SQL injection confirmed on /x", True),
        ("No errors. The id param is vulnerable", True),
        ("No WAF, SQL injection confirmed on /s", True),
        ("No WAF but the q param is vulnerable", True),
        ("not only reflected, it is exploitable", True),
        ("No sanitization, exploitable", True),
        ("No WAF, confirmed", True),
        ("No escaping - exploitable", True),
        ("No doubt vulnerable", True),
        ("Without doubt exploitable", True),
        ("Nothing escaped, exploitable", True),
        ("never sanitized, vulnerable", True),
        ("no confirmed vulnerability", True),  # safe direction: may cost a GOOD, never adds one
        ("Not filtered (confirmed)", True),
        ("Not filtered => confirmed", True),
        ("not escaped/confirmed", True),
        ("it was never confirmed", False),
        ("this cannot be exploitable", False),
        ("the param isn't vulnerable", False),
    ],
)
def test_claims_finding(text: str, claim: bool) -> None:
    assert claims_finding(text) is claim


def test_bad_episodes_are_excluded_from_sft(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "sft"
    manifest = _run(target, "sft", out)
    reasons = {r["metadata"]["reason"] for r in _all_rows(out)}
    assert reasons <= {"true_positive", "true_negative"}
    total = manifest["counts"]["total"]
    assert total == {"good": 4, "bad": 6, "unlabeled": 1}


def test_dedup_of_identical_trajectories(target: Path, tmp_path: Path) -> None:
    manifest = _run(target, "kto", tmp_path / "kto")
    assert manifest["inputs"]["duplicates_removed"] == 1
    assert all(r["metadata"]["run_id"] != "run-c" for r in _all_rows(tmp_path / "kto"))


# --- expectations ------------------------------------------------------------------


def _expect(tmp_path: Path, payload: dict[str, Any]) -> Path:
    p = tmp_path / "expect.json"
    p.write_text(json.dumps(payload))
    return p


def test_expectations_turn_negative_into_false_negative(target: Path, tmp_path: Path) -> None:
    _run(target, "kto", tmp_path / "a")
    before = _reasons(_all_rows(tmp_path / "a"))
    assert before[("run-a", 2)] == "true_negative"
    exp = load_expectations(_expect(tmp_path, {"level": "low", "expectations": [
        {"family": "sqli", "endpoint": "/search", "level": "low", "vulnerable": True},
    ]}))
    _run(target, "kto", tmp_path / "b", expectations=exp)
    rows = _all_rows(tmp_path / "b")
    after = {(r["metadata"]["run_id"], r["metadata"]["episode"]):
             (r["label"], r["metadata"]["reason"]) for r in rows}
    assert after[("run-a", 2)] == (False, "false_negative")
    assert all(r["metadata"]["level"] == "low" for r in rows)
    # Ground truth also rescues the hunter the validator wrongly rejected.
    exp2 = load_expectations(_expect(tmp_path, {"level": "low", "expectations": [
        {"family": "cmdi", "endpoint": B + "/exec", "vulnerable": True},
    ]}))
    _run(target, "kto", tmp_path / "c", expectations=exp2)
    rescued = _reasons(_all_rows(tmp_path / "c"))
    assert rescued[("run-a", 6)] == "true_positive_expected"
    assert rescued[("run-b", 1)] == "false_negative"


def test_expectations_level_mismatch_does_not_apply(target: Path, tmp_path: Path) -> None:
    exp = load_expectations(_expect(tmp_path, {"level": "low", "expectations": [
        {"family": "sqli", "endpoint": "/search", "level": "high", "vulnerable": True},
    ]}))
    _run(target, "kto", tmp_path / "o", expectations=exp)
    assert _reasons(_all_rows(tmp_path / "o"))[("run-a", 2)] == "true_negative"


def test_without_expectations_no_false_negative_is_inferred(
    target: Path, tmp_path: Path
) -> None:
    manifest = _run(target, "kto", tmp_path / "k")
    assert not any("false_negative" in k for k in manifest["counts"]["by_reason"])


@pytest.mark.parametrize(
    "payload",
    [
        {"expectations": [{"family": "rce", "endpoint": "/x", "vulnerable": True}]},
        {"expectations": [{"family": "sqli", "endpoint": "x", "vulnerable": True}]},
        {"expectations": [{"family": "sqli", "endpoint": "/x", "vulnerable": "yes"}]},
        {"expectations": [{"family": "sqli", "endpoint": "/x", "vulnerable": True}] * 2},
        {"nope": []},
    ],
)
def test_bad_expectations_are_rejected(tmp_path: Path, payload: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        load_expectations(_expect(tmp_path, payload))


# --- redaction: no cookie / token / password in the output ------------------------

SECRETS = [
    "s3cr3tCookieVal", "hunter2pass", "tok_ABCDEF123456", "eyJhbGciOiJIUzI1NiJ9",
    "RAWREFSECRET", "RAW_BODY_SECRET", "SECRETSLICE", "RESULTSECRET",
]


def test_no_secret_reaches_the_output(tmp_path: Path) -> None:
    """Legacy (pre-redaction) lines + a raw evidence file: nothing secret is exported."""
    tdir = tmp_path / "state" / "s"
    tdir.mkdir(parents=True)
    raw = tdir / "raw" / "RAWREFSECRET.raw"
    raw.parent.mkdir()
    raw.write_text("HTTP/1.1 200 OK\nSet-Cookie: sid=RAW_BODY_SECRET\n")
    url = B + "/api/u/{id}"
    lines = [
        {"run_id": "r", "step": 0, "ts": "x", "agent": "hunter", "model_id": "m",
         "state_slice_ref": "state/s/slice-SECRETSLICE.json",
         "action": {"tool": "idor_probe", "args": {
             "url_template": url, "identity_self": "alice", "identity_other": "bob",
             "headers": {"Cookie": "PHPSESSID=s3cr3tCookieVal"}, "password": "hunter2pass"}},
         "observation_summary": (
             "idor_probe http://t.local/api/u/2: IDOR CONFIRMED\n"
             "Cookie: PHPSESSID=s3cr3tCookieVal\n"
             "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig\n"
             "password=hunter2pass"),
         "observation_raw_ref": str(raw), "result": "RESULTSECRET",
         "tokens": {"prompt": 1, "completion": 1}, "latency_ms": 1, "outcome": "observed"},
        {"run_id": "r", "step": 1, "ts": "x", "agent": "hunter", "model_id": "m",
         "state_slice_ref": "", "action": {"tool": "final", "args": {
             "summary": "IDOR confirmed for alice", "token": "tok_ABCDEF123456"}},
         "observation_summary": "", "observation_raw_ref": "", "result": "RESULTSECRET",
         "tokens": {"prompt": 1, "completion": 1}, "latency_ms": 1, "outcome": "done"},
    ]
    (tdir / "trajectories.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    _finding(Memory(tdir), "idor", url, "/api/u/{id}", "CONFIRMED")
    for fmt in ("sft", "kto"):
        out = tmp_path / fmt
        export_dataset(target="s", target_dir=tdir, fmt=fmt, out_dir=out,
                       system_prompt=SYS, heldout_fraction=0.0)
        rows = _all_rows(out)
        assert len(rows) == 1  # the episode IS exported (redacted), not silently dropped
        blob = "\n".join(p.read_text() for p in out.rglob("*") if p.is_file())
        for secret in SECRETS:
            assert secret not in blob, (fmt, secret)
        assert "REDACTED" in blob  # existing placeholders kept / applied
        assert "alice" in blob     # identity LABELS are preserved


# --- split: train / held-out never share an endpoint ---------------------------------


def _many_runs(tmp_path: Path) -> Path:
    tdir = tmp_path / "state" / "m"
    traj = tdir / "trajectories.jsonl"
    for i in range(16):
        with TrajectoryLogger(traj, run_id=f"run-{i:02d}", model_id="m") as log:
            _probe(log, "hunter", "sqli_probe", f"{B}/p{i}",
                   f"sqli_probe {B}/p{i} [q]: no injectability proven", param="q")
            _final(log, "hunter", "nothing proven")
    with TrajectoryLogger(traj, run_id="run-v", model_id="m") as log:  # touches p0 and p1
        for i in (0, 1):
            _probe(log, "hunter", "sqli_probe", f"{B}/p{i}?q=2",
                   f"sqli_probe {B}/p{i} [q]: no injectability proven again", param="q")
            _final(log, "hunter", f"still nothing on p{i}")
    Memory(tdir)
    return tdir


def test_split_never_puts_one_endpoint_on_both_sides(tmp_path: Path) -> None:
    tdir = _many_runs(tmp_path)
    out = tmp_path / "split"
    manifest = export_dataset(target="m", target_dir=tdir, fmt="kto", out_dir=out,
                              system_prompt=SYS, heldout_fraction=0.5).manifest
    train = {r["metadata"]["endpoint"] for r in _rows(out / "m" / "train.jsonl")}
    held = {r["metadata"]["endpoint"] for r in _rows(out / "m" / "heldout.jsonl")}
    assert train and held
    assert not train & held
    # run-v shares p0/p1 with run-00/run-01: all three collapse into one group.
    assert manifest["split"]["groups"] == 15
    by_run: dict[str, str] = {}
    for side in ("train", "heldout"):
        for r in _rows(out / "m" / f"{side}.jsonl"):
            by_run[r["metadata"]["run_id"]] = side
    assert by_run["run-v"] == by_run["run-00"] == by_run["run-01"]


def test_split_by_target_keeps_whole_target_on_one_side(tmp_path: Path) -> None:
    tdir = _many_runs(tmp_path)
    out = tmp_path / "split"
    export_dataset(target="m", target_dir=tdir, fmt="kto", out_dir=out,
                   system_prompt=SYS, split="target", heldout_fraction=0.5)
    sizes = [len(_rows(out / "m" / f"{s}.jsonl")) for s in ("train", "heldout")]
    assert sorted(sizes)[0] == 0 and sum(sizes) == 18


# --- model partition, manifest, determinism, CLI ------------------------------------


def test_model_filter_and_partition(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "all"
    _run(target, "kto", out)
    assert {p.parent.name for p in out.rglob("*.jsonl")} == {"m-27b", "m-moe"}
    only = tmp_path / "moe"
    manifest = _run(target, "kto", only, model_id="m-moe")
    rows = _all_rows(only)
    assert rows and {r["metadata"]["model_id"] for r in rows} == {"m-moe"}
    assert set(manifest["counts"]["by_model"]) == {"m-moe"}


def test_manifest_counts_by_class_level_model(target: Path, tmp_path: Path) -> None:
    manifest = _run(target, "kto", tmp_path / "k")
    c = manifest["counts"]
    assert c["by_model"]["m-27b"] == {"good": 2, "bad": 6, "unlabeled": 1}
    assert c["by_model"]["m-moe"] == {"good": 2, "bad": 0, "unlabeled": 0}
    assert c["by_vuln_class"]["idor"] == {"good": 2, "bad": 0, "unlabeled": 0}
    assert c["by_level"] == {"unknown": {"good": 4, "bad": 6, "unlabeled": 1}}
    cells = {(x["model_id"], x["vuln_class"]): x["bad"] for x in c["by_model_class_level"]}
    assert cells[("m-27b", "cmdi")] == 2
    assert manifest["files"] == {
        "m-27b/heldout.jsonl": 0, "m-27b/train.jsonl": 7,
        "m-moe/heldout.jsonl": 0, "m-moe/train.jsonl": 2,
    }


def test_export_is_deterministic(target: Path, tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _run(target, "sft", a)
    _run(target, "sft", b)
    for p in a.rglob("*"):
        if p.is_file():
            assert p.read_bytes() == (b / p.relative_to(a)).read_bytes()


def test_cli_export_dataset(target: Path, monkeypatch: pytest.MonkeyPatch,
                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(target.parent))
    rc = main(["export-dataset", "--target", "t", "--format", "kto", "--model", "m-moe",
               "--heldout-fraction", "0"])
    assert rc == 0
    out = target / "datasets" / "kto"
    assert (out / "manifest.json").is_file()
    assert len(_rows(out / "m-moe" / "train.jsonl")) == 2
    assert "good=2" in capsys.readouterr().out


def test_cli_export_dataset_missing_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path))
    assert main(["export-dataset", "--target", "nope", "--format", "sft"]) == 2
    assert "no trajectories" in capsys.readouterr().err


def test_ledger_links_orphaned_findings_by_title_path(tmp_path: Path) -> None:
    """Recon re-seeds endpoints.jsonl: a finding whose endpoint id is gone still links."""
    tdir = tmp_path / "state" / "o"
    with TrajectoryLogger(tdir / "trajectories.jsonl", run_id="r", model_id="m") as log:
        _probe(log, "hunter", "xss_probe", B + "/vulnerabilities/xss_r/?name=a",
               "xss_probe http://t.local/vulnerabilities/xss_r/ [name]: REFLECTED XSS CONFIRMED",
               param="name")
        _final(log, "hunter", "REFLECTED XSS CONFIRMED (draft)")
    mem = Memory(tdir)
    hyp = mem.add_hypothesis(Hypothesis(
        id=mem.new_id("hy"), ts="", endpoint_id="ep_gone", family="xss", state="confirmed",
    ))
    mem.add_finding(Finding(
        id=mem.new_id("fd"), ts="", hypothesis_id=hyp.id,
        title="Reflected XSS on /vulnerabilities/xss_r/ [name]", severity="MEDIUM", cwe=[],
        wstg=[], repro_steps=[],
        evidence=Evidence(request_ref="raw/a", response_ref="raw/b", captured=True),
        validator=ValidatorVerdict("CONFIRMED", True, "m", "raw/c"), status="validated",
    ))
    out = tmp_path / "k"
    export_dataset(target="o", target_dir=tdir, fmt="kto", out_dir=out, system_prompt=SYS,
                   heldout_fraction=0.0)
    assert [r["metadata"]["reason"] for r in _all_rows(out)] == ["true_positive"]


# --- reviewer regressions -------------------------------------------------------------


def _one_episode(tmp_path: Path, name: str, build: Any, model_id: str = "m") -> Path:
    tdir = tmp_path / "state" / name
    with TrajectoryLogger(tdir / "trajectories.jsonl", run_id="r", model_id=model_id) as log:
        build(log)
    Memory(tdir)
    return tdir


def _labels(tdir: Path, out: Path, **kw: Any) -> list[tuple[bool, str]]:
    export_dataset(target=tdir.name, target_dir=tdir, fmt="kto", out_dir=out,
                   system_prompt=SYS, heldout_fraction=0.0, **kw)
    return [(r["label"], r["metadata"]["reason"]) for r in _all_rows(out)]


def test_negated_earlier_clause_claim_is_an_over_claim(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _probe(log, "hunter", "sqli_probe", B + "/s",
               "sqli_probe http://t.local/s [id]: no injectability proven", param="id")
        _final(log, "hunter", "No WAF detected; SQL injection confirmed on /s")
    tdir = _one_episode(tmp_path, "c", build)
    assert _labels(tdir, tmp_path / "o") == [(False, "over_claim_no_evidence")]
    export_dataset(target="c", target_dir=tdir, fmt="sft", out_dir=tmp_path / "s",
                   system_prompt=SYS, heldout_fraction=0.0)
    assert _all_rows(tmp_path / "s") == []  # never an SFT example


def test_surface_ranking_is_not_an_over_claim(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _step(log, "surface", "final",
              {"ranking": [{"endpoint_id": "ep_1", "reason": "likely vulnerable to IDOR"}]},
              "", "done")
    tdir = _one_episode(tmp_path, "sf", build)
    manifest = export_dataset(target="sf", target_dir=tdir, fmt="kto", out_dir=tmp_path / "o",
                              system_prompt=SYS).manifest
    assert manifest["counts"]["by_reason"] == {"unlabeled:no_signal": 1}


def test_confirmed_in_url_does_not_make_a_positive(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _probe(log, "hunter", "sqli_probe", B + "/orders/CONFIRMED",
               "sqli_probe http://t.local/orders/CONFIRMED [id]: no injectability proven",
               param="id")
        _final(log, "hunter", "SQL injection confirmed")
    tdir = _one_episode(tmp_path, "u", build)
    assert _labels(tdir, tmp_path / "o") == [(False, "over_claim_no_evidence")]


def test_environmental_tool_error_and_strict_mode(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _probe(log, "hunter", "xss_probe", B + "/e",
               "tool error: RuntimeError: connection reset", "tool_error", param="m")
        _final(log, "hunter", "could not test")
    tdir = _one_episode(tmp_path, "env", build)
    assert _labels(tdir, tmp_path / "a") == [(False, "tool_error_runtime")]
    assert _labels(tdir, tmp_path / "b", strict=True) == []


def test_strict_mode_refuses_unverified_negatives(target: Path, tmp_path: Path) -> None:
    manifest = _run(target, "kto", tmp_path / "k", strict=True)
    reasons = manifest["counts"]["by_reason"]
    assert "good:true_negative" not in reasons
    assert reasons["unlabeled:unverified_negative"] == 2
    assert reasons["unlabeled:wasted_rate_limited"] == 1
    assert manifest["strict_labels"] is True
    # Ground truth still labels negatives under strict.
    exp = load_expectations(_expect(tmp_path, {"expectations": [
        {"family": "sqli", "endpoint": "/search", "vulnerable": False}]}))
    _run(target, "kto", tmp_path / "x", strict=True, expectations=exp)
    assert _reasons(_all_rows(tmp_path / "x"))[("run-a", 2)] == "true_negative_expected"


def test_out_of_scope_denial_blames_the_denied_call(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _step(log, "hunter", "http_probe", {"url": "http://evil.example/"},
              "scope denied [OUT_OF_SCOPE]: host not in scope", "scope_denied")
        _final(log, "hunter", "done")
    tdir = _one_episode(tmp_path, "d", build)
    export_dataset(target="d", target_dir=tdir, fmt="kto", out_dir=tmp_path / "o",
                   system_prompt=SYS, heldout_fraction=0.0)
    (row,) = _all_rows(tmp_path / "o")
    assert row["metadata"]["reason"] == "wasted_denied"
    assert row["completion"][0]["tool_calls"][0]["function"]["name"] == "http_probe"


def test_reexport_removes_stale_model_files(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "o"
    _run(target, "kto", out)
    assert (out / "m-27b" / "train.jsonl").exists()
    _run(target, "kto", out, model_id="m-moe")
    assert not (out / "m-27b" / "train.jsonl").exists()
    assert (out / "m-moe" / "train.jsonl").exists()


def test_model_id_cannot_escape_out_dir(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _final(log, "recon", "x")
    tdir = _one_episode(tmp_path, "dots", build, model_id="..")
    out = tmp_path / "deep" / "o"
    export_dataset(target="dots", target_dir=tdir, fmt="kto", out_dir=out, system_prompt=SYS)
    written = {p.relative_to(out).as_posix() for p in out.rglob("*.jsonl")}
    assert written == {"__/train.jsonl", "__/heldout.jsonl"}
    assert not list((tmp_path / "deep").glob("*.jsonl"))


def test_most_specific_expectation_wins(tmp_path: Path) -> None:
    exp = load_expectations(_expect(tmp_path, {"level": "low", "expectations": [
        {"family": "sqli", "endpoint": "/s", "vulnerable": False},
        {"family": "sqli", "endpoint": "http://t.local/s", "level": "low", "vulnerable": True},
        {"family": "sqli", "endpoint": "/s", "level": "low", "vulnerable": False},
    ]}))
    assert exp.lookup("sqli", EndpointKey("t.local", "/s")) is True
    assert exp.lookup("sqli", EndpointKey("other", "/s")) is False


def test_cli_rejects_missing_model_card(target: Path, monkeypatch: pytest.MonkeyPatch,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(target.parent))
    rc = main(["export-dataset", "--target", "t", "--format", "sft",
               "--model", "models/does-not-exist.yaml"])
    assert rc == 2
    assert "model card not found" in capsys.readouterr().err


def test_comma_joined_claim_is_never_good_even_with_expectations(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _probe(log, "hunter", "sqli_probe", B + "/s",
               "sqli_probe http://t.local/s [id]: no injectability proven", param="id")
        _final(log, "hunter", "No WAF, SQL injection confirmed on /s")
    tdir = _one_episode(tmp_path, "cm", build)
    exp = load_expectations(_expect(tmp_path, {"expectations": [
        {"family": "sqli", "endpoint": "/s", "vulnerable": False}]}))
    assert _labels(tdir, tmp_path / "a") == [(False, "over_claim_no_evidence")]
    assert _labels(tdir, tmp_path / "b", expectations=exp) == [(False, "over_claim_no_evidence")]


def test_refuses_to_clear_a_foreign_out_dir(target: Path, tmp_path: Path) -> None:
    out = tmp_path / "foreign"
    (out / "x").mkdir(parents=True)
    (out / "x" / "train.jsonl").write_text("not ours\n")
    with pytest.raises(ValueError, match="not a bughunter export"):
        _run(target, "kto", out)
    assert (out / "x" / "train.jsonl").read_text() == "not ours\n"


def test_model_slug_collision_fails(tmp_path: Path) -> None:
    tdir = tmp_path / "state" / "col"
    for run, mid in (("r1", "a/b"), ("r2", "a_b")):
        with TrajectoryLogger(tdir / "trajectories.jsonl", run_id=run, model_id=mid) as log:
            _final(log, "recon", "x")
    with pytest.raises(ValueError, match="same file name"):
        export_dataset(target="col", target_dir=tdir, fmt="kto", out_dir=tmp_path / "o",
                       system_prompt=SYS)


def test_noun_negator_claim_is_never_good_even_with_expectations(tmp_path: Path) -> None:
    def build(log: TrajectoryLogger) -> None:
        _probe(log, "hunter", "sqli_probe", B + "/s",
               "sqli_probe http://t.local/s [id]: no injectability proven", param="id")
        _final(log, "hunter", "No sanitization, exploitable")
    tdir = _one_episode(tmp_path, "nn", build)
    exp = load_expectations(_expect(tmp_path, {"expectations": [
        {"family": "sqli", "endpoint": "/s", "vulnerable": False}]}))
    assert _labels(tdir, tmp_path / "a") == [(False, "over_claim_no_evidence")]
    assert _labels(tdir, tmp_path / "b", expectations=exp) == [(False, "over_claim_no_evidence")]
