"""S1b-3 — ``bughunter campaign …`` CLI (PLAN §S1.12, §S1.13 I11, I13 parser, I18, exit codes).

Everything goes through the real ``bughunter.cli.main([...])``. Only the live-infra seams the
other CLI tests stub are replaced — the LLM provider (scripted, ranks nothing), the server
tokenizer, the HTTP transport (a counting ``MockTransport``), the recon subprocess runner
(``recon_pipeline.SubprocessRunner``: only a fake ``katana`` that "finds" one placeholder URL)
and a fast-rate guard. The engine, the store, the lock, admission, checkpoints and the report
are real; verticals are the scripted ``FakeVertical`` of ``_campaign_fakes`` (benign IDOR-style
placeholders, no payload) unless a test needs the real ``build_verticals``. The autouse
fixture makes any socket connection fail (I9).
"""

from __future__ import annotations

import argparse
import json
import socket
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import httpx
import pytest

import bughunter.campaign.engine as engine_mod
import bughunter.orchestrator.recon_pipeline as recon_pipeline
from _campaign_fakes import FakeVertical
from bughunter import cli, config
from bughunter.campaign import (
    DEFAULT_GATES,
    EXIT_CAP,
    EXIT_CHECKPOINT,
    EXIT_DONE,
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_LOCKED,
    EXIT_NEEDS_HUMAN,
    EXIT_USAGE,
    CampaignEnv,
    CampaignStore,
    Checkpoint,
    new_campaign,
    run_campaign,
)
from bughunter.cli import main
from bughunter.llm import CompletionRequest, CompletionResult
from bughunter.orchestrator.pipeline import _feedback_slice
from bughunter.orchestrator.recon_pipeline import run_recon_pipeline
from bughunter.orchestrator.verticals import build_verticals
from bughunter.security import ScopeGuard
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.http import HttpClient
from bughunter.tools.recon.external import CommandResult

TARGET = "shop.example"
CARD = "tests/fixtures/offline-card.yaml"
ASSETS = ["shop.example", "*.shop.example"]
DISCOVERED = "https://app.shop.example/x/1"          # in scope (wildcard), found by "katana"
LOCK_FILE = ".campaign.lock"                          # rewritten (pid + ts) by every holder


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign CLI test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture(autouse=True)
def _state_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    return tmp_path


class _Brain:
    """Scripted model: the surface agent ranks nothing (script order is kept)."""

    def __init__(self) -> None:
        self.calls = 0

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        return CompletionResult(
            text=json.dumps({"thought": "rank", "action": {"tool": "final",
                                                           "args": {"ranking": []}}}),
            prompt_tokens=5, completion_tokens=5, finish_reason="stop", tool_calls=None,
        )


class _Counter:
    source = "server"

    def count(self, text: str) -> int:
        return len(text.split())


class _ReconRunner:
    """The recon subprocess boundary: only ``katana`` exists; crawling the apex "finds"
    one placeholder URL on another in-scope host (a DISCOVERED asset)."""

    def __init__(self) -> None:
        self.crawled: list[str] = []

    def available(self, tool: str) -> bool:
        return tool == "katana"

    def run(self, argv: list[str], *, stdin: str | None = None,
            timeout: float = 120.0, env: Mapping[str, str] | None = None,
            cwd: str | None = None) -> CommandResult:
        url = argv[argv.index("-u") + 1]
        self.crawled.append(url)
        out = DISCOVERED + "\n" if url == "https://shop.example/" else ""
        return CommandResult(present=True, returncode=0, stdout=out, stderr="")


@dataclass
class Rig:
    brain: _Brain = field(default_factory=_Brain)
    runner: _ReconRunner = field(default_factory=_ReconRunner)
    http_requests: list[str] = field(default_factory=list)
    verticals: list[Any] | None = None                 # None => the REAL build_verticals
    build_calls: list[dict[str, Any]] = field(default_factory=list)
    envs: list[CampaignEnv] = field(default_factory=list)

    def vertical(self) -> FakeVertical:
        assert self.verticals is not None
        v = self.verticals[0]
        assert isinstance(v, FakeVertical)
        return v


@pytest.fixture
def rig(monkeypatch: pytest.MonkeyPatch) -> Rig:
    r = Rig(verticals=[FakeVertical("idor", hunts={"/a": ["positive"]})])

    def handle(request: httpx.Request) -> httpx.Response:
        r.http_requests.append(str(request.url))
        return httpx.Response(404)

    transport = httpx.MockTransport(handle)
    real_build = build_verticals
    real_run = run_campaign

    def fake_http(guard: ScopeGuard, **_kw: object) -> HttpClient:
        return HttpClient(guard, client=httpx.Client(transport=transport))

    def fast_guard(scope: Any, target: str) -> ScopeGuard:
        return ScopeGuard(scope.assets,
                          ExecutionPolicy(required_user_agent="t/1.0", requests_per_second=100))

    def build(accounts: Any, **kw: Any) -> list[Any]:
        r.build_calls.append(kw)
        return list(r.verticals) if r.verticals is not None else real_build(accounts, **kw)

    def run(env: CampaignEnv, meta: Any) -> Any:
        r.envs.append(env)
        return real_run(env, meta)

    monkeypatch.setattr(cli, "OpenAICompatibleProvider", lambda card: r.brain)
    monkeypatch.setattr(cli, "make_counter", lambda card, provider=None: _Counter())
    monkeypatch.setattr(cli, "HttpClient", fake_http)
    monkeypatch.setattr(config, "build_guard", fast_guard)
    monkeypatch.setattr(recon_pipeline, "SubprocessRunner", lambda: r.runner)
    monkeypatch.setattr(cli, "build_verticals", build)
    monkeypatch.setattr(cli, "run_campaign", run)
    scope = config.scope_path(TARGET)
    scope.parent.mkdir(parents=True, exist_ok=True)
    scope.write_text(json.dumps({"assets": ASSETS, "exclusions": []}), encoding="utf-8")
    return r


# --- helpers -------------------------------------------------------------------------------

def campaign(*args: str, model: bool = True) -> int:
    return main([*(["--model", CARD] if model else []), "campaign", *args])


def tdir() -> Path:
    return config.target_dir(TARGET)


def meta_json() -> dict[str, Any]:
    data = json.loads((tdir() / "campaign.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def store() -> CampaignStore:
    return CampaignStore(tdir())


def pending() -> Checkpoint:
    ck = store().pending_checkpoint(meta_json()["id"])
    assert ck is not None
    return ck


def items() -> list[Any]:
    return store().items(meta_json()["id"])


def snapshot(*, skip_lock: bool = True) -> dict[str, bytes]:
    root = config.state_root()
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and not (skip_lock and p.name == LOCK_FILE)}


def changed_files(before: dict[str, bytes], after: dict[str, bytes]) -> set[str]:
    return {k for k in after if before.get(k) != after[k]} | (set(before) - set(after))


@pytest.fixture
def paused(rig: Rig) -> Iterator[tuple[str, str]]:
    """A campaign paused at before_hunt (skip-recon, no surface): (ck_id, wi_id)."""
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    ck = pending()
    assert ck.gate == "before_hunt"
    yield ck.id, ck.item_ids[0]


# --- offline end-to-end ----------------------------------------------------------------------

def test_e2e_offline_three_gates_then_local_report(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    v = rig.vertical()
    assert campaign("run", TARGET) == EXIT_CHECKPOINT
    assert meta_json()["config"]["gates"] == sorted(DEFAULT_GATES)
    ck1 = pending()
    assert ck1.gate == "after_recon"
    assert "https://shop.example/" in rig.runner.crawled               # real recon pipeline ran
    assert "https://app.shop.example/" not in rig.runner.crawled       # discovered: not yet
    assert v.hunt_calls == [] and rig.brain.calls >= 1                 # surface used --model
    assert ck1.id in capsys.readouterr().out

    assert campaign("review", TARGET, "--json", model=False) == EXIT_DONE
    review = json.loads(capsys.readouterr().out)                       # stdout = pure JSON
    assert review["gate"] == "after_recon"
    assert [row["url"] for row in review["items"]] == ["https://app.shop.example/"]

    assert campaign("approve", TARGET, ck1.id, "--all", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    assert rig.runner.crawled[-1] == "https://app.shop.example/"       # approved => reconned
    ck2 = pending()
    assert ck2.gate == "before_hunt" and v.hunt_calls == []

    assert campaign("approve", TARGET, ck2.id, "--only", "#1", model=False) == EXIT_DONE
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    ck3 = pending()
    assert ck3.gate == "before_report"
    assert len(v.hunt_calls) == 1 and len(v.validate_calls) == 1
    assert not (tdir() / "reports").exists()

    assert campaign("approve", TARGET, ck3.id, "--all", model=False) == EXIT_DONE
    capsys.readouterr()
    assert campaign("resume", TARGET) == EXIT_DONE
    cid = meta_json()["id"]
    md, js = tdir() / "reports" / f"{cid}-01.md", tdir() / "reports" / f"{cid}-01.json"
    assert md.is_file() and js.is_file()
    assert "NOT SUBMITTED" in md.read_text(encoding="utf-8")
    assert json.loads(js.read_text(encoding="utf-8"))["requested_ids"] == list(ck3.item_ids)
    assert meta_json()["reports"] == [f"reports/{cid}-01.md", f"reports/{cid}-01.json"]
    assert "NOT submitted" in capsys.readouterr().out

    assert campaign("status", TARGET, "--json", model=False) == EXIT_DONE
    status = json.loads(capsys.readouterr().out)
    assert (status["state"], status["last_exit"], status["pending_checkpoint"]) == (
        "done", EXIT_DONE, None)
    assert status["counts"]["confirmed"] == 1
    assert rig.http_requests == []                                     # nothing left the box


def test_i13_report_writes_only_under_state_target_reports(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface",
                    "--gates", "before_report") == EXIT_CHECKPOINT
    assert campaign("approve", TARGET, pending().id, "--all", model=False) == EXIT_DONE
    cid = meta_json()["id"]
    md, js = f"{tdir().name}/reports/{cid}-01.md", f"{tdir().name}/reports/{cid}-01.json"
    before = snapshot()
    assert campaign("report", TARGET, model=False) == EXIT_DONE       # not written yet: seq 1
    assert changed_files(before, snapshot()) == {md, js, f"{tdir().name}/campaign.json"}
    assert meta_json()["reports"] == [f"reports/{cid}-01.md", f"reports/{cid}-01.json"]
    (tdir() / "reports" / f"{cid}-01.md").unlink()                   # lost by the human
    before = snapshot()
    assert campaign("report", TARGET, model=False) == EXIT_DONE       # rewrite in place
    changed = changed_files(before, snapshot())
    assert md in changed and changed <= {md, js}
    assert meta_json()["reports"] == [f"reports/{cid}-01.md", f"reports/{cid}-01.json"]
    assert rig.http_requests == []


def test_report_without_an_approved_selection_is_a_usage_error(
    paused: tuple[str, str],
) -> None:
    before = snapshot()
    assert campaign("report", TARGET, model=False) == EXIT_USAGE
    assert snapshot() == before


# --- one guard ---------------------------------------------------------------------------

def test_recon_runs_with_the_very_same_guard_instance_as_env_guard(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[ScopeGuard] = []
    real = run_recon_pipeline

    def spy(**kw: Any) -> Any:
        seen.append(kw["guard"])
        return real(**kw)

    monkeypatch.setattr(cli, "run_recon_pipeline", spy)
    assert campaign("run", TARGET, "--no-surface") == EXIT_CHECKPOINT
    (env,) = rig.envs
    assert len(seen) == 2 and all(g is env.guard for g in seen)
    assert all(env.deps_for(p).guard is env.guard for p in ("surface", "hunt", "validate"))


# --- lock -------------------------------------------------------------------------------

LOCKED_COMMANDS = {
    "run": (["run", TARGET, "--new", "--skip-recon"], True),
    "resume": (["resume", TARGET], True),
    "approve": (["approve", TARGET, "{ck}", "--all"], False),
    "reject": (["reject", TARGET, "{ck}"], False),
    "requeue": (["requeue", TARGET, "{wi}"], False),
    "discard": (["discard", TARGET, "{wi}"], False),
    "report": (["report", TARGET], False),
}


@pytest.mark.parametrize("name", sorted(LOCKED_COMMANDS))
def test_lock_held_elsewhere_exits_13_and_writes_nothing(
    rig: Rig, paused: tuple[str, str], name: str
) -> None:
    ck, wi = paused
    argv, model = LOCKED_COMMANDS[name]
    args = [a.format(ck=ck, wi=wi) for a in argv]
    calls = (rig.brain.calls, len(rig.vertical().hunt_calls), len(rig.envs))
    holder = store()
    with holder.lock():
        before = snapshot(skip_lock=False)
        assert campaign(*args, model=model) == EXIT_LOCKED
        assert snapshot(skip_lock=False) == before
    assert (rig.brain.calls, len(rig.vertical().hunt_calls), len(rig.envs)) == calls
    assert campaign(*args, model=model) != EXIT_LOCKED                 # free lock: it runs


def test_status_and_review_need_no_lock_no_model_no_network(
    paused: tuple[str, str], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ck, _ = paused

    def no_model(*_a: object, **_k: object) -> None:
        raise AssertionError("status/review must not touch a model")

    monkeypatch.setattr(cli, "load_model_card", no_model)
    monkeypatch.setattr(cli, "OpenAICompatibleProvider", no_model)
    capsys.readouterr()
    with store().lock():                                               # a run "in progress"
        before = snapshot(skip_lock=False)
        assert campaign("status", TARGET, "--json", model=False) == EXIT_DONE
        status = json.loads(capsys.readouterr().out)
        assert status["pending_checkpoint"]["id"] == ck
        assert campaign("status", TARGET, model=False) == EXIT_DONE
        assert ck in capsys.readouterr().out
        assert campaign("review", TARGET, model=False) == EXIT_DONE
        assert ck in capsys.readouterr().out
        assert campaign("review", TARGET, ck, "--json", model=False) == EXIT_DONE
        assert json.loads(capsys.readouterr().out)["checkpoint"] == ck
        assert snapshot(skip_lock=False) == before


def test_status_without_a_campaign_creates_nothing(rig: Rig) -> None:
    before = snapshot()
    assert campaign("status", TARGET, model=False) == EXIT_USAGE
    assert campaign("review", TARGET, model=False) == EXIT_USAGE
    assert campaign("status", "other.example", model=False) == EXIT_USAGE
    assert snapshot() == before and not config.target_dir("other.example").exists()


# --- resume: frozen config (I11) ---------------------------------------------------------------

DRIFT = [
    ["--enable-mutation"], ["--enable-second-order"], ["--enable-timing"],
    ["--max-attempts", "3"], ["--max-iterations", "50"], ["--max-items", "5"],
    ["--gates", "none"], ["--gates", "before_hunt"], ["--families", "cmdi"], ["--retest"],
    ["--max-steps", "9"],
]


@pytest.mark.parametrize("flags", DRIFT, ids=lambda f: "_".join(f))
def test_i11_resume_refuses_any_flag_differing_from_the_frozen_config(
    rig: Rig, paused: tuple[str, str], flags: list[str]
) -> None:
    before = snapshot()
    calls = (rig.brain.calls, len(rig.envs))
    assert campaign("resume", TARGET, *flags) == EXIT_USAGE
    assert snapshot() == before and (rig.brain.calls, len(rig.envs)) == calls


def test_resume_accepts_flags_equal_to_the_frozen_config_and_extend(
    rig: Rig, paused: tuple[str, str]
) -> None:
    assert campaign("resume", TARGET, "--skip-recon", "--no-surface", "--max-attempts", "2",
                    "--gates", "before_report,after_recon,before_hunt") == EXIT_CHECKPOINT
    assert campaign("resume", TARGET, "--extend", "0") == EXIT_USAGE
    assert campaign("resume", TARGET, "--extend", "5") == EXIT_CHECKPOINT
    assert meta_json()["config"]["max_iterations"] == 205


# --- run: unfinished campaign, --new ------------------------------------------------------------

def test_run_on_an_unfinished_campaign_needs_new_which_abandons_it(
    rig: Rig, paused: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, wi = paused
    old = meta_json()["id"]
    before = snapshot()
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_USAGE
    assert snapshot() == before

    states: list[str] = []
    real_new = new_campaign

    def spy(st: CampaignStore, target: str, cfg: Any, *, card_id: str) -> Any:
        prev = st.load_meta()
        states.append(prev.state if prev is not None else "")
        return real_new(st, target, cfg, card_id=card_id)

    monkeypatch.setattr(cli, "new_campaign", spy)
    assert campaign("run", TARGET, "--new", "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    assert states == ["abandoned"] and meta_json()["id"] != old
    assert wi in (tdir() / "campaign.jsonl").read_text(encoding="utf-8")   # kept for audit


def test_run_after_a_done_campaign_starts_a_new_one_without_new(rig: Rig) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none") == (
        EXIT_DONE)
    first = meta_json()["id"]
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none") == (
        EXIT_DONE)
    assert meta_json()["id"] != first


def test_run_needs_a_model_and_an_explicit_scope(rig: Rig) -> None:
    assert campaign("run", TARGET, model=False) == EXIT_USAGE
    config.scope_path(TARGET).unlink()
    before = snapshot()
    assert campaign("run", TARGET) == EXIT_USAGE
    assert campaign("run", "fresh.example") == EXIT_USAGE
    assert snapshot() == before and not config.target_dir("fresh.example").exists()


def test_admission_value_error_is_a_crash_not_exit_1(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_a: object, **_k: object) -> None:
        raise ValueError("approved_by inconsistent with the gates")

    monkeypatch.setattr(engine_mod, "admit_asset", broken)
    with pytest.raises(ValueError, match="approved_by"):
        campaign("run", TARGET, "--no-surface")


# --- config (I11, I18) --------------------------------------------------------------------------

def test_i18_run_without_gates_writes_default_gates(rig: Rig) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    assert meta_json()["config"]["gates"] == sorted(DEFAULT_GATES) == [
        "after_recon", "before_hunt", "before_report"]


REFUSED = [
    ["--gates", "none", "--enable-mutation"],
    ["--gates", "none", "--enable-second-order"],
    ["--gates", "after_recon,before_report", "--enable-mutation"],
    ["--gates", "after_recon", "--enable-second-order"],
    ["--gates", "bogus"],
    ["--gates", ","],
    ["--max-attempts", "11"],
    ["--max-attempts", "0"],
    ["--families", "nope"],
    ["--max-iterations", "0"],
]


@pytest.mark.parametrize("flags", REFUSED, ids=lambda f: "_".join(f))
def test_i18_invalid_config_is_exit_2_and_writes_nothing(rig: Rig, flags: list[str]) -> None:
    before = snapshot()
    assert campaign("run", TARGET, *flags) == EXIT_USAGE
    assert snapshot() == before and rig.brain.calls == 0 and rig.envs == []


@pytest.mark.parametrize(("flags", "key", "value"), [
    (["--gates", "none"], "gates", []),
    (["--max-attempts", "10"], "max_attempts", 10),
    (["--gates", "before_hunt", "--enable-mutation"], "enable_mutation", True),
    (["--gates", "before_hunt", "--enable-second-order"], "enable_second_order", True),
])
def test_i18_valid_configs_are_accepted_and_frozen(
    rig: Rig, flags: list[str], key: str, value: object
) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", *flags) in (
        EXIT_DONE, EXIT_CHECKPOINT)
    assert meta_json()["config"][key] == value


def test_i11_csrf_is_never_wired_without_enable_mutation(rig: Rig) -> None:
    rig.verticals = None                                    # the REAL build_verticals
    accounts = {"attacker": "alice", "victim": "bob",
                "identities": {"alice": {"Authorization": "Bearer A"},
                               "bob": {"Authorization": "Bearer B"}},
                "id_map": {"/rest/basket/{id}": [10, 11]}}
    (tdir() / "accounts.json").write_text(json.dumps(accounts), encoding="utf-8")
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    off = rig.build_calls[-1]
    assert (off["enable_mutation"], off["enable_second_order"], off["families"]) == (
        False, False, None)
    assert "csrf_probe" not in rig.envs[-1].deps_for("hunt").tools
    assert [v.family for v in rig.envs[-1].verticals] == ["idor"]

    assert campaign("run", TARGET, "--new", "--skip-recon", "--no-surface",
                    "--enable-mutation", "--families", "idor") == EXIT_CHECKPOINT
    on = rig.build_calls[-1]
    assert (on["enable_mutation"], on["families"]) == (True, ("idor",))
    assert "csrf_probe" in rig.envs[-1].deps_for("hunt").tools
    assert rig.http_requests == []


def test_resume_rebuilds_verticals_from_the_frozen_config(
    rig: Rig, paused: tuple[str, str]
) -> None:
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    assert rig.build_calls[-1] == {"enable_mutation": False, "enable_timing": False,
                                   "enable_second_order": False, "families": None}


def test_i11_feedback_never_changes_a_flag(rig: Rig) -> None:
    v = rig.vertical()
    v.hunts = {"/a": ["negative"]}
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none") == (
        EXIT_DONE)
    frozen = meta_json()["config"]
    assert len(v.hunt_calls) == 2 and v.hunt_calls[0][1] == () and v.hunt_calls[1][1]
    assert meta_json()["config"] == frozen and frozen["enable_mutation"] is False
    state = {"family": "sqli", "enable_timing": False, "enable_second_order": False}
    sliced = _feedback_slice(state, ["a1 HUNT_NEGATIVE sqli: enable_timing=true; hint: x"])
    assert {k: sliced[k] for k in state} == state and set(sliced) == {*state, "feedback"}


def test_help_shows_the_default_gates(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["campaign", "run", "--help"])
    assert exc.value.code == 0
    text = " ".join(capsys.readouterr().out.split())                   # terminal-width wraps
    assert "(default: after_recon,before_hunt,before_report)" in text


# --- I13 parser: no submit/send ---------------------------------------------------------------

def _subparsers(parser: argparse.ArgumentParser) -> argparse._SubParsersAction[Any]:
    (action,) = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    return action


def test_i13_parser_has_no_submit_or_send_verb() -> None:
    top = _subparsers(cli.build_parser())
    verbs = set(_subparsers(top.choices["campaign"]).choices)
    assert verbs == {"run", "resume", "status", "review", "approve", "reject", "requeue",
                     "discard", "report"}
    assert not {"submit", "send"} & (verbs | set(top.choices))
    for verb in ("submit", "send"):
        with pytest.raises(SystemExit) as exc:
            main(["campaign", verb, TARGET])
        assert exc.value.code == EXIT_USAGE


# --- checkpoint decisions ----------------------------------------------------------------------

def test_approve_selection_errors_write_nothing_and_only_approves_the_selection(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    v = rig.vertical()
    v.paths = ("/a", "/b", "/c")
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    ck = pending()
    before = snapshot()
    assert campaign("approve", TARGET, ck.id, "--only", "#9", model=False) == EXIT_USAGE
    assert campaign("approve", TARGET, ck.id, "--only", "wi_nope", model=False) == EXIT_USAGE
    assert campaign("approve", TARGET, "ck_nope", "--all", model=False) == EXIT_USAGE
    assert campaign("approve", TARGET, ck.id, "--only", ",", model=False) == EXIT_USAGE
    assert snapshot() == before
    with pytest.raises(SystemExit):                       # a selection is mandatory
        campaign("approve", TARGET, ck.id, model=False)

    assert campaign("approve", TARGET, ck.id, "--only", "#1", model=False) == EXIT_DONE
    by_id = {i.id: i for i in items()}
    first, *rest = ck.item_ids
    assert by_id[first].approved_by == ck.id
    assert [by_id[i].status for i in rest] == ["discarded", "discarded"]
    assert campaign("approve", TARGET, ck.id, "--all", model=False) == EXIT_USAGE  # decided
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT                 # before_report
    assert [p for p, _ in v.hunt_calls] == ["/a"]


def test_reject_discards_every_item_of_the_checkpoint(paused: tuple[str, str]) -> None:
    ck, wi = paused
    assert campaign("reject", TARGET, ck, "--note", "out of program", model=False) == EXIT_DONE
    assert {i.id: i.status for i in items()} == {wi: "discarded"}
    assert campaign("resume", TARGET) == EXIT_DONE


# --- exit codes ----------------------------------------------------------------------------

def test_exit_11_needs_human_then_requeue_and_discard(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.vertical().hunts = {"/a": ["unprobed"]}
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none",
                    "--max-attempts", "1") == EXIT_NEEDS_HUMAN
    (item,) = items()
    assert item.status == "needs_human"
    assert campaign("status", TARGET, model=False) == EXIT_DONE
    assert f"needs_human: {item.id}" in capsys.readouterr().out
    assert campaign("requeue", TARGET, "wi_nope", model=False) == EXIT_USAGE
    assert campaign("requeue", TARGET, item.id, model=False) == EXIT_DONE
    assert items()[0].status == "to_hunt"
    assert campaign("resume", TARGET) == EXIT_NEEDS_HUMAN
    assert campaign("discard", TARGET, item.id, model=False) == EXIT_DONE
    assert campaign("discard", TARGET, item.id, model=False) == EXIT_USAGE  # terminal now
    assert campaign("resume", TARGET) == EXIT_DONE


def test_exit_12_cap_then_resume_extend(rig: Rig) -> None:
    v = rig.vertical()
    v.paths, v.hunts = ("/a", "/b"), {}
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none",
                    "--max-attempts", "1", "--max-iterations", "1") == EXIT_CAP
    assert meta_json()["state"] == "capped" and len(v.hunt_calls) == 1
    assert campaign("resume", TARGET) == EXIT_CAP
    assert campaign("resume", TARGET, "--extend", "1") == EXIT_DONE
    assert len(v.hunt_calls) == 2


def test_exit_1_runtime_error_is_resumable(rig: Rig) -> None:
    rig.vertical().hunts = {"/a": ["raise", "positive"]}
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none") == (
        EXIT_ERROR)
    assert meta_json()["state"] == "error"
    assert campaign("resume", TARGET) == EXIT_DONE


def test_exit_130_on_interrupt(rig: Rig) -> None:
    rig.vertical().hunts = {"/a": ["crash-after-draft"]}
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "none") == (
        EXIT_INTERRUPTED)
    assert (meta_json()["state"], meta_json()["last_exit"]) == ("paused", EXIT_INTERRUPTED)


def test_engine_notes_reach_stderr_and_stdout_stays_clean(
    paused: tuple[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    with (tdir() / "campaign.jsonl").open("ab") as fh:
        fh.write(b'{"type": "work_item", "id": "wi_torn')                # kill -9 mid-append
    capsys.readouterr()
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT
    captured = capsys.readouterr()
    assert "note:" in captured.err and "torn last line" in captured.err
    assert "torn" not in captured.out


# --- review follow-ups (A1–A6) ----------------------------------------------------------------

def test_a1_an_error_inside_decide_is_not_turned_into_a_usage_error(
    paused: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    ck, _ = paused

    def broken(*_a: object, **_k: object) -> None:
        raise ValueError("store refused the decided checkpoint")

    monkeypatch.setattr(cli, "decide", broken)
    for argv in (["approve", TARGET, ck, "--all"], ["approve", TARGET, ck, "--only", "#1"],
                 ["approve", TARGET, ck, "--reject", "#1"], ["reject", TARGET, ck]):
        with pytest.raises(ValueError, match="store refused"):
            campaign(*argv, model=False)


def _abandon() -> None:
    st = store()
    meta = st.load_meta()
    assert meta is not None
    with st.lock():
        st.save_meta(replace(meta, state="abandoned"))


@pytest.mark.parametrize("name", sorted(set(LOCKED_COMMANDS) - {"run"}))
def test_a2_a3_writing_commands_refuse_an_abandoned_campaign(
    rig: Rig, paused: tuple[str, str], name: str
) -> None:
    ck, wi = paused
    argv, model = LOCKED_COMMANDS[name]
    _abandon()
    before = snapshot()
    calls = (rig.brain.calls, len(rig.envs))
    assert campaign(*[a.format(ck=ck, wi=wi) for a in argv], model=model) == EXIT_USAGE
    assert snapshot() == before and (rig.brain.calls, len(rig.envs)) == calls


def test_a3_report_refuses_an_abandoned_campaign_even_with_an_approved_report(
    rig: Rig,
) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface",
                    "--gates", "before_report") == EXIT_CHECKPOINT
    assert campaign("approve", TARGET, pending().id, "--all", model=False) == EXIT_DONE
    _abandon()
    before = snapshot()
    assert campaign("report", TARGET, model=False) == EXIT_USAGE
    assert snapshot() == before and not (tdir() / "reports").exists()


def test_a4_status_json_scrubs_the_target_like_the_text_output(
    paused: tuple[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJlLXBsYWNlaG9sZGVy"
    record = meta_json()
    record["target"] = f"shop.example Authorization: Bearer {secret}"   # hand-edited file
    (tdir() / "campaign.json").write_text(json.dumps(record), encoding="utf-8")
    capsys.readouterr()
    assert campaign("status", TARGET, "--json", model=False) == EXIT_DONE
    payload = json.loads(capsys.readouterr().out)
    assert secret not in payload["target"] and payload["target"].startswith("shop.example")
    assert campaign("status", TARGET, model=False) == EXIT_DONE
    assert secret not in capsys.readouterr().out


def test_a6_resume_of_a_mutation_campaign_still_wires_csrf(rig: Rig) -> None:
    assert campaign("run", TARGET, "--skip-recon", "--no-surface", "--gates", "before_hunt",
                    "--enable-mutation") == EXIT_CHECKPOINT
    assert campaign("resume", TARGET) == EXIT_CHECKPOINT             # no flag on resume
    assert rig.build_calls[-1]["enable_mutation"] is True
    assert "csrf_probe" in rig.envs[-1].deps_for("hunt").tools
    assert rig.http_requests == []


def test_discard_then_approve_all_is_a_usage_error_not_a_traceback(
    rig: Rig, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.vertical().paths = ("/a", "/b")
    assert campaign("run", TARGET, "--skip-recon", "--no-surface") == EXIT_CHECKPOINT
    ck = pending()
    first, second = ck.item_ids
    assert campaign("discard", TARGET, second, model=False) == EXIT_DONE
    capsys.readouterr()
    before = snapshot()
    assert campaign("approve", TARGET, ck.id, "--all", model=False) == EXIT_USAGE
    assert campaign("approve", TARGET, ck.id, "--reject", "#1", model=False) == EXIT_USAGE
    err = capsys.readouterr().err
    assert f"{second} (discarded)" in err and first not in err
    assert snapshot() == before and pending().id == ck.id             # still pending
    assert campaign("approve", TARGET, ck.id, "--only", "#1", model=False) == EXIT_DONE
    by_id = {i.id: i for i in items()}
    assert (by_id[first].approved_by, by_id[second].status) == (ck.id, "discarded")
