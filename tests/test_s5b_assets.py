"""S5-B — embedded assets, card NAMES, the user config file, ``bughunter setup`` (PLAN §S5.10).
I130 search order, I131 name vs path, I132 precedence, I133 invalid config file, I134 skills,
I135 ``setup``, I136 doctor/status. Every test runs from a fresh CWD under ``tmp_path``; the
XDG roots point under ``tmp_path`` (conftest); no socket connects.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import stat
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from bughunter import assets, cli, config, doctor
from bughunter.campaign import CampaignStore
from bughunter.cli import main
from bughunter.llm.model_card import load_model_card
from bughunter.llm.provider import CompletionRequest, CompletionResult
from bughunter.llm.routing import load_phase_routing
from bughunter.orchestrator.context import load_skill_md
from bughunter.security import Scope, detect_scope_asset
from bughunter.security.policy import DEFAULT_REQUESTS_PER_SECOND, FALLBACK_USER_AGENT

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
OFFLINE = Path(__file__).resolve().parent / "fixtures" / "offline-card.yaml"
TEMPLATE = SRC / "config.example.toml"
TARGET = "example.com"
CANARY = "CANARYzq7"
CARD_ATTRS = ("model", "routing", "model_surface", "model_hunt", "model_validate")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise OSError("network disabled in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(doctor, "bootstrap_checks", lambda cwd, url: [])


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A virgin CWD; no ``BUGHUNTER_*`` identity / rate variable."""
    cwd = tmp_path / "ws"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    for var in ("BUGHUNTER_STATE_DIR", "BUGHUNTER_USER_AGENT", "BUGHUNTER_RPS"):
        monkeypatch.delenv(var, raising=False)
    return cwd


def card_text(card_id: str) -> str:
    return OFFLINE.read_text(encoding="utf-8").replace("id: test-offline", f"id: {card_id}")


def write(path: Path, text: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def write_config(text: str | bytes) -> Path:
    return write(config.user_config_path(), text)


def tree(root: Path) -> dict[str, bytes | str | None]:
    """Every entry under ``root``: bytes, a link's target, ``None`` for a directory."""
    return {p.relative_to(root).as_posix(): (
        os.readlink(p) if p.is_symlink() else None if p.is_dir() else p.read_bytes())
        for p in sorted(root.rglob("*"))}


@dataclass
class Four:
    """The same NAME in (a) explicit, (b) user, (c) checkout, (d) embedded, distinct ids."""

    a: Path
    b: Path
    c: Path
    d: Path

    def folders(self) -> list[tuple[Path, str]]:
        return [(self.a, "id-a"), (self.b, "id-b"), (self.c, "id-c"), (self.d, "id-d")]


@pytest.fixture
def four(ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Four:
    c, pkg = tmp_path / "repo" / "models", tmp_path / "pkg"
    monkeypatch.setattr(config, "checkout_models_dir", lambda: c)
    monkeypatch.setattr(assets, "embedded_dir", lambda kind: pkg / kind)
    f = Four(tmp_path / "a", config.user_config_dir() / "models", c, pkg / "models")
    for folder, cid in f.folders():
        write(folder / "same.yaml", card_text(cid))
        write(folder / f"only-{cid}.yaml", card_text(f"only-{cid}"))
        write(folder / "routing" / "same.yaml",
              "kind: routing\nversion: 1\ndefault: ../same.yaml\n")
    return f


Spy = dict[str, argparse.Namespace]


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> Spy:
    """Every card-taking command records its parsed args instead of running."""
    seen: Spy = {}
    for name in ("cmd_surface", "cmd_hunt", "cmd_validate", "cmd_campaign_run",
                 "cmd_campaign_resume", "cmd_mcp_serve", "cmd_bench", "cmd_export_dataset"):
        def record(args: argparse.Namespace, _n: str = name) -> int:
            seen[_n] = argparse.Namespace(**vars(args))
            return 0
        monkeypatch.setattr(cli, name, record)
    return seen


def cards_of(ns: argparse.Namespace) -> dict[str, Any]:
    return {attr: getattr(ns, attr) for attr in CARD_ATTRS}


# --- I130 search order ------------------------------------------------------------------------

def test_i130_first_folder_wins_then_the_next(four: Four) -> None:
    for folder, cid in four.folders():
        card = assets.resolve_card_ref("same", explicit_dir=four.a)
        assert card == (folder / "same.yaml").absolute() and card.is_absolute()
        assert load_model_card(card).id == cid
        routing = assets.resolve_routing_ref("same", explicit_dir=four.a)
        assert routing == (folder / "routing" / "same.yaml").absolute()
        default = load_phase_routing(routing).default
        assert default is not None and default.id == cid     # its tier: ITS folder's card
        (folder / "same.yaml").unlink()
        (folder / "routing" / "same.yaml").unlink()
    with pytest.raises(assets.CardRefError):
        assets.resolve_card_ref("same", explicit_dir=four.a)


def test_i130_asset_dirs_order_absent_skipped_duplicates_dropped(four: Four) -> None:
    dirs = assets.asset_dirs("models", four.a)
    assert [(d.origin, d.path) for d in dirs] == [
        ("explicit", four.a), ("user", four.b), ("checkout", four.c), ("embedded", four.d)]
    assert assets.search_dirs("models", four.a) == [four.a, four.b, four.c, four.d]
    assert [d.origin for d in assets.asset_dirs("models")] == ["user", "checkout", "embedded"]
    shutil.rmtree(four.b)
    assert [d.origin for d in assets.asset_dirs("models", four.a / "nope")] == [
        "checkout", "embedded"]
    # a wheel: checkout == embedded (same resolve()) => ONE folder, the first kept
    os.symlink(four.d, four.a / "link")
    assert [(d.origin, d.path) for d in assets.asset_dirs("models", four.a / "link")] == [
        ("explicit", four.a / "link"), ("checkout", four.c)]
    shutil.rmtree(four.c)
    four.c.symlink_to(four.d)
    assert [d.origin for d in assets.asset_dirs("models")] == ["checkout"]


def test_i130_a_wheel_has_no_checkout_entry(ws: Path, tmp_path: Path,
                                           monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "site"
    pkg = root / "lib" / "bughunter"                   # parents[2] of config.py = root
    write(pkg / "models" / "wheel-card.yaml", card_text("wheel-card"))
    write(root / "models" / "repo-card.yaml", card_text("repo-card"))  # no pyproject: ignored
    monkeypatch.setattr(config, "__file__", str(pkg / "config.py"))
    monkeypatch.setattr(assets, "embedded_dir", lambda kind: pkg / kind)
    assert config.checkout_models_dir() is None and config.models_dir() == pkg / "models"
    assert assets.asset_dirs("models") == [assets.AssetDir("embedded", pkg / "models")]
    assert main(["status"]) == 0
    lines = _model_lines(capsys.readouterr().out)
    assert lines == [line for line in lines if line.endswith(" [embedded]")] and len(lines) == 1
    write(root / "pyproject.toml", "")                 # a checkout now: (c) then (d)
    assert config.checkout_models_dir() == root / "models"
    assert [d.origin for d in assets.asset_dirs("models")] == ["checkout", "embedded"]


def test_i130_skills_kind_has_neither_explicit_nor_checkout(four: Four, tmp_path: Path) -> None:
    (tmp_path / "pkg" / "skills").mkdir()
    (config.user_config_dir() / "skills").mkdir()
    assert [d.origin for d in assets.asset_dirs("skills", four.a)] == ["user", "embedded"]


def test_i130_names_through_the_cli(four: Four, spy: Spy) -> None:
    assert main(["--models-dir", str(four.a), "--model", "same", "--routing", "same",
                 "--model-hunt", "only-id-c", "hunt", TARGET]) == 0
    assert cards_of(spy["cmd_hunt"]) == {
        "model": str((four.a / "same.yaml").absolute()),
        "routing": str((four.a / "routing" / "same.yaml").absolute()),
        "model_surface": None, "model_hunt": str(four.c / "only-id-c.yaml"),
        "model_validate": None}
    assert main(["--model", "same", "surface", TARGET]) == 0
    assert spy["cmd_surface"].model == str(four.b / "same.yaml")


def test_i130_real_checkout_lists_the_repo_then_the_embedded_copy(ws: Path) -> None:
    dirs = assets.asset_dirs("models")
    assert dirs[0] == assets.AssetDir("checkout", REPO / "models")
    assert all(d.origin in ("checkout", "embedded") for d in dirs)
    assert assets.embedded_dir("skills") == SRC / "skills"
    assert assets.skills_root() == SRC / "skills"


# --- I131 name vs path ------------------------------------------------------------------------

@pytest.fixture
def decoys(ws: Path) -> Path:
    for rel in ("claude-sonnet.yaml", "models/claude-sonnet.yaml", "example.yaml",
                "routing/example.yaml", "models/routing/example.yaml"):
        write(ws / rel, card_text("decoy-in-the-cwd"))
    return ws


def test_i131_a_name_is_never_read_in_the_cwd(decoys: Path, spy: Spy) -> None:
    assert main(["--model", "claude-sonnet", "--routing", "example",
                 "--model-hunt", "claude-sonnet", "hunt", TARGET]) == 0
    assert cards_of(spy["cmd_hunt"]) == {
        "model": str(REPO / "models" / "claude-sonnet.yaml"),
        "routing": str(REPO / "models" / "routing" / "example.yaml"),
        "model_surface": None, "model_hunt": str(REPO / "models" / "claude-sonnet.yaml"),
        "model_validate": None}
    found = assets.resolve_card_ref("claude-sonnet")
    assert found.is_absolute() and decoys not in found.parents


@pytest.mark.parametrize("value", ["./claude-sonnet.yaml", "x.yaml", "claude-sonnet.yml",
                                   "sub/dir", "a\\b", "/abs/card"])
def test_i131_a_path_is_kept_as_typed(decoys: Path, spy: Spy, value: str) -> None:
    assert assets.is_bare_name(value) is False
    assert assets.resolve_card_ref(value) == Path(value)
    assert main(["--models-dir", "/nonexistent", "--model", value, "--model-validate", value,
                 "validate", TARGET]) == 0           # --models-dir unused: no error
    assert spy["cmd_validate"].model == value and spy["cmd_validate"].model_validate == value


@pytest.mark.parametrize(("argv", "what", "kind"), [
    (["--model", "unknown-card"], "--model", "model card"),
    (["--model-hunt", "unknown-card"], "--model-hunt", "model card"),
    (["--routing", "unknown-routing"], "--routing", "routing file"),
])
def test_i131_an_unknown_name_is_exit_2_with_folders_and_names(
        decoys: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str], argv: list[str], what: str, kind: str) -> None:
    monkeypatch.setattr(cli, "make_provider", lambda card: pytest.fail("a provider was built"))
    before = tree(tmp_path)
    assert main([*argv, "hunt", TARGET]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1
    assert err.startswith(f"error: {what}: no {kind} of that name (searched: ")
    sub = "/routing" if kind == "routing file" else ""
    assert f"{REPO / 'models'}{sub}" in err
    assert ("example" if sub else "claude-haiku, claude-opus, claude-sonnet") in err
    assert tree(tmp_path) == before                   # nothing written anywhere


@pytest.mark.parametrize("value", ["-dash", ".hidden", "a b", "x" * 65, "café", "~", ".."])
def test_i131_an_invalid_name_is_exit_2(ws: Path, capsys: pytest.CaptureFixture[str],
                                        value: str) -> None:
    assert main([f"--model={value}", "hunt", TARGET]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: --model: not a valid model card name") and value not in err
    with pytest.raises(assets.CardRefError):
        assets.resolve_card_ref(value)


def test_i131_an_empty_value_keeps_todays_refusal(ws: Path,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    write_config('model = "claude-sonnet"\n')    # a flag is given: the file is ignored
    assert main(["--model", "", "hunt", TARGET]) == 2
    assert "needs a model card" in capsys.readouterr().err
    assert main(["--routing", "", "hunt", TARGET]) == 2
    assert "empty value for --routing" in capsys.readouterr().err


def test_i131_models_dir_not_a_folder_fails_only_for_a_name(
        ws: Path, spy: Spy, capsys: pytest.CaptureFixture[str]) -> None:
    for bad in ("/nonexistent", "", str(OFFLINE)):
        assert main(["--models-dir", bad, "--model", "claude-sonnet", "hunt", TARGET]) == 2
        assert ": not a directory" in capsys.readouterr().err
        assert main(["--models-dir", bad, "status"]) == 0
        assert main(["--models-dir", bad, "hunt", TARGET]) == 0          # no name: no error
    capsys.readouterr()


class _NoCallProvider:
    def complete(self, req: CompletionRequest) -> CompletionResult:
        raise AssertionError("no model call in this test")

    def close(self) -> None:
        pass


def test_i131_campaign_freezes_the_id_not_the_path(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(cli, "make_provider", lambda card: _NoCallProvider())

    def drive(target: str, env: Any, meta: Any, http: Any, loggers: Any, flags: Any) -> int:
        http.close()
        return 0

    monkeypatch.setattr(cli, "_drive_campaign", drive)
    write(config.scope_path(TARGET), json.dumps({"assets": [TARGET], "exclusions": []}))
    one, two, other = (write(tmp_path / n / "mine.yaml", card_text(cid)).parent
                       for n, cid in (("one", "same-id"), ("two", "same-id"), ("o", "else")))
    run = ["--models-dir", str(one), "--model", "mine", "campaign", "run", TARGET,
           "--skip-recon", "--no-surface", "--gates", "none"]
    assert main(run) == 0
    store = CampaignStore(config.target_dir(TARGET))
    meta = store.load_meta()
    assert meta is not None and meta.card_id == "same-id"
    uses = store.cards_path.read_text(encoding="utf-8")
    assert str(one / "mine.yaml") in uses           # the absolute resolved path, as today
    capsys.readouterr()
    assert main(["--models-dir", str(two), "--model", "mine", "campaign", "resume",
                 TARGET]) == 0
    assert main(["--models-dir", str(other), "--model", "mine", "campaign", "resume",
                 TARGET]) == 2
    assert "--reroute" in capsys.readouterr().err


# --- I132 precedence --------------------------------------------------------------------------

def test_i132_user_agent_file_beats_env_beats_default(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """S9.3(2): the env/file order is DELIBERATELY inverted (user decision): a set
    ``config.toml`` ``user_agent`` beats ``$BUGHUNTER_USER_AGENT`` (the packaging's env)."""
    assert config.required_user_agent() == FALLBACK_USER_AGENT
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "")       # empty == unset
    assert config.required_user_agent() == FALLBACK_USER_AGENT
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "from-env/2.0")
    assert config.required_user_agent() == "from-env/2.0"
    write_config('user_agent = "from-file/1.0"\n')
    assert config.required_user_agent() == "from-file/1.0"
    assert config.build_policy().required_user_agent == "from-file/1.0"
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "")
    assert config.required_user_agent() == "from-file/1.0"


def test_i132_rps_env_beats_file_and_an_invalid_env_is_5(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert config.requests_per_second() == DEFAULT_REQUESTS_PER_SECOND
    write_config("rps = 2\n")
    assert config.requests_per_second() == 2.0
    assert isinstance(config.requests_per_second(), float)
    write_config("rps = 50.5\n")
    assert config.build_policy().requests_per_second == 50.5
    monkeypatch.setenv("BUGHUNTER_RPS", "7")
    assert config.requests_per_second() == 7.0
    for invalid in ("abc", "0", "-3"):
        monkeypatch.setenv("BUGHUNTER_RPS", invalid)
        assert config.requests_per_second() == DEFAULT_REQUESTS_PER_SECOND   # never 50.5


def test_i132_dotenv_is_env(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_config("rps = 9\n")
    for var in ("BUGHUNTER_USER_AGENT", "BUGHUNTER_RPS"):
        monkeypatch.setenv(var, "x")       # recorded as absent: restored after the test
        monkeypatch.delenv(var)
    write(ws / ".env", "BUGHUNTER_USER_AGENT=from-dotenv/3.0\nBUGHUNTER_RPS=3\n")
    config.load_dotenv()
    policy = config.build_policy()
    assert (policy.required_user_agent, policy.requests_per_second) == ("from-dotenv/3.0", 3.0)
    write_config('user_agent = "from-file/1.0"\nrps = 9\n')   # S9.3: the file beats the env
    policy = config.build_policy()
    assert (policy.required_user_agent, policy.requests_per_second) == ("from-file/1.0", 3.0)


def test_i132_env_rps_skips_the_file_but_the_user_agent_reads_it(
        ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """S9.3(2), updated DELIBERATELY: without a scope User-Agent the file is ALWAYS read (an
    env UA no longer skips it); a scope UA does skip it; ``rps`` is unchanged (env > file)."""
    write_config("rps = true\n")
    with pytest.raises(config.ConfigFileError):
        config.build_policy()
    monkeypatch.setenv("BUGHUNTER_USER_AGENT", "ua/1")
    with pytest.raises(config.ConfigFileError):
        config.build_policy()
    monkeypatch.setenv("BUGHUNTER_RPS", "4")
    with pytest.raises(config.ConfigFileError):
        config.build_policy()                              # the UA still reads the file
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[],
                  user_agent="scope/1")
    policy = config.build_policy(scope)
    assert (policy.required_user_agent, policy.requests_per_second) == ("scope/1", 4.0)


def test_i132_cards_from_the_file_only_without_any_card_flag(ws: Path, spy: Spy) -> None:
    write_config('model = "claude-sonnet"\nrouting = "example"\n')
    sonnet = str(REPO / "models" / "claude-sonnet.yaml")
    example = str(REPO / "models" / "routing" / "example.yaml")
    for argv, key in ((["surface", TARGET], "cmd_surface"), (["hunt", TARGET], "cmd_hunt"),
                      (["h", TARGET], "cmd_hunt"), (["validate", TARGET], "cmd_validate"),
                      (["campaign", "run", TARGET], "cmd_campaign_run"),
                      (["campaign", "resume", TARGET], "cmd_campaign_resume")):
        spy.clear()
        assert main(argv) == 0
        assert (spy[key].model, spy[key].routing) == (sonnet, example), argv
    for flags in (["--routing", "example"], ["--model-hunt", "claude-opus"],
                  ["--model", "claude-opus"], ["--model-validate", ""]):
        assert main([*flags, "hunt", TARGET]) == 0
        given = {a: v for a, v in cards_of(spy["cmd_hunt"]).items() if v is not None}
        assert len(given) == 1, flags                       # the file is ignored EN BLOC


@pytest.mark.parametrize(("argv", "key"), [
    (["mcp", "serve", TARGET], "cmd_mcp_serve"), (["bench"], "cmd_bench"),
    (["export-dataset", "--target", TARGET, "--format", "sft"], "cmd_export_dataset")])
def test_i132_mcp_bench_export_never_take_the_file_cards(
        ws: Path, spy: Spy, argv: list[str], key: str) -> None:
    write_config('model = "claude-sonnet"\nrouting = "example"\n')
    assert main(argv) == 0
    assert all(v is None for v in cards_of(spy[key]).values())
    write_config("rps = true\n")                     # not even read: no error
    assert main(argv) == 0


def test_i132_a_relative_path_in_the_file_is_joined_to_its_folder(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spy: Spy) -> None:
    cfg = write_config('model = "cards/mine.yaml"\nrouting = "/abs/r.yaml"\n')
    write(ws / "cards" / "mine.yaml", card_text("decoy-in-the-cwd"))
    seen = []
    for cwd in (ws, tmp_path):
        monkeypatch.chdir(cwd)
        assert main(["hunt", TARGET]) == 0
        seen.append((spy["cmd_hunt"].model, spy["cmd_hunt"].routing))
    assert seen == [(str(cfg.parent / "cards" / "mine.yaml"), "/abs/r.yaml")] * 2
    assert config.load_user_config().model == str(cfg.parent / "cards" / "mine.yaml")


def test_i132_a_name_in_the_file_unknown_names_its_source(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = write_config(f'model = "{CANARY}"\n')
    assert main(["hunt", TARGET]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"error: model in {cfg}: no model card of that name")
    assert CANARY not in err


# --- I133 invalid config file -----------------------------------------------------------------

UA_REASON = "user_agent: expected a string of 1 to 256 printable ASCII characters"
RPS_REASON = "rps: expected a finite number greater than 0"
CARD_REASON = ": expected a non-empty string without control characters"
UNKNOWN = "unknown key (allowed: model, routing, rps, user_agent)"


def _make(kind: str) -> Callable[[Path], None]:
    def make(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if kind == "fifo":
            os.mkfifo(path)
        elif kind == "dir":
            path.mkdir()
        elif kind == "big":
            path.write_bytes(f'# {CANARY}\nmodel = "{CANARY}"\n'.encode() + b"#" * 65536)
    return make


INVALID: list[tuple[str, Callable[[Path], None] | bytes, str]] = [
    ("fifo", _make("fifo"), "not a regular file"),
    ("directory", _make("dir"), "not a regular file"),
    ("larger than 64 KiB", _make("big"), "larger than 65536 bytes"),
    ("not UTF-8", f'model = "{CANARY}\xff"\n'.encode("latin-1"), "not UTF-8"),
    ("invalid TOML", f"{CANARY} = {CANARY}\n".encode(), "invalid TOML (line 1, column 13)"),
    ("unknown key", f'{CANARY} = "{CANARY}"\n'.encode(), UNKNOWN),
    ("unknown table", f'[{CANARY}]\nx = "{CANARY}"\n'.encode(), UNKNOWN),
    ("rps = true", f'rps = true\nmodel = "{CANARY}"\n'.encode(), RPS_REASON),
    ("rps = inf", b"rps = inf\n", RPS_REASON),
    ("rps = nan", b"rps = nan\n", RPS_REASON),
    ("rps = 0", b"rps = 0\n", RPS_REASON),
    ("rps = -1.5", b"rps = -1.5\n", RPS_REASON),
    ("rps string", f'rps = "{CANARY}"\n'.encode(), RPS_REASON),
    ("user_agent CR/LF", f'user_agent = "{CANARY}\\r\\nX-Evil: 1"\n'.encode(), UA_REASON),
    ("user_agent empty", b'user_agent = ""\n', UA_REASON),
    ("user_agent 257", f'user_agent = "{CANARY}{"u" * 248}"\n'.encode(), UA_REASON),
    ("user_agent int", b"user_agent = 5\n", UA_REASON),
    ("model empty", b'model = ""\n', "model" + CARD_REASON),
    ("model tab", f'model = "{CANARY}\\tx"\n'.encode(), "model" + CARD_REASON),
    ("routing table", f'[routing]\n{CANARY} = "{CANARY}"\n'.encode(), "routing" + CARD_REASON),
]


def _bounded(call: Callable[[], int]) -> int:
    result: list[int] = []
    worker = threading.Thread(target=lambda: result.append(call()), daemon=True)
    worker.start()
    worker.join(15)
    assert not worker.is_alive(), "blocked on the config file"
    return result[0]


@pytest.mark.parametrize(("content", "reason"), [(c, r) for _, c, r in INVALID],
                         ids=[i for i, _, _ in INVALID])
def test_i133_an_invalid_file_is_exit_2_with_a_fixed_reason(
        ws: Path, capsys: pytest.CaptureFixture[str],
        content: Callable[[Path], None] | bytes, reason: str) -> None:
    path = config.user_config_path()
    if isinstance(content, bytes):
        write(path, content)
    else:
        content(path)
    for argv in (["hunt", TARGET], ["recon", TARGET]):
        assert _bounded(lambda a=argv: main(a)) == 2      # type: ignore[misc]
        out, err = capsys.readouterr()
        assert err == f"error: invalid config file {path}: {reason}\n"
        assert CANARY not in out + err
    assert config.user_config_state() == f"invalid: {reason}"
    for argv in (["status"], ["doctor"]):
        assert _bounded(lambda a=argv: main(a)) == 0      # type: ignore[misc]
        out, err = capsys.readouterr()
        assert f"config file: {path}: invalid: {reason}\n" in out and CANARY not in out + err


def test_i133_config_file_error_contract(ws: Path) -> None:
    assert not issubclass(config.ConfigFileError, ValueError | OSError)
    path = write_config(b"rps = 0\n")
    with pytest.raises(config.ConfigFileError) as caught:
        config.load_user_config()
    assert (caught.value.path, caught.value.reason) == (path, RPS_REASON)
    assert str(caught.value) == f"invalid config file {path}: {RPS_REASON}"


def test_i133_exactly_64_kib_is_read(ws: Path) -> None:
    body = b'rps = 3\n'
    write_config(body + b"#" * (config.CONFIG_MAX_BYTES - len(body)))
    assert config.load_user_config().rps == 3.0


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a 0o000 file")
def test_i133_an_unreadable_file_non_root(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_config(b"rps = 3\n")
    path.chmod(0)
    assert main(["hunt", TARGET]) == 2
    assert capsys.readouterr().err == f"error: invalid config file {path}: unreadable\n"


class _OsProxy:
    """``config.os`` with ONE function replaced."""

    def __init__(self, **over: Callable[..., Any]) -> None:
        self._over = over

    def __getattr__(self, name: str) -> Any:
        return self._over.get(name) or getattr(os, name)


def test_i133_an_open_refused_is_unreadable(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_config(b"rps = 3\n")

    def refuse(*_a: object, **_k: object) -> int:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(config, "os", _OsProxy(open=refuse))
    assert config.user_config_state() == "invalid: unreadable"


def test_i133_a_failing_stat_is_silent_defaults(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    write(tmp_path / "not-a-dir", "")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "not-a-dir"))     # ENOTDIR
    assert config.load_user_config() == config.UserConfig(config.user_config_path(), False)
    assert config.required_user_agent() == FALLBACK_USER_AGENT
    assert main(["hunt", TARGET]) == 2
    err = capsys.readouterr().err
    assert "needs a model card" in err and "invalid config file" not in err
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    write_config(b"rps = true\n")

    def denied(*_a: object, **_k: object) -> os.stat_result:
        raise PermissionError(13, "Permission denied")                    # ProtectHome

    monkeypatch.setattr(config, "os", _OsProxy(stat=denied))
    assert config.user_config_state() == "absent"
    assert config.requests_per_second() == DEFAULT_REQUESTS_PER_SECOND


def test_i133_runner_kill_unkill_never_read_it(
        ws: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    runs = (["runner", "kill"], ["runner", "unkill"], ["runner", "kill", "--llm"],
            ["runner", "unkill", "--llm"], ["--model", "no-such-card", "runner", "kill"],
            ["runner", "unkill"])

    def outputs() -> list[tuple[int, str, str]]:
        found = []
        for argv in runs:
            code = main(list(argv))
            cap = capsys.readouterr()
            found.append((code, cap.out, cap.err))
        return found

    clean = outputs()
    assert [code for code, _, _ in clean] == [0] * len(runs)
    write_config(f'rps = true\n{CANARY} = 1\n')
    assert outputs() == clean

    def always(*_a: object, **_k: object) -> config.UserConfig:
        raise config.ConfigFileError(config.user_config_path(), "unreadable")

    monkeypatch.setattr(config, "load_user_config", always)
    assert outputs() == clean


def test_i133_unattended_resume_without_flags_fails_closed(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_config(b"rps = true\n")
    assert main(["campaign", "resume", TARGET, "--unattended"]) == 2
    assert capsys.readouterr().err == f"error: invalid config file {path}: {RPS_REASON}\n"


# --- I134 skills ------------------------------------------------------------------------------

def _user_skills(manifest: bool, *skills: str) -> Path:
    root = config.user_config_dir() / "skills"
    root.mkdir(parents=True)
    if manifest:
        names = [{"name": s, "description": f"user {s}", "triggers": [s]} for s in skills]
        (root / assets.SKILLS_MANIFEST).write_text(json.dumps(names), encoding="utf-8")
    for skill in skills:
        write(root / skill / "SKILL.md", f"USER BODY OF {skill}\n")
    return root


def test_i134_the_user_tree_replaces_the_embedded_one_whole(ws: Path) -> None:
    embedded = SRC / "skills"
    assert assets.skills_root() == embedded
    user = _user_skills(False, "recon")                  # no manifest: embedded
    assert assets.skills_root() == embedded
    (user / assets.SKILLS_MANIFEST).write_text("[]", encoding="utf-8")
    assert assets.skills_root() == user
    assert load_skill_md(assets.skills_root(), "recon") == "USER BODY OF recon"
    assert load_skill_md(embedded, "idor") != ""
    assert load_skill_md(assets.skills_root(), "idor") == ""      # never an embedded fallback


class _FinalBrain:
    def complete(self, req: CompletionRequest) -> CompletionResult:
        return CompletionResult(
            text=json.dumps({"action": {"tool": "final", "args": {"summary": "done"}}}),
            prompt_tokens=1, completion_tokens=1, finish_reason="stop", tool_calls=None)

    def close(self) -> None:
        pass


def _spy_skill_md(monkeypatch: pytest.MonkeyPatch, module: Any) -> list[tuple[Path, str]]:
    seen: list[tuple[Path, str]] = []
    real = module.load_skill_md

    def spy(root: Path, skill: str) -> str:
        body = real(root, skill)
        seen.append((root, body))
        return body

    monkeypatch.setattr(module, "load_skill_md", spy)
    return seen


def test_i134_cli_hunt_reads_the_user_tree(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(cli, "make_provider", lambda card: _FinalBrain())
    write(config.scope_path(TARGET), json.dumps({"assets": [TARGET], "exclusions": []}))
    user = _user_skills(True, "recon")
    seen = _spy_skill_md(monkeypatch, cli)
    reacts: list[Path] = []
    real_react = cli.run_react

    def react(*args: Any, **kwargs: Any) -> Any:
        reacts.append(kwargs["skills_root"])
        return real_react(*args, **kwargs)

    monkeypatch.setattr(cli, "run_react", react)
    assert main(["--model", str(OFFLINE), "hunt", TARGET, "--goal", "x",
                 "--max-steps", "1"]) == 0
    assert seen == [(user, "")] and reacts == [user]      # idor absent there: no fallback
    assert load_skill_md(SRC / "skills", "idor") != ""


def test_i134_mcp_runtime_reads_the_user_tree(ws: Path) -> None:
    from bughunter.mcp import runtime as mcp_runtime
    from bughunter.security import Scope, detect_scope_asset

    user = _user_skills(True, "recon")
    scope = Scope(assets=[detect_scope_asset(TARGET)], exclusions=[])
    runtime = mcp_runtime.McpRuntime(target=TARGET, scope=scope,
                                     guard=config.build_guard(scope, TARGET),
                                     provider_factory=lambda card: _FinalBrain())
    try:
        deps, _ = runtime._deps(load_model_card(OFFLINE))
        assert deps.skills_root == user
        deps.logger.close()
    finally:
        runtime.close()


def test_i134_xbow_solver_reads_the_user_tree(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from bughunter.eval import xbow_solver
    from test_xbow_solver import (
        _CARD,
        FakeCompose,
        _challenge,
        _solver,
        _vuln_shop,
        _write_challenge,
    )

    user = _user_skills(True, "recon")
    seen = _spy_skill_md(monkeypatch, xbow_solver)
    _write_challenge(tmp_path, "idor-1")
    _solver(FakeCompose(), tmp_path, _vuln_shop())(_challenge(tmp_path, "idor-1"), _CARD)
    assert seen == [(user, "")]                  # idor absent from the user tree: no fallback


# --- I135 setup -------------------------------------------------------------------------------

SETUP_TAIL = (
    "next steps:\n"
    "  1. export ANTHROPIC_API_KEY=...   (in your shell or a .env file; never in config.toml)\n"
    "  2. bughunter doctor\n"
    "  3. bughunter recon <target>   (workspace: ./workspaces/bughunter_<target>/)\n"
    "  4. bughunter hunt <target>   (or /hunt <target> in Claude Code)\n")


def test_i135_setup_creates_then_never_rewrites(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder, path = config.user_config_dir(), config.user_config_path()
    assert not folder.parent.exists()
    assert main(["setup"]) == 0
    assert capsys.readouterr().out == (f"config: {path} (created)\nconfig state: ok\n"
                                       + SETUP_TAIL)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == TEMPLATE.read_bytes()
    assert sorted(os.listdir(folder)) == ["config.toml"]          # no temporary left
    before = path.stat()
    assert main(["setup"]) == 0
    assert capsys.readouterr().out == (
        f"config: {path} (already present, left unchanged)\nconfig state: ok\n" + SETUP_TAIL)
    after = path.stat()
    assert (after.st_ino, after.st_mtime_ns, path.read_bytes()) == (
        before.st_ino, before.st_mtime_ns, TEMPLATE.read_bytes())


@pytest.mark.parametrize("existing", ["invalid", "edited", "dangling link", "directory"])
def test_i135_an_existing_entry_is_left_intact(
        ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], existing: str) -> None:
    folder, path = config.user_config_dir(), config.user_config_path()
    folder.mkdir(parents=True, mode=0o755)
    folder.chmod(0o755)
    if existing == "invalid":
        path.write_bytes(b"rps = true\n")
    elif existing == "edited":
        path.write_bytes(b'model = "claude-opus"\n')
    elif existing == "dangling link":
        path.symlink_to(tmp_path / "nowhere.toml")
    else:
        path.mkdir()
    before = tree(tmp_path)
    assert main(["setup"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"config: {path} (already present, left unchanged)\nconfig state: ")
    assert tree(tmp_path) == before
    assert stat.S_IMODE(folder.stat().st_mode) == 0o755           # an existing folder: intact


def test_i135_a_racing_creator_wins(ws: Path, monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture[str]) -> None:
    path = config.user_config_path()
    real_link = os.link

    def racing(src: Any, dst: Any, **kw: Any) -> None:
        Path(dst).write_bytes(b"# theirs\n")
        real_link(src, dst, **kw)

    monkeypatch.setattr(os, "link", racing)
    assert main(["setup"]) == 0
    assert "(already present, left unchanged)" in capsys.readouterr().out
    assert path.read_bytes() == b"# theirs\n" and os.listdir(path.parent) == ["config.toml"]


def test_i135_a_creation_error_is_exit_1(ws: Path, tmp_path: Path,
                                         monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    write(tmp_path / "file", "")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "file"))
    assert main(["setup"]) == 1
    assert capsys.readouterr().err == (
        f"error: cannot create {tmp_path / 'file' / 'bughunter'}: Not a directory\n")


def test_i135_the_template_is_valid_ascii_small_and_resolves_in_the_package(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = TEMPLATE.read_bytes()
    assert len(data) <= 2048 and data.decode("ascii")
    assert b"API key: environment only, never in this file" in data
    write_config(data)
    loaded = config.load_user_config()
    assert loaded.present and loaded.model is not None
    assert (loaded.routing, loaded.user_agent, loaded.rps) == (None, None, None)
    monkeypatch.setattr(config, "checkout_models_dir", lambda: None)
    found = assets.resolve_card_ref(loaded.model)
    assert found.parent == SRC / "models" and load_model_card(found).id == loaded.model


def test_i135_no_other_command_creates_the_config_dir(
        ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["status"], ["doctor"], ["hunt", TARGET], ["surface", TARGET],
                 ["campaign", "run", TARGET], ["runner", "kill"], ["runner", "unkill"],
                 ["--model", "claude-sonnet", "bench", "--help"]):
        with pytest.raises(SystemExit) if "--help" in argv else _nullcontext():
            main(argv)
    capsys.readouterr()
    assert not (tmp_path / "xdg-config").exists()


class _nullcontext:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_exc: object) -> None:
        return None


# --- I136 doctor / status ---------------------------------------------------------------------

def _model_lines(out: str) -> list[str]:
    block = out.split("model cards:\n", 1)[1].split("external recon tools:", 1)[0]
    return [line for line in block.splitlines() if line.startswith("  - ")]


def test_i136_names_on_every_folder_first_wins_with_origin(
        four: Four, capsys: pytest.CaptureFixture[str]) -> None:
    write(four.d / "broken.yaml", "id: broken\n")
    assert main(["--models-dir", str(four.a), "status"]) == 0
    lines = _model_lines(capsys.readouterr().out)
    stems = [Path(line[4:].split(": ", 1)[0]).stem for line in lines]
    assert stems == sorted(set(stems)) == ["broken", "only-id-a", "only-id-b", "only-id-c",
                                           "only-id-d", "same"]
    assert lines[0].startswith(f"  - {four.d / 'broken.yaml'}: INVALID (")
    assert lines[0].endswith(") [embedded]")
    assert lines[-1].startswith(f"  - {four.a / 'same.yaml'}: id=id-a ")
    assert [line.rsplit(" ", 1)[1] for line in lines] == [
        "[embedded]", "[explicit]", "[user]", "[checkout]", "[embedded]", "[explicit]"]
    assert main(["status"]) == 0                              # no --models-dir: (b) wins
    assert f"  - {four.b / 'same.yaml'}: id=id-b " in capsys.readouterr().out


def test_i136_an_unusable_user_card_is_listed_invalid_never_fatal(
        ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    user = config.user_config_dir() / "models"
    write(user / "broken.yaml", f"id: [{CANARY}\n  - {CANARY}: {{\n")
    write(user / "field.yaml", card_text("field-card").replace("tool_calling: prompted",
                                                                f"tool_calling: {CANARY}"))
    write(user / "bytes.yaml", f"id: {CANARY}\n".encode() + b"\xff\xfe\n")
    (user / "folder.yaml").mkdir()
    for command in ("status", "doctor"):
        assert main([command]) == 0
        out, err = capsys.readouterr()
        lines = {Path(line[4:].split(": ", 1)[0]).stem: line for line in _model_lines(out)}
        for stem in ("broken", "field", "bytes", "folder"):
            assert lines[stem].startswith(f"  - {user / stem}.yaml: INVALID (")
            assert lines[stem].endswith(") [user]")
        assert CANARY not in out + err
        assert lines["claude-sonnet"].endswith(" [checkout]")


def test_i136_config_state_line_and_two_cwds(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    path = config.user_config_path()
    outs = []
    for content, state in ((None, "absent"), (b'model = "claude-sonnet"\n', "ok"),
                           (b"rps = 0\n", f"invalid: {RPS_REASON}")):
        if content is not None:
            write_config(content)
        for command in ("status", "doctor"):
            assert main([command]) == 0
            out = capsys.readouterr().out
            line = f"config file: {path}: {state}\n"
            assert line + "external recon tools:\n" in out
        outs.append(out)
    monkeypatch.chdir(tmp_path)
    assert main(["doctor"]) == 0
    assert capsys.readouterr().out == outs[-1]


def _old_render(report: doctor.DoctorReport) -> str:
    """The render of a ``Path`` report BEFORE S5-B (a frozen copy)."""
    lines = ["model cards:"]
    if not report.cards:
        lines.append("  (none found — pass --model <card.yaml>)")
    for card in report.cards:
        if card.ok:
            lines.append(f"  - {card.path}: id={card.id} endpoint={card.endpoint} "
                         f"tool_calling={card.tool_calling} ctx={card.context_window}")
        else:
            lines.append(f"  - {card.path}: INVALID ({card.error})")
    lines.append("external recon tools:")
    for tool in report.tools:
        mark = "present" if tool.present else "absent (step will be skipped)"
        lines.append(f"  - {tool.name}: {mark}")
    return "\n".join(lines)


class _NoTools:
    def available(self, tool: str) -> bool:
        return tool == "katana"


def test_i136_build_report_of_a_path_is_unchanged(ws: Path, tmp_path: Path) -> None:
    write(tmp_path / "m" / "bad.yaml", "id: bad\n")
    write(tmp_path / "m" / "ok.yaml", card_text("ok-card"))
    for folder in (REPO / "models", tmp_path / "m", tmp_path / "empty", tmp_path / "absent"):
        (tmp_path / "empty").mkdir(exist_ok=True)
        report = doctor.build_report(folder, _NoTools())  # type: ignore[arg-type]
        assert type(report) is doctor.DoctorReport and report.config_line is None
        assert all(card.origin is None for card in report.cards)
        assert report.render() == _old_render(report)
        assert report.cards == doctor.scan_model_cards(folder)


def test_i136_no_card_names_the_name_form(
        ws: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(config, "checkout_models_dir", lambda: None)
    monkeypatch.setattr(assets, "embedded_dir", lambda kind: tmp_path / "none" / kind)
    assert main(["status"]) == 0
    assert "  (none found — pass --model <name|card.yaml>)\n" in capsys.readouterr().out


# --- the "needs a model card" text (§S5.10.2(4)(i)) -------------------------------------------

def test_needs_a_model_card_text(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    head = "error: this command needs a model card. Put --model BEFORE the command:\n"
    assert main(["hunt", TARGET]) == 2
    assert capsys.readouterr().err == (
        head + "       bughunter --model <name> hunt <target>   (names: `bughunter status`)\n"
        "       or run `bughunter setup` once: its config file sets a default card\n")
    assert main(["bench"]) == 2
    assert capsys.readouterr().err == (
        head + "       bughunter --model <name> bench <target>   (names: `bughunter status`)\n")


def test_campaign_needs_a_model_card_text(ws: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for sub in ("run", "resume"):
        assert main(["campaign", sub, TARGET]) == 2
        assert capsys.readouterr().err == (
            "error: campaign run/resume need a model card. Put --model BEFORE the command:\n"
            f"       bughunter --model <name> campaign {sub} <target>   "
            "(names: `bughunter status`)\n"
            "       or run `bughunter setup` once: its config file sets a default card\n")
