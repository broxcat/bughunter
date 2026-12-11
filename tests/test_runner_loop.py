"""S4-3 — the supervisor loop (PLAN « Incrément S4 » §S4.4.7/§S4.4.8, v1.20.3).

Hermetic: fake clock advanced by a recording ``sleep`` (slices <= 1 s), scripted fake
children (no process), spy notifier, recorded ``StopFlag`` (no real signal). REAL campaign
files under ``tmp_path`` (the test plays the human).

* I68 (runner): a pending checkpoint stays pending (``checkpoints.jsonl`` byte-identical)
  after K ticks, zero launch for its target, ONE notification — deterministic (hyp. 149);
  AST: ``runner/**`` never imports nor calls an approval / store-write path;
* I64 (runner): stop (flag or ``STOP``) => SIGTERM to the children, wait <= ``stop_grace_s``,
  SIGKILL the rest, exit 0, ``STOP`` removed AFTER; drain; ``max_child_runtime_s`` =>
  SIGUSR1 then SIGTERM; an expected 130 is not an error;
* I69: never more children than ``max_concurrent_campaigns``, never two per target; a second
  runner => 13 with nothing written; ``runner release`` during a run is seen by the next tick;
* I70: restart => no repeated notification (still journaled); ``-9`` => relaunch; a waiting
  target is relaunched only after a human changed its fingerprint;
* I65/I66 (runner side): unreadable reqcap => ``cap_state``, loop alive; budget => ``HALT``
  written BEFORE the journal line and the notification; AST: only the supervisor creates
  ``HALT``, only ``cli.cmd_runner_release`` removes it; the caps are read-only here;
* I72: schema of every line, size rotation keeping ``events_keep`` files, torn tail repaired,
  appends only under ``state.lock`` and only by ``runner/events.py``;
* I73: nothing written under ``state/<t>/``; kill: target flag spares the runner (hyp. 152).
"""

from __future__ import annotations

import ast
import json
import signal
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from _runner_rig import T0, make_campaign, make_rig, no_network, no_popen, tree
from bughunter import cli
from bughunter.runner import events as events_mod
from bughunter.runner import state as state_mod
from bughunter.runner import supervisor as sup
from bughunter.runner.events import validate_record
from bughunter.runner.state import RunnerLock, RunnerState, save_runner_state
from bughunter.runner.supervisor import run_runner

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
K_TICKS = 7          # the deterministic tick count of the « never approves » test
POLL = 10.0          # rig.config(): poll_interval_s


@pytest.fixture(autouse=True)
def _no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    no_network(monkeypatch)
    no_popen(monkeypatch)


# --- I68: never an approval -------------------------------------------------------------------

def test_a_pending_checkpoint_stays_pending_after_k_ticks(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch
                                                          ) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {}))
    camp = make_campaign(rig.state, "a.example", pending=True)
    ck_file = camp.store.checkpoints_path
    before, campaign_tree = ck_file.read_bytes(), tree(rig.state / "bughunter_a.example")
    cfg = rig.config(["a.example"])
    rig.stop_after(K_TICKS * POLL - 1)       # the stop lands during the K-th sleep
    assert run_runner(cfg, rig.deps()) == 0
    assert rig.views.count("a.example") == K_TICKS          # K planning ticks, exactly
    assert ck_file.read_bytes() == before                   # still pending, byte for byte
    assert tree(rig.state / "bughunter_a.example") == campaign_tree   # I73: nothing written there
    assert rig.spawner.launches() == 0
    assert rig.notifier.events().count("checkpoint_pending") == 1
    assert rig.event_names().count("checkpoint_pending") == 1
    assert len(rig.sleep.calls) == (K_TICKS - 1) * POLL + POLL - 1  # 1 s slices only


_FORBIDDEN = {"decide", "with_approval", "requeue", "discard", "open_checkpoint",
              "transition", "put", "put_dropped", "put_checkpoint", "save_meta", "lock",
              "append_card_use", "new_campaign", "admit_asset", "admit_lead", "run_campaign",
              "write_report"}


def _runner_modules() -> list[Path]:
    return sorted((SRC / "runner").glob("*.py"))


_FORBIDDEN_STRINGS = _FORBIDDEN | {"approve", "reject", "requeue", "discard", "abandon",
                                   "decide", "submit", "--extend", "--reroute"}
_DYNAMIC = {"vars", "globals", "locals", "__import__", "eval", "exec", "compile",
            "attrgetter", "methodcaller"}
_ATTR_FUNCS = {"getattr", "setattr", "hasattr", "delattr"}
_PROCESS_MODULES = {"subprocess", "pty", "asyncio", "multiprocessing", "importlib", "operator",
                    "ctypes", "shlex", "inspect"}
_OS_PROCESS = ("system", "popen", "exec", "spawn", "posix_spawn", "fork", "startfile")


def _guard_violations(root: ast.AST, where: str, *,
                      popen_site: str | None = None) -> list[tuple[str, str]]:
    """B1: every way to reach an approval / decision / other command from runner code —
    a call or import of a forbidden name, a string constant naming one (dynamic lookup or
    argv), dynamic name resolution, a process-creating call other than ``self._popen`` in
    ``PopenSpawner.start``."""
    hits: list[tuple[str, str]] = []
    allowed_popen: set[int] = set()
    if popen_site is not None:
        for fn in ast.walk(root):
            if isinstance(fn, ast.ClassDef) and fn.name == "PopenSpawner":
                for meth in fn.body:
                    if isinstance(meth, ast.FunctionDef) and meth.name == popen_site:
                        allowed_popen = {id(n) for n in ast.walk(meth)}
    for node in ast.walk(root):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            hits += [(where, f"import {a.name}") for a in node.names
                     if a.name in _FORBIDDEN | _DYNAMIC]
            if module.split(".")[0] in _PROCESS_MODULES - {"subprocess"} or module in (
                    "subprocess", "os") and any(a.name != "DEVNULL" for a in node.names):
                hits.append((where, f"from {module} import"))
        elif isinstance(node, ast.Import):
            hits += [(where, f"import {a.name}") for a in node.names
                     if a.name.split(".")[0] in _PROCESS_MODULES - {"subprocess", "shlex"}]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in _FORBIDDEN_STRINGS:
                hits.append((where, f"string {node.value!r}"))
        elif isinstance(node, ast.Attribute):
            if node.attr in _FORBIDDEN - {"lock"} or node.attr in {"__dict__",
                                                                    "__getattribute__"}:
                hits.append((where, f".{node.attr}"))
            base = node.value
            if isinstance(base, ast.Name) and base.id in _PROCESS_MODULES - {"shlex"}:
                ok = (base.id == "subprocess" and node.attr in {"Popen", "DEVNULL"}
                      and id(node) in allowed_popen)
                if not ok:
                    hits.append((where, f"{base.id}.{node.attr}"))
            if isinstance(base, ast.Name) and base.id == "os" and node.attr.startswith(
                    _OS_PROCESS):
                hits.append((where, f"os.{node.attr}"))
            if node.attr in {"_popen", "_popen_override"} and isinstance(
                    getattr(node, "ctx", None), ast.Load) and id(node) not in allowed_popen:
                hits.append((where, f".{node.attr} outside PopenSpawner.start"))
        elif isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in _FORBIDDEN or (isinstance(f, ast.Name) and name in _DYNAMIC):
                hits.append((where, f"call {name}"))
            if isinstance(f, ast.Name) and name in _ATTR_FUNCS:
                hits.append((where, f"call {name} (no reflection in runner code)"))
    return hits


def _cli_runner_functions() -> list[ast.FunctionDef]:
    tree_ = ast.parse((SRC / "cli.py").read_text(encoding="utf-8"))
    return [n for n in tree_.body if isinstance(n, ast.FunctionDef)
            and n.name.startswith(("cmd_runner_", "_runner_"))]


def test_ast_runner_never_imports_nor_calls_an_approval_or_store_write() -> None:
    hits = []
    for path in _runner_modules():
        tree_ = ast.parse(path.read_text(encoding="utf-8"))
        hits += _guard_violations(tree_, path.name,
                                  popen_site="start" if path.name == "supervisor.py" else None)
    assert hits == []
    assert len(_runner_modules()) == 11    # the walk covered every runner module


def test_ast_the_runner_cli_commands_pass_the_same_guard() -> None:
    functions = _cli_runner_functions()
    assert {f.name for f in functions} >= {
        "cmd_runner_run", "cmd_runner_status", "cmd_runner_review", "cmd_runner_stop",
        "cmd_runner_release", "_runner_config", "_runner_deps", "_runner_now",
        "_runner_record", "_runner_notify", "_runner_status_payload"}
    hits = [h for fn in functions for h in _guard_violations(fn, f"cli.{fn.name}")]
    assert hits == []


@pytest.mark.parametrize("planted", [
    "def f(store):\n    return getattr(store, 'decide')",
    "def f(store):\n    return getattr(store, 'dec' + 'ide')",
    "def f():\n    return vars()['dec' + 'ide']",
    "def f():\n    return globals()['x']",
    "import subprocess\ndef f(t):\n    subprocess.run(['bughunter', 'campaign', 'ap' + 'prove'])",
    "import os\ndef f():\n    os.system('x')",
    "import os\ndef f():\n    os.execv('x', [])",
    "import importlib\ndef f():\n    importlib.import_module('x')",
    "def f():\n    return __import__('x')",
    "def f(x):\n    return eval(x)",
    "def f(a):\n    return ['campaign', 'approve', a]",
    "def f(a):\n    return [a, '--extend', '3']",
    "def f(store):\n    return store.__dict__",
    "from operator import attrgetter\ndef f():\n    return attrgetter('x')",
    "class PopenSpawner:\n    def other(self):\n        return self._popen(['x'])",
    "def f(store, name):\n    return getattr(store, name)",
    "import inspect\ndef f(m):\n    return inspect.getmembers(m)",
])
def test_the_guard_is_not_vacuous(planted: str) -> None:
    assert _guard_violations(ast.parse(planted), "planted", popen_site="start") != []


# --- B2: the EXACT set of runner functions that write, and what they may name ------------------

_WRITE_BARE = {"atomic_write_text", "append_jsonl", "write_json", "open"}
_WRITE_OS = {"open", "replace", "rename", "renames", "unlink", "remove", "rmdir", "removedirs",
             "makedirs", "mkdir", "truncate", "ftruncate", "symlink", "link", "write",
             "mkfifo", "mknod"}
_WRITE_METHODS = {"mkdir", "write_text", "write_bytes", "touch", "symlink_to", "hardlink_to",
                  "unlink", "rmdir", "rename", "replace", "truncate", "open"}
_RUNNER_WRITERS = {
    "events.EventLog._rotate", "events.EventLog.append", "state.save_runner_state",
    "state.RunnerLock.acquire", "state.write_stop", "state.consume_stop",
    "supervisor._write_budget_halt",
    "state.state_lock",            # capstore.locked creates state/.runner/state.lock
}
_CAMPAIGN_NAMES = {"target_dir", "scope_path", "CampaignStore", "trajectories_path", "raw_dir"}
_WRITE_HELPERS = {"atomic_write_text", "append_jsonl", "write_json", "locked"}


def _is_write(call: ast.Call) -> bool:
    """A filesystem write, matched on the FULL call name (``dataclasses.replace`` /
    ``str.replace`` on a literal / ``capstore.read_json`` are not writes)."""
    f = call.func
    if isinstance(f, ast.Name):
        if f.id == "open":   # builtin open: a write only in a write mode
            mode = [*call.args[1:2], *(k.value for k in call.keywords if k.arg == "mode")]
            return any(any(c in ast.unparse(m) for c in "wax+") for m in mode)
        return f.id in _WRITE_BARE
    if not isinstance(f, ast.Attribute):
        return False
    if f.attr in _WRITE_HELPERS:                  # durable.atomic_write_text, x.locked(...)
        return True
    base = ast.unparse(f.value)
    if base == "os":
        return f.attr in _WRITE_OS
    if base == "shutil":
        return True
    if base == "capstore":
        return f.attr in {"write_json", "locked"}
    if isinstance(f.value, ast.Constant):        # "text".replace(...)
        return False
    if f.attr == "open":                           # Path.open: a write only in a write mode
        mode = [*call.args[:1], *(k.value for k in call.keywords if k.arg == "mode")]
        return any(any(c in ast.unparse(m) for c in "wax+") for m in mode)
    return f.attr in _WRITE_METHODS


def _runner_functions() -> list[tuple[str, ast.FunctionDef]]:
    out = []
    for path in _runner_modules():
        tree_ = ast.parse(path.read_text(encoding="utf-8"))
        mod = path.stem
        for node in tree_.body:
            if isinstance(node, ast.FunctionDef):
                out.append((f"{mod}.{node.name}", node))
            elif isinstance(node, ast.ClassDef):
                out += [(f"{mod}.{node.name}.{m.name}", m) for m in ast.walk(node)
                        if isinstance(m, ast.FunctionDef)]
    return out


def _hidden_writes(tree_: ast.AST) -> list[str]:
    """Ways to hide a write from :func:`_is_write`: an ``as`` alias of a write helper or of
    ``open`` (W2), or a write method bound to a name instead of being called (W4)."""
    hits = []
    calls = {id(n.func) for n in ast.walk(tree_) if isinstance(n, ast.Call)}
    for node in ast.walk(tree_):
        if isinstance(node, ast.Import | ast.ImportFrom):
            hits += [f"alias {a.name} as {a.asname}" for a in node.names
                     if a.asname is not None
                     and a.name.split(".")[-1] in _WRITE_HELPERS | {"open"}]
        elif (isinstance(node, ast.Attribute) and id(node) not in calls
              and node.attr in _WRITE_METHODS | _WRITE_HELPERS):
            hits.append(f"bound .{node.attr}")
    return hits


def _plants_a_write(tree_: ast.AST) -> bool:
    return bool(_hidden_writes(tree_)) or any(
        isinstance(n, ast.Call) and _is_write(n) for n in ast.walk(tree_))


def test_ast_no_write_is_hidden_behind_an_alias_or_a_bound_method() -> None:
    hits = [(path.name, h) for path in _runner_modules()
            for h in _hidden_writes(ast.parse(path.read_text(encoding="utf-8")))]
    assert hits == []


def test_ast_the_runner_writers_are_exactly_pinned() -> None:
    functions = _runner_functions()
    assert len(functions) > 60                                  # the walk is real
    writers = {name for name, fn in functions
               if any(isinstance(n, ast.Call) and _is_write(n) for n in ast.walk(fn))}
    assert writers == _RUNNER_WRITERS, writers
    for name, fn in functions:
        if name not in writers:
            continue
        names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {
            n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
        strings = {n.value for n in ast.walk(fn)
                   if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not names & _CAMPAIGN_NAMES, (name, names & _CAMPAIGN_NAMES)
        assert not {t for t in strings if ".jsonl" in t or "campaign.json" in t
                    or t == "scope.json"}, (name, strings)


@pytest.mark.parametrize("planted", [
    "from bughunter.memory.durable import atomic_write_text\n"
    "class _Supervisor:\n    def _x(self, t):\n"
    "        atomic_write_text(config.target_dir(t) / 'campaign.json', '{}')",
    "class S:\n    def _x(self, p):\n        p.write_text('x')",
    "def f(p):\n    with open(p, 'a') as fh:\n        fh.write('x')",
    "import os\ndef f(p):\n    os.replace(p, p)",
    "import shutil\ndef f(p):\n    shutil.rmtree(p)",
    # W2: an alias of the write helper
    "from bughunter.memory.durable import atomic_write_text as _save\n"
    "def f(t):\n    _save(config.target_dir(t) / 'campaign.json', '{}')",
    # W3: the helper through its module
    "from bughunter.memory import durable\n"
    "def f(t):\n    durable.atomic_write_text(config.target_dir(t) / 'campaign.json', '{}')",
    # W4: a write method bound to a name, called later
    "def f(p):\n    w = p.write_text\n    w('x')",
    "import builtins as b\nfrom builtins import open as o\ndef f(p):\n    o(p, 'w')",
])
def test_the_writer_pin_is_not_vacuous(planted: str) -> None:
    tree_ = ast.parse(planted)
    assert _plants_a_write(tree_)
    benign = ast.parse("from dataclasses import replace\ndef f(s):\n    return replace(s, a=1)\n"
                       "def g(p):\n    return open(p).read() + 'x'.replace('x', 'y')")
    assert not _plants_a_write(benign)


def test_popen_spawner_refuses_anything_but_the_unattended_resume() -> None:
    from bughunter.runner.supervisor import PopenSpawner, check_child_argv

    calls: list[object] = []
    good = [sys.executable, "-m", "bughunter", "--model", "/c.yaml", "campaign", "resume",
            "a.example", "--unattended", "--runner-config", "/r.yaml"]
    check_child_argv(good)
    bad = [
        good[:6] + ["approve"] + good[7:],                # only the verb differs
        good[:5] + ["runner"] + good[6:],                 # only the group differs
        good[:5] + ["campaign", "approve", "a.example", "ck_1", "--all", "--x"],
        good[:7] + ["a.example", "--unattended", "--runner-config", "/r.yaml", "--extend"],
        good[:7] + ["--extend", "--unattended", "--runner-config", "/r.yaml"],
        good[:3] + ["--card", "/c.yaml"] + good[5:],
        good[:7] + ["-a.example"] + good[8:],
        ["/elsewhere/python3"] + good[1:],              # another interpreter
        ["python3"] + good[1:],                         # a PATH lookup
        good[:8] + ["--reroute", "--runner-config", "/r.yaml"],
        good[:1] + ["-c", "import os"] + good[3:],
        good[:-1],
    ]
    for argv in bad:
        with pytest.raises(ValueError, match="refused"):
            PopenSpawner(lambda *a, **k: calls.append(a)).start(argv, {})
    assert calls == []


def test_ast_runner_only_reads_the_caps() -> None:
    calls = set()
    for path in _runner_modules():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)
    assert not calls & {"try_consume", "charge", "record"}
    assert {"headroom", "next_free_ts", "admit"} <= calls


# --- I66: HALT is created by the supervisor only, removed by `runner release` only ------------

_CREATE = {"write_text", "write_bytes", "touch", "mkdir", "atomic_write_text", "open",
           "symlink_to", "write_json"}
_REMOVE = {"unlink", "remove", "rmdir", "rename", "replace", "truncate", "rmtree"}


def test_ast_budget_halt_sites() -> None:
    creates, removes = set(), set()
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(fn, ast.FunctionDef):
                continue
            names = {ast.unparse(n.func).split(".")[-1] for n in ast.walk(fn)
                     if isinstance(n, ast.Call)}
            consts = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant)}
            ids = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
            if "budget_halt_path" not in names and "HALT" not in consts \
                    and "HALT_FILENAME" not in ids:
                continue
            if names & _CREATE:
                creates.add(f"{rel}:{fn.name}")
            if names & _REMOVE:
                removes.add(f"{rel}:{fn.name}")
    assert creates == {"runner/supervisor.py:_write_budget_halt"}, creates
    assert removes == {"cli.py:cmd_runner_release"}, removes


def test_budget_exhausted_writes_halt_before_the_journal_and_the_notification(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"])
    meter = rig.runner_dir() / "meter.json"
    meter.parent.mkdir(parents=True)
    minute = int(T0 // 60)
    meter.write_text(json.dumps({"v": 1, "buckets": {str(minute): [5000, 100, 0]}}))
    seen: list[tuple[bool, bool]] = []

    def check(payload: Any) -> None:
        if payload["event"] == "budget_halted":
            seen.append(((rig.runner_dir() / "HALT").is_file(),
                         "budget_halted" in rig.event_names()))

    rig.notifier.on_send = check
    rig.stop_after(3 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    assert seen == [(True, True)]                     # HALT -> journal -> notification
    assert rig.spawner.launches() == 0
    assert rig.event_names().count("budget_halted") == 1
    halt = json.loads((rig.runner_dir() / "HALT").read_text())
    assert halt == {"kind": "TOKEN_BUDGET", "ts": T0}


def test_unreadable_meter_also_halts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    (rig.runner_dir()).mkdir(parents=True)
    (rig.runner_dir() / "meter.json").write_text("{torn")
    rig.stop_after(POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert (rig.runner_dir() / "HALT").is_file() and rig.spawner.launches() == 0


def test_a_child_exiting_16_writes_halt_then_nothing_runs_until_release(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 16, {}))
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"], error_backoff_s=[1])
    seen: list[bool] = []
    rig.notifier.on_send = lambda p: seen.append((rig.runner_dir() / "HALT").is_file()) \
        if p["event"] == "budget_halted" else None
    rig.stop_after(5 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    assert rig.spawner.launches() == 1 and seen == [True]
    assert (rig.runner_dir() / "HALT").is_file()


# --- I69: concurrency, one runner per state root ----------------------------------------------

def test_never_more_children_than_the_cap_nor_two_per_target(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    durations = [3.0, 25.0, 0.0, 41.0, 7.0, 13.0, 0.5, 60.0, 2.0, 19.0]
    names = ["a.example", "b.example", "c.example"]
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (
        durations[(n * 3 + names.index(t)) % len(durations)], 1, {}))
    for name in names:
        make_campaign(rig.state, name)
    cfg = rig.config(names, max_concurrent_campaigns=2, error_backoff_s=[1],
                     max_consecutive_errors=1000)
    original = rig.spawner.start
    peaks: list[int] = []

    def start(argv: Any, env: Any) -> Any:
        alive = [c for c in rig.spawner.children if c.poll() is None]
        target = argv[argv.index("resume") + 1]
        assert target not in {c.target for c in alive}
        peaks.append(len(alive) + 1)
        return original(argv, env)

    monkeypatch.setattr(rig.spawner, "start", start)
    rig.stop_after(40 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    assert rig.spawner.launches() > 10 and max(peaks) == 2


def test_a_second_runner_exits_13_and_writes_nothing(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch,
                                                     capsys: pytest.CaptureFixture[str]
                                                     ) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"])
    held = RunnerLock.acquire(rig.state.absolute())
    assert held is not None
    try:
        before = tree(rig.state)
        assert run_runner(cfg, rig.deps()) == 13
        assert tree(rig.state) == before
        assert rig.flags == [] and rig.spawner.launches() == 0
    finally:
        held.release()
    assert "another runner holds" in capsys.readouterr().err


def test_release_during_a_run_is_seen_by_the_next_tick(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 2 if n == 0 else 11, {}))
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"])
    released: list[int] = []

    def hook(total: float) -> None:
        if total == 3 * POLL and not released:   # between two ticks, a human releases
            released.append(cli.main(["runner", "release", "--config", str(cfg.source),
                                      "--target", "a.example"]))
        if total >= 6 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    assert run_runner(cfg, rig.deps()) == 0
    assert released == [0]
    assert rig.spawner.launches("a.example") == 2       # suspended (usage), released, relaunched
    names = rig.event_names()
    assert names.index("target_suspended") < names.index("target_released")
    st = rig.runner_json()["targets"]["a.example"]
    assert st["suspended"] is None and st["last_exit"] == 11


# --- I64: graceful stop, drain, runtime limits -----------------------------------------------

def test_sigterm_stops_children_within_the_grace_then_sigkills(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    names = ["a.example", "b.example"]
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (
        None, 0, {signal.SIGTERM: 130} if t == "a.example" else {}))
    for name in names:
        make_campaign(rig.state, name)
    cfg = rig.config(names, max_concurrent_campaigns=2)
    rig.stop_after(2 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    a, b = rig.spawner.children
    assert a.signals == [signal.SIGTERM]                       # stopped politely
    assert b.signals == [signal.SIGTERM, signal.SIGKILL]       # ignored it => SIGKILL
    shutdown_sleep = sum(rig.sleep.calls) - 2 * POLL
    assert shutdown_sleep <= cfg.stop_grace_s
    st = rig.runner_json()["targets"]
    assert st["a.example"]["last_exit"] == 130 and st["a.example"]["consecutive_errors"] == 0
    assert "child_error" not in rig.event_names()[:-2] or rig.event_names().count(
        "child_error") == 1                                      # only b's -9
    assert rig.event_names()[-1] == "runner_stopped"


def test_the_stop_file_is_honoured_then_removed(tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {signal.SIGTERM: 130}))
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"])
    stop = rig.runner_dir() / "STOP"
    order: list[str] = []

    def hook(total: float) -> None:
        if total == POLL:
            assert cli.main(["runner", "stop"]) == 0
            assert stop.is_file()

    rig.sleep.hook = hook
    child_signal = sup._Child.send

    def send(self: Any, sig: int) -> None:
        order.append(f"sig{sig}:stop={stop.exists()}")
        child_signal(self, sig)

    monkeypatch.setattr(sup._Child, "send", send)
    assert run_runner(cfg, rig.deps()) == 0
    assert order == [f"sig{signal.SIGTERM}:stop=True"]         # STOP still there meanwhile
    assert not stop.exists()                                     # consumed AFTER
    assert rig.event_names()[-1] == "runner_stopped"


def test_a_stop_file_that_cannot_be_removed_still_exits_0(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"])
    state_mod.write_stop(rig.state, T0)

    def refuse(root: Path) -> None:
        raise PermissionError("EACCES")

    monkeypatch.setattr(sup, "consume_stop", refuse)
    assert run_runner(cfg, rig.deps()) == 0
    assert rig.spawner.launches() == 0
    last = rig.events()[-1]
    assert last["event"] == "runner_stopped" and "PermissionError" in last["detail"]
    assert "the next start stops again" in capsys.readouterr().err


def test_drain_launches_nothing_more_and_exits_when_children_are_done(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {signal.SIGUSR1: 130}))
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"])

    def hook(total: float) -> None:
        if total == POLL:
            rig.flags[-1].request_drain()

    rig.sleep.hook = hook
    assert run_runner(cfg, rig.deps()) == 0
    (child,) = rig.spawner.children
    assert child.signals == [signal.SIGUSR1]
    assert sum(rig.sleep.calls) == 2 * POLL      # forwarded at once, reaped at the next tick
    assert rig.spawner.launches() == 1
    assert "child_error" not in rig.event_names()


def test_runtime_limit_drains_then_terminates(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (
        None, 0, {signal.SIGTERM: 130} if n == 0
        else {signal.SIGUSR1: 130, signal.SIGTERM: 130}))
    make_campaign(rig.state, "a.example")
    cfg = rig.config(["a.example"], max_child_runtime_s=30, drain_grace_s=20)
    rig.stop_after(15 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    first, second = rig.spawner.children[:2]
    assert first.signals == [signal.SIGUSR1, signal.SIGTERM]     # drain, then terminate
    assert second.signals[0] == signal.SIGUSR1                   # drained: exits 130
    assert "child_error" not in rig.event_names()                # expected 130s
    assert rig.runner_json()["targets"]["a.example"]["consecutive_errors"] == 0


def test_an_unexpected_130_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 130, {}))
    make_campaign(rig.state, "a.example")
    rig.stop_after(2 * POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert "child_error" in rig.event_names()


# --- kill-switch ------------------------------------------------------------------------------

def test_a_global_kill_at_start_exits_14_with_zero_launch(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    assert cli.main(["runner", "kill"]) == 0
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 14
    assert rig.spawner.launches() == 0 and rig.flags == []
    assert rig.event_names() == ["kill_engaged"]
    assert rig.notifier.events() == ["kill_engaged"]


def test_a_global_kill_mid_run_stops_children_and_exits_14(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {}))
    make_campaign(rig.state, "a.example")

    def hook(total: float) -> None:
        if total == POLL:
            assert cli.main(["runner", "kill"]) == 0

    rig.sleep.hook = hook
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 14
    (child,) = rig.spawner.children
    assert child.signals == [signal.SIGTERM, signal.SIGKILL]
    names = rig.event_names()
    assert names[-1] == "runner_stopped" and names.count("kill_engaged") == 1
    assert rig.events()[-1]["exit"] == 14


def test_a_target_kill_drops_only_that_target(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    names = ["a.example", "b.example"]
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (
        5.0, 14 if t == "a.example" else 1, {}))
    for name in names:
        make_campaign(rig.state, name)
    cfg = rig.config(names, max_concurrent_campaigns=2, error_backoff_s=[1],
                     max_consecutive_errors=100)

    def hook(total: float) -> None:
        if total == 1:   # a's kill engaged while its child runs
            assert cli.main(["runner", "kill", "--target", "a.example"]) == 0
        if total >= 8 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    assert run_runner(cfg, rig.deps()) == 0                         # the runner lives on
    assert rig.spawner.launches("a.example") == 1                   # never relaunched
    assert rig.spawner.launches("b.example") >= 3                   # the others go on
    a_child = rig.spawner.children[0]
    assert a_child.target == "a.example" and a_child.signals == []  # no signal to it
    kills = [e for e in rig.events() if e["event"] == "kill_engaged"]
    assert [k.get("target") for k in kills] == ["a.example"]        # once per engagement
    assert not any(e["event"] == "child_error" and e.get("target") == "a.example"
                   for e in rig.events())


# --- I70: idempotence and recovery ------------------------------------------------------------

def test_a_restart_repeats_no_notification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                           ) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example", pending=True)
    cfg = rig.config(["a.example"])
    rig.stop_after(2 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    first = rig.notifier.events().count("checkpoint_pending")
    rig.stop_after(sum(rig.sleep.calls) + 2 * POLL)
    assert run_runner(cfg, rig.deps()) == 0
    assert first == 1 and rig.notifier.events().count("checkpoint_pending") == 1


def test_dedup_filters_notifications_but_keeps_journaling(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    camp = make_campaign(rig.state, "a.example", pending=True)
    ck = camp.store.pending_checkpoint(camp.meta_id())
    assert ck is not None
    save_runner_state(rig.state, RunnerState(notified=[f"ck:{ck.id}"]))   # targets lost
    rig.stop_after(POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.event_names().count("checkpoint_pending") == 1      # journaled again
    assert "checkpoint_pending" not in rig.notifier.events()       # not re-notified


def test_a_killed_child_is_relaunched_at_the_next_tick(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (2.0, -9 if n == 0 else 11, {}))
    make_campaign(rig.state, "a.example")
    rig.stop_after(3 * POLL)
    assert run_runner(rig.config(["a.example"], error_backoff_s=[5]), rig.deps()) == 0
    assert rig.spawner.launches() == 2
    assert rig.event_names().count("child_error") == 1


def test_a_waiting_target_runs_again_only_after_a_human_decision(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 11, {}))
    camp = make_campaign(rig.state, "a.example", pending=True)
    cards = camp.store.cards_path

    def hook(total: float) -> None:
        if total == 4 * POLL:
            camp.approve_pending()                       # the HUMAN decides
        if total >= 9 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.spawner.launches() == 1                   # once after the decision, never again
    assert rig.spawner.children[0].end == T0 + 4 * POLL + 1.0      # launched at the next tick
    assert rig.notifier.events().count("checkpoint_pending") == 1
    assert rig.notifier.events().count("needs_human") == 1
    assert not cards.exists()                            # the runner appended no CardUse


def test_exit_17_waits_for_the_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # T0 = 22:13:20 UTC; the window opens at 23:00 (2800 s later)
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 17 if n == 0 else 11, {}))
    make_campaign(rig.state, "a.example", windows=[{"start": "22:00", "end": "22:20",
                                                    "tz": "UTC"},
                                                   {"start": "23:00", "end": "23:30",
                                                    "tz": "UTC"}])
    cfg = rig.config(["a.example"], poll_interval_s=600)
    rig.stop_after(6 * 600)
    assert run_runner(cfg, rig.deps()) == 0
    starts = [c.end for c in rig.spawner.children]
    assert len(starts) == 2
    assert starts[1] is not None and starts[1] - 1.0 >= T0 + 2800    # relaunched in the window
    assert "window_paused" in rig.event_names() and "window_resumed" in rig.event_names()


def test_an_unreadable_scope_lets_the_child_refuse_then_suspends(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 2, {}))
    make_campaign(rig.state, "a.example")
    (rig.state / "bughunter_a.example" / "scope.json").write_text("{not json")
    rig.stop_after(3 * POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.spawner.launches() == 1
    assert rig.runner_json()["targets"]["a.example"]["suspended"] == "usage"
    assert rig.notifier.events().count("target_suspended") == 1


def test_an_unreadable_reqcap_suspends_cap_state_and_the_loop_lives(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    cap = rig.runner_dir() / "reqcap" / "a.example.json"
    cap.parent.mkdir(parents=True)
    cap.write_text("[]")
    rig.stop_after(5 * POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.spawner.launches() == 0
    assert rig.views.count("a.example") == 5                      # five live ticks
    assert rig.notifier.events().count("target_suspended") == 1
    assert rig.runner_json()["targets"]["a.example"]["suspended"] == "cap_state"


def test_exit_15_waits_for_free_room_then_resumes(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 15 if n == 0 else 11, {}))
    make_campaign(rig.state, "a.example")
    cap = rig.runner_dir() / "reqcap" / "a.example.json"
    cap.parent.mkdir(parents=True)
    cfg = rig.config(["a.example"], target_over={0: {"requests_per_hour": 10}},
                     dispatch_reserve=6, recon_reserve=6)
    events = [T0 - 3600 + 50 + i for i in range(4)]             # 4 used: headroom 6
    cap.write_text(json.dumps({"v": 1, "events": events}))

    def hook(total: float) -> None:
        if total == 1:   # the child consumed 4 more (headroom 2 < 6) before exiting 15
            cap.write_text(json.dumps({"v": 1, "events": events + [T0] * 4}))
        if total >= 8 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    assert run_runner(cfg, rig.deps()) == 0
    assert rig.spawner.launches() == 2
    second = rig.spawner.children[1]
    # 8 places used in the sliding hour, 6 needed => free when the 4th oldest expires
    assert second.end is not None and second.end - 1.0 >= T0 + 53
    names = rig.event_names()
    assert names.index("rate_cap_paused") < names.index("rate_cap_resumed")


def test_a_launch_failure_is_a_child_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    rig.spawner.fail.add("a.example")
    rig.stop_after(POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.event_names().count("child_error") == 1
    assert rig.runner_json()["targets"]["a.example"]["consecutive_errors"] == 1
    assert "cannot launch a child (OSError)" in capsys.readouterr().err


def test_once_runs_one_planning_tick_and_waits_for_its_children(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (25.0, 0, {}))
    make_campaign(rig.state, "a.example")
    assert run_runner(rig.config(["a.example"]), rig.deps(), once=True) == 0
    assert rig.spawner.launches() == 1 and sum(rig.sleep.calls) == 3 * POLL
    assert rig.event_names()[-2:] == ["campaign_done", "runner_stopped"]
    (tmp_path / "x").mkdir()
    rig2 = make_rig(tmp_path / "x", monkeypatch)
    assert run_runner(rig2.config(["a.example"]), rig2.deps(), once=True) == 0   # nothing
    assert rig2.spawner.launches() == 0 and rig2.sleep.calls == []


def test_an_unexpected_error_exits_1_after_terminating_the_children(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (None, 0, {}))
    make_campaign(rig.state, "a.example")
    from bughunter.runner.plan import plan_tick as real

    calls = [0]

    def plan(cfg: Any, snap: Any) -> Any:
        calls[0] += 1
        if calls[0] == 2:
            raise RuntimeError("bug")
        return real(cfg, snap)

    monkeypatch.setattr(sup, "plan_tick", plan)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 1
    (child,) = rig.spawner.children
    assert child.signals == [signal.SIGTERM]                  # best effort before exit 1
    assert "unexpected error (RuntimeError" in capsys.readouterr().err


def test_one_unreadable_target_never_stops_the_others(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 11, {}))
    for name in ("a.example", "b.example", "c.example"):
        make_campaign(rig.state, name)
    base = rig.deps()

    def view(target: str) -> Any:
        if target == "a.example":
            raise RuntimeError("corrupt beyond the parser")
        return base.read_view(target)

    real_window = sup._Supervisor._in_window

    def window(self: Any, target: str) -> bool:
        if target == "c.example":
            raise RuntimeError("zoneinfo exploded")
        return real_window(self, target)

    monkeypatch.setattr(sup._Supervisor, "_in_window", window)
    rig.stop_after(5 * POLL)
    cfg = rig.config(["a.example", "b.example", "c.example"], max_concurrent_campaigns=3)
    assert run_runner(cfg, replace(base, read_view=view)) == 0
    assert rig.spawner.launches() == 1 and rig.spawner.launches("b.example") == 1
    isolated = [(e["target"], e["severity"]) for e in rig.events()
                if e["event"] == "target_suspended"]
    assert isolated == [("a.example", "warn"), ("c.example", "warn")]   # once each
    assert all("unreadable this tick (not suspended;" in e["detail"] for e in rig.events()
               if e["event"] == "target_suspended")
    st = rig.runner_json()["targets"]
    assert st["a.example"]["suspended"] is None and st["c.example"]["suspended"] is None


def test_budget_ok_needs_room_for_one_more_call(tmp_path: Path,
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    meter = rig.runner_dir() / "meter.json"
    meter.parent.mkdir(parents=True)
    minute = int(T0 // 60)
    meter.write_text(json.dumps({"v": 1, "buckets": {str(minute): [100000, 1, 0]}}))
    rig.stop_after(POLL)                       # tokens exactly AT the cap: admit(0) is true
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.spawner.launches() == 0 and (rig.runner_dir() / "HALT").is_file()


def test_an_unwritable_halt_still_stops_every_launch(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch,
                                                     capsys: pytest.CaptureFixture[str]
                                                     ) -> None:
    rig = make_rig(tmp_path, monkeypatch)
    make_campaign(rig.state, "a.example")
    meter = rig.runner_dir() / "meter.json"
    meter.parent.mkdir(parents=True)
    meter.write_text(json.dumps({"v": 1, "buckets": {str(int(T0 // 60)): [5000, 100, 0]}}))

    def refuse(root: Path, now: float) -> None:
        raise PermissionError("EROFS")

    monkeypatch.setattr(sup, "_write_budget_halt", refuse)

    def hook(total: float) -> None:
        if total == POLL:
            meter.unlink()                     # the budget frees up: still nothing launches
        if total >= 6 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    assert rig.spawner.launches() == 0 and not (rig.runner_dir() / "HALT").exists()
    assert rig.notifier.events().count("budget_halted") == 1
    err = capsys.readouterr().err
    assert err.count("cannot write the budget halt") == 1
    assert "launches nothing more until it is restarted" in err
    assert rig.runner_json()["memory_halt"] is True
    monkeypatch.setattr(cli, "_runner_now", rig.clock)
    assert cli.main(["runner", "status", "--config", str(rig.tmp / "etc" / "runner.yaml")]) == 0
    assert "HALTED IN MEMORY" in capsys.readouterr().out


# --- I71 (loop side): a failing notifier blocks nothing -----------------------------------

def test_a_failing_notifier_is_journaled_retried_at_most_3_times_and_blocks_nothing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 2, {}))
    make_campaign(rig.state, "a.example")
    rig.notifier.fail_next = 1000
    rig.stop_after(8 * POLL)
    assert run_runner(rig.config(["a.example"]), rig.deps()) == 0
    st = rig.runner_json()["targets"]["a.example"]
    assert st["suspended"] == "usage"                            # persisted regardless
    failed = [e for e in rig.events() if e["event"] == "notify_failed"]
    assert failed and all(e["detail"] == "ConnectionError" for e in failed)
    # runner_started, target_suspended (+3 retries each), runner_stopped (+0: last tick)
    sent_attempts = len(failed)
    assert sent_attempts == 4 + 4 + 1


# --- I72: the journal ---------------------------------------------------------------------

def test_every_line_follows_the_schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: ((1.0, 2, {}) if t == "b.example"
                                                               else (1.0, 11, {})))
    make_campaign(rig.state, "a.example", pending=False)
    make_campaign(rig.state, "b.example")
    rig.stop_after(4 * POLL)
    assert run_runner(rig.config(["a.example", "b.example"], max_concurrent_campaigns=2),
                      rig.deps()) == 0
    records = rig.events()
    assert len(records) >= 4
    for record in records:
        validate_record(record)
    with pytest.raises(ValueError):
        validate_record({**records[0], "url": "x"})


def test_rotation_keeps_events_keep_files(tmp_path: Path) -> None:
    log = events_mod.EventLog(tmp_path / "events.jsonl", max_bytes=400, keep=3)
    for i in range(60):
        log.append(events_mod.Event("child_error", T0 + i, target="a.example", exit=1))
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["events.jsonl", "events.jsonl.1", "events.jsonl.2", "events.jsonl.3"]
    for path in tmp_path.iterdir():
        assert path.stat().st_size <= 400
        for line in path.read_text().splitlines():
            validate_record(json.loads(line))
    newest = json.loads(log.path.read_text().splitlines()[-1])
    assert newest["ts"] == T0 + 59


def test_a_torn_tail_is_repaired_before_the_next_append(tmp_path: Path) -> None:
    log = events_mod.EventLog(tmp_path / "events.jsonl", max_bytes=10_000, keep=2)
    log.append(events_mod.Event("runner_started", T0))
    with log.path.open("ab") as fh:
        fh.write(b'{"v": 1, "ts": 1')
    assert len(log.read()) == 1                       # the torn line is skipped on read
    log.append(events_mod.Event("runner_stopped", T0 + 1, exit=0))
    assert [r["event"] for r in log.read()] == ["runner_started", "runner_stopped"]


def test_ast_only_events_py_writes_the_journal() -> None:
    writers = set()
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Call):
                name = ast.unparse(node.func)
                if name.endswith("append_jsonl") and rel.startswith("runner/"):
                    writers.add(rel)
                if name == "EventLog":
                    writers.add(f"{rel}:EventLog")
        if rel != "runner/events.py" and any(
                isinstance(n, ast.Constant) and n.value == "events.jsonl"
                for n in ast.walk(ast.parse(text))):
            writers.add(f"{rel}:literal")
    assert writers == {"runner/events.py", "runner/supervisor.py:EventLog",
                       "cli.py:EventLog"}, writers


def test_journal_appends_happen_only_under_the_state_lock(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (1.0, 2, {}))
    make_campaign(rig.state, "a.example", pending=False)
    held = [0]
    real_lock = state_mod.state_lock

    @contextmanager
    def spy_lock(root: Path) -> Iterator[None]:
        with real_lock(root):
            held[0] += 1
            try:
                yield
            finally:
                held[0] -= 1

    real_append = events_mod.EventLog.append
    appended: list[str] = []

    def append(self: Any, event: Any) -> None:
        assert held[0] == 1, f"{event.event} appended outside state.lock"
        appended.append(event.event)
        real_append(self, event)

    monkeypatch.setattr(sup, "state_lock", spy_lock)
    monkeypatch.setattr(cli, "state_lock", spy_lock)
    monkeypatch.setattr(events_mod.EventLog, "append", append)
    rig.notifier.fail_next = 1
    cfg = rig.config(["a.example"])

    def hook(total: float) -> None:
        if total == 2 * POLL:
            assert cli.main(["runner", "release", "--config", str(cfg.source),
                             "--target", "a.example"]) == 0
        if total >= 3 * POLL:
            rig.flags[-1].request_stop()

    rig.sleep.hook = hook
    assert run_runner(cfg, rig.deps()) == 0
    assert {"runner_started", "notify_failed", "target_suspended", "target_released",
            "runner_stopped"} <= set(appended)


# --- I73: the runner writes nothing under state/<t>/ ----------------------------------------

def test_the_runner_writes_only_under_state_runner(tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    rig = make_rig(tmp_path, monkeypatch, script=lambda t, n: (3.0, [1, 11, 15, 17][n % 4], {}))
    make_campaign(rig.state, "a.example", pending=True)
    make_campaign(rig.state, "b.example")
    before = {k: v for k, v in tree(rig.state).items() if not k.startswith(".runner")}
    rig.stop_after(6 * POLL)
    assert run_runner(rig.config(["a.example", "b.example", "c.example"],
                                 error_backoff_s=[1]), rig.deps()) == 0
    after = {k: v for k, v in tree(rig.state).items() if not k.startswith(".runner")}
    assert after == before                              # c.example: no directory created
    assert sorted(p.name for p in rig.runner_dir().iterdir()) == [
        "events.jsonl", "runner.json", "runner.lock", "state.lock"]
