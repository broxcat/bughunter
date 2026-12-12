"""S4-10d — ``runner kill|unkill`` when ``.env`` is unusable (PLAN §S4.19.9, I116-I118).

* I116 — whatever ``.env`` is (not UTF-8, unreadable, a directory, a FIFO, a device, too big, too
  many variables, a NUL, an empty name, valid lines then a bad one), ``kill`` — with or without
  ``--llm``, ``--target`` or the variables — engages its flags, exits 1 with the frozen warning
  LAST on stderr, leaves ``os.environ`` as it was and never waits.
* I117 — ``unkill`` on the same files refuses (2) and touches nothing; a usable ``.env`` changes
  nothing.
* I118 — an output that fails, any ``--reason``, a path that fails never prevent ANOTHER path;
  nothing is printed before the last attempt; a usable or absent ``.env`` changes no byte;
  ``load_dotenv`` (every other command) is the old one.

On stderr only the two ``.env`` texts are literals: the rest is compared to a reference run of the
same test. Hermetic: everything under ``tmp_path``. Whatever could block or eat memory (FIFO,
``/dev/zero``, a huge file) runs in a child process of its own under ``RLIMIT_AS`` and a timeout,
killed by its own handle.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import io
import json
import os
import random
import resource
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from bughunter import cli, config
from bughunter.cli import main

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src" / "bughunter"
WARNING = (
    "warning: .env cannot be used and was ignored: a process whose state root or kill variable "
    "comes from .env may not read the flag(s) above; run this command again from another "
    "directory with the runner's BUGHUNTER_STATE_DIR (absolute) and kill variables set in the "
    "environment, or stop the runner service\n")
REFUSED = (
    "error: .env cannot be used: nothing was lifted; fix .env, or run this command from another "
    "directory with the runner's environment, or remove the flag by hand\n")
EVERY = "  every bughunter process stops"
KILL_ENV, LLM_ENV = "BUGHUNTER_KILL_FILE", "BUGHUNTER_LLM_KILL_FILE"
CHILD_TIMEOUT = 25.0
CHILD_AS = 1 << 30
BOUND = 1024 * 1024
PAIRS = 4096

# --- unusable .env ----------------------------------------------------------------------------

# Valid lines FIRST: a half-applied file would move the state root and add two trap flags.
_PREFIX = (b"BUGHUNTER_STATE_DIR=elsewhere\n" + KILL_ENV.encode() + b"=trap\n"
           + LLM_ENV.encode() + b"=trap-llm\nBUGHUNTER_X=1\n")
_CONTENT = {
    "latin1": b"# caf\xe9\n", "latin1-last": _PREFIX + b"A=\xe9\n",
    "nul-value": b"A=b\0c\n", "nul-value-last": _PREFIX + b"A=b\0c\n",
    "nul-name": _PREFIX + b"A\0B=c\n",
    "empty-name": b"=x\n", "empty-name-last": _PREFIX + b" = x\n",
    "utf16": "A=1\n".encode("utf-16"),
    "surrogate": _PREFIX + b"A=\xed\xa0\x80\n",
    "truncated": _PREFIX + b"A=\xc3",
    "over-bytes": _PREFIX + b"#" + b"x" * BOUND,
    "over-pairs": _PREFIX + b"".join(b"V%d=x\n" % n for n in range(PAIRS)),
    "over-pairs-one-name": _PREFIX + b"V=x\n" * PAIRS,
    "two-million-pairs": _PREFIX + b"A=\n" * (2 << 20),
}
_PATCHED = {"eacces-stat": ("stat", errno.EACCES), "eacces-open": ("open", errno.EACCES),
            "eio-stat": ("stat", errno.EIO), "eio-open": ("open", errno.EIO)}
SAFE = [*_CONTENT, "dir", "link-to-dir", "socket", "dev-null", *_PATCHED]
CHILD_ONLY = ["fifo", "link-to-fifo", "dev-zero", "huge"]
KINDS = [*SAFE, *CHILD_ONLY]


def plant(kind: str, cwd: Path) -> None:
    env = cwd / ".env"
    if kind in _CONTENT:
        env.write_bytes(_CONTENT[kind])
    elif kind in _PATCHED:
        env.write_bytes(_PREFIX)
    elif kind == "dir":
        env.mkdir()
    elif kind == "link-to-dir":
        (cwd / "d").mkdir()
        env.symlink_to(cwd / "d")
    elif kind == "socket":
        here = os.getcwd()
        os.chdir(cwd)                                   # a short AF_UNIX path
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(".env")
        finally:
            os.chdir(here)
    elif kind == "dev-null":
        env.symlink_to("/dev/null")
    elif kind == "fifo":
        os.mkfifo(env)
    elif kind == "link-to-fifo":
        os.mkfifo(cwd / "pipe")
        env.symlink_to("pipe")
    elif kind == "dev-zero":
        env.symlink_to("/dev/zero")
    else:
        assert kind == "huge"
        with env.open("wb") as fh:                      # sparse: NULs far past the bound
            fh.write(_PREFIX)
            fh.truncate(1 << 40)


# --- one command, in this process or in a bounded child ---------------------------------------

def execute(job: dict[str, Any]) -> dict[str, Any]:
    """Run ``job`` = {cwd, argv, env, kind} and report (code, out, err, elapsed, environ)."""
    here, saved = os.getcwd(), dict(os.environ)
    out, err = io.StringIO(), io.StringIO()
    os.chdir(job["cwd"])
    os.environ.update(job["env"])
    before = dict(os.environ)
    started = time.monotonic()
    try:
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            if job["kind"] in _PATCHED:
                name, code = _PATCHED[job["kind"]]
                stack.enter_context(mock.patch.object(os, name, _refusing(name, code)))
            result: Any = main(job["argv"])
    except Exception as exc:
        result = f"raised {type(exc).__name__}"
    elapsed = time.monotonic() - started
    same = dict(os.environ) == before
    os.environ.clear()
    os.environ.update(saved)
    os.chdir(here)
    return {"code": result, "out": out.getvalue(), "err": err.getvalue(), "elapsed": elapsed,
            "environ": same}


def _refusing(name: str, code: int) -> Callable[..., Any]:
    real = getattr(os, name)

    def refuse(path: Any, *args: Any, **kwargs: Any) -> Any:
        if not isinstance(path, int) and os.path.basename(os.fspath(path)) == ".env":
            raise OSError(code, os.strerror(code), os.fspath(path))
        return real(path, *args, **kwargs)

    return refuse


def child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("BUGHUNTER_")}
    env["PYTHONPATH"] = os.pathsep.join([str(SRC.parent), str(TESTS)])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def bounded(argv: list[str], *, cwd: Path, **kwargs: Any) -> tuple[int, str, str]:
    """A child of OUR own, under a timeout: its handle, and nothing else, is killed."""
    proc = subprocess.Popen(argv, cwd=cwd, text=True, stdin=subprocess.DEVNULL,
                            **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
                               "env": child_env(), **kwargs})
    try:
        out, err = proc.communicate(timeout=CHILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        pytest.fail("the child was still waiting after its timeout")
    return proc.returncode, out or "", err or ""


_LIMIT = (f"import resource; resource.setrlimit(resource.RLIMIT_AS, ({CHILD_AS}, {CHILD_AS}))\n"
          "resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n")


# S5: without BUGHUNTER_STATE_DIR the runner root left the CWD (XDG). These tests compare one CWD
# per run (a "bad" and a "ref" directory), so each keeps its OWN global root at the pre-S5 place,
# ./state, unless the variable is set (in this process: the autouse fixture; in a child: this
# prefix). Target folders are the real S10-WS ones (./workspaces/bughunter_<t>/).
_PRE_S5_ROOT = ("import bughunter.config as _c, pathlib as _p\n"
                "_c.runner_state_root = lambda: _c._state_dir_override() or _p.Path('state')\n")


def _per_cwd_runner_root() -> Path:
    return config._state_dir_override() or Path("state")


def python(code: str, *argv: str, cwd: Path, flags: tuple[str, ...] = (), **kwargs: Any
           ) -> tuple[int, str, str]:
    return bounded([sys.executable, "-B", *flags, "-c", _LIMIT + _PRE_S5_ROOT + code, *argv],
                   cwd=cwd, **kwargs)


def execute_all(jobs: list[dict[str, Any]], cwd: Path) -> list[dict[str, Any]]:
    """In this process — or in a bounded child when a job could block or eat memory."""
    if not any(job["kind"] in CHILD_ONLY for job in jobs):
        return [execute(job) for job in jobs]
    code, out, err = python(
        "import json, sys, test_kill_dotenv as t\n"
        "print(json.dumps([t.execute(j) for j in json.loads(sys.argv[1])]))",
        json.dumps(jobs), cwd=cwd)
    assert code == 0, err[-2000:]
    done: list[dict[str, Any]] = json.loads(out)
    return done


def tree(top: Path) -> dict[str, Any]:
    """Names, kinds, contents, link targets (nothing followed, no FIFO opened)."""
    found: dict[str, Any] = {}
    for dirpath, dirs, names in os.walk(top):
        for name in [*dirs, *names]:
            path = Path(dirpath, name)
            st = os.lstat(path)
            content: Any = None
            if stat.S_ISLNK(st.st_mode):
                content = os.readlink(path)
            elif stat.S_ISREG(st.st_mode):
                content = path.read_bytes() if st.st_size < 1 << 20 else st.st_size
            found[path.relative_to(top).as_posix()] = (stat.S_IFMT(st.st_mode), content)
    return found


@pytest.fixture(autouse=True)
def _clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    saved = dict(os.environ)
    for name in [k for k in os.environ if k.startswith("BUGHUNTER_")]:
        del os.environ[name]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "runner_state_root", _per_cwd_runner_root)
    yield
    os.environ.clear()
    os.environ.update(saved)


def own(llm: bool) -> tuple[str, str, list[str]]:
    return ("KILL_LLM", LLM_ENV, ["--llm"]) if llm else ("KILL", KILL_ENV, [])


# mode -> (argv tail, process environment, expected flags)
def scenario(mode: str, llm: bool) -> tuple[list[str], dict[str, str], list[str]]:
    name, var, flags = own(llm)
    if mode == "global" or mode == "engaged":
        return flags, {}, [f"state/.runner/{name}"]
    if mode == "target":
        return ([*flags, "--target", "acme.example"], {},
                [f"workspaces/bughunter_acme.example/{name}"])
    if mode == "target-of-root":
        return ([*flags, "--target", "acme.example"], {"BUGHUNTER_STATE_DIR": "st"},
                [f"st/bughunter_acme.example/{name}"])
    assert mode == "variables"
    return flags, {"BUGHUNTER_STATE_DIR": "st", var: "ops/PANIC"}, [f"st/.runner/{name}",
                                                                    "ops/PANIC"]


MODES = ["global", "target", "target-of-root", "variables", "engaged"]


def directory(tmp_path: Path, name: str, kind: str | None, planted: list[str] | None = None
              ) -> Path:
    cwd = tmp_path / name
    cwd.mkdir()
    if kind is not None:
        plant(kind, cwd)
    for rel in planted or []:
        (cwd / rel).parent.mkdir(parents=True, exist_ok=True)
        (cwd / rel).write_text("posed by hand", encoding="utf-8")
    return cwd


def job(cwd: Path, argv: list[str], env: dict[str, str] | None = None, kind: str = ""
        ) -> dict[str, Any]:
    return {"cwd": str(cwd), "argv": ["runner", *argv], "env": env or {}, "kind": kind}


# --- I116: kill -------------------------------------------------------------------------------

@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("kind", KINDS)
def test_kill_engages_every_flag_whatever_dotenv_is(tmp_path: Path, kind: str, llm: bool) -> None:
    jobs, dirs = [], []
    for mode in MODES:
        tail, env, flags = scenario(mode, llm)
        pre = flags if mode == "engaged" else []
        bad = directory(tmp_path, f"bad-{mode}", kind, pre)
        ref = directory(tmp_path, f"ref-{mode}", None, pre)
        dirs.append((mode, bad, ref, tree(bad), flags))
        argv = ["kill", "--reason", "now", *tail]
        jobs += [job(bad, argv, env, kind), job(ref, argv, env)]
    done = execute_all(jobs, tmp_path)
    for (mode, bad, ref, before, flags), got, want in zip(dirs, done[::2], done[1::2],
                                                         strict=True):
        assert want["code"] == 0 and got["code"] == 1, (mode, got)
        after = tree(bad)
        new = set(after) - set(before)
        assert {p for p in new if after[p][0] != stat.S_IFDIR} == (
            set() if mode == "engaged" else set(flags)), mode
        assert all(os.path.isfile(bad / f) and os.path.isfile(ref / f) for f in flags), mode
        assert all(after[p] == before[p] for p in before), mode      # .env and flags untouched
        if mode != "engaged":
            assert all(json.loads(after[f][1])["reason"] == "now" for f in flags)
        out = want["out"].splitlines(keepends=True)
        assert out[-1].startswith(EVERY) and got["out"] == "".join(out[:-1]), mode
        assert got["err"] == want["err"] + WARNING, mode             # LAST on stderr
        assert got["environ"] and got["elapsed"] < 5.0, (mode, got)


@pytest.mark.parametrize("kind", ["latin1-last", "dir"])
def test_a_failed_path_and_a_bad_dotenv_are_one_exit_1_with_the_warning_last(
    tmp_path: Path, kind: str
) -> None:
    bad, ref = directory(tmp_path, "bad", kind), directory(tmp_path, "ref", None)
    for cwd in (bad, ref):
        (cwd / "state").mkdir()
        (cwd / "state" / ".runner").write_text("a file", encoding="utf-8")
    env = {KILL_ENV: "ops/PANIC"}
    got, want = execute(job(bad, ["kill"], env, kind)), execute(job(ref, ["kill"], env))
    assert got["code"] == want["code"] == 1 and want["err"]
    assert got["err"] == want["err"] + WARNING and got["out"] == want["out"]
    assert (bad / "ops" / "PANIC").is_file()


# --- I117: unkill -----------------------------------------------------------------------------

@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("kind", KINDS)
def test_unkill_refuses_and_touches_nothing(tmp_path: Path, kind: str, llm: bool) -> None:
    jobs, dirs = [], []
    for mode in MODES:
        tail, env, flags = scenario(mode, llm)
        traps = ["elsewhere/.runner/KILL", "elsewhere/.runner/KILL_LLM", "trap", "trap-llm",
                 "elsewhere/acme.example/KILL", "elsewhere/acme.example/KILL_LLM"]
        bad = directory(tmp_path, f"bad-{mode}", kind, [*flags, *traps])
        dirs.append((mode, bad, tree(bad)))
        jobs.append(job(bad, ["unkill", *tail], env, kind))
    for (mode, bad, before), got in zip(dirs, execute_all(jobs, tmp_path), strict=True):
        assert (got["code"], got["out"], got["err"]) == (2, "", REFUSED), mode
        assert tree(bad) == before, mode
        assert got["environ"] and got["elapsed"] < 5.0, (mode, got)


@pytest.mark.parametrize("llm", [False, True])
def test_unkill_refuses_before_the_alias_check(tmp_path: Path, llm: bool,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    name, var, flags = own(llm)
    bad = directory(tmp_path, "bad", "latin1-last", [f"state/.runner/{name}"])
    seen: list[str] = []
    monkeypatch.setattr(cli, "flag_alias", lambda *a, **k: bool(seen.append("alias")))
    other = "KILL" if llm else "KILL_LLM"
    got = execute(job(bad, ["unkill", *flags], {var: f"state/.runner/{other}"}, "latin1-last"))
    assert (got["code"], got["out"], got["err"], seen) == (2, "", REFUSED, [])


@pytest.mark.parametrize("llm", [False, True])
def test_the_same_unkill_lifts_once_dotenv_is_usable(tmp_path: Path, llm: bool) -> None:
    _, _, flags = own(llm)
    cwd = directory(tmp_path, "d", "latin1")
    (cwd / ".env").write_bytes(_PREFIX + b"A=\xe9\n")
    assert execute(job(cwd, ["kill", *flags]))["code"] == 1      # the process' own paths
    assert execute(job(cwd, ["unkill", *flags]))["code"] == 2
    (cwd / ".env").unlink()
    assert execute(job(cwd, ["unkill", *flags]))["code"] == 0
    assert not [p for p, (fmt, _) in tree(cwd).items() if fmt != stat.S_IFDIR]


# --- a usable or absent .env: byte for byte ---------------------------------------------------

HEALTHY = {
    "absent": None, "empty": b"", "comment": b"# nothing\n\n", "bom": b"\xef\xbb\xbfA=1\n",
    "crlf": b"A=1\r\nB=2\r\n", "no-equal": b"just text\n", "duplicate": b"A=1\nA=2\n",
    "dangling": "nowhere", "loop": ".env", "link": "real",
}


def healthy(cwd: Path, what: str) -> None:
    value = HEALTHY[what]
    if isinstance(value, bytes):
        (cwd / ".env").write_bytes(value)
    elif value is not None:
        (cwd / "real").write_bytes(b"A=1\n")
        (cwd / ".env").symlink_to(value)


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("what", list(HEALTHY))
def test_a_usable_or_absent_dotenv_changes_no_byte(tmp_path: Path, what: str, llm: bool) -> None:
    for mode in MODES:
        tail, env, flags = scenario(mode, llm)
        ref = directory(tmp_path, f"ref-{mode}", None)
        cwd = directory(tmp_path, f"cwd-{mode}", None)
        healthy(cwd, what)
        for verb, code in (("kill", 0), ("kill", 0), ("unkill", 0), ("unkill", 0)):
            got, want = execute(job(cwd, [verb, *tail], env)), execute(job(ref, [verb, *tail], env))
            keys = ("code", "out", "err")
            assert [got[k] for k in keys] == [want[k] for k in keys], (mode, verb)
            assert got["code"] == code and ".env" not in got["err"]
            assert all((cwd / f).is_file() is (verb == "kill") for f in flags), (mode, verb)


@pytest.mark.parametrize("llm", [False, True])
def test_the_healthy_streams_are_the_known_ones(tmp_path: Path, llm: bool) -> None:
    """stdout, in order (S4.19.2: unchanged by S4-10b too); stderr empty without a target."""
    name, var, flags = own(llm)
    noun = "LLM stop" if llm else "kill-switch"
    cwd = directory(tmp_path, "d", None)
    paths = (f"state/.runner/{name}", "ops/PANIC")
    got = execute(job(cwd, ["kill", *flags], {var: "ops/PANIC"}))
    lines = got["out"].splitlines()
    assert lines[:2] == [f"{noun} engaged: {p}" for p in paths] and got["err"] == ""
    assert len(lines) == 3 and lines[2].startswith(EVERY)
    assert lines[2].endswith("`bughunter runner unkill" + (" --llm`" if llm else "`"))
    assert lines[2].count("(exit 19)" if llm else "(exit 14)") == 1
    (cwd / "ops" / "PANIC").unlink()
    got = execute(job(cwd, ["kill", *flags], {var: "ops/PANIC"}))
    assert got["out"].splitlines()[:2] == [f"{noun} already engaged: {paths[0]}",
                                           f"{noun} engaged: {paths[1]}"]
    got = execute(job(cwd, ["unkill", *flags], {var: "ops/PANIC"}))
    assert got["out"].splitlines() == [f"{noun} lifted: {p}" for p in paths]


@pytest.mark.parametrize("llm", [False, True])
def test_a_usable_dotenv_is_loaded_and_the_process_wins(tmp_path: Path, llm: bool) -> None:
    name, _, flags = own(llm)
    cwd, ref = directory(tmp_path, "a", None), directory(tmp_path, "b", None)
    (cwd / ".env").write_bytes(_PREFIX)
    env = {"BUGHUNTER_STATE_DIR": "elsewhere", KILL_ENV: "trap", LLM_ENV: "trap-llm"}
    for verb in ("kill", "unkill"):
        got, want = execute(job(cwd, [verb, *flags])), execute(job(ref, [verb, *flags], env))
        assert [got[k] for k in ("code", "out", "err")] == [want[k] for k in ("code", "out", "err")]
        assert got["code"] == 0 and not got["environ"]            # it WAS loaded
        assert (cwd / "elsewhere" / ".runner" / name).exists() is (verb == "kill")
        assert (cwd / ("trap-llm" if llm else "trap")).exists() is (verb == "kill")
    won = {"BUGHUNTER_STATE_DIR": "mine", KILL_ENV: "k", LLM_ENV: "l"}
    cwd = directory(tmp_path, "c", None)
    (cwd / ".env").write_bytes(_PREFIX)
    assert execute(job(cwd, ["kill", *flags], won))["code"] == 0
    assert (cwd / "mine" / ".runner" / name).is_file() and not (cwd / "elsewhere").exists()
    assert (cwd / ("l" if llm else "k")).is_file() and not (cwd / "trap").exists()


def test_the_other_commands_still_fail_on_a_bad_dotenv(tmp_path: Path) -> None:
    """``load_dotenv`` raises as before, before anything else (whatever ``main`` makes of it)."""
    for kind, want in (("latin1", UnicodeDecodeError), ("dir", IsADirectoryError),
                       ("nul-value", ValueError), ("empty-name", OSError)):
        cwd = directory(tmp_path, kind, kind)
        for load in (config.load_dotenv, old_load_dotenv):
            with pytest.raises(want):
                load(cwd / ".env")
        for argv in (["status"], ["stop"], ["review"], ["run", "--once"]):
            got = execute(job(cwd, argv, kind=kind))
            assert got["code"] in (1, f"raised {want.__name__}") and got["out"] == "", (kind, argv)
            assert REFUSED not in got["err"] and WARNING not in got["err"]
            assert set(tree(cwd)) == {".env"}


# --- try_load_dotenv --------------------------------------------------------------------------

def old_load_dotenv(path: str | Path = ".env") -> None:
    """``load_dotenv`` as it was before S4-10d (the oracle, copied)."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def effect(load: Callable[[Path], Any], path: Path) -> tuple[Any, dict[str, str]]:
    before = dict(os.environ)
    try:
        result: Any = load(path)
    except Exception as exc:
        result = type(exc).__name__, str(exc)
    after = dict(os.environ)
    os.environ.clear()
    os.environ.update(before)
    return result, after


def test_load_dotenv_is_the_old_one_and_try_load_agrees(tmp_path: Path) -> None:
    rng = random.Random(20261203)
    atoms = [b"A", b"B", b"SET", b"=", b"=", b"=", b"\n", b"\n", b"\r\n", b"\r", b" ", b"\t", b"#",
             b"\xef\xbb\xbf", b"\xc3\xa9", b"\xe2\x80\xa8", b"\x0b", b"\x0c", b"\x1c", b"\xc2\x85",
             b"x y", b"'q'", b"\xe9", b"\0", b"\xed\xa0\x80"]
    path = tmp_path / "f.env"
    os.environ["SET"] = "process"
    before = dict(os.environ)
    kinds = {True: 0, False: 0}
    for n in range(4000):
        hostile = len(atoms) if n % 4 == 0 else len(atoms) - 3
        path.write_bytes(b"".join(rng.choice(atoms[:hostile])
                                  for _ in range(rng.randrange(30))))
        old, after = effect(old_load_dotenv, path)
        assert effect(config.load_dotenv, path) == (old, after)
        got, tried = effect(config.try_load_dotenv, path)
        assert os.environ["SET"] == "process"
        # every pair is validated, also one the process' environment would have shadowed
        if got is True:
            assert old is None and tried == after
        else:
            assert got is False and tried == before
            assert old is not None or b"\0" in path.read_bytes()
        kinds[got] += 1
    assert min(kinds.values()) > 200


@pytest.mark.parametrize("kind", [k for k in SAFE if k not in _PATCHED])
def test_try_load_is_false_and_leaves_the_environment(tmp_path: Path, kind: str) -> None:
    cwd = directory(tmp_path, "d", kind)
    before = dict(os.environ)
    assert effect(config.try_load_dotenv, cwd / ".env") == (False, before)


@pytest.mark.parametrize("code", [errno.EACCES, errno.EPERM, errno.EIO, errno.ENAMETOOLONG,
                                  errno.ESTALE, errno.ENOMEM])
@pytest.mark.parametrize("name", ["stat", "open", "fstat", "read"])
def test_any_other_error_is_false(tmp_path: Path, name: str, code: int,
                                  monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_bytes(_PREFIX)
    before = dict(os.environ)

    def fail(*_a: Any, **_k: Any) -> Any:
        raise OSError(code, "x")

    with monkeypatch.context() as m:
        m.setattr(os, name, fail)
        got = config.try_load_dotenv()
    assert got is False and dict(os.environ) == before


@pytest.mark.parametrize("what", ["absent", "dangling", "loop", "parent-is-a-file"])
def test_absent_is_true_and_loads_nothing(tmp_path: Path, what: str,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / ".env"
    if what == "parent-is-a-file":
        (tmp_path / "f").write_text("x", encoding="utf-8")
        path = tmp_path / "f" / ".env"
    else:
        healthy(tmp_path, what)
    opened: list[Any] = []
    monkeypatch.setattr(os, "open", lambda *a, **k: opened.append(a))
    before = dict(os.environ)
    assert effect(config.try_load_dotenv, path) == (True, before) and opened == []
    assert effect(old_load_dotenv, path) == (None, before)


def test_nothing_is_set_before_every_pair_is_valid(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []
    with monkeypatch.context() as m:
        m.setattr(os, "putenv", lambda *a: calls.append(a))
        for kind in ("latin1-last", "nul-value-last", "nul-name", "empty-name-last"):
            (tmp_path / ".env").write_bytes(_CONTENT[kind])
            assert config.try_load_dotenv() is False and calls == [], kind


def test_a_failed_set_takes_the_added_keys_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                                ) -> None:
    real = os.putenv
    done: list[bytes] = []

    def putenv(key: bytes, value: bytes) -> None:
        if len(done) == 2:
            raise OSError(errno.ENOMEM, "no memory")
        done.append(key)
        real(key, value)

    os.environ["BUGHUNTER_STATE_DIR"] = "mine"             # already there: never taken back
    (tmp_path / ".env").write_bytes(_PREFIX + b"BUGHUNTER_Y=2\n")
    before = dict(os.environ)
    with monkeypatch.context() as m:
        m.setattr(os, "putenv", putenv)
        assert config.try_load_dotenv() is False
    assert len(done) == 2 and dict(os.environ) == before


def test_a_pair_the_filesystem_encoding_refuses_is_false(tmp_path: Path) -> None:
    cwd = directory(tmp_path, "d", None)
    (cwd / ".env").write_text("BUGHUNTER_STATE_DIR=elsewhere\nA=\u0436\n", encoding="utf-8")
    code, out, err = python(
        "import os, sys\n"
        "from bughunter import config\n"
        "try:\n    os.fsencode('\\u0436')\n    print('SKIP', end='')\n"
        "except UnicodeEncodeError:\n"
        "    calls = []\n    real = os.putenv\n"
        "    os.putenv = lambda *a: calls.append(a) or real(*a)\n"
        "    before = dict(os.environ)\n"
        "    print(config.try_load_dotenv(), calls, dict(os.environ) == before, end='')\n",
        cwd=cwd, env={**child_env(), "LC_ALL": "C", "PYTHONUTF8": "0",
                      "PYTHONCOERCECLOCALE": "0"})
    assert (code, err) == (0, "") and out == "False [] True", (code, out, err)


class OpenSpy:
    """What ``os.open`` was asked for, and that what it opened was closed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.flags: list[int] = []
        self.fds: list[int] = []
        real = os.open

        def spy(path: Any, flags: int, *a: Any, **k: Any) -> int:
            fd = real(path, flags, *a, **k)
            if os.path.basename(os.fspath(path)) == ".env":
                self.flags.append(flags)
                self.fds.append(fd)
            return fd

        monkeypatch.setattr(os, "open", spy)

    def all_closed(self) -> bool:
        for fd in self.fds:
            with pytest.raises(OSError):
                os.fstat(fd)
        return True


def test_the_open_is_read_only_non_blocking_and_closed(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".env").write_bytes(b"A_1=1\n")
    spy = OpenSpy(monkeypatch)
    assert config.try_load_dotenv() is True and os.environ["A_1"] == "1"
    assert spy.flags == [os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC] and spy.all_closed()
    (tmp_path / ".env").write_bytes(b"\xe9")
    assert config.try_load_dotenv() is False and spy.all_closed()


@pytest.mark.parametrize("kind", ["dir", "dev-null", "socket", "huge"])
def test_what_is_not_a_bounded_regular_file_is_never_opened(
    tmp_path: Path, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant(kind, tmp_path)

    def refuse(path: Any, *a: Any, **k: Any) -> int:
        opened.append(path)
        raise OSError(errno.EIO, "opened")               # 1 TiB is never read here

    opened: list[Any] = []
    monkeypatch.setattr(os, "open", refuse)
    assert config.try_load_dotenv() is False and opened == []


_SWAP = """
import os, sys
from bughunter import config
real = os.stat
regular = real('regular')
os.stat = lambda p, *a, **k: regular if os.fspath(p) == '.env' else real(p, *a, **k)
before = dict(os.environ)
print(config.try_load_dotenv(), dict(os.environ) == before, end='')
"""


@pytest.mark.parametrize("kind", ["fifo", "dev-zero", "dev-null", "huge", "dir"])
def test_a_file_swapped_after_the_stat_never_blocks_nor_loads(tmp_path: Path, kind: str) -> None:
    """``.env`` becomes something else between ``os.stat`` and ``os.open``."""
    cwd = directory(tmp_path, "d", kind)
    (cwd / "regular").write_bytes(b"A=1\n")
    assert python(_SWAP, cwd=cwd) == (0, "False True", "")


def test_the_bounds_are_the_frozen_ones() -> None:
    assert (config.DOTENV_MAX_BYTES, config.DOTENV_MAX_PAIRS) == (BOUND, PAIRS)


def test_the_byte_bound_is_inclusive(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    tail = b"\nA_BOUND=1"                              # the LAST byte of the file matters
    for size, want in ((BOUND - 1, True), (BOUND, True), (BOUND + 1, False)):
        path.write_bytes(b"#" + b"x" * (size - len(tail) - 1) + tail)
        before = dict(os.environ)
        old, after = effect(old_load_dotenv, path)              # load_dotenv: no bound
        assert old is None and effect(config.load_dotenv, path) == (None, after)
        assert effect(config.try_load_dotenv, path) == (want, after if want else before), size
        assert after["A_BOUND"] == "1"


def _pairs(total: int, what: str) -> bytes:
    """``total`` PARSED pairs: comments, blank and ``=``-less lines never count."""
    noise = b"# a=comment\n\n   \nno equal sign\n"
    if what == "distinct":
        return noise * 50 + b"".join(b"V_%d=%d\n" % (n, n) for n in range(total)) + noise
    if what == "one-name":
        return noise * 50 + b"V_ONE=x\n" * total + noise
    assert what == "set-by-the-process"                         # nothing of it would be set
    return noise * 50 + b"V_SET=x\n" * total + noise


@pytest.mark.parametrize("what", ["distinct", "one-name", "set-by-the-process"])
def test_the_pair_bound_is_inclusive_and_counts_every_parsed_pair(tmp_path: Path, what: str
                                                                 ) -> None:
    os.environ["V_SET"] = "process"
    path = tmp_path / ".env"
    for total, want in ((PAIRS - 1, True), (PAIRS, True), (PAIRS + 1, False)):
        path.write_bytes(_pairs(total, what))
        before = dict(os.environ)
        old, after = effect(old_load_dotenv, path)
        assert old is None and effect(config.load_dotenv, path) == (None, after)
        assert effect(config.try_load_dotenv, path) == (want, after if want else before), total
        assert (after == before) is (what == "set-by-the-process")


def test_the_pairs_are_counted_before_any_is_validated_or_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_bytes(_pairs(PAIRS + 1, "distinct"))
    calls: list[Any] = []
    real = os.fsencode

    def fsencode(name: Any) -> bytes:
        calls.append(name)
        return real(name)

    with monkeypatch.context() as m:
        m.setattr(os, "putenv", lambda *a: calls.append(a))
        m.setattr(os, "fsencode", fsencode)
        assert config.try_load_dotenv(".env") is False
    assert calls == []


def worst_accepted() -> bytes:
    """Both bounds at once: 4096 distinct variables in exactly 1 MiB."""
    size = BOUND // PAIRS
    lines = [b"%s%04d=" % (b"V" * 100, n) for n in range(PAIRS)]
    data = b"".join(line + b"x" * (size - len(line) - 1) + b"\n" for line in lines)
    assert len(data) == BOUND
    return data


@pytest.mark.parametrize("llm", [False, True])
def test_the_worst_accepted_dotenv_is_quick_and_changes_no_byte(tmp_path: Path, llm: bool) -> None:
    _, _, flags = own(llm)
    cwd, ref = directory(tmp_path, "a", None), directory(tmp_path, "b", None)
    (cwd / ".env").write_bytes(worst_accepted())
    for verb in ("kill", "unkill"):
        got, want = execute(job(cwd, [verb, *flags])), execute(job(ref, [verb, *flags]))
        assert [got[k] for k in ("code", "out", "err")] == [want[k] for k in ("code", "out", "err")]
        assert got["code"] == 0 and not got["environ"] and got["elapsed"] < 2.0, got["elapsed"]
    old, after = effect(old_load_dotenv, cwd / ".env")
    assert effect(config.try_load_dotenv, cwd / ".env") == (True, after) and old is None


@pytest.mark.parametrize("data", [
    b"".join(b"V%d=x\n" % n for n in range(120_000)), b"A=\n" * (BOUND // 3), b"\n" * BOUND,
    b"=" * BOUND, b"#" * BOUND, b" " * BOUND, b"A=" + b"x" * (BOUND - 2), b"=\n" * (BOUND // 2)],
    ids=["many", "short", "blank", "equals", "comment", "spaces", "one", "empty-names"])
def test_no_dotenv_stalls_a_kill(tmp_path: Path, data: bytes) -> None:
    cwd = directory(tmp_path, "d", None)
    (cwd / ".env").write_bytes(data)
    got = execute(job(cwd, ["kill"]))
    assert got["elapsed"] < 2.0 and (cwd / "state" / ".runner" / "KILL").is_file()


def test_a_file_that_grows_past_the_bound_is_false(tmp_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """The read itself is bounded, whatever both stats said (a fake size of 1 byte)."""
    (tmp_path / ".env").write_bytes(b"A_BOUND=1\n")
    small = os.stat(tmp_path / ".env")
    with (tmp_path / ".env").open("ab") as fh:
        fh.write(b"#" + b"x" * BOUND)
    read, real = [0], os.read

    def counting(fd: int, n: int) -> bytes:
        data = real(fd, n)
        read[0] += len(data)
        return data

    before = dict(os.environ)
    with monkeypatch.context() as m:
        m.setattr(os, "stat", lambda *a, **k: small)
        m.setattr(os, "fstat", lambda *a, **k: small)
        m.setattr(os, "read", counting)
        got = config.try_load_dotenv(".env")
    assert got is False and dict(os.environ) == before
    assert BOUND < read[0] <= BOUND + 1


def test_a_short_read_is_not_the_end_of_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch
                                                 ) -> None:
    (tmp_path / ".env").write_bytes(b"A_1=1\nA_2=2\n")
    real = os.read
    with monkeypatch.context() as m:
        m.setattr(os, "read", lambda fd, n: real(fd, min(n, 3)))
        assert config.try_load_dotenv() is True
    assert (os.environ["A_1"], os.environ["A_2"]) == ("1", "2")


def test_only_kill_and_unkill_call_it() -> None:
    callers: dict[str, set[str]] = {"load_dotenv": set(), "try_load_dotenv": set()}
    for path in sorted(SRC.rglob("*.py")):
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    if isinstance(node, ast.Call):
                        name = ast.unparse(node.func).split(".")[-1]
                        if name in callers:
                            callers[name].add(fn.name)
    both = {"cmd_runner_kill", "cmd_runner_unkill"}
    assert callers["try_load_dotenv"] == both and not callers["load_dotenv"] & both
    assert len(callers["load_dotenv"]) >= 15                  # every other command, unchanged


# --- I118: nothing prevents another path ------------------------------------------------------

class Broken(io.TextIOBase):
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def write(self, _text: str) -> int:
        raise self.exc

    def flush(self) -> None:
        raise self.exc


FAILURES: dict[str, Exception] = {
    "full": OSError(errno.ENOSPC, "No space left on device"), "pipe": BrokenPipeError(),
    "encode": UnicodeEncodeError("ascii", "\xe9", 0, 1, "ordinal not in range"),
    "closed": ValueError("I/O operation on closed file"), "other": RuntimeError("x")}


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("which", ["stdout", "stderr", "both"])
@pytest.mark.parametrize("failure", list(FAILURES))
def test_a_failing_output_prevents_no_path(
    tmp_path: Path, failure: str, which: str, llm: bool, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str]
) -> None:
    name, var, flags = own(llm)
    for n, (mode, bad) in enumerate([("variables", False), ("variables", True),
                                     ("target", False), ("target", True)]):
        tail, env, expected = scenario(mode, llm)
        cwd = directory(tmp_path, f"d{n}", "latin1" if bad else None)
        monkeypatch.chdir(cwd)
        for k, v in env.items():
            os.environ[k] = v
        with monkeypatch.context() as m:
            for stream in ("stdout", "stderr"):
                if which in (stream, "both"):
                    m.setattr(sys, stream, Broken(FAILURES[failure]))
            code = main(["runner", "kill", *tail])
        captured = capsys.readouterr()
        assert all((cwd / f).is_file() for f in expected), (mode, bad)
        if bad and which == "stdout":
            assert captured.err.endswith(WARNING)            # the other stream still speaks
        if which == "stderr":
            assert captured.out.startswith(("LLM stop" if llm else "kill-switch") + " engaged: ")
        displayed = which == "stderr" and mode == "variables" and not bad   # nothing on stderr
        assert code == (0 if displayed else 1), (mode, bad)
        for k in env:
            del os.environ[k]


def test_a_message_that_cannot_be_encoded_does_not_hide_the_next_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n, env in enumerate([{"BUGHUNTER_STATE_DIR": "\xe9", KILL_ENV: "PANIC"},
                             {"BUGHUNTER_STATE_DIR": "st", KILL_ENV: "\u0436"}]):
        cwd = directory(tmp_path, f"d{n}", None)
        code, out, _ = python("import sys; from bughunter.cli import main; sys.exit(main())",
                              "runner", "kill", cwd=cwd,
                              env={**child_env(), **env, "PYTHONIOENCODING": "ascii"})
        flags = [cwd / env["BUGHUNTER_STATE_DIR"] / ".runner" / "KILL", cwd / env[KILL_ENV]]
        assert all(f.is_file() for f in flags) and code == 1
        assert out.count("engaged: ") == 1 and out.isascii()


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize(("streams", "mode"), [
    (("stdout",), "variables"), (("stderr",), "target"), (("stdout", "stderr"), "variables")])
def test_a_full_device_prevents_no_path(tmp_path: Path, streams: tuple[str, ...], mode: str,
                                        llm: bool) -> None:
    """The real thing: ``/dev/full``, unbuffered."""
    tail, env, flags = scenario(mode, llm)
    for kind in (None, "latin1"):
        cwd = directory(tmp_path, f"d-{kind}", kind)
        with open("/dev/full", "w", encoding="utf-8") as full:
            kwargs = {s: full for s in streams}
            code, out, err = python(
                "import sys; from bughunter.cli import main; sys.exit(main())",
                "runner", "kill", *tail, cwd=cwd, flags=("-u",), env={**child_env(), **env},
                **kwargs)
        assert all((cwd / f).is_file() for f in flags), kind
        assert code != 0 and "Traceback" not in err
        if kind and "stderr" not in streams:
            assert err.startswith(WARNING)


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("bad", [False, True])
def test_not_a_byte_before_the_last_attempt(tmp_path: Path, llm: bool, bad: bool,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    name, var, flags = own(llm)
    real_lstat = os.lstat
    for first in ("ok", "engaged", "alias", "alias-raises", "mkdir-fails", "write-fails",
                  "lstat-raises", "tmp-dir"):
        cwd = directory(tmp_path, f"d-{first}", "latin1" if bad else None)
        monkeypatch.chdir(cwd)
        os.environ[var] = "ops/PANIC"
        events: list[str] = []

        class Log(io.StringIO):
            def write(self, text: str, _events: list[str] = events) -> int:
                _events.append("display")
                return super().write(text)

        def engage(path: Path, text: str, _events: list[str] = events, _first: str = first
                   ) -> None:
            _events.append("attempt")
            if _first == "write-fails" and len(_events) == 1:
                raise OSError(errno.ENOSPC, "full")
            path.write_text(text, encoding="utf-8")

        def alias(*_a: Any, _events: list[str] = events, _first: str = first, **_k: Any) -> bool:
            _events.append("attempt")
            if _first == "alias-raises":
                raise OSError(errno.EIO, "x")
            return _first == "alias"

        def lstat(path: Any, *a: Any, _first: str = first, **k: Any) -> Any:
            if _first == "lstat-raises" and os.fspath(path) == f"state/.runner/{name}":
                raise ValueError("embedded null byte")
            return real_lstat(path, *a, **k)

        if first == "engaged":
            (cwd / "state" / ".runner").mkdir(parents=True)
            (cwd / "state" / ".runner" / name).write_text("x", encoding="utf-8")
        elif first == "mkdir-fails":
            (cwd / "state").write_text("a file", encoding="utf-8")
        elif first == "tmp-dir":
            (cwd / "state" / ".runner" / f".{name}.tmp").mkdir(parents=True)
        with monkeypatch.context() as m:
            m.setattr(os, "lstat", lstat)
            m.setattr(cli, "atomic_write_text", engage)
            m.setattr(cli, "flag_alias", alias)
            m.setattr(sys, "stdout", Log())
            m.setattr(sys, "stderr", Log())
            main(["runner", "kill", *flags])
        assert "display" in events and events == sorted(events), (first, events)
        assert events.count("attempt") >= 1
        assert (cwd / "ops" / "PANIC").is_file() is ("alias" not in first), first


@pytest.mark.parametrize("reason", [
    "", "x" * 120_000, "[" * 60_000, "[" * 50_000 + "]" * 50_000, '{"a":' * 5000, "1" * 5000,
    "\udcff\udcfe", "\ud800", "\0", "\n\r\x1b[2J", '"\\ud800"', "NaN", "Bearer " + "a" * 5000,
    '{"password": "hunter2"}'])
def test_any_reason_engages(tmp_path: Path, reason: str) -> None:
    for n, llm in enumerate((False, True)):
        name, _, flags = own(llm)
        cwd = directory(tmp_path, f"d{n}", None)
        got = execute(job(cwd, ["kill", *flags, f"--reason={reason}"]))
        assert got["code"] == 0 and got["err"] == ""
        body = json.loads((cwd / "state" / ".runner" / name).read_text(encoding="utf-8"))
        assert len(body["reason"]) <= cli.KILL_REASON_MAX_CHARS


@pytest.mark.parametrize("exc", [RecursionError(), ValueError("x"), MemoryError(), TypeError()])
def test_a_redaction_that_fails_is_an_empty_reason(tmp_path: Path, exc: Exception,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_text: str) -> str:
        raise exc

    cwd = directory(tmp_path, "d", None)
    monkeypatch.setattr(cli, "redact_observation_text", fail)
    got = execute(job(cwd, ["kill", "--reason", "secret"]))
    assert got["code"] == 0 and got["err"] == ""
    flag = (cwd / "state" / ".runner" / "KILL").read_text(encoding="utf-8")
    assert json.loads(flag)["reason"] == "" and "secret" not in flag


ERRORS = [OSError(errno.EIO, "x"), PermissionError(errno.EACCES, "x"), ValueError("embedded null"),
          UnicodeEncodeError("ascii", "\xe9", 0, 1, "x")]


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize(("step", "exc"), [
    (step, exc) for step in ("lstat", "mkdir", "write", "tmp") for exc in ERRORS
    # an OSError of lstat (below) or of the tmp's stat: the write decides
    if step in ("mkdir", "write") or not isinstance(exc, OSError)],
    ids=lambda v: v if isinstance(v, str) else type(v).__name__)
def test_a_failed_path_is_isolated(tmp_path: Path, step: str, exc: Exception, llm: bool,
                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """The DEFAULT path fails at ``step``: the variable's one is engaged all the same."""
    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", None)
    real_lstat, real_stat, real_mkdir = os.lstat, os.stat, Path.mkdir
    real_write = cli.atomic_write_text

    def hit(path: Any, tail: str) -> None:
        if os.fspath(path).endswith(tail):
            raise exc

    def lstat(path: Any, *a: Any, **k: Any) -> Any:
        hit(path, f".runner/{name}")
        return real_lstat(path, *a, **k)

    def stat_(path: Any, *a: Any, **k: Any) -> Any:
        if not isinstance(path, int):
            hit(path, f".runner/.{name}.tmp")
        return real_stat(path, *a, **k)

    def mkdir(self: Path, *a: Any, **k: Any) -> None:
        hit(self, "/.runner")
        real_mkdir(self, *a, **k)

    def write(path: Path, text: str) -> None:
        hit(path, f".runner/{name}")
        real_write(path, text)

    with monkeypatch.context() as m:
        if step == "lstat":
            m.setattr(os, "lstat", lstat)
        elif step == "tmp":
            m.setattr(os, "stat", stat_)
        elif step == "mkdir":
            m.setattr(Path, "mkdir", mkdir)
        else:
            m.setattr(cli, "atomic_write_text", write)
        got = execute(job(cwd, ["kill", *flags], {var: "ops/PANIC"}))
    assert got["code"] == 1 and (cwd / "ops" / "PANIC").is_file()
    assert got["out"].splitlines() == [
        ("LLM stop" if llm else "kill-switch") + " engaged: ops/PANIC"]
    assert len(got["err"].splitlines()) == 1 and not (cwd / "state/.runner" / name).exists()


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("exc", ERRORS, ids=lambda e: type(e).__name__)
def test_an_alias_check_that_fails_skips_its_path_only(tmp_path: Path, exc: Exception, llm: bool,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: Any, **_k: Any) -> bool:
        raise exc

    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", None)
    monkeypatch.setattr(cli, "flag_alias", fail)
    got = execute(job(cwd, ["kill", *flags], {var: "ops/PANIC"}))
    assert got["code"] == 1 and len(got["err"].splitlines()) == 1 and EVERY not in got["out"]
    assert (cwd / "state" / ".runner" / name).is_file() and not (cwd / "ops").exists()


@pytest.mark.parametrize("llm", [False, True])
def test_an_aliased_path_is_skipped_exit_1(tmp_path: Path, llm: bool) -> None:
    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", None)
    other = f"state/.runner/{'KILL' if llm else 'KILL_LLM'}"
    got = execute(job(cwd, ["kill", *flags], {var: other}))
    assert got["code"] == 1 and len(got["err"].splitlines()) == 1 and EVERY not in got["out"]
    assert (cwd / "state" / ".runner" / name).is_file() and not (cwd / other).exists()


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", ["global", "variable", "target"])
@pytest.mark.parametrize("code", [errno.EACCES, errno.EPERM, errno.EIO, errno.ENAMETOOLONG,
                                  errno.ELOOP, errno.ESTALE])
def test_an_unreadable_flag_is_not_an_engaged_one(
    tmp_path: Path, code: int, where: str, llm: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """hyp. 328: only a SUCCESSFUL ``lstat`` is "already engaged"; else the write is tried."""
    name, var, flags = own(llm)
    default, extra = f"state/.runner/{name}", "ops/PANIC"
    target = f"workspaces/bughunter_acme.example/{name}"
    unreadable = {"global": default, "variable": extra, "target": target}[where]
    paths = [target] if where == "target" else [default, extra]
    tail = ["--target", "acme.example"] if where == "target" else []
    real_lstat, real_write = os.lstat, cli.atomic_write_text

    def lstat(path: Any, *a: Any, **k: Any) -> Any:
        if os.fspath(path) == unreadable:
            raise OSError(code, os.strerror(code), os.fspath(path))
        return real_lstat(path, *a, **k)

    for n, writable in enumerate((True, False)):
        tried: list[str] = []

        def write(path: Path, text: str, _tried: list[str] = tried, _ok: bool = writable) -> None:
            _tried.append(str(path))
            if str(path) == unreadable and not _ok:
                raise PermissionError(errno.EACCES, "denied")
            real_write(path, text)

        cwd = directory(tmp_path, f"d{n}", None)
        (cwd / "workspaces/bughunter_acme.example").mkdir(parents=True)
        (cwd / "workspaces/bughunter_acme.example" / "scope.json").write_text(
            "{}", encoding="utf-8")
        with monkeypatch.context() as m:
            m.setattr(os, "lstat", lstat)
            m.setattr(cli, "atomic_write_text", write)
            got = execute(job(cwd, ["kill", *flags, *tail], {var: extra}))
        assert tried == paths and "already" not in got["out"]
        assert all((cwd / p).is_file() for p in paths if writable or p != unreadable)
        assert (EVERY in got["out"]) is writable
        assert got["code"] == (0 if writable else 1)
        assert len(got["err"].splitlines()) == (0 if writable else 1)


@pytest.mark.skipif(os.geteuid() != 0, reason="two users need root")
@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("where", ["global", "target"])
@pytest.mark.parametrize("engaged", [False, True])
def test_another_users_private_flag_directory_is_never_engaged(
    tmp_path: Path, engaged: bool, where: str, llm: bool
) -> None:
    """The real thing: an unprivileged user (dropped to in a child, after the imports), the flag
    directory 0700 of another one. The owner's checker sees the truth, so must the exit code."""
    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", None)
    private = cwd / ("state/.runner" if where == "global" else "workspaces/bughunter_acme.example")
    private.mkdir(parents=True)
    if engaged:
        (private / name).write_text("posed by its owner", encoding="utf-8")
    (cwd / "ops").mkdir()
    os.chown(cwd / "ops", 65534, 65534)
    for path, mode in ((cwd, 0o755), (private.parent, 0o755), (private, 0o700)):
        path.chmod(mode)
    tail = ["--target", "acme.example"] if where == "target" else []
    before = tree(private)
    code, out, err = python(                       # relative paths: the parents stay private
        "import os, sys\nfrom bughunter.cli import main\n"
        "os.setgroups([]); os.setgid(65534); os.setuid(65534)\nassert os.geteuid() == 65534\n"
        "sys.exit(main())",
        "runner", "kill", *flags, *tail, cwd=cwd, env={**child_env(), var: "ops/PANIC"})
    assert code == 1 and "Traceback" not in err, err
    assert "already" not in out and EVERY not in out
    assert tree(private) == before
    if where == "global":
        assert (cwd / "ops" / "PANIC").is_file()                 # the other path: engaged
    os.chdir(cwd)
    halts = config.default_halts("acme.example")
    switch = halts.llm if llm else halts.kill
    assert switch is not None and (switch.engaged() is not None) is engaged   # the owner's view


# --- .KILL.tmp --------------------------------------------------------------------------------

def plant_tmp(kind: str, tmp: Path) -> None:
    tmp.parent.mkdir(parents=True, exist_ok=True)
    if kind == "dir":
        tmp.mkdir()
    elif kind == "fifo":
        os.mkfifo(tmp)
    elif kind == "link-to-fifo":
        os.mkfifo(tmp.parent / "pipe")
        tmp.symlink_to("pipe")
    elif kind == "link-to-null":
        tmp.symlink_to("/dev/null")
    elif kind == "link-to-full":
        tmp.symlink_to("/dev/full")
    elif kind == "link-to-dir":
        (tmp.parent / "d").mkdir()
        tmp.symlink_to("d")
    elif kind == "link-to-regular":
        (tmp.parent / "real").write_text("x", encoding="utf-8")
        tmp.symlink_to("real")
    elif kind == "dangling":
        tmp.symlink_to("nowhere")
    else:
        assert kind == "regular"
        tmp.write_text("left by a crash", encoding="utf-8")


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("which", ["default", "variable", "target"])
@pytest.mark.parametrize("kind", ["dir", "fifo", "link-to-fifo", "link-to-null", "link-to-full",
                                  "link-to-dir"])
def test_a_tmp_that_is_not_regular_fails_its_path_only(tmp_path: Path, kind: str, which: str,
                                                       llm: bool) -> None:
    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", None)
    tmp = {"default": cwd / f"state/.runner/.{name}.tmp", "variable": cwd / "ops/.PANIC.tmp",
           "target": cwd / f"workspaces/bughunter_acme.example/.{name}.tmp"}[which]
    plant_tmp(kind, tmp)
    (cwd / "workspaces/bughunter_acme.example").mkdir(parents=True, exist_ok=True)
    (cwd / "workspaces/bughunter_acme.example" / "scope.json").write_text("{}", encoding="utf-8")
    before = tree(cwd)
    tail = ["--target", "acme.example"] if which == "target" else []
    run = job(cwd, ["kill", *flags, *tail], {var: "ops/PANIC"}, kind)
    (got,) = execute_all([{**run, "kind": kind if "fifo" in kind else ""}], tmp_path)
    assert got["code"] == 1 and len(got["err"].splitlines()) == 1
    after = tree(cwd)
    assert all(after[p] == before[p] for p in before)            # nothing removed or changed
    new = {p for p in set(after) - set(before) if after[p][0] != stat.S_IFDIR}
    assert new == {"default": {"ops/PANIC"}, "variable": {f"state/.runner/{name}"},
                   "target": set()}[which]
    assert EVERY not in got["out"]


@pytest.mark.parametrize("kind", ["regular", "link-to-regular", "dangling"])
def test_a_regular_tmp_is_handled_as_before(tmp_path: Path, kind: str) -> None:
    cwd, ref = directory(tmp_path, "d", None), directory(tmp_path, "ref", None)
    plant_tmp(kind, cwd / "state" / ".runner" / ".KILL.tmp")
    got, want = execute(job(cwd, ["kill"])), execute(job(ref, ["kill"]))
    assert [got[k] for k in ("code", "out", "err")] == [want[k] for k in ("code", "out", "err")]
    flag = cwd / "state" / ".runner" / "KILL"
    assert got["code"] == 0 and json.loads(flag.read_text(encoding="utf-8"))["reason"] == ""
    assert not os.path.lexists(flag.with_name(".KILL.tmp"))
    assert flag.is_symlink() is (kind != "regular")


# --- the target's scope.json ------------------------------------------------------------------

@pytest.mark.parametrize("llm", [False, True])
def test_an_oversized_target_is_a_failed_path(tmp_path: Path, llm: bool) -> None:
    """``Path.exists`` raises (ENAMETOOLONG): "no scope"; no flag can exist there: exit 1."""
    _, _, flags = own(llm)
    for kind in (None, "latin1"):
        cwd, ref = directory(tmp_path, f"d-{kind}", kind), directory(tmp_path, f"r-{kind}", None)
        long = "a" * 5000
        got = execute(job(cwd, ["kill", *flags, "--target", long]))
        scope = execute(job(ref, ["kill", *flags, "--target", "b" * 10]))["err"]
        assert got["code"] == 1 and got["out"] == ""
        expected = scope.replace("b" * 10, long)
        assert got["err"].startswith(expected)
        rest = got["err"][len(expected):].removesuffix(WARNING if kind else "")
        assert len(rest.splitlines()) == 1 and not (kind is None and WARNING in rest)
        assert got["err"].endswith(WARNING) is (kind is not None)


@pytest.mark.parametrize("exc", ERRORS, ids=lambda e: type(e).__name__)
def test_a_scope_check_that_fails_is_no_scope_and_engages(
    tmp_path: Path, exc: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    cwd, ref = directory(tmp_path, "d", None), directory(tmp_path, "ref", None)
    want = execute(job(ref, ["kill", "--target", "acme.example"]))
    real = Path.exists

    def exists(self: Path, *a: Any, **k: Any) -> bool:
        if self.name == "scope.json":
            raise exc
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "exists", exists)
    got = execute(job(cwd, ["kill", "--target", "acme.example"]))
    assert [got[k] for k in ("code", "out", "err")] == [want[k] for k in ("code", "out", "err")]
    assert got["code"] == 0 and got["err"]                        # the warning is there
    assert (cwd / "workspaces/bughunter_acme.example" / "KILL").is_file()


def test_the_scope_warning_is_the_first_message_of_stderr(tmp_path: Path) -> None:
    cwd, ref = directory(tmp_path, "d", "latin1"), directory(tmp_path, "ref", None)
    for top in (cwd, ref):
        (top / "workspaces").mkdir()
        (top / "workspaces" / "bughunter_acme.example").write_text("a file", encoding="utf-8")
    argv = ["kill", "--target", "acme.example"]
    alone = directory(tmp_path, "alone", None)
    warning = execute(job(alone, argv))["err"]                   # the scope warning, only
    got, want = execute(job(cwd, argv)), execute(job(ref, argv))
    assert len(warning.splitlines()) == 1 and want["err"].startswith(warning)
    assert got["err"] == want["err"] + WARNING and len(want["err"].splitlines()) == 2
    assert got["code"] == want["code"] == 1


def test_the_bounds_of_this_file_are_enforced(tmp_path: Path) -> None:
    """The children really run under RLIMIT_AS."""
    code, out, _ = python("print(resource.getrlimit(resource.RLIMIT_AS)[0], end='')",
                          cwd=tmp_path)
    assert (code, out) == (0, str(CHILD_AS)) and resource.RLIM_INFINITY != CHILD_AS


# --- any Exception of one path, never a BaseException -----------------------------------------

def deep_links(cwd: Path, count: int = 1500) -> None:
    """``l0`` -> ``l1`` -> … -> ``real``: the kernel says ELOOP, ``realpath`` recurses."""
    (cwd / "real").mkdir()
    for n in range(count):
        (cwd / f"l{n}").symlink_to(f"l{n + 1}" if n + 1 < count else "real")


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("kind", [None, "latin1"])
@pytest.mark.parametrize("case", ["deep-root", "deep-links"])
def test_a_recursion_error_of_one_path_neither_prevents_nor_hides_the_other(
    tmp_path: Path, case: str, kind: str | None, llm: bool
) -> None:
    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", kind)
    if case == "deep-root":                                   # mkdir(parents=True) recurses
        env, good = {"BUGHUNTER_STATE_DIR": "/".join("a" * 1300), var: "PANIC"}, "PANIC"
    else:                                                     # flag_alias -> realpath recurses
        deep_links(cwd)
        env, good = {var: "l0/PANIC"}, f"state/.runner/{name}"
    before = set(tree(cwd))
    code, out, err = python("import sys; from bughunter.cli import main; sys.exit(main())",
                            "runner", "kill", *flags, cwd=cwd, env={**child_env(), **env})
    noun = "LLM stop" if llm else "kill-switch"
    assert (code, out) == (1, f"{noun} engaged: {good}\n"), err[-500:]
    assert "Traceback" not in err and len(err.removesuffix(WARNING).splitlines()) == 1
    assert err.endswith(WARNING) is (kind is not None)
    after = tree(cwd)
    assert {p for p in set(after) - before if after[p][0] != stat.S_IFDIR} == {good}
    assert json.loads(after[good][1])["reason"] == ""


@pytest.mark.parametrize("llm", [False, True])
def test_a_deep_root_is_a_failed_target(tmp_path: Path, llm: bool) -> None:
    _, _, flags = own(llm)
    cwd = directory(tmp_path, "d", None)
    got = execute(job(cwd, ["kill", *flags, "--target", "acme.example"],
                      {"BUGHUNTER_STATE_DIR": "/".join("a" * 1300)}))
    assert got["code"] == 1 and got["out"] == "" and len(got["err"].splitlines()) == 2
    assert tree(cwd) == {}


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("case", ["deep-root", "deep-links"])
def test_the_same_unkill_never_half_lifts(tmp_path: Path, case: str, llm: bool) -> None:
    """Every path is checked (``realpath``) before any is lifted; what follows never recurses."""
    name, var, flags = own(llm)
    cwd = directory(tmp_path, "d", None, [f"state/.runner/{name}", "PANIC"])
    if case == "deep-root":
        env = {"BUGHUNTER_STATE_DIR": "/".join("a" * 1300), var: "PANIC"}
    else:
        deep_links(cwd)
        env = {var: "l0/PANIC"}
    before = tree(cwd)
    got = execute(job(cwd, ["unkill", *flags], env))
    if case == "deep-links":                                  # refused whole, whatever the form
        assert got["code"] in (1, 2, "raised RecursionError") and tree(cwd) == before
    else:                                                     # no flag there: the other one, lifted
        assert got["code"] == 0 and set(before) - set(tree(cwd)) == {"PANIC"}


STEPS = ["lstat", "tmp", "mkdir", "write", "post-lstat", "alias", "scope"]


def sabotage(m: pytest.MonkeyPatch, step: str, exc: BaseException, bad: str) -> list[str]:
    """``step`` of the path ``bad`` raises ``exc``; the steps hit are listed."""
    hits: list[str] = []
    real_lstat, real_stat, real_mkdir = os.lstat, os.stat, Path.mkdir
    real_exists, real_write, tmp = Path.exists, cli.atomic_write_text, Path(bad)
    tmp = tmp.with_name(f".{tmp.name}.tmp")
    written: list[str] = []

    def fail() -> None:
        hits.append(step)
        raise exc

    def lstat(path: Any, *a: Any, **k: Any) -> Any:
        if os.fspath(path) == bad and (step == "lstat" or written):
            fail()
        return real_lstat(path, *a, **k)

    def stat_(path: Any, *a: Any, **k: Any) -> Any:
        if not isinstance(path, int) and os.fspath(path) == str(tmp):
            fail()
        return real_stat(path, *a, **k)

    def mkdir(self: Path, *a: Any, **k: Any) -> None:
        if self == Path(bad).parent:
            fail()
        real_mkdir(self, *a, **k)

    def write(path: Path, text: str) -> None:
        if str(path) == bad and step == "write":
            fail()
        if str(path) == bad and step == "post-lstat":
            written.append(bad)
            raise OSError(errno.EIO, "x")
        real_write(path, text)

    def exists(self: Path, *a: Any, **k: Any) -> bool:
        if self.name == "scope.json":
            fail()
        return real_exists(self, *a, **k)

    if step in ("lstat", "post-lstat"):
        m.setattr(os, "lstat", lstat)
    if step in ("write", "post-lstat"):
        m.setattr(cli, "atomic_write_text", write)
    if step == "tmp":
        m.setattr(os, "stat", stat_)
    if step == "mkdir":
        m.setattr(Path, "mkdir", mkdir)
    if step == "scope":
        m.setattr(Path, "exists", exists)
    if step == "alias":
        m.setattr(cli, "flag_alias", lambda *a, **k: fail())
    return hits


@pytest.mark.parametrize("llm", [False, True])
@pytest.mark.parametrize("exc", [RecursionError("deep"), RuntimeError("x"), TypeError("x"),
                                 MemoryError(), KeyError("x"), ValueError("x")],
                         ids=lambda e: type(e).__name__)
@pytest.mark.parametrize("step", STEPS)
def test_any_exception_of_a_path_is_a_failure_of_that_path_only(
    tmp_path: Path, step: str, exc: Exception, llm: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    name, var, flags = own(llm)
    noun = "LLM stop" if llm else "kill-switch"
    default, target = f"state/.runner/{name}", f"workspaces/bughunter_acme.example/{name}"
    cwd, ref = directory(tmp_path, "d", None), directory(tmp_path, "ref", None)
    if step == "scope":                                       # "no scope", and engaged
        argv = ["kill", *flags, "--target", "acme.example"]
        with monkeypatch.context() as m:
            hits = sabotage(m, step, exc, target)
            got = execute(job(cwd, argv))
        want = execute(job(ref, argv))
        assert [got[k] for k in ("code", "out", "err")] == [want[k] for k in ("code", "out", "err")]
        assert hits == ["scope"] and got["code"] == 0 and (cwd / target).is_file()
        return
    good = default if step == "alias" else "ops/PANIC"
    with monkeypatch.context() as m:
        hits = sabotage(m, step, exc, default)
        got = execute(job(cwd, ["kill", *flags], {var: "ops/PANIC"}))
    assert hits == [step] and (got["code"], got["out"]) == (1, f"{noun} engaged: {good}\n")
    assert len(got["err"].splitlines()) == 1
    assert {p for p, (fmt, _) in tree(cwd).items() if fmt != stat.S_IFDIR} == {good}


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(7)],
                         ids=lambda e: type(e).__name__)
@pytest.mark.parametrize("step", [*STEPS, "reason", "display", "dotenv"])
def test_an_interrupt_always_passes_through(tmp_path: Path, step: str, exc: BaseException,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """``Exception`` only, never ``BaseException``: Ctrl-C stops the command wherever it lands."""
    cwd = directory(tmp_path, "d", None)
    monkeypatch.chdir(cwd)
    os.environ[KILL_ENV] = "ops/PANIC"
    target = ["--target", "acme.example"] if step == "scope" else []

    def fail(*_a: Any, **_k: Any) -> Any:
        raise exc

    with monkeypatch.context() as m:
        if step == "reason":
            m.setattr(cli, "redact_observation_text", fail)
        elif step == "dotenv":
            (cwd / ".env").write_bytes(b"A=1\n")
            m.setattr(os, "read", fail)                        # nothing else reads a descriptor
        elif step == "display":
            m.setattr("builtins.print", fail)
        else:
            sabotage(m, step, exc, "state/.runner/KILL")
        with pytest.raises(type(exc)):
            main(["runner", "kill", *target])


@pytest.mark.parametrize("exc", [MemoryError(), RecursionError("x"), RuntimeError("x"),
                                 TypeError("x")], ids=lambda e: type(e).__name__)
@pytest.mark.parametrize("name", ["read", "putenv"])
def test_try_load_never_raises_an_exception(tmp_path: Path, name: str, exc: Exception,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_a: Any, **_k: Any) -> Any:
        raise exc

    (tmp_path / ".env").write_bytes(_PREFIX)
    before = dict(os.environ)
    with monkeypatch.context() as m:
        m.setattr(os, name, fail)
        got = config.try_load_dotenv(".env")
    assert got is False and dict(os.environ) == before
