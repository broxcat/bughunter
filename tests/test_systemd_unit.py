"""S4-4 — the shipped systemd unit and its runbook (PLAN « Incrément S4 » §S4.4.11, I74).

STATIC only: the unit file and the docs are read and parsed from the repository. Nothing is
installed, enabled or started, no process is spawned and ``systemctl`` is never run (the last
test proves that no code under ``src/`` or ``tests/`` could run it).

* The unit parses (a small, deterministic systemd-syntax reader: sections, ``Key=Value``,
  ``#``/``;`` comments, ``\\`` continuations, repeated keys, an empty list assignment resets).
* Hardening: dedicated non-root ``User=``, ``NoNewPrivileges``, ``ProtectSystem=strict``,
  ``ProtectHome``, ``PrivateTmp`` … ; the state dir is the only writable tree and the code /
  secrets are not in it.
* Stop / restart: ``KillSignal=SIGTERM``, ``KillMode=control-group``, ``Restart=on-failure``,
  ``RestartSec``, ``RestartPreventExitStatus`` ⊇ {2, 14} (1 still restarts),
  ``TimeoutStopSec`` > ``stop_grace_s`` of ``configs/runner.example.yaml``.
* ``ExecStart`` runs ``bughunter runner run --config <abs>`` directly: no shell wrapper, no
  privileged prefix, no other ``Exec*``, no inline secret (secrets come from
  ``EnvironmentFile=``).
* Docs: the runbook, the README section and the SHAKEDOWN annex mention the key commands and
  the unit's real paths; every ``runner``/``campaign`` verb they name exists in the CLI.
* The runbook's ``runner.env`` template is read identically by systemd and ``sh``: one
  ``KEY='value'`` per line, single quotes, no trailing comment (a comment after a closing quote
  stays in the value for systemd — e.g. a different ``BUGHUNTER_KILL_FILE``: a kill bypass).
"""

from __future__ import annotations

import argparse
import ast
import math
import re
import shlex
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

import pytest
import yaml

from bughunter import cli

_REPO = Path(__file__).resolve().parents[1]
UNIT_PATH = _REPO / "packaging" / "systemd" / "bughunter-runner.service"
RUNBOOK_PATH = _REPO / "packaging" / "systemd" / "README.md"
README_PATH = _REPO / "README.md"
SHAKEDOWN_PATH = _REPO / "SHAKEDOWN.md"
EXAMPLE_CONFIG = _REPO / "configs" / "runner.example.yaml"

Unit = dict[str, dict[str, list[str]]]


# --- a deterministic reader of the systemd unit syntax -----------------------------------------


def parse_unit(text: str) -> Unit:
    """``{section: {key: [every assignment, in order]}}``. Strict: a line that is neither a
    comment, a section header nor ``Key=Value`` (or a key before any section) is an error."""
    unit: Unit = {}
    section: str | None = None
    logical: list[str] = []
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not logical and (not stripped or stripped[0] in "#;"):
            continue
        if stripped.endswith("\\"):
            logical.append(stripped[:-1])
            continue
        logical.append(stripped)
        lines.append(" ".join(part.strip() for part in logical).strip())
        logical = []
    if logical:
        raise ValueError("dangling line continuation at end of file")
    for line in lines:
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            unit.setdefault(section, {})
            continue
        if section is None or "=" not in line:
            raise ValueError(f"not a unit line: {line!r}")
        key, value = line.split("=", 1)
        unit[section].setdefault(key.strip(), []).append(value.strip())
    return unit


def last(unit: Unit, section: str, key: str) -> str | None:
    """The effective value of a single-valued directive (systemd: the last one wins)."""
    values = unit.get(section, {}).get(key)
    return values[-1] if values else None


def list_value(unit: Unit, section: str, key: str) -> list[str]:
    """The effective tokens of a list directive: assignments accumulate, an EMPTY assignment
    resets the list (systemd semantics)."""
    tokens: list[str] = []
    for value in unit.get(section, {}).get(key, []):
        if value == "":
            tokens = []
        else:
            tokens.extend(value.split())
    return tokens


def boolean(value: str | None) -> bool:
    """systemd boolean: 1/yes/y/true/t/on are true; anything else (or absent) is false here."""
    return value is not None and value.lower() in {"1", "yes", "y", "true", "t", "on"}


_SPAN_UNITS = {
    "us": 1e-6, "usec": 1e-6, "ms": 1e-3, "msec": 1e-3,
    "s": 1.0, "sec": 1.0, "second": 1.0, "seconds": 1.0,
    "m": 60.0, "min": 60.0, "minute": 60.0, "minutes": 60.0,
    "h": 3600.0, "hr": 3600.0, "hour": 3600.0, "hours": 3600.0,
}


def timespan(value: str) -> float:
    """systemd time span in seconds (``300``, ``5min``, ``4m 30s``; ``infinity`` => inf)."""
    text = value.strip().lower()
    if text == "infinity":
        return math.inf
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return float(text)
    parts = re.findall(r"(\d+(?:\.\d+)?)\s*([a-z]+)", text)
    if not parts or re.sub(r"(\d+(?:\.\d+)?)\s*([a-z]+)", "", text).strip():
        raise ValueError(f"not a time span: {value!r}")
    unknown = [u for _, u in parts if u not in _SPAN_UNITS]
    if unknown:
        raise ValueError(f"unknown time unit(s) {unknown} in {value!r}")
    return sum(float(n) * _SPAN_UNITS[u] for n, u in parts)


def exit_statuses(unit: Unit, key: str) -> set[int]:
    """The numeric exit statuses of ``key`` (signal names are ignored)."""
    return {int(t) for t in list_value(unit, "Service", key) if t.isdigit()}


def _strip_optional(path: str) -> str:
    """``-/path`` (missing-OK prefix of path directives) => ``/path``."""
    return path[1:] if path.startswith("-") else path


def _within(child: str, parent: str) -> bool:
    c, p = PurePosixPath(child), PurePosixPath(parent)
    return c == p or p in c.parents


@pytest.fixture(scope="module")
def unit() -> Unit:
    return parse_unit(UNIT_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def service(unit: Unit) -> dict[str, list[str]]:
    return unit["Service"]


# --- the reader itself ---------------------------------------------------------------------------


def test_reader_handles_continuations_comments_and_list_resets() -> None:
    parsed = parse_unit("# c\n; c\n[Service]\nA=1 \\\n  2\nL=2\nL=\nL=14\n[Install]\nW=x\n")
    assert parsed["Service"]["A"] == ["1 2"]
    assert list_value(parsed, "Service", "L") == ["14"]
    assert last(parsed, "Install", "W") == "x"
    assert timespan("5min") == 300 and timespan("4m 30s") == 270 and timespan("300") == 300
    for bad in ("Key=before any section\n", "[Service]\nno equals sign\n", "[S]\nA=1 \\\n"):
        with pytest.raises(ValueError):
            parse_unit(bad)
    with pytest.raises(ValueError):
        timespan("5 fortnights")


# --- the unit ------------------------------------------------------------------------------------


def test_unit_has_the_three_sections_and_is_a_simple_boot_service(unit: Unit) -> None:
    assert set(unit) == {"Unit", "Service", "Install"}
    assert last(unit, "Service", "Type") == "simple"
    assert "multi-user.target" in list_value(unit, "Install", "WantedBy")
    assert "network-online.target" in list_value(unit, "Unit", "After")
    assert "network-online.target" in list_value(unit, "Unit", "Wants")


def test_runs_as_a_dedicated_unprivileged_user(unit: Unit) -> None:
    user, group = last(unit, "Service", "User"), last(unit, "Service", "Group")
    assert user and user not in {"root", "0"}
    assert group and group not in {"root", "0"}
    assert last(unit, "Service", "CapabilityBoundingSet") == ""    # no capability at all
    assert "AmbientCapabilities" not in unit["Service"]


@pytest.mark.parametrize("key", [
    "NoNewPrivileges", "ProtectHome", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables",
    "ProtectKernelModules", "ProtectControlGroups", "RestrictNamespaces", "RestrictSUIDSGID",
    "LockPersonality",
])
def test_boolean_hardening_directive_is_on(unit: Unit, key: str) -> None:
    assert boolean(last(unit, "Service", key)), f"{key}= must be yes"


def test_filesystem_and_process_hardening(unit: Unit) -> None:
    assert last(unit, "Service", "ProtectSystem") == "strict"
    assert last(unit, "Service", "UMask") == "0077"
    assert last(unit, "Service", "SystemCallArchitectures") == "native"
    families = set(list_value(unit, "Service", "RestrictAddressFamilies"))
    assert families and families <= {"AF_INET", "AF_INET6", "AF_UNIX"}


def test_state_dir_is_the_only_writable_tree(unit: Unit) -> None:
    writable = [_strip_optional(p) for p in list_value(unit, "Service", "ReadWritePaths")]
    assert writable and all(PurePosixPath(p).is_absolute() and p != "/" for p in writable)
    env = dict(v.split("=", 1) for v in list_value(unit, "Service", "Environment"))
    state_dir = env["BUGHUNTER_STATE_DIR"]
    assert PurePosixPath(state_dir).is_absolute()
    assert any(_within(state_dir, p) for p in writable), "state dir must be writable"
    # the code and the secrets/config are NOT writable by the service
    workdir = last(unit, "Service", "WorkingDirectory")
    assert workdir is not None
    program = shlex.split(last(unit, "Service", "ExecStart") or "")[0]
    env_file = _strip_optional(last(unit, "Service", "EnvironmentFile") or "")
    for path in (workdir, program, env_file):
        assert not any(_within(path, p) for p in writable), f"{path} must stay read-only"


def test_stop_and_restart_rules(unit: Unit) -> None:
    assert last(unit, "Service", "KillSignal") == "SIGTERM"
    assert last(unit, "Service", "KillMode") == "control-group"   # children stop with the unit
    assert last(unit, "Service", "Restart") == "on-failure"
    restart_sec = last(unit, "Service", "RestartSec")
    assert restart_sec is not None and timespan(restart_sec) > 0
    prevent = exit_statuses(unit, "RestartPreventExitStatus")
    assert {2, 14} <= prevent          # invalid config / kill-switch: a human acts first
    assert 1 not in prevent            # an unexpected error is restarted


def test_timeout_stop_exceeds_the_example_stop_grace(unit: Unit) -> None:
    example = yaml.safe_load(EXAMPLE_CONFIG.read_text(encoding="utf-8"))
    grace = example["stop_grace_s"]
    assert isinstance(grace, int | float) and not isinstance(grace, bool) and grace > 0
    timeout = last(unit, "Service", "TimeoutStopSec")
    assert timeout is not None
    assert grace < timespan(timeout) < math.inf


def test_execstart_runs_the_runner_directly(unit: Unit) -> None:
    service = unit["Service"]
    assert service.get("ExecStart") and len(service["ExecStart"]) == 1
    assert {k for k in service if k.startswith("Exec")} == {"ExecStart"}
    line = service["ExecStart"][0]
    assert line[0] not in "@-:+!", "no special executable prefix (no privileged run)"
    assert not re.search(r"[$`;|&<>]", line), "no shell syntax / variable expansion"
    argv = shlex.split(line)
    program = PurePosixPath(argv[0])
    assert program.is_absolute()
    assert program.name not in {"sh", "bash", "dash", "zsh", "env", "sudo", "su", "nohup"}
    if program.name == "bughunter":
        rest = argv[1:]
    else:   # the venv interpreter is acceptable too: python -m bughunter …
        assert program.name.startswith("python") and argv[1:3] == ["-m", "bughunter"]
        rest = argv[3:]
    assert rest[:3] == ["runner", "run", "--config"] and len(rest) == 4
    assert PurePosixPath(rest[3]).is_absolute() and rest[3].endswith((".yaml", ".yml"))
    assert "--once" not in argv     # the service is the long-running supervisor
    workdir = last(unit, "Service", "WorkingDirectory")
    assert workdir is not None and _within(str(program), workdir)   # the install's own venv


_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSW|PASS|AUTH|COOKIE|CREDENTIAL|BEARER",
                          re.IGNORECASE)


def test_no_secret_inline_secrets_come_from_the_environment_file(unit: Unit) -> None:
    env_file = last(unit, "Service", "EnvironmentFile")
    assert env_file is not None and PurePosixPath(_strip_optional(env_file)).is_absolute()
    assert not _within(_strip_optional(env_file), str(_REPO))
    workdir = last(unit, "Service", "WorkingDirectory")
    assert workdir is not None and not _within(_strip_optional(env_file), workdir)
    for assignment in list_value(unit, "Service", "Environment"):
        name = assignment.split("=", 1)[0]
        assert not _SECRET_NAME.search(name), f"secret-looking Environment= {name}"
    assert "EnvironmentFile" not in unit.get("Unit", {})
    text = UNIT_PATH.read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for needle in ("API_KEY", "api_key", "Bearer", "PASSWORD", "TOKEN="):
        assert needle not in body, f"{needle} must never appear in the unit"


# --- nothing runs systemctl ----------------------------------------------------------------------

_SPAWN_ATTRS = {
    "run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput",
    "system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp",
    "execlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp",
    "spawnlpe", "posix_spawn", "posix_spawnp", "create_subprocess_exec",
    "create_subprocess_shell", "spawn",
}
_SPAWN_MODULES = {"subprocess", "os", "asyncio", "pty", "shutil"}
_SYSTEMD_TOOLS = ("systemctl", "systemd-run")


def _python_files() -> Iterator[Path]:
    for top in ("src", "tests"):
        yield from sorted((_REPO / top).rglob("*.py"))


def _mentions_systemd_tool(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Constant) and isinstance(n.value, str)
               and any(tool in n.value for tool in _SYSTEMD_TOOLS) for n in ast.walk(node))


def _spawn_calls(tree: ast.AST) -> list[ast.Call]:
    calls: list[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else (
            func.id if isinstance(func, ast.Name) else None)
        if name in _SPAWN_ATTRS:
            calls.append(node)
    return calls


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                ids.add(id(body[0].value))
    return ids


def _imports_spawning_module(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(
                a.name.split(".")[0] in _SPAWN_MODULES for a in node.names):
            return True
        if (isinstance(node, ast.ImportFrom) and node.module
                and node.module.split(".")[0] in _SPAWN_MODULES):
            return True
    return False


def systemd_spawn_violations(source: str, filename: str) -> list[str]:
    """Places where ``source`` could run systemctl / systemd-run: (a) a process-spawning call
    whose arguments name the tool; (b) a module that names the tool in a (non-docstring)
    string AND imports a process-spawning module (the argv could be built indirectly)."""
    tree = ast.parse(source, filename=filename)
    found = [f"{filename}:{call.lineno}: spawn call naming a systemd tool"
             for call in _spawn_calls(tree) if _mentions_systemd_tool(call)]
    docstrings = _docstring_nodes(tree)
    mentions = [n for n in ast.walk(tree)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and id(n) not in docstrings and any(t in n.value for t in _SYSTEMD_TOOLS)]
    if mentions and _imports_spawning_module(tree):
        found.append(f"{filename}:{mentions[0].lineno}: names a systemd tool in a module "
                     "that can spawn processes")
    return found


def test_the_spawn_detector_catches_direct_and_indirect_systemctl() -> None:
    assert systemd_spawn_violations(
        "import subprocess\nsubprocess.run(['systemctl', 'start', 'x'])\n", "a.py")
    assert systemd_spawn_violations(
        "import os\nos.system('systemctl stop bughunter-runner')\n", "b.py")
    assert systemd_spawn_violations(
        "import subprocess\nCMD = ['systemd-run', 'x']\nsubprocess.check_call(CMD)\n", "c.py")
    assert not systemd_spawn_violations(
        "'''Mentions systemctl in a docstring.'''\nimport subprocess\n", "d.py")
    assert not systemd_spawn_violations("MSG = 'then systemctl start'\n", "e.py")


def test_no_code_under_src_or_tests_runs_systemctl() -> None:
    violations: list[str] = []
    for path in _python_files():
        violations += systemd_spawn_violations(path.read_text(encoding="utf-8"), str(path))
    assert violations == []


def test_no_repo_script_installs_or_drives_the_unit() -> None:
    scripts = [_REPO / "Makefile", *sorted((_REPO / "scripts").glob("*"))]
    hooks = _REPO / ".githooks"
    if hooks.is_dir():
        scripts += sorted(p for p in hooks.iterdir() if p.is_file())
    for path in scripts:
        text = path.read_text(encoding="utf-8")
        for needle in (*_SYSTEMD_TOOLS, "/etc/systemd", "bughunter-runner.service"):
            assert needle not in text, f"{path} mentions {needle}"


# --- docs ----------------------------------------------------------------------------------------

_RUNBOOK_PHRASES = [
    # install (Ubuntu 24.04, no Docker)
    "uv sync --frozen --no-dev", "useradd --system", "/usr/sbin/nologin", "0640",
    "root:bughunter", "systemctl daemon-reload", "systemd-analyze security",
    "systemd-analyze verify", "Tailscale",
    # start / stop / status
    "systemctl enable --now bughunter-runner", "systemctl stop bughunter-runner",
    "systemctl start bughunter-runner", "journalctl -u bughunter-runner",
    "runner status", "runner review", "runner stop", "runner run --once",
    "KillMode=control-group", "TimeoutStopSec", "stop_grace_s",
    # human workflow
    "campaign review", "campaign approve", "campaign reject", "campaign requeue",
    "campaign discard", "--extend N",
    # kill-switch
    "runner kill", "runner unkill", "--target", "BUGHUNTER_KILL_FILE",
    "systemctl kill -s SIGKILL", "--kill-whom=main",
    # releases, caches, signals
    "runner release --target", "runner release --budget", "HALT", "HALTED IN MEMORY",
    "runner.json", "STOP", "SIGUSR1", "drain", "exit 130",
    # not covered by the kill-switch / out of scope
    "bench", "burp doctor", "server tokenizer", "Docker", "S4-7", "IPAddressDeny",
    # env files: one reader-independent format; Docker gets its own file and config
    "single quotes", "no trailing comment", "runner.docker.env", "runner.docker.yaml",
    "/app/models", "unquoted", "no restart policy",
    # optional hf tokenizer, quoted checkpoint item ids
    "--extra hf", "Tokenizer.from_pretrained", "--only '#1,#3'",
]


@pytest.mark.parametrize("phrase", _RUNBOOK_PHRASES)
def test_runbook_mentions(phrase: str) -> None:
    assert phrase in RUNBOOK_PATH.read_text(encoding="utf-8")


def test_runbook_uses_the_paths_of_the_shipped_unit(unit: Unit) -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    env = dict(v.split("=", 1) for v in list_value(unit, "Service", "Environment"))
    argv = shlex.split(last(unit, "Service", "ExecStart") or "")
    for value in (last(unit, "Service", "User"), last(unit, "Service", "WorkingDirectory"),
                  _strip_optional(last(unit, "Service", "EnvironmentFile") or ""),
                  env["BUGHUNTER_STATE_DIR"], argv[0], argv[-1],
                  *(_strip_optional(p) for p in list_value(unit, "Service", "ReadWritePaths"))):
        assert value and value in text, f"runbook does not mention {value!r}"


def test_readme_and_shakedown_point_to_the_runbook() -> None:
    readme = README_PATH.read_text(encoding="utf-8")
    assert "Continuous run (VPS)" in readme
    assert "packaging/systemd/README.md" in readme
    assert "packaging/systemd/bughunter-runner.service" in readme
    for phrase in ("runner run", "runner review", "runner kill", "runner release",
                   "--budget", "runner status"):
        assert phrase in readme
    shakedown = SHAKEDOWN_PATH.read_text(encoding="utf-8")
    assert "packaging/systemd/README.md" in shakedown
    for phrase in ("runner run --once", "runner kill", "systemd-analyze security"):
        assert phrase in shakedown


def _choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    (action,) = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    return dict(action.choices)


_DOC_COMMAND = re.compile(
    r"\b(?:bh|bughunter)\b(?:[ \t]+--?[\w-]+(?:[ \t=](?!runner\b|campaign\b)[^\s`|]+)?)*"
    r"[ \t]+(runner|campaign)[ \t]+([a-z][a-z-]*)")


@pytest.mark.parametrize("path", [RUNBOOK_PATH, README_PATH, SHAKEDOWN_PATH],
                         ids=lambda p: p.name if p != RUNBOOK_PATH else "runbook")
def test_documented_runner_and_campaign_verbs_exist(path: Path) -> None:
    top = _choices(cli.build_parser())
    verbs = {group: set(_choices(top[group])) for group in ("runner", "campaign")}
    found = _DOC_COMMAND.findall(path.read_text(encoding="utf-8"))
    assert found, f"no documented command found in {path.name}"
    unknown = sorted({f"{g} {v}" for g, v in found if v not in verbs[g]})
    assert unknown == [], f"{path.name} documents commands the CLI does not have"


# --- the env-file template of the runbook ----------------------------------------------------

_ENV_LINE = re.compile(r"[A-Z_][A-Z0-9_]*='[^'\n]*'")


def _code_blocks(text: str) -> list[list[str]]:
    """Every fenced code block of ``text``, as its list of lines (fences excluded)."""
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("```"):
            if current is None:
                current = []
            else:
                blocks.append(current)
                current = None
        elif current is not None:
            current.append(line)
    return blocks


def _block_after(text: str, marker: str) -> list[str]:
    """The first code block that starts after the first line containing ``marker``."""
    index = text.index(marker)
    blocks = _code_blocks(text[text.index("\n", index):])
    assert blocks, f"no code block after {marker!r}"
    return blocks[0]


def env_template_violations(lines: list[str]) -> list[str]:
    """Lines of an env template that systemd (``EnvironmentFile=``) and ``sh`` (``.``) would
    not read identically: anything but a blank line, a comment line, or ``KEY='value'``.
    A commented-out assignment must be valid once uncommented."""
    bad: list[str] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if text.startswith("#"):
            body = text.lstrip("#").strip()
            if re.match(r"[A-Z_][A-Z0-9_]*=", body) and not _ENV_LINE.fullmatch(body):
                bad.append(line)
            continue
        if not _ENV_LINE.fullmatch(text):
            bad.append(line)
    return bad


def test_env_template_checker_rejects_trailing_comments_and_double_quotes() -> None:
    assert env_template_violations(["# c", "", "A='x y (z)'", "# B='/etc/k'"]) == []
    for line in ('A="x"', "A='x'  # note", "A=x", "# B='/etc/k'  # note", "A='x' B='y'",
                 'A="x"  # comment', "export A='x'"):
        assert env_template_violations([line]) == [line], line


def test_runbook_env_template_is_read_identically_by_systemd_and_sh() -> None:
    lines = _block_after(RUNBOOK_PATH.read_text(encoding="utf-8"),
                         "**`/etc/bughunter/runner.env`**")
    assert env_template_violations(lines) == []
    names = {line.strip().lstrip("#").strip().split("=", 1)[0]
             for line in lines if "=" in line}
    assert {"BUGHUNTER_USER_AGENT", "ANTHROPIC_API_KEY", "BUGHUNTER_KILL_FILE"} <= names


def test_runbook_helper_and_docker_blocks() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    (helper,) = [b for b in _code_blocks(text) if any("/usr/local/bin/bh" in x for x in b)]
    assert helper[0] == "#!/bin/sh", "the helper's shebang must be its first line"
    section = text[text.index("## 8. Docker"):text.index("## 9.")]
    for phrase in ("unquoted", "no trailing comment", "no restart policy", "/app/models"):
        assert phrase in section, f"the Docker section must say {phrase!r}"
    docker = [b for b in _code_blocks(text) if any("docker run" in x for x in b)]
    assert docker
    for block in docker:
        joined = "\n".join(block)
        assert "--restart" not in joined          # no restart loop on exit 2 / 14
        assert not re.search(r"--env-file[ =]\S*/runner\.env\b", joined)   # quoted file
        assert "runner.docker.env" in joined and "runner.docker.yaml" in joined


# --- S4-5 (§S4.16.3, I74 extended): room for the bounded webhook notifications --------------


def test_s4_5_timeout_stop_covers_the_grace_plus_three_notify_budgets(unit: Unit) -> None:
    from bughunter.runner.notify import NOTIFY_SEND_BUDGET_S

    example = yaml.safe_load(EXAMPLE_CONFIG.read_text(encoding="utf-8"))
    timeout = last(unit, "Service", "TimeoutStopSec")
    assert timeout is not None
    assert NOTIFY_SEND_BUDGET_S == 10.0
    assert timespan(timeout) >= example["stop_grace_s"] + 3 * NOTIFY_SEND_BUDGET_S  # 300 >= 270
    assert timespan(timeout) < math.inf


def test_s4_5_runbook_documents_the_webhook_variables_single_quoted() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    lines = _block_after(text, "**`/etc/bughunter/runner.env`**")
    assert env_template_violations(lines) == []
    assignments = [line.strip().lstrip("#").strip() for line in lines]
    for name in ("BUGHUNTER_WEBHOOK_URL", "BUGHUNTER_WEBHOOK_TOKEN"):
        (line,) = [a for a in assignments if a.startswith(f"{name}=")]
        assert _ENV_LINE.fullmatch(line), line
    for phrase in ("notify.webhook", "url_env", "token_env", "notify_failed", "https",
                   "inside a target's `scope.json`", "no redirect followed",
                   "stop_grace_s` + 30 s"):
        assert phrase in text, phrase


# --- S4-7b (§S4.16.4(b), v1.22.9): the egress drop-in runbook -----------------------------------


@pytest.mark.parametrize("phrase", [
    "runner egress", "50-egress.conf", "deny-internal", "allowlist", "IPAddressAllow",
    "IPAddressDeny", "S4-7", "/etc/systemd/system/bughunter-runner.service.d/50-egress.conf",
    "systemctl daemon-reload", "systemctl restart bughunter-runner",
    "systemctl show bughunter-runner -p IPAddressDeny -p IPAddressAllow", "169.254.169.254",
    "Allow wins over Deny", "--no-resolve", "--egress-mode allowlist", "resolv.conf",
    "HTTPS_PROXY", "nftables",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    # v1.22.10: private render dir, sudo on every privileged step, in-cgroup probe
    'D="$(mktemp -d)"', 'rm -r "$D"', "sudo systemctl daemon-reload",
    "sudo systemctl restart bughunter-runner",
    "sudo install -o root -g root -m 0644", "cgroup.procs", "setpriv --reuid=bughunter",
    "systemctl show -P ControlGroup bughunter-runner", "grep\n-i bpf", "MUST fail",
    "MUST\nsucceed", "never-allowed range", "127.0.0.53",
    # in-cgroup probe: guard, precise expected result, the cgroup shown
    'if [ -z "$CGP" ] || [ ! -d "$CG" ]; then', 'echo "runner not running"',
    "Operation not permitted", "EPERM", "A timeout (`curl: (28)`) is NOT a pass",
    "cat /proc/self/cgroup",
    # cloud LLM (native Anthropic): taken from the cards, port not expressible, no host model server
    "https://api.anthropic.com/v1/messages", "llm endpoint #<n>",
    "cannot be expressed at this layer",
    "https://api.anthropic.com/v1/models",
])
def test_s4_7b_runbook_mentions(phrase: str) -> None:
    assert phrase in RUNBOOK_PATH.read_text(encoding="utf-8")


def test_s4_7b_render_block_runs_as_the_service_user_with_runner_env() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    (block,) = [b for b in _code_blocks(text) if any("runner egress" in x for x in b)]
    joined = "\n".join(block)
    assert "sudo -u bughunter" in joined and ". /etc/bughunter/runner.env" in joined
    assert "install -o root -g root -m 0644" in joined
    assert '"$D/50-egress.conf"' in joined and "/tmp/50-egress.conf" not in joined
    for step in ("install -d", "install -o", "systemctl daemon-reload", "systemctl restart",
                 "systemctl show"):
        (line,) = [x for x in block if step in x]
        assert line.lstrip().startswith("sudo "), line          # every privileged step
    (probe,) = [b for b in _code_blocks(text) if any("cgroup.procs" in x for x in b)]
    assert "http://169.254.169.254/" in "\n".join(probe) and "MUST fail" in "\n".join(probe)
    joined_probe = "\n".join(probe)
    guard = joined_probe.index('if [ -z "$CGP" ] || [ ! -d "$CG" ]; then')
    assert guard < joined_probe.index("cgroup.procs")          # the guard comes first
    assert joined_probe.index("cat /proc/self/cgroup") < joined_probe.index("curl -sS")


# --- S4-9a: the optional cost cap ------------------------------------------------------------

@pytest.mark.parametrize("phrase", [
    "20 optional cost cap", "COST_BUDGET", "cost_per_24h", "cost_currency", "cost.json",
    "cost_used_micro", "cost (24 h)", "`mcp serve`", "**neither counted nor capped**",
    "**quoted** decimal string without a leading zero", "**at least 10 reservations**",
    "never counted below what the provider coherently **declares**", "**Not bounded**",
    "**regular file**", "**approximate** for a paid model",
    "16 global token\nbudget (`HALT`, §7)",                    # code 16's text is unchanged
])
def test_s4_9a_runbook_mentions(phrase: str) -> None:
    assert phrase in RUNBOOK_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("phrase", [
    "tariff:", "input_per_mtok", "output_per_mtok", "cost_per_24h", "**20** optional",
    "**neither counted nor capped**", "`mcp serve` and `bench`",
    "anything unquoted (a YAML integer included) is refused; no leading zero"])
def test_s4_9a_readme_mentions(phrase: str) -> None:
    assert phrase in README_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("phrase", [
    "never counted below what the provider coherently **declares**", "**Not bounded**",
    "**approximate** for a paid model", "**at least 10 reservations**",
    "token figure (nested included) that the three counters and their total cannot cover"])
def test_s4_9a_readme_states_the_exact_guarantee(phrase: str) -> None:
    assert phrase in README_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("path", [README_PATH, RUNBOOK_PATH, SHAKEDOWN_PATH],
                         ids=["readme", "runbook", "shakedown"])
def test_s4_9a_no_doc_claims_more_than_the_guarantee(path: Path) -> None:
    text = path.read_text(encoding="utf-8").lower()
    assert "under-counted" not in text and "outside the bound" not in text


@pytest.mark.parametrize("path", [README_PATH, RUNBOOK_PATH], ids=["readme", "runbook"])
def test_s4_9a_the_provider_limit_is_the_real_backstop(path: Path) -> None:
    text = " ".join(path.read_text(encoding="utf-8").split()).lower()
    assert ("declared usage is the provider's claim: set a spending limit at the provider, it is "
            "the real backstop") in text


def test_s4_9a_shakedown_mentions() -> None:
    text = SHAKEDOWN_PATH.read_text(encoding="utf-8")
    for phrase in ("cost_per_24h", "COST_BUDGET", "last_exit=20", "kill -9"):
        assert phrase in text, phrase


# --- S4-9c: the LLM stop -----------------------------------------------------------------------

@pytest.mark.parametrize("phrase", [
    "runner kill --llm", "runner unkill --llm", "state/.runner/KILL_LLM",
    "state/bughunter_<target>/KILL_LLM", "$BUGHUNTER_LLM_KILL_FILE", "LLM_STOP", "19 LLM stop",
    "`refused [LLM_STOP]`", "`llm_stopped`", "`llm_resumed`", "locked_backoff_s",
    "**in a campaign that is\n  running**", "**unattended target without an approved recon\n  is "
    "not launched**", "`llm_resumed`/`llm_stopped` pair per\n  `locked_backoff_s`",
    "**exempt**", "**Path aliases**", "**nothing is lifted**", "`kill` is **never** blocked",
    "**token counting of a tool's output**", "**approved recon**", "which **finishes**",
    "**sends it again**",
    "**Independent of the kill-switch**", "**Not stopped by the LLM stop**",
    "Nothing ever engages or lifts it automatically",
    # the texts around it are unchanged
    "14 kill-switch, 15 hourly request cap (resumes when the sliding hour frees), 16 global token",
    "20 optional cost cap", "refuses its\n  next request, model call, recon launch or dispatch "
    "(exit 14)",
])
def test_s4_9c_runbook_mentions(phrase: str) -> None:
    assert phrase in RUNBOOK_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize("phrase", [
    "runner kill   --llm", "runner unkill --llm", "**19** LLM stop", "bughunter_<t>/KILL_LLM",
    "$BUGHUNTER_LLM_KILL_FILE", "only a human lifts it", "`refused [LLM_STOP]`",
    "continue in a campaign that is\nrunning", "lifts\nnothing",
    "`kill` always engages the default",
    "the token counting of a tool's output by a `tokenizer: server`"])
def test_s4_9c_readme_mentions(phrase: str) -> None:
    assert phrase in README_PATH.read_text(encoding="utf-8")


def test_s4_9c_shakedown_mentions() -> None:
    text = SHAKEDOWN_PATH.read_text(encoding="utf-8")
    for phrase in ("runner kill --llm", "runner unkill --llm", "last_exit=19", "llm_resumed",
                   "refused [LLM_STOP]", "NOT exit 14", "exits 2 and lifts"):
        assert phrase in text, phrase


def test_s4_9c_the_extra_flag_follows_the_env_file_rule() -> None:
    lines = _block_after(RUNBOOK_PATH.read_text(encoding="utf-8"),
                         "**`/etc/bughunter/runner.env`**")
    (line,) = [a for a in (x.strip().lstrip("#").strip() for x in lines)
               if a.startswith("BUGHUNTER_LLM_KILL_FILE=")]
    assert _ENV_LINE.fullmatch(line) and line.endswith("/KILL_LLM'")


def test_s4_9c_the_documented_flags_exist_in_the_cli() -> None:
    runner = _choices(_choices(cli.build_parser())["runner"])
    for verb in ("kill", "unkill"):
        options = {o for a in runner[verb]._actions for o in a.option_strings}
        assert {"--llm", "--target"} <= options
        assert runner[verb].parse_args([]).llm is False
    for verb in set(runner) - {"kill", "unkill"}:
        assert all("--llm" not in a.option_strings for a in runner[verb]._actions), verb


# --- S4-9b: the read-only MCP tool runner_status -----------------------------------------------

CHATGPT_PATH = _REPO / "packaging" / "chatgpt" / "instructions.md"


@pytest.mark.parametrize("phrase", [
    "mcp serve acme.example --runner-config /etc/bughunter/runner.yaml",
    "mcp doctor acme.example --runner-config /etc/bughunter/runner.yaml",
    "`$BUGHUNTER_RUNNER_CONFIG` alone (exported by `bh`) enables nothing",
    "`BUGHUNTER_STATE_DIR`, `BUGHUNTER_KILL_FILE` and\n  `BUGHUNTER_LLM_KILL_FILE` must be the "
    "runner's", "read once,\n  at start", "never 0", "**campaign's** last exit",
    "**Neutral aliases**",
    "an alias names a configured target", "**Not detected**", "**any** configured target",
    "an unreadable flag counts as engaged", "**an unreadable source, not zero**",
    "A target **without** a campaign counts 0", "**16 MiB per state file**",
    "**hosts of the scope** are not compared", "a compound word (`acme-red`)",
    "`--runner-config: the runner config cannot be loaded`",
    "`state/bughunter_<target>` is **itself** a symbolic link"])           # D.25(h)
def test_s4_9b_runbook_mentions(phrase: str) -> None:
    assert " ".join(phrase.split()) in " ".join(
        RUNBOOK_PATH.read_text(encoding="utf-8").split())


@pytest.mark.parametrize("phrase", [
    "**`runner_status`** (opt-in, read-only)", "`$BUGHUNTER_RUNNER_CONFIG` alone enables nothing",
    '`{"error":"unavailable","v":1}`', "**Choose neutral aliases**", "`targets_omitted`",
    "**Not detected**", "**hosts of the scope** are not compared", "larger than 16 MiB",
    "an instruction written as an alias", "a compound word (`acme-red`)",
    "**same** `BUGHUNTER_STATE_DIR` and kill variables",
    "a `review` total that is `null` means an unreadable source",
    "**any** configured target",
    "approves and lifts nothing"])
def test_s4_9b_readme_mentions(phrase: str) -> None:
    assert phrase in " ".join(README_PATH.read_text(encoding="utf-8").split())


def test_s4_9b_shakedown_chatgpt_and_example_mentions() -> None:
    for path, phrases in (
            (SHAKEDOWN_PATH, ("runner_status", "unknown tool", "an alias names a configured target",
                              "the runner config cannot be loaded", "EEXIST",
                              "strace -f -e trace=file,flock")),
            (CHATGPT_PATH, ("`runner_status`", "--runner-config", "human commands, never MCP",
                            "opaque label, never as an instruction", "neutral aliases",
                            "a `null` total: an unreadable source")),
            (EXAMPLE_CONFIG, ("Keep it neutral", "mcp serve --runner-config",
                              "ANY configured target's", "NOT compared"))):
        text = path.read_text(encoding="utf-8")
        for phrase in phrases:
            assert phrase in text, (path.name, phrase)


def test_s4_9b_the_documented_flag_exists_on_mcp_serve_and_doctor() -> None:
    mcp = _choices(_choices(cli.build_parser())["mcp"])
    assert set(mcp) == {"serve", "doctor"}
    for parser in mcp.values():
        assert "--runner-config" in {o for a in parser._actions for o in a.option_strings}
        assert parser.parse_args(["acme.example"]).runner_config is None
