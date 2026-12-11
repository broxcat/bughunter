"""S9-C.2 — ELF-aware recon tool detection (PLAN §S9-C.2, I231, I232).

Outside every :func:`_python_script_dirs` directory a tool on PATH is accepted WITHOUT being
read; inside one, only an ELF is (:func:`_is_elf`): the Python ``httpx`` console script (a
TEXT file, Python shebang) never passes for ProjectDiscovery's Go ``httpx``, while an apt
``/usr/bin/nmap`` next to a distro ``python3`` is found. ``_is_elf`` reads at most 4 bytes
and never raises. We run as root: chmod 000 does not block reads, so the "unreadable" cases
use a directory and a missing path.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from bughunter.tools.recon import external
from bughunter.tools.recon.external import ELF_MAGIC, SubprocessRunner, _is_elf

PY_SHEBANG = b"#!/usr/bin/python3\nimport sys\nfrom httpx import main\nsys.exit(main())\n"


def _exe(path: Path, body: bytes) -> Path:
    path.write_bytes(body)
    path.chmod(0o755)
    return path


@pytest.fixture
def pybin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A fake interpreter dir (``sys.executable`` lives there) holding an ELF ``nmap``, a
    text ``httpx`` console script and a 3-byte ``short``; PATH is that dir only."""
    root = tmp_path / "pybin"
    root.mkdir()
    _exe(root / "python3.12", ELF_MAGIC + b"\x02\x01\x01" + b"\0" * 64)
    _exe(root / "nmap", ELF_MAGIC + b"\x02\x01\x01" + b"\0" * 64)
    _exe(root / "httpx", PY_SHEBANG)
    _exe(root / "short", ELF_MAGIC[:3])
    monkeypatch.setattr(sys, "executable", str(root / "python3.12"))
    monkeypatch.setenv("PATH", str(root))
    assert os.path.realpath(root) in external._python_script_dirs()
    return root


def test_i231_elf_magic_constant() -> None:
    assert ELF_MAGIC == b"\x7fELF"


def test_i231_elf_under_a_python_dir_is_found_text_script_is_not(pybin: Path) -> None:
    runner = SubprocessRunner()
    assert runner.available("nmap") is True
    assert runner.available("httpx") is False


def test_i231_short_file_under_a_python_dir_is_excluded(pybin: Path) -> None:
    assert _is_elf(str(pybin / "short")) is False
    assert SubprocessRunner().available("short") is False


def test_i231_is_elf_on_directory_and_missing_path_is_false(tmp_path: Path) -> None:
    assert _is_elf(str(tmp_path)) is False
    assert _is_elf(str(tmp_path / "absent")) is False
    assert _is_elf(str(_exe(tmp_path / "elf", ELF_MAGIC))) is True
    assert _is_elf(str(_exe(tmp_path / "pe", b"MZ\x90\x00" + b"\0" * 60))) is False
    assert _is_elf(str(_exe(tmp_path / "empty", b""))) is False


def test_i231_is_elf_reads_at_most_four_bytes(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    target = _exe(tmp_path / "big", ELF_MAGIC + b"\0" * 4096)
    asked: list[Any] = []
    real_open = open

    class _Counting:
        def __init__(self, fh: Any) -> None:
            self._fh = fh

        def __enter__(self) -> _Counting:
            return self

        def __exit__(self, *_exc: object) -> None:
            self._fh.close()

        def read(self, n: int = -1) -> bytes:
            asked.append(n)
            data: bytes = self._fh.read(n)
            return data

    def counting_open(path: str, mode: str = "r", *a: Any, **k: Any) -> _Counting:
        assert mode == "rb"
        return _Counting(real_open(path, mode, *a, **k))

    monkeypatch.setattr(external, "open", counting_open, raising=False)
    assert _is_elf(str(target)) is True
    assert asked and all(isinstance(n, int) and 0 <= n <= 4 for n in asked)
    assert sum(asked) <= 4


def test_i231_unreadable_tool_under_a_python_dir_stays_excluded(
        pybin: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> Any:
        raise PermissionError("unreadable")

    monkeypatch.setattr(external, "open", refuse, raising=False)
    assert _is_elf(str(pybin / "nmap")) is False          # never raises
    assert SubprocessRunner().available("nmap") is False   # fail closed (hyp. 483)


def test_i231_tool_outside_python_dirs_is_found_without_being_read(
        pybin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other = tmp_path / "other"
    other.mkdir()
    _exe(other / "httpx", PY_SHEBANG)           # even a text script: never read out here
    monkeypatch.setenv("PATH", str(other))
    calls: list[str] = []

    def spy(path: str) -> bool:
        calls.append(path)
        return False

    monkeypatch.setattr(external, "_is_elf", spy)
    assert SubprocessRunner().available("httpx") is True
    assert calls == []
    # under a Python dir the spy IS consulted (resolved at call time) and decides
    monkeypatch.setenv("PATH", str(pybin))
    assert SubprocessRunner().available("nmap") is False
    assert calls == [os.path.realpath(pybin / "nmap")]


def test_i231_symlink_into_a_python_dir_is_judged_on_its_target(
        pybin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    links = tmp_path / "links"
    links.mkdir()
    (links / "httpx").symlink_to(pybin / "httpx")
    (links / "nmap").symlink_to(pybin / "nmap")
    monkeypatch.setenv("PATH", str(links))
    runner = SubprocessRunner()
    assert runner.available("httpx") is False
    assert runner.available("nmap") is True


def test_i231_missing_tool_is_not_available(pybin: Path) -> None:
    assert SubprocessRunner().available("definitely-not-a-tool-s9c") is False


@pytest.mark.skipif(not (os.path.isfile("/usr/bin/nmap") and os.access("/usr/bin/nmap", os.X_OK)),
                    reason="/usr/bin/nmap not installed")
def test_i231_apt_nmap_next_to_a_distro_python_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setattr(sys, "executable", "/usr/bin/python3.12")
    assert "/usr/bin" in external._python_script_dirs()
    assert SubprocessRunner().available("nmap") is True


def test_i232_no_test_neutralises_the_python_script_dirs_heuristic() -> None:
    name = "_python_script" + "_dirs"
    pattern = re.compile(r"setattr\([^)]{0,300}?" + re.escape(name))
    tests = Path(__file__).resolve().parent
    offenders = [p.relative_to(tests).as_posix() for p in sorted(tests.rglob("*.py"))
                 if pattern.search(p.read_text(encoding="utf-8"))]
    assert offenders == []
