"""Where and what an unexpected error was, without any data (S4-10b, PLAN §S4.19.2(11)).

An error text of the ``runner`` commands and of ``campaign resume --unattended`` names an
exception's type, its errno as a NAME (closed vocabulary) and the last line of bughunter that was
running — identifiers of the code, never the exception's text, its file names, its cause, nor a
local variable. PURE: no I/O but the resolution of the frames' file names; no import of
``cli``, ``runner`` or ``config``; nothing here raises (an internal ``Exception`` => ``?``).
"""

from __future__ import annotations

import errno
import os
import re

_PACKAGE = os.path.realpath(os.path.dirname(__file__)) + os.sep
# the I/O helpers serve many files: the line that CALLED them says which one (hyp. 329)
_HELPERS = frozenset({os.path.join(_PACKAGE, "memory", "durable.py"),
                      os.path.join(_PACKAGE, "security", "capstore.py")})
_FILE = re.compile(r"[A-Za-z0-9_]{1,64}\.py")


def _frames(exc: BaseException) -> list[tuple[str, int, str]]:
    """``(real file, line, function)`` of the traceback's frames, outermost first, but those of no
    file (``<frozen …>``, ``<string>``)."""
    found: list[tuple[str, int, str]] = []
    real: dict[str, str] = {}          # a deep recursion repeats a few names
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        if not code.co_filename.startswith("<"):
            if code.co_filename not in real:
                real[code.co_filename] = os.path.realpath(code.co_filename)
            found.append((real[code.co_filename], tb.tb_lineno, code.co_name))
        tb = tb.tb_next
    return found


def error_kind(exc: BaseException) -> str:
    """``<Type>``, or ``<Type>, <ERRNO>`` for an ``OSError`` with a known errno (by NAME)."""
    kind = type(exc).__name__
    try:
        number: object = exc.errno if isinstance(exc, OSError) else None
        if type(number) is int and number in errno.errorcode:
            return f"{kind}, {errno.errorcode[number]}"
    except Exception:  # noqa: BLE001, S110 - the type alone
        pass
    return kind


def error_site(exc: BaseException) -> str:
    """``<file>.py:<line>`` of the last frame inside bughunter (the I/O helpers aside), else of
    the last one inside it, else of the last one with a file; ``?`` without any, or when the
    file's base name is not a plain module name."""
    try:
        frames = _frames(exc)
        package = [f for f in frames if f[0].startswith(_PACKAGE)]
        callers = [f for f in package if f[0] not in _HELPERS]
        path, line, _name = (callers or package or frames)[-1]
        file = os.path.basename(path)
        return f"{file}:{line}" if _FILE.fullmatch(file) else "?"
    except Exception:  # noqa: BLE001 - IndexError: no frame at all
        return "?"


def describe(exc: BaseException) -> str:
    """``<Type>[, <ERRNO>], <site>``."""
    return f"{error_kind(exc)}, {error_site(exc)}"


def in_function(exc: BaseException, name: str) -> bool:
    """A frame of bughunter runs a function called ``name``."""
    try:
        return any(path.startswith(_PACKAGE) and function == name
                   for path, _line, function in _frames(exc))
    except Exception:  # noqa: BLE001
        return False


__all__ = ["describe", "error_kind", "error_site", "in_function"]
