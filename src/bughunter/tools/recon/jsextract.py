"""Passive, deterministic extraction of endpoints + parameter NAMES from JavaScript text
(PLAN §S17-JS-EXTRACT, §S17.2-§S17.4).

PURE: no I/O, no scope guard, no network, no model, no external binary. :func:`extract_js`
turns the text of one ``.js`` file into a :class:`JsExtract`; the recon step (7c) is the only
caller that fetches anything. NAMES only: a query string is split and its values thrown away,
a ``JSON.stringify({...})`` / object literal / ``FormData.append`` contributes its KEYS, never
a value; an endpoint URL carries no query and no fragment.

Recognised call sites (a *literal* is ``'…'``, ``"…"`` or a back-tick string without ``${``,
without ``\\``, at most :data:`MAX_JS_LITERAL` characters):

- K1 ``fetch(url[, {method, body}])`` (bare, ``window.``/``self.``/``globalThis.``);
- K2 ``x.open('METHOD', url)`` (XHR; ``window.open(url)`` is not a site);
- K3 ``$.ajax({url, type|method, data})``, ``$.get|getJSON|post(url[, {...}])`` (``jQuery.``);
- K4 ``axios.get|delete|post|put|patch(url[, data])``, ``axios({url, method, data})``;
- K5 ``<other receiver>.get|post|put|patch|delete(url[, data])`` with an API-prefixed literal;
- K6 an isolated API-prefixed literal (not the URL of a K1-K5 site) => GET (hyp. 738).

A dynamic URL (concatenation, ``${``, non-literal argument, ``/:id`` segment) is NEVER
resolved and only counted; the single exception is a VALUE concatenation
``'/api/s?q=' + v`` (hyp. 739). A relative literal (``api/x``) is counted, never resolved
(hyp. 737). The scan is linear: anchors are found with bounded regexes, each site is then read
inside :data:`MAX_CALL_WINDOW` characters by a string/bracket-aware scanner whose bracket
matches are memoised, so a multi-MB one-line minified bundle costs one pass per anchor kind.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, NamedTuple
from urllib.parse import urlsplit

from .params import ParamItem, has_template_markers, make_param, merge_params, query_params

JS_PARAM_SOURCE: Final = "js-extract"
JS_METHODS: Final = ("DELETE", "GET", "PATCH", "POST", "PUT")
JS_FILE_SUFFIXES: Final = (".js", ".mjs")
# Applied with .match to the CONTENT of a literal (case-sensitive).
JS_API_PREFIX_RE: Final = re.compile(r"/(?:api|rest|graphql|v[1-9])(?=[/?]|$)")
MAX_JS_FILES: Final = 20
MAX_JS_BYTES: Final = 4_194_304  # 4 MiB (hyp. 741)
MAX_JS_ENDPOINTS_PER_FILE: Final = 200
MAX_JS_LITERAL: Final = 512  # characters; a longer string is not a literal
MAX_CALL_WINDOW: Final = 2048  # characters scanned after the anchor of a call site
MAX_FORMDATA_SPAN: Final = 4096  # max distance FormData declaration -> call site


@dataclass(frozen=True)
class JsEndpoint:
    method: str  # one of JS_METHODS
    url: str  # "/…" (not "//…") or "http(s)://host/…", query AND fragment removed
    params: tuple[ParamItem, ...]  # merge_params output, source JS_PARAM_SOURCE only


@dataclass(frozen=True)
class JsExtract:
    endpoints: tuple[JsEndpoint, ...]  # one per (method, url), sorted (url, method), capped
    call_sites: int  # K1-K5 anchors met
    dynamic_skipped: int
    relative_skipped: int


def is_js_url(url: str) -> bool:
    """True iff the path of ``url`` ends with ``.js``/``.mjs`` (case-insensitive)."""
    try:
        return urlsplit(url).path.lower().endswith(JS_FILE_SUFFIXES)
    except ValueError:
        return False


def resolve_js_url(js_url: str, raw: str) -> str | None:
    """``raw`` (an extracted endpoint URL) made absolute against the ``.js`` it came from:
    ``/…`` (not ``//…``) => ``scheme://netloc`` of ``js_url`` + ``raw``; ``http(s)://host…``
    => ``raw`` unchanged; anything else, a template marker or a ``ValueError`` => None."""
    try:
        if raw.startswith("/") and not raw.startswith("//"):
            base = urlsplit(js_url)
            if not base.scheme or not base.netloc:
                return None
            resolved = f"{base.scheme}://{base.netloc}{raw}"
        elif raw[:8].lower().startswith(("http://", "https://")) and urlsplit(raw).hostname:
            resolved = raw
        else:
            return None
    except ValueError:
        return None
    return None if has_template_markers(resolved) else resolved


# --------------------------------------------------------------------------------------------
# Scanner: bounded, string/comment/bracket aware, memoised bracket matching.

_QUOTES: Final = "'\"`"
_OPENERS: Final = "([{"
_CLOSERS: Final = ")]}"
_PAIR: Final = {"(": ")", "[": "]", "{": "}"}
_MAX_NEST: Final = 256  # pending unclosed groups tracked at once; deeper => unclosed

_GROUP_RE: Final = re.compile(r"['\"`()\[\]{}/]")
_STRUCT_RE: Final = re.compile(r"[,'\"`()\[\]{}/]")
_SPACE_RE: Final = re.compile(r"\s{1,256}")
_IDENT_RE: Final = re.compile(r"[A-Za-z_$][\w$]{0,127}")
_STRING_STOP: Final = {
    "'": re.compile(r"['\\\r\n]"),
    '"': re.compile(r'["\\\r\n]'),
    "`": re.compile(r"[`\\]"),
}
_REGEX_BODY_RE: Final = re.compile(r"[\\/\[\]\r\n]")
_REGEX_PREV: Final = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS: Final = frozenset({"return", "typeof", "case", "do", "else", "in", "of",
                                    "void", "throw", "delete", "new", "instanceof", "yield",
                                    "await"})
_STRINGIFY_RE: Final = re.compile(r"JSON\s{0,16}\.\s{0,16}stringify\s{0,16}\(")

_DYN: Final = 0  # argument kinds
_LIT: Final = 1
_VALUECAT: Final = 2
_EMPTY: Final = 3


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_$"


def _plain(content: str) -> bool:
    """A literal per §S17.3: no back-slash, no ``${``."""
    return "\\" not in content and "${" not in content


class _Arg(NamedTuple):
    start: int  # first significant char
    end: int  # index of the terminating ',' or ')' ; -1 if none inside the window
    kind: int  # _DYN / _LIT / _VALUECAT / _EMPTY
    content: str  # literal content for _LIT / _VALUECAT
    lead: str | None  # raw content of a leading string (any, <= MAX_JS_LITERAL), else None
    strings: tuple[int, ...]  # offsets of the top-level strings of the argument


class _Scanner:
    __slots__ = ("_close", "n", "text")

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self._close: dict[int, int] = {}

    def skip(self, i: int, limit: int) -> int:
        """First index >= i that is neither whitespace nor inside a comment; ``limit`` if none."""
        text = self.text
        while i < limit:
            m = _SPACE_RE.match(text, i, limit)
            if m is not None:
                i = m.end()
                continue
            if text.startswith("/*", i, limit):
                j = text.find("*/", i + 2, limit)
                if j < 0:
                    return limit
                i = j + 2
                continue
            if text.startswith("//", i, limit):
                j = text.find("\n", i + 2, limit)
                if j < 0:
                    return limit
                i = j + 1
                continue
            return i
        return limit

    def string_end(self, i: int, limit: int) -> int:
        """``text[i]`` is a quote: the index past its closing quote (escapes skipped); -1 when it
        does not close before ``limit`` (or a ``'``/``"`` string meets a line break)."""
        text = self.text
        quote = text[i]
        stop = _STRING_STOP[quote]
        j = i + 1
        while True:
            m = stop.search(text, j, limit)
            if m is None:
                return -1
            k = m.start()
            ch = text[k]
            if ch == quote:
                return k + 1
            if ch != "\\":
                return -1
            j = k + 2

    def literal(self, i: int, limit: int) -> tuple[str, int] | None:
        """(raw content, index past the closing quote) of the string starting at ``i`` when it
        closes within :data:`MAX_JS_LITERAL` characters; None otherwise."""
        if i >= limit or self.text[i] not in _QUOTES:
            return None
        end = self.string_end(i, min(limit, i + MAX_JS_LITERAL + 2))
        if end < 0:
            return None
        return self.text[i + 1:end - 1], end

    def _regex_start(self, k: int) -> bool:
        """Whether the ``/`` at ``k`` opens a regex literal (previous token heuristic)."""
        text = self.text
        j = k - 1
        floor = max(-1, k - 65)
        while j > floor and text[j].isspace():
            j -= 1
        if j < 0:
            return True
        if j == floor:
            return False
        ch = text[j]
        if ch in _REGEX_PREV:
            return True
        if not _is_ident_char(ch):
            return False
        start = j
        while start > 0 and j - start < 11 and _is_ident_char(text[start - 1]):
            start -= 1
        return text[start:j + 1] in _REGEX_KEYWORDS

    def after_slash(self, k: int, limit: int) -> int:
        """Next scan index after the ``/`` at ``k``: past a comment, past a regex literal, else
        ``k + 1`` (division); -1 when a comment does not end before ``limit``."""
        text = self.text
        if k > 0 and text[k - 1] == "\\":
            return k + 1
        nxt = text[k + 1] if k + 1 < limit else ""
        if nxt == "/":
            j = text.find("\n", k + 2, limit)
            return -1 if j < 0 else j + 1
        if nxt == "*":
            j = text.find("*/", k + 2, limit)
            return -1 if j < 0 else j + 2
        if not self._regex_start(k):
            return k + 1
        j = k + 1
        in_class = False
        while True:
            m = _REGEX_BODY_RE.search(text, j, limit)
            if m is None:
                return k + 1
            p = m.start()
            ch = text[p]
            if ch == "\\":
                j = p + 2
            elif ch == "[":
                in_class = True
                j = p + 1
            elif ch == "]":
                in_class = False
                j = p + 1
            elif ch == "/":
                if not in_class:
                    return p + 1
                j = p + 1
            else:  # line break: it was a division after all
                return k + 1

    def close(self, opener: int) -> int:
        """Index of the closer matching the opener at ``opener``, found within
        :data:`MAX_CALL_WINDOW` characters (nested groups resolved the same way, each against
        its own window); -1 when unclosed, mismatched or malformed. Memoised, iterative."""
        memo = self._close
        known = memo.get(opener)
        if known is not None:
            return known
        text, n = self.text, self.n
        search, string_end, after_slash = _GROUP_RE.search, self.string_end, self.after_slash
        stack: list[list[int]] = [[opener, min(n, opener + 1 + MAX_CALL_WINDOW), opener + 1]]
        while stack:
            frame = stack[-1]
            start, limit, i = frame
            result = -1
            pushed = False
            while True:
                m = search(text, i, limit)
                if m is None:
                    break
                k = m.start()
                ch = text[k]
                if ch in _OPENERS:
                    sub = memo.get(k)
                    if sub is None:
                        if len(stack) < _MAX_NEST:
                            frame[2] = k
                            stack.append([k, min(n, k + 1 + MAX_CALL_WINDOW), k + 1])
                            pushed = True
                        break
                    if sub < 0 or sub >= limit:
                        break
                    i = sub + 1
                elif ch in _CLOSERS:
                    if _PAIR[text[start]] == ch:
                        result = k
                    break
                elif ch in _QUOTES:
                    i = string_end(k, limit)
                    if i < 0:
                        break
                else:
                    i = after_slash(k, limit)
                    if i < 0:
                        break
            if pushed:
                continue
            memo[start] = result
            stack.pop()
        return memo[opener]

    def scan(self, i: int, limit: int, strings: list[int]) -> int:
        """From ``i`` at depth 0: the index of the first top-level ``,`` or closer before
        ``limit`` (nested groups jumped, string offsets appended to ``strings``); -1 if none."""
        text = self.text
        while True:
            m = _STRUCT_RE.search(text, i, limit)
            if m is None:
                return -1
            k = m.start()
            ch = text[k]
            if ch == "," or ch in _CLOSERS:
                return k
            if ch in _OPENERS:
                end = self.close(k)
                if end < 0 or end >= limit:
                    return -1
                i = end + 1
            elif ch in _QUOTES:
                i = self.string_end(k, limit)
                if i < 0:
                    return -1
                strings.append(k)
            else:
                i = self.after_slash(k, limit)
                if i < 0:
                    return -1

    def classify(self, s: int, end: int,
                 lit: tuple[str, int] | None | bool = False) -> tuple[int, str]:
        """Kind of the expression ``text[s:end]``: one plain literal (_LIT), a VALUE
        concatenation ``'…?k=' + v`` (_VALUECAT), anything else (_DYN). ``lit`` = an already
        read :meth:`literal` of ``s`` (``False`` => read it here)."""
        if lit is False:
            lit = self.literal(s, end)
        if not isinstance(lit, tuple) or lit[1] > end or not _plain(lit[0]):
            return _DYN, ""
        after = self.skip(lit[1], end)
        if after >= end:
            return _LIT, lit[0]
        if self.text[after] == "+" and "?" in lit[0] and lit[0].endswith("="):
            return _VALUECAT, lit[0]
        return _DYN, ""

    def arg(self, i: int, limit: int) -> _Arg:
        """The call argument starting at ``i`` (after ``(`` or ``,``)."""
        s = self.skip(i, limit)
        strings: list[int] = []
        end = self.scan(s, limit, strings) if s < limit else -1
        if end >= 0 and self.text[end] not in ",)":
            end = -1
        lit = self.literal(s, limit)
        lead = lit[0] if lit is not None else None
        if end < 0:
            kind, content = _DYN, ""
        elif end == s:
            kind, content = _EMPTY, ""
        else:
            kind, content = self.classify(s, end, lit)
        return _Arg(s, end, kind, content, lead, tuple(strings))

    def obj(self, b: int, limit: int) -> dict[str, tuple[int, int]] | None:
        """Level-1 keys of the object literal whose ``{`` is at ``b`` => ``{key: (value_start,
        value_end)}`` (a shorthand key's value is the key itself); None when OPAQUE (spread,
        computed key, method, other token, not closed before ``limit``)."""
        text = self.text
        end = self.close(b)
        if end < 0 or end >= limit:
            return None
        keys: dict[str, tuple[int, int]] = {}
        i = b + 1
        while True:
            i = self.skip(i, end)
            if i >= end:
                return keys
            if text[i] in _QUOTES:
                lit = self.literal(i, end)
                if lit is None or not _plain(lit[0]):
                    return None
                key, key_end, shorthand = lit[0], lit[1], False
            else:
                m = _IDENT_RE.match(text, i, end)
                if m is None:
                    return None
                key, key_end, shorthand = m.group(), m.end(), True
            j = self.skip(key_end, end)
            if j < end and text[j] == ":":
                vs = self.skip(j + 1, end)
                ve = self.scan(vs, end + 1, [])
                if ve < 0 or (ve != end and text[ve] != ","):
                    return None
                keys[key] = (vs, ve)
                i = ve + 1 if ve != end else end
            elif shorthand and (j >= end or text[j] == ","):
                keys[key] = (i, key_end)
                i = j + 1
            else:
                return None

    def whole_obj(self, vs: int, ve: int) -> dict[str, tuple[int, int]] | None:
        """Keys when ``text[vs:ve]`` is exactly one non-opaque object literal, else None."""
        if vs >= ve or self.text[vs] != "{":
            return None
        end = self.close(vs)
        if end < 0 or end >= ve or self.skip(end + 1, ve) < ve:
            return None
        return self.obj(vs, ve)

    def obj_strings(self, b: int, limit: int) -> list[int]:
        """Offsets of every top-level string of the object at ``b`` (keys and values)."""
        strings: list[int] = []
        i = b + 1
        while True:
            k = self.scan(i, limit, strings)
            if k < 0 or self.text[k] != ",":
                return strings
            i = k + 1

    def value_literal(self, span: tuple[int, int]) -> str | None:
        kind, content = self.classify(*span)
        return content if kind == _LIT else None

    def stringify_keys(self, vs: int, ve: int) -> list[str]:
        """Keys of ``JSON.stringify({…})`` when that call is the whole value, else []."""
        m = _STRINGIFY_RE.match(self.text, vs, ve)
        if m is None:
            return []
        paren = m.end() - 1
        end = self.close(paren)
        if end < 0 or end >= ve or self.skip(end + 1, ve) < ve:
            return []
        b = self.skip(paren + 1, end)
        keys = self.obj(b, end) if b < end and self.text[b] == "{" else None
        return list(keys) if keys is not None else []

    def ident(self, vs: int, ve: int) -> str | None:
        value = self.text[vs:ve].strip()
        return value if _IDENT_RE.fullmatch(value) else None


# --------------------------------------------------------------------------------------------
# URL literal => (url without query/fragment, query names) or a skip reason.

_IGNORED: Final = 0
_DYNAMIC: Final = 1
_RELATIVE: Final = 2
_BAD_URL_RE: Final = re.compile(r"[\s\x00-\x1f\x7f]")


def _split_url(content: str) -> tuple[str, list[ParamItem]] | int:
    if _BAD_URL_RE.search(content):
        return _IGNORED
    if has_template_markers(content):
        return _DYNAMIC
    base = content.split("#", 1)[0].split("?", 1)[0]
    if base.startswith("/") and not base.startswith("//"):
        path = base
    elif base[:8].lower().startswith(("http://", "https://")):
        try:
            parts = urlsplit(base)
            host = parts.hostname
        except ValueError:
            return _RELATIVE
        if not host:
            return _RELATIVE
        path = parts.path
    else:
        return _RELATIVE
    if any(segment.startswith(":") for segment in path.split("/")):
        return _DYNAMIC
    return base, query_params(content, JS_PARAM_SOURCE)


# --------------------------------------------------------------------------------------------
# Anchors (bounded, no nested quantifier) and the extractor.

_K1_RE: Final = re.compile(r"(?<![\w$.])(?:(?:window|self|globalThis)\.)?fetch\s{0,16}\(")
_K2_RE: Final = re.compile(r"\.open\s{0,16}\(")
_K3_RE: Final = re.compile(r"(?<![\w$])(?:\$|jQuery)\.(ajax|getJSON|get|post)\s{0,16}\(")
_K4_RE: Final = re.compile(r"(?<![\w$])axios(?:\.(get|delete|post|put|patch))?\s{0,16}\(")
_K5_RE: Final = re.compile(r"\.(get|post|put|patch|delete)\s{0,16}\(")
_K6_RE: Final = re.compile(r"(['\"`])(/[^'\"`\\\r\n]{0,511})\1")
_K5_EXCLUDED: Final = frozenset({"$", "jQuery", "axios"})
_BODY_MEMBERS: Final = frozenset({"post", "put", "patch"})

_FD_DECL_RE: Final = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s{1,16}([A-Za-z_$][\w$]{0,63})\s{0,16}=\s{0,16}"
    r"new\s{1,16}FormData\s{0,16}\(")
_FD_ASSIGN_RE: Final = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,63})\s{0,16}=(?![=>])")
_FD_APPEND_RE: Final = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]{0,63})\s{0,16}\.\s{0,16}(?:append|set)\s{0,16}\("
    r"\s{0,16}(['\"`])([^'\"`\\\r\n]{0,512})\2")


def _receiver(text: str, dot: int) -> str:
    j = dot
    while j > 0 and dot - j < 64 and _is_ident_char(text[j - 1]):
        j -= 1
    return text[j:dot]


def _neighbour(text: str, i: int, step: int) -> str:
    """The first non-space char from ``i`` walking by ``step`` (<= 64 chars), else ``""``."""
    for _ in range(64):
        if i < 0 or i >= len(text):
            return ""
        if not text[i].isspace():
            return text[i]
        i += step
    return ""


class _Extractor:
    def __init__(self, text: str) -> None:
        self.sc = _Scanner(text)
        self.text = text
        self.found: dict[tuple[str, str], list[ParamItem]] = {}
        self.claimed: set[int] = set()
        self.call_sites = 0
        self.dynamic = 0
        self.relative = 0
        self._forms: dict[str, tuple[int, list[tuple[int, str]]]] | None = None
        self._urls: dict[str, tuple[str, list[ParamItem]] | int] = {}

    # -- helpers --------------------------------------------------------------------------
    def _limit(self, m: re.Match[str]) -> int:
        return min(self.sc.n, m.end() + MAX_CALL_WINDOW)

    def _target(self, kind: int, content: str) -> tuple[str, list[ParamItem]] | None:
        if kind not in (_LIT, _VALUECAT):
            self.dynamic += 1
            return None
        parsed = self._urls.get(content)
        if parsed is None:
            parsed = self._urls[content] = _split_url(content)
        if parsed == _DYNAMIC:
            self.dynamic += 1
        elif parsed == _RELATIVE:
            self.relative += 1
        elif isinstance(parsed, tuple):
            return parsed
        return None

    def _add(self, method: str, target: tuple[str, list[ParamItem]],
             extra: list[ParamItem]) -> None:
        bucket = self.found.setdefault((method, target[0]), [])
        bucket.extend(target[1])
        bucket.extend(extra)

    def _form_index(self) -> dict[str, tuple[int, list[tuple[int, str]]]]:
        """Bound FormData variables: declared once, never re-assigned => (declaration offset,
        [(offset, name)] of their ``append``/``set`` literal first arguments)."""
        if self._forms is not None:
            return self._forms
        index: dict[str, tuple[int, list[tuple[int, str]]]] = {}
        text = self.text
        if "FormData" in text:
            decls: dict[str, list[int]] = {}
            for m in _FD_DECL_RE.finditer(text):
                decls.setdefault(m.group(1), []).append(m.start())
            single = {name: pos[0] for name, pos in decls.items() if len(pos) == 1}
            if single:
                assigns: dict[str, int] = {}
                for m in _FD_ASSIGN_RE.finditer(text):
                    if m.group(1) in single:
                        assigns[m.group(1)] = assigns.get(m.group(1), 0) + 1
                for name, decl in single.items():
                    if assigns.get(name, 0) == 1:
                        index[name] = (decl, [])
                if index:
                    for m in _FD_APPEND_RE.finditer(text):
                        entry = index.get(m.group(1))
                        if entry is not None and "${" not in m.group(3):
                            entry[1].append((m.start(), m.group(3)))
        self._forms = index
        return index

    def _form_names(self, var: str, site: int) -> list[str]:
        entry = self._form_index().get(var)
        if entry is None:
            return []
        decl, appends = entry
        if not (decl < site and site - decl <= MAX_FORMDATA_SPAN):
            return []
        return [name for pos, name in appends if decl < pos < site]

    def _payload(self, span: tuple[int, int], site: int, *, obj: str = "",
                 stringify: str = "", form: str = "") -> list[ParamItem]:
        """Names of a body/data value: object literal => ``obj``, ``JSON.stringify({…})`` =>
        ``stringify``, bound FormData variable => ``form``; anything else => []."""
        sc = self.sc
        vs, ve = span
        names: list[str] = []
        where = ""
        keys = sc.whole_obj(vs, ve) if obj else None
        if keys is not None:
            names, where = list(keys), obj
        elif stringify and (found := sc.stringify_keys(vs, ve)):
            names, where = found, stringify
        elif form and (var := sc.ident(vs, ve)) is not None:
            names, where = self._form_names(var, site), form
        items = (make_param(name, where, JS_PARAM_SOURCE) for name in names)
        return [item for item in items if item is not None]

    def _second(self, first: _Arg, limit: int) -> tuple[int, int] | None:
        """Span of the 2nd argument when the 1st ended with ``,``."""
        if self.text[first.end] != ",":
            return None
        second = self.sc.arg(first.end + 1, limit)
        return second.start, (second.end if second.end >= 0 else limit)

    # -- sites ----------------------------------------------------------------------------
    def k1(self, m: re.Match[str]) -> None:
        sc, text = self.sc, self.text
        self.call_sites += 1
        limit = self._limit(m)
        first = sc.arg(m.end(), limit)
        self.claimed.update(first.strings)
        target = self._target(first.kind, first.content)
        if target is None:
            return
        if text[first.end] == ")":
            self._add("GET", target, [])
            return
        s2 = sc.skip(first.end + 1, limit)
        if s2 < limit and text[s2] == ")":
            self._add("GET", target, [])
            return
        keys = None
        if s2 < limit and text[s2] == "{":
            end = sc.close(s2)
            after = sc.skip(end + 1, limit) if 0 <= end < limit else limit
            if after < limit and text[after] in ",)":
                keys = sc.obj(s2, limit)
        if keys is None:  # options not an object literal, or opaque
            self.dynamic += 1
            return
        method = "GET"
        if "method" in keys:
            literal = sc.value_literal(keys["method"])
            if literal is None:
                self.dynamic += 1
                return
            method = literal.upper()
            if method not in JS_METHODS:
                return
        elif "body" in keys:
            self.dynamic += 1
            return
        extra: list[ParamItem] = []
        if "body" in keys:
            extra = self._payload(keys["body"], m.start(), stringify="body", form="form")
        self._add(method, target, extra)

    def k2(self, m: re.Match[str]) -> None:
        sc, text = self.sc, self.text
        limit = self._limit(m)
        first = sc.arg(m.end(), limit)
        self.claimed.update(first.strings)
        if first.end < 0 or text[first.end] != ",":
            return
        second = sc.arg(first.end + 1, limit)
        self.claimed.update(second.strings)
        method = first.content.upper()
        if first.kind != _LIT or method not in JS_METHODS:
            return  # window.open(url, …) and friends: not a site
        self.call_sites += 1
        target = self._target(second.kind, second.content)
        if target is not None:
            self._add(method, target, [])

    def _config(self, m: re.Match[str], *, jquery: bool) -> None:
        """``$.ajax({…})`` / ``axios({…})``."""
        sc, text = self.sc, self.text
        limit = self._limit(m)
        first = sc.arg(m.end(), limit)
        self.claimed.update(first.strings)
        s = first.start
        if s >= limit or text[s] != "{":
            self.dynamic += 1
            return
        self.claimed.update(sc.obj_strings(s, limit))
        keys = sc.whole_obj(s, first.end if first.end >= 0 else limit)
        if keys is None or "url" not in keys:
            self.dynamic += 1
            return
        target = self._target(*sc.classify(*keys["url"]))
        if target is None:
            return
        methods: set[str] = set()
        for key in ("type", "method") if jquery else ("method",):
            if key in keys:
                literal = sc.value_literal(keys[key])
                if literal is None:
                    self.dynamic += 1
                    return
                methods.add(literal.upper())
        if len(methods) > 1:
            self.dynamic += 1
            return
        method = methods.pop() if methods else "GET"
        if method not in JS_METHODS:
            return
        extra: list[ParamItem] = []
        if "data" in keys:
            if jquery:
                extra = self._payload(keys["data"], m.start(),
                                      obj="query" if method == "GET" else "form",
                                      stringify="body")
            else:
                extra = self._payload(keys["data"], m.start(), obj="body", form="form")
        self._add(method, target, extra)

    def k3(self, m: re.Match[str]) -> None:
        self.call_sites += 1
        member = m.group(1)
        if member == "ajax":
            self._config(m, jquery=True)
            return
        sc = self.sc
        limit = self._limit(m)
        first = sc.arg(m.end(), limit)
        self.claimed.update(first.strings)
        target = self._target(first.kind, first.content)
        if target is None:
            return
        method, where = ("POST", "form") if member == "post" else ("GET", "query")
        span = self._second(first, limit)
        extra = self._payload(span, m.start(), obj=where) if span is not None else []
        self._add(method, target, extra)

    def k4(self, m: re.Match[str]) -> None:
        self.call_sites += 1
        member = m.group(1)
        if member is None:
            self._config(m, jquery=False)
            return
        sc = self.sc
        limit = self._limit(m)
        first = sc.arg(m.end(), limit)
        self.claimed.update(first.strings)
        target = self._target(first.kind, first.content)
        if target is None:
            return
        extra: list[ParamItem] = []
        if member in _BODY_MEMBERS:
            span = self._second(first, limit)
            if span is not None:
                extra = self._payload(span, m.start(), obj="body", form="form")
        self._add(member.upper(), target, extra)

    def k5(self, m: re.Match[str]) -> None:
        sc = self.sc
        if _receiver(self.text, m.start()) in _K5_EXCLUDED:
            return  # K3 / K4 anchors
        limit = self._limit(m)
        lead = sc.literal(sc.skip(m.end(), limit), limit)
        if lead is None or JS_API_PREFIX_RE.match(lead[0]) is None:
            return  # not a K5 site
        self.call_sites += 1
        first = sc.arg(m.end(), limit)
        self.claimed.update(first.strings)
        target = self._target(first.kind, first.content)
        if target is None:
            return
        member = m.group(1)
        extra: list[ParamItem] = []
        if member in _BODY_MEMBERS:
            span = self._second(first, limit)
            if span is not None:
                extra = self._payload(span, m.start(), obj="body")
        self._add(member.upper(), target, extra)

    def k6(self) -> None:
        text = self.text
        for m in _K6_RE.finditer(text):
            if m.start() in self.claimed:
                continue
            content = m.group(2)
            if JS_API_PREFIX_RE.match(content) is None or "${" in content:
                continue
            if _neighbour(text, m.start() - 1, -1) == "+":
                self.dynamic += 1
                continue
            if _neighbour(text, m.end(), 1) == "+":
                kind = _VALUECAT if "?" in content and content.endswith("=") else _DYN
            else:
                kind = _LIT
            target = self._target(kind, content)
            if target is not None:
                self._add("GET", target, [])

    def run(self) -> JsExtract:
        text = self.text
        for m in _K1_RE.finditer(text):
            self.k1(m)
        for m in _K2_RE.finditer(text):
            self.k2(m)
        for m in _K3_RE.finditer(text):
            self.k3(m)
        for m in _K4_RE.finditer(text):
            self.k4(m)
        for m in _K5_RE.finditer(text):
            self.k5(m)
        self.k6()
        keys = sorted(self.found, key=lambda key: (key[1], key[0]))[:MAX_JS_ENDPOINTS_PER_FILE]
        endpoints = tuple(JsEndpoint(method, url, tuple(merge_params(self.found[(method, url)])))
                          for method, url in keys)
        return JsExtract(endpoints, self.call_sites, self.dynamic, self.relative)


def extract_js(text: str) -> JsExtract:
    """Endpoints + parameter NAMES of one JavaScript text. Total (never raises on a ``str``),
    deterministic, independent of the order in which sites are matched; no I/O."""
    if not isinstance(text, str) or not text:
        return JsExtract((), 0, 0, 0)
    return _Extractor(text).run()
