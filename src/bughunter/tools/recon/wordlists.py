"""ffuf wordlists per stack (S6-2.1(5)): DETERMINISTIC, NON-LLM selection from httpx ``tech``.

Eight closed stacks, one ``<stack>.txt`` each, resolved PER FILE (unlike the skills tree): the
first folder of ``asset_dirs("wordlists")`` (``user_config_dir()/wordlists`` then the copy
embedded in the package; no checkout tier) holding ``<stack>.txt`` wins. Every word must pass
:func:`run_ffuf`'s word rule (``FFUF_WORD_RE`` fullmatch, no ``.``/``..`` segment) and at most
``WORDLIST_MAX_WORDS`` are kept per file, a user file included. Contents are generic discovery
path names, never a payload.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from bughunter import assets

from .external import FFUF_WORD_MAX, FFUF_WORD_RE

STACKS: Final = ("common", "php", "wordpress", "java", "dotnet", "node", "python", "api")
# A stack is selected when one of its substrings is contained in a lowercased tech name
# (hyp. 392: false positives such as "javascript" => java are accepted, the lists are small).
STACK_RULES: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("php", ("php", "laravel", "symfony", "drupal", "joomla")),
    ("wordpress", ("wordpress",)),
    ("java", ("java", "tomcat", "spring", "jsp", "jetty", "jboss", "weblogic")),
    ("dotnet", ("asp.net", "iis", ".net")),
    ("node", ("node.js", "express", "next.js", "nuxt")),
    ("python", ("python", "django", "flask", "fastapi")),
    ("api", ("swagger", "graphql", "openapi")),
)
WORDLIST_MAX_WORDS: Final = 40
FFUF_WORDS_PER_HOST: Final = 80


def _word_ok(word: str) -> bool:
    """``run_ffuf``'s word rule: ``FFUF_WORD_RE`` fullmatch, no ``.``/``..`` segment (and its
    ``FFUF_WORD_MAX`` length bound)."""
    return (len(word) <= FFUF_WORD_MAX and FFUF_WORD_RE.fullmatch(word) is not None
            and not any(seg in (".", "..") for seg in word.split("/")))


def load_wordlist(stack: str) -> list[str]:
    """The words of ``<stack>.txt`` from the FIRST wordlists folder holding it (user >
    embedded). UTF-8; an unreadable / undecodable file => ``[]`` (no fallback to the next
    folder). Lines are stripped; blank and ``#`` lines skipped; invalid words dropped;
    duplicates dropped (file order kept); the first ``WORDLIST_MAX_WORDS`` kept.
    A stack outside :data:`STACKS` => ``ValueError``."""
    if stack not in STACKS:
        raise ValueError(f"unknown wordlist stack: {stack!r}")
    name = f"{stack}.txt"
    for folder in assets.asset_dirs("wordlists"):
        path = folder.path / name
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return []
        words: list[str] = []
        seen: set[str] = set()
        for line in text.splitlines():
            word = line.strip()
            if not word or word.startswith("#") or word in seen or not _word_ok(word):
                continue
            seen.add(word)
            words.append(word)
            if len(words) == WORDLIST_MAX_WORDS:
                break
        return words
    return []


def select_wordlist(tech: Sequence[str]) -> tuple[list[str], list[str]]:
    """``(stacks used, words)`` for a host whose httpx ``tech`` is given: ``common`` first,
    then every :data:`STACK_RULES` stack matched, in that order; the words are their
    :func:`load_wordlist` concatenated, deduplicated (first occurrence) and capped at
    ``FFUF_WORDS_PER_HOST``. Deterministic for constant files."""
    lowered = [x.lower() for x in tech]
    stacks = ["common"]
    stacks += [stack for stack, needles in STACK_RULES
               if any(needle in item for needle in needles for item in lowered)]
    words: dict[str, None] = {}
    for stack in stacks:
        for word in load_wordlist(stack):
            words.setdefault(word, None)
    return stacks, list(words)[:FFUF_WORDS_PER_HOST]


__all__ = [
    "FFUF_WORDS_PER_HOST", "STACKS", "STACK_RULES", "WORDLIST_MAX_WORDS", "load_wordlist",
    "select_wordlist",
]
