"""I168 — ffuf wordlists per stack (PLAN S6-2.1(5)).

Eight embedded files, at most 40 words each, ALL valid for ``run_ffuf``; resolution PER FILE
(``user_config_dir()/wordlists/<stack>.txt`` > embedded, no checkout tier); invalid words
dropped; an unreadable file => ``[]``; ``select_wordlist`` = ``common`` + the stacks matched in
``STACK_RULES`` order, deduplicated, capped at 80. The developer's real config dir is never
read: ``XDG_CONFIG_HOME`` points to a fresh temp dir in every test.
"""

from __future__ import annotations

import typing
from pathlib import Path

import pytest

from bughunter import assets, config
from bughunter.security.scope_guard import is_safe_read_url
from bughunter.tools.recon.external import _ffuf_word_ok
from bughunter.tools.recon.wordlists import (
    FFUF_WORDS_PER_HOST,
    STACK_RULES,
    STACKS,
    WORDLIST_MAX_WORDS,
    load_wordlist,
    select_wordlist,
)

EMBEDDED = assets.embedded_dir("wordlists")


@pytest.fixture(autouse=True)
def _xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    xdg = tmp_path / "xdg"
    xdg.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    return xdg


def _user_dir(xdg: Path) -> Path:
    d = xdg / "bughunter" / "wordlists"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _entries(path: Path) -> list[str]:
    lines = (line.strip() for line in path.read_text(encoding="utf-8").splitlines())
    return [w for w in lines if w and not w.startswith("#")]


# --- constants and AssetKind ----------------------------------------------------------------


def test_constants_are_frozen() -> None:
    assert STACKS == ("common", "php", "wordpress", "java", "dotnet", "node", "python", "api")
    assert [s for s, _ in STACK_RULES] == list(STACKS[1:])
    assert dict(STACK_RULES) == {
        "php": ("php", "laravel", "symfony", "drupal", "joomla"),
        "wordpress": ("wordpress",),
        "java": ("java", "tomcat", "spring", "jsp", "jetty", "jboss", "weblogic"),
        "dotnet": ("asp.net", "iis", ".net"),
        "node": ("node.js", "express", "next.js", "nuxt"),
        "python": ("python", "django", "flask", "fastapi"),
        "api": ("swagger", "graphql", "openapi"),
    }
    assert (WORDLIST_MAX_WORDS, FFUF_WORDS_PER_HOST) == (40, 80)


def test_asset_kind_contains_wordlists() -> None:
    assert typing.get_args(assets.AssetKind) == ("models", "skills", "wordlists")


def test_wordlists_dirs_are_user_then_embedded_never_checkout(
        _xdg: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout = tmp_path / "checkout-models"
    checkout.mkdir()
    monkeypatch.setattr(config, "checkout_models_dir", lambda: checkout)
    user = _user_dir(_xdg)
    dirs = assets.asset_dirs("wordlists")
    assert [(d.origin, d.path) for d in dirs] == [("user", user), ("embedded", EMBEDDED)]


# --- embedded files -------------------------------------------------------------------------


def test_exactly_the_eight_embedded_files() -> None:
    assert EMBEDDED.is_dir()
    assert sorted(p.name for p in EMBEDDED.iterdir() if not p.name.startswith("__")) == sorted(
        f"{s}.txt" for s in STACKS)


@pytest.mark.parametrize("stack", STACKS)
def test_embedded_file_is_short_valid_and_read_only(stack: str) -> None:
    entries = _entries(EMBEDDED / f"{stack}.txt")
    assert 1 <= len(entries) <= WORDLIST_MAX_WORDS
    assert len(set(entries)) == len(entries)
    for word in entries:
        assert _ffuf_word_ok(word), word                    # run_ffuf's own word rule
        assert is_safe_read_url(f"https://h.example/{word}"), word  # never action-shaped
    assert load_wordlist(stack) == entries  # every line survives: nothing invalid shipped


# --- load_wordlist ----------------------------------------------------------------------------


@pytest.mark.parametrize("stack", ["ruby", "Common", "../common", "common.txt", ""])
def test_unknown_stack_raises(stack: str) -> None:
    with pytest.raises(ValueError):
        load_wordlist(stack)


def test_user_file_replaces_the_embedded_one_per_file(_xdg: Path) -> None:
    (_user_dir(_xdg) / "php.txt").write_text(
        "# my list\n\n  admin.php  \nfoo\nfoo\n../etc\na/./b\na/../b\n.\nx y\nx?y\n%2e%2e\n"
        "a\\b\n/abs\nok/dir/\n.env\nfoo~1\n" + "z" * 257 + "\n",
        encoding="utf-8")
    assert load_wordlist("php") == ["admin.php", "foo", "ok/dir/", ".env", "foo~1"]
    assert load_wordlist("java") == _entries(EMBEDDED / "java.txt")  # not overridden


def test_user_file_is_capped_at_forty_valid_words(_xdg: Path) -> None:
    words = [f"w{i}" for i in range(60)]
    (_user_dir(_xdg) / "api.txt").write_text("bad word\n" + "\n".join(words), encoding="utf-8")
    assert load_wordlist("api") == words[:WORDLIST_MAX_WORDS]


def test_unreadable_user_file_is_empty_not_a_fallback(_xdg: Path) -> None:
    (_user_dir(_xdg) / "node.txt").write_bytes(b"ok\n\xff\xfe\n")
    assert load_wordlist("node") == []


def test_a_directory_is_not_a_wordlist_file(_xdg: Path) -> None:
    (_user_dir(_xdg) / "python.txt").mkdir()
    assert load_wordlist("python") == _entries(EMBEDDED / "python.txt")


def test_empty_user_file_wins(_xdg: Path) -> None:
    (_user_dir(_xdg) / "common.txt").write_text("# nothing\n", encoding="utf-8")
    assert load_wordlist("common") == []


# --- select_wordlist ------------------------------------------------------------------------


def test_no_tech_is_common_only() -> None:
    assert select_wordlist([]) == (["common"], load_wordlist("common"))


def test_php_wordpress() -> None:
    stacks, words = select_wordlist(["PHP", "WordPress"])
    assert stacks == ["common", "php", "wordpress"]
    expected = list(dict.fromkeys([*load_wordlist("common"), *load_wordlist("php"),
                                   *load_wordlist("wordpress")]))[:FFUF_WORDS_PER_HOST]
    assert words == expected


@pytest.mark.parametrize(("tech", "stacks"), [
    (["Swagger UI", "Java"], ["common", "java", "api"]),           # STACK_RULES order
    (["JavaScript"], ["common", "java"]),                           # accepted false positive
    (["Microsoft ASP.NET", "IIS:10.0"], ["common", "dotnet"]),
    (["Express", "Next.js"], ["common", "node"]),
    (["Django", "Python:3.12"], ["common", "python"]),
    (["Laravel"], ["common", "php"]),
    (["nginx", "Bootstrap"], ["common"]),
])
def test_stack_rules_by_substring(tech: list[str], stacks: list[str]) -> None:
    assert select_wordlist(tech)[0] == stacks


def test_words_are_deduplicated_in_stack_order_and_capped(_xdg: Path) -> None:
    user = _user_dir(_xdg)
    for stack in STACKS:
        (user / f"{stack}.txt").write_text(
            "\n".join(["shared", *(f"{stack}-{i}" for i in range(39))]), encoding="utf-8")
    every = ["PHP", "WordPress", "Tomcat", "IIS", "Node.js", "Flask", "GraphQL"]
    stacks, words = select_wordlist(every)
    assert stacks == list(STACKS)
    assert len(words) == FFUF_WORDS_PER_HOST
    assert words[:41] == ["shared", *(f"common-{i}" for i in range(39)), "php-0"]
    assert words.count("shared") == 1
    assert words[-1] == "wordpress-0"  # 40 common + 39 new php + 1
    assert select_wordlist(every) == (stacks, words)  # deterministic
