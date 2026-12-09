"""S4-9a — model-card tariff and exact cost arithmetic (PLAN §S4.18.2, I93, I94).

* I93: the ``tariff`` of a card is optional, strict (exact keys, no duplicate; an amount is a
  QUOTED decimal without a leading zero — anything unquoted, a YAML integer included, a sign,
  an exponent, a blank are refused), its errors name the KEY and
  never the value; an absent tariff leaves the card exactly as before and is never 0; no
  shipped card carries one;
* I94: pico-unit integers only — known vectors, no rounding, no drift, no float anywhere (AST).

Hermetic: ``tmp_path`` only, sockets refused.
"""

from __future__ import annotations

import ast
import random
from collections.abc import Iterator
from dataclasses import fields, replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from _unattended_rig import CARD, no_network
from bughunter.llm import load_model_card, model_card
from bughunter.llm.cost import call_cost, reserve_cost
from bughunter.llm.model_card import ModelCard, ModelCardError, Tariff
from bughunter.llm.routing import RoutingError, load_phase_routing
from bughunter.runner import config as runner_config
from bughunter.security.cost import micro_ceil, micro_units, valid_currency

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "bughunter"
TARIFF = 'tariff:\n  currency: EUR\n  input_per_mtok: "0.25"\n  output_per_mtok: "1.00"\n'
SECRET = "73519.246"          # a price no message may ever echo


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from no_network(monkeypatch)


def card_file(tmp_path: Path, extra: str = "", name: str = "card.yaml") -> Path:
    path = tmp_path / name
    path.write_text(Path(CARD).read_text(encoding="utf-8") + extra, encoding="utf-8")
    return path


def load(tmp_path: Path, extra: str = "") -> ModelCard:
    return load_model_card(card_file(tmp_path, extra))


def with_tariff(**over: str) -> str:
    """A tariff block; ``over`` maps a key to its RAW YAML text ('' drops the key)."""
    raw = {"currency": "EUR", "input_per_mtok": '"0.25"', "output_per_mtok": '"1.00"'}
    raw.update(over)
    return "tariff:\n" + "".join(f"  {k}: {v}\n" for k, v in raw.items() if v)


# --- I93: grammar --------------------------------------------------------------------------------

GOOD = [("0", 0), ("0.0", 0), ("0.25", 250_000), ("1.00", 1_000_000), ("0.000001", 1),
        ("999999.999999", 999_999_999_999), ("12.5", 12_500_000), ("3", 3_000_000),
        ("10", 10_000_000), ("999999", 999_999_000_000)]
BAD: list[Any] = [
    0, 3, 5, 10, 999_999, "000001", "010", "00", "00.5", "08", "01.5", "1:30", "0b11", "0o10",
    0.25, 1.0, 0.0, float("nan"), float("inf"), True, False, None, [], {}, b"1", -1, 1_000_000,
    "", " ", "1 ", " 1", "1\n", "\n1", "+1", "-1", "-0", "1e3", "1E3", ".5", "1.", "1..2",
    "~", "true", "2026-12-02", "1,5",
    "1.0000000", "1000000", "0x10", "1_000", "inf", "nan", "٣", "１", "1.٣", "0.25 EUR",
]


@pytest.mark.parametrize(("value", "micro"), GOOD)
def test_amounts_are_exact_micro_units(value: object, micro: int) -> None:
    got = micro_units(value)
    assert got == micro and type(got) is int


@pytest.mark.parametrize("value", BAD, ids=repr)
def test_anything_else_is_not_an_amount(value: object) -> None:
    with pytest.raises(ValueError) as info:
        micro_units(value)
    assert str(info.value) == (                              # a FIXED text
        'not an amount: quote the amount as a decimal string, e.g. "0.25"')


def test_a_refused_amount_is_never_echoed() -> None:
    with pytest.raises(ValueError) as info:
        micro_units(f"-{SECRET}")
    assert SECRET not in str(info.value)


@pytest.mark.parametrize(("value", "ok"), [
    ("EUR", True), ("USD", True), ("eur", False), ("EU", False), ("EURO", False),
    ("EUR\n", False), ("É" * 3, False), ("E R", False), ("", False), (None, False),
    (123, False), (b"EUR", False)])
def test_currency_is_three_uppercase_ascii_letters(value: object, ok: bool) -> None:
    assert valid_currency(value) is ok


# --- I93: the card ------------------------------------------------------------------------------

def test_a_tariff_is_loaded_in_micro_units(tmp_path: Path) -> None:
    assert load(tmp_path, TARIFF).tariff == Tariff("EUR", 250_000, 1_000_000)
    assert load(tmp_path, with_tariff(input_per_mtok='"3"', output_per_mtok="'0.5'")
                ).tariff == Tariff("EUR", 3_000_000, 500_000)


def test_an_absent_or_null_tariff_is_the_card_of_before_never_zero(tmp_path: Path) -> None:
    plain = load_model_card(CARD)
    assert plain.tariff is None and fields(ModelCard)[-1].name == "tariff"
    assert load(tmp_path, "tariff: null\n") == plain
    assert load(tmp_path, "tariff:\n") == plain
    assert replace(load(tmp_path, TARIFF), tariff=None) == plain
    free = load(tmp_path, with_tariff(input_per_mtok='"0"', output_per_mtok='"0"'))
    assert free.tariff == Tariff("EUR", 0, 0) and free != plain     # explicit 0 != absent


def test_a_misspelt_tariff_key_is_still_ignored_so_the_card_is_untariffed(
        tmp_path: Path) -> None:
    assert load(tmp_path, TARIFF.replace("tariff:", "tarif:")).tariff is None   # F2


@pytest.mark.parametrize(("block", "key"), [
    (with_tariff(input_per_mtok="0.25"), "tariff.input_per_mtok"),            # YAML float
    (with_tariff(output_per_mtok="1.0"), "tariff.output_per_mtok"),
    (with_tariff(input_per_mtok="true"), "tariff.input_per_mtok"),
    (with_tariff(input_per_mtok="-1"), "tariff.input_per_mtok"),
    (with_tariff(input_per_mtok='"-1"'), "tariff.input_per_mtok"),
    (with_tariff(input_per_mtok='"+1"'), "tariff.input_per_mtok"),
    (with_tariff(output_per_mtok='"1e3"'), "tariff.output_per_mtok"),
    (with_tariff(output_per_mtok="1e3"), "tariff.output_per_mtok"),           # YAML 1.1 str
    (with_tariff(output_per_mtok='" 1"'), "tariff.output_per_mtok"),
    (with_tariff(output_per_mtok="1000000"), "tariff.output_per_mtok"),       # unquoted
    (with_tariff(output_per_mtok='"1000000"'), "tariff.output_per_mtok"),     # 7 digits
    (with_tariff(output_per_mtok='"010"'), "tariff.output_per_mtok"),         # leading zero
    (with_tariff(output_per_mtok="null"), "tariff.output_per_mtok"),
    (with_tariff(input_per_mtok="[1]"), "tariff.input_per_mtok"),
    (with_tariff(currency="eur"), "tariff.currency"),
    (with_tariff(currency="EURO"), "tariff.currency"),
    (with_tariff(currency="null"), "tariff.currency"),
    (with_tariff(currency=""), "tariff.currency"),                            # missing
    (with_tariff(input_per_mtok=""), "tariff.input_per_mtok"),
    (with_tariff(output_per_mtok=""), "tariff.output_per_mtok"),
    (with_tariff(cached_per_mtok='"0.01"'), "cached_per_mtok"),               # unknown
    (with_tariff() + "  1: 2\n", "unknown key"),
    (with_tariff() + '  input_per_mtok: "0.25"\n', "input_per_mtok"),         # duplicate
    (with_tariff() + "  ? [a, b]\n  : 1\n", ""),
    ("tariff: 3\n", "tariff"), ("tariff: []\n", "tariff"), ("tariff: ''\n", "tariff"),
    ("tariff: 0\n", "tariff"), ("tariff: false\n", "tariff"), ("tariff: {}\n", "tariff"),
])
def test_a_bad_tariff_is_refused_naming_the_key(tmp_path: Path, block: str, key: str) -> None:
    with pytest.raises((ModelCardError, yaml.YAMLError)) as info:
        load(tmp_path, block)
    assert key in str(info.value)


@pytest.mark.parametrize("raw", [SECRET, f'"-{SECRET}"', f'" {SECRET}"', f"[{SECRET}]",
                                 f'"{SECRET}e2"'])
@pytest.mark.parametrize("key", ["input_per_mtok", "output_per_mtok", "currency"])
def test_no_message_ever_carries_the_value(tmp_path: Path, key: str, raw: str) -> None:
    with pytest.raises(ModelCardError) as info:
        load(tmp_path, with_tariff(**{key: raw}))
    assert SECRET not in str(info.value) and info.value.__cause__ is None
    if key != "currency":
        assert "quote the amount" in str(info.value)


# --- I93 (v1.25.2): only a quoted string, through a real YAML load ----------------------------

UNQUOTED = ["010", "1:30", "1_000", "0x10", "0b11", "0o10", "5", "0", "0.25", "08", "089", "1.0",
            "00.5", "1e3", "1.5e3", "-5", "+5", "999999", "true", "~", "null", "", "2026-12-02",
            "2026-12-02T10:00:00Z", '!!int "5"', '!!float "0.25"', "! 010", "!!str 010",
            "!!binary NQ==", ".inf", ".nan", "[1]", "{a: 1}"]


def amount_error(key: str) -> str:
    return (f"'tariff.{key}' must be a quoted decimal string, e.g. \"0.25\" "
            "(quote the amount)")


@pytest.mark.parametrize("key", ["input_per_mtok", "output_per_mtok"])
@pytest.mark.parametrize("raw", UNQUOTED, ids=repr)
def test_raw_yaml_that_is_not_a_quoted_amount_is_refused(
        tmp_path: Path, key: str, raw: str) -> None:
    other = "output_per_mtok" if key == "input_per_mtok" else "input_per_mtok"
    block = f'tariff:\n  currency: EUR\n  {other}: "1"\n  {key}: {raw}\n'
    with pytest.raises(ModelCardError) as info:
        load(tmp_path, block)
    assert str(info.value) == amount_error(key)              # so never the value
    assert info.value.__cause__ is None and info.value.__suppress_context__


@pytest.mark.parametrize(("raw", "micro"), [
    ("!!str 10", 10_000_000), ("!!str 0.25", 250_000), ("'0.25'", 250_000),
    ("|-\n    0.25", 250_000), (">-\n    12", 12_000_000), ("*price", 250_000),
    ('"0"', 0), ('"0.0"', 0)], ids=repr)
def test_a_string_scalar_is_read_in_base_ten_whatever_its_style(
        tmp_path: Path, raw: str, micro: int) -> None:
    card = load(tmp_path, 'anchor: &price "0.25"\n' + with_tariff(input_per_mtok=raw))
    assert card.tariff == Tariff("EUR", micro, 1_000_000)


def test_a_block_that_keeps_its_newline_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ModelCardError) as info:
        load(tmp_path, with_tariff(input_per_mtok="|\n    0.25"))
    assert str(info.value) == amount_error("input_per_mtok")


def test_no_plain_scalar_of_the_grammar_is_ever_loaded_as_a_string() -> None:
    """Why ``str`` alone proves the quotes: under the three loaders in use, a plain scalar of
    the grammar is an ``int`` or a ``float``."""
    rng = random.Random(20251202)
    plain = [str(n) for n in range(1000)] + [
        f"{rng.randrange(10**rng.randint(1, 6))}" for _ in range(1000)] + [
        f"{rng.randrange(10**rng.randint(1, 6))}.{''.join(rng.choices('0123456789', k=k))}"
        for k in (1, 2, 3, 4, 5, 6) for _ in range(300)] + ["0.0", "0.000000", "999999.999999"]
    assert all(micro_units(text) >= 0 for text in plain)     # all inside the grammar
    doc = "".join(f"- {text}\n" for text in plain)
    for loader in (yaml.SafeLoader, model_card._UniqueKeyLoader, runner_config._UniqueKeyLoader):
        values = yaml.load(doc, Loader=loader)
        assert len(values) == len(plain)
        assert {type(v) for v in values} == {int, float}


def test_a_duplicate_key_message_carries_no_value(tmp_path: Path) -> None:
    with pytest.raises(ModelCardError) as info:
        load(tmp_path, with_tariff() + f'  input_per_mtok: "{SECRET}"\n')
    assert "duplicate key 'input_per_mtok'" in str(info.value)
    assert SECRET not in str(info.value)
    with pytest.raises(ModelCardError) as info:
        load(tmp_path, with_tariff() + f'  "{SECRET} {SECRET}": 1\n')       # an odd KEY
    assert SECRET not in str(info.value)


def test_duplicates_are_refused_only_when_a_tariff_is_present(tmp_path: Path) -> None:
    dup = "temperature: 0.9\n"                                # already in the card
    assert load(tmp_path, dup).temperature == 0.9              # unchanged: last one wins
    for block in (TARIFF, "tariff: null\n"):
        with pytest.raises(ModelCardError, match="duplicate key 'temperature'"):
            load(tmp_path, dup + block)
    with pytest.raises(ModelCardError, match="duplicate key 'tariff'"):
        load(tmp_path, TARIFF + "tariff: null\n")             # never silently untariffed
    with pytest.raises(ModelCardError, match="duplicate key 'tariff'"):
        load(tmp_path, with_tariff() + with_tariff(output_per_mtok='"0"'))


def test_one_id_means_one_tariff(tmp_path: Path) -> None:
    card_file(tmp_path, TARIFF, "a.yaml")
    card_file(tmp_path, with_tariff(output_per_mtok='"2.00"'), "b.yaml")
    routing = tmp_path / "routing.yaml"
    routing.write_text("kind: routing\nversion: 1\nphases:\n  surface: a.yaml\n  hunt: b.yaml\n"
                       "  validate: a.yaml\n", encoding="utf-8")
    with pytest.raises(RoutingError, match="share the id"):
        load_phase_routing(routing)


def test_every_shipped_card_carries_a_real_usd_tariff() -> None:
    # Every cloud call is paid, so every shipped Claude card is countable under a cost cap.
    # The amounts are the REAL Anthropic list prices; each card dates them and says to verify
    # live prices before relying on them (a price is never silently trusted as current).
    cards = sorted((REPO / "models").glob("*.yaml"))   # top level only: what doctor scans
    assert len(cards) == 3  # Claude-only: opus / sonnet / haiku
    for path in cards:
        text = path.read_text(encoding="utf-8")
        tariff = load_model_card(path).tariff
        assert tariff is not None and tariff.currency == "USD", path
        assert tariff.input_micro > 0 and tariff.output_micro > 0, path
        assert "list price" in text and "Verify at" in text, path


# --- I94: exact arithmetic ---------------------------------------------------------------------

EUR = Tariff("EUR", 250_000, 1_000_000)


@pytest.mark.parametrize(("tariff", "prompt", "completion", "picos"), [
    (EUR, 0, 0, 0),
    (EUR, 1, 0, 250_000),                             # 0.25 per Mtok => 0.25 micro-unit
    (EUR, 0, 1, 1_000_000),
    (EUR, 1_000_000, 0, 250_000_000_000),             # 0.25 unit
    (EUR, 6000, 1024, 6000 * 250_000 + 1024 * 1_000_000),
    (Tariff("EUR", 1, 3), 1, 1, 4),                   # one pico-unit resolution
    (Tariff("EUR", 999_999_999_999, 0), 999_999, 7, 999_999_999_999 * 999_999),
    (Tariff("EUR", 0, 0), 10**9, 10**9, 0),
])
def test_known_vectors(tariff: Tariff, prompt: int, completion: int, picos: int) -> None:
    got = call_cost(tariff, prompt, completion)
    assert got == picos and type(got) is int


def test_a_million_one_token_calls_cost_exactly_a_million_tokens() -> None:
    third = Tariff("EUR", micro_units("0.333333"), micro_units("0.000001"))
    total = 0
    for _ in range(10**6):
        total += call_cost(third, 1, 1)
    assert total == call_cost(third, 10**6, 10**6) == 333_334 * 10**6


@pytest.mark.parametrize("bad", [-1, True, 1.0, "1", None])
def test_tokens_and_prices_are_plain_non_negative_integers(bad: Any) -> None:
    for args in ((EUR, bad, 0), (EUR, 0, bad), (Tariff("EUR", bad, 0), 1, 1),
                 (Tariff("EUR", 0, bad), 1, 1)):
        with pytest.raises(ValueError, match="non-negative integers"):
            call_cost(*args)


def test_the_reserve_is_the_cards_worst_case_and_needs_a_tariff(tmp_path: Path) -> None:
    card = load(tmp_path, TARIFF)
    assert reserve_cost(card) == (card.kv_cache_budget_tokens * 250_000
                                  + card.max_output_tokens * 1_000_000)
    assert reserve_cost(replace(card, tariff=Tariff("EUR", 0, 0))) == 0   # explicit zero
    with pytest.raises(ValueError, match="no tariff"):
        reserve_cost(load_model_card(CARD))                               # never 0
    with pytest.raises(ValueError):
        reserve_cost(replace(card, kv_cache_budget_tokens=-6000))


@pytest.mark.parametrize(("picos", "micro"), [
    (0, 0), (1, 1), (999_999, 1), (1_000_000, 1), (1_000_001, 2), (10**24 + 1, 10**18 + 1)])
def test_a_displayed_spend_is_rounded_up(picos: int, micro: int) -> None:
    assert micro_ceil(picos) == micro


@pytest.mark.parametrize("rel", ["llm/cost.py", "security/cost.py"])
def test_ast_no_float_ever_touches_an_amount(rel: str) -> None:
    tree = ast.parse((SRC / rel).read_text(encoding="utf-8"))
    floats = [ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Call)
              and isinstance(n.func, ast.Name) and n.func.id in {"float", "round"}]
    assert floats == (["float(self.clock())"] if rel.startswith("security") else [])
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Div), ast.dump(node)
        assert not (isinstance(node, ast.Constant) and isinstance(node.value, float))
        if isinstance(node, ast.Import | ast.ImportFrom):
            names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
            assert not any("decimal" in n or "fractions" in n for n in names), names


def test_ast_the_cost_meter_depends_on_capstore_only() -> None:
    tree = ast.parse((SRC / "security" / "cost.py").read_text(encoding="utf-8"))
    local = {(n.level, n.module, tuple(a.name for a in n.names)) for n in ast.walk(tree)
             if isinstance(n, ast.ImportFrom)
             and (n.level or (n.module or "").startswith("bughunter"))}
    assert local == {(1, None, ("capstore",))}
