"""S18-ESCALATION-REGISTRY — the escalation record (PLAN « Incrément S18-ESCALATION-REGISTRY »,
§S18.2–§S18.3; I596 frozen schema, I597 benign by construction).

Pure: no I/O, no clock. Synthetic, benign data only (``*.example`` hosts); the "secrets" seeded
in the benign test are fake literals made up for the test.
"""

from __future__ import annotations

import dataclasses
import json
import unicodedata
from collections.abc import Callable
from enum import StrEnum
from typing import Any

import pytest

from bughunter.escalation.record import (
    ASK,
    DEFAULT_PENDING,
    FAMILY_OF,
    MAX_ASK_CHARS,
    SCHEMA,
    EscalationRecord,
    Family,
    PendingBehavior,
    ReasonCode,
    Resolution,
    State,
    Subject,
    Trigger,
    TriggerSource,
    from_json_dict,
    make_record,
    make_resolution,
    record_id,
    to_json_dict,
)
from bughunter.tools.safety import redact_observation_text

TS = "2026-12-15T10:00:00.123Z"
TS2 = "2026-12-16T08:30:00.000Z"
KEY = "scope?:demo.example:other.example"
KEY_ID = "esc_6d9ac33e5f3d840344369ce5"  # sha256(KEY)[:24], pinned literal (hyp. 748)

# §S18.3, verbatim: code -> (family, ask, default pending behaviour)
TABLE: dict[str, tuple[str, str, str]] = {
    "AUTH_SIGNUP_BLOCKED": (
        "ACCESS", "Fournir un compte de test : l'inscription est bloquée", "PASSIVE_ONLY"),
    "AUTH_SECOND_ACCOUNT_NEEDED": (
        "ACCESS", "Fournir un 2e compte de test (victime) pour le test inter-comptes",
        "SKIP_LEAD"),
    "AUTH_MFA_OR_SESSION_EXPIRED": (
        "ACCESS", "Renouveler la session de l'identité de test (MFA ou session expirée)",
        "FREEZE_IDENTITY"),
    "FRICTION_CAPTCHA_OR_WAF_CHALLENGE": (
        "ACCESS", "Résoudre le challenge (CAPTCHA / WAF) ou autoriser un contournement",
        "QUARANTINE_ORIGIN"),
    "ACCESS_ENV_OR_SECRET_MISSING": (
        "ACCESS", "Fournir l'accès requis (VPN / IP / certificat / en-tête)",
        "QUARANTINE_ORIGIN"),
    "RISK_DESTRUCTIVE_OR_SHARED_WRITE": (
        "RISK", "Autoriser l'écriture (action destructive ou donnée partagée) ou l'écarter",
        "SKIP_LEAD"),
    "RISK_HIGH_IMPACT_PROOF": (
        "RISK", "Valider avant de poursuivre la preuve à fort impact", "HOLD_FINDING"),
    "RISK_AVAILABILITY_OR_RATE_LIMIT": (
        "RISK", "Autoriser la reprise ou un débit supérieur sur cette origine",
        "QUARANTINE_ORIGIN"),
    "RISK_FINANCIAL_TRANSACTION": (
        "RISK", "Fournir un staging ou une carte de test (transaction financière)", "SKIP_LEAD"),
    "SCOPE_AMBIGUOUS_ASSET": (
        "SCOPE", "Trancher le scope : IN_SCOPE (ajouter à scope.json) ou OUT_OF_SCOPE",
        "SKIP_LEAD"),
    "SCOPE_EXCLUSION_GRAY_ZONE": (
        "SCOPE", "Confirmer l'éligibilité de cet actif (zone grise des exclusions)",
        "PASSIVE_ONLY"),
    "SCOPE_AUTOMATION_POLICY_CONFLICT": (
        "SCOPE",
        "Ajuster la config ou passer en manuel (conflit avec la politique d'automatisation)",
        "PAUSE_TARGET"),
    "LOGIC_INTENDED_BEHAVIOR_UNCLEAR": (
        "LOGIC", "Comportement voulu ? Confirmer si c'est le fonctionnement prévu", "SKIP_LEAD"),
    "LOGIC_HIGH_COST_DEEP_DIVE": (
        "LOGIC", "Creuser ou non : approfondissement coûteux à arbitrer", "SKIP_LEAD"),
    "REPORT_PII_OR_TRIAGE_REVIEW": (
        "REPORT", "Relecture avant rapport (données personnelles ou triage)", "HOLD_FINDING"),
}
ROOT_KEYS = {"schema", "id", "ts", "reason_code", "family", "target", "subject", "trigger",
             "ask", "pending_behavior", "state", "resolution", "dedup_key"}
SUBJECT_KEYS = {"host", "origin", "endpoint_id", "lead_key", "finding_id", "identity"}
TRIGGER_KEYS = {"source", "raw_ref", "seq"}
RESOLUTION_KEYS = {"actor", "note", "ts"}


def rec(**over: Any) -> EscalationRecord:
    """A valid OPEN SCOPE_AMBIGUOUS_ASSET record; keyword overrides of make_record."""
    args: dict[str, Any] = {
        "target": "demo.example", "subject": Subject(host="other.example"),
        "trigger": Trigger(TriggerSource.notebook, raw_ref="leads.json"),
        "dedup_key": KEY, "ts": TS}
    args.update(over)
    code = args.pop("reason_code", ReasonCode.SCOPE_AMBIGUOUS_ASSET)
    return make_record(code, **args)


def resolved(state: State = State.resolved, note: str = "added to scope.json") -> EscalationRecord:
    return dataclasses.replace(rec(), state=state, resolution=Resolution("analyst_1", note, TS2))


def full() -> EscalationRecord:
    return rec(reason_code=ReasonCode.AUTH_MFA_OR_SESSION_EXPIRED,
               subject=Subject(host="app.example", origin="https://app.example:8443",
                               endpoint_id="ep_0123", lead_key="lead:app.example:/x",
                               finding_id="fd_1a2b3c4d5e6f708192a3b4c5", identity="A"),
               trigger=Trigger(TriggerSource.probe, raw_ref="raw/probe/0001.req", seq=7),
               dedup_key="mfa:demo.example:A")


# --- I596 frozen schema ----------------------------------------------------------------------

def _members(cls: type[StrEnum]) -> list[str]:
    return [m.name for m in cls]


def test_i596_enums_are_the_frozen_literals() -> None:
    assert SCHEMA == "bughunter/escalation@1"
    assert _members(Family) == ["ACCESS", "RISK", "SCOPE", "LOGIC", "REPORT"]
    assert _members(ReasonCode) == list(TABLE)
    assert _members(PendingBehavior) == ["SKIP_LEAD", "QUARANTINE_ORIGIN", "FREEZE_IDENTITY",
                                         "PAUSE_TARGET", "HALT_GLOBAL", "PASSIVE_ONLY",
                                         "HOLD_FINDING"]
    assert _members(TriggerSource) == ["http", "guard", "probe", "campaign", "recon", "notebook"]
    assert _members(State) == ["open", "acked", "resolved", "dismissed"]
    for cls in (Family, ReasonCode, PendingBehavior, TriggerSource, State):
        assert issubclass(cls, StrEnum)
        assert all(m.value == m.name for m in cls), cls


def test_i596_table_is_the_frozen_literals() -> None:
    assert set(FAMILY_OF) == set(ASK) == set(DEFAULT_PENDING) == set(ReasonCode)
    assert len(ReasonCode) == 15
    assert {c.value: (FAMILY_OF[c].value, ASK[c], DEFAULT_PENDING[c].value)
            for c in ReasonCode} == TABLE
    assert DEFAULT_PENDING[ReasonCode.SCOPE_AMBIGUOUS_ASSET] is PendingBehavior.SKIP_LEAD


@pytest.mark.parametrize("code", list(ReasonCode))
def test_i596_ask_is_bounded_plain_and_a_scrubber_fixed_point(code: ReasonCode) -> None:
    ask = ASK[code]
    assert 1 <= len(ask) <= MAX_ASK_CHARS == 200
    assert redact_observation_text(ask) == ask
    assert unicodedata.is_normalized("NFC", ask)
    assert all(ch == " " for ch in ask if ch.isspace())  # U+0020 only
    assert "’" not in ask and " " not in ask  # apostrophe U+0027 only


def test_i596_json_key_sets() -> None:
    doc = to_json_dict(rec())
    assert set(doc) == ROOT_KEYS and doc["schema"] == SCHEMA
    assert set(doc["subject"]) == SUBJECT_KEYS and set(doc["trigger"]) == TRIGGER_KEYS
    assert doc["resolution"] is None
    done = to_json_dict(resolved())
    assert set(done) == ROOT_KEYS and set(done["resolution"]) == RESOLUTION_KEYS


def test_i596_record_id_literal() -> None:
    assert record_id(KEY) == KEY_ID
    assert record_id("scope?:acme.example:a.example") == "esc_ff694ccad32946713fb6ec70"
    assert record_id(KEY) == record_id(KEY)  # no uuid, no clock


def test_i596_make_record_derives_everything_from_the_code() -> None:
    r = rec()
    assert to_json_dict(r) == {
        "schema": "bughunter/escalation@1", "id": KEY_ID, "ts": TS,
        "reason_code": "SCOPE_AMBIGUOUS_ASSET", "family": "SCOPE", "target": "demo.example",
        "subject": {"host": "other.example", "origin": None, "endpoint_id": None,
                    "lead_key": None, "finding_id": None, "identity": None},
        "trigger": {"source": "notebook", "raw_ref": "leads.json", "seq": None},
        "ask": "Trancher le scope : IN_SCOPE (ajouter à scope.json) ou OUT_OF_SCOPE",
        "pending_behavior": "SKIP_LEAD", "state": "open", "resolution": None,
        "dedup_key": KEY}
    for code in ReasonCode:
        made = rec(reason_code=code)
        assert (made.family, made.ask, made.pending_behavior) == (
            FAMILY_OF[code], ASK[code], DEFAULT_PENDING[code])
        assert (made.state, made.resolution) == (State.open, None)
    assert rec(pending_behavior=PendingBehavior.HALT_GLOBAL).pending_behavior is (
        PendingBehavior.HALT_GLOBAL)


# --- I597 bounds and charsets ----------------------------------------------------------------

def _subject(field: str) -> Callable[[object], object]:
    return lambda v: Subject(**{field: v})


def _record(field: str) -> Callable[[object], object]:
    return lambda v: rec(**{field: v})


# Refused in EVERY identifier field: whitespace / non-ASCII / control, `@ = ; &`, and any
# `: / ? #`-segment the scrubber would alter (JWT, AWS key id).
IDENT_BAD: list[object] = [
    "", "a b", "a\tb", "a\nb", "\u00e9.example", "a\x7fb", "a\x00b", "user:pw@h.example",
    "alice@corp.example", "@", "a=b", "x.example/token=s", "a;b", "a&b", "%", "a%20b",
    "x?token%3Dabc", "https://user%3Apw%40h.example", "user%40corp.example",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "x:eyJhbGciOi.eyJzdWIi.sig",
    "AKIAABCDEFGHIJKLMNOP", "x/AKIAABCDEFGHIJKLMNOP#y", 1, b"a.example", ["a.example"]]
HOST_LIKE_BAD: list[object] = [*IDENT_BAD, "a" * 254, "https://u:pw@h.example"]
REF_BAD: list[object] = [*IDENT_BAD, "a" * 257, "token=s3cr3t", "Bearer\tabc"]
# A sensitive-looking WORD is not a secret: judged segment-wise, `auth.example:` is no longer
# read as the key of a credential (whole-string scrubbing would have refused these).
SENSITIVE_LOOKING_TARGETS = ["auth.example", "session.example", "pass.example",
                             "secret-santa.example", "my-token.io", "token"]
LABEL_BAD: list[object] = ["", "a" * 65, "a b", "a/b", "a@b", "a:b", "a=b", "é", "A\n", 1]


@pytest.mark.parametrize(("build", "ok", "bad"), [
    (_subject("host"), ["a.example", "a" * 253, "::1", "x-1.example", "auth.example"],
     HOST_LIKE_BAD),
    (_subject("origin"), ["https://app.example:8443", "https://auth.example:8443",
                          "o" * 253], HOST_LIKE_BAD),
    (_record("target"), ["demo.example", "t" * 253, *SENSITIVE_LOOKING_TARGETS],
     HOST_LIKE_BAD),
    (_subject("endpoint_id"), ["ep_0123", "e" * 256], REF_BAD),
    (_subject("lead_key"), ["lead:a.example:/x:id", "k" * 256], REF_BAD),
    (_subject("finding_id"), ["fd_1a2b3c4d5e6f708192a3b4c5", "f" * 256], REF_BAD),
    (_record("dedup_key"),
     [KEY, "d" * 256, "scope?:token:h", "scope?:auth.example:h.example",
      "scope?:session.example:other.example"],
     [*REF_BAD, "scope?:t:eyJhbGciOi.eyJzdWIi.sig", "scope?:t:a=b", "scope?:t:u@h",
      "scope?:t:a;b", "scope?:t:a&b", "scope?:t:AKIAABCDEFGHIJKLMNOP"]),
    (_subject("identity"), ["A", "victim_2", "id.x-1", "i" * 64],
     [*LABEL_BAD, "eyJhb.eyJzd.c2ln"]),
], ids=["host", "origin", "target", "endpoint_id", "lead_key", "finding_id", "dedup_key",
        "identity"])
def test_i597_bounds_and_charsets(build: Callable[[object], object], ok: list[object],
                                  bad: list[object]) -> None:
    for value in ok:
        build(value)
    for value in bad:
        with pytest.raises(ValueError):
            build(value)


IDENTIFIER_FIELDS = ["target", "dedup_key", "subject.host", "subject.origin",
                     "subject.endpoint_id", "subject.lead_key", "subject.finding_id",
                     "trigger.raw_ref"]


@pytest.mark.parametrize("field", IDENTIFIER_FIELDS)
@pytest.mark.parametrize("char", ["@", "=", ";", "&", "%"])
def test_i597_identifier_fields_refuse_the_separator_chars(field: str, char: str) -> None:
    _build(field, "x.example")  # control: the same field without the char is accepted
    with pytest.raises(ValueError):
        _build(field, f"x{char}y.example")


@pytest.mark.parametrize("raw_ref", ["leads.json", "raw/a/b.req", "a/..b", "./x", "r" * 256])
def test_i597_raw_ref_relative_posix_accepted(raw_ref: str) -> None:
    assert Trigger(TriggerSource.notebook, raw_ref=raw_ref).raw_ref == raw_ref


@pytest.mark.parametrize("raw_ref", [
    "", "/etc/hosts", "/raw/x", "a\\b", "raw\\..\\x", "..", "../x", "a/../b", "a/..",
    "r" * 257, "raw/password=hunter2", "raw/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", 3,
    "raw/a b.req", "raw/\u00e9.req", "raw/a@b", "raw/a;b", "raw/a&b", "raw/AKIAABCDEFGHIJKLMNOP"])
def test_i597_raw_ref_refused(raw_ref: object) -> None:
    with pytest.raises(ValueError):
        Trigger(TriggerSource.notebook, raw_ref=raw_ref)  # type: ignore[arg-type]


@pytest.mark.parametrize("seq", [0, 1, 7, 10**12])
def test_i597_seq_accepted(seq: int) -> None:
    assert Trigger(TriggerSource.probe, seq=seq).seq == seq


@pytest.mark.parametrize("seq", [True, False, -1, 1.5, 2.0, "1"])
def test_i597_seq_refused(seq: object) -> None:
    with pytest.raises(ValueError):
        Trigger(TriggerSource.probe, seq=seq)  # type: ignore[arg-type]


@pytest.mark.parametrize("source", ["notebook", "http", None, 1])
def test_i597_trigger_source_must_be_the_enum(source: object) -> None:
    with pytest.raises(ValueError):
        Trigger(source)  # type: ignore[arg-type]


BAD_TS: list[object] = [
    "", "2026-12-15T10:00:00Z", "2026-12-15T10:00:00.000+00:00", "2026-12-15 10:00:00.000Z",
    "2026-12-15T10:00:00.000Z\n", " 2026-12-15T10:00:00.000Z", "2026-12-15T10:00:00.0000Z",
    "٢٠٢٦-12-15T10:00:00.000Z", 1797328800.123, None]


@pytest.mark.parametrize("ts", BAD_TS)
def test_i597_record_ts_refused(ts: object) -> None:
    with pytest.raises(ValueError):
        rec(ts=ts)


@pytest.mark.parametrize("ts", BAD_TS)
def test_i597_resolution_ts_refused(ts: object) -> None:
    with pytest.raises(ValueError):
        Resolution("analyst", "ok", ts)  # type: ignore[arg-type]


def test_i597_resolution_actor_and_note() -> None:
    assert Resolution("a" * 64, "n" * 500, TS).note == "n" * 500
    assert Resolution("analyst", "", TS).note == ""
    # a label the scrubber would alter (AWS key id, short JWT) is refused too (I597)
    for actor in [*LABEL_BAD, "AKIAABCDEFGHIJKLMNOP", "eyJhb.eyJzd.c2ln"]:
        with pytest.raises(ValueError):
            Resolution(actor, "ok", TS)  # type: ignore[arg-type]
    assert Resolution("analyst", "ajouté à scope.json, voir le ticket 42", TS).note
    for note in ["n" * 501, "password=hunter2", "Authorization: Bearer abcdef0123", 5, None,
                 "contact a@b.example", "@"]:
        with pytest.raises(ValueError):
            Resolution("analyst", note, TS)  # type: ignore[arg-type]


def test_i597_make_resolution_scrubs_the_note_before_building() -> None:
    res = make_resolution("analyst", "widened; password=hunter2", TS)
    assert "hunter2" not in res.note and "[REDACTED]" in res.note
    assert redact_observation_text(res.note) == res.note
    with pytest.raises(ValueError):
        make_resolution("analyst", "n" * 501, TS)
    with pytest.raises(ValueError):
        make_resolution("analyst", 5, TS)  # type: ignore[arg-type]
    with pytest.raises(ValueError):  # the scrubber keeps an e-mail: refused, never stored
        make_resolution("analyst", "asked a@b.example", TS)


# --- I597 record invariants ------------------------------------------------------------------

@pytest.mark.parametrize("change", [
    {"family": Family.ACCESS},
    {"ask": ASK[ReasonCode.SCOPE_EXCLUSION_GRAY_ZONE]},
    {"ask": "Trancher le scope"},
    {"id": "esc_000000000000000000000000"},
    {"id": record_id("scope?:demo.example:x.example")},
    {"resolution": Resolution("analyst", "ok", TS2)},  # open with a resolution
    {"state": State.acked},  # acked without a resolution
    {"state": State.resolved},
    {"state": State.dismissed},
    {"reason_code": "SCOPE_AMBIGUOUS_ASSET"},  # plain str, not the enum
    {"family": "SCOPE"},
    {"pending_behavior": "SKIP_LEAD"},
    {"state": "open"},
    {"subject": {"host": "other.example"}},
    {"trigger": ("notebook", "leads.json", None)},
    {"resolution": {"actor": "a", "note": "", "ts": TS}},
], ids=lambda c: next(iter(c)))
def test_i597_each_record_invariant(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        dataclasses.replace(rec(), **change)


@pytest.mark.parametrize("state", [State.acked, State.resolved, State.dismissed])
def test_i597_decided_states_carry_a_resolution(state: State) -> None:
    done = resolved(state)
    assert done.state is state and done.resolution is not None
    with pytest.raises(ValueError):
        dataclasses.replace(done, state=State.open)


def test_i597_make_record_refuses_a_non_enum_code() -> None:
    with pytest.raises(ValueError):
        rec(reason_code="SCOPE_AMBIGUOUS_ASSET")
    with pytest.raises(ValueError):
        rec(dedup_key=None)


# --- I597 exact round trip and strict reader -------------------------------------------------

@pytest.mark.parametrize("make", [rec, full, resolved,
                                  lambda: resolved(State.dismissed, "out of scope by program"),
                                  lambda: resolved(State.acked, "")])
def test_i597_round_trip_is_exact(make: Callable[[], EscalationRecord]) -> None:
    r = make()
    assert from_json_dict(to_json_dict(r)) == r
    line = json.dumps(to_json_dict(r), ensure_ascii=False, sort_keys=True)
    back = from_json_dict(json.loads(line))
    assert back == r and to_json_dict(back) == to_json_dict(r)
    assert type(back.reason_code) is ReasonCode and type(back.trigger.source) is TriggerSource


def _doc(r: EscalationRecord | None = None) -> dict[str, Any]:
    return json.loads(json.dumps(to_json_dict(rec() if r is None else r)))


def _edit(path: tuple[str, ...], value: object, *, delete: bool = False,
          base: EscalationRecord | None = None) -> dict[str, Any]:
    doc = _doc(base)
    node = doc
    for part in path[:-1]:
        node = node[part]
    if delete:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return doc


STRICT_CASES: dict[str, object] = {
    "not-an-object": [],
    "a-string": "{}",
    "none": None,
    "schema-missing": _edit(("schema",), None, delete=True),
    "schema-2": _edit(("schema",), "bughunter/escalation@2"),
    "schema-0": _edit(("schema",), "bughunter/escalation@0"),
    "schema-null": _edit(("schema",), None),
    "extra-root-key": _edit(("extra",), 1),
    "extra-subject-key": _edit(("subject", "email"), None),
    "extra-trigger-key": _edit(("trigger", "body"), None),
    "extra-resolution-key": _edit(("resolution", "x"), None, base=resolved()),
    "missing-subject-key": _edit(("subject", "identity"), None, delete=True),
    "missing-trigger-key": _edit(("trigger", "seq"), None, delete=True),
    "missing-resolution-key": _edit(("resolution", "note"), None, delete=True, base=resolved()),
    "subject-not-object": _edit(("subject",), ["other.example"]),
    "trigger-null": _edit(("trigger",), None),
    "resolution-not-object": _edit(("resolution",), "ok", base=resolved()),
    "reason-unknown": _edit(("reason_code",), "SCOPE_UNKNOWN"),
    "reason-lowercase": _edit(("reason_code",), "scope_ambiguous_asset"),
    "reason-int": _edit(("reason_code",), 10),
    "family-unknown": _edit(("family",), "NETWORK"),
    "family-mismatch": _edit(("family",), "ACCESS"),
    "pending-unknown": _edit(("pending_behavior",), "WIDEN_SCOPE"),
    "state-unknown": _edit(("state",), "closed"),
    "source-unknown": _edit(("trigger", "source"), "dns"),
    "source-uppercase": _edit(("trigger", "source"), "NOTEBOOK"),
    "id-forged": _edit(("id",), "esc_ffffffffffffffffffffffff"),
    "ask-altered": _edit(("ask",), "Trancher le scope"),
    "ts-int": _edit(("ts",), 1797328800),
    "target-int": _edit(("target",), 1),
    "seq-string": _edit(("trigger", "seq"), "1"),
    "seq-float": _edit(("trigger", "seq"), 1.0),
    "seq-bool": _edit(("trigger", "seq"), True),
    "open-with-resolution": _edit(("resolution",), {"actor": "a", "note": "", "ts": TS2}),
    "resolved-without-resolution": _edit(("state",), "resolved"),
    "host-userinfo": _edit(("subject", "host"), "user:pw@other.example"),
    "dedup-jwt-segment": _edit(("dedup_key",), "scope?:t:eyJhbGciOi.eyJzdWIi.sig"),
    "dedup-kv": _edit(("dedup_key",), "scope?:t:a=b"),
    "origin-userinfo": _edit(("subject", "origin"), "https://u:pw@h.example"),
    "note-email": _edit(("resolution", "note"), "a@b.example", base=resolved()),
}


@pytest.mark.parametrize("case", list(STRICT_CASES))
def test_i597_from_json_dict_is_strict(case: str) -> None:
    with pytest.raises(ValueError):
        from_json_dict(STRICT_CASES[case])


@pytest.mark.parametrize("key", sorted(ROOT_KEYS))
def test_i597_each_missing_root_key_is_refused(key: str) -> None:
    with pytest.raises(ValueError):
        from_json_dict(_edit((key,), None, delete=True))


# --- I597 "benign": seeded secrets are refused or never stored --------------------------------

# Fake secret-looking inputs (made up for this test). `secret` is the part that must never
# reach a record; `value` is what a careless caller would pass.
SEEDS: dict[str, tuple[str, str]] = {
    "bearer": ("Bearer sk_live_0a1b2c3d4e5f6a7b", "sk_live_0a1b2c3d4e5f6a7b"),
    "authorization": ("Authorization: Basic dXNlcjpodW50ZXIy", "dXNlcjpodW50ZXIy"),
    "cookie-header": ("Cookie: session=0f1e2d3c4b5a6978", "0f1e2d3c4b5a6978"),
    "cookie-pair": ("PHPSESSID=9a8b7c6d5e4f3a2b", "9a8b7c6d5e4f3a2b"),
    "password-kv": ("password=hunter2-seed", "hunter2-seed"),
    "access-token": ("access_token=7f6e5d4c3b2a1908", "7f6e5d4c3b2a1908"),
    "jwt": ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "c2VlZC1zaWduYXR1cmUtdmFsdWU", "c2VlZC1zaWduYXR1cmUtdmFsdWU"),
    "aws-key": ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    "email": ("alice.doe@corp.example", "alice.doe@corp.example"),
    "userinfo-password": ("user:hunter2pw@app.example", "hunter2pw"),
}
# The scrubber recognises neither an e-mail nor a userinfo: they are refused by the `@` rule
# of every identifier field and of the note, and by the label charset of identity / actor.
AT_SEEDS = ["email", "userinfo-password"]
# Percent-encoded `= @ :` would slip past the `@ = ; &` rule and the scrubber (which does not
# decode): refused by the `%` rule of every identifier field, and by the label charset.
PCT_SEEDS: dict[str, tuple[str, str]] = {
    "pct-kv": ("x?token%3Dtok3nseed", "tok3nseed"),
    "pct-userinfo": ("https://user%3Ahunter2pct%40h.example", "hunter2pct"),
    "pct-email": ("alice.doe%40corp.example", "alice.doe%40corp.example"),
    "pct-cookie": ("session%3D0f1e2d3c", "0f1e2d3c"),
}


def _build(field: str, value: str) -> EscalationRecord:
    if field == "target":
        return rec(target=value)
    if field == "dedup_key":
        return rec(dedup_key=value)
    if field.startswith("subject."):
        return rec(subject=Subject(**{field.split(".", 1)[1]: value}))
    if field == "trigger.raw_ref":
        return rec(trigger=Trigger(TriggerSource.notebook, raw_ref=value))
    if field == "resolution.actor":
        return dataclasses.replace(rec(), state=State.resolved,
                                   resolution=Resolution(value, "ok", TS2))
    if field == "resolution.note":
        return dataclasses.replace(rec(), state=State.resolved,
                                   resolution=Resolution("analyst", value, TS2))
    if field == "resolution.note+scrub":
        return dataclasses.replace(rec(), state=State.resolved,
                                   resolution=make_resolution("analyst", value, TS2))
    raise AssertionError(field)


BENIGN_FIELDS = ["target", "dedup_key", "subject.host", "subject.origin", "subject.endpoint_id",
                 "subject.lead_key", "subject.finding_id", "subject.identity",
                 "trigger.raw_ref", "resolution.actor", "resolution.note",
                 "resolution.note+scrub"]


def _strings(node: object) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for v in node.values() for s in _strings(v)]
    return []


def test_i597_benign_seeded_secrets_are_refused_or_absent() -> None:
    accepted = 0
    for field in BENIGN_FIELDS:
        for seed, (value, secret) in SEEDS.items():
            for shaped in (value, f"x/{value}", f"ref:{value}"):
                try:
                    built = _build(field, shaped)
                except ValueError:
                    continue
                accepted += 1
                doc = to_json_dict(built)
                text = json.dumps(doc, ensure_ascii=False)
                assert secret not in text, (field, seed, shaped)
                assert redact_observation_text(text) == text, (field, seed, shaped)
                assert all(redact_observation_text(s) == s for s in _strings(doc))
    # the "or absent" branch is exercised: make_resolution stores the SCRUBBED note
    assert accepted > 0


@pytest.mark.parametrize("field", BENIGN_FIELDS)
@pytest.mark.parametrize("seed", AT_SEEDS)
def test_i597_benign_email_and_userinfo_refused_in_every_field(field: str, seed: str) -> None:
    value = SEEDS[seed][0]
    for shaped in (value, f"x/{value}", f"ref:{value}"):
        with pytest.raises(ValueError):
            _build(field, shaped)


@pytest.mark.parametrize("field", [f for f in BENIGN_FIELDS if not f.startswith("resolution.note")])
@pytest.mark.parametrize("seed", list(PCT_SEEDS))
def test_i597_benign_percent_encoded_seeds_refused(field: str, seed: str) -> None:
    """Every identifier and label field refuses percent-encoded material (the free-text note
    has its own rules: no `@`, a whole scrubber fixed point)."""
    value, secret = PCT_SEEDS[seed]
    for shaped in (value, f"x/{value}", f"ref:{value}"):
        with pytest.raises(ValueError):
            _build(field, shaped)
    # the same material decoded is refused too (it carries `=` / `@`)
    with pytest.raises(ValueError):
        _build(field, value.replace("%3D", "=").replace("%3A", ":").replace("%40", "@"))
    assert secret in value
