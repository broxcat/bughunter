"""S1b-1 — deterministic hunter feedback (PLAN §S1.7, §S1.13 I14, §S1.14).

Golden derivation, determinism, I14 (canaries in facts never reach the feedback; entries
≤ FEEDBACK_MAX_CHARS, ≤ FEEDBACK_MAX_ENTRIES), ``FactsDigest.signal`` handling, the bare-str
guard of ``push_feedback`` and the structural absence of feedback on every validate path.
Benign placeholder facts only (status codes, booleans, short tokens).
"""

from __future__ import annotations

import inspect
import socket
from typing import get_args

import pytest

from bughunter.campaign.feedback import (
    HINTS,
    TRUNCATION_MARKER,
    derive_feedback,
    push_feedback,
)
from bughunter.campaign.model import FEEDBACK_MAX_CHARS, FEEDBACK_MAX_ENTRIES, MAX_ATTEMPTS_CAP
from bughunter.orchestrator import pipeline, verticals
from bughunter.orchestrator.pipeline import _DIGEST_FIELDS, FactsDigest, Family, digest_facts


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a campaign unit test")

    monkeypatch.setattr(socket.socket, "connect", refuse)


# --- golden ---------------------------------------------------------------------------

GOLDEN = [
    (
        "VALIDATE_REJECTED",
        digest_facts("idor", {"cross_user_access": False, "status_self_other": 403}),
        1,
        "a1 VALIDATE_REJECTED idor: cross_user_access=false status_self_other=403; hint: an "
        "independent re-test did NOT reproduce the signal; reformulate the hypothesis, do not "
        "re-send the identical request",
    ),
    (
        "HUNT_NEGATIVE",
        digest_facts("cmdi", {"executed": False, "separator_used": "semicolon"}),
        2,
        "a2 HUNT_NEGATIVE cmdi: executed=false separator_used=semicolon; hint: previous "
        "attempt was negative with these facts; change ONE thing (identity order, variant, "
        "parameter form) instead of repeating the same call",
    ),
    (
        "HUNT_NEGATIVE",
        digest_facts("csrf", {"confirmed": False, "bypass_used": "none",
                              "restore_attempted": True}),
        1,
        "a1 HUNT_NEGATIVE csrf: confirmed=false bypass_used=none restore_attempted=true; hint: "
        "previous attempt was negative with these facts; change ONE thing (identity order, "
        "variant, parameter form) instead of repeating the same call",
    ),
    (
        "HUNT_UNPROBED",
        digest_facts("xss", None),
        1,
        "a1 HUNT_UNPROBED xss: ; hint: no request was sent (scope/rate-limit/error); make "
        "exactly one in-scope probe call",
    ),
    (
        "VALIDATE_UNPROBED",
        digest_facts("sqli", None),
        3,
        "a3 VALIDATE_UNPROBED sqli: ; hint: no request was sent (scope/rate-limit/error); "
        "make exactly one in-scope probe call",
    ),
]


@pytest.mark.parametrize(("event", "digest", "attempt", "expected"), GOLDEN)
def test_golden_derivation(event: str, digest: FactsDigest, attempt: int, expected: str) -> None:
    out = derive_feedback(event, digest, attempt=attempt)  # type: ignore[arg-type]
    assert out == expected
    assert derive_feedback(event, digest, attempt=attempt) == out  # type: ignore[arg-type]
    # Pushing a derived entry stores it verbatim (re-scrub is a no-op on safe text).
    assert push_feedback((), out) == (out,)


FAMILIES: tuple[str, ...] = get_args(Family)


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("event", sorted(HINTS))
def test_every_fixed_hint_fits_on_its_own(event: str, family: str) -> None:
    """Prefix + hint alone (no facts, worst-case attempt) fits the cap with the hint intact."""
    probed = event in ("HUNT_NEGATIVE", "VALIDATE_REJECTED")
    digest = FactsDigest(family, probed=probed, signal=False, fields=())  # type: ignore[arg-type]
    out = derive_feedback(event, digest, attempt=MAX_ATTEMPTS_CAP)  # type: ignore[arg-type]
    assert len(out) <= FEEDBACK_MAX_CHARS
    assert out == f"a{MAX_ATTEMPTS_CAP} {event} {family}: ; hint: {HINTS[event]}"


def test_full_idor_digest_keeps_the_hint_intact() -> None:
    facts = {"cross_user_access": False, "status_self_own": 200, "status_self_other": 403,
             "status_other_own": 200, "status_anon_other": 401}
    out = derive_feedback("HUNT_NEGATIVE", digest_facts("idor", facts), attempt=1)
    assert len(out) <= FEEDBACK_MAX_CHARS
    assert out.endswith(f"; hint: {HINTS['HUNT_NEGATIVE']}")             # never truncated
    kv = out.removeprefix("a1 HUNT_NEGATIVE idor: ").split("; hint: ")[0].split(" ")
    assert kv[-1] == TRUNCATION_MARKER                                   # pairs were dropped
    full = ["cross_user_access=false", "status_self_own=200", "status_self_other=403",
            "status_other_own=200", "status_anon_other=401"]
    assert 1 <= len(kv) - 1 < len(full) and kv[:-1] == full[: len(kv) - 1]  # whole pairs, in order


def test_untruncated_entry_has_no_marker() -> None:
    out = derive_feedback("VALIDATE_REJECTED", digest_facts("idor", {"status_self_other": 403}),
                          attempt=1)
    assert TRUNCATION_MARKER not in out


@pytest.mark.parametrize("event", ["HUNT_POSITIVE", "VALIDATE_CONFIRMED", "RECON_DONE",
                                   "RECON_FAILED", "WITHDRAWN", "HUMAN_REQUEUE",
                                   "HUMAN_DISCARD", "BOGUS"])
def test_events_without_feedback_are_refused(event: str) -> None:
    with pytest.raises(ValueError):
        derive_feedback(event, digest_facts("idor", {}), attempt=1)  # type: ignore[arg-type]


def test_bad_attempt_is_refused() -> None:
    for attempt in (0, -1, True):
        with pytest.raises(ValueError):
            derive_feedback("HUNT_NEGATIVE", digest_facts("idor", {}), attempt=attempt)


# --- I14: canaries never reach the feedback ------------------------------------------

CANARY_TOKEN = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
CANARY_HTML = "<html><body>CANARY_BODY_7f3a</body></html>"
CANARY_DIFF = "- status 200\n+ CANARY_DIFF_91bc"


def test_i14_raw_facts_are_whitelisted_out() -> None:
    facts = {
        "cross_user_access": True,
        "status_self_other": 200,
        "diff": CANARY_DIFF,
        "body": CANARY_HTML,
        "authorization": CANARY_TOKEN,
        "request_ref": "raw/CANARY_REF.txt",
        "status_anon_other": CANARY_TOKEN,        # whitelisted KEY, unsafe VALUE
        "status_other_own": CANARY_HTML,          # whitelisted KEY, unsafe VALUE
    }
    out = derive_feedback("HUNT_NEGATIVE", digest_facts("idor", facts), attempt=1)
    for canary in ("eyJ", "CANARY_BODY", "CANARY_DIFF", "CANARY_REF", "Bearer", "<html"):
        assert canary not in out
    assert "cross_user_access=true status_self_other=200;" in out


@pytest.mark.parametrize("digest", [
    FactsDigest("idor", probed=True, signal=False,
                fields=(("authorization", "tok123"),)),                  # key not whitelisted
    FactsDigest("cmdi", probed=True, signal=False,
                fields=(("cross_user_access", "true"),)),                # other family's key
    FactsDigest("idor", probed=True, signal=False,
                fields=(("status_self_own", CANARY_TOKEN),)),            # value not a scalar
    FactsDigest("idor", probed=True, signal=False,
                fields=(("status_self_own", "x" * 33),)),                # value too long
    FactsDigest("idor", probed=True, signal=False,
                fields=(("status_self_own", 200),)),                     # value not a str
    FactsDigest("idor", probed=True, signal=False,
                fields=(("status_self_own", "200"), ("status_self_own", "403"))),  # twice
    FactsDigest("ssrf", probed=True, signal=False, fields=()),           # unknown family
], ids=["key", "foreign-key", "token-value", "long-value", "int-value", "duplicate",
        "family"])
def test_i14_forged_digest_is_refused(digest: FactsDigest) -> None:
    with pytest.raises(ValueError):
        derive_feedback("HUNT_NEGATIVE", digest, attempt=1)


def test_i14_scrub_runs_on_a_pair_that_fits() -> None:
    # A whitelisted key whose value passes the digest regex but is secret-shaped (AWS key
    # id): the entry fits the cap, so only the scrub — not truncation — can remove it.
    digest = digest_facts("xss", {"reflected_unescaped": False,
                                  "variant_used": "AKIA0123456789ABCDEF"})
    assert dict(digest.fields)["variant_used"] == "AKIA0123456789ABCDEF"
    out = derive_feedback("HUNT_NEGATIVE", digest, attempt=1)
    assert out.startswith("a1 HUNT_NEGATIVE xss: reflected_unescaped=false variant_used=")
    assert TRUNCATION_MARKER not in out
    assert "AKIA0123456789ABCDEF" not in out


@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("event", ["HUNT_NEGATIVE", "VALIDATE_REJECTED"])
def test_worst_case_digest_fits_with_the_hint_intact(event: str, family: str) -> None:
    """Every whitelisted key at the longest legal value, at the worst attempt number."""
    keys = _DIGEST_FIELDS[family]  # type: ignore[index]
    digest = FactsDigest(family, probed=True, signal=False,  # type: ignore[arg-type]
                         fields=tuple((k, "v" * 32) for k in keys))
    out = derive_feedback(event, digest, attempt=MAX_ATTEMPTS_CAP)  # type: ignore[arg-type]
    assert len(out) <= FEEDBACK_MAX_CHARS
    assert out.endswith(f"; hint: {HINTS[event]}")
    # The facts section is a WHOLE-pair prefix of ``full`` (optionally + the marker), scrubbed
    # exactly as derive_feedback scrubs it. A family whose FIRST key is sensitive (e.g. cors'
    # ``reflected_with_credentials``) has its value — and any pairs the scrubber swallows after
    # it — collapsed to ``[REDACTED]``; that redacted candidate is still a valid outcome here.
    from bughunter.tools.safety import redact_observation_text
    pairs = [f"{k}={'v' * 32}" for k in keys]
    facts = out.split(": ", 1)[1].split("; hint: ")[0]
    candidates = []
    for keep in range(len(pairs), -1, -1):
        kept = pairs[:keep] + ([TRUNCATION_MARKER] if keep < len(pairs) else [])
        candidates.append(redact_observation_text(" ".join(kept)) if kept else "")
    assert facts in candidates


def test_i14_push_feedback_caps_entries_and_length() -> None:
    entries: tuple[str, ...] = ()
    for i in range(FEEDBACK_MAX_ENTRIES + 3):
        entries = push_feedback(entries, f"e{i} " + "x" * 500)
    assert len(entries) == FEEDBACK_MAX_ENTRIES
    assert [e.split()[0] for e in entries] == ["e3", "e4", "e5", "e6"]
    assert all(len(e) <= FEEDBACK_MAX_CHARS for e in entries)


def test_i14_push_feedback_scrubs_a_raw_entry() -> None:
    (entry,) = push_feedback((), f"RuntimeError {CANARY_TOKEN}")
    assert "eyJhbGciOiJIUzI1NiJ9" not in entry


def test_push_feedback_refuses_a_bare_str() -> None:
    with pytest.raises(TypeError):
        push_feedback("a1 HUNT_NEGATIVE idor", "x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        push_feedback((), ["x"])  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        push_feedback(("ok", 3), "x")  # type: ignore[arg-type]


# --- FactsDigest.signal / probed ----------------------------------------------------

def test_signal_is_never_rendered_on_its_own() -> None:
    """``signal`` only appears through ``fields``: no fabricated fact, same text either way."""
    fields = (("cross_user_access", "false"), ("status_self_other", "403"))
    on = FactsDigest("idor", probed=True, signal=True, fields=fields)
    off = FactsDigest("idor", probed=True, signal=False, fields=fields)
    assert derive_feedback("HUNT_NEGATIVE", on, attempt=1) == derive_feedback(
        "HUNT_NEGATIVE", off, attempt=1
    )
    bare = FactsDigest("idor", probed=True, signal=True, fields=())
    assert "true" not in derive_feedback("HUNT_NEGATIVE", bare, attempt=1)


def test_signal_without_capture_is_still_negative_feedback() -> None:
    # Engine rule: a signal without captured evidence is HUNT_NEGATIVE (no finding).
    digest = digest_facts("cmdi", {"executed": True, "captured": False})
    assert digest.signal is True
    out = derive_feedback("HUNT_NEGATIVE", digest, attempt=1)
    assert out.startswith("a1 HUNT_NEGATIVE cmdi: executed=true;")


@pytest.mark.parametrize(("event", "probed"), [
    ("HUNT_NEGATIVE", False), ("VALIDATE_REJECTED", False),
    ("HUNT_UNPROBED", True), ("VALIDATE_UNPROBED", True),
])
def test_probed_must_match_the_event(event: str, probed: bool) -> None:
    digest = FactsDigest("idor", probed=probed, signal=False, fields=())
    with pytest.raises(ValueError):
        derive_feedback(event, digest, attempt=1)  # type: ignore[arg-type]


def test_hints_are_the_fixed_phrases() -> None:
    assert set(HINTS) == {"HUNT_NEGATIVE", "VALIDATE_REJECTED", "HUNT_UNPROBED",
                          "VALIDATE_UNPROBED"}


# --- feedback never flows to validate (structural) ----------------------------------

def test_no_validate_signature_accepts_feedback() -> None:
    validators = [getattr(pipeline, n) for n in dir(pipeline)
                  if n.startswith("validate_") and n.endswith("_one")]
    assert len(validators) == 11  # idor, cmdi, xss, sqli, ssti, open_redirect, cors,
    # path_traversal, nosqli, jwt, csrf
    for fn in [*validators, verticals.Vertical.validate]:
        assert "feedback" not in inspect.signature(fn).parameters, fn.__name__


# --- BLOCK A: push_feedback keeps a head verbatim ONLY for a fully valid derived entry ---

@pytest.mark.parametrize(("entry", "secret"), [
    ("a1 RECON password: hunter2supersecretvalue", "hunter2supersecretvalue"),
    ("a1 X token: 3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c", "3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c"),
    ("a1 X session: s3cr3tsessionvalue123456", "s3cr3tsessionvalue123456"),
])
def test_push_scrubs_derived_lookalikes_with_key_context(entry: str, secret: str) -> None:
    (out,) = push_feedback((), entry)
    assert secret not in out


def test_push_keeps_a_valid_derived_csrf_entry_verbatim() -> None:
    entry = derive_feedback("HUNT_NEGATIVE", digest_facts("csrf", {"confirmed": False,
                                                                   "bypass_used": "none"}),
                            attempt=2)
    assert "confirmed=false bypass_used=none" in entry
    assert push_feedback((), entry) == (entry,)
    truncated = f"a1 HUNT_NEGATIVE csrf: confirmed=false {TRUNCATION_MARKER}; hint: " + HINTS[
        "HUNT_NEGATIVE"]
    assert push_feedback((), truncated) == (truncated,)


@pytest.mark.parametrize(("middle", "secret"), [
    ("confirmed=false password: hunter2secretvalue", "hunter2secretvalue"),  # free text
    ("password=hunter2secretvalue", "hunter2secretvalue"),                   # key not whitelisted
    ("confirmed=hunter2 secretvalue", None),                                 # value/token split
    ("confirmed=false confirmed=true", None),                                # repeated key
    ("note=benign", None),                               # key not whitelisted, scrub-inert
    ("confirmed=a/b", None),                             # value fails the digest regex
])
def test_push_head_cannot_swallow_the_entry(middle: str, secret: str | None) -> None:
    entry = f"a1 HUNT_NEGATIVE csrf: {middle}; hint: {HINTS['HUNT_NEGATIVE']}"
    (out,) = push_feedback((), entry)
    assert out != entry                                   # NOT kept verbatim
    if secret is not None:
        assert secret not in out


def test_push_requires_the_tail_of_the_head_event() -> None:
    # UNPROBED head with the NEGATIVE hint: not a derived entry => scrubbed whole.
    entry = f"a1 HUNT_UNPROBED csrf: confirmed=false; hint: {HINTS['HUNT_NEGATIVE']}"
    (out,) = push_feedback((), entry)
    assert out != entry


def test_push_still_scrubs_the_kv_of_a_valid_derived_entry() -> None:
    entry = "a1 HUNT_NEGATIVE xss: variant_used=AKIA0123456789ABCDEF; hint: " + HINTS[
        "HUNT_NEGATIVE"]
    (out,) = push_feedback((), entry)
    assert "AKIA0123456789ABCDEF" not in out
    assert out.startswith("a1 HUNT_NEGATIVE xss: variant_used=")


def test_push_never_upgrades_a_forged_tail_into_a_derived_entry() -> None:
    # Same length as the real tail, different text: scrubbed whole (as-is here), never
    # rewritten into a canonical "; hint: …" entry.
    fake = "Z" * len(HINTS["HUNT_NEGATIVE"])
    entry = f"a1 HUNT_NEGATIVE idor: status_self_own=200; hint: {fake}"
    assert push_feedback((), entry) == (entry[:FEEDBACK_MAX_CHARS],)
