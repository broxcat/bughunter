"""Builds the replayable proof of a finding from the requests actually sent (PLAN §RE1).

SCRUB FIRST: a credential is never recorded. Anything redacted makes the proof explicitly NOT
replayable (``sensitive_value``): an honest flag, never a proof that silently cannot replay.

NEVER RAISES on target or model content: a proof that cannot be built (or could not be written
to the ledger) is declared not replayable; the finding itself is never lost.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from bughunter.memory.ledger import SignalVerdict
from bughunter.memory.replay import (
    STATE_KINDS,
    InjectedParam,
    ReplayProof,
    ReplayStep,
    Scalar,
)

from .base import Exchange, RunCtx, SentRequest
from .finding_verifier import _response_body
from .http import HttpResponse
from .requestlog import CAPABILITY_WORDS
from .safety import is_sensitive_key, redact_observation_text, safe_observation_url

URL_MAX: Final = 8192
BODY_MAX: Final = 16384
TIMED_KINDS: Final = frozenset({"sql_timing", "timing_differential"})
REDACTED: Final = "[REDACTED]"
# Request headers recorded by VALUE; any other one comes from the identity (re-resolved by name).
RECORDED_HEADERS: Final = frozenset({"content-type", "origin", "referer"})
_FORM: Final = "application/x-www-form-urlencoded"
REPLAY_METHODS: Final = frozenset({"GET", "POST"})
# Comparison operators applied TO a field (``q[$ne]``, ``{"q": {"$ne": 1}}``): the field is the
# param. Any other bracket / key is another input.
_OPERATORS: Final = frozenset({
    "$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$regex", "$exists", "$not"})
_OPERATOR_SUFFIX: Final = re.compile(
    r"(?<=.)(?:" + "|".join(re.escape(f"[{op}]") for op in sorted(_OPERATORS)) + r")+$", re.DOTALL)
# PROOF-ONLY scrub, on top of ``safety``: in doubt => masked and not replayable.
_SECRET_NAMES: Final = frozenset({"code", "key", "state", "nonce", "ticket", "assertion"})
# anywhere in the name (so the whole name ``sig``, ``tok``, ``pin``, ``hmac`` too)
_SECRET_PIECES: Final = frozenset({"sig", "tok", "pin", "hmac", "otp", "oauth", "sso", "mfa",
                                     "cvv", "cred", "creds", "sess"})
# Benign words that denote a credential TOGETHER, joined or split in any way (``resetCode``).
_SECRET_COMPOUNDS: Final = frozenset({
    "authcode", "resetcode", "verificationcode", "accesscode", "appkey", "subscriptionkey",
    "loginticket", "clientassertion", "userpass", "passwordconfirm"})
_SECRET_SEGMENTS: Final = frozenset({
    "otp", "totp", "pin", "tok", "sig", "signature", "jwt", "apikey", "accesskey", "secretkey",
    "privatekey", "passwd", "pwd", "passcode", "sid", "sessionid", "ticket", "credentials"})
# ``userOTP``, ``otp2``, ``oauth2`` ; then acronyms (``OTPCode``), which would cut ``OAuth``.
_NAME_SPLITS: Final = (re.compile(r"[^A-Za-z]+|(?<=[a-z])(?=[A-Z])"),
                       re.compile(r"[^A-Za-z]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"))
_PAIR: Final = re.compile(r"(?:^|[?&#;/\s\"',{(])([^=&#?;/\s\"',{(<>]{1,128})=(?=[^=&#;\s])")
_XML: Final = re.compile(r"<([A-Za-z_][\w:.-]{0,63})(?:\s[^<>]*)?>\s*(?:[^<\s]|<!\[CDATA\[)")
_KNOWN_TOKEN: Final = re.compile(
    r"-----BEGIN |(?<![A-Za-z0-9])(?:gh[opusr]_|github_pat_|xox[a-z]-|xapp-|glpat-|npm_|pypi-|hf_"
    r"|[sr]k-|[sr]k_(?:live|test)_|whsec_|AIza|ya29\.|SG\.)[A-Za-z0-9_-]{8}")
_OPAQUE: Final = re.compile(r"[A-Za-z0-9]{20,}")
_MIXED: Final = (re.compile(r"[A-Za-z0-9]{16,}"), re.compile(r"[A-Za-z0-9+_-]{32,}"))
_OBJECT_ID: Final = re.compile(r"[0-9a-f]{24}")
_USERINFO: Final = re.compile(r"//[^/?#\s@]+@")
_URL_HEAD: Final = re.compile(r"https?://[^\s<>\"`?#]+", re.IGNORECASE)
_DECODE_MAX: Final = 3  # percent-encoding layers looked through
# (location, name) -> [(raw name, value WITH its JSON type, plain value)]
Inputs = dict[tuple[str, str], list[tuple[str, str, str]]]


@dataclass(frozen=True)
class Sent:
    role: str
    sent: HttpResponse | Exchange
    identity: str | None = None
    token: str | None = None
    ref: str = ""


def exchange_of(resp: HttpResponse) -> Exchange | None:
    if resp.sent is None:
        return None
    return Exchange(resp.sent, resp.status, len(resp.body),
                    hashlib.sha256(resp.body).hexdigest(), resp.elapsed_ms)


def record_exchange(ctx: RunCtx, raw_ref: str, resp: HttpResponse) -> None:
    ex = exchange_of(resp)
    if ex is not None:
        ctx.exchanges[str(Path(raw_ref).resolve())] = ex


def _layers(text: str) -> list[str]:
    """``text`` and its percent-decodings; ``ValueError`` when still encoded after the last."""
    out = [text]
    while (decoded := unquote_plus(out[-1])) != out[-1]:
        if len(out) > _DECODE_MAX:
            raise ValueError("too many encodings")
        out.append(decoded)
    return out


def _pieces(name: str) -> set[str]:
    return {p.lower() for split in _NAME_SPLITS for p in split.split(name)}


def _compound(name: str) -> bool:
    """A compound as the whole bracket component, or as neighbouring words of the name."""
    if any(re.sub(r"[^a-z]", "", part.lower()) in _SECRET_COMPOUNDS
           for part in re.split(r"[\[\]]", name)):
        return True
    for split in _NAME_SPLITS:
        words = [p.lower() for p in split.split(name) if p]
        if not _SECRET_COMPOUNDS.isdisjoint({*words, *map("".join, zip(
                words, words[1:], strict=False))}):
            return True
    return False


def secret_name(name: str) -> bool:
    """A field / key NAME that denotes a credential: ``safety``'s rule, plus short words that
    denote one only as the WHOLE name or bracket component (``code``, not ``country_code``), and
    compounds. Digits never count: they separate (``newPassword2``, ``api2key``)."""
    try:
        layers = _layers(name)
    except ValueError:
        return True
    for text in layers:
        text = re.sub(r"\d+", "_", text)
        if (is_sensitive_key(text) or _compound(text)
                or not _SECRET_PIECES.isdisjoint(_pieces(text))):
            return True
        if any(part.strip(" _-.").lower() in _SECRET_NAMES for part in re.split(r"[\[\]]", text)):
            return True
    return False


def _opaque(text: str) -> bool:
    """A value SHAPED like a credential: known prefix, PEM, long letter + digit run."""
    if _KNOWN_TOKEN.search(text):
        return True
    for m in _OPAQUE.finditer(text):
        run = m.group()
        if re.search(r"[A-Za-z]", run) and re.search(r"\d", run) and not _OBJECT_ID.fullmatch(run):
            return True
    return any(re.search(r"[a-z]", r) and re.search(r"[A-Z]", r) and re.search(r"\d", r)
               for pattern in _MIXED for r in pattern.findall(text))


def _path_redacted(netloc: str, path: str) -> bool:
    """True iff part of ``path`` is a credential: the URL rule of the scrubber, as written or
    percent-decoded, then the segment AFTER a credential word."""
    for text in {path, re.sub(r"[?#\s\x00-\x1f]", "_", unquote(path))}:
        rooted = text if text.startswith("/") or not text else f"/{text}"
        if urlsplit(safe_observation_url(f"http://{netloc or 'x'}{rooted}")).path != rooted:
            return True
    segments = [p for p in _layers(path)[-1].split("/") if p]
    for before, segment in zip(segments, segments[1:], strict=False):
        if re.sub(r"[^a-z0-9]", "", before.lower()) in _SECRET_SEGMENTS:
            return True
        if re.search(r"\d", segment) and not CAPABILITY_WORDS.isdisjoint(_pieces(before)):
            return True
    return carries_secret(path)


def _embedded_json(text: str) -> bool:
    """JSON travelling as TEXT (a string leaf, a query value) is judged like a JSON body."""
    if text.lstrip()[:1] not in ("{", "["):
        return False
    try:
        tree = json.loads(text)
    except ValueError:
        return False  # ``{{7*7}}``: not JSON, the text rules apply
    return _secret_tree(tree)


def _redactable(text: str) -> bool:
    if _USERINFO.search(text) or _opaque(text):
        return True
    if any(secret_name(name) for name in _PAIR.findall(text)):
        return True
    if _embedded_json(text):
        return True
    if any(secret_name(tag) for tag in _XML.findall(text) if tag.lower() != "code"):
        return True
    for head in _URL_HEAD.findall(text):
        p = urlsplit(head)
        if p.hostname and urlsplit(safe_observation_url(head)).path != p.path:
            return True
    plain = text.replace("://", ":/ /")
    out = redact_observation_text(plain)
    if out == plain:
        return False
    try:
        return bool(json.loads(out) != json.loads(plain))
    except (ValueError, RecursionError):
        return True


def carries_secret(text: str) -> bool:
    """True iff the observation scrubber would redact something in ``text``, as written or under
    a few layers of percent-encoding. The URL rule masks EVERY query value: it is neutralised,
    userinfo and path of an embedded URL being checked apart. Unparsable => True."""
    try:
        return any(_redactable(layer) for layer in _layers(text))
    except (ValueError, RecursionError):
        return True


def base_name(name: str) -> str:
    """``q[$ne]`` -> ``q``; ``user[name]``, ``ids[]``, ``ids[0]`` unchanged."""
    return _OPERATOR_SUFFIX.sub("", name)


def _sensitive_pairs(pairs: Sequence[tuple[str, str]], own: Collection[str]) -> bool:
    """``own``: the probe's param, alone or with an operator (``password[$ne]``); never a
    sibling field (``user[password]``)."""
    return _named_value(pairs) or any(
        carries_secret(k) or carries_secret(v) or (base_name(k) not in own and secret_name(k))
        for k, v in pairs)


def _named_value(fields: Collection[tuple[str, Any]]) -> bool:
    """``{"name": "password", "value": ...}``: the NAME of the credential is itself a value."""
    return any(k.lower() in ("value", "val", "content", "data") for k, _ in fields) and any(
        isinstance(v, str) and secret_name(v) for _, v in fields)


def _secret_tree(node: Any, own: Collection[str] = ()) -> bool:
    if isinstance(node, dict):
        return _named_value(node.items()) or any(
            carries_secret(k) or (k not in own and secret_name(k)) or _secret_tree(v)
            for k, v in node.items())
    if isinstance(node, list):
        pair = len(node) == 2 and isinstance(node[0], str) and secret_name(node[0])
        return pair or any(_secret_tree(v) for v in node)
    return isinstance(node, str) and carries_secret(node)


def _sensitive_json(text: str, own: Collection[str]) -> bool:
    try:
        return _secret_tree(json.loads(text), own)
    except (ValueError, RecursionError):
        return True


def sensitive_url(url: str, own: Collection[str] = ()) -> bool:
    if len(url) > URL_MAX:  # not judged (the scrubber is not linear): masked
        return True
    try:
        p = urlsplit(url)
        return ("@" in (p.netloc or p.path) or _path_redacted(p.netloc, p.path)
                or carries_secret(p.fragment)
                or _sensitive_pairs(parse_qsl(p.query, keep_blank_values=True), own))
    except ValueError:
        return True


def masked_url(url: str) -> str:
    """Origin + path masked by the URL rule; the query and the fragment go, and the whole path
    when that rule leaves a credential in it."""
    try:
        url = url.split("?", 1)[0].split("#", 1)[0]
        if len(url) > URL_MAX:
            url = f"{urlsplit(url)._replace(path='').geturl()[:URL_MAX]}/{REDACTED}"
        p = urlsplit(safe_observation_url(url))
        if not p.netloc:
            return safe_observation_url("")
        path = f"/{REDACTED}" if _path_redacted(p.netloc, p.path) else p.path
        return f"{p.scheme}://{p.netloc}{path}"
    except ValueError:
        return safe_observation_url("")


def _content_type(sent: SentRequest) -> str:
    return next((v for k, v in sent.headers.items() if k.lower() == "content-type"), "")


def _body(sent: SentRequest, own: Collection[str]) -> tuple[str | None, str]:
    if sent.content is None:
        return None, ""
    try:
        text = sent.content.decode("utf-8")
    except UnicodeDecodeError:
        return REDACTED, "sensitive_value"
    if len(text) > BODY_MAX:
        return None, "too_large"
    if "json" in _content_type(sent):
        secret = _sensitive_json(text, own)
    else:
        secret = _sensitive_pairs(parse_qsl(text, keep_blank_values=True), own)
    return (REDACTED, "sensitive_value") if secret else (text, "")


def _request(step: Sent, own: InjectedParam | None, timed: bool
             ) -> tuple[ReplayStep | None, str]:
    """``own``: the param whose NAME is exempt, at its OWN location only (a same-named query
    field of a POST is not the probe's value)."""
    def names(*locations: str) -> tuple[str, ...]:
        return (own.name,) if own is not None and own.location in locations else ()

    ex = step.sent if isinstance(step.sent, Exchange) else exchange_of(step.sent)
    if ex is None:
        return None, "request_not_recorded"
    sent, reason = ex.sent, ""
    url = sent.url.split("#", 1)[0]
    if len(url) > URL_MAX:
        url, reason = masked_url(url.split("?", 1)[0])[:URL_MAX], "too_large"
    elif sensitive_url(url, names("query")):
        url, reason = masked_url(url), "sensitive_value"
    body, body_reason = _body(sent, names("form", "json"))
    headers = {k: v for k, v in sent.headers.items() if k.lower() in RECORDED_HEADERS}
    if any(carries_secret(v) for v in headers.values()):
        headers, reason = {}, "sensitive_value"
    if sent.method not in REPLAY_METHODS:
        reason = reason or "state_change"
    return ReplayStep(
        role=step.role, method=sent.method, url=url, headers=headers, body=body,
        identity=step.identity, token=step.token, ref=step.ref, status=ex.status,
        length=ex.length, sha256=ex.sha256, elapsed_ms=ex.elapsed_ms if timed else None,
    ), reason or body_reason


def _name_parts(param: InjectedParam, probe: bool) -> list[str]:
    """The keys of a model's nested JSON name (see ``_json_name``), else the name."""
    if not probe and param.location == "json" and param.name.startswith("["):
        return [str(p) for p in json.loads(param.name)]
    return [param.name]


def _assemble(
    kind: str, steps: Sequence[Sent], param: InjectedParam | None,
    expect: Mapping[str, Scalar], probe: bool, reason: str,
) -> ReplayProof:
    own = param if probe and kind not in STATE_KINDS else None
    requests: list[ReplayStep] = []
    for step in steps:
        req, why = _request(step, own, kind in TIMED_KINDS)
        if req is not None:
            requests.append(req)
        reason = reason or why
    # A model's value is recorded with its requests or not at all: what made them sensitive (the
    # NAME of its field, a sibling ``name=password``) does not show in the value itself.
    if param is not None:
        hidden = (len(param.value) > BODY_MAX or carries_secret(param.value)
                  or (not probe and bool(reason)))
        if len(param.name) > BODY_MAX or any(map(carries_secret, _name_parts(param, probe))):
            # dropped, not masked: two masked names would share ONE identity
            param, reason = None, reason or "sensitive_value"
        elif hidden:
            param = InjectedParam(param.name, param.location, REDACTED)
            reason = reason or "sensitive_value"
    out: dict[str, Scalar] = {}
    for k, v in expect.items():
        secret = isinstance(v, str) and (carries_secret(v) or (not probe and bool(reason)))
        out[k] = REDACTED if secret else v
        reason = reason or ("sensitive_value" if secret else "")
    if kind in STATE_KINDS:
        reason = "state_change"
    proof = ReplayProof(kind, tuple(requests), param, out, not reason, reason)
    # what the ledger will do with it: a lone surrogate fails HERE, not on the append
    json.dumps(proof.to_record(), ensure_ascii=False, sort_keys=True).encode("utf-8")
    return proof


def _unbuilt(kind: str) -> ReplayProof:
    reason = "state_change" if kind in STATE_KINDS else "request_not_recorded"
    return ReplayProof(kind, replayable=False, reason=reason)


def build_proof(
    kind: str, steps: Sequence[Sent], *, param: InjectedParam | None,
    expect: Mapping[str, Scalar] | None = None, probe: bool = True, reason: str = "",
) -> ReplayProof:
    """``probe`` => the injected value is the probe's OWN inert marker: the param's NAME alone
    (``password``) does not make it sensitive. A model's value gets no such exemption."""
    try:
        return _assemble(kind, steps, param, expect or {}, probe, reason)
    except Exception:  # untrusted content: the probe's verdict must survive its proof
        return _unbuilt(kind)


def unsent_proof(kind: str, method: str, url: str, identity: str | None) -> ReplayProof:
    """A STATE kind whose requests are described, never replayed (csrf: the probe harvests form
    values and tokens, none of which may be recorded)."""
    safe = masked_url(url) if sensitive_url(url) else url
    return ReplayProof(kind, (ReplayStep("test", method, safe, identity=identity),),
                       replayable=False, reason="state_change")


def param_location(method: str, json_body: bool) -> str:
    return "query" if method == "GET" else "json" if json_body else "form"


def handle_of(raw_ref: str) -> str:
    p = Path(raw_ref)
    return f"raw/{p.parent.name}/{p.name}"


def computed_marker(body: str, baseline: str, marker: str, payload: str) -> bool:
    """cmdi / ssti: the COMPUTED product is in the response, in neither payload nor baseline."""
    return marker in body and marker not in payload and marker not in baseline


# -- model path --------------------------------------------------------------------------------

# kind -> (role, signal field) of its steps, in order (also read by the replay)
MODEL_ROLES: Final[Mapping[str, tuple[tuple[str, str], ...]]] = {
    "marker_raw_reflection": (("baseline", "baseline_ref"), ("test", "response_ref")),
    "boolean_differential": (("false", "false_ref"), ("true", "true_ref"),
                             ("false", "false_ref_2"), ("true", "true_ref_2")),
    "timing_differential": (("fast", "fast_ref"), ("slow", "slow_ref"),
                            ("fast", "fast_ref_2"), ("slow", "slow_ref_2")),
}


def _json_name(path: tuple[str | int, ...]) -> str:
    """``("q",)`` -> ``q``; a deeper path -> its JSON array (``["user","name"]``): unambiguous,
    a key ``a.b`` or ``0`` never reads as a nesting or an index."""
    first = path[0]
    if len(path) == 1 and isinstance(first, str) and not first.startswith("["):
        return first
    return json.dumps(path, ensure_ascii=False, separators=(",", ":"))


def _leaves(node: Any, path: tuple[str | int, ...] = (), raw: str = ""
            ) -> Iterator[tuple[tuple[str | int, ...], str, Any]]:
    """(path, raw path, value) of every scalar or empty container; an operator key under a
    field is folded into that field (``raw`` keeps it)."""
    items: Any = ()
    if isinstance(node, dict):
        items = ((path if path and k in _OPERATORS else (*path, k), k, v) for k, v in node.items())
    elif isinstance(node, list):
        items = (((*path, n), n, v) for n, v in enumerate(node))
    if not node or not isinstance(node, dict | list):
        yield path, raw, node
    for sub, key, value in items:
        yield from _leaves(value, sub, f"{raw}/{json.dumps(key)}")


def _inputs(sent: SentRequest) -> Inputs | None:
    out: Inputs = {}

    def add(location: str, name: str, raw: str, value: object) -> None:
        # as JSON text: ``1``, ``"1"``, ``true`` and ``1.0`` are four values
        typed = json.dumps(value)
        out.setdefault((location, name), []).append(
            (raw, typed, value if isinstance(value, str) else typed))

    for k, v in parse_qsl(urlsplit(sent.url).query, keep_blank_values=True):
        add("query", base_name(k), k, v)
    if sent.content is not None:
        text = sent.content.decode("utf-8", errors="replace")
        if "json" in _content_type(sent):
            try:
                tree = json.loads(text)
                leaves = list(_leaves(tree)) if isinstance(tree, dict) else None
            except (ValueError, RecursionError):
                return None
            if leaves is None:
                return None
            for path, raw, value in leaves:
                if path:
                    add("json", _json_name(path), raw, value)
        else:
            for k, v in parse_qsl(text, keep_blank_values=True):
                add("form", base_name(k), k, v)
    return out


def _target(sent: SentRequest) -> tuple[str, ...]:
    p = urlsplit(sent.url)
    return sent.method, p.scheme, p.netloc, p.path, _content_type(sent)


def differing_param(base: SentRequest, test: SentRequest) -> InjectedParam | None:
    """The ONE input that differs between two otherwise identical requests, else ``None``."""
    if _target(base) != _target(test):
        return None
    ia, ib = _inputs(base), _inputs(test)
    if ia is None or ib is None:
        return None
    keys = sorted(k for k in {*ia, *ib} if ia.get(k) != ib.get(k))
    if len(keys) != 1:
        return None
    changed = [v for v in ib.get(keys[0], []) if v not in ia.get(keys[0], [])]
    return InjectedParam(keys[0][1], keys[0][0], changed[0][2]) if changed else None


def _carrier(test: SentRequest, marker: str, found: InjectedParam | None) -> InjectedParam | None:
    """The differing input IF it carries the marker, else the ONE input of ``test`` that does."""
    if found is not None and marker in found.value:
        return found
    hits = {key: value for key, values in (_inputs(test) or {}).items()
            for _, _, value in values if marker in value}
    if len(hits) != 1:
        return None
    ((location, name), value), = hits.items()
    return InjectedParam(name, location, value)


def _model_proof(kind: str, signal: Mapping[str, object], ctx: RunCtx) -> ReplayProof:
    steps: list[Sent] = []
    sent: list[SentRequest] = []
    for role, field in MODEL_ROLES[kind]:
        path = str(Path(str(signal[field])).resolve())
        ex = ctx.exchanges.get(path)
        if ex is None:
            return _unbuilt(kind)
        steps.append(Sent(role, ex, ref=handle_of(path)))
        sent.append(ex.sent)
    found = [differing_param(a, b) for a, b in zip(sent[::2], sent[1::2], strict=True)]
    expect: dict[str, Scalar] = {}
    if kind == "marker_raw_reflection":
        marker = str(signal["marker"])
        found, expect["marker"] = [_carrier(sent[1], marker, found[0])], marker
    elif kind == "timing_differential":
        expect["min_delta_ms"] = int(str(signal["min_delta_ms"]))
    first = found[0]
    same = first is not None and all(
        p is not None and (p.name, p.location) == (first.name, first.location) for p in found)
    return build_proof(kind, steps, param=first if same else None, expect=expect, probe=False)


def model_proof(signal: Mapping[str, object], ctx: RunCtx) -> ReplayProof:
    """The proof of a VERIFIED model signal, from the exchanges THIS run recorded."""
    kind = str(signal["kind"])
    try:
        return _model_proof(kind, signal, ctx)
    except Exception:  # untrusted content: the verified finding must survive its proof
        return _unbuilt(kind)


# -- VA1: attribution of a model signal (PLAN §VA1) --------------------------------------------

# The ONLY reasons of a verdict: no param name, no value, no URL.
ATTRIBUTED: Final = "only the injected input differs between baseline and test"
NOT_RECORDED: Final = (
    "attribution not checkable: a cited request was not sent in this run; fetch the baseline and "
    "the test again with http_fetch, then cite the new evidence_ref handles")
OTHER_TARGET: Final = (
    "not comparable: baseline and test differ by method, origin, path or content type")
UNREADABLE: Final = "not comparable: the inputs of a cited request cannot be read"
NO_INPUT: Final = "no injected input: the test request carries no value its baseline does not"
OTHER_INPUTS: Final = (
    "not comparable: baseline and test do not send the same inputs; keep every input in the "
    "baseline, with a harmless value in the injected one")
MANY_INPUTS: Final = "not comparable: more than one input differs between baseline and test"
OTHER_TRIAL: Final = "not attributable: the two trials do not inject the same input"
COINCIDENTAL: Final = (
    "coincidental marker: a request of this run without the injected value shows it too")
# BH58: the test reads back a marker an EARLIER request of this run sent as an input VALUE.
STORED: Final = (
    "stored/second-order: the marker was injected by an input of an earlier request of this run")
# Refusals of one (baseline, test) pair, in the order of the decision table.
_PAIR_REFUSALS: Final = (OTHER_TARGET, UNREADABLE, NO_INPUT, OTHER_INPUTS, MANY_INPUTS)


def _fields(sent: SentRequest) -> Inputs | None:
    """``_inputs`` by FIELD: a nested JSON leaf belongs to its top-level field."""
    inputs = _inputs(sent)
    if inputs is None:
        return None
    out: Inputs = {}
    for (location, name), values in inputs.items():
        if location == "json" and name.startswith("["):  # see ``_json_name``
            name = str(json.loads(name)[0])
        out.setdefault((location, name), []).extend(values)
    return out


def _injected(base: SentRequest, test: SentRequest) -> tuple[tuple[str, str] | None, str]:
    """(location, name) of the ONLY input whose value differs, else ``None`` + the reason."""
    if _target(base) != _target(test):
        return None, OTHER_TARGET
    before, after = _fields(base), _fields(test)
    if before is None or after is None:
        return None, UNREADABLE
    if all(v in before.get(key, []) for key, values in after.items() for v in values):
        return None, NO_INPUT
    if before.keys() != after.keys():
        return None, OTHER_INPUTS
    changed = [key for key in after if before[key] != after[key]]
    return (changed[0], "") if len(changed) == 1 else (None, MANY_INPUTS)


def _coincidental(marker: str, base: SentRequest, injected: tuple[str, str], ctx: RunCtx) -> bool:
    """True iff a request of THIS run sent without the injected value (the baseline again, or
    the baseline minus the injected input) shows the marker. Reads artefacts, sends nothing."""
    fields = _fields(base) or {}
    controls = (fields, {key: v for key, v in fields.items() if key != injected})
    for path, ex in ctx.exchanges.items():  # in sending order
        sent = _fields(ex.sent)
        if (sent in controls and _target(ex.sent) == _target(base)
                and marker.encode() in _response_body(Path(path))):
            return True
        if any(marker in value for values in (sent or {}).values() for _, _, value in values):
            return False  # the marker was SENT: from here on it may be a stored one
    return False


def _stored_origin(marker: str, reader: SentRequest, ctx: RunCtx) -> bool:
    """True iff a request sent BEFORE ``reader`` in THIS run carries the marker as an input
    VALUE (never a param NAME, never a URL path). Reads recorded exchanges, sends nothing."""
    for ex in ctx.exchanges.values():            # ``dict`` in sending order
        if ex.sent is reader:
            return False                         # the reader is reached: no EARLIER origin
        fields = _fields(ex.sent)
        if any(marker in value for values in (fields or {}).values() for _, _, value in values):
            return True
    return False                                 # reader never met => fail-closed, no attribution


def _signal_verdict(signal: Mapping[str, object], ctx: RunCtx) -> SignalVerdict:
    kind = str(signal["kind"])
    cited = [ctx.exchanges.get(str(Path(str(signal[field])).resolve()))
             for _, field in MODEL_ROLES[kind]]
    sent = [ex.sent for ex in cited if ex is not None]
    if len(sent) != len(cited):
        return SignalVerdict(False, False, "", NOT_RECORDED)
    trials = [_injected(a, b) for a, b in zip(sent[::2], sent[1::2], strict=True)]
    if (kind == "marker_raw_reflection" and len(trials) == 1 and trials[0][1] == NO_INPUT
            and _stored_origin(str(signal["marker"]), sent[1], ctx)):
        return SignalVerdict(True, True, "input", STORED)
    for refusal in _PAIR_REFUSALS:
        if any(reason == refusal for _, reason in trials):
            return SignalVerdict(False, refusal == NO_INPUT, "", refusal)
    injected = trials[0][0]
    if injected is None or any(key != injected for key, _ in trials) or any(
            _target(s) != _target(sent[0]) for s in sent):
        return SignalVerdict(False, True, "", OTHER_TRIAL)
    if kind == "marker_raw_reflection" and _coincidental(
            str(signal["marker"]), sent[0], injected, ctx):
        return SignalVerdict(True, True, "coincidental", COINCIDENTAL)
    return SignalVerdict(True, True, "input", ATTRIBUTED)


def signal_verdict(signal: Mapping[str, object], ctx: RunCtx) -> SignalVerdict:
    """Attribution of an already VERIFIED model signal, on the requests as SENT (the scrub and
    its ``ReplayProof`` come later and are never read here). FAIL-CLOSED on any error."""
    try:
        return _signal_verdict(signal, ctx)
    except Exception:  # untrusted content: what cannot be judged is refused
        return SignalVerdict(False, False, "", UNREADABLE)
