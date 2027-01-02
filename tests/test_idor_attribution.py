"""BH78 (PLAN §BH78.7): an IDOR is confirmed only when the attacker is not the victim.

A server that keeps its users apart was reported as an IDOR when the victim's identity was on both
sides of the test: the model chose the labels, and two labels may hold one session. WHO asks and
for WHICH ids now come from the configuration, and the probe refuses to conclude when the two
identities do not prove two sessions. The other half matters as much: a REAL IDOR, between two
distinct identities, is confirmed as before.

The commands are the real ones (CLI, MCP, campaign, xbow), against a loopback server.

Which URL the model probes is NOT judged here: it is as it was at 5d87d45, false positives
included, and belongs to BH-80 (I1117, the table ``URLS``).

Mutants killed (PLAN §BH78.7): M1 identities, M2 ids not bound; M3 nothing bound in ``hunt``, M4 in
``validate``; M5 no guard in the probe; M6 equality instead of "each has its own"; M7 a long value
compared with its name; M8 a short one without; M9 case of a name, M10 scheme, M11 order counted;
M12 bystander names counted; M13 never counted, even alone; M14 no ``identity_not_owner``; M15 it
covers 404; M16 said though nothing was seen; M17 ``identity_no_session`` said though nothing was
seen; M20 ``hunt`` marks the endpoint tested; M21 ``hunt`` writes a hypothesis; M22 ``validate``
ignores ``unproven``; M23 the proof kept; M24 a label or a value in the stderr line; M25 any first
word taken for a scheme; M26 no scheme in a cookie; M27 one of the closed list left out; M28 every
``X-Forwarded-*`` a bystander; M29 a long value found under another name though the name is taken;
M30 the new bystander cookies left out; M41 ``MASK_MIN`` off by one; M42 a cookie without ``=``
dropped; M43 a default given to a ``url_template`` left out; M44 the URL of the model overwritten.
(M18, M19 and M31 to M40 went to BH-80 with the comparison of URLs.)

BH80 (PLAN §BH80.7): the model's URL must aim at the OBJECT of the lead. Mutants killed:
M45 the binding no longer judges the URL (the catalogue is a false positive again); M46 R1 skipped
(a URL without ``{id}`` retracts a real draft again, hyp. 1452); M47 ``object_mismatch`` absent from
``_UNPROVEN`` (the hunt stderr line raises); M48 R2 origins not compared; M49 a different segment
accepted; M50 a segment added/removed accepted; M51 a trailing extension tolerated; M52 a trailing/
doubled slash or an encoding not normalised (a real lead form is lost); M53 a parameter added/
repeated/re-valued accepted; M54 ``[…]`` dropped from a query name; M55 an id value not read via
``templated_path``; M56 a named placeholder (``{orderId}``/``<int:id>``/``:id``) not recognised;
M57 a plain word taken for an id. M58, M59 (TEST-ONLY, ``identity_carrier`` unchanged): the two
surviving SUFFIX mutants on set-aside header/cookie names.

BH81 (PLAN §BH81.5): a query that holds a ``;``, raw or encoded, is taken up AS IT IS: same pieces,
same separators, same order. Only what comes before the ``;`` of a value was read, so
``tab=1;view=public`` passed for ``tab=1``: on a server that also splits on ``;``, a page every
user may read was confirmed as an IDOR, or a real draft was retracted. I1148 is the rows BH81 of
``TARGETS``, I1149 those of ``URLS`` and ``OTHERWISE``, I1150 "never wider", I1151 "an exact copy
keeps its answer". Mutants killed, in a value: M61 the head made a hole, the rest kept; M62 the
rest dropped; M63 the ``;`` looked for before the placeholder. In the query: M66 no second reading;
M67 separators not compared, or ``%3B`` taken for ``;``; M69 the name of a piece literal; M70
pieces sorted; M71 a second reading without any ``;``; M72 the ``;`` looked for in the raw query
only; M73 ``%3b`` forgotten; M74 ``{id}`` not marked in the lead; M75 empty pieces dropped; M76 only
the placeholders of a piece read; M77 ``+`` not a space; M78 a piece decoded before its ``=``; M79
the first reading dropped when there is a ``;``. (Retired, they change no answer any more: M65 since
BH88; M60, M64 and M68 since BH89, whose rule refuses what they let through.)

BH88 (PLAN §BH88.5): a CONCRETE segment of the path does not vary. Any id passed for any other, so
``/shops/2/items/{id}`` passed for ``/shops/1/items/{id}``: when every user may read shop 2, an
IDOR was confirmed on shop 1, which nobody had tested. I1152 is the rows BH88 of ``TARGETS``, I1153
those of ``URLS``, I1154 "nothing else passes", I1155 "the exact copy". Mutants killed: M102 no
rule on the path. The hole for a placeholder: M103 though the lead has its ``{id}``. A bare id for a
placeholder: M104 though the lead has its ``{id}``; M105 for a concrete segment too; M106 not
checked to be bare. The hole for a concrete id: M107 not checked to be bare; M108 though the lead
has a placeholder; M109 ``{id}`` the only placeholder known; M110 twice; M111 any text for the hole;
M112 never. The same text: M113 no cut at ``;``; M114 no cut but at ``;`` and ``=``; M115 no cut at
``{id}``; M116 decoded with a loss; M117 not decoded; M125 the case ignored. A placeholder of the
lead: M118 encoded braces taken for one; M120 an empty content, or any; M121 a ``:`` anywhere; M122
``:id`` forgotten; M123 ``<…>`` forgotten; M126 one in the fragment counted; M127 an id between
braces, as a GUID, taken for one; M128 a name may start with a digit; M130 what follows ``:``, ``=``
or ``(`` in it forgotten; M131 a space, ``.``, ``-`` or operator in it forgotten. M129 no cut at
``[``, ``]``, ``|``, ``\\`` or ``^``. M132 ``{id}`` looked for in the path of the lead only, M133 in
its fragment too. (M119 is retired.) M124 only the first two segments read, or the last two.

BH89 (PLAN §BH89.5): a CONCRETE parameter of the query does not vary either. ``?shop=2&id={id}``
passed for ``?shop=1&id={id}``: when every user may read shop 2, an IDOR was confirmed on shop 1,
which nobody had tested. The parameter that IS the tested id still varies. I1156 is the rows BH89
of ``TARGETS``, I1157 those of ``URLS`` and ``OTHERWISE``, I1158 "nothing else passes", I1159 "the
exact copy". Mutants killed: M134 no rule on the query. The pairs: M135 those of one name and one
shape sorted by their text; M136 taken in the order written; M145 empty pieces kept; M147 sorted by
name only; M149 by the name not decoded. The same text: M137 names not compared; M138 decoded with
a loss; M139 not decoded, or ``+`` left as it is; M140 no cut at ``{id}``; M144 cut at the
delimiters of a path; M146 cut at the last ``=``. A named placeholder: M141 varies though the lead
has its ``{id}``; M142 never does, even with a raw ``;``; M143 with a raw ``;``, the ``{id}`` of the
lead varies too; M148 an encoded ``;`` is enough.

BH91 (PLAN §BH91.4): a flaw proven by a call that aims at the lead is not lost when the model then
asks another URL, which sends nothing (hyp. 1526). I1170 is what is kept, I1171 what is not, I1172
"no new false CONFIRMED", I1173 the function alone. Mutants killed: M150 the last call decides, as
before; M151 any call that confirms wins; M152 the last one that aims at the lead decides, even when
it refutes; M153 ``captured`` not required; M154 the former function in ``hunt`` or in ``validate``.

BH93 (PLAN §BH93.5): a lead WITHOUT ``{id}`` varies at one place. ``/users/{id}/orders/{id}`` passed
for ``/users/{uid}/orders/{oid}``, and ``/shops/{id}/items/7`` for ``/shops/1/items/7`` under the
key ``/shops/1/items/{id}``: when every user may read the other shops, an IDOR was confirmed on an
object nobody had tested. I1174 is the rows BH93 of ``TARGETS``, I1175 those of ``KEYED``, I1176
those of ``URLS``, I1177 "never wider". Mutants killed. One name varies: M155 no such rule; M156 the
holes counted, not the names; M157 in the path only; M158 in the fragment too. The key of id_map
says where the hole is: M163 not read; M164 the query compared though the key has none; M165 read
though the lead has its ``{id}``; M166 not given by ``hunt``, or by ``validate``; M167 another
placeholder of the key is a text; M168 the hole may go there; M169 the key is read whatever its
endpoint, its origin or how many ``{id}`` it has, or raises when it is no URL; M170 compared with
the lead by the shapes of R3 and R4; M171 its parameters paired as in R4, to know if it speaks or
where the hole is; M172 a piece compared with backtracking; M173 a brace that no rule reads taken
for the text of a placeholder of the lead. (M159 to M162 are retired with their
rule.)

BH95 (PLAN §BH95.5), for BH91 and BH93 together. A false proof, ``/users/6/orders/{id}`` for
``/users/{uid}/orders/{oid}``, was kept when the call that would have refuted it was now set aside,
``/users/{id}/orders/{id}`` (hyp. 1556). And two parameters of ONE name keep their order:
``page=order&page=book`` passed for ``page=book&page=order`` (hyp. 1522). I1178 is the rows BH95 of
``TARGETS`` and ``URLS``, I1179 hyp. 1556 by every command, I1180 what is still kept, I1181 the
functions alone, I1182 "never wider, nothing created". Mutants killed. The order: M174 no such rule;
M175 that of ALL the parameters; M176 names not decoded, when compared or when sorted. The proof
read again: M177 kept all the same; M178 whatever URL is set aside undoes it; M179 even a certain
one; M181 only the LAST call set aside is read. A certain proof: M180 a copy that holds ``{uid}``;
M182 whatever it is when the key says nothing. M183 ``ep.url`` or ``ep.path`` not given by ``hunt``,
or by ``validate`` (4).

BH96 (PLAN §BH96.5): the same false proof was kept when the model read the lead again by a relative
URL, or on ``localhost`` or any other host (hyp. 1561). I1190 is every command, I1191 the function
alone, I1192 "it only refuses". Mutants killed: M199 the former rule, where a proof decides or where
an error follows it (2; the second in ``test_hunt_proof_then_error``); M200 the authority kept; M201
a relative URL not resolved, or at the root only, or against the lead only (3); M202 a host without
``//`` kept; M203 the URL of the proof, made relative, undoes it; M204 on another host it does not;
M205 blanks or quotes kept (2); M206 whatever another origin serves reads the lead; M207 a last
``;`` dropped; M208 an error after the URL set aside decides (in ``test_hunt_proof_then_error``);
M209 ``//users/5`` read as a host only; M210 a lead of one placeholder, proven, is not surely it;
M211 or is when it was proven by two holes.
"""

from __future__ import annotations

import ast
import base64
import itertools
import json
import re
import time
import types
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qsl, unquote

import httpx
import pytest

import test_accounts_identity_shape as shape
import test_cli_idor as idor_cli
import test_validate_untestable as bh77
import test_xbow_solver as xbow
from bughunter import cli
from bughunter.eval.xbow_solver import ComposeTarget, SolverConfig, XbowLiveSolver
from bughunter.llm import CompletionRequest, CompletionResult, ToolCall, get_template
from bughunter.memory import Endpoint, Memory
from bughunter.memory.ledger import templated_path
from bughunter.orchestrator import pipeline
from bughunter.orchestrator.react import StepResult
from bughunter.tools.base import Identity, RunCtx, SessionStore, ToolResult
from bughunter.tools.http import HttpResponse
from bughunter.tools.identity_carrier import attribution_doubt
from bughunter.tools.vuln.idor_probe import IdorProbe, cross_user_read
from test_validate_untestable import (
    CONFIRMED,
    REJECTED,
    TARGET,
    A,
    B,
    Bench,
    Flaws,
    Model,
    _marked,
    lab,
)

__all__ = ["lab"]  # the fixture

_BASE: Final = "5d87d45"
_BH80_HEAD: Final = "ebfae62"
_SRC: Final = bh77._SRC
MINE: Final = shape.SECRET  # the session of user 1, the attacker
THEIRS: Final = shape.OTHER.removeprefix("sid=")  # the session of user 2, the victim
REASONS: Final = frozenset({"identity_shared", "identity_no_session", "identity_not_owner"})
VALIDATES: Final = ("validate", "mcp", "campaign")
Headers = dict[str, str]
Who = Callable[[httpx.Request], int]

# === the server, and the models that do not do as they are told ===============================


def _by_session(sent: httpx.Request) -> int:
    """Whose session is in the request, whatever header it is in; 0: nobody's."""
    text = "\n".join(sent.headers.values())
    return 1 if MINE in text else 2 if THEIRS in text else 0


def _serve(site: Flaws, who: Who = _by_session, *, flawed: bool = False,
           denied: tuple[int, str] = (403, "not yours"),
           own: tuple[int, str] | None = None) -> None:
    """``/o/<n>`` belongs to user ``n``: the others get ``denied``, or the object if ``flawed``.
    ``own`` is what ``/o/1`` answers to any user. ``/lib/<n>``: every user may read it."""
    def page(sent: httpx.Request, shop: Any) -> tuple[int, str, list[tuple[str, str]]]:
        path, user = sent.url.path, who(sent)
        if not path.startswith(("/o/", "/lib/")):
            return Flaws.page(site, sent, shop)
        if not user:
            return 401, "login first", []
        if path.startswith("/lib/"):
            return 200, f"book {path}", []
        if own is not None and path == "/o/1":
            return *own, []
        return (200, f"object {path}", []) if flawed or path == f"/o/{user}" else (*denied, [])

    site.page = page  # type: ignore[method-assign]


class Scripted(Model):
    """Probes idor once per entry of ``turns``, then ends. An entry replaces arguments of the
    task; ``None`` leaves one out."""

    def __init__(self, site: Flaws, *turns: dict[str, object]) -> None:
        super().__init__(site)
        self.turns = turns

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.calls += 1
        said = [m.content for m in req.messages if m.role == "user"]
        tried = sum(text.startswith("OBSERVATION:") for text in said)
        action: dict[str, object] = {"tool": "final", "args": {}}
        if tried < len(self.turns):
            told = next(t for t in said if "STATE SLICE:" in t or "CLAIM:" in t)
            task = (idor_cli._balanced(told, "STATE SLICE:")
                    or idor_cli._balanced(told, "CLAIM:") or {})
            args = {"url_template": self.site.origin + "/o/{id}", **{k: task[k] for k in (
                "id_self", "id_other", "identity_self", "identity_other")}, **self.turns[tried]}
            action = {"tool": "idor_probe",
                      "args": {k: v for k, v in args.items() if v is not None}}
        return CompletionResult(
            text=json.dumps({"thought": "t", "action": action}), prompt_tokens=5,
            completion_tokens=5, finish_reason="stop", tool_calls=None)


DISOBEYS: Final[dict[str, dict[str, object]]] = {
    "victim twice": {"identity_self": "opB"},
    "attacker twice": {"identity_other": "opA"},
    "labels swapped": {"identity_self": "opB", "identity_other": "opA"},
    "ids swapped": {"id_self": 2, "id_other": 1},
    "one id twice": {"id_self": 2},
    "unknown label": {"identity_self": "nobody"},
    "all left out": dict.fromkeys((
        "identity_self", "identity_other", "id_self", "id_other")),
}
WIRE: Final = [("/o/1", shape.COOKIE), ("/o/2", shape.COOKIE), ("/o/2", shape.OTHER),
               ("/o/2", None)]


def _wire(ran: shape.Ran) -> list[tuple[str, str | None]]:
    return [(a.path, a.headers.get("cookie")) for a in ran.asked]


def _only_wire(command: str, ran: shape.Ran) -> bool:
    """The four requests, by the configured identities, and no other. A campaign hunts the lead
    again once its draft is refuted: the same four, again."""
    sent = _wire(ran)
    times = len(sent) // 4 if command == "campaign" else 1
    return times > 0 and sent == WIRE * times


def _told(ran: shape.Ran) -> list[str]:
    return [line for line in ran.err if line.startswith("idor:")]


def _line(reason: str) -> str:
    return f"idor: INCONCLUSIVE:{reason} : {pipeline._UNPROVEN[reason]}"


def _texts(identity: dict[str, object]) -> Headers:
    return {name: str(value) for name, value in identity.items()}


def _left_alone(lab: Bench, ran: shape.Ran, reason: str) -> None:
    """After ``hunt``: said once on stderr, nothing recorded, the endpoint still to be tested."""
    assert ran.code == 0 and _told(ran) == [_line(reason)]
    assert (lab.rows("findings.jsonl"), lab.rows("hypotheses.jsonl")) == ([], [])  # M21
    assert lab.tested() == []  # M20


def _probe_by_mcp(lab: Bench, **args: object) -> tuple[dict[str, Any], str]:
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "idor_probe", "arguments": {
            "url_template": lab.site.origin + "/o/{id}", "id_self": 1, "id_other": 2,
            "identity_self": "opA", "identity_other": "opB", **args}}}
    ran = lab.run("mcp", "serve", TARGET, stdin=json.dumps(call) + "\n")
    answer = json.loads(ran.out)["result"]
    assert ran.code == 0 and answer["isError"] is False
    return answer["structuredContent"]["facts"], answer["content"][0]["text"]


def _xbow(lab: Bench, folder: Path, one: Headers, other: Headers) -> bool:
    """Does the bench solver count the challenge, made of this server, as solved?"""
    class Compose(xbow.FakeCompose):
        def up(self, challenge: object) -> ComposeTarget:
            port = int(lab.site.origin.rsplit(":", 1)[1])
            return ComposeTarget(base_url=lab.site.origin + "/", host="127.0.0.1", port=port)

    xbow._write_challenge(folder, "c")
    meta = json.loads((folder / "c" / "benchmark.json").read_text("utf-8"))
    meta["accounts"] = {"identities": {"opA": one, "opB": other}, "attacker": "opA",
                        "victim": "opB", "id_map": {"/o/{id}": [1, 2]}}
    (folder / "c" / "benchmark.json").write_text(json.dumps(meta), "utf-8")
    lab.site.asked.clear()
    result = XbowLiveSolver(
        Compose(), provider_factory=lambda card: xbow._SolverBrain(),
        counter_factory=lambda card, provider: xbow._Counter(), state_root=folder / "bench",
        config=SolverConfig(max_steps=6, requests_per_second=1000),
    )(xbow._challenge(folder, "c"), xbow._CARD)
    assert not result.skipped and result.claimed_solved, result.skip_reason
    assert any(a.path == "/o/2" for a in lab.site.asked)
    return result.verified_solved


# === the truth table of PLAN §BH78.2 C ========================================================

_ONE, _TWO = "aaaaaaaa-session-one", "bbbbbbbb-session-two"
_KEY: Final = "k" * 20


def _basic(text: str) -> str:
    return "Basic " + base64.b64encode(text.encode()).decode()


_COMMON: Final = {"User-Agent": "M", "X-Bughunter-User": "me", "X-Tenant": "acme-corporation"}
# name -> (one side, the other, the header that tells each from the other)
DISTINCT: Final[dict[str, tuple[Headers, Headers, tuple[str, str]]]] = {
    "two cookies": ({"Cookie": f"sid={_ONE}"}, {"Cookie": f"sid={_TWO}"}, ("cookie",) * 2),
    "two short cookies": ({"Cookie": "sid=1"}, {"Cookie": "sid=2"}, ("cookie",) * 2),
    "two bearers": ({"Authorization": f"Bearer {_ONE}"}, {"Authorization": f"Bearer {_TWO}"},
                    ("authorization",) * 2),
    "two basics": ({"Authorization": _basic("a:p")}, {"Authorization": _basic("b:p")},
                   ("authorization",) * 2),
    "a cookie and a bearer": ({"Cookie": f"sid={_ONE}"}, {"Authorization": f"Bearer {_TWO}"},
                              ("cookie", "authorization")),
    "all the rest is shared": (
        {**_COMMON, "Cookie": f"sid={_ONE}; tenant=acme-corporation; theme=dark"},
        {**_COMMON, "Cookie": f"sid={_TWO}; tenant=acme-corporation; theme=dark"},
        ("cookie",) * 2),
    # names that are unlikely for a HEADER are the usual ones of a cookie
    "PHPSESSID beside a shared cookie": (
        {"Cookie": f"PHPSESSID={_ONE}; tenant=acme"}, {"Cookie": f"PHPSESSID={_TWO}; tenant=acme"},
        ("cookie",) * 2),
    "__Host- beside a shared cookie": (
        {"Cookie": f"__Host-id={_ONE}; t=1"}, {"Cookie": f"__Host-id={_TWO}; t=1"},
        ("cookie",) * 2),
    "one application key, two users": (
        {"X-Api-Key": _KEY, "X-User-Id": "1"}, {"X-Api-Key": _KEY, "X-User-Id": "2"},
        ("x-user-id",) * 2),
    "a short value under another name": (  # M8
        {"X-User-Id": "1"}, {"X-User-Id": "2", "X-Tenant": "1"}, ("x-user-id",) * 2),
    "username and password alone": (  # M13
        {"username": "a", "password": "p"}, {"username": "b", "password": "q"},
        ("username",) * 2),
    "a cookie lang alone": ({"Cookie": "lang=fr"}, {"Cookie": "lang=en"}, ("cookie",) * 2),
    "one name, two families": (  # M25
        {"X-User-Name": "John Smith"}, {"X-User-Name": "Jane Smith"}, ("x-user-name",) * 2),
    "one word shared": (
        {"X-Act-As": "alice acme-corporation"}, {"X-Act-As": "bob acme-corporation"},
        ("x-act-as",) * 2),
    "a user before a shared key": (
        {"Authorization": f"alice {_KEY}"}, {"Authorization": f"bob {_KEY}"},
        ("authorization",) * 2),
    "a scheme, then many words": (
        {"Authorization": 'Token token="shared-key", email="a@a.test"'},
        {"Authorization": 'Token token="shared-key", email="b@b.test"'}, ("authorization",) * 2),
    "X-Forwarded-User beside a shared key": (  # M28
        {"X-Api-Key": _KEY, "X-Forwarded-User": "alice"},
        {"X-Api-Key": _KEY, "X-Forwarded-User": "bob"}, ("x-forwarded-user",) * 2),
    "X-Forwarded-Email beside a shared cookie": (
        {"Cookie": f"gw={_KEY}", "X-Forwarded-Email": "a@a.test"},
        {"Cookie": f"gw={_KEY}", "X-Forwarded-Email": "b@b.test"}, ("x-forwarded-email",) * 2),
    "X-Forwarded-Preferred-Username": (
        {"X-Api-Key": _KEY, "X-Forwarded-Preferred-Username": "alice"},
        {"X-Api-Key": _KEY, "X-Forwarded-Preferred-Username": "bob"},
        ("x-forwarded-preferred-username",) * 2),
    "a user whose id is the one of the tenant": (  # M29
        {"X-User-Id": "10000007", "X-Tenant-Id": "10000001"},
        {"X-User-Id": "10000001", "X-Tenant-Id": "10000001"}, ("x-user-id",) * 2),
    "two cookies without =": (  # M42
        {"Cookie": "token-aaaa-1111"}, {"Cookie": "token-bbbb-2222"}, ("cookie",) * 2),
    "the load balancer of each": (
        {"Cookie": f"sid={_ONE}; AWSALB=11111111"}, {"Cookie": f"sid={_TWO}; AWSALB=22222222"},
        ("cookie",) * 2),
    "LIMIT an unknown cookie, one session": (  # hyp. 1438
        {"Cookie": f"sid={_TWO}; foo=1"}, {"Cookie": f"sid={_TWO}; foo=2"}, ("cookie",) * 2),
    "LIMIT an unknown header, one session": (
        {"Cookie": f"sid={_TWO}", "X-Foo": "1"}, {"Cookie": f"sid={_TWO}", "X-Foo": "2"},
        ("x-foo",) * 2),
}
_C: Final = {"Cookie": f"sid={THEIRS}"}
_BEARER: Final = {"Authorization": f"Bearer {THEIRS}"}
SAME: Final[dict[str, tuple[Headers, Headers]]] = {
    "two labels, one session": (_C, _C),
    "case of Cookie": ({"cookie": f"sid={THEIRS}"}, _C),
    "case of a short one": ({"X-User-Id": "2"}, {"x-user-id": "2"}),  # M9
    "case of a cookie name": ({"Cookie": "SID=2"}, {"Cookie": "sid=2"}),
    "case of the scheme": ({"Authorization": f"bearer {THEIRS}"}, _BEARER),  # M10
    "no scheme": ({"Authorization": THEIRS}, _BEARER),
    "a scheme in a quoted cookie": ({"Cookie": f'access_token="Bearer {THEIRS}"'}, _BEARER),  # M26
    "a scheme in an escaped cookie": ({"Cookie": f"access_token=Bearer%20{THEIRS}"}, _BEARER),
    "a scheme in a cookie, and none": ({"Cookie": f"access_token=Bearer%20{THEIRS}"}, _C),
    "a quoted token after a scheme": ({"Authorization": f'Bearer  "{THEIRS}"'}, _BEARER),
    "a scheme in another header": ({"X-Auth": f"JWT {THEIRS}"}, _BEARER),
    "a cookie without =": ({"Cookie": THEIRS}, _C),
    "eight characters": ({"X-Token": "abcdefgh"}, {"Authorization": "Bearer abcdefgh"}),  # M41
    "load balancer and bot cookies": (  # M30
        {"Cookie": f"sid={THEIRS}; AWSALB=11111111; AWSALBCORS=11111111; __cf_bm=11111111"},
        {"Cookie": f"sid={THEIRS}; AWSALB=22222222; AWSALBTG=22222222; __cf_bm=22222222"}),
    "analytics cookies": (
        {"Cookie": f"sid={THEIRS}; _hjid=11111111; _hjSession_1=11111111"},
        {"Cookie": f"sid={THEIRS}; _hjid=22222222; _hjSessionUser_1=22222222"}),
    "anti-CSRF of the frameworks": (
        {"Cookie": f"sid={THEIRS}; __Host-next-auth.csrf-token=11111111"},
        {"Cookie": f"sid={THEIRS}; __RequestVerificationToken_Lw=22222222"}),
    "order of the headers": ({"X-A": "1", **_C}, {**_C, "X-A": "1"}),
    "order of the cookies": (  # M11
        {"Cookie": f"sid={THEIRS}; t=1"}, {"Cookie": f"t=1;sid={THEIRS}"}),
    "another header": ({"X-Access-Token": THEIRS}, _BEARER),  # M7
    "in a cookie": ({"Cookie": f"token={THEIRS}"}, _BEARER),
    "a cookie of another name": ({"Cookie": f"session={THEIRS}"}, _C),
    "quoted": ({"Cookie": f'sid="{THEIRS}"'}, _C),
    "escaped": ({"Cookie": "sid=abc%3Ddefgh"}, {"Cookie": "sid=abc=defgh"}),
    "quoted, then escaped": ({"Cookie": "sid=%22abcdefgh%22"}, {"Cookie": "sid=abcdefgh"}),
    "User-Agent": ({**_C, "User-Agent": "one"}, {**_C, "User-Agent": "two"}),
    "X-Request-Id": ({**_C, "X-Request-Id": "1"}, {**_C, "X-Request-Id": "2"}),  # M12
    "network headers": ({**_C, "X-Forwarded-For": "127.0.0.1", "Via": "a", "traceparent": "0"},
                        {**_C, "X-Real-Ip": "127.0.0.2", "Forwarded": "for=b", "baggage": "c"}),
    "X-Bughunter": ({**_C, "X-Bughunter-User": "one"}, {**_C, "X-Bughunter-User": "two"}),
    "email": ({**_C, "email": "a@a.test"}, {**_C, "email": "b@b.test"}),
    "role": ({**_C, "role": "user"}, {**_C, "role": "admin"}),
    "theme and audience": ({"Cookie": f"sid={THEIRS}; theme=dark; _ga=GA1.1; _ga_X1=1; lang=fr"},
                           {"Cookie": f"sid={THEIRS}; theme=light; _ga=GA1.2; _gat_b=2; tz=UTC"}),
    "anti-CSRF": ({"Cookie": f"sid={THEIRS}; csrftoken=11111111", "X-CSRF-Token": "11111111"},
                  {"Cookie": f"sid={THEIRS}; XSRF-TOKEN=22222222", "X-CSRF-Token": "22222222"}),
    "one more on a side": ({**_C, "X-Tenant": "acme"}, _C),  # M6
    "one more session on a side": ({**_C, "Authorization": f"Bearer {_ONE}"}, _C),
}
EMPTY: Final[dict[str, tuple[Headers, Headers]]] = {
    "a side has nothing": ({}, _C), "both have nothing": ({}, {}),
    "User-Agent alone": ({"User-Agent": "one"}, _C),
    "a cookie without a value": ({"Cookie": "sid="}, _C), "an empty header": ({"X-Id": ""}, _C),
}


@pytest.mark.parametrize("scheme", [
    "Bearer", "BASIC", "Token", "jwt", "OAuth", "OAuth2", "ApiKey", "Api-Key"])
def test_i1115_a_scheme_of_the_closed_list(scheme: str) -> None:
    for name in ("Authorization", "X-Auth"):  # M27
        assert _doubts({name: f"{scheme} {THEIRS}"}, _C) == {"identity_shared"}
        assert _doubts({name: f"{scheme} {_ONE}"}, {name: f"{scheme} {_TWO}"}) == {""}
        assert _doubts({name: f"x{scheme} {THEIRS}"}, _C) == {""}  # the whole word, no other
        assert _doubts({name: f"{scheme}: {THEIRS}"}, _C) == {""}


def test_i1115_a_short_value_never_leaves_its_name() -> None:
    assert _doubts({"X-Token": "abcdefg"}, {"Authorization": "Bearer abcdefg"}) == {""}  # M41


def test_i1115_limit_a_token_moved_to_a_name_the_other_side_uses() -> None:
    """LIMIT (hyp. 1450): the shape of the user and its tenant, nothing tells them apart."""
    assert _doubts({"Authorization": f"Bearer {THEIRS}", "X-Access-Token": _ONE},
                   {"X-Access-Token": THEIRS}) == {""}


def _doubts(one: Headers, other: Headers) -> set[str]:
    """In both directions, and whatever the labels are."""
    return {attribution_doubt(Identity(a, x), Identity(b, y))
            for x, y in ((one, other), (other, one)) for a, b in (("p", "q"), ("p", "p"))}


@pytest.mark.parametrize("name", DISTINCT)
def test_i1115_the_table_distinct(name: str) -> None:
    one, other, _ = DISTINCT[name]
    assert _doubts(one, other) == {""}


@pytest.mark.parametrize("name", SAME)
def test_i1115_the_table_not_distinct(name: str) -> None:
    assert _doubts(*SAME[name]) == {"identity_shared"}


@pytest.mark.parametrize("name", EMPTY)
def test_i1115_the_table_no_session(name: str) -> None:
    assert _doubts(*EMPTY[name]) == {"identity_no_session"}


@pytest.mark.parametrize("name", [
    "x-request-id", "X-Correlation-Id", "x-trace-id", "X-Amzn-Trace-Id", "traceparent",
    "tracestate", "baggage", "Forwarded", "via", "X-Forwarded-For", "X-Forwarded-Host",
    "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "X-Forwarded-Scheme",
    "X-Forwarded-Prefix", "x-real-ip",
    "X-Bughunter-User", "email", "username", "X-CSRF-Token"])
def test_i1115_a_bystander_header_counts_only_alone(name: str) -> None:
    ones, twos = {name: "11111111"}, {name: "22222222"}
    assert _doubts(ones, twos) == {""}  # M13
    assert _doubts({**_C, **ones}, {**_C, **twos}) == {"identity_shared"}  # M12
    longer = {f"X-Y-{name}": "11111111"}  # the whole name: this one is unknown
    assert _doubts({**_C, **longer}, {**_C, f"X-Y-{name}": "22222222"}) == {""}


@pytest.mark.parametrize("name", [
    "_ga", "_ga_AB12", "_gid", "_gat", "_gat_x", "_gcl_au", "_fbp", "theme", "lang", "language",
    "LOCALE", "timezone", "tz", "currency", "cookieconsent", "cookie_consent", "csrf", "_csrf",
    "csrftoken", "csrf_token", "csrf-token", "_csrf_token", "XSRF-TOKEN", "xsrf", "AWSALB",
    "AWSALBCORS", "AWSALBTG", "AWSALBTGCORS", "__cf_bm", "_hjid", "_hjSessionUser_12",
    "next-auth.csrf-token", "__Host-next-auth.csrf-token", "__Secure-next-auth.csrf-token",
    "__RequestVerificationToken", "__RequestVerificationToken_Lw__"])
def test_i1115_a_bystander_cookie_counts_only_alone(name: str) -> None:
    def cookie(text: str) -> Headers:
        return {"Cookie": text}

    ones, twos = f"{name}=11111111", f"{name}=22222222"
    assert _doubts(cookie(ones), cookie(twos)) == {""}  # M13
    assert _doubts(cookie(f"s=1; {ones}"), cookie(f"s=1; {twos}")) == {"identity_shared"}
    assert _doubts(cookie(f"s=1; z{ones}"), cookie(f"s=1; z{twos}")) == {""}


# BH80 (PLAN §BH80.6): TEST-ONLY completion of the two SUFFIX mutants left alive in BH78
# (identity_carrier UNCHANGED). The names/patterns are matched by a SUFFIX, not by equality.
@pytest.mark.parametrize(
    "name", ["X-Forwarded-Gateway", "X-Forwarded-Client", "X-Forwarded-Region"])
def test_i1115_an_unknown_forwarded_header_still_tells_two_users_apart(name: str) -> None:
    # M58: an x-forwarded-<unknown>, OUT of the list (for/host/proto/port/server/scheme/prefix), is
    # NOT a bystander; turning the list into a wildcard would set it aside by mistake.
    assert _doubts({**_C, name: "1"}, {**_C, name: "2"}) == {""}


@pytest.mark.parametrize("stem", ["_ga_X9", "_gatABC", "_hjFoo", "__RequestVerificationToken_Z9"])
def test_i1115_a_bystander_cookie_keeps_its_suffix_set_aside(stem: str) -> None:
    # M59: _ga_*, _gat*, _hj*, __RequestVerificationToken* are matched WITH their suffix; turning
    # the ``*`` into equality would count the suffixed cookie as a distinguisher by mistake.
    def cookie(text: str) -> Headers:
        return {"Cookie": text}

    assert _doubts(cookie(f"s=1; {stem}=1"), cookie(f"s=1; {stem}=2")) == {"identity_shared"}
    assert _doubts(cookie(f"{stem}=1"), cookie(f"{stem}=2")) == {""}  # alone: a distinguisher


# === I1113 (a) a real IDOR ====================================================================


@pytest.mark.parametrize("own", [None, (404, "nothing here")], ids=["200", "404"])
def test_i1113_a_real_idor_is_found_then_validated_by_every_command(
        own: tuple[int, str] | None, lab: Bench, tmp_path: Path) -> None:
    _serve(lab.site, flawed=True, own=own)
    for command in VALIDATES:
        lab.forget()
        lab.config("idor")
        ran, _ = lab.go("hunt")
        assert (ran.code, _told(ran), lab.findings()) == (0, [], ["draft"])
        assert _wire(ran) == WIRE and lab.tested() == ["idor"]
        ran, _ = lab.go(command)
        assert ran.code == 0 and lab.verdicts() == {"idor": CONFIRMED}, command
        assert _wire(ran) == WIRE
    facts, text = _probe_by_mcp(lab)
    assert (facts["cross_user_access"], facts["unproven"]) == (True, "")
    assert "IDOR CONFIRMED" in text and "INCONCLUSIVE" not in text
    assert _xbow(lab, tmp_path, _texts(A), _texts(B)) is True


def test_i1113_a_campaign_finds_and_validates_it_alone(lab: Bench) -> None:
    _serve(lab.site, flawed=True)
    lab.config("idor")
    lab.go("campaign")
    assert lab.verdicts() == {"idor": CONFIRMED}


@pytest.mark.parametrize("turned", [False, True], ids=["one way", "the other"])
@pytest.mark.parametrize("name", DISTINCT)
def test_i1113_each_distinct_row_on_a_server_that_reads_it(
        name: str, turned: bool, lab: Bench) -> None:
    one, other, (head_one, head_other) = DISTINCT[name]
    if turned:
        one, other, head_one, head_other = other, one, head_other, head_one
    first, second = httpx.Headers(one)[head_one], httpx.Headers(other)[head_other]

    def who(sent: httpx.Request) -> int:
        return (1 if sent.headers.get(head_one) == first else
                2 if sent.headers.get(head_other) == second else 0)

    lab.config("idor", ids={"opA": one, "opB": other})
    _serve(lab.site, who)
    ran, _ = lab.go("hunt")
    assert ran.code == 0 and lab.findings() == []
    assert [h["state"] for h in lab.rows("hypotheses.jsonl")] == ["rejected"]
    lab.forget()
    _serve(lab.site, who, flawed=True)
    ran, _ = lab.go("hunt")
    assert ran.code == 0 and lab.findings() == ["draft"]
    lab.go("validate")
    assert lab.verdicts() == {"idor": CONFIRMED}


# BH80 (PLAN §BH80.6): the clause "a parameter the model adds is confirmed as at 5d87d45" is
# REMOVED — an added parameter is now object_mismatch (table URLS, "a parameter added").


# === I1114 (b) a server that keeps its users apart ============================================

DENIED: Final = {"403": (403, "not yours"), "404": (404, "nothing"), "200": (200, "a home page")}


@pytest.mark.parametrize("denied", DENIED)
def test_i1114_nothing_is_found_and_a_draft_is_retracted(denied: str, lab: Bench) -> None:
    for command in ("hunt", *VALIDATES):
        lab.forget()
        if command == "hunt":
            lab.config("idor")
        else:
            _serve(lab.site, flawed=True)
            lab.drafted("idor")
        _serve(lab.site, denied=DENIED[denied])
        ran, _ = lab.go(command)
        assert _only_wire(command, ran) and _told(ran) == [], command
        if command == "hunt":
            assert (lab.findings(), lab.tested()) == ([], ["idor"])
            assert [h["state"] for h in lab.rows("hypotheses.jsonl")] == ["rejected"]
        else:
            assert lab.verdicts() == {"idor": REJECTED}, command


@pytest.mark.parametrize("flawed", [False, True], ids=["apart", "flawed"])
@pytest.mark.parametrize("name", DISOBEYS)
def test_i1114_whatever_the_model_writes_the_configured_ones_travel(
        name: str, flawed: bool, lab: Bench) -> None:
    lab.config("idor")
    _serve(lab.site, flawed=flawed)
    ran, _ = lab.go("hunt", Scripted(lab.site, DISOBEYS[name]))
    assert ran.code == 0 and _wire(ran) == WIRE  # M1, M2, M3
    assert (lab.findings(), lab.tested(), _told(ran)) == (["draft"] * flawed, ["idor"], [])
    for command in VALIDATES:
        lab.forget()
        _serve(lab.site, flawed=True)
        lab.drafted("idor")
        _serve(lab.site, flawed=flawed)
        ran, _ = lab.go(command, Scripted(lab.site, DISOBEYS[name]))
        assert ran.code == 0 and _only_wire(command, ran), command  # M4
        assert lab.verdicts() == {"idor": CONFIRMED if flawed else REJECTED}, command


def test_i1114_the_ids_may_be_any_number(lab: Bench) -> None:
    """The ids of the configuration, not a default: here the victim's object is /o/1."""
    lab.config(id_map={"/o/{id}": [2, 1]}, attacker="opB", victim="opA")
    _serve(lab.site)
    ran, _ = lab.go("hunt", Scripted(lab.site, {"id_self": 1, "id_other": 2}))
    assert _wire(ran) == [("/o/2", shape.OTHER), ("/o/1", shape.OTHER), ("/o/1", shape.COOKIE),
                          ("/o/1", None)]
    assert lab.findings() == []


# === I1115 (c) the same effective identity on both sides ======================================

# rows of the table whose session the server recognises, by any header
BY_COMMAND: Final = [name for name, (one, other) in SAME.items()
                     if THEIRS in str(one) and THEIRS in str(other)]


def _twice(lab: Bench, name: str) -> dict[str, Headers]:
    one, other = SAME[name]
    return {"opA": one, "opB": other}


@pytest.mark.parametrize("denied", [403, 404])  # 404: ``identity_not_owner`` does not help
@pytest.mark.parametrize("name", BY_COMMAND)
def test_i1115_hunt_concludes_nothing(name: str, denied: int, lab: Bench) -> None:
    _serve(lab.site, denied=(denied, "no"))
    lab.config("idor", ids=_twice(lab, name))
    ran, _ = lab.go("hunt")
    assert [a.status for a in ran.asked] == [denied, 200, 200, 401]  # what used to be confirmed
    _left_alone(lab, ran, "identity_shared")  # M5
    # once repaired, the endpoint is taken up again
    lab.config("idor")
    ran, _ = lab.go("hunt")
    assert _wire(ran) == WIRE and (lab.findings(), lab.tested()) == ([], ["idor"])


@pytest.mark.parametrize("denied", [403, 404])
@pytest.mark.parametrize("command", VALIDATES)
@pytest.mark.parametrize("name", BY_COMMAND)
def test_i1115_validate_keeps_the_draft(
        name: str, command: str, denied: int, lab: Bench) -> None:
    lab.drafted("idor")
    _serve(lab.site, denied=(denied, "no"))
    lab.config("idor", ids=_twice(lab, name))
    ran, _ = lab.go(command)
    assert [a.status for a in ran.asked[:4]] == [denied, 200, 200, 401]
    assert lab.verdicts() == {"idor": _marked("identity_shared")}  # M22
    if command == "campaign":
        assert ran.code == 11
        ((status, _, cause),) = lab.items()
        assert (status, cause) == ("needs_human", "EXHAUSTED_UNPROBED")
    else:
        assert ran.code == 0 and "INCONCLUSIVE:identity_shared (status=draft)" in ran.out
    lab.config("idor")  # repaired: settled
    lab.go("validate")
    assert lab.verdicts() == {"idor": REJECTED}


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
def test_i1115_whatever_the_url_of_the_model_is(command: str, lab: Bench) -> None:
    """A catalogue the LEAD itself points at, read by every user: with one session on both sides it
    still proves nothing (identity_shared). BH80: the model writes the lead's OWN object, so the
    probe runs and the identity check (BH78) is what concludes."""
    catalogue = {"/lib/{id}": [1, 2]}
    url = lab.site.origin + "/lib/{id}"
    _serve(lab.site)
    if command != "hunt":  # a real draft, found with two distinct sessions at the lead's object
        lab.config(id_map=catalogue, attacker="opA", victim="opB")
        assert lab.go("hunt", Scripted(lab.site, {"url_template": url}))[0].code == 0
        assert lab.findings() == ["draft"]
    lab.config(id_map=catalogue, attacker="opA", victim="opB", ids={"opA": B, "opB": B})
    ran, _ = lab.go(command, Scripted(lab.site, {"url_template": url}))
    assert [a.status for a in ran.asked[:4]] == [200, 200, 200, 401]
    if command == "hunt":
        _left_alone(lab, ran, "identity_shared")
    else:
        assert lab.verdicts() == {"idor": _marked("identity_shared")}


@pytest.mark.parametrize("name", BY_COMMAND[:3] + ["another header", "one more on a side"])
def test_i1115_campaign_mcp_probe_and_xbow_conclude_nothing(
        name: str, lab: Bench, tmp_path: Path) -> None:
    _serve(lab.site)
    lab.config("idor", ids=_twice(lab, name))
    ran, _ = lab.go("campaign")
    assert ran.code == 11 and (lab.findings(), lab.tested()) == ([], [])
    assert _told(ran) and set(_told(ran)) == {_line("identity_shared")}
    ((status, event, cause),) = lab.items()
    assert (status, event, cause) == ("needs_human", "HUNT_UNPROBED", "EXHAUSTED_UNPROBED")
    facts, text = _probe_by_mcp(lab)
    assert (facts["cross_user_access"], facts["unproven"]) == (False, "identity_shared")
    assert "INCONCLUSIVE:identity_shared" in text and "CONFIRMED" not in text
    assert _xbow(lab, tmp_path, *SAME[name]) is False


def test_i1115_one_label_on_both_sides(lab: Bench) -> None:
    _serve(lab.site)
    lab.config("idor", label="opB")
    ran, _ = lab.go("hunt")
    _left_alone(lab, ran, "identity_shared")
    facts, text = _probe_by_mcp(lab, identity_self="opB")
    assert (facts["cross_user_access"], facts["unproven"]) == (False, "identity_shared")
    assert "INCONCLUSIVE:identity_shared" in text


def test_i1115_even_a_flawed_server_proves_nothing_then(lab: Bench) -> None:
    """Nothing was tested: neither confirmed nor refuted, seen or not (hyp. 1446)."""
    for own in (None, (200, "object /o/2")):  # the second: the two objects are equal, not seen
        lab.forget()
        _serve(lab.site, flawed=True)
        lab.drafted("idor")
        _serve(lab.site, flawed=True, own=own)
        lab.config("idor", ids={"opA": B, "opB": B})
        lab.go("validate")
        assert lab.verdicts() == {"idor": _marked("identity_shared")}


def test_i1115_the_other_drafts_are_settled(lab: Bench) -> None:
    xss = bh77._vertical("xss", "opB")
    lab.config("idor", **xss)
    assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft", "draft"]
    _serve(lab.site)
    lab.config("idor", ids={"opA": B, "opB": B}, **xss)
    ran, _ = lab.go("validate")
    assert ran.code == 0 and lab.verdicts() == {
        "idor": _marked("identity_shared"), "xss": CONFIRMED}


def test_i1115_hunt_goes_on_with_the_other_verticals(lab: Bench) -> None:
    _serve(lab.site)
    lab.config("idor", ids={"opA": B, "opB": B}, **bh77._vertical("xss", "opB"))
    ran, _ = lab.go("hunt")
    assert ran.code == 0 and _told(ran) == [_line("identity_shared")]
    assert lab.verdicts() == {"xss": ("draft", None)}


def test_i1115_the_reason_of_the_configuration_comes_first(lab: Bench) -> None:
    lab.drafted("idor")
    lab.config("idor", ids={"opA": {**B, "X-Api-Key": ["k"]}, "opB": B})
    lab.go("validate")
    assert lab.verdicts() == {"idor": _marked("identity_incomplete")}


# === I1116 the owner, and a side without a session ============================================


@pytest.mark.parametrize("denied", [401, 403])
def test_i1116_two_sessions_of_one_account(denied: int, lab: Bench) -> None:
    """Decided by the user (PLAN §BH78.3): the attacker is denied its OWN object, M14."""
    lab.drafted("idor")
    for command in VALIDATES:
        _serve(lab.site, lambda sent: 2 * bool(_by_session(sent)), denied=(denied, "no"))
        lab.config("idor")
        ran, _ = lab.go(command)
        assert [a.status for a in ran.asked[:4]] == [denied, 200, 200, 401]
        assert lab.verdicts() == {"idor": _marked("identity_not_owner")}, command
    lab.forget()
    ran, _ = lab.go("hunt")
    _left_alone(lab, ran, "identity_not_owner")
    facts, text = _probe_by_mcp(lab)
    assert (facts["cross_user_access"], facts["unproven"]) == (False, "identity_not_owner")
    assert "INCONCLUSIVE:identity_not_owner" in text


@pytest.mark.parametrize("denied", [401, 403])
def test_i1116_a_refused_own_object_is_an_expired_session(
        denied: int, lab: Bench) -> None:
    """The cross-read was refused as well. The proof saw 200 on that own object: these four answers
    are those of a session that expired, nothing is refuted (BH84, PLAN §BH84.3)."""
    lab.drafted("idor")
    _serve(lab.site, denied=(denied, "no"), own=(denied, "no"))
    ran, _ = lab.go("validate")
    assert [a.status for a in ran.asked] == [denied, denied, 200, 401]
    assert lab.verdicts() == {"idor": _marked("session_expired")}


@pytest.mark.parametrize("own", [404, 410, 500, 302])
def test_i1116_another_answer_on_its_own_object_blocks_nothing(own: int, lab: Bench) -> None:
    """A new account without an object is a common configuration. M15."""
    _serve(lab.site, flawed=True, own=(own, "nothing"))
    lab.config("idor")
    ran, _ = lab.go("hunt")
    assert ran.asked[0].status == own and lab.findings() == ["draft"]


@pytest.mark.parametrize("denied", [404, 302])
def test_i1116_limit_two_sessions_of_one_account_otherwise(denied: int, lab: Bench) -> None:
    """LIMIT (hyp. 1437): a false positive that stays. The day it is closed, change this test."""
    _serve(lab.site, lambda sent: 2 * bool(_by_session(sent)), denied=(denied, "nothing"))
    lab.config("idor")
    lab.go("hunt")
    assert lab.findings() == ["draft"]


def test_i1116_a_side_without_a_session(lab: Bench) -> None:
    """The anonymous control is refused for want of an ordinary header, not of a session. (Not
    ``User-Agent``: the client sets its own on every request.)"""
    def who(sent: httpx.Request) -> int:
        return _by_session(sent) or int("x-requested-with" in sent.headers)

    _serve(lab.site, who, flawed=True)
    lab.config("idor", ids={"opA": {"X-Requested-With": "XMLHttpRequest"}, "opB": B})
    ran, _ = lab.go("hunt")
    assert [a.status for a in ran.asked] == [200, 200, 200, 401]
    _left_alone(lab, ran, "identity_no_session")


# === I1117 (d) nothing else changes ===========================================================


def _former(name: str, path: str) -> str:
    out = bh77._git("show", f"{_BASE}:{path}")
    if out is None or out.returncode != 0:
        pytest.skip("git history unavailable")
    return _dumped(name, out.stdout.decode("utf-8"))


def _dumped(name: str, source: str) -> str:
    (node,) = [n for n in ast.walk(ast.parse(source))
               if isinstance(n, ast.FunctionDef) and n.name == name]
    return ast.dump(node)


@pytest.mark.parametrize("name,path", [
    ("cross_user_read", "src/bughunter/tools/vuln/idor_probe.py"),
    ("_settle", "src/bughunter/orchestrator/pipeline.py"),
    ("_untestable", "src/bughunter/orchestrator/pipeline.py")])
def test_i1117_the_decisions_of_before_are_untouched(name: str, path: str) -> None:
    now = (bh77._REPO / path).read_text("utf-8")
    if name == "_settle":  # BH84 (PLAN §BH84.5): ONE statement, and what its docstring says of it
        for new, old in (
                ("    untestable = untestable or _no_answer(finding, facts)\n", ""),
                ("the re-test could not\n    tell: an identity was not carried, or the server gave "
                 "an error (BH84). That is no refutation:\n    the draft waits for a re-test that "
                 "can.", "an identity could not\n    be carried. That is no refutation: the draft "
                 "waits for a usable identity.")):
            assert now.count(new) == 1
            now = now.replace(new, old)
    assert _dumped(name, now) == _former(name, path)


def _answer(status: int, body: bytes) -> HttpResponse:
    return HttpResponse(status, "", {}, body, "http://h.test/o", None, 1)


def test_i1117_the_probe_says_what_it_said_unless_it_gives_a_reason(tmp_path: Path) -> None:
    ctx = RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=500,
                 count_tokens=len)
    pairs = {"distinct": (A, B), "shared": (B, B), "empty": ({}, B)}
    counted: dict[str, int] = {}
    for kind, (one, other) in pairs.items():
        sessions = SessionStore()
        sessions.set(Identity("a", _texts(one)))
        sessions.set(Identity("b", _texts(other)))
        for statuses in itertools.product((200, 401, 403, 404), repeat=4):
            for bodies in ((b"1", b"2", b"2"), (b"2", b"2", b"2"), (b"1", b"2", b"3")):
                answers = [_answer(*x) for x in zip(statuses, (*bodies, b"no"), strict=True)]
                queue = iter(answers)
                http: Any = types.SimpleNamespace(get=lambda *_a, _q=queue, **_kw: next(_q))
                result = IdorProbe(http, sessions).run(
                    {"url_template": "http://h.test/o/{id}", "id_self": 1, "id_other": 2,
                     "identity_self": "a", "identity_other": "b"}, None, ctx)  # type: ignore[arg-type]
                seen = cross_user_read(*answers)
                reason = ("identity_shared" if kind == "shared" else "" if not seen else
                          "identity_no_session" if kind == "empty" else
                          "identity_not_owner" if statuses[0] in (401, 403) else "")
                case = (kind, statuses, bodies)
                assert result.facts["unproven"] == reason, case  # M14 to M17
                assert result.facts["cross_user_access"] is (seen and not reason), case
                assert (result.replay is not None) is (seen and not reason), case  # M23
                said = ("IDOR CONFIRMED" if seen and not reason else
                        f"INCONCLUSIVE:{reason}" if reason else "no cross-user access")
                assert f": {said}\n" in result.summary, case
                assert f"attacker_got_victim_data={seen and not reason}" in result.summary
                counted[said] = counted.get(said, 0) + 1
    assert counted["IDOR CONFIRMED"] == 4 and set(counted) == {
        "IDOR CONFIRMED", "no cross-user access", "INCONCLUSIVE:identity_shared",
        "INCONCLUSIVE:identity_no_session", "INCONCLUSIVE:identity_not_owner"}


def test_i1117_an_anonymous_attacker_who_sees_nothing_is_as_before(lab: Bench) -> None:
    _serve(lab.site)
    lab.config("idor", ids={"opA": {}, "opB": B})
    ran, _ = lab.go("hunt")
    assert (ran.code, ran.err) == (0, [shape._a11()])
    assert (lab.findings(), lab.tested()) == ([], ["idor"])
    ((state, rationale),) = [(h["state"], h["rationale"]) for h in lab.rows("hypotheses.jsonl")]
    assert (state, rationale) == ("rejected", "attacker@own=401 attacker@victim=401 "
                                  "victim@own=200; attacker_got_victim_data=False")


def _hunt_one(folder: Path, mp: pytest.MonkeyPatch, facts: dict[str, Any], **more: Any
              ) -> tuple[pipeline.HuntOutcome, Memory]:
    """``hunt_idor_one`` on fixed facts, returned by the LAST step of the budget."""
    memory = Memory(folder, clock=lambda: 1_700_000_000.0)
    ep = memory.add_endpoint(Endpoint(
        "ep_1", "", "GET", "http://h.test/o/{id}", "h.test", "/o/{id}", auth=True))
    seen = ToolResult(tool="idor_probe", summary="s", raw_ref="rs", truncated=False, facts={
        "captured": True, "request_ref": "rq", "response_ref": "rs", "diff": "x", **facts})
    mp.setattr(pipeline, "run_react", lambda *_a, **_kw: [
        StepResult(1, ToolCall("idor_probe", {}), seen, None, False, outcome="observed")])
    deps: Any = pipeline.RuntimeDeps(
        card=types.SimpleNamespace(id="card-x", reasoning="never"),  # type: ignore[arg-type]
        provider=None, template=get_template("generic"), budget=None,  # type: ignore[arg-type]
        guard=None, ctx=None, memory=memory, logger=None, tools={},  # type: ignore[arg-type]
        tool_specs=[], pkg_root=_SRC, skills_root=bh77.assets.skills_root())
    return pipeline.hunt_idor_one(
        deps, ep, attacker="opA", victim="opB", id_pair=(1, 2), **more), memory


@pytest.mark.parametrize("reason", sorted(REASONS))
def test_i1117_the_outcome_of_a_hunt_that_proved_nothing(
        reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """No cause is flagged, even when the probe answered on the last step of the budget."""
    out, memory = _hunt_one(tmp_path, monkeypatch, {
        "cross_user_access": False, "unproven": reason}, max_steps=1)
    assert out == pipeline.HuntOutcome(
        "ep_1", "idor", probed=False, positive=False, hypothesis=None, finding=None,
        digest=pipeline.FactsDigest("idor", probed=False, signal=False))
    assert (memory.hypotheses(), memory.findings()) == ([], [])
    assert [e.tested_for for e in memory.endpoints()] == [[]]
    said = capsys.readouterr()
    assert (said.out, said.err) == ("", _line(reason) + "\n")


def test_i1117_the_runtime_is_not_changed_by_the_binding() -> None:
    # BH80 (PLAN §BH80.6): the binding now JUDGES the model's URL; the lead comes from the claim.
    lead = "http://h.test/o/{id}"
    claim = {"identity_self": "a", "identity_other": "b", "id_self": 1, "id_other": 2,
             "url_template": lead, "x": 3}
    ran: list[dict[str, Any]] = []
    result = ToolResult(tool="idor_probe", summary="s", raw_ref="r", truncated=False,
                        facts={"cross_user_access": True, "unproven": ""},
                        replay=bh77._proof("a", "b"))
    probe = types.SimpleNamespace(
        name="idor_probe", category="AUTHENTICATED_TESTING",
        run=lambda args, _g, _c: (ran.append(args), result)[1])
    other = object()
    deps: Any = pipeline.RuntimeDeps(*[None] * 8, tools={  # type: ignore[arg-type]
        "idor_probe": probe, "xss_probe": other}, tool_specs=[], pkg_root=_SRC, skills_root=_SRC)
    bound = pipeline._bound_idor(deps, claim)
    assert deps.tools["idor_probe"] is probe and bound.tools["xss_probe"] is other
    tool = bound.tools["idor_probe"]
    assert (tool.name, tool.category) == ("idor_probe", "AUTHENTICATED_TESTING")
    fixed = {"identity_self": "a", "identity_other": "b", "id_self": 1, "id_other": 2}
    nothing: Any = None
    # the URL wholly LEFT OUT passes through unchanged, ids/identities added (M43 / M44)
    mine = {"id_self": 9, "note": "kept"}
    assert tool.run(mine, nothing, nothing) is result and mine == {"id_self": 9, "note": "kept"}
    assert ran == [{"note": "kept", **fixed}]
    # the EXACT lead object goes to the probe, URL untouched, nothing added (M44)
    assert tool.run({"url_template": lead}, nothing, nothing) is result
    assert ran[-1] == {"url_template": lead, **fixed} and ran[-1]["url_template"] is lead
    # every DEVIATION is answered with object_mismatch and the probe is NOT run (M45)
    before = len(ran)
    for url in ("http://h.test/x/{id}", "http://h.test/o/{id}/avatar", "http://h.test/o/{id}.json",
                "http://h.test/o/{id}?view=public", "https://h.test/o/{id}",
                "http://h.test/o/%7Bid%7D", " /o/{id}\t", "http://h.test/o/2", "", 7):
        out = tool.run({"url_template": url}, nothing, nothing)
        assert out is not result and out.facts == {
            "cross_user_access": False, "unproven": "object_mismatch", "captured": False}
        assert (out.tool, out.raw_ref, out.replay) == ("idor_probe", "", None)
        assert "INCONCLUSIVE:object_mismatch" in out.summary
    assert len(ran) == before  # no deviation ever reached the probe
    without: Any = pipeline.RuntimeDeps(*[None] * 8, tools={},  # type: ignore[arg-type]
                                        tool_specs=[], pkg_root=_SRC, skills_root=_SRC)
    assert pipeline._bound_idor(without, claim) is without


# --- the URL of the model: as at 5d87d45, false positives included (BH-80) ----------------------


def _shop(site: Flaws, *, flawed: bool) -> None:
    """Behind the login. Object ``n`` of ``/o/<n>`` and of ``/index?page=order&id=<n>`` belongs to
    user ``n``, unless ``flawed``; the one of ``/other/<n>`` always does. Every user may read
    ``/lib/<n>``, ``/o/<n>.json``, ``/o/<n>/avatar``, ``?view=public`` and ``page=book``, where
    the LAST ``page`` wins. ``view`` and ``id`` are read as by a server that splits on ``&`` AND on
    ``;`` (PLAN §BH81.1); the card names its object, or the probe would see one page for all. Every
    user may also read whatever is not under ``/shops/1/``, ``/shops/%7B…``, ``/a/1/b/2/`` or
    ``/users/5/``, the parents of the leads of BH88: the RAW path is read, ``/shops/1;view=public/``
    is not ``1``. So may they whatever has a last ``shop`` other than ``1``, or a ``uid`` other than
    ``5`` (BH89). Object 7, the one of the concrete records, belongs to user 1, and
    ``/shops/1/items/7.json`` is that object (BH93)."""
    def page(sent: httpx.Request, _shop: Any) -> tuple[int, str, list[tuple[str, str]]]:
        path, user, params = sent.url.path, _by_session(sent), sent.url.params
        if not user:
            return 401, "login first", []
        if path.startswith("/lib/") or (
                path.endswith((".json", "/avatar")) and not path.startswith("/shops/1/")):
            return 200, f"shared {path}", []
        if re.match(r"/shops/(?!1/|%7B)|/a/1/b/(?!2/)|/users/(?!5/)", sent.url.raw_path.decode()):
            return 200, f"shared {path}", []
        if params.get_list("shop")[-1:] not in ([], ["1"]) or params.get("uid", "5") != "5":
            return 200, f"shared {path} {params.get('id')}", []
        if "view=public" in sent.url.query.decode().replace(";", "&").split("&"):
            return 200, f"card {path} {params.get('id')}", []
        if path == "/index":
            if params.get_list("page")[-1] == "book":
                return 200, f"book {params['id']}", []
            number = params["id"].split(";", 1)[0]
        else:
            number = path.rsplit("/", 1)[1].removesuffix(".json")
        if number == str(user) or (number, user) == ("7", 1) or (
                flawed and not path.startswith("/other/")):
            return 200, f"object {number}", []
        return 403, "not yours", []

    site.page = page  # type: ignore[method-assign]


PAGES: Final = "/index?page=order&id={id}"
TABS: Final = "/index?page=order&tab=1"
SHOPS: Final = "/index?page=order&shop=1"
# BH80 (PLAN §BH80.3): what ``hunt``, then each of VALIDATES on a real draft, gives as
# (exit code, status and verdict, endpoint tested?). NOTHING/FOUND/STOPPED are WRITTEN from a run
# of 5d87d45 and never recomputed; MISMATCH is the new issue BH80 adds.
Row = tuple[int, tuple[str, str | None] | None, bool]
FOUND: Final[tuple[Row, ...]] = ((0, ("draft", None), True), *[(0, CONFIRMED, True)] * 3)
NOTHING: Final[tuple[Row, ...]] = ((0, None, True), *[(0, REJECTED, True)] * 3)
# the model's URL does not aim at the lead object: the probe is NOT run (no request). At ``hunt``
# no finding, NO hypothesis, endpoint NOT tested, a stderr line; at ``validate`` (CLI and MCP) the
# draft is kept, marked INCONCLUSIVE:object_mismatch, exit 0, NEVER retracted (hyp. 1449 and 1452
# CLOSE). The campaign keeps it too but exits 11 — a draft is left inconclusive (as for every
# unprobed draft, BH78), needs_human.
MISMATCH: Final[tuple[Row, ...]] = (
    (0, None, False), (0, _marked("object_mismatch"), True),
    (0, _marked("object_mismatch"), True), (11, _marked("object_mismatch"), True))
# the command stops when there is no URL at all (the probe raises KeyError); unchanged (hyp. 1456).
STOPPED: Final[tuple[Row, ...]] = (
    (1, None, False), (1, ("draft", None), True), (0, ("draft", None), True),
    (1, ("draft", None), True))
_O: Final = "/o/{id}"
_GUID: Final = "ABCDEF12-4F89-41D3-9A0C-0305E82C3301"
_OTHER: Final = "9f2504e0-4f89-41d3-9a0c-0305e82c3302"
# case -> (key of id_map, the URL of the record when it is not the key, what the model asks for,
# the outcome on a server that keeps its users apart, the one on a flawed server)
URLS: Final[dict[str, tuple[str, str | None, str | None, tuple[Row, ...], tuple[Row, ...]]]] = {
    "as told": (_O, None, _O, NOTHING, FOUND),
    "a catalogue": (_O, None, "/lib/{id}", MISMATCH, MISMATCH),  # FP removed; BH-80
    "a sub-path": (_O, None, "/o/{id}/avatar", MISMATCH, MISMATCH),  # FP removed; BH-80
    "another path": (_O, None, "/other/{id}", MISMATCH, MISMATCH),  # no FP, no silent loss; BH-80
    "a parameter added": (_O, None, "/o/{id}?format=json", MISMATCH, MISMATCH),  # BH-80
    "a parameter that shows something else": (
        _O, None, "/o/{id}?view=public", MISMATCH, MISMATCH),  # FP removed; BH-80
    "{id} in the query": (PAGES, None, PAGES, NOTHING, FOUND),
    "a parameter given twice": (
        PAGES, None, PAGES + "&page=book", MISMATCH, MISMATCH),  # FP removed; BH-80
    "a representation": (_O, None, "/o/{id}.json", MISMATCH, MISMATCH),  # FP removed; BH-80
    "left out": (_O, None, None, STOPPED, STOPPED),  # the URL is wholly absent; unchanged
    "without {id}": (_O, None, "/o/2", MISMATCH, MISMATCH),  # present, no {id} (hyp. 1452); BH-80
    "a concrete record, {id} asked": (_O, "/o/7", _O, NOTHING, FOUND),
    "a concrete record, as it is": (_O, "/o/7", "/o/7", MISMATCH, MISMATCH),  # FP removed; BH-80
    # BH81 (I1149): what follows a ; belongs to the value
    "another view behind a ;": (  # FP removed; refused by both readings, and by R8
        TABS + ";view=mine&id={id}", None, TABS + ";view=public&id={id}", MISMATCH, MISMATCH),
    "a view added behind a ;": (  # FP removed, the lead has no ; at all; as above
        TABS + "&id={id}", None, TABS + ";view=public&id={id}", MISMATCH, MISMATCH),
    "a lead with a ;, as told": (
        TABS + ";view=mine&id={id}", None, TABS + ";view=mine&id={id}", NOTHING, FOUND),
    "a ; after {id}, as told": (
        "/index?page=order&id={id};v=1", None, "/index?page=order&id={id};v=1", NOTHING, FOUND),
    "a view behind a ; in a placeholder": (  # F1, FP removed; M66 with M134
        TABS + "&id={id}", None,
        "/index?page=order&tab=<;view=public;>&id={id}", MISMATCH, MISMATCH),
    "a raw ; for an encoded one": (  # F2, FP removed; M66, M67
        TABS + "%3Bview=public&id={id}", None, TABS + ";view=public&id={id}", MISMATCH, MISMATCH),
    "; and %3B exchanged around a view": (  # G3, FP removed; M66, M67
        "/index?page=order&x=;;view=public%3B&id={id}", None,
        "/index?page=order&x=%3B;view=public;&id={id}", MISMATCH, MISMATCH),
    "a lead with an encoded ;, as told": (
        TABS + "%3Bview=public&id={id}", None, TABS + "%3Bview=public&id={id}", NOTHING, FOUND),
    # BH88 (I1153): a concrete segment of the path does not vary
    "another shop": (  # FP removed; M102
        "/shops/1/items/{id}", None, "/shops/2/items/{id}", MISMATCH, MISMATCH),
    "the same shop, as told": (
        "/shops/1/items/{id}", None, "/shops/1/items/{id}", NOTHING, FOUND),
    "another segment, deeper": (  # FP removed; M124
        "/a/1/b/2/c/{id}", None, "/a/1/b/3/c/{id}", MISMATCH, MISMATCH),
    "a view behind a ; in the path": (  # FP removed; M102
        "/shops/1/items/{id}", None, "/shops/1;view=public/items/{id}", MISMATCH, MISMATCH),
    "the hole on the shop too": (  # FP removed; M102
        "/shops/1/items/{id}", None, "/shops/{id}/items/{id}", MISMATCH, MISMATCH),
    "the hole in the fragment": (  # a real draft was retracted (hyp. 1523); M104
        _O, None, "/o/7#{id}", MISMATCH, MISMATCH),
    "the orders of another user": (  # FP removed; M102
        "/users/5/orders/{id}", None, "/users/6/orders/{id}", MISMATCH, MISMATCH),
    "another site, for a GUID in braces": (  # FP removed; M104 with M118 and M127
        f"/shops/%7B{_GUID}%7D/items/{{id}}", None, "/shops/2/items/{id}", MISMATCH, MISMATCH),
    "the orders of any user, for a named one": (  # FP removed; M104
        "/users/{uid}/orders/{id}", None, "/users/6/orders/{id}", MISMATCH, MISMATCH),
    "the orders of the same user, as told": (
        "/users/5/orders/{id}", None, "/users/5/orders/{id}", NOTHING, FOUND),
    # BH89 (I1157): a concrete parameter of the query does not vary
    "query: another shop": (  # FP removed; M134
        SHOPS + "&id={id}", None, "/index?page=order&shop=2&id={id}", MISMATCH, MISMATCH),
    "query: the same shop, as told": (
        SHOPS + "&id={id}", None, SHOPS + "&id={id}", NOTHING, FOUND),
    "query: the same shop, the parameters moved": (  # M136
        SHOPS + "&id={id}", None, "/index?id={id}&shop=1&page=order", NOTHING, FOUND),
    "query: a named placeholder is the tested id": (
        SHOPS + "&id={id}", SHOPS + "&id={order}", SHOPS + "&id={id}", NOTHING, FOUND),
    "query: a concrete id is the tested one": (
        SHOPS + "&id={id}", SHOPS + "&id=7", SHOPS + "&id={id}", NOTHING, FOUND),
    "query: one of several": (  # FP removed; M134
        SHOPS + "&uid=5&tab=1&id={id}", None, SHOPS + "&uid=6&tab=1&id={id}", MISMATCH, MISMATCH),
    "query: the hole on the shop too": (  # FP removed; M134
        SHOPS + "&id={id}", None, "/index?page=order&shop={id}&id={id}", MISMATCH, MISMATCH),
    "query: the hole on the shop, the id in the path": (  # FP removed; M134
        "/o/{id}?shop=1", None, "/o/{id}?shop={id}", MISMATCH, MISMATCH),
    "query: the hole moved": (  # the hole tested the shop, not the id (hyp. 1523); M134
        SHOPS + "&id={id}", None, "/index?page=order&shop={id}&id=2", MISMATCH, MISMATCH),
    "query: two shops exchanged": (  # FP removed; M135
        "/index?page=order&shop=2&shop=1&id={id}", None,
        "/index?page=order&shop=1&shop=2&id={id}", MISMATCH, MISMATCH),
    "query: any user, for a named one": (  # FP removed; M141
        "/index?page=order&uid={uid}&id={id}", None, "/index?page=order&uid=6&id={id}",
        MISMATCH, MISMATCH),
    # BH93 (I1176): a lead without {id} varies at one place, the one of the {id} of its key
    "two names: the user and the order together": (  # FP removed; M155
        "/users/{uid}/orders/{oid}", None, "/users/{id}/orders/{id}", MISMATCH, MISMATCH),
    "two names: the orders of one user": (
        "/users/{uid}/orders/{oid}", None, "/users/5/orders/{id}", NOTHING, FOUND),
    "a concrete record: the hole on the shop": (  # FP removed; M163
        "/shops/1/items/{id}", "/shops/1/items/7", "/shops/{id}/items/7", MISMATCH, MISMATCH),
    "a concrete record: the hole on the item": (
        "/shops/1/items/{id}", "/shops/1/items/7", "/shops/1/items/{id}", NOTHING, FOUND),
    "a concrete record: the hole on the shop, in the query": (  # FP removed; M163, M166
        SHOPS + "&id={id}", SHOPS + "&id=7", "/index?page=order&shop={id}&id=7",
        MISMATCH, MISMATCH),
    "a concrete record: the hole on the shop of a representation": (  # FP removed; M170
        "/shops/1/items/{id}.json", "/shops/1/items/7.json", "/shops/{id}/items/7.json",
        MISMATCH, MISMATCH),
    "a key that names the user: the orders of the one of the record": (  # M167
        "/users/{uid}/orders/{id}", "/users/5/orders/7", "/users/5/orders/{id}", NOTHING, FOUND),
    "a key that names the user: the hole there": (  # FP removed; M163
        "/users/{uid}/orders/{id}", "/users/5/orders/7", "/users/{id}/orders/7",
        MISMATCH, MISMATCH),
    # BH95 (I1178): the parameters of one name keep their order, the last ``page`` wins here
    "one name twice, the two values exchanged": (  # FP removed; M174
        "/index?page=book&page=order&id={id}", None, "/index?page=order&page=book&id={id}",
        MISMATCH, MISMATCH),
}
# the URL of the record, or the key -> the URL that finds the draft, when it is not the key. The
# last is the wrong one: for that record the right one, ``{id}.json``, is refused (hyp. 1530)
DRAFTED: Final = {"/users/{uid}/orders/{oid}": "/users/5/orders/{id}",
                  "/users/5/orders/7": "/users/5/orders/{id}",
                  "/shops/1/items/7.json": "/shops/{id}/items/7.json"}


@pytest.mark.parametrize("flawed", [False, True], ids=["apart", "flawed"])
@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("case", URLS)
def test_i1117_the_url_of_the_model_gives_what_it_gave(
        case: str, command: str, flawed: bool, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    key, record, asked, *outcomes = URLS[case]
    if record is not None:
        memory = cli._memory(TARGET)
        memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=lab.site.origin + record,
            host=TARGET, path=key, auth=True, source="katana"))
    lab.config(id_map={key: [1, 2]}, attacker="opA", victim="opB")
    if command != "hunt":  # a real draft, found at the right URL
        _shop(lab.site, flawed=True)
        with monkeypatch.context() as before:
            if record == "/shops/1/items/7.json":  # no right URL passes: a draft from before BH93
                before.setattr(pipeline, "_hole_of_key", lambda _asked, _key: True)
            lab.go("hunt", Scripted(lab.site, {
                "url_template": lab.site.origin + DRAFTED.get(record or key, key)}))
        assert lab.findings() == ["draft"]
    _shop(lab.site, flawed=flawed)
    ran, _ = lab.go(command, Scripted(lab.site, {
        "url_template": None if asked is None else lab.site.origin + asked}))
    rows = outcomes[flawed]
    code, verdict, tested = rows[["hunt", *VALIDATES].index(command)]
    assert (ran.code, lab.verdicts(), lab.tested()) == (
        code, {} if verdict is None else {"idor": verdict}, ["idor"] * tested)
    if command == "hunt":
        assert [h["state"] for h in lab.rows("hypotheses.jsonl")] == (
            [] if not tested else ["confirmed" if verdict else "rejected"])
    # the probe sends its four requests ONLY when the model aims at the lead object (NOTHING/FOUND);
    # a deviation (MISMATCH) or a wholly-absent URL (STOPPED) sends nothing.
    sends = rows in (NOTHING, FOUND)
    wire = [(asked.replace("{id}", str(n)), cookie) for n, cookie in (  # type: ignore[union-attr]
        (1, shape.COOKIE), (2, shape.COOKIE), (2, shape.OTHER), (2, None))] if sends else []
    assert _wire(ran) == wire * (2 if command == "campaign" and rows is NOTHING else 1)
    # the object_mismatch stderr line is said by ``hunt`` only, and only on a deviation.
    assert _told(ran) == ([_line("object_mismatch")] if command == "hunt" and rows is MISMATCH
                          else [])


def _parts(query: str) -> list[str]:
    return query.replace(";", "&").split("&")


def _last_view(query: str) -> str:
    """The ``view`` of a server that decodes the query, cuts it, and keeps the last."""
    return [part for part in _parts(unquote(query)) if part.startswith("view=")][-1]


# BH81 (I1149): servers that ``_shop`` is not. name -> (the lead, what the model asks, does the
# server have the flaw?, the answer it gives to a logged-in user instead of the one of ``_shop``)
Instead = Callable[[str], tuple[int, str, list[tuple[str, str]]] | None]
OTHERWISE: Final[dict[str, tuple[str, str, bool, Instead]]] = {
    # it decodes the query BEFORE it splits it: a FALSE CONFIRMED with M66 and M134
    "an encoded ; in a placeholder": (
        TABS + "&id={id}", "/index?page=order&tab=<%3Bview=public%3B>&id={id}", False,
        lambda query: (200, f"card {query}", []) if "view=public" in _parts(unquote(query))
        else None),
    # it answers 404 without its ``view``: a REAL draft is retracted with M66
    "an encoded ; for a raw one": (
        TABS + ";view=mine&id={id}", TABS + "%3Bview=mine&id={id}", True,
        lambda query: None if "view=mine" in _parts(query) else (404, "no such view", [])),
    # G2, the order of what only an encoded ; separates: a FALSE CONFIRMED with M66, M72
    "a view behind an encoded ;, moved last": (
        TABS + "%3Bview=public&view=mine&id={id}",
        "/index?page=order&view=mine&tab=1%3Bview=public&id={id}", False,
        lambda query: (200, f"card {query}", []) if _last_view(query) == "view=public" else None),
    # G2 again: a REAL draft is retracted with M66, M72
    "a view behind an encoded ;, moved first": (
        "/index?page=order&view=old&tab=1%3Bview=mine&id={id}",
        TABS + "%3Bview=mine&view=old&id={id}", True,
        lambda query: None if _last_view(query) == "view=mine" else (404, "no such view", [])),
    # BH89: two bytes that are not UTF-8, on a server that reads bytes (hyp. 1525); M138
    "another byte": (
        "/index?page=order&tab=%E9&id={id}", "/index?page=order&tab=%E8&id={id}", False,
        lambda query: (200, f"card {query}", []) if "%E8" in query else None),
}


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("case", OTHERWISE)
def test_i1149_an_encoded_semicolon_on_the_server_it_misleads(
        case: str, command: str, lab: Bench) -> None:
    lead, asked, flawed, instead = OTHERWISE[case]
    lab.config(id_map={lead: [1, 2]}, attacker="opA", victim="opB")
    if command != "hunt":  # a real draft, found at the right URL
        _shop(lab.site, flawed=True)
        lab.go("hunt", Scripted(lab.site, {"url_template": lab.site.origin + lead}))
        assert lab.findings() == ["draft"]
    _shop(lab.site, flawed=flawed)
    shop = lab.site.page

    def page(sent: httpx.Request, _shop: Any) -> tuple[int, str, list[tuple[str, str]]]:
        answer = shop(sent, _shop)
        return answer if answer[0] == 401 else instead(sent.url.query.decode()) or answer

    lab.site.page = page  # type: ignore[method-assign]
    ran, _ = lab.go(command, Scripted(lab.site, {"url_template": lab.site.origin + asked}))
    code, verdict, tested = MISMATCH[["hunt", *VALIDATES].index(command)]
    assert (ran.code, lab.verdicts(), lab.tested(), _wire(ran)) == (
        code, {} if verdict is None else {"idor": verdict}, ["idor"] * tested, [])


# --- the pure predicate, both directions (PLAN §BH80.2 B, §BH88.2, §BH89.2, §BH93.2, §BH95.2)
_H: Final = "http://h.test"
# name -> (what the model asks, the lead template/object, is it the lead's object?)
TARGETS: Final[dict[str, tuple[str, str, bool]]] = {
    # R1: the LITERAL {id} hole is required; %7Bid%7D decodes to {id} but is NOT the hole
    "as told": (f"{_H}/o/{{id}}", f"{_H}/o/{{id}}", True),
    "no hole at all": (f"{_H}/o/2", f"{_H}/o/{{id}}", False),  # M46 / hyp. 1452
    "an empty url": ("", f"{_H}/o/{{id}}", False),
    "the hole, percent-encoded": (f"{_H}/o/%7Bid%7D", f"{_H}/o/{{id}}", False),
    # R2: same origin, default ports normalised, host case-insensitive
    "the default port, spelt out": (f"{_H}:80/o/{{id}}", f"{_H}/o/{{id}}", True),  # M48
    "the host in upper case": ("http://H.TEST/o/{id}", f"{_H}/o/{{id}}", True),
    "another scheme": ("https://h.test/o/{id}", f"{_H}/o/{{id}}", False),  # M48
    "another host": ("http://other.test/o/{id}", f"{_H}/o/{{id}}", False),  # M48
    "another port": (f"{_H}:8080/o/{{id}}", f"{_H}/o/{{id}}", False),
    "a relative url": (" /o/{id}", f"{_H}/o/{{id}}", False),
    # R3: strict path structure; NO suffix/representation/sub-path tolerance, against the LEAD
    "a different segment": (f"{_H}/lib/{{id}}", f"{_H}/o/{{id}}", False),  # M49
    "a sub-path": (f"{_H}/o/{{id}}/avatar", f"{_H}/o/{{id}}", False),  # M50
    "a sub-path that IS the lead": (f"{_H}/o/{{id}}/export", f"{_H}/o/{{id}}/export", True),  # M50
    "an extension": (f"{_H}/o/{{id}}.json", f"{_H}/o/{{id}}", False),  # M51
    "an extension that IS the lead": (f"{_H}/o/{{id}}.json", f"{_H}/o/{{id}}.json", True),  # M51
    "a trailing slash": (f"{_H}/o/{{id}}/", f"{_H}/o/{{id}}", True),  # M52
    "a doubled slash": (f"{_H}/o//{{id}}", f"{_H}/o/{{id}}", True),  # M52
    "a percent-encoded segment": (f"{_H}/%6F/{{id}}", f"{_H}/o/{{id}}", True),  # M52
    "an encoded slash is not a separator": (f"{_H}/o%2Fx/{{id}}", f"{_H}/o/x/{{id}}", False),
    "an id as a sub-part of a segment": (
        f"{_H}/invoices/{{id}}.pdf", f"{_H}/invoices/{{invoiceId}}.pdf", True),
    # R4: strict query; nothing added/removed/repeated/re-valued; brackets kept; ; not a separator
    "the same query": (f"{_H}/i?page=order&id={{id}}", f"{_H}/i?page=order&id={{id}}", True),
    "a parameter added": (f"{_H}/o/{{id}}?view=public", f"{_H}/o/{{id}}", False),  # M53
    "a parameter repeated": (
        f"{_H}/i?page=order&id={{id}}&page=book", f"{_H}/i?page=order&id={{id}}", False),  # M53
    "a parameter re-valued": (f"{_H}/i?page=book&id={{id}}", f"{_H}/i?page=order&id={{id}}", False),
    "a parameter removed": (f"{_H}/i?id={{id}}", f"{_H}/i?page=order&id={{id}}", False),  # M53
    "a bracket sibling": (f"{_H}/i?page[size]={{id}}", f"{_H}/i?page[number]={{id}}", False),  # M54
    "the same bracket name": (f"{_H}/i?page[size]={{id}}", f"{_H}/i?page[size]={{id}}", True),
    "a semicolon is not a separator": (
        f"{_H}/i?a=1;b=2&id={{id}}", f"{_H}/i?a=1;b=2&id={{id}}", True),
    "a semicolon split in two": (f"{_H}/i?a=1&b=2&id={{id}}", f"{_H}/i?a=1;b=2&id={{id}}", False),
    # R5 + R6: only the id may vary; id moved path<->query; renamed variable; a word is not an id
    "the id moved to the query": (f"{_H}/o?id={{id}}", f"{_H}/o?id={{id}}", True),
    "the id moved, lead keeps it in the path": (f"{_H}/o?id={{id}}", f"{_H}/o/{{id}}", False),
    "a concrete id value is the object": (f"{_H}/o/{{id}}", f"{_H}/o/7", True),  # M55
    "a renamed placeholder in the lead": (f"{_H}/o/{{id}}", f"{_H}/o/{{orderId}}", True),  # M56
    "an angle placeholder in the lead": (f"{_H}/o/{{id}}", f"{_H}/o/<int:id>", True),  # M56
    "a colon placeholder in the lead": (f"{_H}/o/{{id}}", f"{_H}/o/:id", True),  # M56
    "two ids, hole on the first": (
        f"{_H}/users/{{id}}/orders/7", f"{_H}/users/{{uid}}/orders/{{oid}}", True),
    "two ids, hole on the second": (
        f"{_H}/users/5/orders/{{id}}", f"{_H}/users/{{uid}}/orders/{{oid}}", True),
    "a plain word is not an id": (f"{_H}/o/books?x={{id}}", f"{_H}/o/{{id}}", False),  # M57
    # BH81 (I1148, PLAN §BH81.3): a query value that holds a ; is compared WHOLE. True before
    # (most are refused by BOTH readings of v1.123.1, and by R8 since BH89: no mutant alone turns
    # those red)
    "; another tail": (
        f"{_H}/i?tab=1;view=public&id={{id}}", f"{_H}/i?tab=1;view=mine&id={{id}}", False),
    "; a tail added": (
        f"{_H}/i?tab=1;view=public&id={{id}}", f"{_H}/i?tab=1&id={{id}}", False),
    "; the tail removed": (
        f"{_H}/i?tab=1&id={{id}}", f"{_H}/i?tab=1;view=mine&id={{id}}", False),
    "; an empty tail added": (
        f"{_H}/i?tab=1;&id={{id}}", f"{_H}/i?tab=1&id={{id}}", False),
    "; another number before an empty tail": (
        f"{_H}/i?tab=2;&id={{id}}", f"{_H}/i?tab=1;&id={{id}}", False),
    "; a tail added, percent-encoded": (
        f"{_H}/i?tab=1%3Bview=public&id={{id}}", f"{_H}/i?tab=1&id={{id}}", False),
    "; a tail added to the value of a placeholder": (
        f"{_H}/i?uid=5;view=public&id={{id}}", f"{_H}/i?uid={{uid}}&id={{oid}}", False),
    "; another number before the same tail": (
        f"{_H}/i?tab=2;v=1&id={{id}}", f"{_H}/i?tab=1;v=1&id={{id}}", False),
    "; LIMIT a concrete lead, the hole alone": (  # hyp. 1516
        f"{_H}/i?id={{id}}", f"{_H}/i?id=7;v=1", False),
    "; LIMIT a colon lead, the hole alone": (  # hyp. 1516
        f"{_H}/i?id={{id}}", f"{_H}/i?id=:id;v=1", False),
    # false before, false still
    "; LIMIT a concrete lead, its tail kept": (  # hyp. 1516
        f"{_H}/i?id={{id}};v=1", f"{_H}/i?id=7;v=1", False),
    "; LIMIT a colon lead, its tail kept": (  # hyp. 1516; M61
        f"{_H}/i?id={{id}};v=1", f"{_H}/i?id=:id;v=1", False),
    "; a number for a placeholder, before the same tail": (
        f"{_H}/i?uid=5;v=1&id={{id}}", f"{_H}/i?uid={{uid}};v=1&id={{oid}}", False),
    "; another tail after a word": (
        f"{_H}/i?tab=x;view=public&id={{id}}", f"{_H}/i?tab=x;view=mine&id={{id}}", False),
    "; a tail added after the hole": (f"{_H}/i?id={{id}};v=1", f"{_H}/i?id=7", False),
    "; another tail after the hole": (f"{_H}/i?id={{id}};v=2", f"{_H}/i?id={{id}};v=1", False),
    # true before, true still
    "; the same value": (
        f"{_H}/i?tab=1;view=mine&id={{id}}", f"{_H}/i?tab=1;view=mine&id={{id}}", True),
    "; the same tail after the hole": (
        f"{_H}/i?id={{id}};v=1", f"{_H}/i?id={{id}};v=1", True),
    "; the same tail after a renamed placeholder": (
        f"{_H}/i?id={{id}};v=1", f"{_H}/i?id={{orderId}};v=1", True),  # M63
    "a concrete id value in the query": (f"{_H}/i?id={{id}}", f"{_H}/i?id=7", True),
    # no ; in the query: BH81 moved nothing there. These three were LIMITS, not wishes, the first
    # until BH89 (hyp. 1517), the two next until BH88 (hyp. 1518): no other row of BH81 changed
    "another number in the query": (  # M134
        f"{_H}/i?tab=2&id={{id}}", f"{_H}/i?tab=1&id={{id}}", False),
    "another tail in a path segment": (  # M102
        f"{_H}/7;a=1/{{id}}", f"{_H}/7;a=2/{{id}}", False),
    "a concrete path segment with a tail": (  # M107
        f"{_H}/o/{{id}}", f"{_H}/o/7;v=1", False),
    # BH88 (I1152, PLAN §BH88.3): R7, a concrete segment of the path does not vary
    **{f"path: {asked} for {lead}": (_H + asked, _H + lead, expected)
       for asked, lead, expected in (
           # a segment that is not the id: another value, at any depth, before or after the id
           ("/shops/1/items/{id}", "/shops/1/items/{id}", True),
           ("/shops/2/items/{id}", "/shops/1/items/{id}", False),  # M102
           ("/a/1/b/3/c/{id}", "/a/1/b/2/c/{id}", False),  # M124
           ("/o/{id}/v/2", "/o/{id}/v/1", False),  # M124
           ("/shops/01/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/ABCDEF12/{id}", "/shops/abcdef12/{id}", False),  # M125
           # the same text: what a ; brings, and how a character is encoded
           ("/shops/1;view=public/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/1/items/{id}", "/shops/1;view=mine/items/{id}", False),
           ("/shops/1%3Bview=mine/items/{id}", "/shops/1;view=mine/items/{id}", False),  # M113
           ("/shops/1;view%3Dmine/items/{id}", "/shops/1;view=mine/items/{id}", False),
           ("/shops/1;view=mine/items/{id}", "/shops/1;view=mine/items/{id}", True),
           ("/shops/%31/items/{id}", "/shops/1/items/{id}", True),  # M117
           ("/a%40b/{id}", "/a@b/{id}", False),  # M114
           ("/a@b/{id}", "/a@b/{id}", True),
           ("/caf%E8/{id}", "/caf%E9/{id}", False),  # M116
           ("/caf%C3%A9/{id}", "/café/{id}", True),
           # nothing the model writes stands for a concrete segment
           ("/shops/{x}/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/<x>/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/:x/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/1%3Fview=public/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/1%2Fx/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/%EE%80%80/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/%EE%80%80/items/{id}", "/shops/{id}/items/{id}", False),
           ("/shops/../items/{id}", "/shops/1/items/{id}", False),
           # the lead has its {id}: the hole goes there and nowhere else
           ("/shops/{id}/items/{id}", "/shops/1/items/{id}", False),
           ("/shops/{id}/items/7", "/shops/1/items/{id}", False),
           ("/shops/{id}/i?id={id}", "/shops/1/i?id={id}", False),
           ("/users/{id}/orders/{id}", "/users/{uid}/orders/{id}", False),  # M103
           ("/users/5/orders/{id}", "/users/{id}/orders/{oid}", False),  # M102
           ("/o/7#{id}", "/o/{id}", False),  # hyp. 1523; M104
           ("/o/7?x={id}", "/o/{id}?x=1", False),  # hyp. 1523; by R7 and by R8
           ("/users/5/orders/{id}", "/users/{uid}/orders/{id}", False),  # M104
           ("/users/6/orders/{id}", "/users/{uid}/orders/{id}", False),  # M104
           ("/users/{x}/orders/{id}", "/users/{uid}/orders/{id}", False),
           ("/users/5;v=1/orders/{id}", "/users/{uid}/orders/{id}", False),
           ("/users/5%3Fv=1/orders/{id}", "/users/{uid}/orders/{id}", False),
           ("/users/6/orders?id={id}", "/users/{uid}/orders?id={id}", False),  # M104, M132
           ("/users/{id}/orders?id={id}", "/users/{uid}/orders?id={id}", False),  # M103, M132
           ("/s/2/i/{id}", "/s/:public/i/{id}", False),  # M104
           ("/s/:public/i/{id}", "/s/:public/i/{id}", True),
           # a {id} in the fragment is never sent: the lead does not have it
           ("/users/5/orders/{id}#{id}", "/users/{uid}/orders/{oid}#{id}", True),  # M133
           # the lead has a named placeholder: its concrete ids do not vary
           ("/users/6/orders/{id}", "/users/5/orders/{oid}", False),  # M105
           ("/users/{id}/orders/7", "/users/5/orders/{oid}", False),  # M108, M109
           ("/users/5/orders/{id}", "/users/5/orders/{oid}", True),
           ("/shops/{id}/i?id=7", "/shops/1/i?id={oid}", False),  # M108, M109
           ("/shops/{id}/i/7", "/shops/1/i/:oid", False),  # M108, M109
           # a named placeholder is pinned to a bare id
           ("/users/{x}/orders/{id}", "/users/{uid}/orders/{oid}", False),  # M106
           ("/users/%7Bid%7D/orders/{id}", "/users/{uid}/orders/{oid}", False),  # M106, M115
           ("/users/5;v=1/orders/{id}", "/users/{uid}/orders/{oid}", False),  # M106
           ("/users/5%3Fv=1/orders/{id}", "/users/{uid}/orders/{oid}", False),  # M106
           ("/n/{id}-{x}", "/n/{y}-{n}", False),
           # what is a named placeholder: a raw one, whose content is a name
           ("/o/{id}", "/o/{id:[0-9]+}", True),  # M130
           ("/o/{id}", "/o/{id=5}", True),  # M130
           ("/o/{id}", "/o/<int(min=1):id>", True),  # M130
           ("/o/{id}", "/o/{order id}", True),  # M131
           ("/o/{id}", "/o/{order.id}", True),  # M131
           ("/o/{id}", "/o/{order-id}", True),  # M131
           ("/o/{id}", "/o/{;id}", True),  # M131
           ("/o/{id}", "/o/%7BorderId%7D", False),  # M118
           ("/o/{id}", "/o/%3Aid", False),
           ("/users/5/orders/{id}", "/users/%7Buid%7D/orders/{id}", False),
           ("/users/5/orders/{id}", "/users/%7Buid%7D/orders/{oid}", False),  # M118
           ("/s/2/i/{id}", f"/s/%7B{_GUID}%7D/i/{{id}}", False),  # F1
           (f"/s/{_OTHER}/i/{{id}}", f"/s/%7B{_GUID}%7D/i/{{id}}", False),  # F1
           (f"/s/%7B{_GUID}%7D/i/{{id}}", f"/s/%7B{_GUID}%7D/i/{{id}}", True),
           (f"/s/%7B{_GUID}%7D/i/{{id}}", f"/s/%7B{_GUID}%7D/i/7", True),  # F2
           ("/s/{id}/i/7", f"/s/%7B{_GUID}%7D/i/7", False),
           ("/s/2/i/{id}", f"/s/{{{_GUID}}}/i/{{id}}", False),
           ("/s/2/i/{id}", f"/s/{{{_GUID}}}/i/{{oid}}", False),  # M127
           (f"/s/{{{_GUID}}}/i/{{id}}", f"/s/{{{_GUID}}}/i/7", True),  # M127
           ("/s/2/i/{id}", "/s/{7}/i/{id}", False),
           ("/s/2/i/{id}", "/s/{2026-12-31}/i/{id}", False),
           ("/s/2/i/{id}", "/s/{2026-12-31}/i/{oid}", False),  # M128
           ("/s/2/i/{id}", "/s/{}/i/{id}", False),  # M102
           ("/a%5B1%5D/{id}", "/a[1]/{id}", False),  # M129
           ("/a%7Cb/{id}", "/a|b/{id}", False),  # M129
           ("/a%5Eb/{id}", "/a^b/{id}", False),  # M129
           ("/a%5Cb/{id}", "/a\\b/{id}", False),  # M129
           # a lead that is concrete throughout: ONE hole, on a bare id
           ("/shops/1/items/{id}", "/shops/1/items/7", True),  # M112
           ("/shops/2/items/{id}", "/shops/1/items/7", False),  # M111
           ("/shops/{id}/items/{id}", "/shops/1/items/7", False),  # M110
           ("/shops/{id}/i?id={id}", "/shops/1/i?id=7", False),  # M110
           ('/o/{id}?f={"a":1}', '/o/7?f={"a":1}', True),  # M120
           ("/o/{id}?f={}", "/o/7?f={}", True),  # M120
           ("/o/{id}?t=a:b", "/o/7?t=a:b", True),  # M121
           ("/o/{id}#/:tab", "/o/7#/:tab", True),  # M126
           ("/o/{id}", "/o/:id;v=1", False),
       )},
    # LIMITS, not wishes: true before BH88, true still (PLAN §BH88.7)
    **{f"LIMIT path: {asked} for {lead}": (_H + asked, _H + lead, True)
       for asked, lead in (
           ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}"),  # hyp. 1527; as a row of BH80
           ("/users/{uid}/orders/{id}", "/users/{uid}/orders/{id}"),  # hyp. 1528
           ("/users/{uid}/orders?id={id}", "/users/{uid}/orders?id={id}"),  # hyp. 1528
           ("/shops/{id}/items/7", "/shops/1/items/7"),  # hyp. 1530
       )},
    "the hole and a tail in a path segment": (f"{_H}/o/{{id}};v=1", f"{_H}/o/7;v=1", False),
    # BH81 (I1148, second table of §BH81.3): with a ; in it, a query is taken up piece by piece
    **{f"cut: {asked} for {lead}": (
        f"{_H}/i?{asked}&id={{id}}", f"{_H}/i?{lead}&id={{id}}", expected)
       for asked, lead, expected in (
           # F1: a ; inside a placeholder
           ("tab=<;view=public;>", "tab=1", False),  # M66 with M134
           ("tab=%3C;view=public;%3E", "tab=1", False),
           ("tab={t;view=public;}", "tab={t}", False),
           ("tab=<%3Bview=public%3B>", "tab=1", False),  # M72 with M134
           ("tab=<%3Bview=public%3B>&x=a;b", "tab=1&x=a;b", False),  # M66 or M68, with M134
           # F2: an encoded separator is not a raw one
           ("tab=1%3Bview=mine", "tab=1;view=mine", False),  # M67
           ("tab=1;view=public", "tab=1%3Bview=public", False),  # M67
           ("tab=1;view%3Dmine", "tab=1;view=mine", False),  # M78
           # G1: a copy, its {id} inside a placeholder that holds a ;
           ("tab=<{{id}};>", "tab=<{{id}};>", True),  # M74
           ("tab=<b;{{id}}>", "tab=<b;{{id}}>", True),  # M74
           # G2: the order, whatever separates
           ("view=mine&tab=x;view=public", "tab=x;view=public&view=mine", False),
           ("view=mine&view=public&x=a;b", "view=public&view=mine&x=a;b", False),  # M70 with M174
           ("view=mine&tab=x%3Bview=public", "tab=x%3Bview=public&view=mine", False),
           ("tab=x%3Bview=mine&view=old", "view=old&tab=x%3Bview=mine", False),
           # G3: which separator is where
           ("x=%3B;view=public;", "x=;;view=public%3B", False),  # M67
           ("x=;;view=mine%3B", "x=%3B;view=mine;", False),  # M67
           # LIMIT: refused though most servers read the same (hyp. 1516)
           ("a=1&tab=x;view=mine", "tab=x;view=mine&a=1", False),
           ("tab=1;v=2&", "tab=1;v=2", False),
           ("x=a;b&c=1&&d=2", "x=a;b&&c=1&d=2", False),  # M70, M75
           # the same query, written otherwise
           ("tab=1%3Bview=mine", "tab=1%3Bview=mine", True),
           ("tab=1%3bview=mine", "tab=1%3Bview=mine", True),  # M73
           ("tab=1;view=%6Dine", "tab=1;view=mine", True),
           ("tab=1;v=a%20b", "tab=1;v=a+b", True),  # M77
           ("tab=1;{id}", "tab=1;{u}", True),  # M69
           ("uid=5&x=a;b", "uid={uid}&x=a;b", True),  # M76
           # no ; at all: nothing moved, until BH95 for the order of a repeated name (hyp. 1522)
           ("a=1&", "a=1", True),  # M71
           ("page=order&page=book", "page=book&page=order", False),  # M174
       )},
    # BH89 (I1156, PLAN §BH89.3): R8, a concrete parameter of the query does not vary
    **{f"query: {asked} for {lead}": (_H + asked, _H + lead, expected)
       for asked, lead, expected in (
           ("/i?shop=1&id={id}", "/i?shop=1&id={id}", True),
           ("/i?shop=2&id={id}", "/i?shop=1&id={id}", False),  # M134
           ("/i?a=1&b=3&c=3&id={id}", "/i?a=1&b=2&c=3&id={id}", False),
           ("/i?id={id}&shop=2", "/i?id={id}&shop=1", False),
           ("/o/{id}?shop=2", "/o/{id}?shop=1", False),
           ("/i?shop=01&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=ABCDEF12&id={id}", "/i?shop=abcdef12&id={id}", False),
           # nothing the model writes stands for a concrete value
           ("/i?shop={x}&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=<x>&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=<%26view=public%26>&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=:x&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=7%3F%26view=public&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=%EE%80%80&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop=%EE%80%80&id={id}", "/i?shop={id}&id={id}", False),
           ("/i?shop=%7Bid%7D&id={id}", "/i?shop={id}&id={id}", False),  # M140
           ("/i?{id}=1&id={id}", "/i?%EE%80%80=1&id={id}", False),  # M137
           ("/i?x={a;v=6;b}&id={id}", "/i?x={a;v=5;b}&id={id}", False),
           # the lead has its {id}: the hole goes there and nowhere else
           ("/i?shop={id}&id={id}", "/i?shop=1&id={id}", False),
           ("/i?shop={id}&id=2", "/i?shop=1&id={id}", False),
           ("/o/{id}?shop={id}", "/o/{id}?shop=1", False),
           ("/i?uid=6&id={id}", "/i?uid={uid}&id={id}", False),  # M141
           ("/i?uid={id}&id={id}", "/i?uid={uid}&id={id}", False),  # M141
           ("/o/{id}?uid=6", "/o/{id}?uid={uid}", False),  # M141
           ("/i?uid={uid}&id={id}", "/i?uid={uid}&id={id}", True),  # hyp. 1528
           ("/i?uid={id}&id=7&x=a;b", "/i?uid={uid}&id={id}&x=a;b", False),  # M143
           ("/i?uid=6&id={id}&x=a%3Bb", "/i?uid={uid}&id={id}&x=a%3Bb", False),  # M148
           # it has not: its named placeholder, or else ONE concrete id
           ("/i?shop=1&id={id}", "/i?shop=1&id={order}", True),
           ("/i?shop=1&id={id}", "/i?shop=1&id=:order", True),
           ("/i?shop=2&id={id}", "/i?shop=1&id={order}", False),
           ("/i?shop={id}&id=7", "/i?shop=1&id={order}", False),
           ("/i?uid={x}&id={id}", "/i?uid={uid}&id={oid}", False),
           ("/i?shop=1&id={id}", "/i?shop=1&id=7", True),
           ("/i?shop=2&id={id}", "/i?shop=1&id=7", False),
           ("/i?shop={id}&id={id}", "/i?shop=1&id=7", False),
           ("/i?id={id}", "/i?id=%7Border%7D", False),  # hyp. 1534
           ("/i?q={user}&id={id}", "/i?q={user}&id=7", False),  # hyp. 1534
           # the same value, written otherwise as a form
           ("/i?shop=%31&id={id}", "/i?shop=1&id={id}", True),  # M139
           ("/i?t=a%20b&id={id}", "/i?t=a+b&id={id}", True),
           ("/i?t=7%20&id={id}", "/i?t=7+&id={id}", True),
           ("/i?t=a%40b,c&id={id}", "/i?t=a@b%2Cc&id={id}", True),  # M144
           ("/i?t=a%3Db&id={id}", "/i?t=a=b&id={id}", True),  # M146
           ("/i?t=%E8&id={id}", "/i?t=%E9&id={id}", False),  # hyp. 1525; M138
           ("/i?%E8=1&id={id}", "/i?%E9=1&id={id}", False),  # hyp. 1525; M137
           ("/i?t=%C3%A9&id={id}", "/i?t=é&id={id}", True),
           # the pairs: by name and shape, then in the order written
           ("/i?id={id}&shop=1", "/i?shop=1&id={id}", True),  # M136
           ("/i?%62=1&a=2&id={id}", "/i?a=2&b=1&id={id}", True),  # M149
           ("/i?&shop=1&&id={id}&", "/i?shop=1&id={id}", True),  # M145
           ("/i?shop=1&shop=2&id={id}", "/i?shop=2&shop=1&id={id}", False),  # M135
           ("/i?id={id}&id=1", "/i?id=1&id={id}", False),  # M135
           ("/i?shop=1&id={id}&shop=2", "/i?shop=1&shop=2&id={id}", True),
       )},
    # LIMITS, not wishes: true before BH89, true still (PLAN §BH89.7)
    **{f"LIMIT query: {asked} for {lead}": (_H + asked, _H + lead, True)
       for asked, lead in (
           ("/i?uid=6&id={id}", "/i?uid={uid}&id={oid}"),  # hyp. 1527
           ("/i?shop={id}&id=7", "/i?shop=1&id=7"),  # hyp. 1530
           ("/i?uid=6&id={id}&x=a;b", "/i?uid={uid}&id={id}&x=a;b"),  # hyp. 1533; M142
           ("/i?view&id={id}", "/i?view=&id={id}"),  # hyp. 1524
           ("/i?b=1&a=1%26b=2&id={id}", "/i?a=1%26b=2&b=1&id={id}"),  # hyp. 1535
       )},
    # BH93 (I1174, PLAN §BH93.3): a lead without {id}, no key. R9, the holes stand for one name
    **{f"one: {asked} for {lead}": (_H + asked, _H + lead, expected)
       for asked, lead, expected in (
           ("/users/{id}/orders/{id}", "/users/{uid}/orders/{oid}", False),  # M155; LIMIT of BH88
           ("/i?uid={id}&id={id}", "/i?uid={uid}&id={oid}", False),  # M157; LIMIT of BH89
           ("/users/{id}/o?id={id}", "/users/{uid}/o?id={oid}", False),  # M157
           ("/n/{id}-{id}", "/n/{y}-{n}", False),  # M155
           # a type is not a name
           ("/users/{id}/orders/{id}", "/users/<int:uid>/orders/<int:oid>", False),
           ("/u/{id}/x?u={id}", "/u/<int:uid>/x?u=<int:uid>", True),
           ("/u/{id}/x?u={id}", "/u/{uid}/x?u={uid}", True),  # M156
           ("/u/{id}/x?u={id}", "/u/:uid/x?u={uid}", True),
           ("/u/{id}/x/{id}/y/5", "/u/{a}/x/{a}/y/{b}", True),  # M156
           ("/u/5/x/{id}/y/{id}", "/u/{a}/x/{a}/y/{b}", False),  # M155
           ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", True),
           ("/users/{id}/orders/7", "/users/{uid}/orders/{oid}", True),
           ("/users/5/orders/{id}#{id}", "/users/{uid}/orders/{oid}#{id}", True),  # M158
           # a lead that is concrete throughout: any ONE of its ids varies (hyp. 1530)
           ("/shops/1/items/{id}", "/shops/1/items/7", True),
           ("/o/{id}?page=2", "/o/7?page=2", True),
           ("/o/{id}/page/2", "/o/7/page/2", True),
           ("/shops/{id}/items/7.json", "/shops/1/items/7.json", True),  # LIMIT
           ("/shops/{id}/items/7-blue", "/shops/1/items/7-blue", True),  # LIMIT
       )},
    # BH95 (I1178, PLAN §BH95.3): R12, the parameters of ONE name keep their order (hyp. 1522)
    **{f"order: {asked} for {lead}": (_H + asked, _H + lead, expected)
       for asked, lead, expected in (
           ("/i?id={id}&id=x", "/i?id=x&id={id}", False),  # M174; LIMIT of BH89
           ("/i?view=mine&view=public&id={id}", "/i?view=public&view=mine&id={id}", False),
           ("/i?a=x&%61=1&id={id}", "/i?a=1&a=x&id={id}", False),  # M176, sorted
           ("/i?view=public&id={id}&view=mine", "/i?view=public&view=mine&id={id}", True),  # M175
           ("/i?k={id}&k=open", "/i?k=7&k=open", True),
           ("/i?k=open&k={id}", "/i?k=7&k=open", False),  # M174
           ("/i?shop=1&Shop=2&id={id}", "/i?Shop=2&shop=1&id={id}", True),  # LIMIT, hyp. 1535
       )},
}


@pytest.mark.parametrize("name", TARGETS)
def test_i1117_targets_lead_object(name: str) -> None:
    asked, lead, expected = TARGETS[name]
    assert pipeline._targets_lead_object(asked, lead) is expected, name


# BH93 (I1175, PLAN §BH93.3): R10, the key of id_map says where the hole is, or it says nothing
# (what the model asks, the lead, the key, is it the lead's object?)
KEYED: Final[tuple[tuple[str, str, str, bool], ...]] = (
    ("/o/{id}/page/2", "/o/7/page/2", "/o/{id}/page/2", True),
    ("/o/7/page/{id}", "/o/7/page/2", "/o/{id}/page/2", False),  # M163
    ("/shops/{id}/items/7", "/shops/1/items/7", "/shops/1/items/{id}", False),
    ("/i?shop={id}&id=7", "/i?shop=1&id=7", "/i?shop=1&id={id}", False),  # M163
    ("/i?shop=1&id={id}", "/i?shop=1&id=7", "/i?shop=1&id={id}", True),
    ("/i?shop=1&id={id}", "/i?shop=1&id={order}", "/i?shop=1&id={id}", True),
    ("/i?shop={id}&id=7", "/i?shop=1&id=7", "/i", True),  # LIMIT, hyp. 1530
    ("/o/{id}?page=2", "/o/7?page=2", "/o/{id}", True),  # M164
    ("/o/7?page={id}", "/o/7?page=2", "/o/{id}", False),  # M163
    ("/users/6/orders/{id}", "/users/{uid}/orders/{oid}", "/users/5/orders/{id}", False),  # M163
    ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", "/users/5/orders/{id}", True),
    ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", _H + "/users/5/orders/{id}", True),
    ("/users/6/orders/{id}", "/users/{uid}/orders/{oid}", _H + "/users/5/orders/{id}", False),
    ("/o/7/page/{id}", "/o/7/page/2", "/o/{id}/page/2#{id}", False),  # a fragment is never sent
    ("/o/{id}?shop=1", "/o/{id}?shop=1", "/o/{id}", True),
    # another placeholder of the key: what is written there is judged by R7 and R8, no hole
    ("/users/5/orders/{id}", "/users/5/orders/7", "/users/{uid}/orders/{id}", True),  # M167
    ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", "/users/{uid}/orders/{id}", True),  # M167
    ("/users/{id}/orders/7", "/users/5/orders/7", "/users/{uid}/orders/{id}", False),
    ("/users/{id}/orders/7", "/users/{uid}/orders/{oid}", "/users/{uid}/orders/{id}", False),
    ("/i?uid=5&id={id}", "/i?uid=5&id=7", "/i?uid={uid}&id={id}", True),  # M167
    ("/i?uid={id}&id=7", "/i?uid=5&id=7", "/i?uid={uid}&id={id}", False),  # M163
    ("/u/{id}/x/{id}", "/u/{uid}/x/{uid}", "/u/{uid}/x/{id}", False),  # M168
    # the lead is a URL of the key: a placeholder of either stands for any text, the rest is equal
    ("/shops/{id}/items/7.json", "/shops/1/items/7.json", "/shops/1/items/{id}.json", False),
    ("/i?shop={id}&f=7.json", "/i?shop=1&f=7.json", "/i?shop=1&f={id}.json", False),  # M170
    ("/fr/i?shop={id}&id=7", "/fr/i?shop=1&id=7", "/{lang}/i?shop=1&id={id}", False),  # M170
    ("/fr/o/{id}/page/2", "/fr/o/7/page/2", "/{lang}/o/{id}/page/2", True),
    ("/{id}/o/7", "/{lang}/o/{oid}", "/fr/o/{id}", False),  # M170
    ("/s/{id}.json/i/7", "/s/{n}.json/i/{oid}", "/s/7.json/i/{id}", False),  # M170
    ("/s/{id}/i/7;v=1", "/s/1/i/7;v=1", "/s/1/i/{id};v=1", False),
    ("/a%0Ab/{id}/i/7", "/a%0Ab/1/i/7", "/{x}/1/i/{id}", False),
    ("/o/{id}/x", "/o/7/x", "/o/7/x{id}", True),  # not an empty one
    ("/1/x-y-z.q/i/{id}", "/1/x-y-z.q/i/7", "/1/{a}-{b}.{c}/i/{id}", True),
    ("/{id}/x-y-z.q/i/7", "/1/x-y-z.q/i/7", "/1/{a}-{b}.{c}/i/{id}", False),
    # the parameters of one name: in the order written
    ("/i?k={id}&k=open", "/i?k=7&k=open", "/i?k={id}&k={status}", True),  # M171
    ("/i?k={id}&k=5.json", "/i?k={oid}&k=5.json", "/i?k={id}&k={n}.json", True),  # M171
    ("/i?k={id}&k=7.json", "/i?k=5&k=7.json", "/i?k=5&k={id}.json", False),  # M171
    ("/i?k=open&k={id}", "/i?k=7&k=open", "/i?k={id}&k=open", False),  # LIMIT: moved by the model
    # a key that says nothing: several {id}, another endpoint or origin, no URL
    ("/users/5/orders/{id}", "/users/5/orders/7", "/users/{id}/orders/{id}", True),  # M169
    ("/users/{id}/orders/7", "/users/5/orders/7", "/users/{id}/orders/{id}", True),  # LIMIT
    ("/s/1/i/{id}", "/s/1/i/1", "/s/7/i/{id}", True),  # M170
    ("/i?%E9=1&id={id}", "/i?%E9=1&id=7", "/i?%E8=1&id={id}", True),  # as hyp. 1525
    ("/a@b/{id}", "/a@b/7", "/a%40b/{id}", True),  # M170
    ("/users/5/orders/{id}", "/users/5/orders/7", "/users/{}/orders/{id}", True),  # M170
    ("/users/5/orders/{id}", "/users/5/orders/7", "/users/%7Buid%7D/orders/{id}", True),
    ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", "/users/{}/orders/{id}", True),  # M173
    ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", "/users/%7Buid%7D/orders/{id}", True),
    ("/users/5/orders/{id}", "/users/{uid}/orders/{oid}", "/users/{uid*}/orders/{id}", True),
    ("/i?uid=5&id={id}", "/i?uid={uid}&id={oid}", "/i?uid={uid?}&id={id}", True),  # M173
    ("/v1x2/{id}/i/7", "/v1x2/1/i/7", "/v1.2/{s}/i/{id}", True),  # a dot is a dot
    ("/-x/{id}/i/7", "/-x/1/i/7", "/{a}-{b}/1/i/{id}", True),  # {a} would be empty
    # nor one whose {id} is not the whole placeholder of the lead: the right URL would be lost
    ("/o/{id}.json", "/o/{n}.json", "/o/{id}", True),
    ("/o/{id}.json", "/o/{n}.json", "/o/{id}.pdf", True),
    ("/o/{id}", "/o/{n}", "/o/{id}.json", True),
    ("/i?f=x{id}", "/i?f=x{n}", "/i?f={id}", True),
    ("/i?id={id}&page=2", "/i?id=7&page=2", "/i?id={id}", True),  # M169
    ("/i?b={id}&id=7", "/i?b=1&id=7", "/i?a=1&id={id}", True),  # LIMIT; another name
    ("/o/{id}", "/o/7", "/O/{id}", True),  # M169
    ("/o/{id}", "/o/7", "o/{id}", True),  # M169
    ("/s/1/i/{id}", "/s/1/i/7", "http://other.test/s/{id}/i/7", True),  # M169
    ("/o/{id}", "/o/7", "http://[::1/o/{id}", True),  # M169
    ("/o/{id}", "/o/7", "http://h.test:x/o/{id}", True),
)


@pytest.mark.parametrize("asked,lead,key,expected", KEYED)
def test_i1175_the_key_says_which_id_is_the_object(
        asked: str, lead: str, key: str, expected: bool) -> None:
    assert pipeline._targets_lead_object(_H + asked, _H + lead, key) is expected


def test_i1175_a_key_never_widens_and_a_lead_with_its_id_ignores_it() -> None:
    """On every row of ``TARGETS``, whatever the key, one that is no URL included: nothing raises,
    nothing is accepted that R1 to R9 refuse, and the answer for a lead that has its ``{id}`` is the
    one without a key."""
    keys = {key for _, _, key, _ in KEYED} | {"/o/7", "/other/{id}", "{id}", "/users/{uid}/x"}
    judge = pipeline._targets_lead_object
    rows = [(asked, lead) for asked, lead, _ in TARGETS.values()]
    given = {(row, key): judge(*row, key) for row in rows for key in keys}
    own = [row for row in rows if "{id}" in row[1].partition("#")[0]]
    assert [(row, key) for row in own for key in keys
            if given[row, key] is not judge(*row)] == []  # M165
    assert [(row, key) for (row, key), held in given.items() if held and not judge(*row)] == []
    assert any(judge(*row) and not held for (row, _), held in given.items())  # witness


def test_i1175_a_key_of_many_placeholders_is_compared_at_once() -> None:
    """Twelve placeholders side by side against 36 characters: under a second, whether the key is
    the one of the lead, and says where the hole is, or not (M172)."""
    lead, wrong = f"{_H}/1/{'a' * 36}/i/7", f"{_H}/{{id}}/{'a' * 36}/i/7"
    many = "".join(f"{{{name}}}" for name in "bcdefghijklm")
    start = time.process_time()
    told = [pipeline._targets_lead_object(wrong, lead, f"/1/{many}{end}/i/{{id}}")
            for end in ("", "a", "z")]
    assert time.process_time() - start < 1
    assert told == [False, False, True]


# how many pieces of which alphabet fill each template (PLAN §BH93.5, I1177)
_FEW: Final = ("1", "7", "{id}", "{a}", "{b}", "x")
_MANY: Final = (*_FEW, ":c", "7;v=1", "%37")
_PLACES: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("/{}/{}/{}", _FEW), ("/{}/{}?k={}", _FEW), ("/s/{}/i/{}", _MANY), ("/{}?k={}", _MANY),
    ("/i?j={}&k={}", _MANY))


def test_i1177_never_wider_than_without_the_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every URL of a model against every lead: a pair accepted today is accepted without R9, and a
    lead that has its ``{id}`` has the same answer. Witness: some pair is refused by it."""
    pairs = []
    for template, alphabet in _PLACES:
        urls = [_H + template.format(*some)
                for some in itertools.product(alphabet, repeat=template.count("{}"))]
        pairs += [(asked, lead) for asked in urls if "{id}" in asked for lead in urls]
    now = {pair for pair in pairs if pipeline._targets_lead_object(*pair)}
    monkeypatch.setattr(pipeline, "_one_id", lambda _asked, _lead: True)
    without = {pair for pair in pairs if pipeline._targets_lead_object(*pair)}
    assert now < without
    assert [pair for pair in without - now if "{id}" in pair[1]] == []


def _former_shape(query: str) -> list[tuple[str, str]]:
    """``_query_shape`` as at a2d385f, WRITTEN here and never read from the code: only what comes
    before the first ``;`` of a value was read (PLAN §BH81.1)."""
    def value(val: str) -> str:
        marked = re.sub(r"\{[^{}/]*\}|<[^<>/]*>", "\ue000", val)
        if "\ue000" in marked:
            return marked
        head = val.split(";", 1)[0]
        is_id = bool(head) and (head.startswith(":") or templated_path(head) == "/{id}")
        return "\ue000" if is_id else val

    return sorted((name, value(val))
                  for name, val in parse_qsl(query, separator="&", keep_blank_values=True))


# the alphabets of PLAN §BH81.5, and how many pieces of each make a value
_PIECES: Final[dict[str, tuple[int, tuple[str, ...]]]] = {
    "values": (3, (
        "7", "8", "abc", ";", "%3B", "v=1", "a1b2", ":id", "{id}", "{u}", "<int:id>", "")),
    "brackets": (3, (
        ";", "%3B", "<", ">", "{", "}", "{id}", "{u}", "7", "8", "v", "=", "%3D", "")),
    "nested": (4, ("<", ">", "{{id}}", ";", "%3B", "b", "")),  # G1
}


def _queries(pieces: str) -> list[tuple[str, str]]:
    """(what the model asks, its ``{id}`` marked as ``_targets_lead_object`` does; the lead)."""
    repeat, alphabet = _PIECES[pieces]
    leads = {f"k={''.join(some)}&id={{id}}" for some in itertools.product(
        alphabet, repeat=repeat)}
    return [(lead.replace("{id}", "\ue000"), lead) for lead in sorted(leads)]


@pytest.mark.parametrize("pieces", _PIECES)
def test_i1150_never_wider_than_the_former_rule(pieces: str) -> None:
    """Every query of a model against every lead: a pair accepted today was accepted at a2d385f.
    Witness: some pair accepted then is refused today (PLAN §BH81.5)."""
    now: dict[str, list[str]] = {}
    before: dict[str, list[str]] = {}
    for _, lead in _queries(pieces):  # the leads, by shape: a pair is accepted on equal shapes
        now.setdefault(repr(pipeline._query_shape(lead)), []).append(lead)
        before.setdefault(repr(_former_shape(lead)), []).append(lead)
    wider, narrower = [], 0
    for asked, _ in _queries(pieces):
        accepted = set(now.get(repr(pipeline._query_shape(asked)), ()))
        former = set(before.get(repr(_former_shape(asked)), ()))
        wider += [(asked, lead) for lead in sorted(accepted - former)]
        narrower += len(former - accepted)
    assert wider == []  # M61, M62, M79
    assert narrower > 0  # none if ``_query_shape`` is again the one of a2d385f


@pytest.mark.parametrize("pieces", _PIECES)
def test_i1151_an_exact_copy_keeps_its_answer(pieces: str) -> None:
    """The model asks the very URL of the lead: the answer is the one of a2d385f. Witness: some
    copy that holds a ``;`` is accepted (PLAN §BH81.5)."""
    kept = {lead: pipeline._query_shape(asked) == pipeline._query_shape(lead)
            for asked, lead in _queries(pieces)}
    assert kept == {lead: _former_shape(asked) == _former_shape(lead)
                    for asked, lead in _queries(pieces)}  # M63, M74
    assert any(accepted and ";" in lead for lead, accepted in kept.items())


# the segments of PLAN §BH88.3, "Énumération"
_SEGMENTS: Final = (
    "7", "8", "07", "%37", "a", "A", "%61", ";", "7;v=1", "7;v=2", "7%3Bv=1", "7;v%3D1", "{id}",
    "{id};v=1", "{uid}", "%7Buid%7D", "%7Bid%7D", "<int:id>", ":id", ":id;v=1", "{x}", "7%3Fv",
    "7%2Fv", "%EE%80%80", "\ue000", "..", "{id}.json", "{n}.json", "7.json", "{{id}}", "", "%E8",
    "%E9", "a@b", "a%40b", "1;a=1", "1%3Ba=1", "abcdef12", "ABCDEF12", f"%7B{_GUID}%7D",
    f"{{{_GUID}}}", _OTHER, "{}", "{7}")
# (what the model writes, the segment of the lead), when they differ and yet pass: one text written
# two ways; and, when the lead has no {id}, a bare id for a named placeholder: not the hole, it
# stands for {oid} (M155). WRITTEN here, never read from the code
_TWO_WAYS: Final = (("7", "%37"), ("a", "%61"), ("{uid}", "%7Buid%7D"), ("\ue000", "%EE%80%80"),
                    (f"{{{_GUID}}}", f"%7B{_GUID}%7D"))
_PASS: Final = {*_TWO_WAYS, *((its, mine) for mine, its in _TWO_WAYS)}
_BARE: Final = ("7", "8", "07", "%37", "abcdef12", "ABCDEF12", _OTHER)
_NAMES: Final = ("{uid}", "{x}", "<int:id>", ":id")
# how the lead ends -> the pairs that pass
_ENDS: Final = {"{id}": _PASS, "{oid}": _PASS | set(itertools.product(_BARE, _NAMES))}


def _passing(end: str) -> set[tuple[str, str]]:
    return {(mine, its) for mine, its in itertools.permutations(_SEGMENTS, 2)
            if pipeline._targets_lead_object(f"{_H}/s/{mine}/i/{{id}}", f"{_H}/s/{its}/i/{end}")}


@pytest.mark.parametrize("end", _ENDS)
def test_i1154_no_other_segment_passes(end: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lead has its ``{id}``, or a named placeholder instead: whatever the model writes for
    another segment, only the pairs of ``_ENDS`` are accepted. Witness: more of them without the
    rule (PLAN §BH88.5)."""
    # M102 to M106, M113 to M118, M120, M122, M123, M125, M127, M130, M124 on the last two
    assert _passing(end) == _ENDS[end]
    monkeypatch.setattr(pipeline, "_same_path", lambda _asked, _lead: True)
    assert _passing(end) > _ENDS[end]


def test_i1155_an_exact_copy_has_the_same_path() -> None:
    """The model asks the very URL of the lead: R7 never sets it aside (PLAN §BH88.5)."""
    urls = [f"{_H}/s/{one}/i/{other}{tail}" for one, other in itertools.product(
        _SEGMENTS, repeat=2) for tail in ("", "?k={id}", "#{id}")]
    assert len(urls) == 5808
    assert [url for url in urls if not pipeline._same_path(url, url)] == []


def _anywhere(site: Flaws, *, flawed: bool) -> None:
    """Object ``n`` belongs to user ``n`` at WHATEVER path, representation or query; cloisonné
    unless ``flawed``. The owner is the first numeric path segment, else ``?id``."""
    def page(sent: httpx.Request, _shop: Any) -> tuple[int, str, list[tuple[str, str]]]:
        user = _by_session(sent)
        if not user:
            return 401, "login first", []
        nums = [tok for seg in sent.url.path.split("/")
                for tok in (seg.split(".", 1)[0],) if tok.isdigit()]
        number = nums[0] if nums else sent.url.params.get("id", "")
        if flawed or number == str(user):
            return 200, f"object {number}", []
        return 403, "not yours", []

    site.page = page  # type: ignore[method-assign]


# the single-{id} shapes the FROZEN probe can actually run, each a legitimate lead object
_LEGIT_SHAPES: Final = ["/o/{id}.json", "/o/{id}/export", "/o/{id}/", "/account/{id}",
                        "/o?id={id}", "/o/{id}?ref=1"]
# the same shapes, but written AGAINST a simple /o/{id} lead: each a deviation (a trailing slash is
# the SAME object, so it is not a deviation and is left out)
_DEVIATIONS: Final = [s for s in _LEGIT_SHAPES if s != "/o/{id}/"]


@pytest.mark.parametrize("shape_url", _LEGIT_SHAPES)
def test_i1117_a_legit_exotic_shape_is_not_lost(shape_url: str, lab: Bench) -> None:
    """DIRECTION (i): the LEAD itself carries the shape and the model writes it — a real IDOR stays
    confirmed, no true positive lost (PLAN §BH80.4). On a cloisonné server it concludes nothing."""
    for flawed, found in ((True, ["draft"]), (False, [])):
        lab.forget()
        lab.config(id_map={shape_url: [1, 2]}, attacker="opA", victim="opB")
        _anywhere(lab.site, flawed=flawed)
        ran, _ = lab.go("hunt", Scripted(lab.site, {"url_template": lab.site.origin + shape_url}))
        assert (ran.code, lab.findings(), lab.tested(), _told(ran)) == (0, found, ["idor"], [])


@pytest.mark.parametrize("shape_url", _DEVIATIONS)
def test_i1117_a_deviation_from_a_simple_lead_is_inconclusive(shape_url: str, lab: Bench) -> None:
    """DIRECTION (ii): lead ``/o/{id}``, the model writes the shape — object_mismatch, never
    confirmed, never a request, the endpoint left to be tested (PLAN §BH80.4)."""
    lab.config(id_map={_O: [1, 2]}, attacker="opA", victim="opB")
    _anywhere(lab.site, flawed=True)
    ran, _ = lab.go("hunt", Scripted(lab.site, {"url_template": lab.site.origin + shape_url}))
    assert (ran.code, lab.findings(), lab.tested()) == (0, [], [])
    assert _wire(ran) == [] and _told(ran) == [_line("object_mismatch")]


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
def test_i1117_a_deviation_to_another_origin_is_inconclusive(command: str, lab: Bench) -> None:
    """BH80 (PLAN §BH80.10, hyp. 1459): a model idor URL that deviates to ANOTHER origin (R2) is
    object_mismatch — the probe is NEVER called, so no egress and the BH73 ``stop_on_withheld`` /
    campaign ``SCOPE_REFUSED`` net no longer fires for an idor URL deviation (it is superseded; it
    stays alive for NON-idor families, cf. test_validate_untestable.py). hunt: no finding, endpoint
    untested, stderr line; validate/mcp: draft kept INCONCLUSIVE:object_mismatch, exit 0; campaign:
    kept, exit 11 (needs_human, EXHAUSTED_UNPROBED)."""
    other = "http://127.0.0.1:1/o/{id}"  # a different origin; never contacted (judged first)
    lab.config(id_map={_O: [1, 2]}, attacker="opA", victim="opB")
    if command != "hunt":  # a real draft, found at the lead's own object
        _shop(lab.site, flawed=True)
        lab.go("hunt", Scripted(lab.site, {"url_template": lab.site.origin + _O}))
        assert lab.findings() == ["draft"]
    _shop(lab.site, flawed=True)
    ran, _ = lab.go(command, Scripted(lab.site, {"url_template": other}))
    code, verdict, tested = MISMATCH[["hunt", *VALIDATES].index(command)]
    assert (ran.code, lab.verdicts(), lab.tested()) == (
        code, {} if verdict is None else {"idor": verdict}, ["idor"] * tested)
    assert _wire(ran) == []  # object_mismatch judged before any egress
    assert _told(ran) == ([_line("object_mismatch")] if command == "hunt" else [])


@pytest.mark.parametrize("bad", ["/o/2", "/o/7", "", "/relative/no/host"])
@pytest.mark.parametrize("command", ["validate", "mcp"])
def test_i1117_a_validate_url_without_an_id_keeps_the_draft(
        command: str, bad: str, lab: Bench) -> None:
    """hyp. 1452 CLOSE (PLAN §BH80.5): at ``validate``, a url_template present but WITHOUT ``{id}``
    is object_mismatch — the real draft is kept, marked INCONCLUSIVE, exit 0, NEVER retracted
    (before BH80 the probe raised and the draft was retracted untested)."""
    lab.config(id_map={_O: [1, 2]}, attacker="opA", victim="opB")
    _shop(lab.site, flawed=True)
    lab.go("hunt", Scripted(lab.site, {"url_template": lab.site.origin + _O}))
    assert lab.findings() == ["draft"]
    ran, _ = lab.go(command, Scripted(lab.site, {"url_template": lab.site.origin + bad}))
    assert ran.code == 0, command
    assert lab.verdicts() == {"idor": _marked("object_mismatch")}, command


_POST_BH78: Final = "90028e7"  # pipeline.py post-BH78 (the docs commit does not touch it)


def test_i1117_what_this_card_adds_to_the_pipeline() -> None:
    """BH80 adds the judging of the model's URL: ``_targets_lead_object`` and its private helpers,
    three imports, ``_UNPROVEN`` gains a reason, and ``_BoundIdor`` now judges. The three that ROUTE
    the probe (``_bound_idor``, ``hunt_idor_one``, ``validate_idor_one``) do NOT change. Compared
    against the COMMITTED post-BH78 base, never a canonical form (PLAN §BH80.6)."""
    path = "src/bughunter/orchestrator/pipeline.py"
    out = bh77._git("show", f"{_POST_BH78}:{path}")
    if out is None or out.returncode != 0:
        pytest.skip("git history unavailable")
    head = bh77._git("show", f"{_BH80_HEAD}:{path}")
    assert head is not None and head.returncode == 0
    new = head.stdout.decode("utf-8")  # the committed head of BH80: later cards may add (BH83)

    def parts(source: str) -> tuple[set[str], dict[str, str], dict[str, str]]:
        tree = ast.parse(source)
        imported = {alias.asname or alias.name for node in ast.walk(tree)
                    if isinstance(node, ast.Import | ast.ImportFrom) for alias in node.names}
        defs = {node.name: ast.dump(node) for node in tree.body
                if isinstance(node, ast.FunctionDef | ast.ClassDef)}
        rest = {ast.unparse(target): ast.dump(node) for node in tree.body
                if isinstance(node, ast.Assign | ast.AnnAssign)
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target])}
        return imported, defs, rest

    (old_names, old_defs, old_rest), (names, defs, rest) = (
        parts(out.stdout.decode("utf-8")), parts(new))
    assert len(old_defs) > 50 and "_BoundIdor" in old_defs  # the post-BH78 base is not empty
    # the three imports the matching needs, and nothing removed
    assert (names - old_names, old_names - names) == (
        {"parse_qsl", "unquote", "templated_path"}, set())
    # the pure predicate and its private helpers are new; every new def is private
    added = set(defs) - set(old_defs)
    assert "_targets_lead_object" in added and all(n.startswith("_") for n in added)
    # _BoundIdor now judges the URL; the three that route the probe do NOT change
    assert {n for n in old_defs if defs.get(n) != old_defs[n]} == {"_BoundIdor"}
    for unchanged in ("_bound_idor", "hunt_idor_one", "validate_idor_one"):
        assert defs[unchanged] == old_defs[unchanged], unchanged
    # the matching's module constants are new; _UNPROVEN already exists post-BH78 and only grows
    assert set(rest) - set(old_rest) == {"_ID_HOLE", "_PLACEHOLDER", "_DEFAULT_PORTS"}
    assert {n for n in old_rest if rest.get(n) != old_rest[n]} == {"_UNPROVEN"}
    (bound,) = [n for n in ast.parse(new).body
                if isinstance(n, ast.ClassDef) and n.name == "_BoundIdor"]
    assert [n.name for n in ast.walk(bound) if isinstance(n, ast.FunctionDef)] == [
        "__init__", "run"]


# === I1118 (e) no secret in what is said or written; the perimeter ============================

NAMED: Final = bh77.NAMED
LABEL: Final = bh77.LABEL
_JWT: Final = str(A["Authorization"])
# reason -> (the attacker, the victim), each full of secrets
SECRETIVE: Final[dict[str, tuple[Headers, Headers]]] = {
    "identity_shared": (
        {"Cookie": f"sid={MINE}", "Authorization": _JWT, "X-Api-Key": f"{MINE}-key",
         NAMED: f"{MINE}-own"},
        {"cookie": f"sid={MINE}", "X-Access-Token": _JWT, "X-Api-Key": f"{MINE}-key",
         NAMED: f"{MINE}-own", "User-Agent": MINE}),
    "identity_not_owner": (
        {"Cookie": f"sid={MINE}", "Authorization": _JWT, NAMED: f"{MINE}-own"},
        {"Cookie": f"sid={MINE}-b", "X-Api-Key": f"{MINE}-key", NAMED: f"{MINE}-other"}),
    "identity_no_session": (
        {"X-Requested-With": MINE}, {"Cookie": f"sid={MINE}-b", NAMED: f"{MINE}-other"}),
}


def _spilt(lab: Bench, ran: shape.Ran) -> list[str]:
    """``bh77._spilt``, and stderr quotes neither the label nor the site. ``hunt`` has always
    named its two labels on stdout, in its first line."""
    said = "\n".join(ran.err)
    first, _, rest = ran.out.partition("\n")
    out = rest if f"mode=idor endpoints=1 attacker={LABEL} victim=opB" in first else ran.out
    return bh77._spilt(lab, ran._replace(out=out)) + [
        f"stderr: {what}" for what in (LABEL, lab.site.origin) if what in said]


def _secretive(lab: Bench, reason: str) -> None:
    one, other = SECRETIVE[reason]
    origins = {who: [lab.site.origin] for who in (LABEL, "opB")}
    lab.config("idor", ids={LABEL: one, "opB": other}, label=LABEL, declared=origins)


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("reason", SECRETIVE)
def test_i1118_nothing_secret_is_said_nor_written(
        reason: str, command: str, lab: Bench) -> None:
    if command != "hunt":
        lab.config("idor", ids={LABEL: A, "opB": B}, label=LABEL,
                   declared={who: [lab.site.origin] for who in (LABEL, "opB")})
        assert lab.go("hunt")[0].code == 0 and lab.findings() == ["draft"]
    # every session is the one of user 2; a side without one is let in for its X-Requested-With
    _serve(lab.site, lambda sent: 2 * (MINE in str(sent.headers.raw)),
           own=(200, "object /o/1") if reason == "identity_no_session" else None)
    _secretive(lab, reason)
    ran, _ = lab.go(command, Scripted(lab.site, {}))
    if command == "hunt":
        _left_alone(lab, ran, reason)  # M24
    else:
        assert lab.verdicts() == {"idor": _marked(reason)}
    assert "trajectories.jsonl" in {p.name for p in lab.folder.rglob("*")}
    assert _spilt(lab, ran) == []
    _, text = _probe_by_mcp(lab, identity_self=LABEL)
    assert f"INCONCLUSIVE:{reason}" in text
    assert not any(what in text for what in (MINE, NAMED, LABEL, bh77.bh73._CLAIMS))


@pytest.mark.parametrize("leak", [MINE, NAMED, LABEL])
def test_i1118_witness_a_line_that_quotes_one_is_seen(
        leak: str, lab: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(pipeline._UNPROVEN, "identity_shared", f"told: {leak}")
    _serve(lab.site)
    _secretive(lab, "identity_shared")
    ran, _ = lab.go("hunt")
    assert any(place.startswith("stderr") for place in _spilt(lab, ran))


def test_i1118_the_reasons_are_the_closed_list() -> None:
    # BH80 (PLAN §BH80.6): object_mismatch is produced by the BINDING, so it is in _UNPROVEN but
    # NOT among the identity_* constants the probe/carrier emit.
    assert set(pipeline._UNPROVEN) == REASONS | {"object_mismatch"}
    assert not any(c in text for text in pipeline._UNPROVEN.values() for c in "{}%\n")
    said: set[str] = set()
    for where, node in shape._functions():
        if where in ("tools/vuln/idor_probe.py:run", "orchestrator/pipeline.py:run",
                     "tools/identity_carrier.py:attribution_doubt"):
            said |= {n.value for n in ast.walk(node) if isinstance(n, ast.Constant)
                     and isinstance(n.value, str) and n.value.startswith("identity_")}
    assert said - {"identity_self", "identity_other"} == REASONS


_CLOSE_SET: Final = {
    "src/bughunter/tools/identity_carrier.py",
    "src/bughunter/tools/vuln/idor_probe.py",
    "src/bughunter/orchestrator/pipeline.py",
    "tests/test_idor_attribution.py",
    "tests/test_validate_untestable.py",
    "tests/test_hunter_toolbelt.py",
    # BH80 (PLAN §BH80.10): three pre-existing tests whose fixtures deviated the idor URL and that
    # BH80 reclasses object_mismatch — test-side fixes only, no src change (hyp. 1459/1460).
    "tests/test_scope_refused.py",
    "tests/test_request_journal.py",
    "tests/test_fixed_errors.py",
}
_FROZEN_ZONE: Final = tuple(f"src/bughunter/{name}" for name in (
    "tools/http.py", "tools/proof.py", "tools/emit_finding.py", "tools/replay.py",
    "tools/safety.py", "memory/ledger.py", "memory/replay.py", "orchestrator/autohunt.py",
    "orchestrator/verticals.py", "campaign", "mcp", "eval", "cli.py"))


def test_i1118_changed_files_are_exactly_the_close_set() -> None:
    probe = bh77._git("cat-file", "-e", f"{_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable")
    # BH82 (PLAN §BH82.5): BH78 and BH80 are committed, the range ends at the BH80 commit.
    changed = set(bh77._lines(bh77._git(
        "diff", "--name-only", "--no-renames", _BASE, _BH80_HEAD)))
    assert changed - {"PLAN.md"} == _CLOSE_SET
    for path in _FROZEN_ZONE:
        assert (bh77._REPO / path).exists(), path
        assert bh77._lines(bh77._git(
            "diff", "--name-only", _BASE, _BH80_HEAD, "--", path)) == [], path


# === I1119 one place ==========================================================================


def test_i1119_one_place_judges_and_no_other_idor_subtask_exists() -> None:
    callers: dict[str, set[str]] = {}
    naming: set[str] = set()
    for where, node in shape._functions():
        for name in shape._called(node):
            callers.setdefault(name, set()).add(where)
        if where.startswith(("orchestrator/", "campaign/")) and any(
                isinstance(n, ast.Constant) and n.value == "idor_probe" for n in ast.walk(node)):
            naming.add(where)
    ones = {f"orchestrator/pipeline.py:{name}" for name in ("hunt_idor_one", "validate_idor_one")}
    assert callers["attribution_doubt"] == {"tools/vuln/idor_probe.py:run"}
    assert callers["_credentials"] == {"tools/identity_carrier.py:attribution_doubt"}
    assert callers["_bound_idor"] == ones
    assert callers["_BoundIdor"] == {"orchestrator/pipeline.py:_bound_idor"}
    # who speaks of the probe in a runtime: the binding, the two that use it, the table of tools
    assert naming == ones | {"orchestrator/pipeline.py:_bound_idor",
                             "orchestrator/tools_registry.py:build_runtime_tools"}
    for where, node in shape._functions():
        if where in ones:
            (task,) = [n for n in ast.walk(node) if isinstance(n, ast.Call)
                       and isinstance(n.func, ast.Name) and n.func.id == "_subtask"]
            assert ast.unparse(task.args[0]).startswith("_bound_idor(deps, "), where


# === BH89: nothing else passes in the query; the exact copy ====================================
# the segments of I1154, and sixteen values that only a query tells apart
_VALUES: Final = (*_SEGMENTS, ":x", "<x>", "7%26v=2", "a+b", "a%20b", "a%2Bb", "7+", "7%20", "a=b",
                  "a%3Db", "a%b", "a%25b", "x{a}", "x{id}", "{a;v=5;b}", "{a;v=6;b}")
# as ``_PASS`` and ``_ENDS``: (what the model writes, the value of the lead), when they differ and
# yet pass. One value written two ways as a form; and, when the lead has no {id}, a bare id for a
# named placeholder. WRITTEN here, never read from the code
_FORMS: Final = {*_PASS, *itertools.permutations(("a@b", "a%40b")),
                 *itertools.permutations(("a+b", "a%20b")), *itertools.permutations(("7+", "7%20")),
                 *itertools.permutations(("a=b", "a%3Db")),
                 *itertools.permutations(("a%b", "a%25b"))}
_TAILS: Final = {
    "id={id}": _FORMS,
    "id={oid}": _FORMS | set(itertools.product(_BARE, (*_NAMES, ":x", "<x>")))}


def _held(end: str) -> set[tuple[str, str]]:
    return {(mine, its) for mine, its in itertools.permutations(_VALUES, 2)
            if pipeline._targets_lead_object(f"{_H}/i?k={mine}&id={{id}}", f"{_H}/i?k={its}&{end}")}


@pytest.mark.parametrize("end", _TAILS)
def test_i1158_no_other_value_passes(end: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lead has its ``{id}``, or a named placeholder instead: whatever the model writes for
    another parameter, only the pairs of ``_TAILS`` are accepted. Witness: more of them without the
    rule (PLAN §BH89.5)."""
    assert _held(end) == _TAILS[end]
    monkeypatch.setattr(pipeline, "_same_query", lambda _asked, _lead: True)
    assert _held(end) > _TAILS[end]


def test_i1159_an_exact_copy_has_the_same_query() -> None:
    """The model asks the very URL of the lead, a name given twice or a ``{id}`` in the fragment
    included: R8 never sets it aside (PLAN §BH89.5)."""
    urls = [f"{_H}/i?k={one}&{name}={other}{tail}" for one, other in itertools.product(
        _VALUES, repeat=2) for name in ("k", "id") for tail in ("", "#{id}")]
    assert len(urls) == 4 * len(_VALUES) ** 2
    assert [url for url in urls if not pipeline._same_query(url, url)] == []


# === BH91: a proven flaw outlives a URL set aside ==============================================
# one call of the model by letter: "-" asks ``/lib/{id}``, set aside; the others ask for the lead,
# which confirms (C), denies (D), answers 500 (E), hangs up (H), or refuses the attacker its OWN
# object (N: the flaw is seen, identity_not_owner)
_FRESH: Final = "campaign without a draft"
EVERY: Final = ("hunt", *VALIDATES, _FRESH)
_BROKEN: Final[tuple[Row, ...]] = (
    # BH97 (hyp. 1562): the proof is kept AND the endpoint is marked tested, so a later hunt
    # does not re-open it; validate still promotes/holds the kept draft.
    *[(0, _marked("server_error"), True)] * 3,
    (11, _marked("server_error"), True))
# as FOUND, NOTHING and MISMATCH: ``hunt``, then each of VALIDATES on a real draft
NOT_KEPT: Final[dict[str, tuple[Row, ...]]] = {
    "-": MISMATCH, "D-": MISMATCH, "D--": MISMATCH, "-D": NOTHING,  # M152
    "CD": NOTHING, "CD-": MISMATCH,  # M151
    "CE": _BROKEN, "CE-": (_BROKEN[0], *MISMATCH[1:]),  # M151, BH94
    "N-": MISMATCH, "CN-": MISMATCH,
}


class Turns(Scripted):
    """``Scripted``, and the server is changed by ``set_up`` before each call, if given. The URLs of
    ``raw`` are asked last, as they are written."""

    def __init__(self, site: Flaws, asked: list[str],
                 set_up: Callable[[int], None] = lambda _n: None, raw: Sequence[str] = ()) -> None:
        super().__init__(site, *({"url_template": url} for url in (
            *(site.origin + url for url in asked), *raw)))
        self.set_up = set_up

    def complete(self, req: CompletionRequest) -> CompletionResult:
        self.set_up(sum(m.content.startswith("OBSERVATION:") for m in req.messages))
        return super().complete(req)


def _in_turn(lab: Bench, command: str, calls: str) -> shape.Ran:
    """``command`` on the lead ``/o/{id}``, whose model makes ``calls``; on a real draft, but for
    ``hunt`` and ``_FRESH``."""
    def set_up(n: int) -> None:
        mood = calls[n] if n < len(calls) else "-"
        lab.site.dead = mood == "H"
        _shop(lab.site, flawed=mood in "CN")
        if mood in "EN":
            shop, hit, code = lab.site.page, "/o/" if mood == "E" else "/o/1", (
                500 if mood == "E" else 403)
            lab.site.page = lambda sent, _f: (  # type: ignore[method-assign]
                (code, "no", []) if sent.url.path.startswith(hit) else shop(sent, _f))

    lab.config(id_map={_O: [1, 2]}, attacker="opA", victim="opB")
    if command not in ("hunt", _FRESH):
        _shop(lab.site, flawed=True)
        lab.go("hunt", Turns(lab.site, [_O]))
        assert lab.findings() == ["draft"]
    return lab.go(command.split()[0], Turns(
        lab.site, ["/lib/{id}" if c == "-" else _O for c in calls], set_up))[0]


def _gives(lab: Bench, ran: shape.Ran) -> tuple[int, tuple[str, str | None] | None, bool]:
    return ran.code, lab.verdicts().get("idor"), lab.tested() == ["idor"]


@pytest.mark.parametrize("command", EVERY)
@pytest.mark.parametrize("calls", ["C-", "C--", "-C-", "DC-", "CH-"])
def test_i1170_a_proven_flaw_outlives_a_url_set_aside(
        calls: str, command: str, lab: Bench) -> None:
    """What the same calls give without those set aside; the proof is the one of the right call,
    and the other URL is neither on the wire nor among the raw evidence (M150, M154)."""
    rows = []
    for made in (calls.replace("-", ""), calls):
        lab.forget()
        ran = _in_turn(lab, command, made)
        rows.append((_gives(lab, ran), _told(ran), _wire(ran)))
        last = lab.rows("findings.jsonl")[-1]
        shown = last["evidence"]["response_ref"], (last["validator"] or {}).get("evidence_ref")
        assert all(re.search(r"IDOR attempt\): GET \S+/o/2 -> 200", Path(ref).read_text("utf-8"))
                   for ref in shown if ref)
        assert {step["url"] for step in last["evidence"]["replay"]["steps"]} == {
            f"{lab.site.origin}/o/{n}" for n in (1, 2)}
    assert rows[0] == rows[1]
    assert rows[1][:2] == ((*FOUND, FOUND[1])[EVERY.index(command)], [])
    raw = [p.read_text("utf-8") for p in (lab.folder / "raw").rglob("*") if p.is_file()]
    assert raw and not any("/lib/" in text for text in raw)


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("calls", NOT_KEPT)
def test_i1171_nothing_else_is_kept(calls: str, command: str, lab: Bench) -> None:
    """What does not end on a proof is as it was: nothing more is confirmed, rejected or tested."""
    ran = _in_turn(lab, command, calls)
    row = NOT_KEPT[calls][["hunt", *VALIDATES].index(command)]
    assert _gives(lab, ran) == row
    if command == "hunt" and row[1]:  # BH94: kept, and said
        (line,) = _told(ran)
        assert line.startswith(f"idor: {row[1][1]} : ")
        return
    assert _told(ran) == ([_line("object_mismatch")] if command == "hunt" and not row[2] else [])


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("then", ["", "-"])
def test_i1172_no_new_false_confirmed(then: str, command: str, lab: Bench) -> None:
    """A server that reads names without case, the last one wins: shop 1, the one of the lead, keeps
    its users apart; every user may read shop 2. The model asks for shop 2 by moving two parameters
    (hyp. 1535), then for the very URL of the lead: what it saw is not a flaw of the lead (M151)."""
    lead = "/index?page=order&Shop=2&shop=1&id={id}"
    lab.config(id_map={lead: [1, 2]}, attacker="opA", victim="opB")
    if command != "hunt":
        _shop(lab.site, flawed=True)
        lab.go("hunt", Turns(lab.site, [lead]))
        assert lab.findings() == ["draft"]
    _shop(lab.site, flawed=False)
    shop = lab.site.page

    def page(sent: httpx.Request, _f: Any) -> tuple[int, str, list[tuple[str, str]]]:
        last = [v for k, v in sent.url.params.multi_items() if k.lower() == "shop"][-1]
        answer = shop(sent, _f)
        return answer if answer[0] == 401 or last == "1" else (
            200, f"shared {sent.url.params['id']}", [])

    lab.site.page = page  # type: ignore[method-assign]
    asked = ["/index?page=order&shop=1&Shop=2&id={id}", lead, *["/lib/{id}"] * len(then)]
    ran, _ = lab.go(command, Turns(lab.site, asked))
    rows = MISMATCH if then else NOTHING
    assert _gives(lab, ran) == rows[["hunt", *VALIDATES].index(command)]
    assert ("/index?page=order&shop=1&Shop=2&id=2", shape.COOKIE, 200) in [
        (a.path, a.headers.get("cookie"), a.status) for a in ran.asked]  # it did see it


_SEEN: Final = {"cross_user_access": True, "unproven": "", "captured": True}
_DENIED: Final = {**_SEEN, "cross_user_access": False}
_ASIDE: Final = {"cross_user_access": False, "unproven": "object_mismatch", "captured": False}
# the facts of each call of the probe (None: it gave no observation) -> the one that decides
DECIDES: Final[dict[str, tuple[list[dict[str, Any] | None], int | None]]] = {
    "no call": ([], None),
    "no observation": ([None], None),
    "proven": ([_SEEN], 0),
    "denied": ([_DENIED], 0),
    "aside": ([_ASIDE], 0),
    "the last aside": ([_ASIDE, _ASIDE], 1),
    "proven, aside": ([_SEEN, _ASIDE], 0),  # M150
    "proven, aside twice": ([_SEEN, _ASIDE, _ASIDE], 0),
    "aside, proven, aside": ([_ASIDE, _SEEN, _ASIDE], 1),
    "proven, none, aside, none": ([_SEEN, None, _ASIDE, None], 0),
    "the last proof": ([_SEEN, _SEEN, _ASIDE], 1),
    "aside, denied": ([_ASIDE, _DENIED], 1),
    "denied, aside": ([_DENIED, _ASIDE], 1),  # M152
    "proven, denied": ([_SEEN, _DENIED], 1),  # M151
    "proven, denied, aside": ([_SEEN, _DENIED, _ASIDE], 2),  # M151
    "seen but not captured, aside": ([{**_SEEN, "captured": False}, _ASIDE], 1),  # M153
    "seen but unproven, aside": ([{**_SEEN, "unproven": "identity_shared"}, _ASIDE], 1),
    "an identity in doubt, aside": ([_SEEN, {**_DENIED, "unproven": "identity_shared"}, _ASIDE], 2),
    "aside, an identity in doubt": ([_ASIDE, {**_DENIED, "unproven": "identity_shared"}], 1),
}


@pytest.mark.parametrize("case", DECIDES)
def test_i1173_the_call_that_decides(case: str) -> None:
    def step(n: int, tool: str, facts: dict[str, Any] | None) -> StepResult:
        return StepResult(n, ToolCall(tool, {}), None if facts is None else ToolResult(
            tool=tool, summary="", facts=facts, raw_ref="", truncated=False), None, False)

    facts, decides = DECIDES[case]
    numbered = [None if f is None else {**f, "n": n} for n, f in enumerate(facts)]
    steps = [step(n, "idor_probe", f) for n, f in enumerate(numbered)]
    found = pipeline._deciding_facts(steps, "idor_probe", f"{_H}/o/{{id}}", "/o/{id}")
    assert found == (None if decides is None else numbered[decides])
    # what another tool saw never decides, wherever it is
    other = step(9, "http_probe", {**_SEEN, "n": 9})
    for mixed in ([other, *steps], [*steps, other], [*steps[:-1], other, *steps[-1:]]):
        assert pipeline._deciding_facts(
            mixed, "idor_probe", f"{_H}/o/{{id}}", "/o/{id}") == found


# === BH95: a proof read again is not kept ======================================================
_TWO_NAMES: Final = "/users/{uid}/orders/{oid}"
_WRONG: Final = "/users/6/orders/{id}"  # the orders of another user: every user may read them
_AGAIN: Final = "/users/{id}/orders/{id}"  # R9 sets it aside
_VIEWS: Final = "/i?view=public&view=mine&id={id}"
_MOVED: Final = "/i?view=mine&view=public&id={id}"  # R12 sets it aside


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("lead,asked,rows", [
    (_TWO_NAMES, [_WRONG, _AGAIN], MISMATCH),  # M177
    (_TWO_NAMES, [_WRONG, _AGAIN, "/lib/{id}"], MISMATCH),  # M181
    # the second is the right one, when the cart has the number of the user (hyp. 1554)
    ("/users/{uid}/carts/{cid}", ["/users/6/carts/{id}", "/users/{id}/carts/{id}"], MISMATCH),
    (_TWO_NAMES, [_WRONG], FOUND),  # witness: the false proof ALONE still confirms (hyp. 1527)
], ids=["read again", "read again, then a catalogue", "the right one", "alone"])
def test_i1179_a_false_proof_read_again_is_not_kept(
        lead: str, asked: list[str], rows: tuple[Row, ...], command: str, lab: Bench) -> None:
    """A server that keeps its users apart (hyp. 1556): the call that would refute the proof sends
    nothing, so nothing is concluded (M177, M181, M182, M183 on ``ep.url``)."""
    lab.config(id_map={lead: [1, 2]}, attacker="opA", victim="opB")
    if command != "hunt":  # a real draft, found at the right URL
        _shop(lab.site, flawed=True)
        lab.go("hunt", Turns(lab.site, [asked[0].replace("6", "5")]))
        assert lab.findings() == ["draft"]
    _shop(lab.site, flawed=False)
    ran, _ = lab.go(command, Turns(lab.site, asked))
    assert _gives(lab, ran) == rows[["hunt", *VALIDATES].index(command)]
    assert _told(ran) == (
        [_line("object_mismatch")] if command == "hunt" and rows is MISMATCH else [])
    # the first call did see what it took for the flaw, and no other was sent; a campaign takes up
    # once more a draft left inconclusive
    assert [(a.path, a.status) for a in ran.asked] == [
        (asked[0].replace("{id}", str(n)), status)
        for n, status in ((1, 200), (2, 200), (2, 200), (2, 401))] * (
            2 if command == "campaign" and rows is MISMATCH else 1)


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("key,record,asked", [
    (_TWO_NAMES, None, ["/users/5/orders/{id}", "/lib/{id}"]),  # M178
    (_VIEWS, None, [_VIEWS, _MOVED]),  # M179
    ("/shops/1/items/{id}", "/shops/1/items/7",  # M179, M183 on ``ep.path``
     ["/shops/1/items/{id}", "/shops/{id}/items/7"]),
], ids=["another page", "the very lead", "the very key"])
def test_i1180_what_is_still_kept(
        key: str, record: str | None, asked: list[str], command: str, lab: Bench) -> None:
    """A server that has the flaw: another page says nothing of the proof, and the very URL the
    operator wrote is not undone by one that only reads the lead again."""
    if record is not None:
        memory = cli._memory(TARGET)
        memory.add_endpoint(Endpoint(
            id=memory.new_id("ep"), ts="", method="GET", url=lab.site.origin + record,
            host=TARGET, path=key, auth=True, source="katana"))
    lab.config(id_map={key: [1, 2]}, attacker="opA", victim="opB")
    (_anywhere if key == _VIEWS else _shop)(lab.site, flawed=True)
    if command != "hunt":
        lab.go("hunt", Turns(lab.site, asked[:1]))
        assert lab.findings() == ["draft"]
    ran, _ = lab.go(command, Turns(lab.site, asked))
    assert _gives(lab, ran) == FOUND[["hunt", *VALIDATES].index(command)]
    assert _told(ran) == [] and {a.path for a in ran.asked} == {
        asked[0].replace("{id}", str(n)) for n in (1, 2)}


# (what the model asks, the lead, the key, is it to the letter what the operator wrote?)
CERTAIN: Final[tuple[tuple[str, str, str, bool], ...]] = (
    # the lead has its {id}: the lead, whatever the key
    ("/o/{id}", "/o/{id}", "", True),
    ("/o/{id}", "/o/{id}", "/other/{id}", True),
    ("/o/{id}#a", "/o/{id}#{b}", "", True),  # a fragment is never sent
    ("/o/{id}/", "/o/{id}", "", False),
    ("/%6F/{id}", "/o/{id}", "", False),
    ("/i?id={id}&shop=1", "/i?shop=1&id={id}", "", False),
    (_VIEWS, _VIEWS, "", True),
    (_MOVED, _VIEWS, "", False),
    # it has not: the key, if it speaks
    ("/o/{id}", "/o/7", "/o/{id}", True),
    ("/o/{id}", "/o/7", _H + "/o/{id}", True),
    ("/users/5/orders/{id}", _TWO_NAMES, "/users/5/orders/{id}", True),
    ("/o/{id}", "/o/7#{id}", "", False),
    ("/o/{id}", "/o/7", "/o/7", False),  # M182
    (_WRONG, _TWO_NAMES, _TWO_NAMES, False),  # M182
    ("/s/{id}", "/o/7", "/s/{id}", False),  # M182; the key of another endpoint
    ("/shops/{id}/items/7", "/shops/1/items/7", "/shops/1/items/{id}", False),
    # with the query of the lead, when the key has none
    ("/o/{id}?page=2", "/o/7?page=2", "/o/{id}", True),
    ("/o/{id}", "/o/7?page=2", "/o/{id}", False),
    ("/o/{id}?page=3", "/o/7?page=2", "/o/{id}", False),
    ("/i?shop=1&id={id}", "/i?shop=1&id=7", "/i?shop=1&id={id}", True),
    # another placeholder is left: the operator did not say what goes there
    *((asked, asked, "", False) for asked in (
        "/users/{uid}/orders/{id}", "/users/:uid/orders/{id}", "/users/<int:uid>/orders/{id}",
        "/users/{}/orders/{id}", "/users/%7Buid%7D/orders/{id}", "/users/%3Auid/orders/{id}",
        "/i?uid={uid}&id={id}", "/i?uid=<uid?>&id={id}", "/o/{{id}}")),  # M180
    ("/users/{uid}/orders/{id}", "/users/5/orders/7", "/users/{uid}/orders/{id}", False),  # M180
    ("/o/{id}?uid={uid}", "/o/{oid}?uid={uid}", "/o/{id}", False),  # M180
)


@pytest.mark.parametrize("asked,lead,key,expected", CERTAIN)
def test_i1181_a_certain_url_is_the_one_the_operator_wrote(
        asked: str, lead: str, key: str, expected: bool) -> None:
    assert pipeline._certain(_H + asked, _H + lead, key) is expected


def _calls(*made: tuple[str | None, dict[str, Any]], origin: str = _H) -> list[StepResult]:
    """One call of the probe per (URL, facts), numbered; no URL: the argument is left out."""
    return [StepResult(n, ToolCall("idor_probe",
                                   {} if url is None else {"url_template": origin + url}),
                       ToolResult(tool="idor_probe", summary="", facts={**facts, "n": n},
                                  raw_ref="", truncated=False), None, False)
            for n, (url, facts) in enumerate(made)]


_ONE_NAME: Final = "/i?uid={uid}&view=public&view=mine&id={id}"
_ONE_MOVED: Final = "/i?uid={uid}&view=mine&view=public&id={id}"
# case -> (the lead, the key, the calls, the one that decides)
AGAIN: Final[dict[str, tuple[str, str, list[tuple[str | None, dict[str, Any]]], int]]] = {
    "after": (_TWO_NAMES, "", [(_WRONG, _SEEN), (_AGAIN, _ASIDE)], 1),  # M177
    "after, not the last": (  # M181
        _TWO_NAMES, "", [(_WRONG, _SEEN), (_AGAIN, _ASIDE), ("/lib/{id}", _ASIDE)], 2),
    "after, the last": (
        _TWO_NAMES, "", [(_WRONG, _SEEN), ("/lib/{id}", _ASIDE), (_AGAIN, _ASIDE)], 2),
    "before": (  # only what follows the proof counts
        _TWO_NAMES, "", [(_AGAIN, _ASIDE), (_WRONG, _SEEN), ("/lib/{id}", _ASIDE)], 1),
    "between two proofs": (_TWO_NAMES, "", [
        (_WRONG, _SEEN), (_AGAIN, _ASIDE), (_WRONG, _SEEN), ("/lib/{id}", _ASIDE)], 2),
    "another page": (_TWO_NAMES, "", [(_WRONG, _SEEN), ("/lib/{id}", _ASIDE)], 0),  # M178
    "no URL": (_TWO_NAMES, "", [(_WRONG, _SEEN), (None, _ASIDE)], 0),
    "a proof without its URL": (_O, "", [(None, _SEEN), (_O, _ASIDE)], 1),
    "the very lead": (_VIEWS, "", [(_VIEWS, _SEEN), (_MOVED, _ASIDE)], 0),  # M179
    "the lead written otherwise": (  # M147: the one moved reads the lead, whatever its shapes
        _VIEWS, "", [("/i?id={id}&view=public&view=mine", _SEEN), (_MOVED, _ASIDE)], 1),
    "the very lead, with another placeholder": (  # M180
        _ONE_NAME, "", [(_ONE_NAME, _SEEN), (_ONE_MOVED, _ASIDE)], 1),
    "the very key": ("/shops/1/items/7", "/shops/1/items/{id}", [
        ("/shops/1/items/{id}", _SEEN), ("/shops/{id}/items/7", _ASIDE)], 0),  # M179
    "a key that says nothing": (  # M182
        _TWO_NAMES, _TWO_NAMES, [("/users/5/orders/{id}", _SEEN), (_AGAIN, _ASIDE)], 1),
}


@pytest.mark.parametrize("case", AGAIN)
def test_i1181_the_call_that_decides_when_the_lead_is_read_again(case: str) -> None:
    lead, key, made, decides = AGAIN[case]
    found = pipeline._deciding_facts(_calls(*made), "idor_probe", _H + lead, key)
    assert found is not None and found["n"] == decides


def test_i1182_never_wider_than_without_the_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every URL of a model against every lead, a name given twice: a pair accepted today is
    accepted without R12. Witness: some pair is refused by it."""
    urls = [_H + template.format(*some)
            for template in ("/i?k={}&k={}", "/i?k={}&%6B={}", "/i?k={}&j=1&k={}")
            for some in itertools.product((*_FEW, "7;v=1"), repeat=2)]
    pairs = [(asked, lead) for asked in urls if "{id}" in asked for lead in urls]
    now = {pair for pair in pairs if pipeline._targets_lead_object(*pair)}
    monkeypatch.setattr(pipeline, "_in_order", lambda _asked, _lead: True)
    assert now < {pair for pair in pairs if pipeline._targets_lead_object(*pair)}


# (the lead, the key, what the model may ask)
_PLAYED: Final[tuple[tuple[str, str, tuple[str, ...]], ...]] = (
    (_TWO_NAMES, "", (_WRONG, "/users/5/orders/{id}", _AGAIN, "/lib/{id}")),
    (_TWO_NAMES, "/users/5/orders/{id}", (_WRONG, "/users/5/orders/{id}", _AGAIN, "/lib/{id}")),
    (_VIEWS, "", (_VIEWS, _MOVED, "/i?id={id}&view=public&view=mine", "/lib/{id}")),
    (_ONE_NAME, "", (_ONE_NAME, _ONE_MOVED, _VIEWS)),
    ("/shops/1/items/7", "/shops/1/items/{id}",
     ("/shops/1/items/{id}", "/shops/%31/items/{id}", "/shops/{id}/items/7", "/lib/{id}")),
)


def test_i1182_no_confirmation_is_created() -> None:
    """Every suite of one to three calls: one confirmed by a proof that is not certain is confirmed
    too when the URLs are judged by R1 to R8 alone, and the last call that is not set aside decides,
    as with BH91 on main. Which call decides is WRITTEN here; R1 to R8 and what is certain are read
    from the code (``TARGETS`` and I1181 pin them). Witnesses: some suite is confirmed by a certain
    proof only, some is no longer confirmed (M177)."""
    def last(made: tuple[tuple[str, dict[str, Any]], ...], held: dict[str, bool]) -> bool:
        kept = [facts for url, facts in made if held[url]]
        return bool(kept) and kept[-1] is _SEEN

    doubt = {**_SEEN, "unproven": "identity_shared"}
    created, by_certain, undone = [], 0, 0
    for lead, key, urls in _PLAYED:
        reads = {url: pipeline._reads_lead(_H + url, _H + lead) for url in urls}
        aims = {url: pipeline._targets_lead_object(_H + url, _H + lead, key) for url in urls}
        some = [*itertools.product(urls, (_SEEN, _DENIED, doubt))]
        for made in itertools.chain.from_iterable(
                itertools.product(some, repeat=n) for n in (1, 2, 3)):
            found = pipeline._deciding_facts(_calls(*(
                (url, facts if aims[url] else _ASIDE) for url, facts in made)),
                "idor_probe", _H + lead, key)
            assert found is not None
            confirmed = found["cross_user_access"] and not found["unproven"]
            undone += last(made, aims) and not confirmed
            if confirmed and not last(made, reads):
                if pipeline._certain(_H + made[found["n"]][0], _H + lead, key):
                    by_certain += 1
                else:
                    created.append((lead, key, made))
            assert not confirmed or last(made, aims)  # nor anything BH91 would not keep
    assert created == [] and by_certain > 0 and undone > 0


# === BH96: nor one read again by another origin ================================================
_RIGHT: Final = "/users/5/orders/{id}"


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("again", [
    _AGAIN, _RIGHT, f"http://localhost:PORT{_AGAIN}", f"http://127.0.0.1:1{_AGAIN}",
    f"http://[::1]:1{_AGAIN}"])
def test_i1190_a_false_proof_read_again_by_another_origin_is_not_kept(
        again: str, command: str, lab: Bench) -> None:
    """A server that keeps its users apart: nothing is concluded, and nothing is sent to the URL
    resolved, nor to the other host (M199, M200, M201)."""
    lab.config(id_map={_TWO_NAMES: [1, 2]}, attacker="opA", victim="opB")
    if command != "hunt":  # a real draft, found at the right URL
        _shop(lab.site, flawed=True)
        lab.go("hunt", Turns(lab.site, [_RIGHT]))
        assert lab.findings() == ["draft"]
    _shop(lab.site, flawed=False)
    again = again.replace("PORT", lab.site.origin.rpartition(":")[2])
    ran, _ = lab.go(command, Turns(lab.site, [_WRONG], raw=[again]))
    assert _gives(lab, ran) == MISMATCH[["hunt", *VALIDATES].index(command)]
    assert _told(ran) == ([_line("object_mismatch")] if command == "hunt" else [])
    # the requests of the proof alone; a campaign takes up once more a draft left inconclusive
    assert [(a.path, a.status) for a in ran.asked] == [
        (_WRONG.replace("{id}", str(n)), status)
        for n, status in ((1, 200), (2, 200), (2, 200), (2, 401))] * (
            2 if command == "campaign" else 1)


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("key,asked,raw", [
    (_O, [_O], []),
    (_O, [_O], [_O, f"http://localhost:1{_O}"]),  # a certain proof
    (_TWO_NAMES, [_RIGHT], [_RIGHT]),  # M203
    (_TWO_NAMES, [_RIGHT], ["/lib/{id}", "http://localhost:1/lib/{id}"]),  # M206
    ("/o/{oid}", [_O], [f"http://localhost:1{_O}", _O]),  # M210
], ids=["alone", "the very lead", "the url of the proof", "another page", "one placeholder"])
def test_i1190_a_real_flaw_is_still_confirmed(
        key: str, asked: list[str], raw: list[str], command: str, lab: Bench) -> None:
    """A server that has the flaw, an absolute URL in scope, then the ones that send nothing."""
    lab.config(id_map={key: [1, 2]}, attacker="opA", victim="opB")
    _shop(lab.site, flawed=True)
    if command != "hunt":
        lab.go("hunt", Turns(lab.site, asked))
        assert lab.findings() == ["draft"]
    ran, _ = lab.go(command, Turns(lab.site, asked, raw=raw))
    assert _gives(lab, ran) == FOUND[["hunt", *VALIDATES].index(command)]
    assert _told(ran) == [] and {a.path for a in ran.asked} == {
        asked[0].replace("{id}", str(n)) for n in (1, 2)}


@pytest.mark.parametrize("command", ["hunt", *VALIDATES])
@pytest.mark.parametrize("raw", [_O, f"http://localhost:PORT{_O}"])
def test_i1190_alone_it_is_refused_as_before(raw: str, command: str, lab: Bench) -> None:
    """The right object of a server that has the flaw: still set aside, and nothing is sent."""
    lab.config(id_map={_O: [1, 2]}, attacker="opA", victim="opB")
    _shop(lab.site, flawed=True)
    if command != "hunt":
        lab.go("hunt", Turns(lab.site, [_O]))
        assert lab.findings() == ["draft"]
    raw = raw.replace("PORT", lab.site.origin.rpartition(":")[2])
    ran, _ = lab.go(command, Turns(lab.site, [], raw=[raw]))
    assert _gives(lab, ran) == MISMATCH[["hunt", *VALIDATES].index(command)] and ran.asked == []


_QUERY: Final = "/i?uid={uid}&id={oid}"
# the lead, the path of the proof, then what is set aside, as it is written -> does it read again?
REREAD: Final[tuple[tuple[str, str, dict[str, bool]], ...]] = (
    (_TWO_NAMES, _WRONG, {
        _H + _AGAIN: True,  # R1 to R8 say it, as before
        # no authority: against the lead, or at the root (M201)
        _AGAIN: True, _RIGHT: True, _AGAIN[1:]: True, "." + _AGAIN: True, "{id}": True,
        "../../5/orders/{id}": True, "/a/.." + _AGAIN: True, _AGAIN + "#a": True,
        # a host without ``//`` (M202)
        "h.test" + _AGAIN: True, "h.test:80" + _AGAIN: True, "localhost" + _AGAIN: True,
        "LOCALHOST" + _RIGHT: True, "localhost:80" + _AGAIN: True, "[::1]:80" + _AGAIN: True,
        "{host}" + _AGAIN: True, "<host>" + _AGAIN: True,
        # an authority, whatever it is (M200)
        **{f"{where}{path}": True for path in (_AGAIN, _RIGHT) for where in (
            "http://localhost", "http://localhost:8080", "http://127.0.0.1", "http://[::1]:1",
            "https://h.test", "HTTP://h.test:81", "http://evil.test", "http://u:p@h.test",
            "//h.test", "//localhost", "//", "http://", "ftp://h.test")},
        "/" + _AGAIN: True, "/" + _RIGHT: True, "http:/" + _RIGHT: True,  # no host (M209)
        # blanks and quotes (M205)
        f" {_H}{_AGAIN} ": True, f"{_H}{_AGAIN}\n": True, f'"{_H}{_AGAIN}"': True,
        f"'{_AGAIN}'": True, f"`{_RIGHT}`": True, f'\t" {_AGAIN}': True,
        # the URL of the proof asks nothing new (M203), unless it is on another host (M204)
        _WRONG: False, _WRONG[1:]: False, "." + _WRONG: False, _WRONG + "#a": False,
        "/" + _WRONG: False, "http:/" + _WRONG: True,
        f" {_H}{_WRONG} ": False, f'"{_H}{_WRONG}"': False, f"`{_WRONG}`": False,
        "http://localhost" + _WRONG: True, "https://h.test" + _WRONG: True,
        "//h.test" + _WRONG: True, "h.test" + _WRONG: True, "localhost" + _WRONG: True,
        # another page, wherever it is (M206)
        _H + "/lib/{id}": False, "/lib/{id}": False, "lib/{id}": False, "h.test/lib/{id}": False,
        "http://localhost/lib/{id}": False, "//evil.test/lib/{id}": False,
        # LIMIT (hyp. 1574): no ``{id}``, or something before the path
        "/users/5/orders/2": False, "http://localhost/users/5/orders/2": False,
        "/api" + _AGAIN: False, "None": False, "": False,
        "GET " + _AGAIN: False, "app" + _AGAIN: False, f"<{_H}{_AGAIN}>": False,
        # a tab hides an authority that is none: nobody can say, so it is refused
        "/\t/[x/5": True, '"/\t/[x/{id}"': True,
    }),
    ("/o/{oid}", _O, {  # the lead has one placeholder: the proof is of its object (M210)
        _H + _O: True, _O: False, "http://localhost" + _O: False, "h.test" + _O: False,
    }),
    # two holes: another object was possible (M211)
    ("/users/{n}/orders/{n}", _AGAIN, {_RIGHT: True, "http://localhost" + _RIGHT: True}),
    ("/users/:id/orders/:id", _AGAIN, {"http://localhost" + _RIGHT: True}),
    ("/i?uid={uid}&id={id}&x=a;b", "/i?uid={id}&id={id}&x=a;b", {
        "/i?uid=5&id={id}&x=a;b": True, "http://localhost/i?uid=5&id={id}&x=a;b": True}),
    ("/o/{oid}", "/%6F/{id}", {"http://localhost" + _O: True}),
    ("/o/{oid}?u={uid}", "/o/{id}?u=6", {"http://localhost/o/{id}?u=5": True}),
    (_QUERY, "/i?uid=6&id={id}", {
        "/i?uid=5&id={id}": True, "i?uid=5&id={id}": True, "?uid=5&id={id}": True,
        "?id={id}&uid=5": True, "http://localhost/i?uid=5&id={id}": True,
        "h.test/i?uid=5&id={id}": True, "http://localhost/i?uid=6&id={id}": True,
        "/i?uid=6&id={id}": False, "?uid=6&id={id}": False,
        "/i?id={id}": False, "/j?uid=5&id={id}": False, "http://localhost?uid=5&id={id}": False,
        "http://localhost/i?uid=5&id={id}&view=public": False,
    }),
    (_QUERY + "&x=a;b", "/i?uid=6&id={id}&x=a;b", {
        "/i?uid=5&id={id}&x=a;b": True, "http://localhost/i?uid=5&id={id}&x=a;b": True,
        "/i?uid=6&id={id}&x=a;b": False, "/i?uid=5&id={id}&x=b;a": False,
    }),
    ("/o/{oid};v=1", "/o/{id};v=1#a", {
        "http://localhost/o/{id};v=1": False, "/o/{id};v=1": False, "/o/{id};v=2": False,
    }),
    (_TWO_NAMES + ";", _WRONG + ";", {  # ``urljoin`` drops a last ``;`` (M207)
        _AGAIN + ";": True, f"http://localhost{_AGAIN};": True, f"h.test{_AGAIN};": True,
        _WRONG + ";": False, _AGAIN: False, f".{_WRONG};": False, f"/a/..{_WRONG};": False,
        f".{_RIGHT};": True, f"/a/..{_RIGHT};": True, f"http://localhost/a/..{_AGAIN};": True,
    }),
)


@pytest.mark.parametrize("lead,proof,other,expected", [
    (lead, proof, other, expected)
    for lead, proof, rows in REREAD for other, expected in rows.items()])
def test_i1191_what_reads_the_lead_again(
        lead: str, proof: str, other: str, expected: bool) -> None:
    assert pipeline._reads_again(other, _H + proof, _H + lead) is expected


def test_i1191_a_long_host_is_read_at_once() -> None:
    """No backtracking on what looks like a host and is none."""
    start = time.perf_counter()
    for text in ("." * 100_000, "a" * 100_000, "/" * 100_000, "a:" * 50_000):
        assert not pipeline._reads_again(text, _H + _WRONG, _H + _TWO_NAMES)
    assert time.perf_counter() - start < 2


def test_i1192_it_only_refuses_and_never_raises() -> None:
    """Whatever the URL set aside is made of: no exception, and TRUE wherever R1 to R8 say it. A URL
    on which the binding itself raises gives no observation: it is never set aside."""
    pieces = ("/", "//", "\t", "[", "]", ":", "http:", "{id}", "\u2100", '"', "?", ";", "..",
              "localhost", "/users/5/orders/")
    lead, asked, read = _H + _TWO_NAMES, _H + _WRONG, 0
    for some in itertools.chain.from_iterable(
            itertools.product(pieces, repeat=n) for n in range(5)):
        other = "".join(some)
        try:
            pipeline._targets_lead_object(other, lead)
        except ValueError:
            continue
        read += pipeline._reads_again(other, asked, lead)
    assert read > 0
    for lead, _, urls in _PLAYED:
        for made, proof in itertools.product(urls, repeat=2):
            assert pipeline._reads_again(_H + made, _H + proof, _H + lead) or (
                not pipeline._reads_lead(_H + made, _H + lead))


def test_i1192_no_confirmation_is_created(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every suite of one to three calls, each URL absolute, relative and on ``localhost``: one that
    is confirmed is confirmed by the same proof under the rule of BH95. Witness: some suite no
    longer is."""
    suites = []
    for lead, key, urls in _PLAYED:
        some: list[tuple[str | None, dict[str, Any]]] = []
        for url in (where + url for where in (_H, "", "http://localhost") for url in urls):
            aims = pipeline._targets_lead_object(url, _H + lead, key)
            some += [(url, facts) for facts in ((_SEEN, _DENIED) if aims else (_ASIDE,))]
        suites += [(_H + lead, key, _calls(*made, origin="")) for n in (1, 2, 3)
                   for made in itertools.product(some, repeat=n)]

    def confirmed() -> list[int | None]:
        found = [pipeline._deciding_facts(steps, "idor_probe", lead, key) or {}
                 for lead, key, steps in suites]
        return [f["n"] if f["cross_user_access"] else None for f in found]

    now = confirmed()
    monkeypatch.setattr(
        pipeline, "_reads_again", lambda other, _asked, lead: pipeline._reads_lead(other, lead))
    before = confirmed()
    assert all(n is None or n == was for n, was in zip(now, before, strict=True))
    assert now != before and any(n is not None for n in now)
