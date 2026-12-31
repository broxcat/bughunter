"""BH75 (PLAN §BH75.7): a badly shaped identity of ``accounts.json`` is never lost in silence.

``{"opA": {"headers": {"Cookie": …}}}`` instead of ``{"opA": {"Cookie": …}}`` sent every request
without its cookie, and said nothing. These tests drive the real commands against a loopback
server that wants the cookie (200, else 401) and records what it really received; stderr is
compared WHOLE, so a missing, a doubled and a stray warning are all red; what it held when the
first request arrived is recorded too, so a late one is as well.

Mutants killed (PLAN §BH75.7): M1 no unwrapping; M2 silent unwrapping; M3 unwrapped when
``headers`` is not alone; M4 recursive unwrapping; M5 A9 for another label; M6 A9 left out with a
vertical; M7 an empty value taken for a header; M8 an unsendable header removed; M9 object, list
or null turned into text; M10 number removed; M11 raw key shown; M12 raw label shown; M13 A10 left
out, or said of an absent file; M14 the ``--as`` block prints too; M15 printed on stdout; M16
silent automatic branch; M17 ``match`` for ``fullmatch``; M18 no N2; M19 N2 after the verticals;
M20 N2 without ``--as``; M21 no N3, or always; M22 no A11; M23 A9 and A11 together; M24 no A12 for
another case; M25 A12 on a legitimate file; M26 an unlikely key removed; M27 ``token`` or
``username`` called unlikely; M28 ``validate`` silent on an unreadable file, or heard twice; M29
broken link not seen.

BH79 (PLAN §BH79.9): a cookie exported from the browser becomes one ``Cookie`` header, for the
origins the browser would send it to. Mutants killed: M1 ``any`` for ``all`` on the origins; M2
suffix without its dot; M3 ``hostOnly: true`` ignored; M4 a domain without a dot taken for wide; M5
a suffix of one label; M6 a suffix of an IP; M7 ``secure``, M8 the prefixes, M9 ``path`` ignored;
M10 ``path`` without a boundary; M11 no domain, yet converted; M12 ``;`` in a value; M13 ``=`` in a
name; M14 a partial exclusion taken for sound; M15 ``Authorization`` lost without A17; M16 or
without a reason; M17 headers without a domain taken for a cookie; M18 no origin, yet converted;
M19 no A14; M20 a name shown; M21 order of the list lost; M22 only ``name`` and ``value`` in
lower case recognised; M23 ``Secure``, ``HostOnly`` or ``Path`` not read; M24 a field written
twice, and the first or the last wins; M25 or, with an empty ``value``, taken for no loss.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import threading
import types
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final, NamedTuple, get_args

import h11
import httpx
import pytest

import test_cli_idor as idor_cli
import test_model_hunt_identity as bh73
from bughunter import cli, config
from bughunter.memory import Endpoint
from bughunter.orchestrator.pipeline import Family
from bughunter.tools import identity_carrier
from bughunter.tools.base import Identity
from bughunter.tools.identity_carrier import parse_identities

_REPO: Final = Path(__file__).resolve().parents[1]
_SRC: Final = _REPO / "src" / "bughunter"
CARD: Final = str(_REPO / "tests" / "fixtures" / "offline-card.yaml")
TARGET: Final = "127.0.0.1"
SECRET: Final = "opA-secret-value-DO-NOT-LEAK"
COOKIE: Final = f"sid={SECRET}"
OTHER: Final = "sid=opB-other-value-DO-NOT-LEAK"

# --- the texts, as frozen in PLAN §BH75.2 -----------------------------------------------------


def _a1() -> str:
    return "accounts.json: 'identities' ignoré : un objet {label: {en-tête: valeur}} est attendu"


def _a2(who: str = "'opA'") -> str:
    return f"accounts.json: identité {who} ignorée : un objet {{en-tête: valeur}} est attendu"


def _a3(who: str = "'opA'") -> str:
    return f"accounts.json: identité {who} : clé 'headers' dépliée (forme dépréciée)"


def _a4(key: str = "'headers'", who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : clé {key} ignorée : elle n'est dépliée que seule, "
            "et si sa valeur est un objet")


def _a5(kind: str, key: str = "'Cookie'", who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : clé {key} ignorée : valeur de type {kind}, une "
            "chaîne est attendue")


def _a6(key: str, who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : clé {key} : nom d'en-tête invalide, toute requête "
            "portant cette identité échouera")


def _a7(key: str = "'Cookie'", who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : clé {key} : valeur avec espace ou saut de ligne au "
            "bord, caractère de contrôle ou non ASCII, toute requête portant cette identité "
            "échouera")


def _a8(key: str = "'Cookie'", who: str = "'opA'") -> str:
    return f"accounts.json: identité {who} : clé {key} sans valeur"


def _a9(who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} ne porte aucun en-tête ; les requêtes seront "
            "anonymes")


def _a11(who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} sans en-tête utilisable : une requête qui la porte "
            "est anonyme")


def _a13(key: str, who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : clé {key} : nom d'en-tête improbable, envoyé tel "
            "quel ; un cookie va dans 'Cookie', un jeton dans 'Authorization'")


A10: Final = ("accounts.json: fichier illisible, vide, ou qui n'est pas un objet JSON : aucune "
              "identité chargée")
A12: Final = ("accounts.json: aucune clé 'identities' à la racine, alors que le fichier semble en "
              "vouloir une : aucune identité chargée")
N1: Final = "note: --as est sans effet sur le hunt automatique : ses requêtes sont anonymes"
N2: Final = ("note: --as est sans effet quand des verticales sont configurées : chacune porte "
             "l'identité que sa configuration nomme, ou aucune ; la passe automatique est anonyme")
N3: Final = "note: --as : ce label n'est pas une identité chargée d'accounts.json"
UNKNOWN: Final = ("error: --as: unknown identity label (not declared in accounts.json "
                  "'identities')")

# --- the server and the commands --------------------------------------------------------------


class Asked(NamedTuple):
    path: str
    headers: dict[str, str]  # lowercased names
    status: int
    said: str  # what the command had written on stderr when this request arrived


class Site:
    """200 for a request with one of the ``known`` sessions, else 401; ``/greet`` is public.
    ``fixed``: a session reads its own object only."""

    def __init__(self) -> None:
        self.known = {COOKIE: "10", OTHER: "11"}  # session -> its object
        self.fixed = False
        self.asked: list[Asked] = []
        self.stderr: Callable[[], str] = str
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                # a header received twice is seen: its values are on two lines
                headers = {k.lower(): "\n".join(self.headers.get_all(k, [])) for k in self.headers}
                who = site.known.get(headers.get("cookie", ""))
                public = self.path.startswith("/greet")
                status = 200 if who or public else 401
                if status == 200 and site.fixed and not self.path.endswith(f"/{who}"):
                    status = 403
                body = json.dumps({"page": self.path.rsplit("/", 1)[-1]} if status == 200
                                  else {"error": "login first"}).encode()
                site.asked.append(Asked(self.path, headers, status, site.stderr()))
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Ran(NamedTuple):
    code: int
    out: str
    err: list[str]
    asked: list[Asked]


class Lab:
    """One workspace, the loopback site in its scope, the real commands."""

    def __init__(self, site: Site, mp: pytest.MonkeyPatch) -> None:
        self.site, self._mp = site, mp
        self.folder = config.target_dir(TARGET)
        self.folder.mkdir(parents=True)
        config.scope_path(TARGET).write_text(
            json.dumps({"assets": [site.origin + "/"], "exclusions": []}), "utf-8")
        mp.setattr(cli, "make_counter", lambda card, provider=None: bh73._Counter())

    def file(self, content: str | bytes | None) -> None:
        path = self.folder / "accounts.json"
        if content is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(content if isinstance(content, bytes) else content.encode())

    def accounts(self, identities: object, **more: object) -> None:
        labels = identities if isinstance(identities, dict) else {"opA": None}
        self.file(json.dumps({"identities": identities, "model_hunt_identities": {
            label: [self.site.origin] for label in labels}, **more}))

    def idor(self, attacker: object, victim: object = None) -> None:
        self.accounts({"opA": attacker, "opB": victim or {"Cookie": OTHER}},
                      attacker="opA", victim="opB", id_map={"/rest/basket/{id}": [10, 11]})

    def lead(self) -> None:
        """What makes ``hunt`` and ``validate`` automatic: one eligible lead."""
        (self.folder / "leads.json").write_text(json.dumps({
            "schema": "bughunter/leads@1", "leads": [{
                "target": {"host": TARGET, "path": "/greet", "param": "name"},
                "vuln_class": "ssti", "signal": "reflected-param", "source": "endpoints.jsonl",
                "confidence": "high", "endpoint_ids": []}]}), "utf-8")
        memory = cli._memory(TARGET)
        memory.add_endpoint(Endpoint(id=memory.new_id("ep"), ts="", method="GET",
                                     url=self.site.origin + "/", host=TARGET, path="/",
                                     source="httpx"))

    def run(self, *argv: str, brain: object = None, stdin: str = "") -> Ran:
        self._mp.setattr(cli, "make_provider", lambda card: brain)
        self._mp.setattr("sys.stdin", io.StringIO(stdin))
        out, err = io.StringIO(), io.StringIO()
        self.site.asked.clear()
        self.site.stderr = err.getvalue
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--model", CARD, *argv])
        return Ran(code, out.getvalue(), err.getvalue().splitlines(), list(self.site.asked))

    def look(self, *opted: str) -> Ran:
        """The free hunt: the model fetches one page behind the login."""
        return self.run("hunt", TARGET, *opted, "--goal", "look", "--max-steps", "2",
                        brain=bh73._Brain(self.site.origin + "/api/session"))

    def vertical(self, command: str = "hunt", *opted: str) -> Ran:
        """The idor vertical of :meth:`idor`, or its ``validate``."""
        return self.run(command, TARGET, *opted, brain=idor_cli._Brain())

    def cmdi(self, command: str = "hunt", *opted: str, identity: str | None = "opA") -> Ran:
        """The vertical of :func:`_cmdi`; the model probes the point as it is told to."""
        args = {"url": self.site.origin + "/ping", "param": "q", "method": "GET"}
        if identity is not None:
            args["identity"] = identity
        return self.run(command, TARGET, *opted, brain=bh73._Turned(("cmdi_probe", args)))

    def campaign(self) -> Ran:
        return self.run("campaign", "run", TARGET, "--skip-recon", "--no-surface", "--gates",
                        "none", brain=idor_cli._Brain())

    def mcp(self, *calls: dict[str, Any]) -> Ran:
        lines = [json.dumps({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": call})
                 for n, call in enumerate(calls, 1)]
        return self.run("mcp", "serve", TARGET, stdin="\n".join(lines) + "\n")

    def rows(self, name: str) -> list[dict[str, Any]]:
        return bh73._rows(self.folder / name)

    def findings(self) -> list[str]:
        return list({r["id"]: r["status"] for r in self.rows("findings.jsonl")}.values())

    def tested(self) -> list[str]:
        last = {r["id"]: r["tested_for"] for r in self.rows("endpoints.jsonl")}
        return [family for families in last.values() for family in families]

    def forget(self) -> None:
        for name in ("findings.jsonl", "endpoints.jsonl", "hypotheses.jsonl"):
            (self.folder / name).unlink(missing_ok=True)

    def written(self) -> str:
        """All the run wrote but the raw artefacts, which are evidence, and the config itself."""
        return "\n".join(p.read_text("utf-8", "replace") for p in sorted(self.folder.rglob("*"))
                         if p.is_file() and "raw" not in p.parts and p.name != "accounts.json")


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Lab]:
    for name in list(os.environ):
        if name.startswith("BUGHUNTER_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("BUGHUNTER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BUGHUNTER_RPS", "1000")
    monkeypatch.chdir(tmp_path)  # no .env of the developer
    site = Site()
    yield Lab(site, monkeypatch)
    site.close()


def _mcp_lines(ran: Ran) -> list[str]:
    """stderr of ``mcp serve`` without its own banner."""
    return [line for line in ran.err if not line.startswith("bughunter mcp: ")]


def _cmdi(identity: str | None = "opA") -> dict[str, object]:
    """A cmdi vertical, with the label it names, or none."""
    block: dict[str, object] = {"points": [{"endpoint": "/ping", "param": "q", "method": "GET"}]}
    return {"cmdi": block if identity is None else {**block, "identity": identity}}


def _cookies(ran: Ran) -> list[str | None]:
    return [a.headers.get("cookie") for a in ran.asked]


# === I1092 the flat form ======================================================================

FLAT: Final[dict[str, object]] = {
    "Cookie": COOKIE, "X-Api-Key": "key-1", "X-CSRF": "t", "role": "user", "X-Number": 12345,
    "X-Float": 1.5, "X-Flag": True}
RECEIVED: Final = {"cookie": COOKIE, "x-api-key": "key-1", "x-csrf": "t", "role": "user",
                   "x-number": "12345", "x-float": "1.5", "x-flag": "True"}


def test_i1092_the_flat_form_is_carried_and_nothing_is_said(lab: Lab) -> None:
    lab.accounts({"opA": FLAT})
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err) == (0, [])
    assert [a.status for a in ran.asked] == [200]
    assert RECEIVED.items() <= ran.asked[0].headers.items()  # M10
    assert "accounts.json" not in ran.out
    without = lab.look()
    assert (without.code, without.err, _cookies(without)) == (0, [], [None])


def test_i1092_the_flat_form_in_a_vertical(lab: Lab) -> None:
    lab.idor(FLAT)
    for opted, said in (((), []), (("--as", "opA"), [N2])):
        lab.forget()
        ran = lab.vertical("hunt", *opted)
        assert (ran.code, ran.err, lab.findings()) == (0, said, ["draft"])
        worn = [a for a in ran.asked if a.headers.get("cookie") == COOKIE]
        assert worn and all(RECEIVED.items() <= a.headers.items() for a in worn)
    checked = lab.vertical("validate")
    assert (checked.code, checked.err, lab.findings()) == (0, [], ["validated"])


def test_i1092_well_formed_identities_are_those_of_the_former_loop() -> None:
    def former(accounts: dict[str, Any]) -> list[Identity]:
        return [Identity(str(label), {str(k): str(v) for k, v in headers.items()})
                for label, headers in accounts["identities"].items()]

    for table in ({}, {"opA": FLAT}, {"": {"Cookie": COOKIE}},
                  {"opA": {"Cookie": COOKIE, "cookie": OTHER}},
                  {"b": {"Authorization": "Bearer a.b.c"}, "a": {"X-Header": "headers"}}):
        accounts = {"identities": table}
        found, notes = parse_identities(accounts, "opA")
        assert found == former(accounts) and notes == [], table
    # kept as they were too, though something is said of them
    for odd in ({}, {"Cookie": ""}, {"Cookie": "sid="}, {"Cookie": COOKIE + "\n"},
                {"Cookie:": COOKIE}, {"cookies": COOKIE}, {"__Host-sid": SECRET}):
        accounts = {"identities": {"opA": odd}}
        assert parse_identities(accounts)[0] == former(accounts), odd


# === I1093 the wrapped form ===================================================================


def test_i1093_the_wrapped_form_is_carried_and_said_once(lab: Lab) -> None:
    lab.accounts({"opA": {"headers": FLAT}})
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err) == (0, [_a3()])  # M1, M2, M14, M15
    assert [a.status for a in ran.asked] == [200]
    assert RECEIVED.items() <= ran.asked[0].headers.items()
    assert "headers" not in ran.asked[0].headers
    assert ran.asked[0].said.splitlines() == [_a3()]  # said before the first request
    assert "accounts.json" not in ran.out


def test_i1093_the_wrapped_form_in_a_vertical_then_validate(lab: Lab) -> None:
    lab.idor({"headers": {"Cookie": COOKIE}}, {"headers": {"Cookie": OTHER}})
    said = [_a3(), _a3("'opB'")]
    ran = lab.vertical()
    assert (ran.code, ran.err, lab.findings(), lab.tested()) == (0, said, ["draft"], ["idor"])
    assert {COOKIE, OTHER} <= set(_cookies(ran))
    checked = lab.vertical("validate")
    assert (checked.code, checked.err, lab.findings()) == (0, said, ["validated"])


def test_i1093_the_wrapped_form_over_mcp(lab: Lab) -> None:
    lab.idor({"headers": {"Cookie": COOKIE}})
    ran = lab.mcp({"name": "idor_probe", "arguments": {
        "url_template": lab.site.origin + "/rest/basket/{id}", "id_self": 10, "id_other": 11,
        "identity_self": "opA", "identity_other": "opB"}})
    assert (ran.code, _mcp_lines(ran)) == (0, [_a3()])
    (answer,) = [json.loads(line) for line in ran.out.splitlines()]  # the protocol, and it alone
    assert answer["id"] == 1 and answer["result"]["isError"] is False
    assert COOKIE in _cookies(ran) and SECRET not in ran.out
    silent = lab.mcp()
    assert (silent.out, _mcp_lines(silent)) == ("", [_a3()])


@pytest.mark.parametrize(("shape", "said"), [
    ({"headers": {"headers": {"Cookie": COOKIE}}}, [_a3(), _a4(), _a9()]),  # M4: one level
    ({"headers": {"Cookie": COOKIE}, "X-Role": "user"}, [_a4()]),  # M3: alone, or not at all
    ({"X-Role": "user", "headers": {"Cookie": COOKIE}}, [_a4()]),
    ({"headers": {"Cookie": COOKIE}, "Headers": {}}, [_a4(), _a4("'Headers'"), _a9()]),
    ({"Headers": {"Cookie": COOKIE}}, [_a4("'Headers'"), _a9()]),
    ({"headers": COOKIE}, [_a4(), _a9()]),
    ({"headers": [COOKIE]}, [_a4(), _a9()]),
    ({"headers": None}, [_a4(), _a9()]),
])
def test_i1093_only_a_lone_headers_object_is_unwrapped(
        shape: dict[str, object], said: list[str], lab: Lab) -> None:
    lab.accounts({"opA": shape})
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err) == (0, said)
    assert [a.status for a in ran.asked] == [401]
    assert ran.asked[0].headers.get("x-role") == shape.get("X-Role")
    assert not {"cookie", "headers"} & set(ran.asked[0].headers)
    assert SECRET not in str(ran.asked)


# === I1094 --as on an identity that carries nothing ===========================================

ANONYMOUS: Final[list[tuple[object, list[str]]]] = [
    ({}, []),
    ({"headers": {}}, [_a3()]),
    ({"Cookie": ""}, [_a8()]),
    ({"headers": {"Cookie": ""}}, [_a3(), _a8()]),
    ({"Cookie": "sid="}, [_a8()]),
    ({"cookie": "a=; b="}, [_a8("'cookie'")]),
    ({"Cookie": 'a="";'}, [_a8()]),
    ({"X-Zed": ""}, [_a8("n° 1")]),
    ({"Cookie": [COOKIE]}, [_a5("liste")]),
    ({"Cookie": {"sid": SECRET}}, [_a5("objet")]),
    ({"Cookie": None}, [_a5("null")]),
    ({"Cookie": None, "Authorization": ""}, [_a5("null"), _a8("'Authorization'")]),
]


@pytest.mark.parametrize(("shape", "before"), ANONYMOUS, ids=[str(n) for n in range(12)])
def test_i1094_the_operator_reads_it_before_the_first_request(
        shape: dict[str, object], before: list[str], lab: Lab) -> None:
    lab.accounts({"opA": shape})
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err) == (0, [*before, _a9()])  # M7, M9, M14
    assert [a.status for a in ran.asked] == [401]
    assert ran.asked[0].said.splitlines() == ran.err
    assert SECRET not in str(ran.asked)  # not even its Python representation (M9)
    # M22, M23: without --as it is said of the identity, not of the command; never both
    assert lab.look().err == [*before, _a11()]
    # M5: another label is the one in use
    lab.accounts({"opA": shape, "opB": {"Cookie": COOKIE}})
    ran = lab.look("--as", "opB")
    assert (ran.code, ran.err, _cookies(ran)) == (0, [*before, _a11()], [COOKIE])


@pytest.mark.parametrize(("shape", "before"), ANONYMOUS, ids=[str(n) for n in range(12)])
def test_i1094_with_a_vertical_too(
        shape: dict[str, object], before: list[str], lab: Lab) -> None:
    lab.idor(shape)
    ran = lab.vertical("hunt", "--as", "opA")
    assert (ran.code, ran.err) == (0, [*before, _a9(), N2])  # M6, M18, M19
    assert ran.asked and ran.asked[0].said.splitlines() == ran.err
    assert SECRET not in str(ran.asked)
    assert lab.vertical("hunt", "--as", "opB").err == [*before, _a11(), N2]


@pytest.mark.parametrize("headers", [
    {"Cookie": "a=; b=1"}, {"Cookie": "bare"}, {"X-Zed": "0"}, {"X-Zed": 0}, {"X-Zed": False},
    {"Authorization": "Bearer"}, {"X-Zed": "a="}])
def test_i1094_a_value_is_a_value(headers: dict[str, object]) -> None:
    assert parse_identities({"identities": {"opA": headers}}, "opA")[1] == []


# === I1095 any other structure ================================================================


@pytest.mark.parametrize("shape", [COOKIE, [COOKIE], [{"Cookie": COOKIE}], None, 7, True])
def test_i1095_an_identity_that_is_not_an_object(shape: object, lab: Lab) -> None:
    lab.accounts({"opA": shape, "opB": {"Cookie": COOKIE}})
    ran = lab.look("--as", "opB")
    assert (ran.code, ran.err, _cookies(ran)) == (0, [_a2()], [COOKIE])  # the others are kept
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err, ran.asked) == (2, [_a2(), UNKNOWN], [])
    ran = lab.look()
    assert (ran.code, ran.err, _cookies(ran)) == (0, [_a2()], [None])


@pytest.mark.parametrize("shape", [[{"opA": {"Cookie": COOKIE}}], COOKIE, None, 7, False, []])
def test_i1095_identities_that_is_not_an_object(shape: object, lab: Lab) -> None:
    lab.accounts(shape)
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err, ran.asked) == (2, [_a1(), UNKNOWN], [])
    ran = lab.look()
    assert (ran.code, ran.err, _cookies(ran)) == (0, [_a1()], [None])


def test_i1095_an_unknown_label_is_refused_as_before(lab: Lab) -> None:
    for identities in ({"opB": {"Cookie": COOKIE}}, {}):
        lab.accounts(identities)
        ran = lab.look("--as", "opA")
        assert (ran.code, ran.err, ran.asked) == (2, [UNKNOWN], [])
    lab.file(json.dumps({"accounts": {"opA": {"Cookie": COOKIE}}}))
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err, ran.asked) == (2, [A12, UNKNOWN], [])


def test_i1095_a_bad_header_takes_away_no_other(lab: Lab) -> None:
    lab.accounts({
        "opB": {"headers": {"Cookie": OTHER}, "role": "x"},
        "opA": {"X-Zed": [1], "Cookie": COOKIE, "Token": {"a": 1}, "X-Role": "user",
                "HEADERS": "x", "session": None, "X-Yes": ""}})
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err) == (0, [
        _a4(who="'opB'"), _a5("liste", "n° 1"), _a5("objet", "'Token'"), _a4("'HEADERS'"),
        _a5("null", "'session'"), _a8("n° 7")])
    assert [a.status for a in ran.asked] == [200]
    assert ran.asked[0].headers["x-role"] == "user"
    assert not {"x-zed", "token", "headers", "session"} & set(ran.asked[0].headers)


def test_i1095_no_shape_makes_it_raise() -> None:
    deep: object = SECRET
    for n in range(9000):  # about as deep as json.loads goes
        deep = {"a": deep} if n % 2 else [deep]
    parts: list[object] = [None, True, 0, 1.5, float("inf"), "", "x", "\ud800", [], [[]], {},
                           {"headers": {}}, {"headers": None}, {"": ""}, {"a": {"b": []}}, deep]
    for part in parts:
        for shape in (part, {"opA": part}, {"opA": {"k": part}}, {"opA": {"headers": part}},
                      {"opA": {"headers": {"k": part}}}, {"\ud800": {"\ud800": part}}):
            for used in (None, "opA"):
                parse_identities({"identities": shape}, used)
    assert parse_identities(None) == parse_identities({}) == ([], [])


# === I1096 a header the client cannot send ====================================================

UNSENDABLE: Final[list[tuple[str, str, str]]] = [
    ("Cookie", COOKIE + "\n", _a7()),
    ("Cookie", COOKIE + "\r\n", _a7()),
    ("Cookie", COOKIE + " ", _a7()),
    ("Cookie", " " + COOKIE, _a7()),
    ("Cookie", "\t" + COOKIE, _a7()),
    ("Cookie", COOKIE + "\nX-Two: 2", _a7()),
    ("Cookie", COOKIE + "é", _a7()),
    ("Cookie", COOKIE + "\x00", _a7()),
    ("Cookie", "   ", _a7()),
    ("Cookie:", COOKIE, _a6("n° 1")),
    ("Coo kie", COOKIE, _a6("n° 1")),
    ("Cookie\n", COOKIE, _a6("n° 1")),
    ("Côokie", COOKIE, _a6("n° 1")),
    ("", COOKIE, _a6("n° 1")),
    (f"Cookie: {COOKIE}", "", _a6("n° 1")),
]


@pytest.mark.parametrize(("name", "value", "said"), UNSENDABLE,
                         ids=[str(n) for n in range(len(UNSENDABLE))])
def test_i1096_it_is_kept_so_nothing_goes_out_anonymous(
        name: str, value: str, said: str, lab: Lab) -> None:
    lab.accounts({"opA": {name: value, "X-Role": "user"}})
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err, ran.asked) == (0, [said], [])  # M8, M17; never A9: it is not so
    lab.idor({name: value})
    ran = lab.vertical("hunt", "--as", "opA")
    # M8: without the header the request would go, conclude, and mark the endpoint tested
    assert (ran.err, ran.asked, lab.tested(), lab.findings()) == ([said, N2], [], [], [])
    assert SECRET not in ran.out + lab.written()  # the error of the client quotes the header


def _sendable(name: str, value: str) -> bool:
    """What httpx, then h11, accept."""
    try:
        request = httpx.Request("GET", "http://h/", headers={name: value})
        h11.Request(method="GET", target="/", headers=[
            (b"host", b"h"), *((k, v) for k, v in request.headers.raw if k.lower() != b"host")])
    except (UnicodeEncodeError, h11.LocalProtocolError):
        return False
    return True


def test_i1096_the_predicate_is_the_one_of_the_client() -> None:
    def refused(name: str, value: str) -> bool:
        (identity,), notes = parse_identities({"identities": {"opA": {name: value}}})
        assert identity.headers == {name: value} and len(notes) <= 1
        return any("échouera" in note for note in notes)

    verdicts = set()
    for ch in map(chr, range(0x12C)):
        for value in (ch, "a" + ch, ch + "a", f"a{ch}b", f"a {ch} b", ch + ch):
            assert refused("X-T", value) is not _sendable("X-T", value), ("value", value)
            verdicts.add(("value", refused("X-T", value)))
        for name in (ch, "X" + ch, ch + "X", f"X{ch}Y"):
            assert refused(name, "v") is not _sendable(name, "v"), ("name", name)
            verdicts.add(("name", refused(name, "v")))
    assert len(verdicts) == 4  # the comparison saw both answers, for both


# === I1097 a file that gives nothing ==========================================================

BROKEN: Final[list[bytes]] = [
    b'{"identities": {"opA": {"Cookie": "' + COOKIE.encode(),  # cut
    b'\xef\xbb\xbf{"identities": {"opA": {"Cookie": "' + COOKIE.encode() + b'"}}}',  # BOM
    b'[{"identities": {}}]',
    b"\xff\xfe{}",
    b'"' + COOKIE.encode() + b'"',
    b"null",
    b"",
]
broken = pytest.mark.parametrize("content", BROKEN, ids=[str(n) for n in range(len(BROKEN))])


@pytest.mark.parametrize("content", [*BROKEN, b"{}"], ids=[str(n) for n in range(8)])
def test_i1097_hunt_and_mcp(content: bytes, lab: Lab) -> None:
    lab.file(content)
    ran = lab.look()
    assert (ran.code, ran.err, _cookies(ran)) == (0, [A10], [None])  # M13
    assert ran.asked[0].said.splitlines() == [A10]
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err, ran.asked) == (2, [A10, UNKNOWN], [])
    ran = lab.mcp()
    assert (ran.code, ran.out, _mcp_lines(ran)) == (0, "", [A10])


@pytest.mark.parametrize("content", [*BROKEN, b"{}"], ids=[str(n) for n in range(8)])
def test_i1097_the_automatic_hunt(content: bytes, lab: Lab) -> None:
    lab.lead()
    lab.file(content)
    ran = lab.run("hunt", TARGET)
    assert (ran.code, ran.err) == (0, [A10])  # M16
    assert ran.asked and ran.asked[0].said.splitlines() == [A10]
    ran = lab.run("hunt", TARGET, "--as", "opA")
    assert (ran.code, ran.err) == (0, [A10, N1, N3])


@broken
def test_i1097_the_automatic_validate(content: bytes, lab: Lab) -> None:
    lab.lead()
    assert lab.run("hunt", TARGET).code == 0
    lab.file(content)
    ran = lab.run("validate", TARGET)
    assert (ran.code, ran.err) == (0, [A10])
    assert "mode=auto-validate" in ran.out and "accounts.json:" not in ran.out


@pytest.mark.parametrize("content", [*BROKEN, b"{}"], ids=[str(n) for n in range(8)])
def test_i1097_validate_without_a_vertical(content: bytes, lab: Lab) -> None:
    lab.file(content)
    ran = lab.vertical("validate")  # M28
    assert (ran.code, ran.err[0], ran.err.count(A10), ran.asked) == (2, A10, 1, [])
    assert ran.err[1].startswith("validate needs a test-account config.")
    lab.file(None)
    assert lab.vertical("validate").err == ran.err[1:]  # the help text itself is unchanged


def test_i1097_validate_without_a_vertical_tells_the_shape(lab: Lab) -> None:
    lab.accounts({"opA": {"headers": {"Cookie": COOKIE}}, "opB": {}})
    ran = lab.vertical("validate")
    assert (ran.code, ran.err[:2]) == (2, [_a3(), _a11("'opB'")])
    assert sum(line.startswith("accounts.json: ") for line in ran.err) == 2
    # with one, the gate says it, and nobody else (M28)
    lab.idor({"headers": {"Cookie": COOKIE}})
    assert lab.vertical("validate").err == [_a3()]


@pytest.mark.parametrize("place", ["folder", "broken link"])
def test_i1097_what_is_there_and_cannot_be_read(place: str, lab: Lab) -> None:
    path = lab.folder / "accounts.json"
    if place == "folder":
        path.mkdir()
    else:
        path.symlink_to(lab.folder / "moved.json")  # M29
    ran = lab.look()
    assert (ran.code, ran.err, _cookies(ran)) == (0, [A10], [None])
    assert _mcp_lines(lab.mcp()) == [A10]
    assert lab.vertical("validate").err[0] == A10
    lab.lead()
    assert lab.run("hunt", TARGET).err == lab.run("validate", TARGET).err == [A10]


def test_i1097_an_absent_file_says_nothing(lab: Lab) -> None:
    ran = lab.look()
    assert (ran.code, ran.err, _cookies(ran)) == (0, [], [None])  # M13
    ran = lab.look("--as", "opA")
    assert (ran.code, ran.err, ran.asked) == (2, [UNKNOWN], [])
    assert _mcp_lines(lab.mcp()) == []
    lab.lead()
    assert lab.run("hunt", TARGET).err == lab.run("validate", TARGET).err == []
    assert lab.run("hunt", TARGET, "--as", "opA").err == [N1, N3]


def test_i1097_the_automatic_hunt_says_that_it_is_anonymous(lab: Lab) -> None:
    lab.lead()
    for shape, said in (({"Cookie": COOKIE}, []), ({"headers": {"Cookie": COOKIE}}, [_a3()]),
                        ({}, [_a9()]), ({"Cookie": COOKIE + "\n"}, [_a7()])):
        lab.accounts({"opA": shape})
        ran = lab.run("hunt", TARGET, "--as", "opA")
        assert (ran.code, ran.err) == (0, [*said, N1])  # M16, and never N3: it is loaded (M21)
        assert "mode=auto-hunt" in ran.out
        assert ran.asked and set(_cookies(ran)) == {None}
        assert ran.asked[0].said.splitlines() == ran.err
        assert "accounts.json:" not in ran.out and "note: --as" not in ran.out  # M15
        # without --as: no note, and A11 for A9
        assert lab.run("hunt", TARGET).err == [_a11() if x == _a9() else x for x in said]
        assert lab.run("hunt", TARGET, "--as", "opZ").err == [
            *(_a11() if x == _a9() else x for x in said), N1, N3]


# === I1098 no leak ============================================================================

SECRETS: Final = ("s3cr3tT0k3nVALUE-0123456789abcdef",
                  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "0123456789abcdef" * 2)
# C0, DEL, C1, the bidirectional controls, line and paragraph separators
_HOSTILE: Final = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069]")


def _leaks(lines: list[str]) -> list[str]:
    return [line for line in lines if any(s in line for s in SECRETS) or _HOSTILE.search(line)]


def _forms(secret: str) -> Iterator[tuple[str, object]]:
    """``(label, identity)``: the secret as a value, a key, a label, nested; hostile text."""
    values: list[object] = [secret, [secret], {"a": secret}, {secret: 1}, None, secret + "\n",
                            " " + secret, "é" + secret, {"headers": {secret: secret}}, "", 7]
    keys = ["Cookie", "headers", "Headers", secret, "Cookie: " + secret, secret + "=",
            "\x1b[31m" + secret, "\u202e" + secret, "X-T", "", secret + "\n", "\x9b2J", "a\nb",
            "__Host-" + secret, "bearer"]
    labels = ["opA", secret, "a\n" + secret, "opA\n", "\x1b]0;x\x07", "\u202eabc", "a\x85b",
              "Cookie: a=b", ""]
    for label in labels:
        for value in values:
            yield label, value
            for key in keys:
                yield label, {key: value}
                yield label, {"headers": {key: value}}
                yield label, {"headers": {"Cookie": secret}, key: value}


def _all_notes() -> tuple[int, list[str]]:
    seen, notes = 0, []
    for secret in SECRETS:
        for label, shape in _forms(secret):
            for used in (None, label):
                seen += 1
                notes += parse_identities({"identities": {label: shape}}, used)[1]
            notes += parse_identities({label: shape})[1]  # and at the root (A12)
    return seen, notes


def test_i1098_no_note_holds_a_secret_nor_a_control_character(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen, notes = _all_notes()
    assert seen > 10_000 and len(notes) > seen / 2
    assert _leaks(notes) == []  # M11, M12
    # WITNESS: the same check sees the raw key, and the raw label
    for shown in ("_key_shown", "_label_shown"):
        with monkeypatch.context() as mp:
            mp.setattr(identity_carrier, shown, lambda text, rank: f"'{text}'")
            _, notes = _all_notes()
        assert any(s in line for line in _leaks(notes) for s in SECRETS), shown
        assert any(_HOSTILE.search(line) for line in _leaks(notes)), shown


@pytest.mark.parametrize("secret", SECRETS)
def test_i1098_no_command_prints_one(secret: str, lab: Lab) -> None:
    shapes: list[tuple[str, object]] = [
        ("opA", {"headers": {"Cookie": f"sid={secret}"}}), ("opA", {f"Cookie: sid={secret}": ""}),
        ("opA", {secret: ""}), ("opA", {"Cookie": [secret]}), ("opA", {"Cookie": {secret: 1}}),
        ("opA", {"Cookie": f"sid={secret}\n"}), ("opA", secret), ("opA", {"headers": secret}),
        ("opA", {"\x1b[2J" + secret: None}), (secret, {}), ("a\n" + secret, {"Cookie": ""}),
        ("opA", {"__Host-sid": secret}), ("opA", {"__Secure-" + secret: "x"}),
        ("opA", {"password": secret}), ("\x1b]0;x\x07", {}), ("\u202eopA", {}),
        ("a\x9bb", {"\x9b2J": ""})]
    said = 0
    for label, shape in shapes:
        lab.accounts({label: shape})
        for ran in (lab.look("--as", label), lab.look(), lab.mcp()):
            assert ran.code in (0, 2)
            assert _leaks(ran.err) == _leaks(ran.out.splitlines()) == [], (label, shape)
            said += any(line.startswith("accounts.json: ") for line in ran.err)
        assert secret not in lab.written()
    assert said > len(shapes)
    for root in ({secret: {"Cookie": secret}}, {"Identities": {secret: secret}}):
        lab.file(json.dumps(root))
        for ran in (lab.look("--as", "opA"), lab.look(), lab.mcp(), lab.vertical("validate")):
            assert A12 in ran.err and _leaks([*ran.err, *ran.out.splitlines()]) == []
    lab.accounts({"opA": {"Cookie": f"sid={secret}"}}, **_cmdi())
    ran = lab.cmdi("hunt", "--as", secret)
    assert ran.err == [N2, N3] and secret not in ran.out
    lab.lead()
    for content in (f'{{"identities": {{"opA": {{"Cookie": "{secret}', f'{{"{secret}": '):
        lab.file(content)
        for ran in (lab.look("--as", "opA"), lab.mcp(), lab.run("hunt", TARGET, "--as", "opA"),
                    lab.run("validate", TARGET)):
            assert A10 in ran.err and _leaks([*ran.err, *ran.out.splitlines()]) == []


def test_i1098_what_may_be_shown() -> None:
    def who(label: str) -> str:
        (note,) = parse_identities({"identities": {"first": {"X-A": "1"}, label: None}})[1]
        return note.removeprefix("identité ").split(" ignorée")[0]

    for label in ("opA", "a", "user.1@h-x", "Opérateur 1", "x" * 20):
        assert who(label) == f"'{label}'"
    for label in ("x" * 21, "a=b", "a:b", "a;b", " a", "a ", "", "a\n", "a\tb", "a'b", "\ud800",
                  "a\u200db"):  # M17 for "a\n"
        assert who(label) == "n° 2", label

    shown = {"accept", "api-key", "apikey", "asp.net_sessionid", "authorisation", "authorization",
             "bearer", "connect.sid", "cookie", "cookies", "email", "header", "headers", "host",
             "jsessionid", "name", "origin", "password", "phpsessid", "referer", "role", "session",
             "set-cookie", "token", "type", "user-agent", "username", "value",
             "x-access-token", "x-api-key", "x-auth-token", "x-csrf-token", "x-forwarded-for",
             "x-requested-with", "x-xsrf-token"}
    assert shown == identity_carrier._KEYS_SHOWN
    for key in (*shown, "COOKIE", "X-Zed", "coo\u212aie", "Cookie ", "Cookie\n"):
        notes = parse_identities({"identities": {"opA": {"X-A": "1", key: []}}})[1]
        named = f"'{key}'" if key.isascii() and key.lower() in shown else "n° 2"
        assert [n.split(" : ")[1] for n in notes] == [f"clé {named} ignorée"], key


# === I1099 one point, and the perimeter =======================================================


def _functions() -> Iterator[tuple[str, ast.FunctionDef]]:
    for path in sorted(_SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.FunctionDef):
                yield f"{path.relative_to(_SRC).as_posix()}:{node.name}", node


def _called(node: ast.AST) -> set[str]:
    return {name for name, _ in bh73._calls(node)}


def test_i1099_there_is_one_parser_and_one_voice() -> None:
    readers, makers, callers = set(), set(), set()
    parsing: set[str] = set()
    for where, node in _functions():
        if any(isinstance(n, ast.Constant) and n.value == "identities" for n in ast.walk(node)):
            readers.add(where)
        called = _called(node)
        makers |= {where} if "Identity" in called else set()
        callers |= {where} if "announce_identities" in called else set()
        parsing |= {where} if "parse_identities" in called else set()
    carrier = "tools/identity_carrier.py:"
    # who opens the table at all: labels and counts, but for the parser
    assert readers == {carrier + "parse_identities", "orchestrator/verticals.py:_identity_labels",
                       "escalation/emit.py:second_identity_present",
                       "eval/xbow_solver.py:_solve"}
    assert readers & makers == {carrier + "parse_identities"}
    assert callers == {carrier + "identity_gate", "cli.py:cmd_hunt", "cli.py:cmd_validate"}
    assert parsing == {carrier + "announce_identities", carrier + "announce_idle_label",
                       "cli.py:cmd_hunt"}


def test_i1099_the_known_root_keys_are_those_the_code_reads() -> None:
    """A key ``src`` learns to read is not a lost ``identities``: it must join ``_ROOT_KEYS``."""
    def names(node: ast.AST) -> bool:
        return isinstance(node, ast.Name) and node.id == "accounts"

    read: set[object] = set()
    for _, function in _functions():
        for node in ast.walk(function):
            key: ast.AST | None = None
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get" and names(node.func.value)):
                key = node.args[0]
            elif isinstance(node, ast.Subscript) and names(node.value):
                key = node.slice
            if isinstance(key, ast.Constant):
                read.add(key.value)
    families = set(get_args(Family)) - {"idor"}
    assert {"attacker", "victim", "id_map", "identities"} < read and families < read
    assert read | families | {"model_hunt_identities"} == identity_carrier._ROOT_KEYS
    assert identity_carrier._UNLIKELY < identity_carrier._KEYS_SHOWN


# === I1100 --as beside a vertical (v1.114.1) ==================================================

AS: Final = ("--as", "opA")


def _wire(ran: Ran) -> list[tuple[str, str | None]]:
    """What the server received, but for the payloads."""
    return [(a.path.split("?")[0], a.headers.get("cookie")) for a in ran.asked]


@pytest.mark.parametrize(("root", "opted", "named", "gate", "notes", "cookie"), [
    ({"opA": {"Cookie": COOKIE}}, AS, "opA", [], [N2], COOKIE),  # M21: loaded, so no N3
    ({"opA": {"Cookie": COOKIE}}, ("--as", "opZ"), "opA", [], [N2, N3], COOKIE),
    ({"opA": {"Cookie": COOKIE}}, AS, None, [], [N2], None),
    ({"opA": {"Cookie": COOKIE}, "opB": COOKIE}, ("--as", "opB"), "opA", [_a2("'opB'")],
     [N2, N3], COOKIE),
    ({"opA": {"headers": {"Cookie": COOKIE}}}, AS, "opA", [_a3()], [N2], COOKIE),
    ({"opA": {}}, AS, "opA", [_a9()], [N2], None),
], ids=["carried", "unknown", "no identity", "not an object", "wrapped", "empty"])
def test_i1100_as_without_effect_is_said_before_the_first_request(
        root: dict[str, object], opted: tuple[str, ...], named: str | None, gate: list[str],
        notes: list[str], cookie: str | None, lab: Lab) -> None:
    lab.accounts(root, **_cmdi(named))
    ran = lab.cmdi("hunt", *opted, identity=named)
    assert (ran.code, ran.err) == (0, [*gate, *notes])  # M18, M21
    assert ran.asked and ran.asked[0].said.splitlines() == ran.err  # M19
    assert set(_cookies(ran)) == {cookie}
    assert "note: --as" not in ran.out
    lab.forget()
    without = lab.cmdi("hunt", identity=named)  # M20
    assert (without.code, without.err) == (0, [_a11() if x == _a9() else x for x in gate])
    assert _wire(without) == _wire(ran)  # stderr alone changes


@pytest.mark.parametrize("key", ["Identities", "identity", "identites", " IDENTITIES "])
def test_i1100_with_identities_misspelt(key: str, lab: Lab) -> None:
    lab.file(json.dumps({key: {"opA": {"Cookie": COOKIE}}, **_cmdi(None)}))
    ran = lab.cmdi("hunt", *AS, identity=None)
    assert (ran.code, ran.err) == (0, [A12, N2, N3])  # M24
    assert ran.asked[0].said.splitlines() == ran.err and set(_cookies(ran)) == {None}
    lab.forget()
    without = lab.cmdi("hunt", identity=None)
    assert (without.code, without.err) == (0, [A12])
    assert without.asked[0].said.splitlines() == [A12]


def test_i1100_with_a_vertical_and_the_automatic_pass(lab: Lab) -> None:
    lab.accounts({"opA": {"Cookie": COOKIE}}, **_cmdi())
    lab.lead()
    ran = lab.cmdi("hunt", *AS)
    assert (ran.code, ran.err) == (0, [N2])
    assert ran.asked[0].said.splitlines() == [N2]
    assert "mode=cmdi" in ran.out and "mode=auto-hunt" in ran.out
    # N2 tells the truth: the vertical carries its identity, the automatic pass none
    worn = {path: {c for p, c in _wire(ran) if p == path} for path, _ in _wire(ran)}
    assert worn == {"/ping": {COOKIE}, "/greet": {None}}
    assert lab.cmdi("hunt").err == []


def test_i1100_the_free_hunt_is_not_concerned(lab: Lab) -> None:
    lab.accounts({"opA": {"Cookie": COOKIE}}, **_cmdi())
    ran = lab.look(*AS)  # --goal: the verticals are set aside, --as works
    assert (ran.code, ran.err, _cookies(ran)) == (0, [], [COOKIE])
    ran = lab.look("--as", "opZ")
    assert (ran.code, ran.err, ran.asked) == (2, [UNKNOWN], [])


# === I1101 an identity that carries nothing, without --as (v1.114.1) ==========================


@pytest.mark.parametrize(("shape", "before"), ANONYMOUS, ids=[str(n) for n in range(12)])
def test_i1101_a_vertical_names_it(
        shape: dict[str, object], before: list[str], lab: Lab) -> None:
    lab.accounts({"opA": shape}, **_cmdi())
    ran = lab.cmdi()
    assert (ran.code, ran.err) == (0, [*before, _a11()])  # M22, M23
    assert ran.asked and ran.asked[0].said.splitlines() == ran.err
    assert SECRET not in str(ran.asked)


@pytest.mark.parametrize(("shape", "before"), [ANONYMOUS[0], ANONYMOUS[1], ANONYMOUS[8]],
                         ids=["{}", "headers {}", "list"])
def test_i1101_by_every_command(
        shape: dict[str, object], before: list[str], lab: Lab) -> None:
    said = [*before, _a11()]
    lab.idor({"Cookie": COOKIE})
    assert lab.vertical().err == [] and lab.findings() == ["draft"]

    lab.idor(shape)
    ran = lab.vertical("validate")
    assert (ran.code, ran.err) == (0, said)
    assert ran.asked[0].said.splitlines() == said and COOKIE not in _cookies(ran)

    ran = lab.mcp({"name": "idor_probe", "arguments": {
        "url_template": lab.site.origin + "/rest/basket/{id}", "id_self": 10, "id_other": 11,
        "identity_self": "opA", "identity_other": "opB"}})
    assert (ran.code, _mcp_lines(ran)) == (0, said)
    assert _said_first(ran) == said and COOKIE not in _cookies(ran)
    assert [json.loads(line)["id"] for line in ran.out.splitlines()] == [1]

    lab.forget()
    ran = lab.campaign()
    assert ran.code == 0
    assert [line for line in ran.err if line.startswith("accounts.json: ")] == said
    assert _said_first(ran) == said and COOKIE not in _cookies(ran)


def _said_first(ran: Ran) -> list[str]:
    """What of ``accounts.json`` had been said when the first request arrived."""
    return [line for line in ran.asked[0].said.splitlines() if line.startswith("accounts.json: ")]


def test_i1101_the_campaign_reads_the_wrapped_form_too(lab: Lab) -> None:
    lab.idor({"headers": {"Cookie": COOKIE}})
    ran = lab.campaign()
    assert [line for line in ran.err if line.startswith("accounts.json: ")] == [_a3()]
    assert _said_first(ran) == [_a3()]
    assert COOKIE in _cookies(ran) and lab.findings() == ["validated"]


def test_i1101_two_of_them_are_told_apart(lab: Lab) -> None:
    lab.accounts({"opB": {}, "opA": {}})
    ran = lab.look(*AS)
    assert (ran.code, ran.err) == (0, [_a11("'opB'"), _a9()])


# === I1102 'identities' is missing (v1.114.1) =================================================


@pytest.mark.parametrize("root", [
    {"opA": {"Cookie": COOKIE}},
    {"accounts": {"opA": {"Cookie": COOKIE}}},
    {"model_hunt_identities": {"opA": ["http://h.test"]}},
    {"model_hunt_identities": None},
    {"Identities": None},
    {"identity ": COOKIE},
    {"IDENTITES": []},
    {"users": {}},
    {SECRET: {}},
], ids=[str(n) for n in range(9)])
def test_i1102_a_file_that_wanted_identities(root: dict[str, object], lab: Lab) -> None:
    lab.file(json.dumps(root))
    ran = lab.look()
    assert (ran.code, ran.err, _cookies(ran)) == (0, [A12], [None])  # M24
    assert ran.asked[0].said.splitlines() == [A12]
    ran = lab.look(*AS)
    assert (ran.code, ran.err, ran.asked) == (2, [A12, UNKNOWN], [])
    assert _mcp_lines(lab.mcp()) == [A12]
    validated = lab.vertical("validate")
    assert (validated.code, validated.err[0], validated.err.count(A12)) == (2, A12, 1)
    lab.lead()
    assert lab.run("hunt", TARGET).err == [A12]


ID_MAP: Final[dict[str, object]] = {"attacker": "opA", "victim": "opB",
                                    "id_map": {"/rest/basket/{id}": [10, 11]}}


@pytest.mark.parametrize("root", [
    _cmdi(None),
    {"_comment": "text", "_meta": {"a": 1}, "note": "text", "version": 1, **_cmdi(None)},
    {"tags": ["a"], "enabled": True, "nothing": None, **_cmdi(None)},
    {**ID_MAP, **_cmdi(None)},
    {family: {} for family in get_args(Family) if family != "idor"} | _cmdi(None),
    {"identities": {}, "users": {"opA": {}}, **_cmdi(None)},
], ids=[str(n) for n in range(6)])
def test_i1102_a_legitimate_file_is_silent(root: dict[str, object], lab: Lab) -> None:
    lab.file(json.dumps(root))
    assert lab.cmdi("hunt", identity=None).err == []  # M25
    assert lab.look().err == [] and _mcp_lines(lab.mcp()) == []
    checked = lab.cmdi("validate", identity=None)
    assert (checked.code, checked.err) == (0, [])


# === I1103 names that are almost never a request header (v1.114.1) ============================


@pytest.mark.parametrize("name", [
    "asp.net_sessionid", "authorisation", "bearer", "connect.sid", "cookies", "header",
    "jsessionid", "password", "phpsessid", "set-cookie", "value", "__host-sid", "__secure-sid"])
def test_i1103_an_unlikely_name_is_said_and_sent_as_it_is(name: str, lab: Lab) -> None:
    for spelt in (name, name.upper(), name.title()):
        shown = "n° 1" if name.startswith("__") else f"'{spelt}'"
        lab.accounts({"opA": {spelt: SECRET}})
        ran = lab.look(*AS)
        assert (ran.code, ran.err) == (0, [_a13(shown)]), spelt  # no A9: it carries something
        assert ran.asked[0].headers[name] == SECRET  # M26
        assert ran.asked[0].said.splitlines() == ran.err
        assert lab.look().err == ran.err
        lab.accounts({"opA": {spelt: ""}})
        assert lab.look(*AS).err == [_a8(shown), _a9()], spelt  # one of A6, A7, A8, A13
        lab.accounts({"opA": {spelt: SECRET + "\n"}})
        assert lab.look(*AS).err == [_a7(shown)], spelt


def test_i1103_the_two_natural_slips_are_said_once_each(lab: Lab) -> None:
    for headers, said in (({"username": "u", "password": SECRET}, [_a13("'password'")]),
                          # an exported cookie since BH79, and it has no domain
                          ({"name": "Cookie", "value": COOKIE}, [_a16(), _a9()])):
        lab.accounts({"opA": headers})
        assert lab.look(*AS).err == said


def test_i1103_a_name_an_api_may_use_is_not(lab: Lab) -> None:
    names = ["token", "role", "session", "sessionid", "username", "name", "apikey", "api-key",
             "jwt", "auth", "authentication", "X-Auth-Token", "X-Bearer", "X-Cookies",
             "X-Password", "email", "type", "User-Agent", "Origin", "Referer", "Accept",
             "Cookie2", "_Host-sid", "Host-sid"]
    lab.accounts({"opA": {"Authorization": f"Bearer {SECRET}", **dict.fromkeys(names, "v")}},
                 **_cmdi())
    ran = lab.look(*AS)
    assert (ran.code, ran.err) == (0, [])  # M27
    assert {n.lower() for n in names} <= set(ran.asked[0].headers)
    assert lab.cmdi().err == [] and lab.cmdi("validate").err == [] == _mcp_lines(lab.mcp())


# === BH79 (PLAN §BH79): a cookie exported from the browser ====================================

_GONE: Final = object()  # this field is not in the export
FLAT_FORM: Final = 'forme attendue : {"Cookie":"name=value"}'
APP: Final = "https://app.example.test"
FOREIGN: Final = "other.test"


def _a14(kept: int = 1, total: int = 1, who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : cookie(s) exporté(s) converti(s) en en-tête Cookie "
            f"({kept} sur {total})")


def _a15(ranks: str = "1", who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : cookie(s) n° {ranks} exclu(s) : domain, path ou "
            "secure ne convient pas à toutes les origines que 'model_hunt_identities' déclare "
            "pour ce label, ou aucune n'y est déclarée ; à retirer du fichier, ou " + FLAT_FORM)


def _a16(ranks: str = "1", who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : cookie(s) n° {ranks} exclu(s) : name, value, domain "
            "ou path absent ou inutilisable, ou un champ écrit deux fois ; " + FLAT_FORM)


def _a17(ranks: str = "1", who: str = "'opA'") -> str:
    return (f"accounts.json: identité {who} : cookie(s) n° {ranks} : clé(s) en trop ignorée(s), "
            "un cookie exporté ne porte aucun en-tête")


def _exported(name: object = "sid", value: object = SECRET, domain: object = TARGET,
              **more: object) -> dict[str, object]:
    """One cookie, with all that an extension writes of it."""
    whole = {"name": name, "value": value, "domain": domain, "path": "/", "httpOnly": True,
             "sameSite": "lax", "session": False, "expirationDate": 1.5, "storeId": "0", **more}
    return {k: v for k, v in whole.items() if v is not _GONE}


def _app(name: object = "sid", value: object = "v1", domain: object = "app.example.test",
         **more: object) -> dict[str, object]:
    return _exported(name, value, domain, **more)


def _spelt(cookie: dict[str, object], spell: Callable[[str], str],
           *fields: str) -> dict[str, object]:
    """``cookie`` with these fields, or all, written another way."""
    return {spell(k) if k in fields or not fields else k: v for k, v in cookie.items()}


def _capital(field: str) -> str:
    return field[:1].upper() + field[1:]


def _read(shape: object, *origins: object, used: str | None = "opA",
          ) -> tuple[dict[str, str] | None, list[str], str]:
    """``(headers, notes, reason of the gate)`` of opA, which declares ``origins``."""
    accounts = {"identities": {"opA": shape}, "model_hunt_identities": {"opA": list(origins)}}
    found, notes = parse_identities(accounts, used)
    gate = identity_carrier.identity_gate(accounts, bh73._guard(APP + "/"))
    return (found[0].headers if found else None, [f"accounts.json: {n}" for n in notes],
            gate.unusable("opA", APP + "/p"))


# === I1142 converted and carried ==============================================================

# neither this order nor its reverse is the one of the names
THREE: Final = [_exported("m", "1"), _exported("z", SECRET), _exported("a", "3 4")]
CONVERTED: Final[dict[str, tuple[object, str, list[str]]]] = {
    "object": (_exported(), COOKIE, [_a14()]),
    "list": (THREE, f"m=1; z={SECRET}; a=3 4", [_a14(3, 3)]),
    "in headers": ({"headers": _exported()}, COOKIE, [_a3(), _a14()]),
    "Name, Value, Domain": ({"Name": "sid", "Value": SECRET, "Domain": TARGET}, COOKIE, [_a14()]),
    "every case": ([_spelt(_exported("b", "2"), str.upper), _spelt(_exported(), _capital)],
                   f"b=2; {COOKIE}", [_a14(2, 2)]),
}
converted = pytest.mark.parametrize("name", CONVERTED)


def _only_a_cookie(ran: Ran, worn: str) -> list[Asked]:
    """The requests that carry ``worn``; no request holds a field of the export as a header."""
    fields = {k.lower() for k in _exported()} | {"headers"}
    assert ran.asked and not [a for a in ran.asked if fields & set(a.headers)]
    return [a for a in ran.asked if a.headers.get("cookie") == worn]


@converted
def test_i1142_by_hunt_as(name: str, lab: Lab) -> None:
    shape, worn, said = CONVERTED[name]
    lab.site.known[worn] = "10"
    lab.accounts({"opA": shape})
    ran = lab.look(*AS)
    assert (ran.code, ran.err) == (0, said)
    assert [a.status for a in _only_a_cookie(ran, worn)] == [200] and len(ran.asked) == 1
    assert ran.asked[0].said.splitlines() == said
    assert _cookies(lab.look()) == [None]  # without --as, nothing goes


@converted
def test_i1142_by_a_vertical_then_validate(name: str, lab: Lab) -> None:
    shape, worn, said = CONVERTED[name]
    lab.site.known[worn] = "10"
    lab.idor({"Cookie": worn})
    flat = [_wire(lab.vertical(command)) for command in ("hunt", "validate")]
    lab.forget()
    lab.idor(shape)
    for command, status, wire in zip(
            ("hunt", "validate"), ("draft", "validated"), flat, strict=True):
        ran = lab.vertical(command)
        assert (ran.code, ran.err, lab.findings()) == (0, said, [status])
        assert {a.status for a in _only_a_cookie(ran, worn)} == {200}
        assert _wire(ran) == wire  # request for request, what the flat form sends
        assert ran.asked[0].said.splitlines() == said


@converted
def test_i1142_by_mcp(name: str, lab: Lab) -> None:
    shape, worn, said = CONVERTED[name]
    lab.site.known[worn] = "10"
    lab.idor(shape)
    ran = lab.mcp({"name": "idor_probe", "arguments": {
        "url_template": lab.site.origin + "/rest/basket/{id}", "id_self": 10, "id_other": 11,
        "identity_self": "opA", "identity_other": "opB"}})
    assert (ran.code, _mcp_lines(ran), _said_first(ran)) == (0, said, said)
    assert {a.status for a in _only_a_cookie(ran, worn)} == {200}
    assert SECRET not in ran.out


# === I1143 never to another origin ============================================================

# (cookie, declared origins) -> does the browser send it to ALL of them?
REACHES: Final[list[tuple[dict[str, object], tuple[str, ...], bool]]] = [
    # domain
    (_app(), (APP,), True),
    (_app(domain="APP.Example.TEST"), (APP,), True),
    (_app(), ("https://APP.example.test",), True),
    (_app(), (APP + ":8443",), True),  # a domain has no port
    (_app(domain=".app.example.test"), (APP,), True),
    (_app(domain=FOREIGN), (APP,), False),
    (_app(domain="api.example.test"), (APP,), False),
    (_app(domain="x.app.example.test"), (APP,), False),
    # wide: hostOnly when it is there, else the leading dot
    (_app(domain=".example.test"), (APP,), True),
    (_app(domain=".example.test"), ("https://a.b.example.test",), True),
    (_app(domain="example.test"), (APP,), False),
    (_app(domain="example.test"), ("https://example.test",), True),
    (_app(domain="example.test", hostOnly=False), (APP,), True),
    (_app(domain=".example.test", hostOnly=False), (APP,), True),
    (_app(domain="example.test", hostOnly=True), (APP,), False),
    (_app(domain=".example.test", hostOnly=True), (APP,), False),
    (_app(domain=".example.test", hostOnly=None), (APP,), False),
    (_app(domain="example.test", hostOnly=0), (APP,), False),
    (_app(hostOnly=True), (APP,), True),
    # trapped suffixes and domains that are none
    (_app(domain=".example.test"), ("https://evil-example.test",), False),
    (_app(domain="ample.test", hostOnly=False), (APP,), False),
    (_app(domain=".test"), (APP,), False),
    (_app(domain="test", hostOnly=False), (APP,), False),
    (_app(domain="."), (APP,), False),
    (_app(domain="..example.test"), (APP,), False),
    (_app(domain="app.example.test."), (APP,), False),
    (_app(domain="app.example.test:443"), (APP,), False),
    (_app(domain="x@app.example.test"), (APP,), False),
    (_app(domain="https://app.example.test"), (APP,), False),
    (_app(domain=" app.example.test"), (APP,), False),
    # IP: the same address, never a suffix of it
    (_app(domain="127.0.0.1"), ("http://127.0.0.1:81",), True),
    (_app(domain="127.0.0.2"), ("http://127.0.0.1",), False),
    (_app(domain=".0.0.1"), ("http://127.0.0.1",), False),
    (_app(domain="0.0.1", hostOnly=False), ("http://127.0.0.1",), False),
    (_app(domain="[::1]"), ("http://[::1]:81",), True),
    (_app(domain="0:0::1"), ("http://[::1]",), True),
    (_app(domain="::2"), ("http://[::1]",), False),
    # secure
    *((_app(secure=yes), (APP,), True) for yes in (True, False, None, "x")),
    *((_app(secure=no), ("http://app.example.test",), True) for no in (False, None)),
    *((_app(secure=yes), ("http://app.example.test",), False)
      for yes in (True, 1, "true", "false", "", 0, [])),
    # prefixes
    *((_app(name), (APP,), True) for name in ("__Host-s", "__Secure-s", "__HOST-s")),
    *((_app(name), ("http://app.example.test",), False)
      for name in ("__Host-s", "__Secure-s", "__HOST-s", "__secure-s")),
    (_app("__Hosts", secure=False), ("http://app.example.test",), True),
    # path
    *((_app(path=root), (APP,), True) for root in ("/", "", None, _GONE)),
    *((_app(path=root), (APP + "/app/",), True) for root in ("/", "", None, _GONE)),
    (_app(path="/app"), (APP,), False),
    (_app(path="/app"), (APP + "/app",), True),
    (_app(path="/app"), (APP + "/app/",), True),
    (_app(path="/app"), (APP + "/app/x",), True),
    (_app(path="/app/"), (APP + "/app/",), True),
    (_app(path="/app/"), (APP + "/app",), False),
    (_app(path="/app"), (APP + "/apple",), False),
    (_app(path="/app"), (APP + "/App/",), False),
    (_app(path="app"), (APP + "/app/",), False),
    # every origin, not one of them
    (_app(), (APP, "https://api.example.test"), False),
    (_app(), ("https://api.example.test", APP), False),
    (_app(domain=".example.test"), (APP, "https://api.example.test"), True),
    (_app(secure=True), (APP, "http://app.example.test"), False),
    (_app(path="/app"), (APP + "/app/", APP), False),
]


@pytest.mark.parametrize(("cookie", "origins", "sent"), REACHES,
                         ids=[str(n) for n in range(len(REACHES))])
def test_i1143_what_a_browser_would_send(
        cookie: dict[str, object], origins: tuple[str, ...], sent: bool) -> None:
    judged = ("secure", "hostOnly", "path")
    for shape in (cookie, _spelt(cookie, _capital, *judged), _spelt(cookie, str.upper, *judged),
                  _spelt(cookie, str.lower), _spelt(cookie, str.upper)):
        headers, notes, _ = _read(shape, *origins)
        assert (headers, notes) == (({"Cookie": f"{cookie['name']}=v1"}, [_a14()]) if sent
                                    else ({}, [_a15(), _a9()])), shape


@pytest.mark.parametrize("declared", [
    None, {}, APP, {"opA": None}, {"opA": []}, {"opA": APP}, {"opA": [7, None]},
    {"opA": ["ftp://app.example.test", "app.example.test", APP + "\n"]}, {"opB": [APP]}],
    ids=[str(n) for n in range(9)])
def test_i1143_no_declared_origin_no_cookie(declared: object) -> None:
    accounts = {"identities": {"opA": _app()}, "model_hunt_identities": declared}
    (identity,), notes = parse_identities(accounts, "opA")
    assert identity.headers == {} and [f"accounts.json: {n}" for n in notes] == [_a15(), _a9()]
    del accounts["model_hunt_identities"]
    assert parse_identities(accounts)[0][0].headers == {}


def test_i1143_a_malformed_origin_is_not_counted() -> None:
    # as IdentityGate.admit, which sends nothing there
    assert _read(_app(), "junk", 7, APP)[0] == {"Cookie": "sid=v1"}


def test_i1143_two_origins_on_the_wire(lab: Lab) -> None:
    """The cookie of one origin goes to NEITHER when both are declared, and to it alone when it
    is the one declared."""
    here = lab.site.origin
    there = here.replace(TARGET, "localhost")
    config.scope_path(TARGET).write_text(
        json.dumps({"assets": [here + "/", there + "/"], "exclusions": []}), "utf-8")

    def sent(shape: object, *origins: str) -> tuple[list[str], dict[str, str | None]]:
        lab.file(json.dumps({"identities": {"opA": shape},
                             "model_hunt_identities": {"opA": list(origins)}}))
        ran = lab.run("hunt", TARGET, *AS, "--goal", "look", "--max-steps", "3", brain=bh73._Turned(
            *(("http_fetch", {"url": f"{origin}/api/session"}) for origin in (here, there))))
        assert ran.code == 0 and len(ran.asked) == 2
        return ran.err, {"http://" + a.headers["host"]: a.headers.get("cookie")
                         for a in ran.asked}

    for host in (TARGET, "localhost"):
        assert sent(_exported(domain=host), here, there) == (
            [_a15(), _a9()], {here: None, there: None})
    assert sent([_exported(), _exported("b", domain="localhost")], here, there) == (
        [_a15("1, 2"), _a9()], {here: None, there: None})
    assert sent(_exported(), here) == ([_a14()], {here: COOKIE, there: None})
    assert sent(_exported(domain="localhost"), there) == ([_a14()], {here: None, there: COOKIE})
    # WITNESS: a header that is no export does go to both
    assert sent({"Cookie": COOKIE}, here, there) == ([], {here: COOKIE, there: COOKIE})


# === I1144 a cookie that cannot be used =======================================================

UNUSABLE: Final[list[dict[str, object]]] = [
    *(_exported(value=bad) for bad in (
        SECRET + "; admin=1", SECRET + ";", SECRET + "\r\nX-Two: 2", SECRET + "\n", SECRET + "\x00",
        SECRET + "\t", "a\tb" + SECRET, SECRET + "\x7f", SECRET + "é", " " + SECRET, SECRET + " ",
        " ", [SECRET], {"a": SECRET}, None, 7, True)),
    *(_exported(name=bad) for bad in (
        "", "a=b", "=", "a;b", "a b", " a", "a\n", "a\r\nX-Two: 2", "sidé", "a\x00", None, 7,
        ["sid"])),
    *(_exported(domain=bad) for bad in (_GONE, None, "", 7, [TARGET], {"a": TARGET})),
    *(_exported(path=bad) for bad in (7, ["/"], {}, False)),
    _exported(Value="x"), _exported(value="", Value=SECRET), _exported(secure=False, Secure=True),
    {"Name": "sid", "Value": SECRET},
]


@pytest.mark.parametrize("cookie", UNUSABLE, ids=[str(n) for n in range(len(UNUSABLE))])
def test_i1144_it_is_left_out_and_makes_no_header(cookie: dict[str, object], lab: Lab) -> None:
    lab.accounts({"opA": {}})
    anonymous = lab.look(*AS).asked
    for shape in (cookie, [cookie]):
        lab.accounts({"opA": shape})
        ran = lab.look(*AS)
        assert (ran.code, ran.err) == (0, [_a16(), _a9()])
        assert [(a.path, a.headers) for a in ran.asked] == [
            (a.path, a.headers) for a in anonymous]
    # beside a good one, it changes nothing of it
    lab.accounts({"opA": [cookie, _exported("ok", "1")]})
    ran = lab.look(*AS)
    assert (ran.err, _cookies(ran)) == ([_a14(1, 2), _a16()], ["ok=1"])


@pytest.mark.parametrize("field", sorted(identity_carrier._COOKIE_FIELDS))
def test_i1144_a_field_written_twice(field: str) -> None:
    """Whichever comes first, and though both say the same: which one counts is not guessed."""
    cookie = _spelt(_app(), str.lower)
    good = cookie.get(field)
    for one, two in ((good, good), (good, "x"), ("x", good), ("", good), (good, ""), ("", "")):
        rest = {k: v for k, v in cookie.items() if k != field}
        for pair in ({field: one, field.upper(): two}, {_capital(field): one, field: two}):
            for shape in ({**pair, **rest}, {**rest, **pair}):
                assert _read(shape, APP) == ({}, [_a16(), _a9()], INCOMPLETE), shape
                assert _read([_app("ok"), shape], APP) == (
                    {"Cookie": "ok=v1"}, [_a14(1, 2), _a16("2")], INCOMPLETE), shape


def test_i1144_what_a_name_and_a_value_may_hold() -> None:
    for ch in map(chr, range(0x120)):
        name = "!" <= ch <= "~" and ch not in ";="
        assert _read(_app(f"a{ch}b"), APP)[0] == ({"Cookie": f"a{ch}b=v1"} if name else {}), ch
        inside, edge = " " <= ch <= "~" and ch != ";", "!" <= ch <= "~" and ch != ";"
        for text, good in ((f"a{ch}b", inside), (ch, edge), (ch + "a", edge), ("a" + ch, edge)):
            assert _read(_app(value=text), APP)[0] == ({"Cookie": f"sid={text}"} if good else {})


# === I1145 the table of PLAN §BH79.6: headers, notes, reason, then validate ===================

_BEARER: Final = {"Authorization": f"Bearer {SECRET}"}
_FAR: Final = _app("far", "v9", FOREIGN)
INCOMPLETE: Final = "identity_incomplete"
NO_SESSION: Final = "identity_no_session"
TABLE: Final[dict[str, tuple[object, dict[str, str] | None, list[str], str]]] = {
    "alone": (_app(), {"Cookie": "sid=v1"}, [_a14()], ""),
    "bare minimum": ({"name": "sid", "value": "v1", "domain": "app.example.test"},
                     {"Cookie": "sid=v1"}, [_a14()], ""),
    "list of one": ([_app()], {"Cookie": "sid=v1"}, [_a14()], ""),
    "list": ([_app("b"), _app("a", "v=2")], {"Cookie": "b=v1; a=v=2"}, [_a14(2, 2)], ""),
    "same name twice": ([_app(), _app(value="v2", domain=".example.test")],
                        {"Cookie": "sid=v1; sid=v2"}, [_a14(2, 2)], ""),
    "one foreign": ([_FAR, _app()], {"Cookie": "sid=v1"}, [_a14(1, 2), _a15()], INCOMPLETE),
    "one unusable": ([_app(), _app(name="a=b")], {"Cookie": "sid=v1"}, [_a14(1, 2), _a16("2")],
                     INCOMPLETE),
    "foreign, unusable, extra": (
        [_app(), _FAR, _app(domain=_GONE), _app("b", foo=1), _FAR],
        {"Cookie": "sid=v1; b=v1"}, [_a14(2, 5), _a15("2, 5"), _a16("3"), _a17("4")], INCOMPLETE),
    "one foreign, empty": ([_app(), _app("b", "", FOREIGN)], {"Cookie": "sid=v1"},
                           [_a14(1, 2), _a15("2")], ""),
    "foreign": (_FAR, {}, [_a15(), _a9()], INCOMPLETE),
    "all foreign": ([_FAR] * 12, {}, [_a15("1, 2, 3, 4, 5, 6, 7, 8, 9, 10, …"), _a9()],
                    INCOMPLETE),
    "ten foreign": ([_FAR] * 10, {}, [_a15("1, 2, 3, 4, 5, 6, 7, 8, 9, 10"), _a9()], INCOMPLETE),
    "no domain": (_app(domain=_GONE), {}, [_a16(), _a9()], INCOMPLETE),
    "foreign and empty": (_app("b", "", FOREIGN), {}, [_a15(), _a9()], NO_SESSION),
    "not a cookie in the list": ([_app(), "x"], {"Cookie": "sid=v1"}, [_a14(1, 2), _a16("2")],
                                 INCOMPLETE),
    "headers in the list": ([_BEARER, _app()], {"Cookie": "sid=v1"}, [_a14(1, 2), _a16()],
                            INCOMPLETE),
    "nothing in the list": ([_app(), {}, None], {"Cookie": "sid=v1"}, [_a14(1, 3), _a16("2, 3")],
                            ""),
    "Authorization, domain": (_app(**_BEARER), {"Cookie": "sid=v1"}, [_a14(), _a17()], INCOMPLETE),
    "headers with a session, domain": (_app(headers=_BEARER), {"Cookie": "sid=v1"},
                                       [_a14(), _a17()], INCOMPLETE),
    "Authorization empty, domain": (_app(Authorization=""), {"Cookie": "sid=v1"}, [_a14()], ""),
    "unknown field": (_app(foo="x"), {"Cookie": "sid=v1"}, [_a14(), _a17()], ""),
    "unknown field, empty": (_app(foo=None), {"Cookie": "sid=v1"}, [_a14()], ""),
    "no value": (_app(value=""), {"Cookie": "sid="}, [_a14(), _a8(), _a9()], NO_SESSION),
    "one without a value": ([_app(), _app("b", "")], {"Cookie": "sid=v1; b="}, [_a14(2, 2)], ""),
    "in headers": ({"headers": _app()}, {"Cookie": "sid=v1"}, [_a3(), _a14()], ""),
    "Name, Value, Domain": ({"Name": "sid", "Value": "v1", "Domain": "app.example.test"},
                            {"Cookie": "sid=v1"}, [_a14()], ""),
    "Name, Value": ({"Name": "sid", "Value": "v1"}, {}, [_a16(), _a9()], INCOMPLETE),
    "Name, Value, X-Tenant": ({"Name": "sid", "Value": "v1", "X-Tenant": "a"}, {},
                              [_a16(), _a17(), _a9()], INCOMPLETE),
    "Name, Value, Domain, Authorization": (
        {"Name": "sid", "Value": "v1", "Domain": "app.example.test", **_BEARER},
        {"Cookie": "sid=v1"}, [_a14(), _a17()], INCOMPLETE),
    "secure twice": (_app(secure=False, Secure=False), {}, [_a16(), _a9()], INCOMPLETE),
    "in headers, foreign": ({"headers": _FAR}, {}, [_a3(), _a15(), _a9()], INCOMPLETE),
}


@pytest.mark.parametrize("name", TABLE)
def test_i1145_each_row(name: str) -> None:
    shape, headers, notes, reason = TABLE[name]
    assert _read(shape, APP) == (headers, notes, reason)
    assert _read(shape, APP, used=None)[1] == [_a11() if n == _a9() else n for n in notes]


def test_i1145_the_known_fields_are_said_by_nobody() -> None:
    known = ("creationTime", "domain", "expirationDate", "expires", "expiry", "firstPartyDomain",
             "hostOnly", "httpOnly", "id", "lastAccessed", "maxAge", "name", "partitioned",
             "partitionKey", "path", "priority", "sameParty", "sameSite", "secure", "session",
             "size", "sourcePort", "sourceScheme", "storeId", "url", "value")
    assert {k.lower() for k in known} == identity_carrier._COOKIE_FIELDS
    more: dict[str, Any] = {k: "x" for k in known if k not in ("name", "value", "domain", "path")}
    assert _read(_app(**more), APP) == ({"Cookie": "sid=v1"}, [_a14()], "")


@pytest.mark.parametrize(("shape", "wanted"), [
    (_exported(), ("retracted", "REJECTED")),
    ([_exported(), _exported("theme", "")], ("retracted", "REJECTED")),
    (_exported(domain=FOREIGN), ("draft", f"INCONCLUSIVE:{INCOMPLETE}")),
    (_exported(domain=_GONE), ("draft", f"INCONCLUSIVE:{INCOMPLETE}")),
    ([_exported(), _exported("b", "2", FOREIGN)], ("draft", f"INCONCLUSIVE:{INCOMPLETE}")),
    ([_exported(), "x"], ("draft", f"INCONCLUSIVE:{INCOMPLETE}")),
    (_exported(**_BEARER), ("draft", f"INCONCLUSIVE:{INCOMPLETE}")),
], ids=["converted", "two", "foreign", "no domain", "partly foreign", "partly no cookie",
        "Authorization"])
def test_i1145_validate_once_the_flaw_is_gone(
        shape: object, wanted: tuple[str, str], lab: Lab) -> None:
    lab.site.known[COOKIE + "; theme="] = "10"
    lab.idor({"Cookie": COOKIE})
    assert lab.vertical().code == 0 and lab.findings() == ["draft"]
    lab.idor(shape)
    lab.site.fixed = True
    assert lab.vertical("validate").code == 0
    last = lab.rows("findings.jsonl")[-1]
    assert (last["status"], last["validator"]["verdict"]) == wanted


def test_i1145_a_signal_that_is_seen_confirms(lab: Lab) -> None:
    lab.idor([_exported(), _exported("b", "2", FOREIGN)])
    assert (lab.vertical().code, lab.findings()) == (0, ["draft"])
    ran = lab.vertical("validate")
    assert (ran.err, lab.findings()) == ([_a14(1, 2), _a15("2")], ["validated"])


# === I1146 no leak ============================================================================


def _exports(secret: str) -> Iterator[object]:
    """Exports with the secret, or hostile text, in each field; alone, listed, wrapped."""
    texts: list[object] = [secret, "\x1b[31m" + secret, secret + "\n", secret + ";", [secret],
                           {secret: secret}, None, 7, ""]
    for name in ("sid", *texts):
        for value in (secret, *texts[1:]):
            for more in (*({"domain": x} for x in (_GONE, *texts)),
                         *({"path": x} for x in texts), *({"secure": x} for x in texts),
                         *({"hostOnly": x} for x in texts),
                         {secret: secret}, {"\u202e" + secret: "x"}, {"Authorization": secret},
                         {"headers": {"Cookie": secret}}):
                one = _exported(name, value, **{"domain": "app.example.test", **more})
                yield from (one, [one], [_FAR, one, secret], {"headers": one}, {"cookies": [one]})


def _export_notes() -> tuple[int, list[str]]:
    seen, notes = 0, []
    for secret in SECRETS:
        for shape in _exports(secret):
            for origin in (APP, "http://app.example.test/app/"):
                seen += 1
                notes += parse_identities({"identities": {"opA": shape}, "model_hunt_identities": {
                    "opA": [origin]}}, "opA")[1]
    return seen, notes


def _quoting(monkeypatch: pytest.MonkeyPatch) -> None:
    """A mutant whose A14 to A17 quote the names."""
    real = identity_carrier._from_export

    def quoting(cookies: list[Any], *rest: Any) -> tuple[dict[str, str], list[str], bool]:
        headers, notes, lost = real(cookies, *rest)
        names = ", ".join(str(c.get("name")) for c in cookies if isinstance(c, dict))
        return headers, [f"{note} ({names})" for note in notes], lost

    monkeypatch.setattr(identity_carrier, "_from_export", quoting)


def test_i1146_no_note_holds_a_secret_nor_a_control_character(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen, notes = _export_notes()
    assert seen > 10_000 and len(notes) > seen
    assert _leaks(notes) == []
    for text in ("converti(s)", "aucune n'y est", "inutilisable", "en trop"):  # A14 to A17
        assert any(text in note for note in notes), text
    _quoting(monkeypatch)  # WITNESS
    _, notes = _export_notes()
    assert any(s in line for line in _leaks(notes) for s in SECRETS)
    assert any(_HOSTILE.search(line) for line in _leaks(notes))


@pytest.mark.parametrize("secret", SECRETS)
def test_i1146_no_command_prints_one(
        secret: str, lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    shapes: list[object] = [
        _exported(value=secret), _exported(secret, secret), [_exported("\x1b[2J" + secret)],
        _exported(value=secret + "\n"), _exported(value=secret, domain=secret),
        _exported(value=secret, path="/" + secret), _exported(value=secret, secure=secret),
        _exported(value=secret, **{secret: secret, "Authorization": secret}),
        {"headers": _exported(secret, secret, FOREIGN)}, {"cookies": [_exported(secret, secret)]},
        [_exported(value=secret), _exported("b", secret, FOREIGN), secret]]

    def spilt(shape: object) -> list[str]:
        lab.accounts({"opA": shape, "opB": {"Cookie": OTHER}}, **ID_MAP)
        found = []
        for ran in (lab.look(*AS), lab.look(), lab.mcp(), lab.vertical("hunt", *AS),
                    lab.vertical("validate")):
            assert ran.code == 0
            assert any(line.startswith("accounts.json: ") for line in ran.err)
            found += _leaks([*ran.err, *ran.out.splitlines()])
        return found

    for shape in shapes:
        assert spilt(shape) == [], shape
        assert secret not in lab.written()
    _quoting(monkeypatch)  # WITNESS
    assert spilt(_exported(secret, secret))


# === I1147 the other forms are those of before ================================================

_BEFORE: Final = "8761aa3"
_SAME: Final[list[object]] = [
    FLAT, {"headers": FLAT}, _BEARER, {"headers": _BEARER}, *(shape for shape, _ in ANONYMOUS),
    *({name: value} for name, value, _ in UNSENDABLE),
    {"Cookie": COOKIE, "name": "Alice", "value": "v"}, {**_BEARER, "name": "sid", "value": SECRET},
    {"headers": {"Cookie": COOKIE, "name": "Alice", "value": "v"}},
    {"name": "a", "value": "b", "x-api-key": "k", "path": "/", "secure": True},
    {"name": "a", "value": "b", "headers": {"Cookie": COOKIE}},
    {"cookies": [_app()]}, {"cookies": _app()}, {"headers": [_app()]}, {"cookie": _app()},
    {"headers": _app(), "X-Role": "user"}, {"name": "a"}, {"value": SECRET},
    {"name": "a", "domain": "app.example.test"}, {"value": SECRET, "domain": "app.example.test"},
    {**_BEARER, "Name": "a", "Value": SECRET, "Path": "/"},
    [], ["a"], [{"Cookie": COOKIE}], [[_app()]], [{"name": "a"}], [None], COOKIE, None, 7, True]


def test_i1147_nothing_is_said_of_an_export() -> None:
    for shape in _SAME:
        headers, notes, _ = _read(shape, APP)
        assert not [n for n in notes if "cookie(s)" in n or FLAT_FORM in n], shape
    for headers in ({"Cookie": COOKIE, "name": "Alice", "value": "v"},
                    {**_BEARER, "name": "sid", "value": SECRET}):
        assert _read(headers, APP) == (headers, [_a13("'value'")], "")
        cased = _spelt(headers, _capital)
        assert _read(cased, APP) == (cased, [_a13("'Value'")], "")


def test_i1147_they_are_those_of_the_base_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    out = _git("show", f"{_BEFORE}:src/bughunter/tools/identity_carrier.py")
    if out is None or out.returncode != 0:
        pytest.skip("git history unavailable")
    before = types.ModuleType("bughunter.tools._identity_carrier_8761aa3")
    before.__package__ = "bughunter.tools"
    monkeypatch.setitem(sys.modules, before.__name__, before)  # dataclasses look it up
    exec(compile(out.stdout, before.__name__, "exec"), before.__dict__)
    shapes = [*_SAME, *(shape for _, shape in _forms(SECRET))]
    for shape in shapes:
        for used in (None, "opA"):
            for declared in ({"opA": [APP]}, None):
                accounts = {"identities": {"opA": shape}, "model_hunt_identities": declared}
                assert parse_identities(accounts, used) == before.parse_identities(
                    accounts, used), shape
    # WITNESS: an export is not what it was
    accounts = {"identities": {"opA": _app()}, "model_hunt_identities": {"opA": [APP]}}
    assert parse_identities(accounts) != before.parse_identities(accounts)


_BASE: Final = "d4c20a0"
_CLOSE_SET: Final = {
    "src/bughunter/tools/identity_carrier.py",
    "src/bughunter/cli.py",
    "src/bughunter/mcp/runtime.py",
    "tests/test_accounts_identity_shape.py",
    "tests/test_model_hunt_identity.py",
    "tests/test_escalation_availability.py",
    "tests/test_escalation_notebook.py",
    "tests/test_hunter_toolbelt.py",
}
_FROZEN: Final = tuple(f"src/bughunter/{name}" for name in (
    "tools/http.py", "tools/proof.py", "tools/emit_finding.py", "tools/replay.py",
    "tools/requestlog.py", "memory/ledger.py", "tools/vuln"))


def _git(*argv: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", *argv], cwd=_REPO, capture_output=True, check=False)
    except OSError:
        return None


def _lines(out: subprocess.CompletedProcess[bytes] | None) -> list[str]:
    assert out is not None and out.returncode == 0
    return [line for line in out.stdout.decode("utf-8").splitlines() if line.strip()]


def test_i1099_changed_files_are_exactly_the_close_set() -> None:
    probe = _git("cat-file", "-e", f"{_BASE}^{{commit}}")
    if probe is None or probe.returncode != 0:
        pytest.skip("git history unavailable")
    added = _lines(_git("log", "--no-renames", "--diff-filter=A", "--format=%H", "HEAD", "--",
                        "tests/test_accounts_identity_shape.py"))
    rev = added[-1:]
    changed = set(_lines(_git("diff", "--name-only", "--no-renames", _BASE, *rev)))
    if not rev:  # working tree: git diff omits untracked new files
        changed |= set(_lines(_git("ls-files", "--others", "--exclude-standard", "--",
                                   "src", "tests")))
    assert changed - {"PLAN.md"} == _CLOSE_SET
    for path in _FROZEN:
        assert (_REPO / path).exists(), path
        assert _lines(_git("diff", "--name-only", _BASE, *rev, "--", path)) == [], path
