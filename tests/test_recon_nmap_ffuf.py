"""nmap + ffuf recon wrappers (PLAN S6-1, invariants I138–I149; S6-1.7: I152–I153).

Hermetic: neither tool is run. A spy runner captures, AT launch, argv / stdin / env / cwd /
the private HOME (mode and the bytes of each file); stdout is a realistic ``-oX`` document
(nmap) or a ``-s`` result stream ending with the ``-of json`` report (ffuf v2.3.0,
pkg/output/file_json.go). No socket is opened.
"""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import os
import socket
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from bughunter.security import ExecutionPolicy, ScopeGuard, detect_scope_asset
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    FFUF,
    FFUF_CALIBRATION_WORDS,
    FFUF_PINS,
    FFUF_URL_REFUSALS,
    FFUF_WORD_MAX,
    FFUF_WORD_RE,
    FFUF_WORDLIST_HOME_PATH,
    KNOWN_TOOLS,
    NMAP,
    NMAP_DEFAULT_PORTS,
    NMAP_DEFAULT_PORTS_SET,
    NMAP_PINS,
    NMAP_PORTS_RE,
    ReconIdentity,
    ReconStep,
    nmap_http_targets,
    run_ffuf,
    run_nmap,
    tool_env,
)
from test_recon_external import FakeRunner
from test_recon_isolation import CANARY_ENV, FIVE, IsoSpy, _call
from test_recon_nuclei_offline import _ctx

_SRC = Path(external.__file__)
UA = "bh/1.0"
HEADERS = ["-H", f"User-Agent: {UA}", "-H", "X-Program: p"]
IN_SCOPE_IPS = ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9", "10.0.0.10")
OUT_IP = "10.0.0.66"
APP = "https://app.example.com/app/"
BASE = "https://app.example.com/app"
TARGET = f"{BASE}/FUZZ"
CANARIES = {
    "PATH": "/usr/local/bin:/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
    "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt", "SSL_CERT_DIR": "/etc/ssl/certs",
    "HOME": "/var/lib/bughunter", "XDG_CONFIG_HOME": "/var/lib/bughunter/.config",
    "XDG_CACHE_HOME": "/var/lib/bughunter/.cache", "TMPDIR": "/var/tmp/canary-tmpdir",
    "HTTP_PROXY": "http://127.0.0.9:1", "https_proxy": "http://127.0.0.8:1",
    "NMAPDIR": "/var/lib/bughunter/nmap", "BUGHUNTER_X": "1", "USER": "bughunter",
}


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access in a nmap/ffuf wrapper test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield


def _policy(**kw: Any) -> ExecutionPolicy:
    return ExecutionPolicy(required_user_agent=UA, requests_per_second=7,
                           required_headers=[("X-Program", "p")], **kw)


def _ip_guard() -> ScopeGuard:
    """IPv4 targets are in scope through URL assets naming them (the guard decides IP by IP)."""
    return ScopeGuard([detect_scope_asset(f"http://{ip}/") for ip in IN_SCOPE_IPS], _policy())


def _app_guard() -> ScopeGuard:
    """A path-prefix asset with an exclusion UNDER the fuzzed base path."""
    return ScopeGuard([detect_scope_asset(APP)], _policy(url_exclusions=["/app/admin"]))


def _ident(guard: ScopeGuard) -> ReconIdentity:
    return ReconIdentity.from_guard(guard)


def _home_spy(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    created: list[str] = []
    real = external.isolated_home

    def spy(tool: str) -> tempfile.TemporaryDirectory[str]:
        td = real(tool)
        created.append(td.name)
        return td

    monkeypatch.setattr(external, "isolated_home", spy)
    return created


def _nmap(tmp_path: Path, runner: Any, ips: list[str], guard: ScopeGuard | None = None,
          **kw: Any) -> ReconStep:
    g = guard or _ip_guard()
    return run_nmap(runner, g, _ctx(tmp_path), ips, _ident(g), **kw)


def _ffuf(tmp_path: Path, runner: Any, words: list[str], url: str = APP,
          guard: ScopeGuard | None = None, **kw: Any) -> ReconStep:
    g = guard or _app_guard()
    return run_ffuf(runner, g, _ctx(tmp_path), url, _ident(g), words, **kw)


# --- fixtures: realistic nmap -oX ------------------------------------------------------------

_NMAP_HEAD = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<!DOCTYPE nmaprun>\n"
    '<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>\n'
    "<!-- Nmap 7.94SVN scan initiated Thu Dec 10 10:00:00 2026 as: nmap -n -Pn -sT "
    "-&#45;noninteractive -&#45;max-rate 7 -p 22,80,443,3306,8000-8100,8443,8888 -oX - "
    "10.0.0.10 10.0.0.9 10.0.0.2 -->\n"
    '<nmaprun scanner="nmap" args="nmap -n -Pn -sT --noninteractive --max-rate 7 -p '
    '22,80,443,3306,8000-8100,8443,8888 -oX - 10.0.0.10 10.0.0.9 10.0.0.2" '
    'start="1797069600" startstr="Thu Dec 10 10:00:00 2026" version="7.94SVN" '
    'xmloutputversion="1.05">\n'
    '<scaninfo type="connect" protocol="tcp" numservices="106" '
    'services="22,80,443,3306,8000-8100,8443,8888"/>\n'
    '<verbose level="0"/>\n<debugging level="0"/>\n'
)
_NMAP_TAIL = (
    '<runstats><finished time="1797069604" timestr="Thu Dec 10 10:00:04 2026" '
    'summary="Nmap done; 3 IP addresses (3 hosts up) scanned in 4.02 seconds" elapsed="4.02" '
    'exit="success"/><hosts up="3" down="0" total="3"/>\n</runstats>\n</nmaprun>\n'
)


def _port(portid: int, state: str, name: str | None, proto: str = "tcp") -> str:
    svc = "" if name is None else f'<service name="{name}" method="table" conf="3"/>'
    reason = {"open": "syn-ack", "closed": "conn-refused"}.get(state, "no-response")
    return (f'<port protocol="{proto}" portid="{portid}"><state state="{state}" '
            f'reason="{reason}" reason_ttl="0"/>{svc}</port>\n')


def _host(addr: str, ports: str, addrtype: str = "ipv4") -> str:
    return (
        '<host starttime="1797069600" endtime="1797069604"><status state="up" '
        'reason="user-set" reason_ttl="0"/>\n'
        f'<address addr="{addr}" addrtype="{addrtype}"/>\n<hostnames>\n</hostnames>\n'
        '<ports><extraports state="closed" count="98">\n<extrareasons reason="conn-refused" '
        'count="98" proto="tcp" ports="8001-8079,8081-8098,8100"/>\n</extraports>\n'
        f"{ports}</ports>\n<times srtt=\"312\" rttvar=\"201\" to=\"100000\"/>\n</host>\n"
    )


def _nmaprun(*hosts: str) -> str:
    return _NMAP_HEAD + "".join(hosts) + _NMAP_TAIL


NMAP_XML = _nmaprun(
    _host("10.0.0.10", "".join([
        _port(22, "open", "ssh"),
        _port(80, "open", "http"),
        _port(443, "closed", "https"),
        _port(3306, "filtered", "mysql"),
        _port(8080, "open", "http-proxy"),
        _port(8099, "open", None),               # no <service> => ""
        _port(8443, "open|filtered", "https-alt"),
        _port(8888, "open", "sun-answerbook"),   # http by default port, not by name
        _port(80, "open", "http", proto="udp"),  # not tcp
    ])),
    _host("10.0.0.9", _port(8000, "open", "http-alt") + _port(443, "open", "https")),
    _host("10.0.0.2", _port(80, "open", "http")),        # launched, refused by the guard after
    _host("10.0.0.3", _port(80, "open", "http")),        # in scope but NEVER launched
    _host("fe80::1", _port(80, "open", "http"), addrtype="ipv6"),  # no ipv4: ignored, uncounted
)
NMAP_PORTS = "22,80,443,3306,8000-8100,8443,8888"


def _svc(host: str, port: int, service: str, http: bool) -> dict[str, object]:
    return {"host": host, "port": port, "proto": "tcp", "service": service, "http": http}


NMAP_SERVICES = [
    _svc("10.0.0.9", 443, "https", True),
    _svc("10.0.0.9", 8000, "http-alt", True),
    _svc("10.0.0.10", 22, "ssh", False),
    _svc("10.0.0.10", 80, "http", True),
    _svc("10.0.0.10", 8080, "http-proxy", True),
    _svc("10.0.0.10", 8099, "", False),
    _svc("10.0.0.10", 8888, "sun-answerbook", True),
]


class ExcludeOnRun(IsoSpy):
    """IsoSpy that excludes ``hosts`` from the guard WHILE the tool runs (the guard refuses
    them on the way out although it admitted them on the way in)."""

    def __init__(self, outputs: dict[str, str], guard: ScopeGuard, hosts: list[str]) -> None:
        super().__init__(outputs)
        self.guard = guard
        self.hosts = hosts

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        self.guard.policy.host_exclusions.extend(self.hosts)
        return super().run(argv, stdin=stdin, timeout=timeout, env=env, cwd=cwd)


# --- fixtures: realistic ffuf -s + -of json -o /dev/stdout -----------------------------------


def _hit(word: str, status: object, length: object = 1234, words: object = 56,
         lines: object = 12, url: object = None) -> dict[str, object]:
    return {
        "input": {"FFUFHASH": "4f2a1", "FUZZ": word}, "position": 1, "status": status,
        "length": length, "words": words, "lines": lines,
        "content-type": "text/html; charset=utf-8", "redirectlocation": "", "scraper": {},
        "duration": 12345678, "resultfile": "",
        "url": f"{BASE}/{word}" if url is None else url, "host": "app.example.com",
    }


def _report(results: list[object]) -> str:
    """One line, like Go's json.Marshal of jsonFileOutput (no trailing newline)."""
    return json.dumps({
        "commandline": f"ffuf -s -noninteractive -u {TARGET} -w wordlist.txt -ac",
        "time": "2026-12-10T10:00:04Z", "results": results,
        "config": {"autocalibration": True, "headers": {"User-Agent": UA, "X-Program": "p"},
                   "inputproviders": [{"name": "wordlist", "keyword": "FUZZ",
                                       "value": "wordlist.txt"}],
                   "maxtime": 115, "method": "GET", "noninteractive": True,
                   "outputfile": "/dev/stdout", "outputformat": "json", "quiet": True,
                   "rate": 7, "url": TARGET},
    }, separators=(",", ":"))


FFUF_WORDS = ["login", "api/v1/", "static/app.js", "admin", "a b", "login"]
FFUF_RESULTS: list[object] = [
    _hit("static/app.js", 403, 77, 3, 1),
    _hit("login", 200),
    _hit("admin", 200),                                   # excluded under the base path
    _hit("x", 200, url="https://evil.test/app/x"),         # another host
    _hit("api/v1/", 401, 0, 1, 1),
    _hit("login", 500),                                   # same url: the first is kept
    "not-a-dict",
    _hit("y", 200, url=""),
    {"status": 200},
]
FFUF_STDOUT = "static/app.js\nlogin\nadmin\napi/v1/\n" + _report(FFUF_RESULTS)


def _ep(path: str, status: int | None, length: int | None = 1234, words: int | None = 56,
        lines: int | None = 12) -> dict[str, object]:
    return {"method": "GET", "url": f"https://app.example.com{path}", "path": path,
            "host": "app.example.com", "auth": status in (401, 403), "status": status,
            "length": length, "words": words, "lines": lines}


FFUF_ENDPOINTS = [
    _ep("/app/api/v1/", 401, 0, 1, 1),
    _ep("/app/login", 200),
    _ep("/app/static/app.js", 403, 77, 3, 1),
]


def _ffuf_argv(timeout: str = "115", target: str = TARGET) -> list[str]:
    return [FFUF, "-s", "-noninteractive", "-u", target, "-w", "wordlist.txt",
            # BH70 (PLAN §BH70.6): -ac turns the calibration on, the two -acc feed it
            "-ac", "-acc", "bhcal-4f1c9e27", "-acc", "bhcal-a83d06b5e21f7c94", "-of", "json",
            "-o", "/dev/stdout", "-rate", "7", "-maxtime", timeout, *HEADERS,
            "-H", "Accept: */*"]  # BH60 (PLAN §BH60.6): the default Accept, last


# --- I138: frozen surface --------------------------------------------------------------------


def test_tool_names_and_known_tools() -> None:
    assert (NMAP, FFUF) == ("nmap", "ffuf")
    assert KNOWN_TOOLS == ("subfinder", "httpx", "katana", "gau", "nuclei", "nmap", "ffuf")


def test_constants_are_exact() -> None:
    assert NMAP_PINS == ("-n", "-Pn", "-sT", "--noninteractive")
    assert NMAP_DEFAULT_PORTS == "80,443,8000,8080,8443,8888"
    assert frozenset({80, 443, 8000, 8080, 8443, 8888}) == NMAP_DEFAULT_PORTS_SET
    assert isinstance(NMAP_DEFAULT_PORTS_SET, frozenset)
    assert NMAP_PORTS_RE.pattern == (
        r"[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*")
    assert FFUF_PINS == ("-s", "-noninteractive")
    assert FFUF_WORDLIST_HOME_PATH == "wordlist.txt"
    assert FFUF_WORD_MAX == 256
    assert FFUF_WORD_RE.pattern == r"[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?"
    assert FFUF_URL_REFUSALS == ("not an http(s) URL", "query or fragment",
                                 "credentials in URL", "contains FUZZ",
                                 "dot segment or escape in path", "out of scope")
    assert FFUF_CALIBRATION_WORDS == ("bhcal-4f1c9e27", "bhcal-a83d06b5e21f7c94")


def _sig(fn: Any) -> list[tuple[str, str, object, str]]:
    return [(p.name, p.kind.name, p.default, str(p.annotation))
            for p in inspect.signature(fn).parameters.values()]


_E = inspect.Parameter.empty
_POK, _KW = "POSITIONAL_OR_KEYWORD", "KEYWORD_ONLY"
_HEAD = [("runner", _POK, _E, "CommandRunner"), ("guard", _POK, _E, "ScopeGuard"),
         ("ctx", _POK, _E, "RunCtx")]


def test_signatures_are_frozen() -> None:
    assert _sig(run_nmap) == [
        *_HEAD, ("ips", _POK, _E, "list[str]"), ("identity", _POK, _E, "ReconIdentity"),
        ("ports", _KW, None, "str | None"), ("timeout", _KW, 300.0, "float"),
        ("env", _KW, None, "Mapping[str, str] | None"),
    ]
    assert _sig(run_ffuf) == [
        *_HEAD, ("url", _POK, _E, "str"), ("identity", _POK, _E, "ReconIdentity"),
        ("wordlist", _POK, _E, "list[str]"), ("timeout", _KW, 120.0, "float"),
        ("env", _KW, None, "Mapping[str, str] | None"),
    ]
    assert _sig(nmap_http_targets) == [("step", _POK, _E, "ReconStep")]
    assert inspect.signature(run_nmap).return_annotation == "ReconStep"
    assert inspect.signature(run_ffuf).return_annotation == "ReconStep"
    assert inspect.signature(nmap_http_targets).return_annotation == "list[str]"


def test_services_is_the_last_field_with_an_unshared_empty_default() -> None:
    names = [f.name for f in dataclasses.fields(ReconStep)]
    assert names == ["tool", "ran", "note", "hosts", "urls", "endpoints", "raw_ref",
                     "dropped_out_of_scope", "services"]
    assert dataclasses.fields(ReconStep)[-1].type == "list[dict[str, object]]"
    a, b = ReconStep(tool="x", ran=True), ReconStep(tool="x", ran=True)
    assert a.services == [] and a.services is not b.services


@pytest.mark.parametrize("tool", FIVE)
def test_existing_wrappers_never_fill_services(tmp_path: Path, tool: str) -> None:
    step = _call(tool, IsoSpy(), tmp_path, env=CANARY_ENV)
    assert step.ran is True and step.services == []


# --- I139: absent => skipped, nothing created ------------------------------------------------


@pytest.mark.parametrize("ports", [None, "T:80", "0"])
@pytest.mark.parametrize("ips", [["10.0.0.1"], ["h.example"], []])
def test_nmap_absent_is_skipped_before_any_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ports: str | None, ips: list[str]
) -> None:
    created = _home_spy(monkeypatch)
    runner = FakeRunner({}, present=set())
    step = _nmap(tmp_path, runner, ips, ports=ports)
    assert (step.ran, step.note) == (False, "skipped: nmap not installed")
    assert step.dropped_out_of_scope == 0 and runner.calls == [] and created == []
    assert not (tmp_path / "raw").exists()


@pytest.mark.parametrize("url", [APP, "ftp://x/", "https://evil.test/", f"{APP}?a=1"])
@pytest.mark.parametrize("words", [["login"], ["../x"], []])
def test_ffuf_absent_is_skipped_before_any_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str, words: list[str]
) -> None:
    created = _home_spy(monkeypatch)
    runner = FakeRunner({}, present=set())
    step = _ffuf(tmp_path, runner, words, url=url)
    assert (step.ran, step.note) == (False, "skipped: ffuf not installed")
    assert step.dropped_out_of_scope == 0 and runner.calls == [] and created == []
    assert not (tmp_path / "raw").exists()


# --- I140: nmap argv -------------------------------------------------------------------------

_NMAP_FORBIDDEN = ("-sV", "-sC", "-A", "-O", "-sS", "-sU", "-6", "-R", "-iL")


@pytest.mark.parametrize("ports", [None, "80", NMAP_PORTS])
def test_nmap_argv_is_exact(tmp_path: Path, ports: str | None) -> None:
    runner = IsoSpy({"nmap": _nmaprun()})
    _nmap(tmp_path, runner, ["10.0.0.10", "10.0.0.9"], ports=ports)
    (argv,) = runner.calls
    assert argv == ["nmap", "-n", "-Pn", "-sT", "--noninteractive",
                    "--script-args", f'http.useragent="{UA}"', "--max-rate", "7", "-p",
                    NMAP_DEFAULT_PORTS if ports is None else ports, "-oX", "-",
                    "10.0.0.10", "10.0.0.9"]
    assert argv[1:5] == list(NMAP_PINS)
    assert not set(argv) & set(_NMAP_FORBIDDEN)
    # S9: --script-args (the UA) is the ONLY --script* element; no NSE script is selected
    assert [a for a in argv if a.startswith("--script")] == ["--script-args"]
    assert runner.stdins == [None]


def test_nmap_argv_identical_across_calls(tmp_path: Path) -> None:
    runner = IsoSpy({"nmap": _nmaprun()})
    _nmap(tmp_path, runner, ["10.0.0.1"])
    _nmap(tmp_path, runner, ["10.0.0.1"])
    assert runner.calls[0] == runner.calls[1]


# --- I141: nmap inputs -----------------------------------------------------------------------

REFUSED = ["h.example", "10.0.0.0/24", "::1", "010.0.0.1", " 10.0.0.1", "10.0.0", "10.0.0.1\n"]


def test_nmap_inputs_refused_dropped_deduplicated(tmp_path: Path) -> None:
    runner = IsoSpy({"nmap": _nmaprun()})
    step = _nmap(tmp_path, runner, ["10.0.0.1", *REFUSED, OUT_IP, "10.0.0.1", OUT_IP])
    (argv,) = runner.calls
    assert argv[13:] == ["10.0.0.1"]  # once; the out-of-scope IP never on argv
    assert OUT_IP not in argv and not set(REFUSED) & set(argv)
    assert step.ran is True and step.dropped_out_of_scope == 1  # refusals are not drops
    assert step.note == ("0 open port(s) on 0 in-scope host(s), 1 dropped out of scope, "
                         f"{len(REFUSED)} refused")


def test_nmap_no_refusal_no_refused_suffix(tmp_path: Path) -> None:
    step = _nmap(tmp_path, IsoSpy({"nmap": _nmaprun()}), ["10.0.0.1"])
    assert step.note == "0 open port(s) on 0 in-scope host(s), 0 dropped out of scope"


@pytest.mark.parametrize("ips", [[], [OUT_IP], REFUSED, [*REFUSED, OUT_IP, OUT_IP]])
def test_nmap_nothing_kept_launches_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            ips: list[str]) -> None:
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"nmap": NMAP_XML})
    step = _nmap(tmp_path, runner, ips)
    assert (step.ran, step.note) == (True, "no in-scope IPs to scan")
    assert step.dropped_out_of_scope == (1 if OUT_IP in ips else 0)
    assert runner.calls == [] and created == [] and step.raw_ref == ""


# --- I142: nmap ports ------------------------------------------------------------------------

VALID_PORTS = ["80", "1-65535", "80,443,8000-8100", "65535", "1", "8080-8080", NMAP_PORTS]
INVALID_PORTS = ["", "-", "0", "65536", "10-5", "T:80", "U:53", "http", "80,", ",80", "80 ",
                 " 80", "80-", "-80", "0-80", "80-65536", "1-2-3", "123456", "80\n",
                 "٨٠", "８０", "8٠", "80,٤٤٣"]


@pytest.mark.parametrize("ports", VALID_PORTS)
def test_nmap_valid_ports_pass_verbatim(tmp_path: Path, ports: str) -> None:
    runner = IsoSpy({"nmap": _nmaprun()})
    step = _nmap(tmp_path, runner, ["10.0.0.1"], ports=ports)
    assert step.ran is True
    (argv,) = runner.calls
    assert argv[argv.index("-p") + 1] == ports


@pytest.mark.parametrize("ports", INVALID_PORTS)
def test_nmap_invalid_ports_launch_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           ports: str) -> None:
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"nmap": NMAP_XML})
    step = _nmap(tmp_path, runner, ["10.0.0.1"], ports=ports)
    assert (step.ran, step.note) == (False, f"skipped: invalid nmap ports: {ports!r}")
    assert runner.calls == [] and created == []


# --- I143: nmap parse ------------------------------------------------------------------------


def test_nmap_parse_exact(tmp_path: Path) -> None:
    guard = _ip_guard()
    runner = ExcludeOnRun({"nmap": NMAP_XML}, guard, ["10.0.0.2"])
    step = _nmap(tmp_path, runner, ["10.0.0.10", "10.0.0.9", "10.0.0.2", OUT_IP, "h.example"],
                 guard=guard, ports=NMAP_PORTS)
    assert runner.calls[0][13:] == ["10.0.0.10", "10.0.0.9", "10.0.0.2"]
    assert step.services == NMAP_SERVICES
    for svc in step.services:
        assert set(svc) == {"host", "port", "proto", "service", "http"}
        assert [type(svc[k]) for k in ("host", "port", "proto", "service", "http")] == [
            str, int, str, str, bool]
    assert step.hosts == ["10.0.0.9", "10.0.0.10"]
    assert step.urls == [] and step.endpoints == []
    # 1 at input (OUT_IP) + 10.0.0.2 refused on the way out + 10.0.0.3 never launched
    assert step.dropped_out_of_scope == 3
    assert step.note == ("7 open port(s) on 2 in-scope host(s), 3 dropped out of scope, "
                         "1 refused")
    assert Path(step.raw_ref).read_text(encoding="utf-8") == NMAP_XML
    assert step.raw_ref.endswith(".xml") and Path(step.raw_ref).parent.name == "nmap"


def test_nmap_dedupes_by_host_port_and_counts_each_dropped_host_element(tmp_path: Path) -> None:
    xml = _nmaprun(
        _host("10.0.0.10", _port(80, "open", "http")),
        _host("10.0.0.3", _port(80, "open", "http")),
        _host("10.0.0.10", _port(80, "open", "other") + _port(443, "open", "https")),
        _host("10.0.0.3", _port(443, "open", "https")),
        "<host><status state=\"up\"/></host>\n",          # no address at all: uncounted
    )
    step = _nmap(tmp_path, IsoSpy({"nmap": xml}), ["10.0.0.10"])
    assert step.services == [_svc("10.0.0.10", 80, "http", True),
                             _svc("10.0.0.10", 443, "https", True)]
    assert step.dropped_out_of_scope == 2
    assert step.note == "2 open port(s) on 1 in-scope host(s), 2 dropped out of scope"


def test_nmap_portid_must_be_ascii_1_to_65535(tmp_path: Path) -> None:
    ports = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/></port>'
                    for p in ("0", "65536", "٨٠", "x", "", "8000"))
    step = _nmap(tmp_path, IsoSpy({"nmap": _nmaprun(_host("10.0.0.1", ports))}), ["10.0.0.1"])
    assert step.services == [_svc("10.0.0.1", 8000, "", True)]


@pytest.mark.parametrize("stdout", ["", NMAP_XML[: len(NMAP_XML) // 2], "not xml\n",
                                    "<nmaprun></nmaprun><x/>"])
def test_nmap_unparsable_xml(tmp_path: Path, stdout: str) -> None:
    step = _nmap(tmp_path, IsoSpy({"nmap": stdout}), ["10.0.0.10", OUT_IP, "h.example"])
    assert (step.ran, step.note) == (True, "nmap XML unparsable")
    assert step.services == [] and step.hosts == [] and step.dropped_out_of_scope == 1
    assert Path(step.raw_ref).read_text(encoding="utf-8") == stdout


def test_nmap_http_targets(tmp_path: Path) -> None:
    guard = _ip_guard()
    step = _nmap(tmp_path, ExcludeOnRun({"nmap": NMAP_XML}, guard, ["10.0.0.2"]),
                 ["10.0.0.10", "10.0.0.9", "10.0.0.2"], guard=guard, ports=NMAP_PORTS)
    assert nmap_http_targets(step) == ["10.0.0.9:443", "10.0.0.9:8000", "10.0.0.10:80",
                                       "10.0.0.10:8080", "10.0.0.10:8888"]


def test_nmap_http_targets_is_pure_and_strict() -> None:
    step = ReconStep(tool="nmap", ran=True, services=[
        _svc("10.0.0.10", 8080, "x", True), _svc("10.0.0.9", 80, "y", True),
        {"host": "10.0.0.1", "port": 81, "proto": "tcp", "service": "", "http": 1},
        _svc("10.0.0.1", 22, "ssh", False),
    ])
    before = dataclasses.replace(step, services=[dict(s) for s in step.services])
    assert nmap_http_targets(step) == ["10.0.0.10:8080", "10.0.0.9:80"]
    assert step == before
    assert nmap_http_targets(ReconStep(tool="nmap", ran=True)) == []


# --- I144: ffuf URL --------------------------------------------------------------------------

_URL_CASES = [
    ("ftp://app.example.com/app/", "not an http(s) URL"),
    ("app.example.com/app/", "not an http(s) URL"),
    ("https://app.example.com/app/a b", "not an http(s) URL"),
    ("https://app.example.com/app/?a=1", "query or fragment"),
    ("https://app.example.com/app/#x", "query or fragment"),
    ("https://app.example.com/app/?", "query or fragment"),
    ("https://u:p@app.example.com/app/", "credentials in URL"),
    ("https://u@app.example.com/app/", "credentials in URL"),
    ("https://@app.example.com/app/", "credentials in URL"),
    ("https://app.example.com/app/FUZZ", "contains FUZZ"),
    ("https://app.example.com/app/xFUZZy/", "contains FUZZ"),
    ("https://evil.test/app/", "out of scope"),
    ("https://app.example.com/other/", "out of scope"),
    ("https://app.example.com/app/admin/", "out of scope"),
    ("https://app.example.com/app/../admin", "dot segment or escape in path"),
    ("https://app.example.com/app/./x", "dot segment or escape in path"),
    ("https://app.example.com/app/..", "dot segment or escape in path"),
    ("https://evil.test/app/../x", "dot segment or escape in path"),  # before out of scope
]


@pytest.mark.parametrize(("url", "reason"), _URL_CASES)
def test_ffuf_url_refused_without_echo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                       url: str, reason: str) -> None:
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"ffuf": FFUF_STDOUT})
    step = _ffuf(tmp_path, runner, ["login"], url=url)
    assert reason in FFUF_URL_REFUSALS
    assert (step.ran, step.note) == (False, f"skipped: ffuf url refused: {reason}")
    assert step.dropped_out_of_scope == (1 if reason == "out of scope" else 0)
    assert url not in step.note and "app.example.com" not in step.note
    assert "evil" not in step.note and "u:p" not in step.note
    assert runner.calls == [] and created == [] and step.raw_ref == ""


@pytest.mark.parametrize("url", [APP, BASE, f"{APP}/", "https://app.example.com/app//"])
def test_ffuf_trailing_slashes_give_one_target(tmp_path: Path, url: str) -> None:
    runner = IsoSpy({"ffuf": _report([])})
    _ffuf(tmp_path, runner, ["login"], url=url)
    (argv,) = runner.calls
    assert argv[argv.index("-u") + 1] == TARGET


# --- I145: ffuf wordlist ---------------------------------------------------------------------

INVALID_WORDS = ["", ".", "..", "./", "../x", "a/../b", "a/./b", "x/..", "/abs", "a%2e", "a?b",
                 "a#b", "a b", "a\\b", "a\r", "a\n", "a\x00", "a//b", "a:b", "é", "x" * 257]


def test_ffuf_wordlist_file_holds_exactly_the_kept_words(tmp_path: Path) -> None:
    runner = IsoSpy({"ffuf": _report([])})
    words = ["login", *INVALID_WORDS, "admin", "admin/users", "administrator", "api/v1/",
             "login", "~user", "a-b_c.d", "...", "x" * 256]
    step = _ffuf(tmp_path, runner, words)
    (snap,) = runner.snaps
    expected = "login\napi/v1/\n~user\na-b_c.d\n...\n" + "x" * 256 + "\n"
    assert snap.files == {FFUF_WORDLIST_HOME_PATH: expected.encode("ascii")}
    assert runner.entries == [{FFUF_WORDLIST_HOME_PATH: 0o600}]
    assert snap.home_mode == 0o700
    assert b"admin" not in snap.files[FFUF_WORDLIST_HOME_PATH]
    assert step.dropped_out_of_scope == 3  # admin, admin/users, administrator (/app/admin*)
    assert step.note == (f"0 in-scope hit(s), 3 dropped out of scope, {len(INVALID_WORDS)} "
                         "invalid word(s)")


@pytest.mark.parametrize("words", [[], INVALID_WORDS, ["admin", "admin/x"],
                                   ["admin", "../x", "admin"]])
def test_ffuf_empty_wordlist_launches_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              words: list[str]) -> None:
    created = _home_spy(monkeypatch)
    runner = IsoSpy({"ffuf": FFUF_STDOUT})
    step = _ffuf(tmp_path, runner, words)
    invalid = len({w for w in words if not w.startswith("admin")})
    dropped = len({w for w in words if w.startswith("admin")})
    assert (step.ran, step.note) == (
        True, f"empty wordlist ({invalid} invalid, {dropped} dropped out of scope)")
    assert step.dropped_out_of_scope == dropped
    assert runner.calls == [] and created == [] and step.raw_ref == ""


# --- I146: ffuf argv -------------------------------------------------------------------------

# BH70 (PLAN §BH70.6): -ac left this list; it is allowed only next to the two guarded -acc
_FFUF_FORBIDDEN = ("-r", "-x", "-replay-proxy", "-recursion", "-e", "-D", "-request", "-config",
                   "-ach", "-acs", "-mode", "-input-cmd", "-input-shell")


@pytest.mark.parametrize(("timeout", "maxtime"), [(120.0, "115"), (3, "1"), (5.9, "1"),
                                                  (6, "1"), (7.5, "2"), (300.0, "295")])
def test_ffuf_argv_is_exact(tmp_path: Path, timeout: float, maxtime: str) -> None:
    runner = IsoSpy({"ffuf": _report([])})
    _ffuf(tmp_path, runner, ["login"], timeout=timeout)
    (argv,) = runner.calls
    assert argv == _ffuf_argv(maxtime)
    assert argv[1:3] == list(FFUF_PINS)
    assert argv[argv.index("-w") + 1] == "wordlist.txt"
    # BH60 (PLAN §BH60.6): the default Accept comes last, right after the identity headers
    assert argv[-6:] == [*HEADERS, "-H", "Accept: */*"]
    assert not set(argv) & set(_FFUF_FORBIDDEN)
    acc = [i for i, a in enumerate(argv) if a == "-acc"]
    assert len(acc) == 2 and [argv[i + 1] for i in acc] == list(FFUF_CALIBRATION_WORDS)
    assert argv.count("-ac") == 1 and argv.index("-ac") == acc[0] - 1  # BH70 (PLAN §BH70.6): once
    assert runner.stdins == [None]


def test_ffuf_default_timeout_and_user_agent(tmp_path: Path) -> None:
    runner = IsoSpy({"ffuf": _report([])})
    _ffuf(tmp_path, runner, ["login"])
    (argv,) = runner.calls
    assert argv == _ffuf_argv("115")
    i = argv.index(f"User-Agent: {UA}")
    assert argv[i - 1] == "-H"


# --- I152: calibration through guarded -acc strings (S6-1.7) ---------------------------------


def test_calibration_words_are_safe_fixed_and_distinct() -> None:
    for word in FFUF_CALIBRATION_WORDS:
        assert FFUF_WORD_RE.fullmatch(word)
        assert not {".", ".."} & set(word.split("/"))
        assert "admin" not in word and ".htaccess" not in word
    assert len({len(w) for w in FFUF_CALIBRATION_WORDS}) == 2
    assert [len(w) for w in FFUF_CALIBRATION_WORDS] == [14, 22]


def test_calibration_strings_are_covered_by_the_real_guard(tmp_path: Path) -> None:
    guard = _app_guard()  # real ScopeGuard: asset /app/, exclusion /app/admin under the base
    runner = IsoSpy({"ffuf": _report([])})
    step = _ffuf(tmp_path, runner, ["login", "admin", "admin-panel", "x"], guard=guard)
    _ffuf(tmp_path, runner, ["login", "admin", "admin-panel", "x"], guard=guard)
    argv = runner.calls[0]
    # BH70 (PLAN §BH70.6): -ac, always with the guarded strings
    assert argv.count("-ac") == 1 and runner.calls[0] == runner.calls[1]
    values = [argv[i + 1] for i, a in enumerate(argv) if a == "-acc"]
    assert values == list(FFUF_CALIBRATION_WORDS)
    assert all(guard.covers_url(f"{BASE}/{v}") for v in values)
    assert runner.snaps[0].files == {FFUF_WORDLIST_HOME_PATH: b"login\nx\n"}
    assert step.dropped_out_of_scope == 2  # admin, admin-panel: never in the file


@pytest.mark.parametrize("exclusion", ["/app/bhcal", "/app/bhcal-a83d", "/app/bhcal-4f1c9e27"])
def test_excluded_calibration_string_launches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exclusion: str
) -> None:
    created = _home_spy(monkeypatch)
    guard = ScopeGuard([detect_scope_asset(APP)], _policy(url_exclusions=[exclusion]))
    runner = IsoSpy({"ffuf": FFUF_STDOUT})
    step = _ffuf(tmp_path, runner, ["login"], guard=guard)
    assert (step.ran, step.note) == (False, "skipped: ffuf calibration refused")
    assert step.dropped_out_of_scope == 0 and step.raw_ref == ""
    assert runner.calls == [] and created == []


# --- I153: base URL without dot segment or escape (S6-1.7) -----------------------------------

_H_GUARD_ASSET = "https://h/"
_DOT_SEGMENTS = ["https://h/app/../admin", "https://h/app/./x", "https://h/app/.."]
# parse_http_url (hence the guard) already rejects these, so reason 0 applies FIRST in the
# closed order of FFUF_URL_REFUSALS; _ffuf_dot_or_escape still flags them (defence in depth).
_ESCAPES = ["https://h/app/%2e%2e/x", "https://h/app/%2E/x", "https://h/app/%2fadmin",
            "https://h/a%5cb", "https://h/app\\..\\admin"]


def _h_guard() -> ScopeGuard:
    return ScopeGuard([detect_scope_asset(_H_GUARD_ASSET)], _policy())


@pytest.mark.parametrize("url", [*_DOT_SEGMENTS, *_ESCAPES])
def test_dot_segment_or_escape_base_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                               url: str) -> None:
    created = _home_spy(monkeypatch)
    guard = _h_guard()
    runner = IsoSpy({"ffuf": FFUF_STDOUT})
    step = _ffuf(tmp_path, runner, ["login"], url=url, guard=guard)
    if url in _DOT_SEGMENTS:
        assert not guard.covers_url(url)  # S6-3.2(6): the guard rejects it too
        reason = "dot segment or escape in path"
    else:
        reason = "not an http(s) URL"
    assert (step.ran, step.note) == (False, f"skipped: ffuf url refused: {reason}")
    assert url not in step.note and "h/" not in step.note and "admin" not in step.note
    assert step.dropped_out_of_scope == 0 and step.raw_ref == ""
    assert runner.calls == [] and created == []


@pytest.mark.parametrize("url", [*_DOT_SEGMENTS, *_ESCAPES, "https://h/app/x%2Fy",
                                 "https://h/app/%5C", "https://h/./", "https://h/app/x/."])
def test_dot_or_escape_predicate_flags(url: str) -> None:
    assert external._ffuf_dot_or_escape(url) is True


@pytest.mark.parametrize("url", ["https://h/app/.well-known", "https://h/app/x..y",
                                 "https://h/app/...", "https://h/app/.x/", "https://h/a%41"])
def test_dot_or_escape_predicate_accepts(url: str) -> None:
    assert external._ffuf_dot_or_escape(url) is False


@pytest.mark.parametrize("url", ["https://h/app/.well-known", "https://h/app/x..y"])
def test_dot_like_but_safe_base_is_accepted(tmp_path: Path, url: str) -> None:
    runner = IsoSpy({"ffuf": _report([])})
    step = _ffuf(tmp_path, runner, ["login"], url=url, guard=_h_guard())
    assert step.ran is True
    (argv,) = runner.calls
    assert argv[argv.index("-u") + 1] == f"{url}/FUZZ"


# --- I147: ffuf parse ------------------------------------------------------------------------


def test_ffuf_parse_exact(tmp_path: Path) -> None:
    step = _ffuf(tmp_path, IsoSpy({"ffuf": FFUF_STDOUT}), FFUF_WORDS)
    assert step.ran is True
    assert step.endpoints == FFUF_ENDPOINTS
    assert step.urls == [str(e["url"]) for e in FFUF_ENDPOINTS]
    assert step.hosts == ["app.example.com"]
    assert step.services == []
    # words: 1 dropped (admin) + results: admin + evil.test
    assert step.dropped_out_of_scope == 3
    assert step.note == "3 in-scope hit(s), 3 dropped out of scope, 1 invalid word(s)"
    assert Path(step.raw_ref).read_text(encoding="utf-8") == FFUF_STDOUT
    assert step.raw_ref.endswith(".txt") and Path(step.raw_ref).parent.name == "ffuf"


def test_ffuf_raw_order_does_not_matter(tmp_path: Path) -> None:
    shuffled = [FFUF_RESULTS[i] for i in (4, 3, 0, 6, 2, 1, 8, 7, 5)]
    step = _ffuf(tmp_path, IsoSpy({"ffuf": "login\n" + _report(shuffled) + "\n\n"}),
                 FFUF_WORDS)
    assert step.endpoints == FFUF_ENDPOINTS
    assert step.note == "3 in-scope hit(s), 3 dropped out of scope, 1 invalid word(s)"


def test_ffuf_numbers_must_be_plain_ints(tmp_path: Path) -> None:
    results: list[object] = [
        _hit("a", "200", "1", 2.5, None), _hit("b", True, False, 3, 4),
        _hit("c", 401), _hit("d", 403), _hit("e", 302), _hit("f", 404), _hit("g", 500),
    ]
    step = _ffuf(tmp_path, IsoSpy({"ffuf": _report(results)}), ["a"])
    got = {e["path"]: (e["status"], e["auth"], e["length"], e["words"], e["lines"])
           for e in step.endpoints}
    assert got == {
        "/app/a": (None, False, None, None, None), "/app/b": (None, False, None, 3, 4),
        "/app/c": (401, True, 1234, 56, 12), "/app/d": (403, True, 1234, 56, 12),
        "/app/e": (302, False, 1234, 56, 12), "/app/f": (404, False, 1234, 56, 12),
        "/app/g": (500, False, 1234, 56, 12),
    }


@pytest.mark.parametrize("stdout", [
    "",
    "login\n",
    _report(FFUF_RESULTS) + "\nlogin\n",          # the report is not the LAST line
    "login\n[]",
    "login\n" + json.dumps({"results": None}),
    "login\n" + json.dumps({"results": {"url": f"{BASE}/login"}}),
    "login\n" + json.dumps({"commandline": "ffuf"}),
    "login\n" + _report(FFUF_RESULTS)[:-1],
    "login\n" + "[" * 100_000,
    "login\n" + "1" * 5000,
])
def test_ffuf_no_report(tmp_path: Path, stdout: str) -> None:
    step = _ffuf(tmp_path, IsoSpy({"ffuf": stdout}), FFUF_WORDS)
    assert step.ran is True and step.endpoints == [] and step.urls == [] and step.hosts == []
    assert step.dropped_out_of_scope == 1
    assert step.note == "no ffuf JSON report, 1 dropped out of scope, 1 invalid word(s)"
    assert Path(step.raw_ref).read_text(encoding="utf-8") == stdout


# --- I148: isolation (both) ------------------------------------------------------------------


def _launch(tool: str, tmp_path: Path, runner: Any, env: Mapping[str, str] | None) -> ReconStep:
    if tool == NMAP:
        return _nmap(tmp_path, runner, ["10.0.0.10"], env=env)
    return _ffuf(tmp_path, runner, ["login"], env=env)


_OUT = {NMAP: NMAP_XML, FFUF: FFUF_STDOUT}


@pytest.mark.parametrize("tool", [NMAP, FFUF])
def test_env_is_exactly_tool_env_and_cwd_the_private_home(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy({tool: _OUT[tool]})
    step = _launch(tool, tmp_path, runner, CANARIES)
    assert step.ran is True
    (snap,) = runner.snaps
    home = snap.env["HOME"]
    assert snap.env == tool_env(CANARIES, home)
    for canary in ("HTTP_PROXY", "https_proxy", "NMAPDIR", "BUGHUNTER_X", "USER"):
        assert canary not in snap.env
    assert snap.env["XDG_CONFIG_HOME"] == os.path.join(home, ".config")
    assert snap.env["TMPDIR"] == home != CANARIES["TMPDIR"]
    assert runner.cwds == [home] and snap.home_mode == 0o700
    assert os.path.basename(home).startswith(f"bughunter-{tool}-")
    assert not os.path.exists(home)  # removed after the run


@pytest.mark.parametrize("tool", [NMAP, FFUF])
def test_os_environ_is_the_default_source(tmp_path: Path, tool: str,
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("HTTP_PROXY", "NMAPDIR", "BUGHUNTER_X", "XDG_CONFIG_HOME", "TMPDIR"):
        monkeypatch.setenv(key, CANARIES[key])
    runner = IsoSpy({tool: _OUT[tool]})
    _launch(tool, tmp_path, runner, None)
    (snap,) = runner.snaps
    assert snap.env == tool_env(dict(os.environ), snap.env["HOME"])
    assert not {"HTTP_PROXY", "NMAPDIR", "BUGHUNTER_X"} & set(snap.env)


@pytest.mark.parametrize("tool", [NMAP, FFUF])
def test_home_removed_when_the_runner_raises(tmp_path: Path, tool: str) -> None:
    runner = IsoSpy({tool: ""}, raises=RuntimeError("boom"))
    with pytest.raises(RuntimeError, match="boom"):
        _launch(tool, tmp_path, runner, CANARIES)
    (snap,) = runner.snaps
    assert not os.path.exists(snap.env["HOME"])


@pytest.mark.parametrize("tool", [NMAP, FFUF])
def test_home_unavailable_is_skipped_without_launch(tmp_path: Path, tool: str,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_tool: str) -> tempfile.TemporaryDirectory[str]:
        raise PermissionError("EACCES")

    monkeypatch.setattr(external, "isolated_home", boom)
    runner = IsoSpy({tool: _OUT[tool]})
    step = _launch(tool, tmp_path, runner, CANARIES)
    assert (step.ran, step.note) == (False, f"skipped: {tool} private home unavailable")
    assert runner.calls == [] and runner.envs == []


def test_nmap_home_is_empty_at_launch(tmp_path: Path) -> None:
    runner = IsoSpy({NMAP: NMAP_XML})
    _launch(NMAP, tmp_path, runner, CANARIES)
    assert runner.entries == [{}]


# --- I149: no LLM, no subprocess -------------------------------------------------------------

BASELINE_IMPORTS = {
    "..base", "__future__", "bughunter.security", "bughunter.security.policy",
    "collections.abc", "contextlib", "dataclasses", "json", "os", "re", "shutil", "stat",
    "subprocess", "sys", "sysconfig", "tempfile", "typing", "urllib.parse", "yaml",
    "yaml.events",
}  # external.py at d7331f3


def _tree() -> ast.Module:
    return ast.parse(_SRC.read_text(encoding="utf-8"))


def test_imports_are_the_baseline_plus_three() -> None:
    found: set[str] = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or ""))
    assert found == BASELINE_IMPORTS | {"ipaddress", "xml.etree.ElementTree",
                                        "bughunter.security.scope",
                                        "..requestlog", "..safety",  # S10-C1.3 scrub helpers
                                        ".params"}  # S10-PD.3 katana parameter names
    scope_from = [n for n in ast.walk(_tree()) if isinstance(n, ast.ImportFrom)
                  and n.module == "bughunter.security.scope"]
    assert [[a.name for a in n.names] for n in scope_from] == [["parse_http_url"]]
    scrub_from = {n.module: [a.name for a in n.names] for n in ast.walk(_tree())
                  if isinstance(n, ast.ImportFrom) and n.level == 2
                  and n.module in ("requestlog", "safety")}
    assert scrub_from == {"requestlog": ["TRUNCATED_SUFFIX", "scrub_request_url"],
                          "safety": ["redact_observation_text"]}
    params_from = [[a.name for a in n.names] for n in ast.walk(_tree())
                   if isinstance(n, ast.ImportFrom) and n.level == 1 and n.module == "params"]
    assert params_from == [["DiscoveredEndpoint", "ParamItem", "has_template_markers",
                            "make_param", "merge_params", "query_params"]]


def test_subprocess_only_inside_subprocess_runner() -> None:
    tree = _tree()
    allowed: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "SubprocessRunner":
            allowed.update(id(n) for n in ast.walk(node))
    uses = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name) and n.value.id == "subprocess"]
    assert uses and all(id(n) in allowed for n in uses)


_WRAPPER_CODE = ("run_nmap", "_parse_nmap", "_nmap_open_ports", "run_ffuf", "_ffuf_report",
                 "_parse_ffuf")


@pytest.mark.parametrize("name", _WRAPPER_CODE)
def test_wrappers_read_only_stdout_and_no_file(name: str) -> None:
    (fn,) = [n for n in _tree().body if isinstance(n, ast.FunctionDef) and n.name == name]
    res_attrs = {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)
                 and isinstance(n.value, ast.Name) and n.value.id == "res"}
    assert res_attrs <= {"stdout"}
    called = {n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
              for n in ast.walk(fn) if isinstance(n, ast.Call)}
    assert not called & {"open", "read_text", "read_bytes", "Path", "subprocess", "run",
                         "Popen", "check_output", "parse"}
    if name.startswith("run_"):
        assert res_attrs == {"stdout"} and "launch_isolated" in called
