"""S6-2 tooling surface (PLAN S6-2.1, I165-I167 + the tooling part of I169).

httpx: exact argv (``-nfs`` R2 + PASSIVE fingerprint flags, never ``-favicon``) and the new
``_parse_httpx`` keys; subfinder: exact argv (``-all -recursive -oJ``) and the JSON / plain
parser; nuclei: ``tags`` validated by ``NUCLEI_TAGS_RE`` and placed right after ``-severity``.
Hermetic: a fake runner captures argv, no tool is ever launched.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from bughunter.security import ScopeGuard, detect_scope_asset
from bughunter.security.policy import ExecutionPolicy
from bughunter.tools.base import RunCtx
from bughunter.tools.recon import external
from bughunter.tools.recon.external import (
    HTTPX_FINGERPRINT_FLAGS,
    HTTPX_PINS,
    HTTPX_SCHEME_FLAGS,
    NUCLEI_TAGS_RE,
    SUBFINDER_PINS,
    CommandResult,
    ReconIdentity,
    _parse_httpx,
    nuclei_argv,
    run_httpx,
    run_nuclei,
    run_subfinder,
)

SRC = Path(__file__).resolve().parents[1] / "src" / "bughunter"
HEADERS = ["-H", "User-Agent: bh/1.0", "-H", "X-Program: p"]
NEW_KEYS = ["scheme", "port", "content_length", "tech", "cdn", "cdn_name", "ips"]
OLD_KEYS = ["method", "url", "path", "host", "auth", "status", "title", "server"]
SIGNAL_KEYS = ["headers", "content_type", "cname"]  # S10-C1.4, appended after NEW_KEYS


class FakeRunner:
    def __init__(self, stdout: str = "", present: bool = True) -> None:
        self.stdout = stdout
        self.present = present
        self.calls: list[list[str]] = []
        self.stdins: list[str | None] = []

    def available(self, tool: str) -> bool:
        return self.present

    def run(self, argv, *, stdin=None, timeout=120.0, env=None, cwd=None):  # type: ignore[no-untyped-def]
        self.calls.append(list(argv))
        self.stdins.append(stdin)
        return CommandResult(present=True, returncode=0, stdout=self.stdout, stderr="")


def _guard() -> ScopeGuard:
    return ScopeGuard(
        [detect_scope_asset("*.example.com")],
        ExecutionPolicy(required_user_agent="bh/1.0", requests_per_second=7,
                        required_headers=[("X-Program", "p")]),
    )


def _ctx(tmp_path: Path) -> RunCtx:
    return RunCtx(target="t", raw_dir=tmp_path / "raw", tool_output_max_tokens=10_000,
                  count_tokens=lambda s: len(s.split()))


def _identity() -> ReconIdentity:
    return ReconIdentity.from_guard(_guard())


# --- I165 httpx ------------------------------------------------------------------------------


def test_httpx_flag_constants_are_frozen() -> None:
    assert HTTPX_PINS == ("-duc",)
    assert HTTPX_SCHEME_FLAGS == ("-nfs",)
    assert HTTPX_FINGERPRINT_FLAGS == ("-cdn", "-title", "-cl", "-td")


def test_httpx_argv_is_exact_with_nfs_and_never_favicon(tmp_path: Path) -> None:
    runner = FakeRunner()
    hosts = ["api.example.com", "https://app.example.com/app/", "web.example.com:8080"]
    run_httpx(runner, _guard(), _ctx(tmp_path), hosts, _identity(), env={})
    (argv,) = runner.calls
    assert argv == ["httpx", "-duc", "-json", "-silent", "-rl", "7", "-nfs",
                    "-cdn", "-title", "-cl", "-td", "-irh", "-ct", "-cname", *HEADERS,  # S10-C1
                    "-H", "Accept: */*"]  # HL1 (PLAN §HL1.6): last, after the identity
    assert "-nfs" in argv
    assert not any(arg.startswith("-favicon") for arg in argv)  # F2 anti-regression
    assert runner.stdins == ["\n".join(hosts)]  # inputs on stdin ONLY
    assert not set(hosts) & set(argv)


def _one(line: str) -> dict[str, object]:
    endpoints, dropped = _parse_httpx(line + "\n", _guard())
    assert dropped == 0
    (ep,) = endpoints
    return ep


def test_httpx_full_record_keeps_old_keys_and_adds_the_new_ones() -> None:
    obj = {
        "url": "https://api.example.com:8443/x", "input": "api.example.com:8443",
        "port": "8443", "status_code": 403, "title": "Hi", "webserver": "nginx",
        "content_length": 123, "tech": ["Nginx", "PHP", "Nginx", 5, None],
        "cdn": True, "cdn_name": "cloudflare", "cdn_type": "cdn",
        "a": ["10.0.0.10", "2001:db8::1", "10.0.0.2", "010.0.0.1", "2001:DB8::2", "bad", 7],
        "host_ip": "10.0.0.2",
    }
    ep = _one(json.dumps(obj))
    assert list(ep) == OLD_KEYS + NEW_KEYS + SIGNAL_KEYS
    assert ep == {
        "method": "GET", "url": "https://api.example.com:8443/x", "path": "/x",
        "host": "api.example.com", "auth": True, "status": 403, "title": "Hi",
        "server": "nginx",
        "scheme": "https", "port": 8443, "content_length": 123, "tech": ["Nginx", "PHP"],
        "cdn": True, "cdn_name": "cloudflare",
        # canonical only (leading zero / upper case / junk ignored), numeric (version, int) order
        "ips": ["10.0.0.2", "10.0.0.10", "2001:db8::1"],
        "headers": {}, "content_type": None, "cname": [],  # S10-C1: no signal in the record
    }


@pytest.mark.parametrize(("raw", "expected"), [
    (8080, 8080), ("8080", 8080), (1, 1), (65535, 65535), ("00443", 443),
    (True, None), (False, None), (0, None), (65536, None), ("70000", None), ("123456", None),
    ("80a", None), (" 80", None), (8080.0, None), (None, None), ([80], None),
])
def test_httpx_port_from_the_json_field(raw: object, expected: int | None) -> None:
    ep = _one(json.dumps({"url": "https://a.example.com/", "port": raw}))
    assert ep["port"] == expected and (expected is None or type(ep["port"]) is int)


@pytest.mark.parametrize(("raw", "url", "expected"), [
    (None, "https://a.example.com:9443/", 9443),   # no JSON port => the URL's port
    (True, "https://a.example.com:9443/", 9443),   # a bool is rejected => the URL's port
    ("x", "http://a.example.com:81/p", 81),
    (None, "https://a.example.com/", None),        # no explicit port anywhere => None
    (443, "https://a.example.com:9443/", 443),     # a valid JSON port wins
])
def test_httpx_port_falls_back_to_the_url(raw: object, url: str, expected: int | None) -> None:
    obj: dict[str, object] = {"url": url}
    if raw is not None:
        obj["port"] = raw
    assert _one(json.dumps(obj))["port"] == expected


@pytest.mark.parametrize(("raw", "expected"), [
    (0, 0), (12, 12), (True, None), (False, None), (-1, None), ("12", None), (1.5, None),
    (None, None),
])
def test_httpx_content_length_is_a_non_negative_int_never_a_bool(
        raw: object, expected: int | None) -> None:
    ep = _one(json.dumps({"url": "https://a.example.com/", "content_length": raw}))
    assert ep["content_length"] == expected
    assert expected is None or type(ep["content_length"]) is int


@pytest.mark.parametrize(("cdn", "name", "exp_cdn", "exp_name"), [
    (True, "akamai", True, "akamai"), ("true", "x", False, "x"), (1, "", False, None),
    (None, 5, False, None), (False, None, False, None),
])
def test_httpx_cdn_fields(cdn: object, name: object, exp_cdn: bool,
                          exp_name: str | None) -> None:
    ep = _one(json.dumps({"url": "https://a.example.com/", "cdn": cdn, "cdn_name": name}))
    assert (ep["cdn"], ep["cdn_name"]) == (exp_cdn, exp_name)


def test_httpx_tech_and_ips_tolerate_wrong_types() -> None:
    ep = _one(json.dumps({"url": "http://a.example.com/", "tech": "PHP", "a": "10.0.0.1",
                          "host_ip": ["10.0.0.1"]}))
    assert (ep["scheme"], ep["tech"], ep["ips"]) == ("http", [], [])
    ep = _one(json.dumps({"url": "https://a.example.com/", "host_ip": "192.0.2.1"}))
    assert ep["ips"] == ["192.0.2.1"]


def test_httpx_plain_line_takes_scheme_and_port_from_the_url() -> None:
    ep = _one("http://www.example.com:8080/a")
    assert list(ep) == OLD_KEYS + NEW_KEYS + SIGNAL_KEYS
    assert ep == {
        "method": "GET", "url": "http://www.example.com:8080/a", "path": "/a",
        "host": "www.example.com", "auth": False, "status": None, "title": "", "server": "",
        "scheme": "http", "port": 8080, "content_length": None, "tech": [], "cdn": False,
        "cdn_name": None, "ips": [], "headers": {}, "content_type": None, "cname": [],
    }


def test_httpx_plain_line_defaults_are_never_shared() -> None:
    endpoints, _ = _parse_httpx("https://a.example.com/\nhttps://b.example.com/\n", _guard())
    first, second = endpoints
    assert first["tech"] == [] and first["tech"] is not second["tech"]
    assert first["ips"] is not second["ips"]


def test_httpx_out_of_scope_records_are_still_dropped_and_counted() -> None:
    out = "\n".join([
        json.dumps({"url": "https://evil.test/", "tech": ["PHP"], "a": ["10.0.0.1"]}),
        "https://other.test/",
        json.dumps({"url": "https://ok.example.com/", "tech": ["PHP"]}),
    ])
    endpoints, dropped = _parse_httpx(out, _guard())
    assert [e["url"] for e in endpoints] == ["https://ok.example.com/"] and dropped == 2


# --- I166 subfinder --------------------------------------------------------------------------


def _subfinder(tmp_path: Path, stdout: str) -> tuple[FakeRunner, external.ReconStep]:
    runner = FakeRunner(stdout)
    step = run_subfinder(runner, _guard(), _ctx(tmp_path), "example.com",
                         providers=str(tmp_path / "absent-providers.yaml"), env={})
    return runner, step


def test_subfinder_argv_is_exact_pin_first(tmp_path: Path) -> None:
    assert SUBFINDER_PINS == ("-duc",)
    runner, _ = _subfinder(tmp_path, "")
    (argv,) = runner.calls
    assert argv == ["subfinder", "-duc", "-all", "-recursive", "-oJ", "-silent", "-d",
                    "example.com"]
    assert argv[1:1 + len(SUBFINDER_PINS)] == list(SUBFINDER_PINS)
    assert argv.count("-d") == 1 and argv[-1] == "example.com"


def test_subfinder_parses_json_lines_and_keeps_plain_lines(tmp_path: Path) -> None:
    lines = [
        json.dumps({"host": "A.example.com", "input": "example.com", "source": "crtsh"}),
        "b.example.com",                                        # plain line: compat
        json.dumps({"host": "b.example.com", "source": "x"}),  # duplicate of a plain line
        json.dumps({"host": "evil.test", "input": "example.com"}),  # out of scope: counted
        "{not json",                                            # invalid JSON: ignored
        json.dumps({"host": ""}),                               # empty host: ignored
        json.dumps({"host": 5}),                                # not a string: ignored
        json.dumps({"input": "c.example.com", "source": "y"}),  # no host: ignored
        "{}",                                                   # no host: ignored
        "   ",
    ]
    _, step = _subfinder(tmp_path, "\n".join(lines) + "\n")
    assert step.ran is True
    assert step.hosts == ["a.example.com", "b.example.com"]
    assert step.dropped_out_of_scope == 1  # ignored {-lines are NOT counted
    assert step.note == "2 in-scope subdomain(s), 1 dropped out of scope"
    assert step.raw_ref.endswith(".txt")


# --- I167 nuclei -----------------------------------------------------------------------------


def _tdir(tmp_path: Path) -> str:
    tdir = tmp_path / "templates"
    tdir.mkdir()
    (tdir / ".nuclei-ignore").write_text("tags: []\n")
    return str(tdir)


def _expected_untagged(tdir: str) -> list[str]:
    """The 94a30fa argv (S6-1), byte for byte."""
    return ["nuclei", "-duc", "-ni", "-ept", "whois", "-ud", tdir, "-jsonl", "-silent",
            "-severity", "info,low", "-rate-limit", "7", *HEADERS]


def _sweep(tmp_path: Path, runner: FakeRunner, tags: str | None = None,
           default: bool = False) -> external.ReconStep:
    tdir = _tdir(tmp_path)
    if default:  # the S6-1 call shape, without the keyword at all
        return run_nuclei(runner, _guard(), _ctx(tmp_path), ["https://api.example.com/"],
                          _identity(), templates_dir=tdir, env={})
    return run_nuclei(runner, _guard(), _ctx(tmp_path), ["https://api.example.com/"],
                      _identity(), templates_dir=tdir, env={}, tags=tags)


@pytest.mark.parametrize("default", [True, False])
def test_nuclei_without_tags_is_the_s6_1_argv(tmp_path: Path, default: bool) -> None:
    runner = FakeRunner()
    _sweep(tmp_path, runner, default=default)
    (argv,) = runner.calls
    tdir = str(tmp_path / "templates")
    assert argv == _expected_untagged(tdir)
    assert nuclei_argv(tdir, _identity(), "info,low") == argv


def test_nuclei_tags_go_right_after_the_severity_pair(tmp_path: Path) -> None:
    runner = FakeRunner()
    tags = "tech,panel,login,exposure,swagger,misconfig"  # the pipeline's discovery tags
    _sweep(tmp_path, runner, tags=tags)
    (argv,) = runner.calls
    tdir = str(tmp_path / "templates")
    assert argv[:7] == ["nuclei", "-duc", "-ni", "-ept", "whois", "-ud", tdir]  # pins first
    i = argv.index("-severity")
    assert argv[i:i + 4] == ["-severity", "info,low", "-tags", tags]
    assert argv == [*_expected_untagged(tdir)[:11], "-tags", tags,
                    *_expected_untagged(tdir)[11:]]
    assert nuclei_argv(tdir, _identity(), "info,low", tags) == argv


@pytest.mark.parametrize("tags", [
    "", "Tech", "tech,", ",tech", "tech,,panel", "-tech", "tech panel", "tech;id",
    "tech,-x", "tech\n", "a_b", "../x", "tech,panel,", "é",
])
def test_invalid_nuclei_tags_skip_without_launch(tmp_path: Path, tags: str) -> None:
    runner = FakeRunner()
    step = _sweep(tmp_path, runner, tags=tags)
    assert (step.ran, step.note) == (False, "skipped: invalid nuclei tags")
    assert runner.calls == []


@pytest.mark.parametrize("tags", ["tech", "a", "0", "cve-2021,rce-x,9a", "a-,b--c"])
def test_valid_nuclei_tags_fullmatch(tags: str) -> None:
    assert NUCLEI_TAGS_RE.fullmatch(tags) is not None


def test_nuclei_not_installed_wins_over_invalid_tags(tmp_path: Path) -> None:
    runner = FakeRunner(present=False)
    step = _sweep(tmp_path, runner, tags="BAD TAGS")
    assert step.note == "skipped: nuclei not installed" and runner.calls == []


# --- I169 (tooling part): no model, no orchestrator, no new dependency ---------------------


_FORBIDDEN_PREFIXES = ("bughunter.llm", "bughunter.agents", "bughunter.orchestrator",
                       "bughunter.campaign", "bughunter.mcp", "anthropic", "openai")


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            names.add(base)
    return names


def test_fingerprint_module_imports_stdlib_only() -> None:
    assert _imports(SRC / "tools" / "recon" / "fingerprint.py") == {
        "__future__", "base64", "typing"}


def test_wordlists_module_imports_assets_and_external_only() -> None:
    assert _imports(SRC / "tools" / "recon" / "wordlists.py") == {
        "__future__", "collections.abc", "typing", "bughunter", ".external"}
    source = (SRC / "tools" / "recon" / "wordlists.py").read_text(encoding="utf-8")
    assert "from bughunter import assets" in source


@pytest.mark.parametrize("module", ["fingerprint.py", "wordlists.py", "external.py"])
def test_no_model_or_orchestrator_import(module: str) -> None:
    for name in _imports(SRC / "tools" / "recon" / module):
        assert not name.startswith(_FORBIDDEN_PREFIXES), (module, name)
