"""The VPS recon-toolchain installer (``scripts/install-recon-tools.sh``) and its anti-drift pins.

The script, the Dockerfile and the docs are read from the repository. The script itself is
NEVER executed (it would install things): ``bash -n`` only parses it, and two of its helper
functions are extracted and run alone by ``bash`` in a temp dir (``git`` only inits local
throwaway repositories). Nothing is installed and nothing touches the network; those tests are
skipped when ``bash`` / ``git`` is absent.

* The six ``<package>@<version>`` pins of the script's ``RECON_TOOLS`` are EXACTLY the six
  ``go install`` pins of the Dockerfile (and of README.md's install lines); a pin that moves in
  one file alone fails here. The runbook's ``go install`` example must use a pinned version.
  The binary a package builds is named like ``go install`` names it (``_binary_name`` here,
  ``bin_name`` in the script): ``github.com/ffuf/ffuf/v2`` builds ``ffuf``, not ``v2``.
* nmap is NOT a Go tool: the distribution package (``APT_PACKAGES=(nmap)``, not pinned — the
  acted exception, PLAN hyp. 371), installed by apt in the script and the Dockerfile runtime
  stage, never by ``go install``.
* Pinned Go: version + both SHA256 (64 hex), verified with ``sha256sum -c`` before extraction;
  ``GOTOOLCHAIN=local`` (no toolchain download); the minimum accepted Go is 1.26 — the pinned
  tools declare ``go 1.26`` in their go.mod.
* Pinned nuclei templates: tag + 40-hex commit, checked with ``git rev-parse HEAD``; never
  ``-update-templates`` / ``-ut``.
* Order and abort paths: download → ``sha256sum -c … || die`` → remove the old Go → extract;
  the cloned HEAD is compared with ``TEMPLATES_COMMIT`` and dies before the swap; an existing
  templates dir is replaced only if empty or a ``TEMPLATES_REPO`` checkout.
* Hygiene: strict mode, root check, arch mapping, ``curl --disable`` and https only (never
  ``-k``), ``mktemp -d`` + ``trap``, no ``@latest``, no ``curl … | sh``, ``GOTOOLCHAIN`` set once
  to ``local``, no Go checksum/proxy knob assigned and no ``go env -w`` — the refusal checks
  only read them and require the default ``sum.golang.org``.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = _REPO / "scripts" / "install-recon-tools.sh"
DOCKERFILE_PATH = _REPO / "Dockerfile"
README_PATH = _REPO / "README.md"
RUNBOOK_PATH = _REPO / "packaging" / "systemd" / "README.md"
SHAKEDOWN_PATH = _REPO / "SHAKEDOWN.md"

TOOLS = ("subfinder", "httpx", "katana", "gau", "nuclei", "ffuf")  # the Go tools ONLY (not nmap)

# `go install <package>@<version>` — the package path is a domain-led Go import path.
_GO_INSTALL = re.compile(r"\bgo install\s+([a-z0-9.-]+\.[a-z]+/[^\s@]+)@(\S+)")
# Any `<package>@vX.Y.Z` reference (the script spells its pins this way, quoted, in an array).
_PKG_AT_VERSION = re.compile(r"([a-z0-9.-]+\.[a-z]+/[^\s@\"']+)@(v\d+\.\d+\.\d+)\b")
_SEMVER_TAG = re.compile(r"v\d+\.\d+\.\d+")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX40 = re.compile(r"[0-9a-f]{40}")


def _script() -> str:
    return SCRIPT_PATH.read_text(encoding="utf-8")


def _code_lines(text: str) -> list[str]:
    """The non-comment lines of a shell script (a ``#`` line, shebang included, is dropped)."""
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def _assignment(text: str, name: str) -> str:
    """The value of the single top-level ``NAME="value"`` line of the script."""
    found = [m.group(1) for m in re.finditer(rf'(?m)^{re.escape(name)}="([^"\n]*)"$', text)]
    assert len(found) == 1, f"{name} must be assigned exactly once at top level"
    return found[0]


def _binary_name(package: str) -> str:
    """The binary ``go install <package>`` builds: the last path element, or the one before it
    when the last fullmatches ``v[0-9]+`` (a major-version suffix)."""
    parts = package.split("/")
    return parts[-2] if re.fullmatch(r"v[0-9]+", parts[-1]) else parts[-1]


def _pin_map(pairs: list[tuple[str, str]], where: str) -> dict[str, str]:
    pins: dict[str, str] = {}
    for package, version in pairs:
        assert pins.get(package, version) == version, f"{where}: two versions of {package}"
        pins[package] = version
    return pins


def dockerfile_pins(text: str) -> dict[str, str]:
    return _pin_map(_GO_INSTALL.findall(text), "Dockerfile")


def readme_pins(text: str) -> dict[str, str]:
    return _pin_map(_GO_INSTALL.findall(text), "README.md")


def script_pins(text: str) -> dict[str, str]:
    """Every ``<package>@vX.Y.Z`` of the script (comments included: a stale example would be
    drift too), which must all sit in the ``RECON_TOOLS=( … )`` array."""
    block = re.search(r"(?ms)^RECON_TOOLS=\(\n(.*?)^\)$", text)
    assert block is not None, "the script must declare its pins in a RECON_TOOLS=( ... ) array"
    in_block = _PKG_AT_VERSION.findall(block.group(1))
    everywhere = _PKG_AT_VERSION.findall(text)
    assert sorted(in_block) == sorted(everywhere), "a package@version pin outside RECON_TOOLS"
    for line in block.group(1).splitlines():
        assert re.fullmatch(r'\s*"[^"\s]+@v\d+\.\d+\.\d+"\s*', line), f"odd pin line: {line!r}"
    return _pin_map(in_block, "install-recon-tools.sh")


# --- anti-drift ----------------------------------------------------------------------------


def test_dockerfile_carries_the_pinned_go_tools() -> None:
    pins = dockerfile_pins(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    assert sorted(_binary_name(package) for package in pins) == sorted(TOOLS)
    for package, version in pins.items():
        assert _SEMVER_TAG.fullmatch(version), f"{package} is not pinned to a vX.Y.Z tag"


def test_script_pins_match_the_dockerfile() -> None:
    dockerfile = dockerfile_pins(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    script = script_pins(_script())
    assert script == dockerfile, "install-recon-tools.sh and Dockerfile pins drifted apart"


def test_readme_install_lines_match_the_dockerfile() -> None:
    """README.md documents its install lines as kept in sync with the Dockerfile."""
    dockerfile = dockerfile_pins(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    readme = readme_pins(README_PATH.read_text(encoding="utf-8"))
    assert readme == dockerfile, "README.md and Dockerfile pins drifted apart"


def test_runbook_points_to_the_installer_and_any_go_install_is_pinned() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "sudo bash /opt/bughunter/scripts/install-recon-tools.sh" in text
    dockerfile = dockerfile_pins(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    for package, version in _GO_INSTALL.findall(text):
        assert dockerfile.get(package) == version, f"runbook pins {package}@{version}"


# --- shell helpers for the static checks --------------------------------------------------


def _code() -> str:
    return "\n".join(_code_lines(_script()))


def _logical_lines(code: str) -> list[str]:
    """``code`` with ``\\``-continued lines joined (one entry per shell command line)."""
    out: list[str] = []
    pending = ""
    for line in code.splitlines():
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        out.append(pending + line)
        pending = ""
    if pending:
        out.append(pending)
    return out


def _one(lines: list[str], needle: str) -> str:
    found = [line for line in lines if needle in line]
    assert len(found) == 1, f"expected exactly one command line with {needle!r}, got {found}"
    return found[0]


def _line_no(lines: list[str], needle: str) -> int:
    """Index of the first logical line containing ``needle``."""
    return next(i for i, line in enumerate(lines) if needle in line)


# --- pinned Go ------------------------------------------------------------------------------


def test_go_is_pinned_by_version_and_sha256() -> None:
    text = _script()
    assert _assignment(text, "GO_VERSION") == "1.27.4"
    assert _assignment(text, "GO_SHA256_AMD64") == (
        "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840")
    assert _assignment(text, "GO_SHA256_ARM64") == (
        "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92")
    for name in ("GO_SHA256_AMD64", "GO_SHA256_ARM64"):
        assert _HEX64.fullmatch(_assignment(text, name)), f"{name} is not 64 lowercase hex"
    assert "https://go.dev/dl/" in _code()


def test_go_tarball_is_verified_before_anything_is_removed_or_extracted() -> None:
    code = _code()
    lines = _logical_lines(code)
    check = _one(lines, "sha256sum -c")
    # a failed check aborts: the command line ends in `|| die "…"` (not `|| true`, not bare)
    assert re.search(r'\|\|\s*die\s+"[^"]*"\s*$', check), check
    assert '"${GO_SHA256}  ${tarball}"' in check
    assert code.count('rm -rf "$GO_ROOT"') == 1
    _one(lines, "https://go.dev/dl/$tarball")
    order = [_line_no(lines, needle) for needle in (
        "https://go.dev/dl/$tarball", "sha256sum -c", 'rm -rf "$GO_ROOT"',
        'tar -C "$(dirname "$GO_ROOT")"')]
    assert order == sorted(order) and len(set(order)) == 4, (
        "download -> sha256sum -c -> rm old Go -> extract")


def test_go_minimum_is_what_the_pinned_tools_need() -> None:
    assert _assignment(_script(), "GO_MIN") == "1.26"


def test_gotoolchain_is_set_once_to_local() -> None:
    code = _code()
    assert re.findall(r"\bGOTOOLCHAIN\b\S*", code) == ["GOTOOLCHAIN=local"]
    assert re.search(r"(?m)^export GOTOOLCHAIN=local$", code)


_GO_KNOB_ASSIGNMENT = re.compile(r"\bGO(?:SUMDB|NOSUMDB|PROXY|NOPROXY|INSECURE|PRIVATE|FLAGS)\+?=")


def test_no_go_checksum_or_proxy_knob_is_ever_set() -> None:
    """No ``GOSUMDB=`` / ``GONOSUMDB=`` / … anywhere in the code (export, ``env X=…``, a
    prefix assignment), and no ``go env -w`` / ``-u``. The refusal checks only READ them
    (``"$GO" env NAME``), so they never contain such an assignment."""
    code = _code()
    assert not _GO_KNOB_ASSIGNMENT.search(code), _GO_KNOB_ASSIGNMENT.search(code)
    assert not re.search(r"\benv\s+-[wu]\b", code), "go env -w/-u changes the caller's config"


def test_checksum_database_must_be_the_default_one() -> None:
    code = _code()
    lines = _logical_lines(code)
    sumdb = _one(lines, '"$GO" env GOSUMDB)"')
    assert re.search(r'\[ "\$\("\$GO" env GOSUMDB\)" = "sum\.golang\.org" \]\s*\|\|\s*die ',
                     sumdb), sumdb
    loop = re.search(r'for var in ((?:GO\w+ ?)+); do\n\s*\[ -z "\$\("\$GO" env "\$var"\)" \] '
                     r'\|\| die ', code)
    assert loop is not None
    assert set(loop.group(1).split()) >= {"GONOSUMDB", "GOINSECURE", "GOPRIVATE"}
    first_install = _line_no(lines, '"$GO" install')
    assert _line_no(lines, '"$GO" env GOSUMDB)"') < first_install
    assert loop.start() < code.index('"$GO" install')


# --- pinned nuclei templates ------------------------------------------------------------------


def test_nuclei_templates_are_pinned_by_tag_and_commit() -> None:
    text = _script()
    assert _assignment(text, "TEMPLATES_REPO") == (
        "https://github.com/projectdiscovery/nuclei-templates.git")
    assert _assignment(text, "TEMPLATES_TAG") == "v10.5.3"
    commit = _assignment(text, "TEMPLATES_COMMIT")
    assert _HEX40.fullmatch(commit)
    assert commit == "06e2a782a9a17331248f1d5b970e155b825213df"
    code = _code()
    assert "rev-parse HEAD" in code
    assert "--depth 1" in code and '--branch "$TEMPLATES_TAG"' in code


def test_a_commit_mismatch_aborts_before_the_swap() -> None:
    code = _code()
    clone = code.index('"$TEMPLATES_REPO" "$STAGING"')
    head = code.index('got="$(templates_head "$STAGING")"')
    check = re.search(r'if \[ "\$got" != "\$TEMPLATES_COMMIT" \]; then\n\s*die ', code)
    assert check is not None, "the cloned HEAD must be compared to TEMPLATES_COMMIT, then die"
    swap = code.index('mv "$STAGING" "$TEMPLATES_DIR"')
    assert clone < head < check.start() < swap


def test_an_unrelated_templates_dir_is_never_replaced() -> None:
    code = _code()
    guard = re.search(r'for path in "\$TEMPLATES_DIR" "\$\{TEMPLATES_DIR\}\.prev"; do\n'
                      r'\s*replaceable_dir "\$path" \\\n\s*\|\| die ', _script())
    assert guard is not None
    assert guard.start() < _script().index('rm -rf "${TEMPLATES_DIR}.prev"')
    assert 'config --get remote.origin.url' in code
    assert '[ "$origin" = "$TEMPLATES_REPO" ]' in code
    # every trailing slash stripped, the root and non-normalised paths refused
    assert 'while [ "${TEMPLATES_DIR%/}" != "$TEMPLATES_DIR" ]; do' in code
    assert '[ -n "$TEMPLATES_DIR" ] || die' in code
    assert re.search(r"\*//\* \| \*/\./\* \| \*/\.\./\* \| \*/\. \| \*/\.\.\) die", code)


def test_templates_are_never_auto_updated() -> None:
    text = _script()
    assert "-update-templates" not in text
    assert not re.search(r"(?<![\w-])-ut\b", text)


# --- hygiene --------------------------------------------------------------------------------


def test_script_shape() -> None:
    text = _script()
    lines = text.splitlines()
    assert lines[0] == "#!/usr/bin/env bash"
    code = _code()
    assert re.search(r"(?m)^set -euo pipefail$", code)
    assert '"${EUID}" -eq 0' in code
    assert re.search(r'x86_64\)\s+GO_ARCH="amd64"', code)
    assert re.search(r'aarch64 \| arm64\)\s+GO_ARCH="arm64"', code)
    assert 'WORK="$(mktemp -d)"' in code and "trap cleanup EXIT" in code
    assert "install -o root -g root -m 0755" in code


def test_build_info_is_never_piped_straight_from_go() -> None:
    """``go version -m … | awk '…; exit'`` can SIGPIPE ``go`` and kill the script under
    pipefail: the output is captured first."""
    assert not re.search(r"version -m[^\n]*?(?<!\|)\|(?!\|)", _code())


def test_no_unpinned_fetch() -> None:
    text = _script()
    assert "@latest" not in text
    code = _code()
    assert not re.search(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", code), "curl|sh style pipe"
    assert "wget" not in code
    for url in re.findall(r"\b[a-z][a-z0-9+.-]*://[^\s\"']+", code):
        assert url.startswith("https://"), f"non-https URL {url}"


def test_curl_is_hardened_and_never_insecure() -> None:
    curls = [line.strip() for line in _logical_lines(_code()) if re.match(r"\s*curl\b", line)]
    assert curls, "the Go tarball is fetched with curl"
    for line in curls:
        tokens = shlex.split(line)
        assert tokens[1] == "--disable", "--disable must come first (ignore any curlrc)"
        assert "--proto '=https' --tlsv1.2 -fsSL" in line, line
        assert "--proto-redir '=https'" in line, line
        for token in tokens[1:]:
            assert token not in {"--insecure", "--proxy-insecure", "--config"}, token
            if re.fullmatch(r"-[A-Za-z]+", token):
                assert not set(token[1:]) & {"k", "K"}, f"curl {token}: -k / -K"


def test_git_tls_verification_is_not_disabled() -> None:
    code = _code()
    assert "sslVerify" not in code and "GIT_SSL_NO_VERIFY" not in code


def test_no_secret_in_script() -> None:
    code = _code()
    for needle in ("API_KEY", "TOKEN", "PASSWORD", "Bearer", "Authorization"):
        assert needle not in code, needle


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_script_parses_with_bash_n() -> None:
    bash = shutil.which("bash")
    assert bash is not None
    proc = subprocess.run([bash, "-n", str(SCRIPT_PATH)], capture_output=True, text=True,
                          timeout=30, check=False)
    assert proc.returncode == 0, proc.stderr


# --- helper functions, run in isolation -----------------------------------------------------
# Only the named function definitions are extracted and run by ``bash`` (never the script:
# it would install things). No network; ``git`` only inits local throwaway repositories.


def _function(name: str) -> str:
    found = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{.*?^\}}$", _script())
    assert found is not None, f"function {name} not found"
    return found.group(0)


def _run_bash(body: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash is not None
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1",
           "LC_ALL": "C"}
    return subprocess.run([bash, "-c", body], cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=30, check=False)


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
@pytest.mark.parametrize(("version", "expected"), [
    ("go1.27.4", "1 27"), ("go1.26", "1 26"), ("go1.30.0", "1 30"),
    ("go1.27rc1", None), ("go1.27beta2", None), ("go1.27.4rc1", None),
    ("devel go1.28-abcdef", None), ("go1.27.4 X:boringcrypto", None), ("1.27.4", None),
])
def test_go_versions_are_parsed_as_releases_only(
        version: str, expected: str | None, tmp_path: Path) -> None:
    body = f"set -euo pipefail\n{_function('go_major_minor')}\ngo_major_minor \"$1\"\n"
    proc = _run_bash(body.replace('"$1"', shlex.quote(version)), tmp_path)
    if expected is None:
        assert proc.returncode != 0, f"{version!r} accepted as {proc.stdout!r}"
    else:
        assert proc.returncode == 0 and proc.stdout.strip() == expected, proc


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("git") is None,
                    reason="bash or git not available")
def test_replaceable_dir(tmp_path: Path) -> None:
    repo = _assignment(_script(), "TEMPLATES_REPO")
    body = "\n".join([
        "set -euo pipefail",
        f"TEMPLATES_REPO={shlex.quote(repo)}",
        _function("replaceable_dir"),
        "mkdir empty full other tpl",
        "touch full/x other/x tpl/x file",
        "git -C other init -q && git -C other remote add origin https://example.invalid/t.git",
        'git -C tpl init -q && git -C tpl remote add origin "$TEMPLATES_REPO"',
        "ln -s empty link",
        "for p in absent empty tpl full other link file; do",
        '  if replaceable_dir "$PWD/$p"; then echo "$p yes"; else echo "$p no"; fi',
        "done",
    ])
    proc = _run_bash(body, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split("\n")[:-1] == [
        "absent yes", "empty yes", "tpl yes", "full no", "other no", "link no", "file no"]


# --- docs ---------------------------------------------------------------------------------


def test_shakedown_documents_the_installer() -> None:
    text = SHAKEDOWN_PATH.read_text(encoding="utf-8")
    assert "Recon toolchain install (VPS)" in text
    assert "sudo bash scripts/install-recon-tools.sh" in text
    assert "/opt/nuclei-templates" in text
    assert "Slice 2 acceptance (S4-5..S4-8)" in text
    assert "Operation not permitted" in text


# --- the parsers catch drift (self-check on synthetic inputs) -------------------------------


def _bump_patch(version: str) -> str:
    major, minor, patch = version.removeprefix("v").split(".")
    return f"v{major}.{minor}.{int(patch) + 1}"


@pytest.mark.parametrize("tool", TOOLS)
def test_parsers_detect_a_moved_pin(tool: str) -> None:
    """Moving one pin in ONE file (whatever the current tags) breaks the equality."""
    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    script = _script()
    (package,) = [p for p in dockerfile_pins(dockerfile) if _binary_name(p) == tool]
    old = f"{package}@{dockerfile_pins(dockerfile)[package]}"
    new = f"{package}@{_bump_patch(dockerfile_pins(dockerfile)[package])}"
    moved_script = script.replace(old, new)
    moved_dockerfile = dockerfile.replace(old, new)
    assert moved_script.count(new) == 1 and moved_dockerfile.count(new) == 1
    assert script_pins(moved_script) != dockerfile_pins(dockerfile)
    assert script_pins(script) != dockerfile_pins(moved_dockerfile)
    assert script_pins(moved_script) == dockerfile_pins(moved_dockerfile)


def test_script_pins_reject_a_pin_outside_the_array() -> None:
    script = _script() + "\n# go install github.com/lc/gau/v2/cmd/gau@v9.9.9\n"
    with pytest.raises(AssertionError):
        script_pins(script)


# --- Go base of the Docker build (D.21) ------------------------------------------------------

_DOCKER_GO = re.compile(r"(?m)^FROM\s+golang:(\S+?)-(\S+)\s+AS\s+gotools\s*$")


def dockerfile_go_version(text: str) -> str:
    """The ``X.Y.Z`` of the single ``FROM golang:X.Y.Z-<distro> AS gotools`` line."""
    assert len(re.findall(r"(?mi)^FROM\s+(?:--\S+\s+)*\S*golang:", text)) == 1, (
        "the Dockerfile must use exactly one golang image (any stage name)")
    found = _DOCKER_GO.findall(text)
    assert len(found) == 1, "the Dockerfile must build the tools FROM exactly one golang image"
    version, _distro = found[0]
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), f"pin the full Go release, got {version!r}"
    return str(version)


def _major_minor(version: str) -> tuple[int, int]:
    major, minor = version.split(".")[:2]
    return int(major), int(minor)


def test_dockerfile_go_matches_the_script_go() -> None:
    script = _script()
    docker_go = dockerfile_go_version(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    assert docker_go == _assignment(script, "GO_VERSION"), (
        "Dockerfile golang image and the script's GO_VERSION must move together")
    assert _major_minor(docker_go) >= _major_minor(_assignment(script, "GO_MIN")), (
        "the Docker build Go is older than what the pinned tools need (GOTOOLCHAIN=local)")


@pytest.mark.parametrize("line", [
    "FROM golang:1.23-bookworm AS gotools",
    "FROM golang:1.27-bookworm AS gotools",
    "FROM golang:1.27.5-bookworm AS gotools",
    "FROM golang:latest AS gotools",
])
def test_the_go_base_check_detects_a_moved_or_loose_image(line: str) -> None:
    text = re.sub(r"(?m)^FROM golang:.*AS gotools$", line,
                  DOCKERFILE_PATH.read_text(encoding="utf-8"))
    with pytest.raises(AssertionError):
        docker_go = dockerfile_go_version(text)
        assert docker_go == _assignment(_script(), "GO_VERSION")


def test_a_second_golang_stage_is_rejected() -> None:
    text = DOCKERFILE_PATH.read_text(encoding="utf-8")
    stage = "FROM golang:1.27.4-bookworm AS gotools"
    text = text.replace(stage, "FROM golang:1.23-bookworm AS builder2\n" + stage)
    with pytest.raises(AssertionError):
        dockerfile_go_version(text)


def test_a_go_base_below_the_minimum_is_rejected_even_if_both_files_agree() -> None:
    # the >= GO_MIN branch on its own: Dockerfile and script moved TOGETHER below 1.26
    docker_go = dockerfile_go_version(re.sub(
        r"(?m)^FROM golang:.*AS gotools$", "FROM golang:1.25.9-bookworm AS gotools",
        DOCKERFILE_PATH.read_text(encoding="utf-8")))
    assert docker_go == "1.25.9"
    assert _major_minor(docker_go) < _major_minor(_assignment(_script(), "GO_MIN"))


# --- ffuf: pinned Go tool, binary named like `go install` names it (I150) --------------------

FFUF_PACKAGE = "github.com/ffuf/ffuf/v2"


def test_ffuf_is_pinned_identically_in_the_three_files() -> None:
    script = script_pins(_script())
    dockerfile = dockerfile_pins(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    readme = readme_pins(README_PATH.read_text(encoding="utf-8"))
    assert script[FFUF_PACKAGE] == dockerfile[FFUF_PACKAGE] == readme[FFUF_PACKAGE] == "v2.3.0"
    assert script == dockerfile == readme
    assert list(script)[-1] == FFUF_PACKAGE  # the last line of RECON_TOOLS


@pytest.mark.parametrize(("package", "name"), [
    ("github.com/projectdiscovery/subfinder/v2/cmd/subfinder", "subfinder"),
    ("github.com/lc/gau/v2/cmd/gau", "gau"),
    ("github.com/ffuf/ffuf/v2", "ffuf"),
    ("github.com/projectdiscovery/nuclei/v3/cmd/nuclei", "nuclei"),
    ("x.io/a/b", "b"),
    ("x.io/a/v10", "a"),
    ("x.io/a/v2x", "v2x"),
    ("x.io/a/version", "version"),
])
def test_binary_name(package: str, name: str) -> None:
    assert _binary_name(package) == name


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_bash_bin_name_matches_binary_name(tmp_path: Path) -> None:
    packages = [*script_pins(_script()), "x.io/a/b", "x.io/a/v10", "x.io/a/v2x"]
    body = "\n".join([
        "set -euo pipefail",
        _function("bin_name"),
        *(f"bin_name {shlex.quote(p)}" for p in packages),
    ])
    proc = _run_bash(body, tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split("\n")[:-1] == [_binary_name(p) for p in packages]
    assert sorted(proc.stdout.split()[:len(TOOLS)]) == sorted(TOOLS)


def test_both_loops_name_binaries_with_bin_name() -> None:
    code = _code()
    assert 'name="${pkg##*/}"' not in _script()
    assert code.count('name="$(bin_name "$pkg")"') == 2
    assert code.count('for spec in "${RECON_TOOLS[@]}"; do') == 2


def test_dockerfile_copies_every_go_binary() -> None:
    lines = _logical_lines(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    copy = _one(lines, "COPY --from=gotools")
    assert copy.split()[2:-1] == [f"/out/{tool}" for tool in TOOLS]
    assert copy.split()[-1] == "/usr/local/bin/"


# --- nmap: distribution package, installed by apt (I151) -------------------------------------


def _last_stage(dockerfile: str) -> str:
    return re.split(r"(?m)^FROM\s", dockerfile)[-1]


def test_script_installs_nmap_with_apt_after_the_go_tools() -> None:
    text = _script()
    code = _code()
    assert re.findall(r"(?m)^APT_PACKAGES=.*$", text) == ["APT_PACKAGES=(nmap)"]
    pins = text.index("RECON_TOOLS=(")
    assert pins < text.index("APT_PACKAGES=(nmap)") < text.index('BIN_DIR="/usr/local/bin"')
    step = re.search(
        r'if ! command -v nmap >/dev/null 2>&1; then\n'
        r'(?:\s*log "[^"\n]*"\n)?'
        r'\s*apt-get update\n'
        r'\s*DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends '
        r'"\$\{APT_PACKAGES\[@\]\}"\n'
        r'else\n\s*log "nmap: already installed"\nfi\n', code)
    assert step is not None, "nmap: apt step guarded by `command -v nmap`"
    go_loop_end = code.index('install -o root -g root -m 0755 "$GOBIN/$name" "$BIN_DIR/$name"')
    templates = code.index('if templates_ok "$TEMPLATES_DIR"; then')
    assert go_loop_end < step.start() < templates
    assert code.count('"${APT_PACKAGES[@]}"') == 1
    assert len(re.findall(r"(?m)^\s*(?:DEBIAN_FRONTEND=\S+ )?apt-get install", code)) == 1
    summary = code.index('echo "Installed versions:"')
    assert re.search(r'printf [^\n]*"nmap" "\$\(command -v nmap\)"', code[summary:])


def test_nmap_is_never_version_pinned_nor_go_installed() -> None:
    for path in (SCRIPT_PATH, DOCKERFILE_PATH, README_PATH):
        text = path.read_text(encoding="utf-8")
        assert "nmap=" not in text, path
        for line in text.splitlines():
            assert not ("go install" in line and "nmap" in line), (path, line)


def test_dockerfile_runtime_stage_installs_nmap_by_apt() -> None:
    stage = _last_stage(DOCKERFILE_PATH.read_text(encoding="utf-8"))
    install = _one(_logical_lines(stage), "apt-get install")
    tokens = install.split()
    assert "--no-install-recommends" in tokens and "-y" in tokens
    assert {"ca-certificates", "nmap"} <= set(tokens)
    assert "nmap" not in _logical_lines(DOCKERFILE_PATH.read_text(encoding="utf-8"))[0]


def test_readme_documents_nmap_by_apt_and_ffuf_by_go_install() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    assert "apt-get install nmap" in text and "apt" in text
    assert re.search(r"(?m)^sudo apt-get install -y --no-install-recommends nmap\b", text)
    assert f"go install {FFUF_PACKAGE}@v2.3.0" in text
