#!/usr/bin/env bash
# install-recon-tools.sh — reproducible install of the Go recon toolchain on the VPS
# (Ubuntu 24.04, amd64 or arm64). Run as root:
#
#     sudo bash scripts/install-recon-tools.sh [--templates-dir DIR]
#
# What it installs — ONLY pinned artefacts, nothing resolved at run time (one ACTED exception:
# nmap, step 3):
#   1. Go GO_VERSION (below) from https://go.dev/dl/ into /usr/local/go, verified against
#      the SHA256 below BEFORE extraction (skipped when a suitable Go is already present);
#   2. subfinder / httpx / katana / gau / nuclei / ffuf, each built with `go install <pkg>@<tag>`
#      at the exact tags of RECON_TOOLS (the same tags as the Dockerfile and README.md — the
#      test tests/test_recon_install_script.py fails if they drift apart), then copied to
#      /usr/local/bin with `install -m 0755` (the system PATH: the systemd unit's
#      ProtectHome=yes hides ~/go/bin from the service);
#   3. nmap, from the distribution with apt-get (APT_PACKAGES) when `command -v nmap` finds
#      none. EXCEPTION ACTED to "only pinned artefacts": the distribution package is NOT
#      pinned, so it follows the distribution's security updates; nmap is not a Go module, and
#      bughunter only depends on its `-oX` XML format, which is stable;
#   4. the nuclei templates, cloned at tag TEMPLATES_TAG and checked against the commit
#      TEMPLATES_COMMIT (abort on mismatch), root-owned and world-readable, into
#      /opt/nuclei-templates (or --templates-dir).
#
# Supply chain: `go install pkg@vX` verifies every module against go.sum / the checksum
# database (sum.golang.org). This script never sets any Go checksum or proxy knob; it REFUSES
# to run unless `go env` reports the default checksum database and no exemption from it.
# GOTOOLCHAIN is set once, to local: Go never downloads another toolchain behind our back —
# a module that needs a newer Go makes the build FAIL instead.
#
# Idempotent: re-running is a no-op when everything is already at the pinned versions:
#   - Go: skipped if the Go found reports >= GO_MIN (see below);
#   - tools: the build info embedded in /usr/local/bin/<tool> (`go version -m`, which reads
#     the binary WITHOUT running it) must name the pinned package path AND module version;
#     otherwise the tool is rebuilt and replaced. This proves what `go install` built; it
#     cannot detect a binary edited after the fact;
#   - templates: skipped if `git rev-parse HEAD` in the target dir is the pinned commit and
#     the work tree is clean; otherwise re-cloned and swapped in (the old tree is kept once
#     as <dir>.prev). An existing target (or <dir>.prev) is only ever replaced when it is an
#     empty directory or a git checkout whose origin is TEMPLATES_REPO — anything else
#     aborts, so a mistyped --templates-dir can never delete an unrelated tree.
#
# Prerequisites (not installed by this script, it installs only pinned things — except nmap,
# the acted exception of step 3, which it installs from the distribution with apt-get):
#   apt-get install -y ca-certificates curl git tar coreutils
# No secret is read or written. Nothing here contacts a target.

set -euo pipefail
umask 022 # installed files must be readable by the (non-root) service user

# ---- pins: the single source of truth for this script ------------------------------------
# Bump a tool: change its line here AND in Dockerfile AND in README.md (the test enforces
# it). Bump Go: GO_VERSION and BOTH SHA256 from https://go.dev/dl/ (the "SHA256" column).
GO_VERSION="1.27.4"
GO_SHA256_AMD64="7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"
GO_SHA256_ARM64="3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92"
# Minimum Go accepted INSTEAD of installing GO_VERSION. The original brief said "Go >= 1.23",
# but the pinned tools declare `go 1.26.0` (subfinder, httpx, katana) / `go 1.26` (nuclei) in
# their go.mod, and with GOTOOLCHAIN=local an older Go refuses to build them rather than
# fetching a newer toolchain. So 1.26 is the real floor; anything older gets GO_VERSION.
GO_MIN="1.26"

TEMPLATES_REPO="https://github.com/projectdiscovery/nuclei-templates.git"
TEMPLATES_TAG="v10.5.3"
TEMPLATES_COMMIT="06e2a782a9a17331248f1d5b970e155b825213df"

RECON_TOOLS=(
  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0"
  "github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0"
  "github.com/projectdiscovery/katana/cmd/katana@v1.8.0"
  "github.com/lc/gau/v2/cmd/gau@v2.2.4"
  "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1"
  "github.com/ffuf/ffuf/v2@v2.3.0"
)
# Distribution packages (NOT pinned: they follow the distribution's security updates).
APT_PACKAGES=(nmap)
# -------------------------------------------------------------------------------------------

BIN_DIR="/usr/local/bin"
GO_ROOT="/usr/local/go"
TEMPLATES_DIR="/opt/nuclei-templates"

die() {
  echo "error: $*" >&2
  exit 1
}
log() { echo "==> $*"; }

usage() {
  cat <<'EOF'
usage: sudo bash scripts/install-recon-tools.sh [--templates-dir DIR]

Installs the pinned Go toolchain (if needed), subfinder/httpx/katana/gau/nuclei/ffuf into
/usr/local/bin, nmap from the distribution (apt-get, if absent) and the pinned nuclei
templates (default /opt/nuclei-templates).
Re-running is a no-op when everything is already at the pinned versions.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --templates-dir)
      [ "$#" -ge 2 ] || die "--templates-dir needs a value"
      TEMPLATES_DIR="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $1"
      ;;
  esac
done

case "$TEMPLATES_DIR" in
  /*) ;;
  *) die "--templates-dir must be an absolute path" ;;
esac
while [ "${TEMPLATES_DIR%/}" != "$TEMPLATES_DIR" ]; do # strip EVERY trailing slash
  TEMPLATES_DIR="${TEMPLATES_DIR%/}"
done
[ -n "$TEMPLATES_DIR" ] || die "--templates-dir must not be the root directory"
case "$TEMPLATES_DIR" in
  *//* | */./* | */../* | */. | */..) die "--templates-dir must be a normalised path" ;;
esac

[ "${EUID}" -eq 0 ] || die "run as root: sudo bash scripts/install-recon-tools.sh"

for cmd in curl git tar sha256sum install uname mktemp; do
  command -v "$cmd" >/dev/null 2>&1 \
    || die "'$cmd' not found — apt-get install -y ca-certificates curl git tar coreutils"
done

case "$(uname -m)" in
  x86_64) GO_ARCH="amd64" GO_SHA256="$GO_SHA256_AMD64" ;;
  aarch64 | arm64) GO_ARCH="arm64" GO_SHA256="$GO_SHA256_ARM64" ;;
  *) die "unsupported architecture '$(uname -m)' (only x86_64 and aarch64)" ;;
esac

WORK="$(mktemp -d)"
STAGING="" # a half-cloned templates tree, removed on any exit
cleanup() {
  # The Go module cache is written read-only: make it writable before removing it.
  chmod -R u+w "$WORK" 2>/dev/null || true
  rm -rf "$WORK"
  if [ -n "$STAGING" ]; then rm -rf "$STAGING"; fi
}
trap cleanup EXIT

# Never let Go switch toolchains, and keep every Go artefact of this run in WORK (nothing
# left in /root/go or /root/.cache/go-build). GOFLAGS / GOPROXY / GOSUMDB stay untouched.
export GOTOOLCHAIN=local
export GOPATH="$WORK/gopath"
export GOMODCACHE="$WORK/gopath/pkg/mod"
export GOCACHE="$WORK/gocache"
export GOBIN="$WORK/bin"
cd "$WORK" # no go.mod / go.work of the caller's directory can influence the build

# go_major_minor <goN.M[.P]> -> prints "N M". A release version only: a pre-release
# (go1.27rc1, go1.27beta2), a devel build or any suffix fails, so the pinned Go is installed.
go_major_minor() {
  local v="${1#go}"
  [[ "$1" == go* && "$v" =~ ^([0-9]+)\.([0-9]+)(\.[0-9]+)?$ ]] || return 1
  echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
}

# go_at_least <path-to-go> : true if that Go reports >= GO_MIN.
go_at_least() {
  local gobin="$1" have mm want_major want_minor
  local have_major have_minor
  have="$("$gobin" env GOVERSION 2>/dev/null)" || return 1
  mm="$(go_major_minor "$have")" || return 1
  read -r have_major have_minor <<<"$mm"
  read -r want_major want_minor <<<"$(go_major_minor "go$GO_MIN")"
  [ "$have_major" -gt "$want_major" ] \
    || { [ "$have_major" -eq "$want_major" ] && [ "$have_minor" -ge "$want_minor" ]; }
}

# ---- 1. Go --------------------------------------------------------------------------------
GO=""
if [ -x "$GO_ROOT/bin/go" ] && go_at_least "$GO_ROOT/bin/go"; then
  GO="$GO_ROOT/bin/go"
elif command -v go >/dev/null 2>&1 && go_at_least "$(command -v go)"; then
  GO="$(command -v go)"
fi

if [ -n "$GO" ]; then
  log "Go: using $("$GO" env GOVERSION) at $GO (>= $GO_MIN, not reinstalled)"
else
  tarball="go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
  log "Go: installing go${GO_VERSION} (${GO_ARCH}) into $GO_ROOT"
  mkdir -p "$WORK/dl"
  # --disable (must come first): ignore any ~/.curlrc (e.g. one that sets `insecure`).
  curl --disable --proto '=https' --tlsv1.2 -fsSL --proto-redir '=https' \
    -o "$WORK/dl/$tarball" "https://go.dev/dl/$tarball"
  (cd "$WORK/dl" && echo "${GO_SHA256}  ${tarball}" | sha256sum -c -) \
    || die "SHA256 mismatch for $tarball — refusing to extract"
  # The go.dev-documented upgrade: remove the old tree, extract the new one.
  rm -rf "$GO_ROOT"
  tar -C "$(dirname "$GO_ROOT")" -xzf "$WORK/dl/$tarball"
  GO="$GO_ROOT/bin/go"
  [ "$("$GO" env GOVERSION)" = "go${GO_VERSION}" ] \
    || die "installed Go does not report go${GO_VERSION}"
fi

# Checksum verification must be the default one, with no exemption (whether it comes from
# the environment or from a `go env -w` file of the caller). Read-only: nothing is set here.
[ "$("$GO" env GOSUMDB)" = "sum.golang.org" ] \
  || die "go env GOSUMDB must be the default sum.golang.org — unset it"
for var in GONOSUMDB GOINSECURE GOPRIVATE; do
  [ -z "$("$GO" env "$var")" ] || die "go env $var is not empty — it weakens module verification"
done
case " $("$GO" env GOFLAGS) " in
  *-insecure*) die "go env GOFLAGS carries -insecure — unset it" ;;
esac

# ---- 2. the recon tools -------------------------------------------------------------------
# installed_at_pin <binary> <pkg> <version> : the embedded build info names exactly that
# package path (`path` line) and, as main module, a prefix of it at exactly that version
# (`mod` line). Plain string comparisons in awk: no regex built from the pins.
installed_at_pin() {
  local bin="$1" pkg="$2" ver="$3" info
  [ -x "$bin" ] || return 1
  info="$("$GO" version -m "$bin" 2>/dev/null)" || return 1
  printf '%s\n' "$info" | awk -v p="$pkg" -v v="$ver" '
    $1 == "path" && $2 == p { path_ok = 1 }
    $1 == "mod" && index(p, $2) == 1 && $3 == v { mod_ok = 1 }
    END { exit !(path_ok && mod_ok) }'
}

# bin_name <pkg> : the binary `go install` builds — the last path element, or the one
# before it when the last is a major-version suffix (github.com/ffuf/ffuf/v2 -> ffuf).
bin_name() {
  local n="${1##*/}"
  if [[ "$n" =~ ^v[0-9]+$ ]]; then
    n="${1%/*}"
    n="${n##*/}"
  fi
  printf '%s\n' "$n"
}

mkdir -p "$GOBIN"
for spec in "${RECON_TOOLS[@]}"; do
  pkg="${spec%@*}"
  ver="${spec##*@}"
  name="$(bin_name "$pkg")"
  if installed_at_pin "$BIN_DIR/$name" "$pkg" "$ver"; then
    log "$name: $ver already installed"
    continue
  fi
  log "$name: building $pkg@$ver"
  "$GO" install "$pkg@$ver"
  installed_at_pin "$GOBIN/$name" "$pkg" "$ver" || die "$name: built binary is not $pkg@$ver"
  install -o root -g root -m 0755 "$GOBIN/$name" "$BIN_DIR/$name"
done

# ---- 3. nmap (distribution package, not pinned) -------------------------------------------
# bughunter runs `nmap -n -Pn -sT --noninteractive … -oX -` (TCP connect, never -sV / NSE) as
# the non-root service user, with the same allowlisted env and private HOME as every tool.
if ! command -v nmap >/dev/null 2>&1; then
  log "nmap: installing the distribution package"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${APT_PACKAGES[@]}"
else
  log "nmap: already installed"
fi

# ---- 4. the nuclei templates --------------------------------------------------------------
# Nothing to configure for nuclei — this script does NOT configure any user. bughunter
# always runs `nuclei -duc -ni -ept whois -ud <dir>` (src/bughunter/tools/recon/external.py),
# <dir> = $NUCLEI_TEMPLATES_DIR or /opt/nuclei-templates (this script's default): no update
# check, no template download, no OAST. With --templates-dir elsewhere, set
# NUCLEI_TEMPLATES_DIR='<that dir>' in /etc/bughunter/runner.env. nuclei gets a private
# throwaway HOME holding a copy of <dir>/.nuclei-ignore. If <dir> or its .nuclei-ignore is
# absent the nuclei step is skipped (nuclei is not launched).
# Still no configuration for the other tools either: bughunter launches subfinder, httpx,
# katana, gau, nmap and ffuf with an allowlisted env and a private throwaway HOME/cwd (no
# config.yaml, no .gau.toml, no ffufrc, no ~/.nmap, no proxy/API-key variables) and -duc on
# the ProjectDiscovery tools. subfinder API keys, if wanted, are the
# operator's optional /etc/bughunter/subfinder-providers.yaml (root:bughunter 0640) — this
# script never writes it.
templates_head() { git -C "$1" rev-parse HEAD 2>/dev/null; }
templates_ok() { # <dir>: a clean checkout of exactly TEMPLATES_COMMIT
  local status
  if [ ! -d "$1/.git" ] || [ "$(templates_head "$1")" != "$TEMPLATES_COMMIT" ]; then
    return 1
  fi
  status="$(git -C "$1" status --porcelain 2>/dev/null)" || return 1
  [ -z "$status" ]
}

replaceable_dir() { # <path>: absent, an empty real directory, or a TEMPLATES_REPO checkout
  local origin
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then return 0; fi
  if [ -L "$1" ] || [ ! -d "$1" ]; then return 1; fi
  if [ -z "$(find "$1" -mindepth 1 -maxdepth 1 -print -quit)" ]; then return 0; fi
  [ -d "$1/.git" ] || return 1
  origin="$(git -C "$1" config --get remote.origin.url 2>/dev/null)" || return 1
  [ "$origin" = "$TEMPLATES_REPO" ]
}

if templates_ok "$TEMPLATES_DIR"; then
  log "nuclei templates: $TEMPLATES_TAG already at $TEMPLATES_DIR"
else
  for path in "$TEMPLATES_DIR" "${TEMPLATES_DIR}.prev"; do
    replaceable_dir "$path" \
      || die "$path exists and is not an empty dir nor a $TEMPLATES_REPO checkout — move it aside"
  done
  log "nuclei templates: cloning $TEMPLATES_TAG into $TEMPLATES_DIR"
  mkdir -p "$(dirname "$TEMPLATES_DIR")"
  # Same filesystem as the target, so the swap below is a rename. Never reuse a path that
  # already exists: the exit trap removes STAGING, so it must be ours.
  [ ! -e "${TEMPLATES_DIR}.new.$$" ] || die "${TEMPLATES_DIR}.new.$$ already exists"
  STAGING="${TEMPLATES_DIR}.new.$$"
  GIT_TERMINAL_PROMPT=0 git -c advice.detachedHead=false clone --quiet --depth 1 \
    --single-branch --branch "$TEMPLATES_TAG" "$TEMPLATES_REPO" "$STAGING"
  got="$(templates_head "$STAGING")"
  if [ "$got" != "$TEMPLATES_COMMIT" ]; then
    die "nuclei-templates $TEMPLATES_TAG is $got, expected $TEMPLATES_COMMIT — aborting"
  fi
  chown -R root:root "$STAGING"
  chmod -R a+rX,go-w "$STAGING"
  if [ -e "$TEMPLATES_DIR" ]; then
    rm -rf "${TEMPLATES_DIR}.prev"
    mv "$TEMPLATES_DIR" "${TEMPLATES_DIR}.prev"
  fi
  mv "$STAGING" "$TEMPLATES_DIR"
  STAGING=""
fi

# ---- summary (read from build info / git, no tool is executed) ----------------------------
echo
echo "Installed versions:"
printf '  %-10s %s (%s)\n' "go" "$("$GO" env GOVERSION)" "$GO"
for spec in "${RECON_TOOLS[@]}"; do
  pkg="${spec%@*}"
  name="$(bin_name "$pkg")"
  # Capture first, and let awk read to the end: no early exit, no SIGPIPE under pipefail.
  info="$("$GO" version -m "$BIN_DIR/$name")"
  mod_line="$(printf '%s\n' "$info" | awk '$1 == "mod" && !seen { print $2 " " $3; seen = 1 }')"
  printf '  %-10s %s (%s)\n' "$name" "$mod_line" "$BIN_DIR/$name"
done
printf '  %-10s %s\n' "nmap" "$(command -v nmap)"
printf '  %-10s %s @ %s (%s)\n' "templates" "$TEMPLATES_TAG" "$(templates_head "$TEMPLATES_DIR")" \
  "$TEMPLATES_DIR"
