#!/usr/bin/env bash
# System-wide install of the `bughunter` command for the CURRENT user, from this checkout.
#
#   ./scripts/install.sh           # uv tool install --editable .   (else: pipx install .)
#   ./scripts/install.sh --link    # + symlink ${PREFIX:-/usr/local}/bin/bughunter
#
# After it, `bughunter` runs from ANY directory: model cards and skills ship inside the
# package, per-target data goes to ./workspaces/bughunter_<target>/ in the directory you run
# it from.
# The uv install is EDITABLE: it keeps reading this checkout (do not move or delete it).
# Idempotent: re-running repeats the same install command (a no-op when unchanged).
# Only the installer contacts the network (package registries). Never elevates privileges:
# when the link folder is not writable, it prints the command to run yourself and exits 1.
set -euo pipefail

usage() {
  echo "usage: scripts/install.sh [--link]" >&2
}

link=0
if [ "$#" -gt 1 ]; then
  usage
  exit 2
elif [ "$#" -eq 1 ]; then
  if [ "$1" = "--link" ]; then
    link=1
  else
    usage
    exit 2
  fi
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if existing="$(command -v bughunter 2>/dev/null)"; then
  echo "bughunter already installed ($existing): re-running the install (no-op if unchanged)"
fi

if command -v uv >/dev/null 2>&1; then
  installer="uv"
  echo "==> uv tool install --editable ."
  uv tool install --editable .
  bin_dir="$(uv tool dir --bin 2>/dev/null)" || bin_dir="$HOME/.local/bin"
  path_hint="add $bin_dir to PATH (e.g. run: uv tool update-shell), then open a new shell"
elif command -v pipx >/dev/null 2>&1; then
  installer="pipx"
  echo "==> pipx install ."
  pipx install .
  bin_dir="${PIPX_BIN_DIR:-$HOME/.local/bin}"
  path_hint="add $bin_dir to PATH (e.g. run: pipx ensurepath), then open a new shell"
else
  echo "error: neither 'uv' nor 'pipx' found on PATH; install one of them and re-run" >&2
  exit 127
fi

if [ "$link" -eq 1 ]; then
  target="$bin_dir/bughunter"
  prefix="${PREFIX:-/usr/local}"
  link_dir="$prefix/bin"
  link_path="$link_dir/bughunter"
  if [ ! -x "$target" ]; then
    echo "error: installed command not found at $target ($installer); nothing linked" >&2
    exit 1
  fi
  if [ -e "$link_path" ] && [ "$link_path" -ef "$target" ]; then
    echo "link: $link_path already points to $target"
  elif [ -L "$link_path" ] || [ ! -e "$link_path" ]; then
    if [ ! -d "$link_dir" ] || [ ! -w "$link_dir" ]; then
      echo "error: $link_dir is not a writable folder; nothing linked." >&2
      echo "  create the link yourself, as a user allowed to write there:" >&2
      echo "    ln -sfn '$target' '$link_path'" >&2
      exit 1
    fi
    ln -sfn "$target" "$link_path"
    echo "link: $link_path -> $target"
  else
    echo "error: $link_path exists and is not a symlink; left untouched, nothing linked" >&2
    exit 1
  fi
fi

hash -r 2>/dev/null || true
if ! found="$(command -v bughunter 2>/dev/null)"; then
  echo "error: bughunter is installed in $bin_dir but that folder is not on PATH." >&2
  echo "  $path_hint" >&2
  echo "  (or re-run with --link to add ${PREFIX:-/usr/local}/bin/bughunter)" >&2
  exit 1
fi

echo "bughunter: $found"
echo "next: bughunter setup"
