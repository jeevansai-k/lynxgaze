#!/usr/bin/env bash
# Install every pinned tool and data file.
#
#   scripts/install-tools.sh [PREFIX]      (default PREFIX: /opt/lynx-tools)
#
# Tools: each tools/<name>.txt is installed into its own virtualenv
# PREFIX/venvs/<name> with hash-checked dependencies, and PREFIX/bin/<name>
# links to its entry point. If tools/<name>.src exists, it names the tool itself
# as a git URL pinned to a full commit hash (for tools whose fixes are not on
# PyPI); it is installed after the hash-checked dependencies, without
# dependencies of its own. Tools never share a virtualenv, so their
# dependencies cannot conflict, and Lynx Gaze runs them only as separate
# processes.
#
# Data: each line of tools/data.lock is downloaded into PREFIX/data and must
# match its sha256.
set -euo pipefail

PREFIX="${1:-/opt/lynx-tools}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${LYNX_TOOLS_PYTHON:-python3}"

command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/" >&2; exit 1; }
mkdir -p "$PREFIX/venvs" "$PREFIX/bin" "$PREFIX/data"

for lock in "$ROOT"/tools/*.txt; do
  name="$(basename "$lock" .txt)"
  venv="$PREFIX/venvs/$name"
  echo "==> $name"
  rm -rf "$venv"
  uv venv --quiet --python "$PYTHON" "$venv"
  uv pip install --quiet --python "$venv/bin/python" --require-hashes --no-deps -r "$lock"
  if [ -f "$ROOT/tools/$name.src" ]; then
    src="$(grep -v '^#' "$ROOT/tools/$name.src" | head -n 1)"
    case "$src" in
      git+https://*@[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ;;
      *) echo "tools/$name.src must be git+https://...@<full commit hash>" >&2; exit 1 ;;
    esac
    uv pip install --quiet --python "$venv/bin/python" --no-deps "$name @ $src"
  fi
  ln -sf "$venv/bin/$name" "$PREFIX/bin/$name"
  "$PREFIX/bin/$name" --help >/dev/null 2>&1 || "$PREFIX/bin/$name" --version >/dev/null
  echo "    installed"
done

[ -f "$ROOT/tools/data.lock" ] || exit 0
grep -v '^#' "$ROOT/tools/data.lock" | while read -r name sha url; do
  [ -n "${name:-}" ] || continue
  echo "==> data $name"
  tmp="$PREFIX/data/.$name.tmp"
  curl -fsSL --retry 3 -o "$tmp" "$url"
  echo "$sha  $tmp" | sha256sum -c --quiet - || { rm -f "$tmp"; echo "sha256 mismatch for $name" >&2; exit 1; }
  chmod 0444 "$tmp"
  mv -f "$tmp" "$PREFIX/data/$name"
  echo "    verified"
done
