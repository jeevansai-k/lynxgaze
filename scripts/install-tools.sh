#!/usr/bin/env bash
# Install every pinned tool from tools/<name>.txt into its own virtualenv.
#
#   scripts/install-tools.sh [PREFIX]      (default PREFIX: /opt/lynx-tools)
#
# Each tool gets PREFIX/venvs/<name> with hash-checked dependencies
# (pip --require-hashes semantics), and PREFIX/bin/<name> links to its entry
# point. Tools never share a virtualenv, so their dependencies cannot conflict,
# and Lynx Gaze runs them only as separate processes.
set -euo pipefail

PREFIX="${1:-/opt/lynx-tools}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${LYNX_TOOLS_PYTHON:-python3}"

command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/" >&2; exit 1; }
mkdir -p "$PREFIX/venvs" "$PREFIX/bin"

for lock in "$ROOT"/tools/*.txt; do
  name="$(basename "$lock" .txt)"
  venv="$PREFIX/venvs/$name"
  echo "==> $name"
  rm -rf "$venv"
  uv venv --quiet --python "$PYTHON" "$venv"
  uv pip install --quiet --python "$venv/bin/python" --require-hashes --no-deps -r "$lock"
  ln -sf "$venv/bin/$name" "$PREFIX/bin/$name"
  "$PREFIX/bin/$name" --version | head -n 1
done
