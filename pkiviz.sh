#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(uname -s)" == Darwin ]]; then
  if ! command -v brew >/dev/null 2>&1; then
    for location in /opt/homebrew/bin/brew /usr/local/bin/brew; do
      if [[ -x "$location" ]]; then export PATH="$(dirname "$location"):$PATH"; break; fi
    done
  fi
  if command -v brew >/dev/null 2>&1 && brew list --versions openssl@3 >/dev/null 2>&1; then
    export PATH="$(brew --prefix openssl@3)/bin:$PATH"
  fi
fi
[[ -x "$ROOT/.venv/bin/python" ]] || { echo 'Run bash install.sh first.' >&2; exit 1; }
exec "$ROOT/.venv/bin/python" "$ROOT/pkiviz.py" "$@"
