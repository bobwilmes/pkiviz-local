#!/usr/bin/env bash
# PKIViz Ubuntu/Debian/macOS installer. Run with Bash, no root required
# except for optional OS package installation on Ubuntu/Debian.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
install_deps=0
check_only=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-deps) install_deps=1 ;;
    --check-only) check_only=1 ;;
    -h|--help)
      printf '%s\n' 'Usage: bash install.sh [--install-deps] [--check-only]' \
        'Default: create .venv, install Python dependencies, run tests.' \
        '--install-deps: explicitly install native prerequisites using apt or Homebrew.' \
        '--check-only: run checks/tests with the selected existing Python; no installs.'
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
  shift
done
if [[ "$install_deps" -eq 1 && "$check_only" -eq 1 ]]; then
  echo 'Choose either --install-deps or --check-only.' >&2; exit 1
fi
os="$(uname -s)"
if [[ "$os" == Darwin ]]; then
  # Homebrew installs OpenSSL keg-only; explicitly use the correct CLI.
  if ! command -v brew >/dev/null 2>&1; then
    for location in /opt/homebrew/bin/brew /usr/local/bin/brew; do
      if [[ -x "$location" ]]; then export PATH="$(dirname "$location"):$PATH"; break; fi
    done
  fi
  if [[ "$install_deps" == 1 ]]; then
    command -v brew >/dev/null || { echo 'Install Homebrew from https://brew.sh/ first.' >&2; exit 1; }
    brew install python@3.12 openssl@3 graphviz
  fi
  if command -v brew >/dev/null 2>&1; then
    if brew list --versions openssl@3 >/dev/null 2>&1; then
      export PATH="$(brew --prefix openssl@3)/bin:$PATH"
    fi
    if brew list --versions python@3.12 >/dev/null 2>&1; then
      export PATH="$(brew --prefix python@3.12)/bin:$PATH"
    fi
  fi
elif [[ "$os" == Linux ]]; then
  if [[ "$install_deps" == 1 ]]; then
    command -v apt-get >/dev/null || { echo 'Only apt-based Linux distributions support automatic dependency installation.' >&2; exit 1; }
    if [[ "$(id -u)" == 0 ]]; then
      apt-get update; apt-get install -y python3 python3-venv openssl graphviz
    else
      sudo apt-get update; sudo apt-get install -y python3 python3-venv openssl graphviz
    fi
  fi
else
  echo "Unsupported platform: $os. Use install.ps1 on native Windows." >&2
  exit 1
fi
if command -v python3.12 >/dev/null 2>&1; then PYTHON=python3.12
elif command -v python3 >/dev/null 2>&1; then PYTHON=python3
else echo 'Python 3.12+ is required.' >&2; exit 1; fi
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3,12) else "Python 3.12 or later is required.")'
command -v openssl >/dev/null || { echo 'OpenSSL 3+ is missing. Use --install-deps.' >&2; exit 1; }
command -v dot >/dev/null || { echo 'Graphviz dot is missing. Use --install-deps.' >&2; exit 1; }
openssl version | grep -Eq '^OpenSSL [3-9]\.' || { echo 'OpenSSL 3 or later is required; LibreSSL is not supported.' >&2; exit 1; }
dot -V
if [[ "$check_only" == 1 ]]; then
  "$PYTHON" -m unittest discover -s tests -v
  "$PYTHON" pkiviz.py --version
  exit 0
fi
"$PYTHON" -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python pkiviz.py --version
printf '\n%s\n' 'Installation complete. Run: bash pkiviz.sh --help'
