#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_PY=".venv/bin/python"

if [ ! -x "$VENV_PY" ]; then
    echo "[netprobe] Creating isolated virtual environment in .venv..."
    if command -v python3 >/dev/null 2>&1; then
        python3 -m venv .venv
    else
        python -m venv .venv
    fi
fi

if ! "$VENV_PY" -c "import hashlib,pathlib,sys,textual,rich; h=hashlib.sha256(pathlib.Path('requirements.txt').read_bytes()).hexdigest().lower(); s=pathlib.Path('.venv/.deps_installed'); sys.exit(0 if s.exists() and s.read_text().strip().lower()==h else 1)" >/dev/null 2>&1; then
    "$VENV_PY" -m pip --version >/dev/null 2>&1 || "$VENV_PY" -m ensurepip --upgrade
    echo "[netprobe] Installing dependencies from requirements.txt..."
    "$VENV_PY" -m pip install -r requirements.txt
    "$VENV_PY" -c "import hashlib,pathlib; pathlib.Path('.venv/.deps_installed').write_text(hashlib.sha256(pathlib.Path('requirements.txt').read_bytes()).hexdigest().lower())"
fi

exec "$VENV_PY" -m netprobe "$@"
