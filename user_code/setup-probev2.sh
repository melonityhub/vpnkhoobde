#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/.tools/probev2-venv"

python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check \
  --requirement "$ROOT/user_code/requirements-probev2.txt"

echo
echo "probev2 environment is ready."
echo "Run: $VENV/bin/python user_code/probev2.py --help"
