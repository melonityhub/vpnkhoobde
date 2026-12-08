#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

check() {
  local label="$1"; shift
  printf '\n== %s ==\n' "$label"
  "$@"
}

check "Local Node.js" "$ROOT/node_modules/node/bin/node" --version
check "Isolated Java runtime" "$ROOT/.tools/java/bin/java" --version
check "REA" "$ROOT/bin/rea" --version
check "Apktool" "$ROOT/bin/apktool" --version
check "REA Apktool integration" "$ROOT/bin/rea" inspect-apktool-client --json

printf '\nAll required checks passed.\n'
