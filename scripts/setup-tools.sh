#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="$ROOT/.tools"
DOWNLOADS="$TOOLS/downloads"
NODE_VERSION="22.23.4"
REA_VERSION="7.0.0"
JAVA_PACKAGE_VERSION="21.0.13.1"
JAVA_WHEEL="jdk4py-21.0.13.1-py3-none-manylinux_2_17_x86_64.whl"
JAVA_WHEEL_SHA256="0a33a1f5ebec0f92db30e5635c190ce25ab4dab94ac1cf97df24c08ce4158cbd"
APKTOOL_VERSION="2.9.3"
APKTOOL_PACKAGE_URL="https://registry.npmjs.org/@postar/apktool-node/-/apktool-node-0.3.4.tgz"
APKTOOL_PACKAGE_SHA256="e7883f755a23b0c96385961ac50a3977a8d47865f015237e0834144eaf0855a5"
APKTOOL_JAR_SHA256="7956eb04194300ce0d0a84ad18771eebc94b89fb8d1ddcce8ea4c056818646f4"

fail() { printf 'setup error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "required host command not found: $1"; }

fetch_verified() {
  local url="$1" destination="$2" expected="$3"
  if [[ -f "$destination" ]] && printf '%s  %s\n' "$expected" "$destination" | sha256sum -c - >/dev/null 2>&1; then
    return
  fi
  rm -f "$destination.part"
  curl --fail --location --proto '=https' --tlsv1.2 --retry 3 \
    --output "$destination.part" "$url"
  printf '%s  %s\n' "$expected" "$destination.part" | sha256sum -c - >/dev/null || {
    rm -f "$destination.part"
    fail "SHA-256 verification failed for $(basename "$destination")"
  }
  mv "$destination.part" "$destination"
}

[[ "$(uname -s)" == "Linux" ]] || fail "this bootstrap currently supports Linux x86_64"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "this bootstrap currently supports Linux x86_64" ;; esac
for command in curl npm python3 sha256sum tar; do need "$command"; done
python3 -m pip --version >/dev/null 2>&1 || fail "Python pip is required"
mkdir -p "$TOOLS" "$DOWNLOADS"

printf 'Installing npm tools (Node.js %s and REA %s)...\n' "$NODE_VERSION" "$REA_VERSION"
cd "$ROOT"
npm install --no-audit --no-fund
[[ "$("$ROOT/node_modules/node/bin/node" --version)" == "v$NODE_VERSION" ]] || \
  fail "local Node.js version mismatch"

printf 'Installing isolated Java %s runtime from the pinned PyPI wheel...\n' "$JAVA_PACKAGE_VERSION"
JAVA_WHEEL_PATH="$DOWNLOADS/$JAVA_WHEEL"
if [[ ! -f "$JAVA_WHEEL_PATH" ]] || ! printf '%s  %s\n' "$JAVA_WHEEL_SHA256" "$JAVA_WHEEL_PATH" | sha256sum -c - >/dev/null 2>&1; then
  rm -f "$JAVA_WHEEL_PATH"
  python3 -m pip download --no-deps --only-binary=:all: --dest "$DOWNLOADS" \
    "jdk4py==$JAVA_PACKAGE_VERSION"
  printf '%s  %s\n' "$JAVA_WHEEL_SHA256" "$JAVA_WHEEL_PATH" | sha256sum -c - >/dev/null || \
    fail "Java wheel SHA-256 verification failed"
fi
if [[ ! -x "$TOOLS/jdk4py/jdk4py/java-runtime/bin/java" ]]; then
  rm -rf "$TOOLS/jdk4py.new"
  python3 -m pip install --no-deps --target "$TOOLS/jdk4py.new" "$JAVA_WHEEL_PATH"
  rm -rf "$TOOLS/jdk4py"
  mv "$TOOLS/jdk4py.new" "$TOOLS/jdk4py"
fi
ln -sfn jdk4py/jdk4py/java-runtime "$TOOLS/java"

printf 'Installing verified Apktool %s payload...\n' "$APKTOOL_VERSION"
APKTOOL_PACKAGE="$DOWNLOADS/apktool-node-0.3.4.tgz"
APKTOOL_JAR="$TOOLS/apktool/apktool.jar"
fetch_verified "$APKTOOL_PACKAGE_URL" "$APKTOOL_PACKAGE" "$APKTOOL_PACKAGE_SHA256"
if [[ ! -f "$APKTOOL_JAR" ]] || ! printf '%s  %s\n' "$APKTOOL_JAR_SHA256" "$APKTOOL_JAR" | sha256sum -c - >/dev/null 2>&1; then
  mkdir -p "$TOOLS/apktool"
  rm -f "$APKTOOL_JAR.part"
  tar -xOzf "$APKTOOL_PACKAGE" package/lib/apktool.jar > "$APKTOOL_JAR.part"
  printf '%s  %s\n' "$APKTOOL_JAR_SHA256" "$APKTOOL_JAR.part" | sha256sum -c - >/dev/null || {
    rm -f "$APKTOOL_JAR.part"
    fail "extracted Apktool JAR SHA-256 verification failed"
  }
  mv "$APKTOOL_JAR.part" "$APKTOOL_JAR"
fi
actual_apktool_version="$("$TOOLS/java/bin/java" -jar "$APKTOOL_JAR" --version)"
[[ "$actual_apktool_version" == "$APKTOOL_VERSION" ]] || \
  fail "Apktool version mismatch: expected $APKTOOL_VERSION, got $actual_apktool_version"

chmod +x "$ROOT/bin/rea" "$ROOT/bin/apktool" \
  "$ROOT/scripts/setup-tools.sh" "$ROOT/scripts/doctor.sh"

cat <<EOF

Tool installation complete.
  REA:       $ROOT/bin/rea
  Apktool:   $ROOT/bin/apktool
  Java:      $ROOT/.tools/java

Run 'npm run doctor' to verify both requested tools and their integration.
Source 'scripts/activate.sh' to add the wrappers and Java to your current shell.
EOF
