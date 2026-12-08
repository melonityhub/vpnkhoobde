#!/usr/bin/env bash
# Source this file from Bash: source scripts/activate.sh
_TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export JAVA_HOME="$_TOOLKIT_ROOT/.tools/java"
export REA_APKTOOL_COMMAND="$_TOOLKIT_ROOT/bin/apktool"
export PATH="$_TOOLKIT_ROOT/.tools/java/bin:$_TOOLKIT_ROOT/bin:$PATH"
unset _TOOLKIT_ROOT
