#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
export LUA_BIN="${LUA_BIN:-lua}"

for suite in tests/*.test.lua; do
    "$LUA_BIN" "$suite"
done
"${NODE_BIN:-node}" --test tests/*.test.cjs
"${PYTHON_BIN:-python3}" -B -m unittest discover -s tests -p 'package_*.py'
