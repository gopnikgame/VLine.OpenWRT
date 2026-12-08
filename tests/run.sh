#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
export LUA_BIN="${LUA_BIN:-lua}"

for suite in tests/*.test.lua; do
    "$LUA_BIN" "$suite"
done
"${NODE_BIN:-node}" --test tests/*.test.cjs
"${PYTHON_BIN:-python3}" -B -m unittest discover -s tests -p 'package_*.py'

if [ "${XRAY_PROTOCOL_LOOPBACK:-0}" = 1 ]; then
    : "${XRAY_BIN:?set XRAY_BIN to the pinned Linux Xray executable}"
    lua_path=$(command -v "$LUA_BIN")
    unshare --net "${PYTHON_BIN:-python3}" -B tests/server-protocols-loopback.py --lua "$lua_path" --xray "$XRAY_BIN"
    "${PYTHON_BIN:-python3}" -B tests/tunnel-profiles-loopback.py --lua "$lua_path" --xray "$XRAY_BIN"
fi
