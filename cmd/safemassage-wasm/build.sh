#!/usr/bin/env bash
# Project: Safe Massage
# Author:  AMISEF
# Company: AMISEF STUDIO
# License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
# Builds cmd/safemassage-wasm into a browser-loadable safemassage.wasm, plus the
# matching wasm_exec.js glue from the local Go install.
#
# Usage:
#   ./cmd/safemassage-wasm/build.sh [output-dir]
#
# Output (default output-dir: ./web/wasm):
#   safemassage.wasm
#   wasm_exec.js
set -euo pipefail

cd "$(dirname "$0")/../.."   # repo root

OUT_DIR="${1:-web/wasm}"
mkdir -p "$OUT_DIR"

# Optional: SAFEMASSAGE_VERSION=v1.2.3 ./build.sh — stamps SafeMassage.version()'s
# "version" field. Defaults to a short git describe, falling back to "dev"
# outside a git checkout (e.g. a release tarball with .git stripped).
VERSION="${SAFEMASSAGE_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"

echo "[*] Building safemassage.wasm (version: $VERSION) ..."
GOOS=js GOARCH=wasm go build -trimpath \
  -ldflags "-X github.com/AMISEF/safe-massage/internal/wasmbridge.buildVersion=$VERSION" \
  -o "$OUT_DIR/safemassage.wasm" ./cmd/safemassage-wasm

GOROOT="$(go env GOROOT)"
WASM_EXEC=""
for candidate in \
  "$GOROOT/lib/wasm/wasm_exec.js" \
  "$GOROOT/misc/wasm/wasm_exec.js"
do
  if [ -f "$candidate" ]; then
    WASM_EXEC="$candidate"
    break
  fi
done

if [ -z "$WASM_EXEC" ]; then
  echo "[!] Could not find wasm_exec.js under \$GOROOT ($GOROOT)." >&2
  echo "    Copy it manually from your Go installation into $OUT_DIR." >&2
  exit 1
fi

cp "$WASM_EXEC" "$OUT_DIR/wasm_exec.js"

echo "[+] Done. Output in $OUT_DIR/"
echo "    - safemassage.wasm"
echo "    - wasm_exec.js"
