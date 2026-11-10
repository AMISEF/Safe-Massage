#!/usr/bin/env bash
# Project: Safe Massage
# Author:  AMISEF
# Company: AMISEF STUDIO
# License: Apache-2.0 — Copyright 2026 AMISEF STUDIO
#
# Builds the Safe Massage messenger:
#
#   1. the WebAssembly core   -> webapp/static/wasm/messenger.wasm
#   2. the matching JS loader -> webapp/static/wasm/wasm_exec.js
#   3. the server, with the web app embedded -> dist/safemassage-server[-<os>-<arch>]
#
# Usage:
#   scripts/build.sh                  # server for this machine
#   scripts/build.sh linux/amd64      # cross-compile for a server
#   scripts/build.sh linux/arm64
#
# Uses only vendored modules: no network access is needed.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${SAFEMASSAGE_VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w \
  -X github.com/AMISEF/safe-massage/internal/buildinfo.Version=$VERSION \
  -X github.com/AMISEF/safe-massage/internal/buildinfo.Commit=$COMMIT \
  -X github.com/AMISEF/safe-massage/internal/buildinfo.Date=$DATE"

export GOFLAGS="${GOFLAGS:--mod=vendor}"

echo "[*] WebAssembly core ($VERSION)"
mkdir -p webapp/static/wasm
GOOS=js GOARCH=wasm go build -trimpath -ldflags "$LDFLAGS" -o webapp/static/wasm/messenger.wasm ./cmd/messenger-wasm

# wasm_exec.js must come from the same Go release that built the .wasm.
GOROOT="$(go env GOROOT)"
for candidate in "$GOROOT/lib/wasm/wasm_exec.js" "$GOROOT/misc/wasm/wasm_exec.js"; do
  if [ -f "$candidate" ]; then cp "$candidate" webapp/static/wasm/wasm_exec.js; break; fi
done
[ -f webapp/static/wasm/wasm_exec.js ] || { echo "[!] wasm_exec.js not found under $GOROOT" >&2; exit 1; }

TARGET="${1:-}"
OUT="dist/safemassage-server"
if [ -n "$TARGET" ]; then
  export GOOS="${TARGET%/*}" GOARCH="${TARGET#*/}"
  OUT="dist/safemassage-server-$GOOS-$GOARCH"
fi
[ "${GOOS:-$(go env GOOS)}" = "windows" ] && OUT="$OUT.exe"

echo "[*] Server -> $OUT"
mkdir -p dist
CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$OUT" ./cmd/safemassage-server
echo "[+] Done."
