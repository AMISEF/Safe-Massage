// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

//go:build js && wasm

// Command messenger-wasm is the cryptographic core of the Safe Massage web
// messenger, compiled to WebAssembly. It exposes the `SafeMassageCore`
// JavaScript global (see internal/webbridge) and nothing else: no network
// code and no storage code are linked in.
//
// Build (normally via scripts/build.sh or scripts/build.ps1):
//
//	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" \
//	    -o webapp/static/wasm/messenger.wasm ./cmd/messenger-wasm
package main

import (
	"syscall/js"

	"github.com/AMISEF/safe-massage/internal/webbridge"
)

func main() {
	webbridge.Register()

	// Tell the page the API is installed, then stay alive: all work happens
	// in the callbacks registered above.
	if ready := js.Global().Get("__safeMassageCoreReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {}
}
