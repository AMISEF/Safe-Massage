// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Package webapp embeds the web messenger (HTML, CSS, JavaScript and the
// WebAssembly core) so the server ships as a single binary.
//
// static/wasm/ is build output: run scripts/build.sh (or build.ps1) before
// building the server, otherwise the binary serves a page without its
// cryptographic core.
package webapp

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var files embed.FS

// Static returns the web app rooted at its index.html.
func Static() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // the directory is embedded at compile time
	}
	return sub
}

// HasCore reports whether the WebAssembly core was present at build time.
func HasCore() bool {
	_, err := fs.Stat(files, "static/wasm/messenger.wasm")
	return err == nil
}
