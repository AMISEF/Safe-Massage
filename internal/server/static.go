// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

func init() {
	// Not every platform's MIME table knows these, and browsers refuse to
	// stream-compile WebAssembly served with the wrong type.
	mime.AddExtensionType(".wasm", "application/wasm")
	mime.AddExtensionType(".js", "text/javascript; charset=utf-8")
	mime.AddExtensionType(".mjs", "text/javascript; charset=utf-8")
	mime.AddExtensionType(".css", "text/css; charset=utf-8")
	mime.AddExtensionType(".svg", "image/svg+xml")
	mime.AddExtensionType(".webmanifest", "application/manifest+json")
}

// asset is one file of the web app, prepared once at start-up.
type asset struct {
	contentType string
	etag        string
	plain       []byte
	gzipped     []byte // nil when compression does not pay off
}

// embeddedStatic serves the web app from an fs.FS (the copy embedded in the
// binary). Files are read, hashed and compressed once; requests are then
// answered from memory.
//
// Caching is validation-based ("no-cache" + ETag): the browser keeps a copy
// but asks before using it. For an application that handles keys, a user
// must never be stuck on stale code after an update, and the conditional
// request is cheap.
func embeddedStatic(root fs.FS) (http.Handler, error) {
	assets := make(map[string]*asset)
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(root, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		a := &asset{
			contentType: contentTypeFor(p),
			etag:        `"` + hex.EncodeToString(sum[:12]) + `"`,
			plain:       data,
		}
		if compressible(p) && len(data) > 512 {
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			zw.Write(data)
			zw.Close()
			if buf.Len() < len(data)*9/10 {
				a.gzipped = buf.Bytes()
			}
		}
		assets["/"+p] = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	if assets["/index.html"] == nil {
		return nil, fs.ErrNotExist
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p := path.Clean(r.URL.Path)
		if p == "/" {
			p = "/index.html"
		}
		a := assets[p]
		if a == nil {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", a.contentType)
		h.Set("ETag", a.etag)
		h.Set("Cache-Control", "no-cache")
		h.Set("Vary", "Accept-Encoding")
		if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, a.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		body := a.plain
		if a.gzipped != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h.Set("Content-Encoding", "gzip")
			body = a.gzipped
		}
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			return
		}
		w.Write(body)
	}), nil
}

// devStatic serves the web app straight from a directory, uncached, so
// edits show up on reload.
func devStatic(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		files.ServeHTTP(w, r)
	})
}

func contentTypeFor(p string) string {
	if ct := mime.TypeByExtension(path.Ext(p)); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

func compressible(p string) bool {
	switch path.Ext(p) {
	case ".html", ".js", ".mjs", ".css", ".svg", ".json", ".webmanifest", ".wasm", ".txt":
		return true
	}
	return false
}
