// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/AMISEF/safe-massage/internal/server/store"
)

// apiError is the error shape every endpoint returns:
//
//	{ "error": { "code": "username_taken", "message": "…" } }
//
// Clients branch on code; message is for humans and logs.
type apiError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *apiError) Error() string { return e.Message }

func errStatus(status int, code, message string) *apiError {
	return &apiError{Status: status, Code: code, Message: message}
}

var (
	errUnauthorized = errStatus(http.StatusUnauthorized, "unauthorized", "sign in again")
	errRateLimited  = errStatus(http.StatusTooManyRequests, "rate_limited", "too many requests, slow down")
	errBadRequest   = errStatus(http.StatusBadRequest, "bad_request", "the request is malformed")
)

func badRequest(message string) *apiError {
	return errStatus(http.StatusBadRequest, "bad_request", message)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// writeError reports err to the client. Anything that is not an apiError is
// an internal failure: it is logged, and the client gets a generic message
// so internals never leak into responses.
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			ae = errStatus(http.StatusRequestEntityTooLarge, "too_large", "the request body is too large")
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return // the client went away; nothing to say
		default:
			s.log.Error("request failed", "path", r.URL.Path, "err", err)
			ae = errStatus(http.StatusInternalServerError, "internal", "internal server error")
		}
	}
	writeJSON(w, ae.Status, map[string]any{"error": ae})
}

// readJSON decodes a single JSON object of at most limit bytes into v.
// Unknown fields are rejected so a typo in a client is an error, not a
// silently ignored setting.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return errStatus(http.StatusUnsupportedMediaType, "bad_content_type", "send application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return err
		}
		return badRequest("the request body is not valid JSON for this endpoint")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return badRequest("the request body must be a single JSON object")
	}
	return nil
}

// handler is an HTTP handler that reports failure by returning an error.
type handler func(w http.ResponseWriter, r *http.Request) error

func (s *Server) handle(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			s.writeError(w, r, err)
		}
	}
}

type ctxKey int

const userKey ctxKey = 1

// authed wraps a handler that requires a signed-in account.
func (s *Server) authed(h func(w http.ResponseWriter, r *http.Request, u *store.User) error) http.HandlerFunc {
	return s.handle(func(w http.ResponseWriter, r *http.Request) error {
		u, err := s.authenticate(r)
		if err != nil {
			return err
		}
		return h(w, r, u)
	})
}

func (s *Server) authenticate(r *http.Request) (*store.User, error) {
	header := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return nil, errUnauthorized
	}
	peerID, epoch, err := s.signer.parseToken(strings.TrimSpace(token))
	if err != nil {
		return nil, errUnauthorized
	}
	u, err := s.store.User(peerID)
	if err != nil || u.TokenEpoch != epoch {
		// Account deleted, or every session was signed out.
		return nil, errUnauthorized
	}
	return u, nil
}

// clientIP returns the address rate limits are keyed on. Behind N trusted
// proxies the client is the Nth entry from the right of X-Forwarded-For;
// anything further left was supplied by the client and cannot be trusted.
func (s *Server) clientIP(r *http.Request) string {
	if hops := s.cfg.TrustedProxyHops; hops > 0 {
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if idx := len(parts) - hops; idx >= 0 {
			if addr, err := netip.ParseAddr(strings.TrimSpace(parts[idx])); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// resolveOrigin decides which origin a login signature must be bound to.
// With a configured public origin it must match exactly. Without one (local
// use) the claimed origin is accepted only if it names the host this request
// was sent to.
func (s *Server) resolveOrigin(r *http.Request, claimed string) (string, bool) {
	if s.cfg.PublicOrigin != "" {
		return s.cfg.PublicOrigin, claimed == s.cfg.PublicOrigin
	}
	u, err := url.Parse(claimed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	return u.Scheme + "://" + u.Host, strings.EqualFold(u.Host, r.Host) && claimed == u.Scheme+"://"+u.Host
}

// deadlines sets how long this request may take to read and to answer.
// The server has no global timeouts because its requests differ too much
// (a JSON call, a held poll, a large upload); each handler sets its own.
//
// read must be 0 for requests without a body (GET): once the body is done,
// net/http runs a background read to notice a client hanging up, and moving
// the read deadline interrupts it, which cancels the request's context. A
// held poll then ended within a millisecond with nothing written.
func deadlines(w http.ResponseWriter, read, write time.Duration) {
	rc := http.NewResponseController(w)
	now := time.Now()
	if read > 0 {
		rc.SetReadDeadline(now.Add(read))
	}
	rc.SetWriteDeadline(now.Add(write))
}

// ── middleware ───────────────────────────────────────────────────────────────

// contentSecurityPolicy is strict on purpose: the page handles private keys.
// Scripts load only from this origin, nothing inline runs, and the page can
// talk to this origin only. 'wasm-unsafe-eval' permits compiling the
// WebAssembly core and nothing else.
const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'self' 'wasm-unsafe-eval'; " +
	"style-src 'self'; " +
	"img-src 'self' blob: data:; " +
	"media-src 'self' blob:; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"manifest-src 'self'; " +
	"worker-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
	// The app never parses HTML from strings; Trusted Types makes that a
	// guarantee in Chromium instead of a convention.
	"require-trusted-types-for 'script'; trusted-types 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if r.TLS != nil || strings.HasPrefix(s.cfg.PublicOrigin, "https://") {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the response status for the access log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer (deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs one line per API request. It records the route pattern,
// never the concrete path, query, client address or any header: the server
// should not accumulate a log of who talked to whom.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", "route", r.Pattern, "panic", rec, "stack", string(debug.Stack()))
				if sw.status == 0 {
					writeJSON(sw, http.StatusInternalServerError,
						map[string]any{"error": errStatus(500, "internal", "internal server error")})
				}
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				s.log.Info("request",
					"method", r.Method, "route", r.Pattern, "status", sw.status,
					"ms", time.Since(start).Milliseconds())
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

// logger returns a JSON logger for the server.
func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}
