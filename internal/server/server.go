// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Package server is the Safe Massage messenger server: it serves the web
// app, keeps the account directory, and relays opaque envelopes between
// accounts.
//
// Trust model — the server is a courier, not a participant:
//
//   - it never holds a key that decrypts anything; envelopes and attachments
//     arrive encrypted and leave unchanged
//   - it authenticates accounts by a hybrid signature over a challenge and
//     stores no password
//   - what it necessarily learns is metadata: which account sends to which,
//     when, and roughly how much
//
// Layout:
//
//	config.go      configuration and its environment variables
//	server.go      wiring, routes, background maintenance
//	httpx.go       JSON/error plumbing, auth, security headers, access log
//	token.go       stateless challenges and bearer tokens
//	hub.go         long-poll wake-ups, ephemeral signals, presence
//	ratelimit.go   token buckets, upload quota, idempotency cache
//	handlers_*.go  one file per API area
//	static.go      the embedded web app
//	store/         bbolt persistence
package server

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/AMISEF/safe-massage/internal/server/store"
)

// Server is the messenger server. Create it with New, mount Handler, and
// Close it on shutdown.
type Server struct {
	cfg    Config
	store  *store.Store
	signer *signer
	hub    *hub
	log    *slog.Logger
	now    func() time.Time
	static http.Handler

	limAuth     *limiter // challenge + login, per client address
	limRegister *limiter // account creation, per client address
	limSend     *limiter // envelopes, per account
	limLookup   *limiter // directory queries, per account
	limSignal   *limiter // typing signals, per account
	limUpload   *limiter // attachment uploads, per account
	uploads     *quota   // attachment bytes per account per day
	limPair     *limiter // envelopes, per sender→recipient pair
	dedupe      *seenSet // envelope idempotency
	usedProofs  *seenSet // login challenges already redeemed

	stop chan struct{}
	wg   sync.WaitGroup
}

// New opens the store under cfg.DataDir and builds the server. webFS is the
// web app (see webapp.Static); it is ignored when cfg.WebDir is set.
func New(cfg Config, webFS fs.FS, logger *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = newLogger(os.Stdout)
	}
	st, err := store.Open(cfg.DataDir, store.Limits{
		MailboxMaxEnvelopes: cfg.MailboxMaxEnvelopes,
		MailboxMaxBytes:     cfg.MailboxMaxBytes,
	})
	if err != nil {
		return nil, err
	}
	secret, err := st.Secret()
	if err != nil {
		st.Close()
		return nil, err
	}

	now := time.Now
	s := &Server{
		cfg:    cfg,
		store:  st,
		signer: &signer{secret: secret, now: now},
		hub:    newHub(now),
		log:    logger,
		now:    now,

		limAuth:     newLimiter(0.5, 30, now),
		limRegister: newLimiter(1.0/600, 6, now),
		limSend:     newLimiter(30, 300, now),
		limLookup:   newLimiter(5, 40, now),
		limSignal:   newLimiter(2, 20, now),
		limUpload:   newLimiter(0.5, 20, now),
		uploads:     newQuota(cfg.DailyUploadBytes, 24*time.Hour, now),
		// One account may not flood another's mailbox (5 000 envelopes)
		// on its own: after a burst it is held to one envelope a second.
		limPair:    newLimiter(1, 120, now),
		dedupe:     newSeenSet(50_000),
		usedProofs: newSeenSet(100_000),

		stop: make(chan struct{}),
	}

	if cfg.WebDir != "" {
		s.static = devStatic(cfg.WebDir)
	} else {
		if webFS == nil {
			st.Close()
			return nil, errors.New("no web app to serve")
		}
		if s.static, err = embeddedStatic(webFS); err != nil {
			st.Close()
			return nil, err
		}
	}

	s.wg.Add(1)
	go s.maintain()
	return s, nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("GET /api/v1/config", s.handle(s.handleConfig))
	mux.HandleFunc("GET /api/v1/usernames/{name}", s.handle(s.handleUsernameAvailable))
	mux.HandleFunc("POST /api/v1/auth/challenge", s.handle(s.handleChallenge))
	mux.HandleFunc("POST /api/v1/auth/login", s.handle(s.handleLogin))
	mux.HandleFunc("POST /api/v1/auth/register", s.handle(s.handleRegister))
	mux.HandleFunc("POST /api/v1/auth/revoke", s.authed(s.handleRevoke))

	mux.HandleFunc("GET /api/v1/me", s.authed(s.handleMe))
	mux.HandleFunc("PATCH /api/v1/me", s.authed(s.handleUpdateMe))
	mux.HandleFunc("DELETE /api/v1/me", s.authed(s.handleDeleteMe))

	mux.HandleFunc("GET /api/v1/users/search", s.authed(s.handleSearchUsers))
	mux.HandleFunc("GET /api/v1/users/by-id/{id}", s.authed(s.handleUserByID))
	mux.HandleFunc("GET /api/v1/users/by-username/{name}", s.authed(s.handleUserByUsername))
	mux.HandleFunc("POST /api/v1/presence", s.authed(s.handlePresence))

	mux.HandleFunc("POST /api/v1/envelopes", s.authed(s.handleSend))
	mux.HandleFunc("GET /api/v1/sync", s.authed(s.handleSync))
	mux.HandleFunc("POST /api/v1/signals", s.authed(s.handleSignal))

	mux.HandleFunc("POST /api/v1/blobs", s.authed(s.handleBlobUpload))
	mux.HandleFunc("GET /api/v1/blobs/{id}", s.authed(s.handleBlobDownload))

	// Unknown API paths are JSON 404s, not the web app's index page.
	mux.HandleFunc("/api/", s.handle(func(w http.ResponseWriter, r *http.Request) error {
		return errStatus(http.StatusNotFound, "not_found", "no such endpoint")
	}))

	mux.Handle("/", s.static)

	return s.securityHeaders(s.accessLog(mux))
}

// HTTPServer returns an http.Server configured for this handler. Per-request
// deadlines are set by the handlers themselves (see deadlines); the server
// only bounds header reads and idle connections.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// Run serves until ctx is cancelled, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	srv := s.HTTPServer()
	errc := make(chan error, 1)
	go func() {
		if s.cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(s.cfg.TLSCert, s.cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	if s.cfg.PublicOrigin == "" && !loopbackAddr(s.cfg.Addr) {
		s.log.Warn("SAFEMASSAGE_PUBLIC_ORIGIN is not set: login signatures are bound to whatever host each request names. Set it to the https:// address of this site before opening it to the internet.")
	}
	s.log.Info("listening", "addr", s.cfg.Addr, "tls", s.cfg.TLSCert != "",
		"origin", s.cfg.PublicOrigin, "registration", s.cfg.Registration, "accounts", s.store.CountUsers())

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Held polls would keep Shutdown waiting; closing stop releases them.
	close(s.stop)
	err := srv.Shutdown(shutdownCtx)
	s.wg.Wait()
	if cerr := s.store.Close(); err == nil {
		err = cerr
	}
	return err
}

// Close stops background work and closes the store. Use it when the server
// was mounted with Handler instead of Run (tests).
func (s *Server) Close() error {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	s.wg.Wait()
	return s.store.Close()
}

// maintain runs periodic housekeeping until the server stops.
func (s *Server) maintain() {
	defer s.wg.Done()
	sweep := time.NewTicker(10 * time.Minute)
	expire := time.NewTicker(time.Hour)
	defer sweep.Stop()
	defer expire.Stop()

	s.expire() // catch up on anything that expired while the server was down
	for {
		select {
		case <-s.stop:
			return
		case <-sweep.C:
			for _, l := range []*limiter{s.limAuth, s.limRegister, s.limSend, s.limPair, s.limLookup, s.limSignal, s.limUpload} {
				l.sweep()
			}
			s.uploads.sweep()
			s.hub.sweep()
		case <-expire.C:
			s.expire()
		}
	}
}

// expire removes envelopes and attachments past their retention period.
// Undelivered ciphertext is not kept forever.
func (s *Server) expire() {
	now := s.now()
	envelopes, err := s.store.ExpireEnvelopes(now.Add(-s.cfg.EnvelopeTTL).UnixMilli())
	if err != nil {
		s.log.Error("expire envelopes", "err", err)
	}
	blobs, err := s.store.ExpireBlobs(now.Add(-s.cfg.BlobTTL).Unix())
	if err != nil {
		s.log.Error("expire attachments", "err", err)
	}
	if envelopes > 0 || blobs > 0 {
		s.log.Info("expired", "envelopes", envelopes, "attachments", blobs)
	}
}

// loopbackAddr reports whether a listen address only accepts local
// connections (development).
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
