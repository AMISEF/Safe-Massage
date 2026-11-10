// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Command safemassage-server runs the Safe Massage web messenger: it serves
// the web app, keeps the account directory and relays end-to-end encrypted
// envelopes. See docs/messenger.md for the design and docs/deploy.md for
// running it behind a domain.
//
// Configuration comes from SAFEMASSAGE_* environment variables (see
// internal/server/config.go); the flags below override the common ones.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/AMISEF/safe-massage/internal/buildinfo"
	"github.com/AMISEF/safe-massage/internal/server"
	"github.com/AMISEF/safe-massage/webapp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "safemassage-server:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := server.ConfigFromEnv()
	if err != nil {
		return err
	}

	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "listen address")
	flag.StringVar(&cfg.DataDir, "data", cfg.DataDir, "data directory (database and attachments)")
	flag.StringVar(&cfg.PublicOrigin, "origin", cfg.PublicOrigin, "public origin, e.g. https://chat.example.com")
	flag.StringVar(&cfg.Registration, "registration", cfg.Registration, "open, invite or closed")
	flag.StringVar(&cfg.WebDir, "web", cfg.WebDir, "serve the web app from this directory instead of the embedded copy")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("safemassage-server", buildinfo.String())
		return nil
	}
	if cfg.WebDir == "" && !webapp.HasCore() {
		return errors.New("this binary was built without the WebAssembly core; run scripts/build.sh first, or pass -web")
	}

	srv, err := server.New(cfg, webapp.Static(), nil)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
