// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Registration modes.
const (
	RegistrationOpen   = "open"   // anyone may create an account
	RegistrationInvite = "invite" // an invite code is required
	RegistrationClosed = "closed" // no new accounts
)

// Config is the server configuration. Every field has a working default
// except where noted; see ConfigFromEnv for the environment variables.
type Config struct {
	// Addr is the listen address.
	Addr string
	// DataDir holds the database and attachments.
	DataDir string
	// PublicOrigin is the origin users reach the site at, e.g.
	// "https://chat.example.com". Login signatures are bound to it. When
	// empty the server accepts the origin of the request's own Host, which
	// is fine for local use; set it in production.
	PublicOrigin string
	// Registration is one of the Registration* modes.
	Registration string
	// InviteCode is required for RegistrationInvite.
	InviteCode string
	// TrustedProxyHops is the number of reverse proxies in front of the
	// server whose X-Forwarded-For entries can be trusted (0 = use the
	// socket address). Rate limits are per client address, so this must
	// match the deployment or every client shares one bucket.
	TrustedProxyHops int

	MaxEnvelopeBytes    int
	MaxBlobBytes        int64
	MailboxMaxEnvelopes int
	MailboxMaxBytes     int64
	DailyUploadBytes    int64
	EnvelopeTTL         time.Duration
	BlobTTL             time.Duration
	TokenTTL            time.Duration

	// TLSCert/TLSKey enable HTTPS directly. Leave empty when a reverse
	// proxy terminates TLS (the usual setup).
	TLSCert string
	TLSKey  string

	// WebDir serves the web app from disk instead of the copy embedded in
	// the binary (for development).
	WebDir string
}

// DefaultConfig returns the defaults.
func DefaultConfig() Config {
	return Config{
		Addr:                ":8080",
		DataDir:             "./data",
		Registration:        RegistrationOpen,
		MaxEnvelopeBytes:    256 << 10,
		MaxBlobBytes:        26 << 20,
		MailboxMaxEnvelopes: 5000,
		MailboxMaxBytes:     64 << 20,
		DailyUploadBytes:    256 << 20,
		EnvelopeTTL:         30 * 24 * time.Hour,
		BlobTTL:             30 * 24 * time.Hour,
		TokenTTL:            30 * 24 * time.Hour,
	}
}

// ConfigFromEnv overlays SAFEMASSAGE_* environment variables on the defaults.
func ConfigFromEnv() (Config, error) {
	c := DefaultConfig()
	var errs []error

	str := func(name string, dst *string) {
		if v, ok := os.LookupEnv("SAFEMASSAGE_" + name); ok {
			*dst = strings.TrimSpace(v)
		}
	}
	integer := func(name string, set func(int64)) {
		v, ok := os.LookupEnv("SAFEMASSAGE_" + name)
		if !ok || strings.TrimSpace(v) == "" {
			return
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			errs = append(errs, fmt.Errorf("SAFEMASSAGE_%s: %q is not a non-negative integer", name, v))
			return
		}
		set(n)
	}

	str("ADDR", &c.Addr)
	str("DATA_DIR", &c.DataDir)
	str("PUBLIC_ORIGIN", &c.PublicOrigin)
	str("REGISTRATION", &c.Registration)
	str("INVITE_CODE", &c.InviteCode)
	str("TLS_CERT", &c.TLSCert)
	str("TLS_KEY", &c.TLSKey)
	str("WEB_DIR", &c.WebDir)
	integer("TRUSTED_PROXY_HOPS", func(n int64) { c.TrustedProxyHops = int(n) })
	integer("MAX_ENVELOPE_BYTES", func(n int64) { c.MaxEnvelopeBytes = int(n) })
	integer("MAX_BLOB_BYTES", func(n int64) { c.MaxBlobBytes = n })
	integer("MAILBOX_MAX_ENVELOPES", func(n int64) { c.MailboxMaxEnvelopes = int(n) })
	integer("MAILBOX_MAX_BYTES", func(n int64) { c.MailboxMaxBytes = n })
	integer("DAILY_UPLOAD_BYTES", func(n int64) { c.DailyUploadBytes = n })
	integer("ENVELOPE_TTL_HOURS", func(n int64) { c.EnvelopeTTL = time.Duration(n) * time.Hour })
	integer("BLOB_TTL_HOURS", func(n int64) { c.BlobTTL = time.Duration(n) * time.Hour })

	if err := c.Validate(); err != nil {
		errs = append(errs, err)
	}
	return c, errors.Join(errs...)
}

// Validate normalises and checks the configuration.
func (c *Config) Validate() error {
	c.PublicOrigin = strings.TrimRight(c.PublicOrigin, "/")
	if c.PublicOrigin != "" {
		u, err := url.Parse(c.PublicOrigin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" {
			return fmt.Errorf("public origin %q must look like https://chat.example.com", c.PublicOrigin)
		}
	}
	switch c.Registration {
	case RegistrationOpen, RegistrationClosed:
	case RegistrationInvite:
		if len(c.InviteCode) < 8 {
			return errors.New("invite registration needs an invite code of at least 8 characters")
		}
	default:
		return fmt.Errorf("registration mode %q is not one of open, invite, closed", c.Registration)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("TLS needs both a certificate and a key")
	}
	if c.MaxEnvelopeBytes < 16<<10 {
		return errors.New("envelope limit is too small to carry a handshake")
	}
	if c.MaxBlobBytes < 1<<10 || c.MailboxMaxEnvelopes < 1 || c.MailboxMaxBytes < int64(c.MaxEnvelopeBytes) {
		return errors.New("storage limits are too small")
	}
	if c.EnvelopeTTL < time.Hour || c.BlobTTL < time.Hour {
		return errors.New("retention periods must be at least one hour")
	}
	return nil
}
