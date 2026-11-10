// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/AMISEF/safe-massage/internal/authproto"
	"github.com/AMISEF/safe-massage/internal/server/store"
)

// Envelope types. The server only checks that the value is one of these;
// what is inside is opaque to it.
const (
	envelopeOffer   = 1
	envelopeAnswer  = 2
	envelopeMessage = 3
)

// ── directory ────────────────────────────────────────────────────────────────

// GET /api/v1/users/search?q=prefix
func (s *Server) handleSearchUsers(w http.ResponseWriter, r *http.Request, u *store.User) error {
	if !s.limLookup.allow(u.ID) {
		return errRateLimited
	}
	q := r.URL.Query().Get("q")
	if len(q) > 0 && q[0] == '@' {
		q = q[1:]
	}
	// A minimum length keeps the directory from being listed wholesale.
	if len(q) < 3 || len(q) > 32 {
		return badRequest("search needs 3 to 32 characters")
	}
	found, err := s.store.SearchUsers(q, 20)
	if err != nil {
		return err
	}
	out := make([]userView, 0, len(found))
	for _, f := range found {
		if f.ID != u.ID {
			out = append(out, publicView(f))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
	return nil
}

func (s *Server) writeUser(w http.ResponseWriter, found *store.User, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return errStatus(http.StatusNotFound, "not_found", "no such account")
	}
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, publicView(found))
	return nil
}

// GET /api/v1/users/by-id/{id}
func (s *Server) handleUserByID(w http.ResponseWriter, r *http.Request, u *store.User) error {
	if !s.limLookup.allow(u.ID) {
		return errRateLimited
	}
	id := r.PathValue("id")
	if !authproto.ValidPeerID(id) {
		return badRequest("not a valid peer ID")
	}
	found, err := s.store.User(id)
	return s.writeUser(w, found, err)
}

// GET /api/v1/users/by-username/{name}
func (s *Server) handleUserByUsername(w http.ResponseWriter, r *http.Request, u *store.User) error {
	if !s.limLookup.allow(u.ID) {
		return errRateLimited
	}
	name, bad := normalizeUsername(r.PathValue("name"))
	if bad != nil {
		return errStatus(http.StatusNotFound, "not_found", "no such account")
	}
	found, err := s.store.UserByUsername(name)
	return s.writeUser(w, found, err)
}

// POST /api/v1/presence { peers: [...] } → { online: { id: bool } }
func (s *Server) handlePresence(w http.ResponseWriter, r *http.Request, u *store.User) error {
	deadlines(w, 15*time.Second, 15*time.Second)
	if !s.limLookup.allow(u.ID) {
		return errRateLimited
	}
	var req struct {
		Peers []string `json:"peers"`
	}
	if err := readJSON(w, r, 64<<10, &req); err != nil {
		return err
	}
	if len(req.Peers) > 200 {
		return badRequest("at most 200 peers per request")
	}
	online := make(map[string]bool, len(req.Peers))
	for _, id := range req.Peers {
		if !authproto.ValidPeerID(id) {
			continue
		}
		// An account that opted out is reported offline, as is an unknown one.
		peer, err := s.store.User(id)
		online[id] = err == nil && peer.SharePresence && s.hub.online(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"online": online})
	return nil
}

// ── envelopes ────────────────────────────────────────────────────────────────

// POST /api/v1/envelopes { to, type, id, body }
//
// Stores one opaque envelope for the recipient. id is a random 16-byte value
// chosen by the client; resubmitting the same (sender, recipient, id) is
// accepted without storing it twice, which makes retries safe.
func (s *Server) handleSend(w http.ResponseWriter, r *http.Request, u *store.User) error {
	deadlines(w, 30*time.Second, 15*time.Second)
	if !s.limSend.allow(u.ID) {
		return errRateLimited
	}
	var req struct {
		To   string `json:"to"`
		Type uint8  `json:"type"`
		ID   []byte `json:"id"`
		Body []byte `json:"body"`
	}
	// Base64 inflates the body by a third; allow for that plus the fields.
	if err := readJSON(w, r, int64(s.cfg.MaxEnvelopeBytes)*4/3+1024, &req); err != nil {
		return err
	}
	switch {
	case !authproto.ValidPeerID(req.To):
		return badRequest("to is not a valid peer ID")
	case req.To == u.ID:
		return badRequest("cannot send to yourself")
	case req.Type < envelopeOffer || req.Type > envelopeMessage:
		return badRequest("unknown envelope type")
	case len(req.ID) != 16:
		return badRequest("id must be 16 bytes")
	case len(req.Body) == 0:
		return badRequest("body is empty")
	case len(req.Body) > s.cfg.MaxEnvelopeBytes:
		return errStatus(http.StatusRequestEntityTooLarge, "too_large", "the envelope is too large")
	}

	key := u.ID + "|" + req.To + "|" + string(req.ID)
	if !s.limPair.allow(u.ID + "|" + req.To) {
		return errRateLimited
	}
	if !s.dedupe.add(key) {
		writeJSON(w, http.StatusAccepted, map[string]any{"duplicate": true})
		return nil
	}
	_, err := s.store.Enqueue(req.To, &store.Envelope{
		From: u.ID, Type: req.Type, Time: s.now().UnixMilli(), Body: req.Body,
	})
	if err != nil {
		s.dedupe.remove(key) // it was not stored; a retry must be allowed through
		switch {
		case errors.Is(err, store.ErrNotFound):
			return errStatus(http.StatusNotFound, "unknown_recipient", "the recipient has no account on this server")
		case errors.Is(err, store.ErrMailboxFull):
			return errStatus(http.StatusInsufficientStorage, "mailbox_full", "the recipient's mailbox is full")
		}
		return err
	}
	s.hub.notify(req.To)
	writeJSON(w, http.StatusAccepted, map[string]any{})
	return nil
}

type envelopeView struct {
	Seq  uint64 `json:"seq"`
	From string `json:"from"`
	Type uint8  `json:"type"`
	Time int64  `json:"ts"`
	Body []byte `json:"body"`
}

const (
	syncMaxWait     = 30 * time.Second
	syncMaxCount    = 100
	syncMaxBytes    = 2 << 20
	syncDefaultWait = 25 * time.Second
)

// GET /api/v1/sync?device=…&ack=N&wait=S
//
// Returns envelopes with seq > ack and any pending signals; if there is
// nothing, the request is held for up to `wait` seconds. `ack` also deletes
// everything up to and including that sequence number: the client states
// that it has processed and persisted those envelopes.
//
// One device at a time: a sync from a different device displaces the
// previous one, which receives 409 "replaced". Two devices sharing one
// ratchet state would corrupt it.
func (s *Server) handleSync(w http.ResponseWriter, r *http.Request, u *store.User) error {
	q := r.URL.Query()
	device := q.Get("device")
	if len(device) < 8 || len(device) > 64 {
		return badRequest("device must be 8 to 64 characters")
	}
	var ack uint64
	if v := q.Get("ack"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return badRequest("ack must be a sequence number")
		}
		ack = n
	}
	wait := syncDefaultWait
	if v := q.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return badRequest("wait must be a number of seconds")
		}
		wait = min(time.Duration(n)*time.Second, syncMaxWait)
	}
	deadlines(w, 0, wait+20*time.Second)

	if err := s.store.Ack(u.ID, ack); err != nil {
		return err
	}

	waiter := s.hub.attach(u.ID, device)
	defer s.hub.detach(u.ID, waiter)

	timer := time.NewTimer(wait)
	defer timer.Stop()

	for {
		envelopes, err := s.store.Fetch(u.ID, ack, syncMaxCount, syncMaxBytes)
		if err != nil {
			return err
		}
		signals := s.hub.takeSignals(waiter)
		if len(envelopes) > 0 || len(signals) > 0 {
			writeSync(w, envelopes, signals)
			return nil
		}

		select {
		case <-waiter.wake:
			// Something arrived (or may have): look again.
		case <-waiter.replaced:
			return errStatus(http.StatusConflict, "replaced", "this account is now open on another device")
		case <-timer.C:
			writeSync(w, nil, nil)
			return nil
		case <-r.Context().Done():
			return r.Context().Err()
		case <-s.stop:
			writeSync(w, nil, nil)
			return nil
		}
	}
}

func writeSync(w http.ResponseWriter, envelopes []*store.Envelope, signals []Signal) {
	views := make([]envelopeView, len(envelopes))
	for i, e := range envelopes {
		views[i] = envelopeView{Seq: e.Seq, From: e.From, Type: e.Type, Time: e.Time, Body: e.Body}
	}
	if signals == nil {
		signals = []Signal{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"envelopes":  views,
		"signals":    signals,
		"serverTime": time.Now().UnixMilli(),
	})
}

// POST /api/v1/signals { to, kind } — relay an ephemeral signal. Delivered
// only if the recipient is connected right now; never stored.
func (s *Server) handleSignal(w http.ResponseWriter, r *http.Request, u *store.User) error {
	deadlines(w, 15*time.Second, 15*time.Second)
	if !s.limSignal.allow(u.ID) {
		return errRateLimited
	}
	var req struct {
		To   string `json:"to"`
		Kind string `json:"kind"`
	}
	if err := readJSON(w, r, smallBody, &req); err != nil {
		return err
	}
	if !authproto.ValidPeerID(req.To) || req.To == u.ID {
		return badRequest("to is not a valid peer ID")
	}
	if req.Kind != "typing" && req.Kind != "idle" {
		return badRequest("unknown signal kind")
	}
	s.hub.signal(req.To, Signal{From: u.ID, Kind: req.Kind, Time: s.now().UnixMilli()})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ── attachments ──────────────────────────────────────────────────────────────

// POST /api/v1/blobs (raw body) → { id, size }
//
// Stores an encrypted attachment. The client encrypts it under a fresh key
// before upload and shares the key only inside an end-to-end encrypted
// message, so what arrives here is ciphertext the server cannot open.
func (s *Server) handleBlobUpload(w http.ResponseWriter, r *http.Request, u *store.User) error {
	deadlines(w, 10*time.Minute, 30*time.Second)
	if !s.limUpload.allow(u.ID) {
		return errRateLimited
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		return errStatus(http.StatusUnsupportedMediaType, "bad_content_type", "send application/octet-stream")
	}
	limit := min(s.cfg.MaxBlobBytes, s.uploads.remaining(u.ID))
	if limit <= 0 || r.ContentLength > s.uploads.remaining(u.ID) {
		return errStatus(http.StatusTooManyRequests, "quota_exceeded", "daily upload quota reached")
	}
	if r.ContentLength > s.cfg.MaxBlobBytes {
		return errStatus(http.StatusRequestEntityTooLarge, "too_large", "the attachment is too large")
	}
	id, size, err := s.store.PutBlob(u.ID, io.LimitReader(r.Body, limit+1), limit)
	if errors.Is(err, store.ErrBlobTooLarge) {
		return errStatus(http.StatusRequestEntityTooLarge, "too_large", "the attachment is too large")
	}
	if err != nil {
		return err
	}
	s.uploads.spend(u.ID, size)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "size": size})
	return nil
}

// GET /api/v1/blobs/{id}
//
// Any signed-in account that knows the 256-bit ID may fetch the blob; the
// ID is shared only inside encrypted messages, and the content is useless
// without the key that travels with it.
func (s *Server) handleBlobDownload(w http.ResponseWriter, r *http.Request, u *store.User) error {
	deadlines(w, 0, 10*time.Minute)
	f, meta, err := s.store.OpenBlob(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		return errStatus(http.StatusNotFound, "not_found", "no such attachment (it may have expired)")
	}
	if err != nil {
		return err
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	http.ServeContent(w, r, "", time.Unix(meta.Created, 0), f)
	return nil
}
