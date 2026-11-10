// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/AMISEF/safe-massage/internal/messenger"
)

// testServer starts a server on a temp dir with a minimal web app.
func testServer(t *testing.T, mutate func(*Config)) (*Server, *httptest.Server) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	if mutate != nil {
		mutate(&cfg)
	}
	web := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>test</title>")}}
	srv, err := New(cfg, web, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		srv.Close()
	})
	return srv, ts
}

// client is one browser: an account plus its session token.
type client struct {
	t       *testing.T
	base    string
	account *messenger.Account
	token   string
	device  string
	ack     uint64
}

func newClient(t *testing.T, base string) *client {
	t.Helper()
	a, err := messenger.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	dev := make([]byte, 8)
	rand.Read(dev)
	return &client{t: t, base: base, account: a, device: fmt.Sprintf("dev-%x", dev)}
}

// call performs a JSON request and decodes the response into out (if not
// nil). It returns the status code and, for errors, the error code.
func (c *client) call(method, path string, body, out any) (int, string) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var e struct {
			Error apiError `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return resp.StatusCode, e.Error.Code
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, ""
}

func (c *client) proof(origin string) map[string]any {
	c.t.Helper()
	var ch struct{ Challenge []byte }
	if st, code := c.call("POST", "/api/v1/auth/challenge", map[string]any{"peerId": c.account.ID()}, &ch); st != 200 {
		c.t.Fatalf("challenge: %d %s", st, code)
	}
	sigEd, sigDil := c.account.SignAuth(origin, ch.Challenge)
	idPub, dilPub := c.account.PublicKeys()
	return map[string]any{
		"peerId": c.account.ID(), "origin": origin,
		"identityPub": idPub, "dilithiumPub": dilPub,
		"challenge": ch.Challenge, "sigEd": sigEd, "sigDil": sigDil,
	}
}

func (c *client) register(username string) (int, string) {
	c.t.Helper()
	req := c.proof(c.base)
	req["username"] = username
	req["displayName"] = "User " + username
	var out struct{ Token string }
	st, code := c.call("POST", "/api/v1/auth/register", req, &out)
	if st == http.StatusCreated {
		c.token = out.Token
	}
	return st, code
}

func (c *client) mustRegister(username string) {
	c.t.Helper()
	if st, code := c.register(username); st != http.StatusCreated {
		c.t.Fatalf("register %s: %d %s", username, st, code)
	}
}

func (c *client) send(to *client, typ int, body []byte) (int, string) {
	c.t.Helper()
	id := make([]byte, 16)
	rand.Read(id)
	return c.call("POST", "/api/v1/envelopes", map[string]any{
		"to": to.account.ID(), "type": typ, "id": id, "body": body,
	}, nil)
}

type syncResp struct {
	Envelopes []envelopeView `json:"envelopes"`
	Signals   []Signal       `json:"signals"`
}

func (c *client) sync(wait int) syncResp {
	c.t.Helper()
	var out syncResp
	path := fmt.Sprintf("/api/v1/sync?device=%s&ack=%d&wait=%d", c.device, c.ack, wait)
	if st, code := c.call("GET", path, nil, &out); st != 200 {
		c.t.Fatalf("sync: %d %s", st, code)
	}
	for _, e := range out.Envelopes {
		if e.Seq > c.ack {
			c.ack = e.Seq
		}
	}
	return out
}

// pump processes everything waiting for c through the session manager the
// way the web app does, sending any replies, and returns decrypted texts.
func (c *client) pump(peers map[string]*client) []string {
	c.t.Helper()
	var texts []string
	for _, e := range c.sync(0).Envelopes {
		from := peers[e.From]
		switch e.Type {
		case envelopeOffer:
			res, err := c.account.HandleOffer(e.Body)
			if err != nil {
				c.t.Fatalf("handle offer: %v", err)
			}
			if res.Answer != nil {
				c.send(from, envelopeAnswer, res.Answer)
			}
		case envelopeAnswer:
			res, err := c.account.HandleAnswer(e.Body)
			if err != nil {
				c.t.Fatalf("handle answer: %v", err)
			}
			c.send(from, envelopeMessage, res.Confirm)
		case envelopeMessage:
			in, err := c.account.Decrypt(e.Body)
			if err != nil {
				c.t.Fatalf("decrypt: %v", err)
			}
			if in.Kind == messenger.KindApp {
				texts = append(texts, string(in.Payload))
			}
		}
	}
	return texts
}

func TestEndToEndConversationThroughRelay(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")
	peers := map[string]*client{alice.account.ID(): alice, bob.account.ID(): bob}

	// Alice finds Bob by username.
	var found userView
	if st, _ := alice.call("GET", "/api/v1/users/by-username/BOB", nil, &found); st != 200 || found.ID != bob.account.ID() {
		t.Fatalf("lookup by username failed: %d %+v", st, found)
	}

	offer, err := alice.account.StartHandshake(bob.account.ID())
	if err != nil {
		t.Fatal(err)
	}
	if st, code := alice.send(bob, envelopeOffer, offer); st != http.StatusAccepted {
		t.Fatalf("send offer: %d %s", st, code)
	}
	bob.pump(peers)   // answers
	alice.pump(peers) // finishes, sends confirm
	bob.pump(peers)   // confirm promotes the session

	for i := 0; i < 3; i++ {
		wire, err := alice.account.Encrypt(bob.account.ID(), []byte(fmt.Sprintf("hi %d", i)))
		if err != nil {
			t.Fatal(err)
		}
		alice.send(bob, envelopeMessage, wire)
	}
	if got := bob.pump(peers); strings.Join(got, ",") != "hi 0,hi 1,hi 2" {
		t.Fatalf("bob received %q", got)
	}
	wire, _ := bob.account.Encrypt(alice.account.ID(), []byte("hello alice"))
	bob.send(alice, envelopeMessage, wire)
	if got := alice.pump(peers); len(got) != 1 || got[0] != "hello alice" {
		t.Fatalf("alice received %q", got)
	}

	// Everything was acknowledged: the next sync is empty.
	if left := bob.sync(0).Envelopes; len(left) != 0 {
		t.Fatalf("acknowledged envelopes redelivered: %d", len(left))
	}
}

func TestLongPollWakesOnDelivery(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")

	done := make(chan syncResp, 1)
	go func() { done <- bob.sync(20) }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	alice.send(bob, envelopeMessage, []byte("opaque"))

	select {
	case got := <-done:
		if len(got.Envelopes) != 1 || string(got.Envelopes[0].Body) != "opaque" {
			t.Fatalf("unexpected sync result %+v", got)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("poll was not woken by the delivery")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long poll never returned")
	}
}

func TestSecondDeviceDisplacesFirst(t *testing.T) {
	_, ts := testServer(t, nil)
	alice := newClient(t, ts.URL)
	alice.mustRegister("alice")

	errc := make(chan int, 1)
	go func() {
		st, _ := alice.call("GET", "/api/v1/sync?device=first-device&wait=20", nil, nil)
		errc <- st
	}()
	time.Sleep(200 * time.Millisecond)
	go alice.call("GET", "/api/v1/sync?device=other-device&wait=1", nil, nil)

	select {
	case st := <-errc:
		if st != http.StatusConflict {
			t.Fatalf("displaced poll: got %d, want 409", st)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first device was not told it was replaced")
	}
}

func TestEnvelopeSubmissionIsIdempotent(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")

	req := map[string]any{"to": bob.account.ID(), "type": 3, "id": bytes.Repeat([]byte{1}, 16), "body": []byte("x")}
	alice.call("POST", "/api/v1/envelopes", req, nil)
	var second map[string]any
	alice.call("POST", "/api/v1/envelopes", req, &second)
	if second["duplicate"] != true {
		t.Fatal("retry not recognised as a duplicate")
	}
	if n := len(bob.sync(0).Envelopes); n != 1 {
		t.Fatalf("retry stored the envelope %d times", n)
	}
}

func TestAuthenticationFailures(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, mallory := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")

	// No / garbage token.
	anon := &client{t: t, base: ts.URL}
	if st, _ := anon.call("GET", "/api/v1/me", nil, nil); st != 401 {
		t.Fatalf("anonymous /me: %d", st)
	}
	anon.token = "sm1.forged"
	if st, _ := anon.call("GET", "/api/v1/me", nil, nil); st != 401 {
		t.Fatalf("forged token: %d", st)
	}

	// Mallory signs a challenge with her keys but claims Alice's ID.
	req := mallory.proof(ts.URL)
	req["peerId"] = alice.account.ID()
	if st, _ := mallory.call("POST", "/api/v1/auth/login", req, nil); st == 200 {
		t.Fatal("login with someone else's peer ID succeeded")
	}

	// A proof for another origin is refused.
	if st, code := mallory.call("POST", "/api/v1/auth/login", mallory.proof("https://phish.example"), nil); st != 403 {
		t.Fatalf("foreign origin: %d %s", st, code)
	}

	// Alice logs in again with a fresh proof.
	var out struct{ Token string }
	if st, code := alice.call("POST", "/api/v1/auth/login", alice.proof(ts.URL), &out); st != 200 || out.Token == "" {
		t.Fatalf("login: %d %s", st, code)
	}

	// Revocation invalidates every earlier token.
	old := alice.token
	var fresh struct{ Token string }
	alice.call("POST", "/api/v1/auth/revoke", nil, &fresh)
	alice.token = old
	if st, _ := alice.call("GET", "/api/v1/me", nil, nil); st != 401 {
		t.Fatal("revoked token still accepted")
	}
	alice.token = fresh.Token
	if st, _ := alice.call("GET", "/api/v1/me", nil, nil); st != 200 {
		t.Fatal("token issued at revocation rejected")
	}
}

func TestRegistrationRules(t *testing.T) {
	_, ts := testServer(t, func(c *Config) {
		c.Registration = RegistrationInvite
		c.InviteCode = "let-me-in-please"
	})
	a := newClient(t, ts.URL)
	if st, code := a.register("alice"); st != 403 || code != "bad_invite" {
		t.Fatalf("no invite: %d %s", st, code)
	}

	_, ts = testServer(t, nil)
	a, b := newClient(t, ts.URL), newClient(t, ts.URL)
	for _, bad := range []string{"ab", "1abc", "admin", "has space", strings.Repeat("a", 40)} {
		if st, code := a.register(bad); st != 400 || code != "bad_username" {
			t.Errorf("username %q: %d %s", bad, st, code)
		}
	}
	a.mustRegister("alice")
	if st, code := b.register("ALICE"); st != 409 || code != "username_taken" {
		t.Fatalf("duplicate username: %d %s", st, code)
	}
	a2 := &client{t: t, base: ts.URL, account: a.account}
	if st, code := a2.register("alice2"); st != 409 || code != "already_registered" {
		t.Fatalf("second account for one identity: %d %s", st, code)
	}
}

func TestEnvelopeValidation(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")
	stranger := newClient(t, ts.URL)

	if st, code := alice.send(stranger, 3, []byte("x")); st != 404 || code != "unknown_recipient" {
		t.Fatalf("unregistered recipient: %d %s", st, code)
	}
	if st, _ := alice.send(alice, 3, []byte("x")); st != 400 {
		t.Fatal("sending to self accepted")
	}
	if st, _ := alice.send(bob, 9, []byte("x")); st != 400 {
		t.Fatal("unknown envelope type accepted")
	}
	if st, code := alice.send(bob, 3, make([]byte, 300<<10)); st != 413 {
		t.Fatalf("oversized envelope: %d %s", st, code)
	}
}

func TestBlobUploadAndDownload(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")

	key, blob, _ := messenger.EncryptBlob([]byte("the attachment"))
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/blobs", bytes.NewReader(blob))
	req.Header.Set("Authorization", "Bearer "+alice.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("upload: %v %v", err, resp.Status)
	}
	var up struct{ ID string }
	json.NewDecoder(resp.Body).Decode(&up)
	resp.Body.Close()

	req, _ = http.NewRequest("GET", ts.URL+"/api/v1/blobs/"+up.ID, nil)
	req.Header.Set("Authorization", "Bearer "+bob.token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("download: %v %v", err, resp.Status)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	plain, err := messenger.DecryptBlob(key, got)
	if err != nil || string(plain) != "the attachment" {
		t.Fatalf("round trip: %q %v", plain, err)
	}

	for _, bad := range []string{"../../etc/passwd", "zz", strings.Repeat("g", 64)} {
		if st, _ := bob.call("GET", "/api/v1/blobs/"+bad, nil, nil); st != 404 {
			t.Errorf("blob id %q: %d", bad, st)
		}
	}
}

func TestSecurityHeadersAndStatic(t *testing.T) {
	_, ts := testServer(t, nil)
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("index: %d, CSP %q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("nosniff missing")
	}
	resp, _ = http.Get(ts.URL + "/api/v1/nope")
	resp.Body.Close()
	if resp.StatusCode != 404 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatal("unknown API path not a JSON 404")
	}
}

func TestPresenceRespectsOptOut(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")
	bob.sync(0) // bob is now "recently seen"

	ask := func() bool {
		var out struct{ Online map[string]bool }
		alice.call("POST", "/api/v1/presence", map[string]any{"peers": []string{bob.account.ID()}}, &out)
		return out.Online[bob.account.ID()]
	}
	if !ask() {
		t.Fatal("bob should be online")
	}
	bob.call("PATCH", "/api/v1/me", map[string]any{"sharePresence": false}, nil)
	if ask() {
		t.Fatal("presence shown after opting out")
	}
}

func TestDeleteAccount(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")
	alice.send(bob, 3, []byte("x"))

	if st, _ := bob.call("DELETE", "/api/v1/me", nil, nil); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if st, _ := bob.call("GET", "/api/v1/me", nil, nil); st != 401 {
		t.Fatal("deleted account still authenticates")
	}
	if st, _ := alice.send(bob, 3, []byte("x")); st != 404 {
		t.Fatal("deleted account still receives")
	}
	// The username is free again.
	c := newClient(t, ts.URL)
	c.mustRegister("bob")
}

func TestStoreExpiry(t *testing.T) {
	srv, ts := testServer(t, nil)
	alice, bob := newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")
	alice.send(bob, 3, []byte("old"))

	n, err := srv.store.ExpireEnvelopes(time.Now().Add(time.Hour).UnixMilli())
	if err != nil || n != 1 {
		t.Fatalf("expire: %d %v", n, err)
	}
	if left := bob.sync(0).Envelopes; len(left) != 0 {
		t.Fatal("expired envelope delivered")
	}
	// Quota bookkeeping went back to zero: the mailbox accepts again.
	if st, _ := alice.send(bob, 3, []byte("new")); st != http.StatusAccepted {
		t.Fatal("mailbox not usable after expiry")
	}
}

func TestTokenAndChallengeIntegrity(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := &signer{secret: bytes.Repeat([]byte{1}, 32), now: func() time.Time { return now }}
	id := "peer"

	ch, _, _ := s.newChallenge(id)
	if !s.checkChallenge(id, ch) || s.checkChallenge("other", ch) {
		t.Fatal("challenge not bound to its peer")
	}
	ch[0] ^= 1
	if s.checkChallenge(id, ch) {
		t.Fatal("tampered challenge accepted")
	}

	tok, _ := s.newToken(id, 3, time.Hour)
	if got, epoch, err := s.parseToken(tok); err != nil || got != id || epoch != 3 {
		t.Fatalf("token round trip: %q %d %v", got, epoch, err)
	}
	now = now.Add(2 * time.Hour)
	if _, _, err := s.parseToken(tok); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestLoginProofIsSingleUse(t *testing.T) {
	_, ts := testServer(t, nil)
	alice := newClient(t, ts.URL)
	alice.mustRegister("alice")

	proof := alice.proof(ts.URL)
	if st, code := alice.call("POST", "/api/v1/auth/login", proof, nil); st != 200 {
		t.Fatalf("first login: %d %s", st, code)
	}
	if st, code := alice.call("POST", "/api/v1/auth/login", proof, nil); st != 401 || code != "challenge_expired" {
		t.Fatalf("replayed proof: %d %s, want 401 challenge_expired", st, code)
	}
}

func TestOneSenderCannotFloodAMailbox(t *testing.T) {
	_, ts := testServer(t, nil)
	alice, bob, carol := newClient(t, ts.URL), newClient(t, ts.URL), newClient(t, ts.URL)
	alice.mustRegister("alice")
	bob.mustRegister("bob")
	carol.mustRegister("carol")

	limited := false
	for i := 0; i < 200; i++ {
		if st, _ := alice.send(bob, 3, []byte("x")); st == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("200 envelopes to one recipient in a burst were all accepted")
	}
	// Other senders, and the same sender to others, are unaffected.
	if st, _ := carol.send(bob, 3, []byte("x")); st != http.StatusAccepted {
		t.Fatalf("another sender was blocked: %d", st)
	}
	if st, _ := alice.send(carol, 3, []byte("x")); st != http.StatusAccepted {
		t.Fatalf("the sender was blocked towards someone else: %d", st)
	}
}
