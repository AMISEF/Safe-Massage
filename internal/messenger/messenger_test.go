// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package messenger

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/AMISEF/safe-massage/internal/authproto"
)

// clock is a settable time source shared by the accounts in a test.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func newTestAccount(t *testing.T, c *clock) *Account {
	t.Helper()
	a, err := NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	a.now = c.now
	return a
}

// pair returns two accounts ordered so that lo.ID() < hi.ID() — the order
// the simultaneous-handshake tie-break depends on.
func pair(t *testing.T, c *clock) (lo, hi *Account) {
	t.Helper()
	x, y := newTestAccount(t, c), newTestAccount(t, c)
	if x.ID() < y.ID() {
		return x, y
	}
	return y, x
}

// connect runs a complete handshake started by from, including delivery of
// the confirmation message.
func connect(t *testing.T, from, to *Account) {
	t.Helper()
	offer, err := from.StartHandshake(to.ID())
	if err != nil {
		t.Fatalf("start handshake: %v", err)
	}
	res, err := to.HandleOffer(offer)
	if err != nil {
		t.Fatalf("handle offer: %v", err)
	}
	if res.Ignored {
		t.Fatal("offer unexpectedly ignored")
	}
	done, err := from.HandleAnswer(res.Answer)
	if err != nil {
		t.Fatalf("handle answer: %v", err)
	}
	in, err := to.Decrypt(done.Confirm)
	if err != nil {
		t.Fatalf("decrypt confirm: %v", err)
	}
	if in.Kind != KindConfirm {
		t.Fatalf("confirm kind = %d", in.Kind)
	}
}

func send(t *testing.T, from, to *Account, text string) {
	t.Helper()
	wire := mustEnc(t, from, to, text)
	mustDec(t, to, wire, from, text)
}

func mustEnc(t *testing.T, from, to *Account, text string) []byte {
	t.Helper()
	wire, err := from.Encrypt(to.ID(), []byte(text))
	if err != nil {
		t.Fatalf("encrypt %q: %v", text, err)
	}
	return wire
}

func mustDec(t *testing.T, to *Account, wire []byte, from *Account, want string) *Incoming {
	t.Helper()
	in, err := to.Decrypt(wire)
	if err != nil {
		t.Fatalf("decrypt %q: %v", want, err)
	}
	if in.PeerID != from.ID() || in.Kind != KindApp || string(in.Payload) != want {
		t.Fatalf("decrypt = (%s, %d, %q), want (%s, %d, %q)",
			in.PeerID, in.Kind, in.Payload, from.ID(), KindApp, want)
	}
	return in
}

// reloadPeer round-trips one peer's state through its persisted form.
func reloadPeer(t *testing.T, a *Account, peerID string) {
	t.Helper()
	data, err := a.MarshalPeer(peerID)
	if err != nil {
		t.Fatal(err)
	}
	a.DropPeer(peerID)
	if data == nil {
		return
	}
	if err := a.LoadPeer(peerID, data); err != nil {
		t.Fatal(err)
	}
}

func TestHandshakeAndConversation(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)
	connect(t, a, b)

	for i := 0; i < 5; i++ {
		send(t, a, b, "ping")
		send(t, b, a, "pong")
	}
	if !a.PeerStatus(b.ID()).Established || !b.PeerStatus(a.ID()).Established {
		t.Fatal("session not reported as established")
	}
}

func TestStateSurvivesPersistenceBetweenEveryStep(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)

	offer, _ := a.StartHandshake(b.ID())
	reloadPeer(t, a, b.ID())
	res, err := b.HandleOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	reloadPeer(t, b, a.ID())
	done, err := a.HandleAnswer(res.Answer)
	if err != nil {
		t.Fatal(err)
	}
	reloadPeer(t, a, b.ID())
	if _, err := b.Decrypt(done.Confirm); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		reloadPeer(t, b, a.ID())
		send(t, a, b, "one")
		reloadPeer(t, a, b.ID())
		send(t, b, a, "two")
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	c := newClock()
	a := newTestAccount(t, c)
	data, err := a.MarshalIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadAccount(data)
	if err != nil {
		t.Fatal(err)
	}
	if b.ID() != a.ID() {
		t.Fatal("identity changed across a round trip")
	}

	// A record whose halves do not belong together must be refused.
	var rec identityRecord
	json.Unmarshal(data, &rec)
	other := newTestAccount(t, c)
	rec.DilithiumPrivate = other.dilPriv
	spliced, _ := json.Marshal(rec)
	if _, err := LoadAccount(spliced); err == nil {
		t.Fatal("identity with a foreign post-quantum private key was accepted")
	}
}

// Both sides offer before seeing the other's offer. They must end up on the
// same session, whichever order the four envelopes arrive in.
func TestSimultaneousFirstContactConverges(t *testing.T) {
	c := newClock()
	lo, hi := pair(t, c)

	offerLo, _ := lo.StartHandshake(hi.ID())
	offerHi, _ := hi.StartHandshake(lo.ID())

	// The lower ID's offer wins: lo ignores hi's offer…
	resLo, err := lo.HandleOffer(offerHi)
	if err != nil {
		t.Fatal(err)
	}
	if !resLo.Ignored || resLo.Answer != nil || resLo.Reoffer != nil {
		t.Fatalf("winner should ignore the competing offer, got %+v", resLo)
	}
	// …and hi accepts lo's, dropping its own.
	resHi, err := hi.HandleOffer(offerLo)
	if err != nil {
		t.Fatal(err)
	}
	if resHi.Ignored || resHi.Answer == nil {
		t.Fatal("loser should accept the winning offer")
	}
	if hi.PeerStatus(lo.ID()).Pending {
		t.Fatal("loser kept its own pending offer")
	}

	done, err := lo.HandleAnswer(resHi.Answer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hi.Decrypt(done.Confirm); err != nil {
		t.Fatal(err)
	}
	send(t, lo, hi, "from lo")
	send(t, hi, lo, "from hi")
}

// If the winner's offer is old (it may never have arrived), the winner
// still ignores the competing offer but sends a fresh one.
func TestStaleWinnerReoffers(t *testing.T) {
	c := newClock()
	lo, hi := pair(t, c)

	firstOffer, _ := lo.StartHandshake(hi.ID()) // assume this one is lost…
	c.advance(10 * time.Minute)
	offerHi, _ := hi.StartHandshake(lo.ID())

	res, err := lo.HandleOffer(offerHi)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Ignored || res.Reoffer == nil {
		t.Fatalf("stale winner should re-offer, got %+v", res)
	}

	resHi, err := hi.HandleOffer(res.Reoffer)
	if err != nil {
		t.Fatal(err)
	}
	done, err := lo.HandleAnswer(resHi.Answer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hi.Decrypt(done.Confirm); err != nil {
		t.Fatal(err)
	}
	send(t, lo, hi, "recovered")
	send(t, hi, lo, "ack")

	// …and if the "lost" offer shows up after all, it is just a re-key the
	// loser accepts; the winner no longer waits on it, so its answer is
	// dropped and the conversation carries on.
	late, err := hi.HandleOffer(firstOffer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lo.HandleAnswer(late.Answer); !errors.Is(err, ErrNoPending) {
		t.Fatalf("answer to a superseded offer: got %v, want ErrNoPending", err)
	}
	send(t, hi, lo, "still fine")
	send(t, lo, hi, "still fine too")
}

func TestRekeySwitchesOnlyAfterConfirmation(t *testing.T) {
	c := newClock()
	lo, hi := pair(t, c)
	connect(t, lo, hi)
	send(t, lo, hi, "before")
	send(t, hi, lo, "before")

	if lo.PeerStatus(hi.ID()).NeedsRekey {
		t.Fatal("fresh session already wants a re-key")
	}
	c.advance(rekeyAfter + time.Hour)
	if !lo.PeerStatus(hi.ID()).NeedsRekey {
		t.Fatal("lower ID should start the re-key first")
	}
	if hi.PeerStatus(lo.ID()).NeedsRekey {
		t.Fatal("higher ID should wait a little longer (staggering)")
	}
	firstEpoch := lo.PeerStatus(hi.ID()).Epoch

	inFlight := mustEnc(t, hi, lo, "in flight on the old session")

	offer, _ := lo.StartHandshake(hi.ID())
	res, err := hi.HandleOffer(offer)
	if err != nil {
		t.Fatal(err)
	}

	// hi has not seen proof that lo finished: it keeps using the old session.
	stillOld := mustEnc(t, hi, lo, "still on the old session")

	done, err := lo.HandleAnswer(res.Answer)
	if err != nil {
		t.Fatal(err)
	}
	if lo.PeerStatus(hi.ID()).Epoch == firstEpoch {
		t.Fatal("initiator did not switch to the new session")
	}

	// Frames sent on the old session before the switch still open.
	mustDec(t, lo, inFlight, hi, "in flight on the old session")
	mustDec(t, lo, stillOld, hi, "still on the old session")

	in, err := hi.Decrypt(done.Confirm)
	if err != nil {
		t.Fatal(err)
	}
	if !in.Promoted {
		t.Fatal("responder did not switch over on confirmation")
	}
	send(t, hi, lo, "after")
	send(t, lo, hi, "after")
	if lo.PeerStatus(hi.ID()).NeedsRekey {
		t.Fatal("re-key did not reset the policy")
	}
}

func TestRekeyByMessageCount(t *testing.T) {
	c := newClock()
	lo, hi := pair(t, c)
	connect(t, lo, hi)
	lo.peers[hi.ID()].Current.Sent = rekeyAfterMessages
	if !lo.PeerStatus(hi.ID()).NeedsRekey {
		t.Fatal("message budget did not trigger a re-key")
	}
}

// A re-key whose answer never arrives must not interrupt the conversation.
func TestLostAnswerLeavesSessionWorking(t *testing.T) {
	c := newClock()
	lo, hi := pair(t, c)
	connect(t, lo, hi)

	offer, _ := lo.StartHandshake(hi.ID())
	if _, err := hi.HandleOffer(offer); err != nil { // answer dropped
		t.Fatal(err)
	}
	send(t, lo, hi, "one")
	send(t, hi, lo, "two")

	// A later attempt completes normally.
	c.advance(2 * time.Hour)
	connect(t, lo, hi)
	send(t, lo, hi, "three")
	send(t, hi, lo, "four")
}

func TestSimultaneousRekeyConverges(t *testing.T) {
	c := newClock()
	lo, hi := pair(t, c)
	connect(t, lo, hi)
	send(t, lo, hi, "warm up")
	send(t, hi, lo, "warm up")

	offerLo, _ := lo.StartHandshake(hi.ID())
	offerHi, _ := hi.StartHandshake(lo.ID())

	resLo, _ := lo.HandleOffer(offerHi)
	if !resLo.Ignored {
		t.Fatal("winner accepted the competing re-key offer")
	}
	resHi, err := hi.HandleOffer(offerLo)
	if err != nil {
		t.Fatal(err)
	}
	done, err := lo.HandleAnswer(resHi.Answer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hi.Decrypt(done.Confirm); err != nil {
		t.Fatal(err)
	}
	send(t, lo, hi, "rekeyed")
	send(t, hi, lo, "rekeyed")
	if lo.PeerStatus(hi.ID()).Epoch != hi.PeerStatus(lo.ID()).Epoch {
		// Epoch counters are local, but after the same history they agree.
		t.Fatal("sides disagree on how many sessions were established")
	}
}

func TestReplaysAreReportedAsDuplicates(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)

	offer, _ := a.StartHandshake(b.ID())
	res, _ := b.HandleOffer(offer)
	if _, err := b.HandleOffer(offer); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("offer replay: got %v, want ErrDuplicate", err)
	}

	done, _ := a.HandleAnswer(res.Answer)
	if _, err := a.HandleAnswer(res.Answer); !errors.Is(err, ErrNoPending) {
		t.Fatalf("answer replay: got %v, want ErrNoPending", err)
	}
	b.Decrypt(done.Confirm)

	wire := mustEnc(t, a, b, "once")
	mustDec(t, b, wire, a, "once")
	if _, err := b.Decrypt(wire); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("message replay: got %v, want ErrDuplicate", err)
	}
	send(t, a, b, "next")
}

// One side loses its sessions (new device, restored identity backup). The
// other side's messages are reported as needing a handshake, and a fresh
// handshake repairs the conversation.
func TestRecoveryAfterStateLoss(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)
	connect(t, a, b)
	send(t, a, b, "before")

	a.DropPeer(b.ID())

	orphan := mustEnc(t, b, a, "sent to the old session")
	if _, err := a.Decrypt(orphan); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after state loss: got %v, want ErrNoSession", err)
	}
	if _, err := a.Encrypt(b.ID(), []byte("x")); !errors.Is(err, ErrNoSession) {
		t.Fatalf("encrypt without a session: got %v, want ErrNoSession", err)
	}

	connect(t, a, b)
	send(t, a, b, "after")
	send(t, b, a, "after")
}

func TestMessageForUnknownSessionIsUndecryptable(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)
	connect(t, a, b)

	// b re-creates its side from scratch with a third party's help: a frame
	// that names b as sender but is keyed for a session a never had.
	c2 := newTestAccount(t, c)
	connect(t, b, c2)
	foreign := mustEnc(t, b, c2, "not for a")
	if _, err := a.Decrypt(foreign); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("foreign frame: got %v, want ErrUndecryptable", err)
	}
	send(t, b, a, "unaffected")
}

func TestOfferNotAddressedToUsIsRefused(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)
	third := newTestAccount(t, c)

	offer, _ := a.StartHandshake(b.ID())
	if _, err := third.HandleOffer(offer); err == nil {
		t.Fatal("offer addressed to someone else was accepted")
	}
	if len(third.Peers()) != 0 {
		t.Fatal("refused offer left state behind")
	}
}

func TestInvalidPeerIDs(t *testing.T) {
	a := newTestAccount(t, newClock())
	for _, id := range []string{"", "abc", a.ID(), "0OIl" + a.ID()[4:]} {
		if _, err := a.StartHandshake(id); !errors.Is(err, ErrBadPeerID) {
			t.Errorf("StartHandshake(%q): got %v, want ErrBadPeerID", id, err)
		}
	}
}

func TestFramePaddingHidesLength(t *testing.T) {
	for _, payload := range [][]byte{
		nil, []byte("a"), []byte("hello"), bytes.Repeat([]byte{0}, 10),
		{0x80}, {0x80, 0, 0}, bytes.Repeat([]byte{'x'}, 254), bytes.Repeat([]byte{'x'}, 255),
		bytes.Repeat([]byte{'x'}, 1000),
	} {
		framed := frame(KindApp, payload)
		if len(framed)%padBlock != 0 {
			t.Fatalf("len %d not a multiple of %d", len(framed), padBlock)
		}
		kind, got, err := unframe(framed)
		if err != nil || kind != KindApp || !bytes.Equal(got, payload) {
			t.Fatalf("round trip of %d bytes failed: %v", len(payload), err)
		}
	}
	if len(frame(KindApp, []byte("hi"))) != len(frame(KindApp, bytes.Repeat([]byte{'x'}, 200))) {
		t.Fatal("short messages of different lengths should share a size bucket")
	}
	if _, _, err := unframe(make([]byte, padBlock)); err == nil {
		t.Fatal("frame without a padding marker was accepted")
	}
}

func testKDF() KDFParams {
	return KDFParams{Alg: kdfAlg, Time: 1, MemoryKiB: minMemoryKiB, Threads: 1, Salt: bytes.Repeat([]byte{7}, 16)}
}

func TestVaultSealOpen(t *testing.T) {
	v, err := NewVault("correct horse", testKDF())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := v.Seal("identity", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Open("identity", sealed); err != nil || string(got) != "secret" {
		t.Fatalf("open: %q, %v", got, err)
	}
	if _, err := v.Open("peer:x", sealed); !errors.Is(err, ErrVaultOpen) {
		t.Fatal("record opened under a different slot label")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := v.Open("identity", sealed); !errors.Is(err, ErrVaultOpen) {
		t.Fatal("tampered record opened")
	}

	wrong, _ := NewVault("wrong horse", testKDF())
	good, _ := v.Seal("identity", []byte("secret"))
	if _, err := wrong.Open("identity", good); !errors.Is(err, ErrVaultOpen) {
		t.Fatal("record opened with the wrong passphrase")
	}

	v.Close()
	if _, err := v.Seal("identity", nil); err == nil {
		t.Fatal("locked vault still seals")
	}
}

func TestKDFParamsValidation(t *testing.T) {
	p, err := DefaultKDFParams()
	if err != nil || p.Validate() != nil {
		t.Fatalf("default params invalid: %v", err)
	}
	weak := testKDF()
	weak.MemoryKiB = 8
	if weak.Validate() == nil {
		t.Fatal("trivially weak memory cost accepted")
	}
	huge := testKDF()
	huge.MemoryKiB = 64 * 1024 * 1024
	if huge.Validate() == nil {
		t.Fatal("memory cost that would exhaust the device accepted")
	}
}

func TestBlobRoundTripAndTampering(t *testing.T) {
	for _, n := range []int{0, 1, blobChunk - 1, blobChunk, blobChunk + 1, 3*blobChunk + 17} {
		plain := make([]byte, n)
		for i := range plain {
			plain[i] = byte(i * 31)
		}
		key, blob, err := EncryptBlob(plain)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecryptBlob(key, blob)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: round trip failed: %v", n, err)
		}

		flipped := append([]byte(nil), blob...)
		flipped[len(flipped)-1] ^= 1
		if _, err := DecryptBlob(key, flipped); !errors.Is(err, ErrBlob) {
			t.Fatalf("size %d: bit flip not detected", n)
		}
		bad := append([]byte(nil), key...)
		bad[0] ^= 1
		if _, err := DecryptBlob(bad, blob); !errors.Is(err, ErrBlob) {
			t.Fatalf("size %d: wrong key not detected", n)
		}
	}

	// Truncating at a chunk boundary and swapping chunks must both fail.
	plain := bytes.Repeat([]byte{'z'}, 3*blobChunk)
	key, blob, _ := EncryptBlob(plain)
	header := len(blobMagic) + blobPrefixLen
	sealed := blobChunk + 16
	if _, err := DecryptBlob(key, blob[:header+2*sealed]); !errors.Is(err, ErrBlob) {
		t.Fatal("truncation at a chunk boundary not detected")
	}
	swapped := append([]byte(nil), blob...)
	copy(swapped[header:header+sealed], blob[header+sealed:header+2*sealed])
	copy(swapped[header+sealed:header+2*sealed], blob[header:header+sealed])
	if _, err := DecryptBlob(key, swapped); !errors.Is(err, ErrBlob) {
		t.Fatal("reordered chunks not detected")
	}
}

func TestSafetyNumberIsSymmetric(t *testing.T) {
	c := newClock()
	a, b := pair(t, c)
	third := newTestAccount(t, c)

	ab, err := SafetyNumber(a.ID(), b.ID())
	if err != nil {
		t.Fatal(err)
	}
	ba, _ := SafetyNumber(b.ID(), a.ID())
	if ab != ba {
		t.Fatal("safety number depends on argument order")
	}
	if len(ab) != 12*5+11 {
		t.Fatalf("unexpected format: %q", ab)
	}
	ac, _ := SafetyNumber(a.ID(), third.ID())
	if ab == ac {
		t.Fatal("different peers produced the same safety number")
	}
	if _, err := SafetyNumber(a.ID(), "nope"); err == nil {
		t.Fatal("malformed ID accepted")
	}
}

func TestAuthSignatureVerifies(t *testing.T) {
	a := newTestAccount(t, newClock())
	challenge := bytes.Repeat([]byte{3}, authproto.ChallengeSize)
	const origin = "https://chat.example"

	sigEd, sigDil := a.SignAuth(origin, challenge)
	idPub, dilPub := a.PublicKeys()
	if err := authproto.Verify(origin, a.ID(), challenge, idPub, dilPub, sigEd, sigDil); err != nil {
		t.Fatalf("valid login rejected: %v", err)
	}
	if err := authproto.Verify("https://evil.example", a.ID(), challenge, idPub, dilPub, sigEd, sigDil); err == nil {
		t.Fatal("signature accepted for a different origin")
	}
	other := newTestAccount(t, newClock())
	if err := authproto.Verify(origin, other.ID(), challenge, idPub, dilPub, sigEd, sigDil); err == nil {
		t.Fatal("signature accepted for a different peer ID")
	}
	// Dropping either signature must fail: both are required.
	if err := authproto.Verify(origin, a.ID(), challenge, idPub, dilPub, sigEd, nil); err == nil {
		t.Fatal("login accepted without the post-quantum signature")
	}
	if err := authproto.Verify(origin, a.ID(), challenge, idPub, dilPub, nil, sigDil); err == nil {
		t.Fatal("login accepted without the classical signature")
	}
}
