// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package core

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AMISEF/amisewire"
	"github.com/AMISEF/safe-massage/crypto"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"golang.org/x/crypto/ed25519"
)

// identity is a bare long-term identity, the part of client.Client the
// engine needs.
type identity struct {
	id      string
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	dilPriv []byte
	dilPub  []byte
}

func newIdentity(t *testing.T) *identity {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dilPriv, dilPub := crypto.GenerateDilithiumKeyPair()
	return &identity{
		id: crypto.DerivePeerID(pub, dilPub), priv: priv, pub: pub,
		dilPriv: dilPriv, dilPub: dilPub,
	}
}

func (i *identity) offer(t *testing.T, to *identity) (*crypto.SecurePeer, []byte) {
	t.Helper()
	peer, wire, err := NewEngine().CreateOffer(i.id, i.priv, i.pub, i.dilPriv, i.dilPub, to.id)
	if err != nil {
		t.Fatalf("create offer: %v", err)
	}
	return peer, wire
}

func (i *identity) accept(t *testing.T, offer []byte) (*crypto.SecurePeer, []byte) {
	t.Helper()
	_, peer, wire, err := NewEngine().AcceptOffer(i.id, i.priv, i.pub, i.dilPriv, i.dilPub, nil, offer)
	if err != nil {
		t.Fatalf("accept offer: %v", err)
	}
	return peer, wire
}

// established runs a full handshake and returns both ends of the session.
func established(t *testing.T) (a, b *identity, sa, sb *crypto.SecurePeer) {
	t.Helper()
	a, b = newIdentity(t), newIdentity(t)
	sa, offer := a.offer(t, b)
	sb, answer := b.accept(t, offer)
	if _, err := NewEngine().FinishHandshake(a.id, sa, answer); err != nil {
		t.Fatalf("finish handshake: %v", err)
	}
	return a, b, sa, sb
}

func mustEncrypt(t *testing.T, s *crypto.SecurePeer, sender, text string) []byte {
	t.Helper()
	wire, err := s.Encrypt(sender, []byte(text))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return wire
}

func mustDecrypt(t *testing.T, s *crypto.SecurePeer, wire []byte, want string) {
	t.Helper()
	_, got, err := s.Decrypt(wire)
	if err != nil {
		t.Fatalf("decrypt %q: %v", want, err)
	}
	if string(got) != want {
		t.Fatalf("decrypt = %q, want %q", got, want)
	}
}

// reload round-trips a session through its persisted JSON form, the way every
// runtime does between operations.
func reload(t *testing.T, s *crypto.SecurePeer) *crypto.SecurePeer {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out crypto.SecurePeer
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestHandshakeDerivesMatchingSessions(t *testing.T) {
	a, b, sa, sb := established(t)

	if !bytes.Equal(sa.SendCk, sb.RecvCk) || !bytes.Equal(sa.RecvCk, sb.SendCk) {
		t.Fatal("chain keys do not mirror each other")
	}
	if !bytes.Equal(sa.RootKey, sb.RootKey) || !bytes.Equal(sa.HmacKey, sb.HmacKey) {
		t.Fatal("root/HMAC keys differ")
	}
	if sa.PeerID != b.id || sb.PeerID != a.id {
		t.Fatalf("peer IDs not recorded: %q / %q", sa.PeerID, sb.PeerID)
	}

	mustDecrypt(t, sb, mustEncrypt(t, sa, a.id, "hello"), "hello")
	mustDecrypt(t, sa, mustEncrypt(t, sb, b.id, "hi back"), "hi back")
}

// Once the session keys exist, the one-time handshake keys and the copies of
// the long-term signing keys must be gone from the session, including from
// its serialised form.
func TestHandshakeSecretsAreErased(t *testing.T) {
	_, _, sa, sb := established(t)

	for name, s := range map[string]*crypto.SecurePeer{"initiator": sa, "responder": sb} {
		if s.Private != nil || s.PqcPrivateKey != nil {
			t.Errorf("%s: one-time handshake keys still present", name)
		}
		if s.IdentityPrivate != nil || s.PqcSignPrivate != nil {
			t.Errorf("%s: long-term signing keys still referenced by the session", name)
		}
		if len(s.OfferID) != 0 {
			t.Errorf("%s: offer ID not cleared after completion", name)
		}
	}
}

// A pending offer never needs the signing keys again either.
func TestPendingOfferHoldsNoSigningKeys(t *testing.T) {
	a, b := newIdentity(t), newIdentity(t)
	pending, _ := a.offer(t, b)
	if pending.IdentityPrivate != nil || pending.PqcSignPrivate != nil {
		t.Fatal("pending offer session keeps the long-term signing keys")
	}
	// The caller's own keys must be untouched (slices alias).
	if len(a.priv) != ed25519.PrivateKeySize || bytes.Equal(a.priv, make([]byte, len(a.priv))) {
		t.Fatal("identity private key was damaged by the wipe")
	}
}

// The answer signatures cover the Kyber ciphertext: swapping it for one the
// attacker encapsulated must fail verification, not silently key the
// initiator with a secret the attacker knows.
func TestAnswerCiphertextSubstitutionRejected(t *testing.T) {
	a, b := newIdentity(t), newIdentity(t)
	pending, offerWire := a.offer(t, b)
	_, answerWire := b.accept(t, offerWire)

	offer, err := DecodeOffer(offerWire)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := DecodeAnswer(answerWire)
	if err != nil {
		t.Fatal(err)
	}

	// Attacker encapsulates against the initiator's public Kyber key.
	scheme := kyber768.Scheme()
	kyberPub, err := scheme.UnmarshalBinaryPublicKey(offer.KyberPub)
	if err != nil {
		t.Fatal(err)
	}
	evilCiphertext, _, err := scheme.Encapsulate(kyberPub)
	if err != nil {
		t.Fatal(err)
	}
	answer.KyberCiphertext = evilCiphertext
	forged, err := amisewire.MarshalFastID(answer)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := NewEngine().FinishHandshake(a.id, pending, forged); err == nil {
		t.Fatal("answer with a substituted Kyber ciphertext was accepted")
	}
	if pending.RootKey != nil {
		t.Fatal("rejected answer still keyed the session")
	}

	// The genuine answer still completes afterwards.
	if _, err := NewEngine().FinishHandshake(a.id, pending, answerWire); err != nil {
		t.Fatalf("genuine answer rejected after forgery attempt: %v", err)
	}
}

// An answer to an earlier offer must not complete a newer pending offer.
func TestAnswerForDifferentOfferRejected(t *testing.T) {
	a, b := newIdentity(t), newIdentity(t)
	_, firstOffer := a.offer(t, b)
	_, staleAnswer := b.accept(t, firstOffer)

	pending, secondOffer := a.offer(t, b)
	_, err := NewEngine().FinishHandshake(a.id, pending, staleAnswer)
	if err == nil || !strings.Contains(err.Error(), "pending offer") {
		t.Fatalf("stale answer: got %v, want a pending-offer mismatch", err)
	}
	if pending.RootKey != nil || len(pending.PqcPrivateKey) == 0 {
		t.Fatal("stale answer consumed the pending session")
	}

	_, freshAnswer := b.accept(t, secondOffer)
	if _, err := NewEngine().FinishHandshake(a.id, pending, freshAnswer); err != nil {
		t.Fatalf("matching answer rejected: %v", err)
	}
}

// A pending offer is pinned to the peer it was addressed to: an answer signed
// by anyone else is refused even if the offer-ID check is out of the picture
// (sessions persisted by older builds carry no offer ID).
func TestAnswerFromUnexpectedPeerRejected(t *testing.T) {
	a, b, c := newIdentity(t), newIdentity(t), newIdentity(t)
	pending, _ := a.offer(t, b)

	_, offerToC := a.offer(t, c)
	_, answerFromC := c.accept(t, offerToC)

	if _, err := NewEngine().FinishHandshake(a.id, pending, answerFromC); err == nil {
		t.Fatal("answer from a different peer completed an offer addressed to b")
	}

	pending.OfferID = nil
	_, err := NewEngine().FinishHandshake(a.id, pending, answerFromC)
	if err == nil || !strings.Contains(err.Error(), "peer ID mismatch") {
		t.Fatalf("unpinned offer ID: got %v, want a peer ID mismatch", err)
	}
}

// A frame that fails authentication must leave the receive ratchet untouched.
func TestRejectedFrameDoesNotCorruptSession(t *testing.T) {
	a, b, sa, sb := established(t)

	// Move both sides through a few DH ratchet turns.
	mustDecrypt(t, sb, mustEncrypt(t, sa, a.id, "a1"), "a1")
	old := mustEncrypt(t, sb, b.id, "b1") // epoch 1 frame from b
	mustDecrypt(t, sa, old, "b1")
	mustDecrypt(t, sb, mustEncrypt(t, sa, a.id, "a2"), "a2")
	mustDecrypt(t, sa, mustEncrypt(t, sb, b.id, "b2"), "b2") // b rotated: epoch 2

	before, _ := json.Marshal(sa)

	// Replaying the epoch-1 frame used to re-key a's receive chain to b's
	// retired ratchet key and break the session for good.
	if _, _, err := sa.Decrypt(old); err == nil {
		t.Fatal("replayed frame from a retired ratchet epoch was accepted")
	}
	after, _ := json.Marshal(sa)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected frame changed the session state")
	}

	// The conversation continues in both directions.
	mustDecrypt(t, sa, mustEncrypt(t, sb, b.id, "b3"), "b3")
	mustDecrypt(t, sb, mustEncrypt(t, sa, a.id, "a3"), "a3")
}

func TestReplayIsReportedAndHarmless(t *testing.T) {
	a, _, sa, sb := established(t)
	wire := mustEncrypt(t, sa, a.id, "once")
	mustDecrypt(t, sb, wire, "once")

	_, _, err := sb.Decrypt(wire)
	if !errors.Is(err, crypto.ErrReplay) {
		t.Fatalf("replay: got %v, want ErrReplay", err)
	}
	mustDecrypt(t, sb, mustEncrypt(t, sa, a.id, "twice"), "twice")
}

func TestWrongSessionReportsBadTag(t *testing.T) {
	a, _, sa, _ := established(t)
	_, _, _, other := established(t)

	_, _, err := other.Decrypt(mustEncrypt(t, sa, a.id, "not for you"))
	if !errors.Is(err, crypto.ErrBadTag) {
		t.Fatalf("foreign session: got %v, want ErrBadTag", err)
	}
}

func TestOutOfOrderDeliveryWithinEpoch(t *testing.T) {
	a, _, sa, sb := established(t)
	m1 := mustEncrypt(t, sa, a.id, "one")
	m2 := mustEncrypt(t, sa, a.id, "two")
	m3 := mustEncrypt(t, sa, a.id, "three")

	mustDecrypt(t, sb, m3, "three")
	mustDecrypt(t, sb, m1, "one")
	mustDecrypt(t, sb, m2, "two")
	if len(sb.SkippedMessages) != 0 {
		t.Fatalf("skipped-key cache not drained: %d left", len(sb.SkippedMessages))
	}
}

// The DH ratchet must keep turning when the session is persisted between
// every operation — the flag that schedules the next rotation is state.
func TestDhRatchetSurvivesPersistence(t *testing.T) {
	a, b, sa, sb := established(t)

	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		wire := mustEncrypt(t, sa, a.id, "ping")
		sa = reload(t, sa)
		mustDecrypt(t, sb, wire, "ping")
		sb = reload(t, sb)

		wire = mustEncrypt(t, sb, b.id, "pong")
		sb = reload(t, sb)
		mustDecrypt(t, sa, wire, "pong")
		sa = reload(t, sa)

		key := string(sa.DhPublic) + "|" + string(sb.DhPublic)
		if seen[key] {
			t.Fatalf("round %d: ratchet keys did not rotate across a reload", i)
		}
		seen[key] = true
	}
}

// A counter far beyond the receive chain must be refused before any key is
// derived for the gap.
func TestHugeCounterGapRejected(t *testing.T) {
	a, _, sa, sb := established(t)
	// First frame settles any scheduled ratchet rotation (which resets the
	// send counter), so the jump below really reaches the wire.
	mustDecrypt(t, sb, mustEncrypt(t, sa, a.id, "first"), "first")
	sa.SendNonce = 50_000
	wire := mustEncrypt(t, sa, a.id, "far ahead")

	_, _, err := sb.Decrypt(wire)
	if !errors.Is(err, crypto.ErrTooManySkipped) {
		t.Fatalf("gap: got %v, want ErrTooManySkipped", err)
	}
	if len(sb.SkippedMessages) != 0 || sb.RecvNonce != 1 {
		t.Fatal("rejected gap left derived keys behind")
	}
}

func TestOfferReplayRejected(t *testing.T) {
	a, b := newIdentity(t), newIdentity(t)
	_, offerWire := a.offer(t, b)

	eng := NewEngine()
	sender, session, _, err := eng.AcceptOffer(b.id, b.priv, b.pub, b.dilPriv, b.dilPub, nil, offerWire)
	if err != nil {
		t.Fatal(err)
	}
	existing := map[string]*crypto.SecurePeer{sender: session}
	if _, _, _, err := eng.AcceptOffer(b.id, b.priv, b.pub, b.dilPriv, b.dilPub, existing, offerWire); err == nil {
		t.Fatal("replayed offer was accepted")
	}
}

func TestTamperedOfferRejected(t *testing.T) {
	a, b := newIdentity(t), newIdentity(t)
	_, offerWire := a.offer(t, b)
	offer, _ := DecodeOffer(offerWire)

	// Swap in a different one-time X25519 key: both signatures cover it.
	offer.Pub = bytes.Repeat([]byte{9}, 32)
	tampered, _ := amisewire.MarshalFastID(offer)

	if _, _, _, err := NewEngine().AcceptOffer(b.id, b.priv, b.pub, b.dilPriv, b.dilPub, nil, tampered); err == nil {
		t.Fatal("offer with a substituted key share was accepted")
	}
}
