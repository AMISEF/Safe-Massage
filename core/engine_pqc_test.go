// Project: Safe Massage
// Author: AMISEF
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/AMISEF/AmiseWire"
	"github.com/AMISEF/safe-massage/crypto"
	"github.com/AMISEF/safe-massage/internal/pqc"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/ed25519"
)

type pqTestIdentity struct {
	id               string
	identityPrivate  ed25519.PrivateKey
	identityPublic   ed25519.PublicKey
	dilithiumPrivate []byte
	dilithiumPublic  []byte
}

func newPQTestIdentity(t *testing.T, discriminator byte) pqTestIdentity {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i*19) ^ discriminator
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := append(ed25519.PublicKey(nil), private[32:]...)
	dilithiumPublic, dilithiumPrivate, err := pqc.DilithiumKeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return pqTestIdentity{
		id:               crypto.DerivePeerID(public, dilithiumPublic),
		identityPrivate:  private,
		identityPublic:   public,
		dilithiumPrivate: dilithiumPrivate,
		dilithiumPublic:  dilithiumPublic,
	}
}

func createPQTestOffer(t *testing.T, e *Engine, sender, recipient pqTestIdentity) (*crypto.SecurePeer, []byte) {
	t.Helper()
	peer, wire, err := e.CreateOffer(sender.id, sender.identityPrivate, sender.identityPublic,
		sender.dilithiumPrivate, sender.dilithiumPublic, recipient.id)
	if err != nil {
		t.Fatal(err)
	}
	return peer, wire
}

func acceptPQTestOffer(t *testing.T, e *Engine, recipient pqTestIdentity, offer []byte) (*crypto.SecurePeer, []byte) {
	t.Helper()
	_, peer, wire, err := e.AcceptOffer(recipient.id, recipient.identityPrivate, recipient.identityPublic,
		recipient.dilithiumPrivate, recipient.dilithiumPublic, nil, offer)
	if err != nil {
		t.Fatal(err)
	}
	return peer, wire
}

// Resign tampered fixtures with the old Go implementation. This proves that
// signed malformed material is rejected and that legacy signatures still work.
func legacyPQTestSign(t *testing.T, signer pqTestIdentity, recipient string, pub, dh, kyber, dilithium, offerID []byte) ([]byte, []byte) {
	t.Helper()
	recipientBytes, err := base58.Decode(recipient)
	if err != nil {
		t.Fatal(err)
	}
	message := bytes.Join([][]byte{recipientBytes, pub, dh, kyber, dilithium, offerID}, nil)
	private, err := mode3.Scheme().UnmarshalBinaryPrivateKey(signer.dilithiumPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(signer.identityPrivate, message), mode3.Scheme().Sign(private, message, nil)
}

func pqTestPeerSnapshot(t *testing.T, peer *crypto.SecurePeer) []byte {
	t.Helper()
	snapshot, err := json.Marshal(peer)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestEngineRustPQRoundTrip(t *testing.T) {
	e := NewEngine()
	alice, bob := newPQTestIdentity(t, 0x15), newPQTestIdentity(t, 0xe2)
	alicePeer, offerWire := createPQTestOffer(t, e, alice, bob)
	_, err := base58.Decode(alice.id)
	if err != nil || alice.id == bob.id {
		t.Fatalf("invalid or repeated peer identity: %v", err)
	}
	offer, err := DecodeOffer(offerWire)
	if err != nil {
		t.Fatal(err)
	}
	if len(offer.KyberPub) != pqc.KyberPublicKeySize || len(offer.DilithiumPub) != pqc.DilithiumPublicKeySize || len(offer.DilithiumSign) != pqc.DilithiumSignatureSize {
		t.Fatal("offer does not contain canonical round-3 PQ material")
	}
	// Replace the Rust-produced signature with a legacy CIRCL signature.
	offer.Sign, offer.DilithiumSign = legacyPQTestSign(t, alice, bob.id, offer.Pub, offer.DhPub, offer.KyberPub, offer.DilithiumPub, offer.OfferID)
	legacyOffer, err := amisewire.MarshalFastID(offer)
	if err != nil {
		t.Fatal(err)
	}
	senderID, bobPeer, answerWire, err := e.AcceptOffer(bob.id, bob.identityPrivate, bob.identityPublic,
		bob.dilithiumPrivate, bob.dilithiumPublic, nil, legacyOffer)
	if err != nil || senderID != alice.id {
		t.Fatalf("accept legacy-signed offer: sender matches = %v, error = %v", senderID == alice.id, err)
	}
	peerID, err := e.FinishHandshake(alice.id, alicePeer, answerWire)
	if err != nil || peerID != bob.id {
		t.Fatalf("finish handshake: peer matches = %v, error = %v", peerID == bob.id, err)
	}
	if !bytes.Equal(alicePeer.RootKey, bobPeer.RootKey) || !bytes.Equal(alicePeer.HmacKey, bobPeer.HmacKey) || !bytes.Equal(alicePeer.FileKey, bobPeer.FileKey) ||
		!bytes.Equal(alicePeer.SendCk, bobPeer.RecvCk) || !bytes.Equal(alicePeer.RecvCk, bobPeer.SendCk) {
		t.Fatal("hybrid handshake did not derive matching session and direction keys")
	}
	for _, exchange := range []struct {
		sender, recipient *crypto.SecurePeer
		senderID          string
		message           []byte
	}{
		{alicePeer, bobPeer, alice.id, []byte("سلام از آلیس")},
		{bobPeer, alicePeer, bob.id, []byte("reply from Bob")},
		{alicePeer, bobPeer, alice.id, []byte{0, 0xff, 0, 0x81}},
		{bobPeer, alicePeer, bob.id, nil},
	} {
		wire, err := exchange.sender.Encrypt(exchange.senderID, exchange.message)
		if err != nil {
			t.Fatal(err)
		}
		sender, plaintext, err := exchange.recipient.Decrypt(wire)
		if err != nil || sender != exchange.senderID || !bytes.Equal(plaintext, exchange.message) {
			t.Fatalf("encrypted exchange failed: sender matches = %v, plaintext matches = %v, error = %v", sender == exchange.senderID, bytes.Equal(plaintext, exchange.message), err)
		}
	}
	existing := map[string]*crypto.SecurePeer{alice.id: bobPeer}
	if _, _, _, err := e.AcceptOffer(bob.id, bob.identityPrivate, bob.identityPublic,
		bob.dilithiumPrivate, bob.dilithiumPublic, existing, legacyOffer); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("accepted a repeated offer after a Rust-backed handshake: %v", err)
	}
}

func TestEngineRejectsMalformedPQOffers(t *testing.T) {
	e := NewEngine()
	alice, bob := newPQTestIdentity(t, 0x2a), newPQTestIdentity(t, 0xc4)
	_, original := createPQTestOffer(t, e, alice, bob)
	cases := []struct {
		name   string
		mutate func(*HandShakeOffer)
		resign bool
	}{
		{"truncated Kyber public", func(o *HandShakeOffer) { o.KyberPub = o.KyberPub[:len(o.KyberPub)-1] }, true},
		{"missing Kyber public", func(o *HandShakeOffer) { o.KyberPub = nil }, true},
		{"truncated Dilithium public", func(o *HandShakeOffer) { o.DilithiumPub = o.DilithiumPub[:len(o.DilithiumPub)-1] }, true},
		{"truncated PQ signature", func(o *HandShakeOffer) { o.DilithiumSign = o.DilithiumSign[:len(o.DilithiumSign)-1] }, false},
		{"signature with suffix", func(o *HandShakeOffer) { o.DilithiumSign = append(o.DilithiumSign, 0) }, false},
		{"tampered PQ signature", func(o *HandShakeOffer) { o.DilithiumSign[0] ^= 1 }, false},
		{"signed low-order ratchet key", func(o *HandShakeOffer) { o.DhPub = make([]byte, 32) }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			offer, err := DecodeOffer(original)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(offer)
			if tc.resign {
				offer.SenderId = crypto.DerivePeerID(offer.IdPub, offer.DilithiumPub)
				offer.Sign, offer.DilithiumSign = legacyPQTestSign(t, alice, bob.id, offer.Pub, offer.DhPub, offer.KyberPub, offer.DilithiumPub, offer.OfferID)
			}
			wire, err := amisewire.MarshalFastID(offer)
			if err != nil {
				t.Fatal(err)
			}
			senderID, peer, answer, err := e.AcceptOffer(bob.id, bob.identityPrivate, bob.identityPublic,
				bob.dilithiumPrivate, bob.dilithiumPublic, nil, wire)
			if err == nil || peer != nil || len(answer) != 0 || senderID != "" {
				t.Fatal("malformed offer returned successful session material")
			}
		})
	}
	acceptPQTestOffer(t, e, bob, original)
}

func TestEngineRejectsMalformedPQAnswersWithoutStateChanges(t *testing.T) {
	e := NewEngine()
	alice, bob := newPQTestIdentity(t, 0x3e), newPQTestIdentity(t, 0xbc)
	pending, offerWire := createPQTestOffer(t, e, alice, bob)
	_, original := acceptPQTestOffer(t, e, bob, offerWire)
	before := pqTestPeerSnapshot(t, pending)
	cases := []struct {
		name   string
		mutate func(*HandShakeAnswer)
		resign bool
	}{
		{"missing ciphertext", func(a *HandShakeAnswer) { a.KyberCiphertext = nil }, false},
		{"truncated ciphertext", func(a *HandShakeAnswer) { a.KyberCiphertext = a.KyberCiphertext[:len(a.KyberCiphertext)-1] }, false},
		{"ciphertext with suffix", func(a *HandShakeAnswer) { a.KyberCiphertext = append(a.KyberCiphertext, 0) }, false},
		{"truncated Kyber public", func(a *HandShakeAnswer) { a.KyberPub = a.KyberPub[:len(a.KyberPub)-1] }, true},
		{"truncated Dilithium public", func(a *HandShakeAnswer) { a.DilithiumPub = a.DilithiumPub[:len(a.DilithiumPub)-1] }, true},
		{"truncated PQ signature", func(a *HandShakeAnswer) { a.DilithiumSign = a.DilithiumSign[:len(a.DilithiumSign)-1] }, false},
		{"signature with suffix", func(a *HandShakeAnswer) { a.DilithiumSign = append(a.DilithiumSign, 0) }, false},
		{"tampered PQ signature", func(a *HandShakeAnswer) { a.DilithiumSign[len(a.DilithiumSign)/2] ^= 0x80 }, false},
		{"signed low-order ratchet key", func(a *HandShakeAnswer) { a.DhPub = make([]byte, 32) }, true},
		{"signed truncated ratchet key", func(a *HandShakeAnswer) { a.DhPub = a.DhPub[:31] }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			answer, err := DecodeAnswer(original)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(answer)
			if tc.resign {
				answer.SenderId = crypto.DerivePeerID(answer.IdPub, answer.DilithiumPub)
				answer.Sign, answer.DilithiumSign = legacyPQTestSign(t, bob, alice.id, answer.Pub, answer.DhPub, answer.KyberPub, answer.DilithiumPub, answer.OfferID)
			}
			wire, err := amisewire.MarshalFastID(answer)
			if err != nil {
				t.Fatal(err)
			}
			if peerID, err := e.FinishHandshake(alice.id, pending, wire); err == nil || peerID != "" {
				t.Fatal("malformed answer was accepted")
			}
			if !bytes.Equal(before, pqTestPeerSnapshot(t, pending)) {
				t.Fatal("rejected answer changed pending session state")
			}
		})
	}
	if _, err := e.FinishHandshake(alice.id, pending, original); err != nil {
		t.Fatalf("a valid answer failed after malformed attempts: %v", err)
	}
}

func TestEngineCorruptLocalPQSigningKeyReturnsError(t *testing.T) {
	e := NewEngine()
	alice, bob := newPQTestIdentity(t, 0x44), newPQTestIdentity(t, 0xa8)
	_, validOffer := createPQTestOffer(t, e, alice, bob)
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"missing", func(_ []byte) []byte { return nil }},
		{"truncated", func(key []byte) []byte { return key[:len(key)-1] }},
		{"noncanonical eta", func(key []byte) []byte { key[96] = 0xff; return key }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badAlice := tc.mutate(bytes.Clone(alice.dilithiumPrivate))
			if peer, wire, err := e.CreateOffer(alice.id, alice.identityPrivate, alice.identityPublic,
				badAlice, alice.dilithiumPublic, bob.id); err == nil || peer != nil || len(wire) != 0 {
				t.Fatal("corrupt local signing key did not return an offer error")
			}
			badBob := tc.mutate(bytes.Clone(bob.dilithiumPrivate))
			if sender, peer, wire, err := e.AcceptOffer(bob.id, bob.identityPrivate, bob.identityPublic,
				badBob, bob.dilithiumPublic, nil, validOffer); err == nil || sender != "" || peer != nil || len(wire) != 0 {
				t.Fatal("corrupt local signing key did not return an answer error")
			}
		})
	}
}

func TestEngineNilPendingReturnsError(t *testing.T) {
	if peerID, err := NewEngine().FinishHandshake("", nil, nil); err == nil || peerID != "" {
		t.Fatal("missing pending state must return an error")
	}
}

func TestEngineHandshakeRejectsMalformedPQSharedSecret(t *testing.T) {
	e := NewEngine()
	alice, bob := newPQTestIdentity(t, 0x58), newPQTestIdentity(t, 0x93)
	pending, offerWire := createPQTestOffer(t, e, alice, bob)
	_, answerWire := acceptPQTestOffer(t, e, bob, offerWire)
	answer, err := DecodeAnswer(answerWire)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := base58.Decode(alice.id)
	if err != nil {
		t.Fatal(err)
	}
	before := pqTestPeerSnapshot(t, pending)
	for _, size := range []int{0, pqc.SharedSecretSize - 1, pqc.SharedSecretSize + 1} {
		err := pending.Handshake(answer.IdPub, answer.Pub, answer.DhPub,
			answer.KyberPub, answer.DilithiumPub, answer.Sign, answer.DilithiumSign,
			make([]byte, size), answer.OfferID, recipient)
		if err == nil || !bytes.Equal(before, pqTestPeerSnapshot(t, pending)) {
			t.Fatalf("malformed PQ shared secret of length %d was accepted or changed session state", size)
		}
	}
}
