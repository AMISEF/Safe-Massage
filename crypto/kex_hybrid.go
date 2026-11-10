// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/AMISEF/amisewire"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// ErrReplay marks frames rejected because their nonce predates the receive
// chain. Genuine replays are rare in practice — far more often this means
// the SENDER's session state was rolled back (e.g. two Safe Massage processes
// sharing one identity, or a restored <id>.json), so they re-sent with
// nonces the receiver has already consumed. Callers should surface it as an
// actionable condition, not a security alarm.
var ErrReplay = errors.New("replay attack or message too old")

// ErrBadTag marks frames whose outer HMAC does not verify under this
// session's key. Nothing has been mutated when it is returned, so callers
// holding several sessions for one peer (current / next / previous during a
// re-key) can use it to try the next candidate.
var ErrBadTag = errors.New("invalid authentication tag ❌")

// ErrTooManySkipped is returned when a frame's counter is further ahead of
// the receive chain than maxSkip. Without this bound a peer could force the
// receiver to derive and cache an arbitrary number of message keys.
var ErrTooManySkipped = errors.New("too many skipped messages")

// Handshake roles, used for domain separation of the signed handshake
// message: an offer signature can never be replayed as an answer signature.
const (
	RoleOffer  byte = 1
	RoleAnswer byte = 2
)

// Domain-separation labels. Changing either one is a protocol break.
const (
	handshakeSigLabel = "SafeMassage-Handshake-Signature-v2"
	transcriptLabel   = "SafeMassage-Hybrid-Transcript-v2"
)

var lowSecurity = false

const maxSkip = 1000

// keyLabel returns a short hex prefix for easy visual identification.
func keyLabel(key []byte) string {
	if key == nil {
		return "<nil>"
	}
	return hex.EncodeToString(key[:4]) + "…"
}

// SecureMessage represents an encrypted transport unit in the system.
//
// The `bin:"N"` tags drive amisewire code generation (see
// kex_hybrid_amisewire.go, produced by `go run
// github.com/AMISEF/amisewire/cmd/bingen`). Only the four
// authenticated fields carry tags, so the generated MarshalBinID emits
// exactly the tag-free canonical form the HMAC is computed over —
// secureMessageHmacPayload needs no nil-then-re-marshal tricks.
//
// Tag is deliberately untagged: it is appended to the wire frame after the
// canonical body under secureMessageFieldTag. RequestKey/AcceptedKey are
// handshake fields transported outside the ratchet frame and never travel
// in a SecureMessage.
//
//amisewire:schema id=1
type SecureMessage struct {
	SenderID   string `bin:"1"`
	RatchetKey []byte `bin:"2"`
	Nonce      uint64 `bin:"3"`
	Ciphertext []byte `bin:"4"`

	Tag         []byte
	RequestKey  []byte
	AcceptedKey []byte
}

// secureMessageFieldTag is the wire field ID of the HMAC tag. It continues
// the numbering of the generated SecureMessageField* constants and must not
// collide with them.
const secureMessageFieldTag uint8 = 5

// SecurePeer holds the full cryptographic state of a participant.
type SecurePeer struct {
	ExpectedPeerHash []byte `json:"expectedPeerHash"`

	IdentityPrivate ed25519.PrivateKey `json:"identityPrivate"`
	IdentityPublic  ed25519.PublicKey  `json:"identityPublic"`

	PqcSignPrivate []byte
	PqcSignPublic  []byte

	Private []byte `json:"private"`
	Public  []byte `json:"public"`

	PqcPrivateKey []byte `json:"pqcPrivateKey"`
	PqcPublicKey  []byte `json:"pqcPublicKey"`

	DhPrivate      []byte `json:"dhPrivate"`
	DhPublic       []byte `json:"dhPublic"`
	RemoteDhPublic []byte `json:"remoteDhPublic"`

	RootKey []byte `json:"rootKey"`
	SendCk  []byte `json:"sendCk"`
	RecvCk  []byte `json:"recvCk"`
	HmacKey []byte `json:"hmacKey"`
	FileKey []byte `json:"fileKey"`

	SendNonce int `json:"sendNonce"`
	RecvNonce int `json:"recvNonce"`

	SkippedMessages map[string][]byte `json:"skippedMessages"`

	AmInitiator bool `json:"amInitiator"`

	RemotePendingKey []byte `json:"remotePendingKey"`
	PubPendingKey    []byte `json:"pubPendingKey"`
	PrivPnedingKey   []byte `json:"privPnedingKey"`

	// PendingDhRatchet records that the next Encrypt must rotate the DH
	// ratchet key. It is exported (and serialised) on purpose: every runtime
	// persists SecurePeer between operations, and losing this flag on reload
	// silently disabled the DH ratchet — and with it break-in recovery.
	PendingDhRatchet bool `json:"pendingDhRatchet"`

	// OfferID is the ID of the offer this (still pending) initiator session
	// is waiting on. FinishHandshake refuses an answer for any other offer,
	// so an old answer replayed by the transport cannot consume the pending
	// state. Cleared once the handshake completes.
	OfferID []byte `json:"offerId,omitempty"`

	// PeerID is the verified canonical ID of the remote peer, set when the
	// handshake completes.
	PeerID string `json:"peerId,omitempty"`

	SeenOffers map[string]bool `json:"seenOffers"`
}

// wipe overwrites a secret in place. Go gives no hard guarantee that no copy
// survives elsewhere (GC, stack growth), but it removes the long-lived
// reference that would otherwise be serialised with the session.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// WipeIdentitySecrets drops the session's references to the long-term
// signing keys. They are only needed to sign the offer/answer; keeping them
// inside every session multiplied the places a long-term key could leak from.
func (sp *SecurePeer) WipeIdentitySecrets() {
	// The slices alias the caller's identity keys — drop the reference, do
	// not zero the shared backing array.
	sp.IdentityPrivate = nil
	sp.PqcSignPrivate = nil
}

// wipeHandshakeSecrets erases the one-time X25519 and Kyber768 private keys
// once the session keys are derived. This is what makes the handshake
// forward-secret against a "record now, steal the device later" adversary:
// with these keys gone, a later state compromise no longer lets the recorded
// handshake be replayed into the initial root key — even by an attacker who
// can break X25519.
func (sp *SecurePeer) wipeHandshakeSecrets() {
	wipe(sp.Private)
	wipe(sp.PqcPrivateKey)
	sp.Private = nil
	sp.PqcPrivateKey = nil
}

func (sp *SecurePeer) PublicBytes() []byte {
	return sp.Public
}

func (sp *SecurePeer) IdentityPublicBytes() []byte {
	return sp.IdentityPublic
}

func (sp *SecurePeer) DhPubBytes() []byte {
	return sp.DhPublic
}

func (sp *SecurePeer) PqcPubBytes() []byte {
	return sp.PqcPublicKey
}

func GenerateDilithiumKeyPair() (privBytes []byte, pubBytes []byte) {
	scheme := mode3.Scheme()
	pub, priv, err := scheme.GenerateKey()
	if err != nil {
		panic(err)
	}
	privB, _ := priv.MarshalBinary()
	pubB, _ := pub.MarshalBinary()
	return privB, pubB
}

func DilithiumSign(privBytes, message []byte) []byte {
	scheme := mode3.Scheme()
	priv, err := scheme.UnmarshalBinaryPrivateKey(privBytes)
	if err != nil {
		panic(fmt.Sprintf("dilithium unmarshal private key: %v", err))
	}
	return scheme.Sign(priv, message, nil)
}

func DilithiumVerify(pubBytes, message, sig []byte) bool {
	scheme := mode3.Scheme()
	pub, err := scheme.UnmarshalBinaryPublicKey(pubBytes)
	if err != nil {
		return false
	}
	return scheme.Verify(pub, message, sig, nil)
}

// DerivePeerID builds the canonical peer ID using Base58:
// base58( ed25519IdentityPublic + sha3_256(DilithiumPublicKey) )
func DerivePeerID(identityPublic, dilithiumPublic []byte) string {
	h := sha3.New256()
	h.Write(dilithiumPublic)
	dilHash := h.Sum(nil)

	// Explicit copy — NEVER `append(identityPublic, ...)`. Callers hand us
	// slices that alias larger buffers (e.g. amisewire-decoded wire frames,
	// where Data points into the payload); append would then write dilHash
	// through their spare capacity and corrupt whatever field follows.
	combined := make([]byte, 0, len(identityPublic)+len(dilHash))
	combined = append(combined, identityPublic...)
	combined = append(combined, dilHash...)
	return base58.Encode(combined)
}

// GetSign creates the classical Ed25519 signature over this peer's handshake
// message. role is RoleOffer or RoleAnswer; kemCiphertext is the Kyber768
// ciphertext for an answer and nil for an offer.
func (sp *SecurePeer) GetSign(role byte, offerID, recipientID, kemCiphertext []byte) []byte {
	msg := sp.buildSignMessage(role, offerID, recipientID, kemCiphertext)
	return ed25519.Sign(sp.IdentityPrivate, msg)
}

// GetDilithiumSign returns the post-quantum Dilithium3 signature over the
// same message as GetSign.
func (sp *SecurePeer) GetDilithiumSign(role byte, offerID, recipientID, kemCiphertext []byte) []byte {
	msg := sp.buildSignMessage(role, offerID, recipientID, kemCiphertext)
	return DilithiumSign(sp.PqcSignPrivate, msg)
}

// buildSignMessage builds this peer's own handshake message.
func (sp *SecurePeer) buildSignMessage(role byte, offerID, recipientID, kemCiphertext []byte) []byte {
	return HandshakeSignMessage(
		role, recipientID,
		sp.IdentityPublicBytes(), sp.PublicBytes(), sp.DhPubBytes(),
		sp.PqcPubBytes(), sp.PqcSignPublic,
		offerID, kemCiphertext,
	)
}

// HandshakeSignMessage is the single source of truth for what a handshake
// signature covers. Signer and verifier both build it from their own view of
// the fields, so any field the transport altered makes verification fail.
//
// Every field is length-prefixed (no two field layouts can produce the same
// bytes), the message is domain-separated from every other signature this
// identity makes, and it carries the role. For an answer it also covers the
// Kyber768 ciphertext: without that, a party able to break X25519 could swap
// in a ciphertext of its own under the responder's still-valid signatures and
// take over the initiator's side of the session.
func HandshakeSignMessage(
	role byte,
	recipientID, signerIdentityPub, pub, dhPub, kyberPub, dilithiumPub,
	offerID, kemCiphertext []byte,
) []byte {
	fields := [][]byte{
		recipientID, signerIdentityPub, pub, dhPub, kyberPub, dilithiumPub,
		offerID, kemCiphertext,
	}
	size := len(handshakeSigLabel) + 1
	for _, f := range fields {
		size += 4 + len(f)
	}
	msg := make([]byte, 0, size)
	msg = append(msg, handshakeSigLabel...)
	msg = append(msg, role)
	for _, f := range fields {
		msg = appendLenPrefixed(msg, f)
	}
	return msg
}

// appendLenPrefixed appends a 4-byte big-endian length followed by the bytes.
func appendLenPrefixed(dst, field []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(field)))
	dst = append(dst, n[:]...)
	return append(dst, field...)
}

func GenerateOfferID() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// sortedByHash deterministically orders two byte arrays based on SHA-256 hash.
func (sp *SecurePeer) sortedByHash(a []byte, b []byte) ([]byte, []byte) {
	ha := sha256.Sum256(a)
	hb := sha256.Sum256(b)
	if bytes.Compare(ha[:], hb[:]) < 0 {
		return a, b
	}
	return b, a
}

// logKeyEvent prints a debug-safe representation of key material.
func (sp *SecurePeer) logKeyEvent(event string, keys map[string][]byte) {
	parts := []string{fmt.Sprintf("[KEY] %s", event)}
	for name, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", name, keyLabel(key)))
	}
	fmt.Println(strings.Join(parts, " | "))
}

// getSkipKeyStr generates a deterministic lookup key for skipped message keys.
func (sp *SecurePeer) getSkipKeyStr(dh string, n int) string {
	return fmt.Sprintf("%s:%d", dh, n)
}

// GetTranscript builds the handshake transcript hash that salts the root-key
// derivation.
//
// Both sides must arrive at the same value without agreeing on an order
// first, so the per-party items (identity, one-time X25519, ratchet DH,
// Kyber768 and Dilithium3 public keys of both peers) are hashed and sorted.
// The two values common to both sides — the offer ID and the Kyber
// ciphertext — are appended length-prefixed afterwards. Binding all of them
// means two sessions only share keys if they agree on every public value of
// the exchange, not just on the secrets.
func (sp *SecurePeer) GetTranscript(
	peerIdentityBytes, peerPublicBytes, peerDhPublicBytes,
	peerPqcPublicBytes, peerDilithiumPublicBytes,
	offerID, kemCiphertext []byte,
) []byte {
	items := [][]byte{
		sp.IdentityPublicBytes(),
		sp.PublicBytes(),
		sp.DhPubBytes(),
		sp.PqcPubBytes(),
		sp.PqcSignPublic,
		peerIdentityBytes,
		peerPublicBytes,
		peerDhPublicBytes,
		peerPqcPublicBytes,
		peerDilithiumPublicBytes,
	}

	hashedItems := make([][]byte, len(items))
	for i, item := range items {
		h := sha3.New256()
		h.Write(item)
		hashedItems[i] = h.Sum(nil)
	}

	sort.Slice(hashedItems, func(i, j int) bool {
		return bytes.Compare(hashedItems[i], hashedItems[j]) < 0
	})

	hashBuilder := sha3.New512()
	hashBuilder.Write([]byte(transcriptLabel))
	for _, h := range hashedItems {
		hashBuilder.Write(h)
	}
	hashBuilder.Write(appendLenPrefixed(nil, offerID))
	hashBuilder.Write(appendLenPrefixed(nil, kemCiphertext))

	return hashBuilder.Sum(nil)
}

// Handshake performs hybrid key agreement (ECDH + PQC) and session setup.
//
// peerRole is the role of the message being verified: RoleOffer when the
// responder checks an offer, RoleAnswer when the initiator checks an answer.
// kemCiphertext is the Kyber768 ciphertext carried by the answer; both sides
// pass the same value (the responder the one it just produced, the initiator
// the one it received) so it is covered by the answer signature and by the
// transcript.
//
// SECURITY NOTE: this function verifies that peerEd25519Sig/peerDilithiumSig
// are valid signatures BY peerIdentityBytes/peerDilithiumPublicBytes over msg.
// That check alone is self-consistent and does NOT prove peerIdentityBytes
// belongs to the SenderId the caller believes it's talking to. Callers
// (AcceptOffer, FinishHandshake) MUST independently verify
// DerivePeerID(peerIdentityBytes, peerDilithiumPublicBytes) == claimedSenderId
// before calling this, or before trusting the returned peer identity.
func (sp *SecurePeer) Handshake(
	peerRole byte,
	peerIdentityBytes, peerPublicBytes, peerDhPublicBytes,
	peerKyberPublicBytes, peerDilithiumPublicBytes,
	peerEd25519Sig, peerDilithiumSig,
	pqcSharedSecret, offerID, recipientId, kemCiphertext []byte,
) error {

	// Reject malformed-length Ed25519 public keys before calling ed25519.Verify,
	// which panics (rather than returning false) on keys that aren't exactly
	// ed25519.PublicKeySize bytes. Without this, a tampered/truncated IdPub
	// field is a one-shot remote DoS.
	if len(peerIdentityBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("❌ invalid identity public key length: got %d, want %d",
			len(peerIdentityBytes), ed25519.PublicKeySize)
	}
	// Every other public value has exactly one valid size too. Checking them
	// up front keeps malformed input out of the primitives below.
	if len(peerPublicBytes) != curve25519.PointSize || len(peerDhPublicBytes) != curve25519.PointSize {
		return fmt.Errorf("❌ invalid X25519 public key length")
	}
	if len(peerKyberPublicBytes) != kyber768.PublicKeySize {
		return fmt.Errorf("❌ invalid Kyber768 public key length")
	}
	if len(peerDilithiumPublicBytes) != mode3.PublicKeySize {
		return fmt.Errorf("❌ invalid Dilithium3 public key length")
	}
	if len(kemCiphertext) != kyber768.CiphertextSize {
		return fmt.Errorf("❌ invalid Kyber768 ciphertext length")
	}
	if len(pqcSharedSecret) != kyber768.SharedKeySize {
		return fmt.Errorf("❌ invalid PQC shared secret length")
	}

	// An offer is signed before any ciphertext exists; only the answer's
	// signature covers it.
	var signedCiphertext []byte
	if peerRole == RoleAnswer {
		signedCiphertext = kemCiphertext
	}
	msg := HandshakeSignMessage(
		peerRole, recipientId,
		peerIdentityBytes, peerPublicBytes, peerDhPublicBytes,
		peerKyberPublicBytes, peerDilithiumPublicBytes,
		offerID, signedCiphertext,
	)

	// 1. Verify Ed25519 (classical).
	if !ed25519.Verify(peerIdentityBytes, msg, peerEd25519Sig) {
		return fmt.Errorf("❌ invalid Ed25519 signature")
	}

	// 2. Verify Dilithium3 (post-quantum) — both must pass.
	if !DilithiumVerify(peerDilithiumPublicBytes, msg, peerDilithiumSig) {
		return fmt.Errorf("❌ invalid Dilithium signature")
	}

	// 3. Verify ID binding (peer pinning), if pinned.
	//
	// ExpectedPeerHash stores the base58-encoded DerivePeerID string
	// (identity pub + sha3-256(dilithium pub)). We compare against the
	// correctly-derived expectedID; the old raw-bytes comparison was dead code.
	expectedID := DerivePeerID(peerIdentityBytes, peerDilithiumPublicBytes)
	if sp.ExpectedPeerHash != nil &&
		!bytes.Equal([]byte(expectedID), sp.ExpectedPeerHash) {
		return fmt.Errorf("❌ peer ID mismatch")
	}

	// X25519 reports an error for low-order points (all-zero output). Those
	// must abort the handshake rather than feed a known value into the KDF.
	eccShared, err := curve25519.X25519(sp.Private, peerPublicBytes)
	if err != nil {
		return fmt.Errorf("❌ invalid X25519 key share: %w", err)
	}
	dhShared, err := curve25519.X25519(sp.DhPrivate, peerDhPublicBytes)
	if err != nil {
		return fmt.Errorf("❌ invalid ratchet key share: %w", err)
	}

	// Explicit copy — never append(eccShared, ...): eccShared may alias a
	// buffer with spare capacity (circl-returned slices are not guaranteed
	// exact-cap), and appending would write pqcSharedSecret through it.
	hybridSharedSecret := make([]byte, 0, len(eccShared)+len(pqcSharedSecret))
	hybridSharedSecret = append(hybridSharedSecret, eccShared...)
	hybridSharedSecret = append(hybridSharedSecret, pqcSharedSecret...)

	p1, _ := sp.sortedByHash(peerIdentityBytes, sp.IdentityPublicBytes())
	sp.AmInitiator = bytes.Equal(p1, sp.IdentityPublicBytes())

	transcript := sp.GetTranscript(
		peerIdentityBytes, peerPublicBytes, peerDhPublicBytes,
		peerKyberPublicBytes, peerDilithiumPublicBytes,
		offerID, kemCiphertext,
	)

	hkdfReader := hkdf.New(sha256.New, hybridSharedSecret, transcript, []byte("initial-root"))
	rootMat := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, rootMat); err != nil {
		return fmt.Errorf("derive root key: %w", err)
	}
	wipe(hybridSharedSecret)
	wipe(eccShared)
	sp.RootKey = rootMat

	sp.RemoteDhPublic = append([]byte(nil), peerDhPublicBytes...)

	matReader := hkdf.New(sha256.New, dhShared, sp.RootKey, []byte("ratchet-root"))
	mat := make([]byte, 160)
	if _, err := io.ReadFull(matReader, mat); err != nil {
		return fmt.Errorf("derive session keys: %w", err)
	}
	wipe(dhShared)

	if sp.AmInitiator {
		sp.SendCk = mat[0:32]
		sp.RecvCk = mat[32:64]
		sp.RootKey = mat[64:96]
		sp.HmacKey = mat[96:128]
		sp.FileKey = mat[128:160]
	} else {
		sp.RootKey = mat[64:96]
		sp.RecvCk = mat[0:32]
		sp.SendCk = mat[32:64]
		sp.HmacKey = mat[96:128]
		sp.FileKey = mat[128:160]
	}

	sp.SendNonce = 0
	sp.RecvNonce = 0

	sp.PendingDhRatchet = !sp.AmInitiator

	sp.PeerID = expectedID
	sp.OfferID = nil
	sp.wipeHandshakeSecrets()

	return nil
}

// SkipMessageKeys advances the receive ratchet up to a target message index.
func (sp *SecurePeer) SkipMessageKeys(untilMsgNumber int) error {
	if sp.RecvNonce+maxSkip < untilMsgNumber {
		return ErrTooManySkipped
	}

	remoteDhStr := base64.StdEncoding.EncodeToString(sp.RemoteDhPublic)

	if sp.SkippedMessages == nil {
		sp.SkippedMessages = make(map[string][]byte)
	}

	for sp.RecvNonce < untilMsgNumber {
		nextCk, mk := RatchetStep(sp.RecvCk)
		sp.RecvCk = nextCk
		sp.SkippedMessages[sp.getSkipKeyStr(remoteDhStr, sp.RecvNonce)] = mk
		sp.RecvNonce++
	}
	return nil
}

// DhRatchet updates the receive-side Diffie-Hellman state. It reports an
// error (and changes nothing) when remoteKey is not a usable X25519 share.
func (sp *SecurePeer) DhRatchet(remoteKey []byte) error {
	if len(remoteKey) != curve25519.PointSize {
		return fmt.Errorf("invalid ratchet key length")
	}
	dhShared, err := curve25519.X25519(sp.DhPrivate, remoteKey)
	if err != nil {
		return fmt.Errorf("invalid ratchet key: %w", err)
	}

	hkdfReader := hkdf.New(sha256.New, dhShared, sp.RootKey, []byte("ratchet-root"))
	material := make([]byte, 64)
	if _, err := io.ReadFull(hkdfReader, material); err != nil {
		return err
	}
	wipe(dhShared)

	// Copy: remoteKey usually aliases the caller's wire buffer.
	sp.RemoteDhPublic = append([]byte(nil), remoteKey...)
	sp.RootKey = material[:32]
	sp.RecvCk = material[32:]
	sp.RecvNonce = 0

	sp.PendingDhRatchet = true
	return nil
}

// maxWireNonce bounds a nonce read off the wire before it is narrowed to
// the int used by the ratchet counters, so a hostile 64-bit value can never
// wrap negative on a 32-bit build.
const maxWireNonce = uint64(1) << 31

// secureMessageHmacPayload encodes the tag-free canonical form used for HMAC
// computation. It is exactly the generated MarshalBinID output — field IDs and
// their order are part of the wire contract, so do not reorder the tagged
// fields in SecureMessage. Tag, RequestKey and AcceptedKey are excluded:
// the tag authenticates this payload, and the two key fields are handshake
// material transported outside the ratchet frame.
func secureMessageHmacPayload(msg *SecureMessage) ([]byte, error) {
	return amisewire.MarshalFastID(msg)
}

// parseSecureMessage decodes a wire frame produced by Encrypt back into a
// SecureMessage. The four authenticated fields are handled by the generated
// UnmarshalBinID; the tag is read separately since it is deliberately outside
// the canonical HMAC payload.
func parseSecureMessage(payloadBytes []byte) (*SecureMessage, error) {
	fields, err := amisewire.DecodeID(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("error parsing message frame: %w", err)
	}

	var msg SecureMessage
	if err := msg.UnmarshalBinID(fields); err != nil {
		return nil, fmt.Errorf("error parsing message frame: %w", err)
	}
	for _, f := range fields {
		if f.ID == secureMessageFieldTag {
			msg.Tag = f.Data
		}
	}

	if msg.Nonce >= maxWireNonce {
		return nil, fmt.Errorf("nonce %d out of range", msg.Nonce)
	}
	return &msg, nil
}

// SenderIDFromFrame reads just the sender ID out of a wire frame, without
// verifying it. Callers use it to pick which session should attempt the
// decrypt; the sender is only trustworthy once Decrypt validates the HMAC
// under that session's key.
func SenderIDFromFrame(payloadBytes []byte) (string, error) {
	msg, err := parseSecureMessage(payloadBytes)
	if err != nil {
		return "", err
	}
	return msg.SenderID, nil
}

// Encrypt produces an authenticated encrypted message using the send ratchet.
func (sp *SecurePeer) Encrypt(senderName string, plaintext []byte) ([]byte, error) {
	var mk []byte
	var currentDhPublic []byte

	if !lowSecurity {
		if sp.PendingDhRatchet {
			// Derive everything first and commit only on success, so a
			// failure cannot leave a half-rotated ratchet behind.
			newPriv, newPub := GenerateX25519KeyPair()

			dhShared, err := curve25519.X25519(newPriv, sp.RemoteDhPublic)
			if err != nil {
				return nil, fmt.Errorf("ratchet key agreement: %w", err)
			}
			hkdfReader := hkdf.New(sha256.New, dhShared, sp.RootKey, []byte("ratchet-root"))
			material := make([]byte, 64)
			if _, err := io.ReadFull(hkdfReader, material); err != nil {
				return nil, err
			}
			wipe(dhShared)

			sp.DhPrivate, sp.DhPublic = newPriv, newPub
			sp.RootKey = material[:32]
			sp.SendCk = material[32:]
			sp.SendNonce = 0

			sp.PendingDhRatchet = false
		}

		var nextCk []byte
		nextCk, mk = RatchetStep(sp.SendCk)
		sp.SendCk = nextCk
		currentDhPublic = sp.DhPublic

	} else {
		info := IntToBytes(sp.SendNonce, 8)
		h := hkdf.Expand(sha256.New, sp.SendCk, info)
		mk = make([]byte, 32)
		io.ReadFull(h, mk)
		currentDhPublic = sp.DhPublic
	}

	cipher, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, err
	}
	nonce := IntToBytes(sp.SendNonce, 24)
	aad := make([]byte, 0, len(currentDhPublic)+8)
	aad = append(aad, currentDhPublic...)
	aad = append(aad, IntToBytes(sp.SendNonce, 8)...)

	ciphertext := cipher.Seal(nil, nonce, plaintext, aad)

	msg := SecureMessage{
		SenderID:   senderName,
		RatchetKey: currentDhPublic,
		Nonce:      uint64(sp.SendNonce),
		Ciphertext: ciphertext,
	}

	// Compute HMAC over the tag-free canonical payload.
	canonical, err := secureMessageHmacPayload(&msg)
	if err != nil {
		return nil, fmt.Errorf("encoding canonical payload: %w", err)
	}
	mac := hmac.New(sha3.New256, sp.HmacKey)
	mac.Write(canonical)
	msg.Tag = mac.Sum(nil)

	// Wire frame: same fields as canonical + tag appended last.
	var enc amisewire.Encoder
	if err := msg.MarshalBinID(&enc); err != nil {
		return nil, fmt.Errorf("encoding message frame: %w", err)
	}
	enc.AddID(secureMessageFieldTag, msg.Tag)
	wire, err := enc.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encoding message frame: %w", err)
	}

	sp.SendNonce++
	return wire, nil
}

func (sp *SecurePeer) VerifyCiphertext(mk []byte, n int, ciphertext []byte, dhPub []byte) bool {
	cipher, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return false
	}

	nonceBytes := IntToBytes(n, 24)
	aad := make([]byte, 0, len(dhPub)+8)
	aad = append(aad, dhPub...)
	aad = append(aad, IntToBytes(n, 8)...)

	aadCopy := make([]byte, len(aad))
	copy(aadCopy, aad)

	_, err = cipher.Open(nil, nonceBytes, ciphertext, aadCopy)
	return err == nil
}

// recvSnapshot is everything Decrypt may change on the receive side. Taking
// it up front lets a failed decrypt be undone completely.
type recvSnapshot struct {
	remoteDhPublic   []byte
	rootKey          []byte
	recvCk           []byte
	recvNonce        int
	pendingDhRatchet bool

	addedSkipped   []string          // cache entries created by this call
	removedSkipped map[string][]byte // cache entries consumed by this call
}

func (sp *SecurePeer) snapshotRecv() *recvSnapshot {
	return &recvSnapshot{
		remoteDhPublic:   sp.RemoteDhPublic,
		rootKey:          sp.RootKey,
		recvCk:           sp.RecvCk,
		recvNonce:        sp.RecvNonce,
		pendingDhRatchet: sp.PendingDhRatchet,
	}
}

func (sp *SecurePeer) restoreRecv(snap *recvSnapshot) {
	sp.RemoteDhPublic = snap.remoteDhPublic
	sp.RootKey = snap.rootKey
	sp.RecvCk = snap.recvCk
	sp.RecvNonce = snap.recvNonce
	sp.PendingDhRatchet = snap.pendingDhRatchet
	for _, k := range snap.addedSkipped {
		delete(sp.SkippedMessages, k)
	}
	for k, v := range snap.removedSkipped {
		sp.SkippedMessages[k] = v
	}
}

// Decrypt validates and decrypts an incoming SecureMessage.
// Returns (senderID, plaintext, error).
//
// Decrypt is all-or-nothing: if the frame is rejected for any reason the
// session is left exactly as it was. That matters because the frame's
// ratchet key and counter steer the receive ratchet *before* the AEAD can
// vouch for them — without the rollback, a single stale or replayed frame
// from an earlier ratchet epoch re-keyed the receive chain to a dead key and
// permanently broke the session.
func (sp *SecurePeer) Decrypt(payloadBytes []byte) (string, []byte, error) {
	msg, err := parseSecureMessage(payloadBytes)
	if err != nil {
		return "", nil, err
	}

	// Verify HMAC over the tag-free canonical form.
	canonical, err := secureMessageHmacPayload(msg)
	if err != nil {
		return "", nil, fmt.Errorf("encoding canonical payload: %w", err)
	}
	mac := hmac.New(sha3.New256, sp.HmacKey)
	mac.Write(canonical)
	calculatedTag := mac.Sum(nil)

	if !hmac.Equal(msg.Tag, calculatedTag) {
		return "", nil, ErrBadTag
	}

	snap := sp.snapshotRecv()
	plaintext, err := sp.decryptVerified(msg, snap)
	if err != nil {
		sp.restoreRecv(snap)
		return "", nil, err
	}
	return msg.SenderID, plaintext, nil
}

// decryptVerified runs the ratchet for a frame whose HMAC already verified.
// Every cache mutation is recorded in snap so Decrypt can undo it.
func (sp *SecurePeer) decryptVerified(msg *SecureMessage, snap *recvSnapshot) ([]byte, error) {
	// The ratchet counters are ints; msg.Nonce was already bounded by
	// parseSecureMessage so this narrowing cannot go negative.
	nonce := int(msg.Nonce)

	if lowSecurity {
		info := IntToBytes(nonce, 8)
		h := hkdf.Expand(sha256.New, sp.RecvCk, info)
		mk := make([]byte, 32)
		io.ReadFull(h, mk)

		return sp.DecryptWithKey(mk, nonce, msg.Ciphertext, msg.RatchetKey)
	}

	if sp.SkippedMessages == nil {
		sp.SkippedMessages = make(map[string][]byte)
	}

	// Check skipped-message cache first.
	skipKeyStr := sp.getSkipKeyStr(base64.StdEncoding.EncodeToString(msg.RatchetKey), nonce)
	if mk, exists := sp.SkippedMessages[skipKeyStr]; exists {
		snap.removedSkipped = map[string][]byte{skipKeyStr: mk}
		delete(sp.SkippedMessages, skipKeyStr)
		return sp.DecryptWithKey(mk, nonce, msg.Ciphertext, msg.RatchetKey)
	}

	// DH ratchet step if the sender has rotated their key.
	if sp.RemoteDhPublic == nil || !bytes.Equal(msg.RatchetKey, sp.RemoteDhPublic) {
		if err := sp.DhRatchet(msg.RatchetKey); err != nil {
			return nil, err
		}
	}

	// Reject replays / messages from a past epoch.
	if nonce < sp.RecvNonce {
		return nil, fmt.Errorf("%w (N=%d, expected >= %d)",
			ErrReplay, nonce, sp.RecvNonce)
	}

	// Bound the gap before deriving anything for it.
	if nonce-sp.RecvNonce > maxSkip {
		return nil, ErrTooManySkipped
	}

	// Advance chain key, stashing keys for any gaps (out-of-order delivery).
	remoteDhStr := base64.StdEncoding.EncodeToString(sp.RemoteDhPublic)
	for sp.RecvNonce < nonce {
		nextCk, mk := RatchetStep(sp.RecvCk)
		sp.RecvCk = nextCk
		keyStr := sp.getSkipKeyStr(remoteDhStr, sp.RecvNonce)
		sp.SkippedMessages[keyStr] = mk
		snap.addedSkipped = append(snap.addedSkipped, keyStr)
		sp.RecvNonce++
	}

	nextCk, mk := RatchetStep(sp.RecvCk)
	sp.RecvCk = nextCk
	sp.RecvNonce++

	return sp.DecryptWithKey(mk, nonce, msg.Ciphertext, msg.RatchetKey)
}

// DecryptWithKey performs AEAD decryption using a derived message key.
func (sp *SecurePeer) DecryptWithKey(mk []byte, n int, ciphertext []byte, dhPub []byte) ([]byte, error) {
	cipher, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, err
	}

	nonceBytes := IntToBytes(n, 24)

	aad := make([]byte, 0, len(dhPub)+8)
	aad = append(aad, dhPub...)
	aad = append(aad, IntToBytes(n, 8)...)

	plaintext, err := cipher.Open(nil, nonceBytes, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("ciphertext tampered or invalid AEAD")
	}

	return plaintext, nil
}
