// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Package messenger is the client-side session manager of the Safe Massage
// messenger. It sits on top of the protocol engine:
//
//	crypto  ←  core/engine  ←  messenger  ←  wasm bridge (browser)
//
// core and crypto know how to run one handshake and one ratchet. A messenger
// has to run them for years against peers that go offline, restore backups,
// re-key and occasionally both start a handshake at the same moment. This
// package owns that life cycle:
//
//   - one Account (long-term hybrid identity) with any number of peers
//   - per peer: the session in use, the one being rotated in, the one being
//     rotated out, and offers still waiting for an answer
//   - a deterministic rule for simultaneous handshakes
//   - periodic re-keying with a fresh hybrid (X25519 + Kyber768) exchange
//
// It is pure Go with no I/O: state goes in and out as bytes and the caller
// decides where to keep it. That keeps it testable natively and identical in
// the browser.
package messenger

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/AMISEF/safe-massage/core"
	"github.com/AMISEF/safe-massage/crypto"
	"github.com/AMISEF/safe-massage/internal/authproto"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/sha3"
)

// Account is one user identity and every session it holds.
//
// An Account is not safe for concurrent use; the browser build drives it
// from a single thread.
type Account struct {
	id      string
	idPriv  ed25519.PrivateKey
	idPub   ed25519.PublicKey
	dilPriv []byte
	dilPub  []byte

	peers map[string]*peerState
	eng   *core.Engine
	now   func() time.Time
}

// identityRecord is the persisted form of the long-term identity.
type identityRecord struct {
	Version          int    `json:"v"`
	ID               string `json:"id"`
	IdentityPrivate  []byte `json:"identityPrivate"`
	IdentityPublic   []byte `json:"identityPublic"`
	DilithiumPrivate []byte `json:"dilithiumPrivate"`
	DilithiumPublic  []byte `json:"dilithiumPublic"`
}

const identityVersion = 1

// NewAccount generates a fresh hybrid identity: an Ed25519 key pair and a
// Dilithium3 key pair. The peer ID commits to both public keys.
func NewAccount() (*Account, error) {
	idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dilPriv, dilPub := crypto.GenerateDilithiumKeyPair()
	return newAccount(idPriv, idPub, dilPriv, dilPub), nil
}

func newAccount(idPriv ed25519.PrivateKey, idPub ed25519.PublicKey, dilPriv, dilPub []byte) *Account {
	return &Account{
		id:      crypto.DerivePeerID(idPub, dilPub),
		idPriv:  idPriv,
		idPub:   idPub,
		dilPriv: dilPriv,
		dilPub:  dilPub,
		peers:   make(map[string]*peerState),
		eng:     core.NewEngine(),
		now:     time.Now,
	}
}

// LoadAccount restores an identity written by MarshalIdentity. It refuses a
// record whose parts do not belong together, so a corrupted or spliced
// backup fails here rather than producing signatures nobody can verify.
func LoadAccount(data []byte) (*Account, error) {
	var rec identityRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("parse identity: %w", err)
	}
	if rec.Version != identityVersion {
		return nil, fmt.Errorf("unsupported identity version %d", rec.Version)
	}
	if len(rec.IdentityPrivate) != ed25519.PrivateKeySize ||
		len(rec.IdentityPublic) != ed25519.PublicKeySize ||
		len(rec.DilithiumPrivate) != mode3.PrivateKeySize ||
		len(rec.DilithiumPublic) != mode3.PublicKeySize {
		return nil, errors.New("identity keys have the wrong size")
	}
	idPriv := ed25519.PrivateKey(rec.IdentityPrivate)
	if !bytes.Equal(idPriv.Public().(ed25519.PublicKey), rec.IdentityPublic) {
		return nil, errors.New("identity key pair is inconsistent")
	}
	if crypto.DerivePeerID(rec.IdentityPublic, rec.DilithiumPublic) != rec.ID {
		return nil, errors.New("identity keys do not match the peer ID")
	}
	// Prove the Dilithium halves belong together with a sign/verify round.
	probe := []byte("SafeMassage-Identity-SelfCheck")
	if !crypto.DilithiumVerify(rec.DilithiumPublic, probe, crypto.DilithiumSign(rec.DilithiumPrivate, probe)) {
		return nil, errors.New("post-quantum key pair is inconsistent")
	}
	return newAccount(idPriv, rec.IdentityPublic, rec.DilithiumPrivate, rec.DilithiumPublic), nil
}

// MarshalIdentity serialises the long-term identity (private keys included).
// The result must only ever be stored sealed — see Vault.
func (a *Account) MarshalIdentity() ([]byte, error) {
	return json.Marshal(identityRecord{
		Version:          identityVersion,
		ID:               a.id,
		IdentityPrivate:  a.idPriv,
		IdentityPublic:   a.idPub,
		DilithiumPrivate: a.dilPriv,
		DilithiumPublic:  a.dilPub,
	})
}

// ID returns the account's peer ID.
func (a *Account) ID() string { return a.id }

// PublicKeys returns the two public keys the peer ID is derived from.
func (a *Account) PublicKeys() (idPub, dilPub []byte) { return a.idPub, a.dilPub }

// SignAuth signs a server login challenge with both identity keys.
func (a *Account) SignAuth(origin string, challenge []byte) (sigEd, sigDil []byte) {
	return authproto.Sign(origin, a.id, challenge, a.idPriv, a.dilPriv)
}

// Peers lists every peer the account holds state for, sorted.
func (a *Account) Peers() []string {
	out := make([]string, 0, len(a.peers))
	for id := range a.peers {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// MarshalPeer serialises everything held for one peer (ratchet keys
// included — store it sealed). It returns nil when there is nothing to keep.
func (a *Account) MarshalPeer(peerID string) ([]byte, error) {
	ps, ok := a.peers[peerID]
	if !ok || ps.empty() {
		return nil, nil
	}
	return json.Marshal(ps)
}

// LoadPeer restores state written by MarshalPeer.
func (a *Account) LoadPeer(peerID string, data []byte) error {
	if !authproto.ValidPeerID(peerID) || peerID == a.id {
		return ErrBadPeerID
	}
	var ps peerState
	if err := json.Unmarshal(data, &ps); err != nil {
		return fmt.Errorf("parse peer state: %w", err)
	}
	a.peers[peerID] = &ps
	return nil
}

// DropPeer forgets every session and pending offer for a peer.
func (a *Account) DropPeer(peerID string) {
	delete(a.peers, peerID)
}

// SafetyNumber returns a short number two users can compare out of band
// (read aloud, or side by side) to confirm that no one sits between them.
//
// Each peer ID already commits to both of its owner's public keys, so
// hashing the two IDs commits to all four. The IDs are sorted first, which
// makes both sides compute the same number. 12 groups of 5 digits carry
// about 199 bits.
func SafetyNumber(idA, idB string) (string, error) {
	rawA, errA := base58.Decode(idA)
	rawB, errB := base58.Decode(idB)
	if errA != nil || errB != nil || len(rawA) != authproto.PeerIDSize || len(rawB) != authproto.PeerIDSize {
		return "", ErrBadPeerID
	}
	if bytes.Compare(rawA, rawB) > 0 {
		rawA, rawB = rawB, rawA
	}
	h := sha3.New512()
	h.Write([]byte("SafeMassage-SafetyNumber-v1"))
	h.Write(rawA)
	h.Write(rawB)
	sum := h.Sum(nil)

	out := make([]byte, 0, 12*6)
	for g := 0; g < 12; g++ {
		chunk := sum[g*5 : g*5+5]
		n := uint64(chunk[0])<<32 | uint64(chunk[1])<<24 | uint64(chunk[2])<<16 | uint64(chunk[3])<<8 | uint64(chunk[4])
		if g > 0 {
			out = append(out, ' ')
		}
		out = append(out, fmt.Sprintf("%05d", n%100000)...)
	}
	return string(out), nil
}
