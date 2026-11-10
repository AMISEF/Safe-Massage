// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

// Package authproto defines how a Safe Massage identity proves itself to the
// messenger server: a hybrid (Ed25519 + Dilithium3) signature over a
// server-issued challenge.
//
// It is the one piece of protocol shared by the server (verify) and the
// browser build (sign), so both sides build the signed message from exactly
// the same code. There is no password and no secret the server could leak:
// the account *is* the key pair, and the peer ID commits to both public keys.
package authproto

import (
	"encoding/binary"
	"errors"

	"github.com/AMISEF/safe-massage/crypto"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/ed25519"
)

// label domain-separates login signatures from every other signature the
// identity keys make (notably handshake signatures), so a signed challenge
// can never be replayed as something else.
const label = "SafeMassage-Auth-v1"

// ChallengeSize is the length of a server challenge in bytes.
const ChallengeSize = 32

// PeerIDSize is the decoded length of a peer ID:
// Ed25519 public key (32) ‖ SHA3-256(Dilithium3 public key) (32).
const PeerIDSize = 64

var (
	ErrBadKeys      = errors.New("public keys are malformed")
	ErrIDMismatch   = errors.New("public keys do not match the peer ID")
	ErrBadSignature = errors.New("signature verification failed")
)

// ValidPeerID reports whether id is a well-formed peer ID.
func ValidPeerID(id string) bool {
	if len(id) < 64 || len(id) > 96 {
		return false
	}
	raw, err := base58.Decode(id)
	return err == nil && len(raw) == PeerIDSize
}

// Message builds the bytes a login signature covers. origin is the public
// origin of the server (scheme://host[:port]); binding it means a challenge
// signed for one deployment is worthless against another.
func Message(origin, peerID string, challenge []byte) []byte {
	msg := make([]byte, 0, len(label)+12+len(origin)+len(peerID)+len(challenge))
	msg = append(msg, label...)
	for _, field := range [][]byte{[]byte(origin), []byte(peerID), challenge} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(field)))
		msg = append(msg, n[:]...)
		msg = append(msg, field...)
	}
	return msg
}

// Sign produces both signatures over the login message.
func Sign(origin, peerID string, challenge []byte, idPriv ed25519.PrivateKey, dilPriv []byte) (sigEd, sigDil []byte) {
	msg := Message(origin, peerID, challenge)
	return ed25519.Sign(idPriv, msg), crypto.DilithiumSign(dilPriv, msg)
}

// Verify checks that the holder of both private keys behind peerID signed
// the challenge for origin. Both signatures must verify: the classical one
// alone is not enough, and neither is the post-quantum one.
func Verify(origin, peerID string, challenge, idPub, dilPub, sigEd, sigDil []byte) error {
	if len(idPub) != ed25519.PublicKeySize || len(dilPub) != mode3.PublicKeySize {
		return ErrBadKeys
	}
	if len(sigEd) != ed25519.SignatureSize || len(sigDil) != mode3.SignatureSize {
		return ErrBadSignature
	}
	if crypto.DerivePeerID(idPub, dilPub) != peerID {
		return ErrIDMismatch
	}
	msg := Message(origin, peerID, challenge)
	if !ed25519.Verify(idPub, msg, sigEd) {
		return ErrBadSignature
	}
	if !crypto.DilithiumVerify(dilPub, msg, sigDil) {
		return ErrBadSignature
	}
	return nil
}
