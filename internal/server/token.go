// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/AMISEF/safe-massage/internal/authproto"
)

// signer issues and checks login challenges and bearer tokens. Both are
// self-contained and authenticated with the server secret, so nothing has to
// be stored per challenge or per session.
type signer struct {
	secret []byte
	now    func() time.Time
}

const (
	challengeTTL = 2 * time.Minute
	tokenPrefix  = "sm1."
)

var errBadToken = errors.New("invalid or expired token")

func (s *signer) mac(domain string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, s.secret)
	h.Write([]byte(domain))
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	return h.Sum(nil)
}

// Challenge layout (authproto.ChallengeSize = 32 bytes):
//
//	nonce[16] ‖ expiry[8] ‖ mac[8]
//
// The MAC covers the peer ID as well, so a challenge issued for one account
// is not valid for another. Eight bytes of MAC are enough here: forging a
// challenge gains nothing without the account's private keys.
func (s *signer) newChallenge(peerID string) ([]byte, time.Time, error) {
	out := make([]byte, authproto.ChallengeSize)
	if _, err := rand.Read(out[:16]); err != nil {
		return nil, time.Time{}, err
	}
	expires := s.now().Add(challengeTTL)
	binary.BigEndian.PutUint64(out[16:24], uint64(expires.Unix()))
	copy(out[24:], s.mac("challenge", []byte(peerID), out[:24])[:8])
	return out, expires, nil
}

func (s *signer) checkChallenge(peerID string, challenge []byte) bool {
	if len(challenge) != authproto.ChallengeSize {
		return false
	}
	want := s.mac("challenge", []byte(peerID), challenge[:24])[:8]
	if !hmac.Equal(want, challenge[24:]) {
		return false
	}
	return s.now().Unix() <= int64(binary.BigEndian.Uint64(challenge[16:24]))
}

// Token layout: "sm1." ‖ base64url( expiry[8] ‖ epoch[4] ‖ peerID ‖ mac[32] ).
func (s *signer) newToken(peerID string, epoch uint32, ttl time.Duration) (string, time.Time) {
	expires := s.now().Add(ttl)
	body := make([]byte, 12, 12+len(peerID)+sha256.Size)
	binary.BigEndian.PutUint64(body[:8], uint64(expires.Unix()))
	binary.BigEndian.PutUint32(body[8:12], epoch)
	body = append(body, peerID...)
	body = append(body, s.mac("token", body)...)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(body), expires
}

// parseToken authenticates a token and returns the peer ID and token epoch
// it was issued for. The caller still has to compare the epoch with the
// account's current one.
func (s *signer) parseToken(token string) (peerID string, epoch uint32, err error) {
	if !strings.HasPrefix(token, tokenPrefix) {
		return "", 0, errBadToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(token[len(tokenPrefix):])
	if err != nil || len(raw) < 12+sha256.Size+1 {
		return "", 0, errBadToken
	}
	body, tag := raw[:len(raw)-sha256.Size], raw[len(raw)-sha256.Size:]
	if !hmac.Equal(s.mac("token", body), tag) {
		return "", 0, errBadToken
	}
	if s.now().Unix() > int64(binary.BigEndian.Uint64(body[:8])) {
		return "", 0, errBadToken
	}
	return string(body[12:]), binary.BigEndian.Uint32(body[8:12]), nil
}
