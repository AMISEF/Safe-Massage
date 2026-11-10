// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package messenger

import "errors"

// Frame kinds — the first plaintext byte of every ratchet message. The kind
// travels inside the ciphertext, so the relay cannot tell a chat message
// from protocol housekeeping.
const (
	// KindApp carries an application payload (opaque to this package).
	KindApp byte = 1
	// KindConfirm is sent by the initiator right after it completes a
	// handshake. It carries nothing; decrypting it is the proof the
	// responder waits for before it starts sending on the new session.
	KindConfirm byte = 2
)

// padBlock is the granularity plaintext lengths are rounded up to. AEAD
// ciphertext length equals plaintext length, so without padding the relay
// learns the exact size of every message; with it, it only learns the bucket.
const padBlock = 256

const padMarker = 0x80

var errBadFrame = errors.New("malformed message frame")

// frame builds kind ‖ payload ‖ 0x80 ‖ 0x00… , padded to a multiple of
// padBlock (ISO/IEC 7816-4 padding: unambiguous for any payload).
func frame(kind byte, payload []byte) []byte {
	n := 1 + len(payload) + 1
	total := (n + padBlock - 1) / padBlock * padBlock
	out := make([]byte, total)
	out[0] = kind
	copy(out[1:], payload)
	out[1+len(payload)] = padMarker
	return out
}

// unframe reverses frame.
func unframe(plaintext []byte) (kind byte, payload []byte, err error) {
	if len(plaintext) < 2 {
		return 0, nil, errBadFrame
	}
	end := len(plaintext) - 1
	for end > 0 && plaintext[end] == 0 {
		end--
	}
	if end == 0 || plaintext[end] != padMarker {
		return 0, nil, errBadFrame
	}
	return plaintext[0], plaintext[1:end], nil
}
