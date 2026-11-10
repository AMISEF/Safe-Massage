// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package messenger

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Attachments do not travel through the ratchet. The sender encrypts the
// file under a fresh random key, uploads the ciphertext to the server's blob
// store, and sends only the key (plus the blob ID) inside a ratchet message.
// The server stores an opaque blob it has no key for.
//
// Blob layout:
//
//	"SMB1" ‖ prefix[16] ‖ chunk₀ ‖ chunk₁ ‖ …
//
// Each chunk is XChaCha20-Poly1305 over up to blobChunk plaintext bytes with
// nonce = prefix ‖ counter[7] ‖ final[1]. The counter stops chunks being
// reordered or dropped from the middle; the final flag stops the blob being
// truncated at a chunk boundary.

var blobMagic = []byte("SMB1")

const (
	blobChunk     = 64 * 1024
	blobPrefixLen = 16
	// BlobKeySize is the length of an attachment key.
	BlobKeySize = chacha20poly1305.KeySize
)

// ErrBlob is returned for any blob that does not decrypt completely.
var ErrBlob = errors.New("attachment is corrupted or the key is wrong")

func blobNonce(prefix []byte, counter uint64, final bool) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	copy(nonce, prefix)
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], counter)
	copy(nonce[blobPrefixLen:], c[1:]) // 7 low bytes: 2^56 chunks is unreachable
	if final {
		nonce[chacha20poly1305.NonceSizeX-1] = 1
	}
	return nonce
}

// EncryptBlob encrypts an attachment under a fresh random key.
func EncryptBlob(plaintext []byte) (key, blob []byte, err error) {
	key = make([]byte, BlobKeySize)
	if _, err = rand.Read(key); err != nil {
		return nil, nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}

	chunks := (len(plaintext) + blobChunk - 1) / blobChunk
	if chunks == 0 {
		chunks = 1 // an empty file is one empty, final chunk
	}
	blob = make([]byte, 0, len(blobMagic)+blobPrefixLen+len(plaintext)+chunks*aead.Overhead())
	blob = append(blob, blobMagic...)
	prefix := make([]byte, blobPrefixLen)
	if _, err = rand.Read(prefix); err != nil {
		return nil, nil, err
	}
	blob = append(blob, prefix...)

	for i := 0; i < chunks; i++ {
		start := i * blobChunk
		end := start + blobChunk
		if end > len(plaintext) {
			end = len(plaintext)
		}
		blob = aead.Seal(blob, blobNonce(prefix, uint64(i), i == chunks-1), plaintext[start:end], nil)
	}
	return key, blob, nil
}

// DecryptBlob reverses EncryptBlob. It returns ErrBlob unless every chunk
// authenticates and the last one is marked final.
func DecryptBlob(key, blob []byte) ([]byte, error) {
	header := len(blobMagic) + blobPrefixLen
	if len(key) != BlobKeySize || len(blob) < header || !bytes.Equal(blob[:len(blobMagic)], blobMagic) {
		return nil, ErrBlob
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, ErrBlob
	}
	prefix := blob[len(blobMagic):header]
	body := blob[header:]
	sealedChunk := blobChunk + aead.Overhead()

	out := make([]byte, 0, len(body))
	for i := uint64(0); ; i++ {
		n := len(body)
		final := n <= sealedChunk
		if !final {
			n = sealedChunk
		}
		if n < aead.Overhead() {
			return nil, ErrBlob
		}
		out, err = aead.Open(out, blobNonce(prefix, i, final), body[:n], nil)
		if err != nil {
			return nil, ErrBlob
		}
		if final {
			return out, nil
		}
		body = body[n:]
	}
}
