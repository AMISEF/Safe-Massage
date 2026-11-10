// Project: Safe Massage
// Author:  AMISEF
// Company: AMISEF STUDIO
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package messenger

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// The vault protects everything the client stores on the device — identity
// keys, ratchet state, message history — under a key derived from the user's
// passphrase. The passphrase never leaves the device and the server never
// sees anything derived from it.

// KDFParams are the Argon2id parameters a vault key was derived with. They
// are stored in the clear next to the sealed data (they are not secret).
type KDFParams struct {
	Alg       string `json:"alg"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Salt      []byte `json:"salt"`
}

const (
	kdfAlg  = "argon2id"
	keySize = chacha20poly1305.KeySize
	// Bounds enforced on stored parameters, so a tampered record can neither
	// weaken the derivation below a sane floor nor exhaust memory.
	minMemoryKiB = 16 * 1024
	maxMemoryKiB = 1024 * 1024
	maxTime      = 16
)

// DefaultKDFParams returns fresh parameters with a random salt. 64 MiB / 3
// passes is the RFC 9106 "second recommended" setting; it costs roughly a
// second in a browser, once per unlock.
func DefaultKDFParams() (KDFParams, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return KDFParams{}, err
	}
	return KDFParams{Alg: kdfAlg, Time: 3, MemoryKiB: 64 * 1024, Threads: 1, Salt: salt}, nil
}

// Validate rejects parameters this build will not derive with.
func (p KDFParams) Validate() error {
	switch {
	case p.Alg != kdfAlg:
		return fmt.Errorf("unsupported key derivation %q", p.Alg)
	case p.Time < 1 || p.Time > maxTime:
		return errors.New("key derivation time cost out of range")
	case p.MemoryKiB < minMemoryKiB || p.MemoryKiB > maxMemoryKiB:
		return errors.New("key derivation memory cost out of range")
	case p.Threads < 1 || p.Threads > 8:
		return errors.New("key derivation parallelism out of range")
	case len(p.Salt) < 16 || len(p.Salt) > 64:
		return errors.New("key derivation salt has the wrong size")
	}
	return nil
}

// Vault seals and opens local records under one master key.
type Vault struct {
	key []byte
}

// ErrVaultOpen is returned when a record does not open: wrong passphrase,
// wrong record slot, or corrupted data. The three are indistinguishable on
// purpose.
var ErrVaultOpen = errors.New("wrong passphrase or corrupted data")

// NewVault derives the master key from the passphrase.
func NewVault(passphrase string, p KDFParams) (*Vault, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if passphrase == "" {
		return nil, errors.New("passphrase is empty")
	}
	key := argon2.IDKey([]byte(passphrase), p.Salt, p.Time, p.MemoryKiB, p.Threads, keySize)
	return &Vault{key: key}, nil
}

// Close erases the master key.
func (v *Vault) Close() {
	for i := range v.key {
		v.key[i] = 0
	}
	v.key = nil
}

// Seal encrypts plaintext for the record slot named by label. The label is
// authenticated but not stored: Open must be given the same one, so a sealed
// record cannot be moved into a different slot (one peer's ratchet state
// presented as another's, an old message presented as a new one).
//
// Output: 24-byte random nonce ‖ XChaCha20-Poly1305 ciphertext.
func (v *Vault) Seal(label string, plaintext []byte) ([]byte, error) {
	if v == nil || v.key == nil {
		return nil, errors.New("vault is locked")
	}
	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, chacha20poly1305.NonceSizeX, chacha20poly1305.NonceSizeX+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[:chacha20poly1305.NonceSizeX], plaintext, []byte(label)), nil
}

// Open reverses Seal.
func (v *Vault) Open(label string, sealed []byte) ([]byte, error) {
	if v == nil || v.key == nil {
		return nil, errors.New("vault is locked")
	}
	if len(sealed) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, ErrVaultOpen
	}
	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return nil, err
	}
	nonce, body := sealed[:chacha20poly1305.NonceSizeX], sealed[chacha20poly1305.NonceSizeX:]
	plaintext, err := aead.Open(nil, nonce, body, []byte(label))
	if err != nil {
		return nil, ErrVaultOpen
	}
	return plaintext, nil
}

// keySlotLabel is the record label of a wrapped data key.
const keySlotLabel = "vault-key"

// NewDataVault creates a vault around a fresh random data key.
//
// Records are sealed under this data key, and the data key itself is stored
// wrapped by the passphrase-derived vault (see Wrap). Changing the passphrase
// then means re-wrapping 32 bytes instead of re-encrypting every record.
func NewDataVault() (*Vault, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Vault{key: key}, nil
}

// Wrap seals this vault's key under the passphrase-derived vault kek.
func (v *Vault) Wrap(kek *Vault) ([]byte, error) {
	if v == nil || v.key == nil {
		return nil, errors.New("vault is locked")
	}
	return kek.Seal(keySlotLabel, v.key)
}

// Unwrap opens a key slot written by Wrap. A wrong passphrase surfaces here
// as ErrVaultOpen.
func Unwrap(kek *Vault, keySlot []byte) (*Vault, error) {
	key, err := kek.Open(keySlotLabel, keySlot)
	if err != nil {
		return nil, err
	}
	if len(key) != keySize {
		return nil, ErrVaultOpen
	}
	return &Vault{key: key}, nil
}

// Tag returns a short keyed digest of name (16 bytes, hex). The web app uses
// it for storage keys, so the browser's database indexes conversations by
// tag(peerID) instead of by the peer ID itself: someone who copies the
// database file sees how many records there are, but not whose they are.
func (v *Vault) Tag(name string) (string, error) {
	if v == nil || v.key == nil {
		return "", errors.New("vault is locked")
	}
	// A separate key for tagging, so the record key is only ever used by
	// the AEAD.
	tagKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, v.key, nil, []byte("SafeMassage-Vault-Tag-v1")), tagKey); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, tagKey)
	mac.Write([]byte(name))
	return hex.EncodeToString(mac.Sum(nil)[:16]), nil
}
