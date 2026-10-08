// Project: Safe Massage
// Author: AMISEF
// License: Apache-2.0 — Copyright 2026 AMISEF STUDIO

package pqc

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

// CIRCL is a test-only independent implementation of the shipped round-3
// algorithms. Matching lengths alone cannot detect an accidental switch to
// ML-KEM or ML-DSA, so the tests compare keys, signatures and rejection secrets.
func TestWireSizes(t *testing.T) {
	checks := []struct {
		name string
		got  int
		want int
	}{
		{"Kyber public", KyberPublicKeySize, kyber768.PublicKeySize},
		{"Kyber private", KyberPrivateKeySize, kyber768.PrivateKeySize},
		{"Kyber ciphertext", KyberCiphertextSize, kyber768.CiphertextSize},
		{"shared secret", SharedSecretSize, kyber768.SharedKeySize},
		{"Dilithium public", DilithiumPublicKeySize, mode3.PublicKeySize},
		{"Dilithium private", DilithiumPrivateKeySize, mode3.PrivateKeySize},
		{"Dilithium signature", DilithiumSignatureSize, mode3.SignatureSize},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Errorf("%s size = %d, want %d", check.name, check.got, check.want)
		}
	}
}

func patternedSeed(size int, discriminator byte) []byte {
	seed := make([]byte, size)
	for i := range seed {
		seed[i] = byte(i*37) ^ discriminator
	}
	return seed
}

func testKyberKeys(t *testing.T) (pub, priv []byte) {
	t.Helper()
	pub, priv, err := KyberKeyPairFromSeed(patternedSeed(kyber768.KeySeedSize, 0x63))
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func testDilithiumKeys(t *testing.T) (pub, priv []byte) {
	t.Helper()
	pub, priv, err := DilithiumKeyPairFromSeed(patternedSeed(mode3.SeedSize, 0x27))
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestKyberCIRCLInteroperability(t *testing.T) {
	for _, discriminator := range []byte{0, 0x5a, 0xff} {
		t.Run(fmt.Sprintf("seed_%02x", discriminator), func(t *testing.T) {
			seed := patternedSeed(kyber768.KeySeedSize, discriminator)
			pub, priv, err := KyberKeyPairFromSeed(seed)
			if err != nil {
				t.Fatal(err)
			}
			referencePub, referencePriv := kyber768.NewKeyFromSeed(seed)
			wantPub, err := referencePub.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			wantPriv, err := referencePriv.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub, wantPub) || !bytes.Equal(priv, wantPriv) {
				t.Fatal("Rust key encoding or deterministic derivation differs from CIRCL")
			}

			encapsulationSeed := patternedSeed(kyber768.EncapsulationSeedSize, discriminator^0xa5)
			ct, secret, err := EncapsulateFromSeed(wantPub, encapsulationSeed)
			if err != nil {
				t.Fatal(err)
			}
			wantCT := make([]byte, kyber768.CiphertextSize)
			wantSecret := make([]byte, kyber768.SharedKeySize)
			referencePub.EncapsulateTo(wantCT, wantSecret, encapsulationSeed)
			if !bytes.Equal(ct, wantCT) || !bytes.Equal(secret, wantSecret) {
				t.Fatal("Rust encapsulation differs from CIRCL")
			}
			gotSecret, err := Decapsulate(wantPriv, wantCT)
			if err != nil || !bytes.Equal(gotSecret, wantSecret) {
				t.Fatalf("Rust decapsulation of CIRCL ciphertext: error = %v, secret matches = %v", err, bytes.Equal(gotSecret, wantSecret))
			}
			parsedRustPriv, err := kyber768.Scheme().UnmarshalBinaryPrivateKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			gotSecret, err = kyber768.Scheme().Decapsulate(parsedRustPriv, ct)
			if err != nil || !bytes.Equal(gotSecret, secret) {
				t.Fatalf("CIRCL decapsulation of Rust ciphertext: error = %v, secret matches = %v", err, bytes.Equal(gotSecret, secret))
			}
		})
	}
}

func TestKyberImplicitRejectionMatchesCIRCL(t *testing.T) {
	pub, priv := testKyberKeys(t)
	ct, honestSecret, err := EncapsulateFromSeed(pub, patternedSeed(32, 0x7f))
	if err != nil {
		t.Fatal(err)
	}
	referencePriv, err := kyber768.Scheme().UnmarshalBinaryPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, len(ct) / 2, len(ct) - 1} {
		t.Run(fmt.Sprintf("ciphertext_byte_%d", offset), func(t *testing.T) {
			corrupted := bytes.Clone(ct)
			corrupted[offset] ^= 0x80
			got, err := Decapsulate(priv, corrupted)
			if err != nil {
				t.Fatalf("same-size invalid ciphertext must use implicit rejection: %v", err)
			}
			want, err := kyber768.Scheme().Decapsulate(referencePriv, corrupted)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != SharedSecretSize || !bytes.Equal(got, want) || bytes.Equal(got, honestSecret) {
				t.Fatal("implicit-rejection secret must match CIRCL and differ from the honest secret")
			}
			again, err := Decapsulate(priv, corrupted)
			if err != nil || !bytes.Equal(got, again) {
				t.Fatal("implicit rejection must be deterministic for a given key and ciphertext")
			}
		})
	}
	_, otherPriv, err := KyberKeyPairFromSeed(patternedSeed(64, 0xb9))
	if err != nil {
		t.Fatal(err)
	}
	wrongSecret, err := Decapsulate(otherPriv, ct)
	if err != nil || bytes.Equal(wrongSecret, honestSecret) {
		t.Fatalf("wrong valid private key must produce a different rejection secret: %v", err)
	}
}

func TestDilithiumCIRCLInteroperability(t *testing.T) {
	messages := [][]byte{
		nil,
		[]byte("Safe Massage / پیام آزمایشی"),
		{0, 0xff, 0, 0x80, 1},
		bytes.Repeat([]byte{0x31, 0, 0xff, 0x78}, 1024),
	}
	for _, discriminator := range []byte{0, 0xa7} {
		t.Run(fmt.Sprintf("seed_%02x", discriminator), func(t *testing.T) {
			seed := patternedSeed(mode3.SeedSize, discriminator)
			pub, priv, err := DilithiumKeyPairFromSeed(seed)
			if err != nil {
				t.Fatal(err)
			}
			var seedArray [mode3.SeedSize]byte
			copy(seedArray[:], seed)
			referencePub, referencePriv := mode3.NewKeyFromSeed(&seedArray)
			wantPub, err := referencePub.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			wantPriv, err := referencePriv.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub, wantPub) || !bytes.Equal(priv, wantPriv) {
				t.Fatal("Rust key encoding or deterministic derivation differs from CIRCL")
			}
			for _, message := range messages {
				t.Run(fmt.Sprintf("message_bytes_%d", len(message)), func(t *testing.T) {
					signature, err := Sign(wantPriv, message)
					if err != nil {
						t.Fatal(err)
					}
					wantSignature := make([]byte, mode3.SignatureSize)
					mode3.SignTo(referencePriv, message, wantSignature)
					if !bytes.Equal(signature, wantSignature) {
						t.Fatal("deterministic Rust signature differs from CIRCL")
					}
					if !mode3.Verify(referencePub, message, signature) || !Verify(pub, message, wantSignature) {
						t.Fatal("bidirectional Rust/CIRCL signature verification failed")
					}
				})
			}
		})
	}
}

func TestDilithiumTamperRejection(t *testing.T) {
	pub, priv := testDilithiumKeys(t)
	message := []byte("authenticated handshake material")
	signature, err := Sign(priv, message)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, len(signature) / 2, len(signature) - 1} {
		corrupted := bytes.Clone(signature)
		corrupted[offset] ^= 0x80
		if Verify(pub, message, corrupted) {
			t.Errorf("accepted signature tampered at byte %d", offset)
		}
	}
	corruptedMessage := bytes.Clone(message)
	corruptedMessage[0] ^= 1
	if Verify(pub, corruptedMessage, signature) {
		t.Error("accepted a modified message")
	}
	corruptedPub := bytes.Clone(pub)
	corruptedPub[0] ^= 1
	if Verify(corruptedPub, message, signature) {
		t.Error("accepted a modified public key")
	}
	otherPub, _, err := DilithiumKeyPairFromSeed(patternedSeed(mode3.SeedSize, 0x68))
	if err != nil {
		t.Fatal(err)
	}
	if Verify(otherPub, message, signature) {
		t.Error("accepted a signature under a different public key")
	}
	if !Verify(pub, message, signature) {
		t.Error("failed verification corrupted subsequent valid verification")
	}
}

func malformedLengths(validSize int) []int {
	return []int{0, 1, validSize - 1, validSize + 1}
}

func TestMalformedLengths(t *testing.T) {
	kyberPub, kyberPriv := testKyberKeys(t)
	dilithiumPub, dilithiumPriv := testDilithiumKeys(t)
	ct, _, err := EncapsulateFromSeed(kyberPub, patternedSeed(32, 1))
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("length validation")
	signature, err := Sign(dilithiumPriv, message)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		validSize int
		check     func([]byte) bool
	}{
		{"Kyber keygen seed", 64, func(b []byte) bool { _, _, err := KyberKeyPairFromSeed(b); return err != nil }},
		{"Dilithium keygen seed", 32, func(b []byte) bool { _, _, err := DilithiumKeyPairFromSeed(b); return err != nil }},
		{"Kyber encapsulation seed", 32, func(b []byte) bool { _, _, err := EncapsulateFromSeed(kyberPub, b); return err != nil }},
		{"Kyber public", KyberPublicKeySize, func(b []byte) bool { _, _, err := Encapsulate(b); return err != nil }},
		{"Kyber private", KyberPrivateKeySize, func(b []byte) bool { _, err := Decapsulate(b, ct); return err != nil }},
		{"Kyber ciphertext", KyberCiphertextSize, func(b []byte) bool { _, err := Decapsulate(kyberPriv, b); return err != nil }},
		{"Dilithium private", DilithiumPrivateKeySize, func(b []byte) bool { _, err := Sign(b, message); return err != nil }},
		{"Dilithium public", DilithiumPublicKeySize, func(b []byte) bool { return !Verify(b, message, signature) }},
		{"Dilithium signature", DilithiumSignatureSize, func(b []byte) bool { return !Verify(dilithiumPub, message, b) }},
	}
	for _, tc := range cases {
		for _, size := range malformedLengths(tc.validSize) {
			t.Run(fmt.Sprintf("%s/%d", tc.name, size), func(t *testing.T) {
				if !tc.check(make([]byte, size)) {
					t.Fatal("malformed length was accepted")
				}
			})
		}
	}
	// Legacy CIRCL accepts some trailing signature bytes. The host boundary
	// requires a canonical, exact-length signature even in that case.
	if Verify(dilithiumPub, message, append(bytes.Clone(signature), 0)) {
		t.Error("accepted a valid signature with trailing bytes")
	}
}

func TestCorruptPrivateKeyRejected(t *testing.T) {
	kyberPub, kyberPriv := testKyberKeys(t)
	ct, _, err := EncapsulateFromSeed(kyberPub, patternedSeed(32, 2))
	if err != nil {
		t.Fatal(err)
	}
	// Two packed 12-bit coefficients share three bytes; 4095 is outside q=3329.
	badKyber := bytes.Clone(kyberPriv)
	badKyber[0] = 0xff
	badKyber[1] |= 0x0f
	if _, err := Decapsulate(badKyber, ct); err == nil {
		t.Error("accepted a noncanonical Kyber private-key coefficient")
	}
	// The serialized KEM key contains H(pk) before its final 32-byte z value.
	badKyber = bytes.Clone(kyberPriv)
	badKyber[KyberPrivateKeySize-64] ^= 1
	if _, err := Decapsulate(badKyber, ct); err == nil {
		t.Error("accepted a Kyber private key with corrupted public-key hash")
	}
	_, dilithiumPriv := testDilithiumKeys(t)
	badDilithium := bytes.Clone(dilithiumPriv)
	// rho, key and tr precede s1; eta=4 permits nibble values only from 0 to 8.
	badDilithium[96] = 0xff
	if _, err := Sign(badDilithium, []byte("invalid private key")); err == nil {
		t.Error("accepted a Dilithium private key with an impossible eta encoding")
	}
}

func TestMessageSizeBoundary(t *testing.T) {
	pub, priv := testDilithiumKeys(t)
	message := bytes.Repeat([]byte{0xa3}, MaxMessageSize)
	signature, err := Sign(priv, message)
	if err != nil || !Verify(pub, message, signature) {
		t.Fatalf("maximum-size message must be supported: %v", err)
	}
	tooLong := append(message, 0)
	if _, err := Sign(priv, tooLong); err == nil {
		t.Error("accepted a message exceeding the size limit")
	}
	if Verify(pub, tooLong, signature) {
		t.Error("verification accepted a message exceeding the size limit")
	}
}

func TestRandomKeyGenerationAndEncapsulation(t *testing.T) {
	pub, priv, err := KyberKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := KyberKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != KyberPublicKeySize || len(priv) != KyberPrivateKeySize || bytes.Equal(pub, otherPub) {
		t.Fatal("Kyber random key generation produced invalid or repeated keys")
	}
	ct, secret, err := Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	otherCT, otherSecret, err := Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ct, otherCT) || bytes.Equal(secret, otherSecret) {
		t.Fatal("random encapsulation reused entropy")
	}
	recovered, err := Decapsulate(priv, ct)
	if err != nil || !bytes.Equal(recovered, secret) {
		t.Fatalf("random Kyber round trip failed: %v", err)
	}
	dilithiumPub, dilithiumPriv, err := DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherDilithiumPub, _, err := DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(dilithiumPub) != DilithiumPublicKeySize || len(dilithiumPriv) != DilithiumPrivateKeySize || bytes.Equal(dilithiumPub, otherDilithiumPub) {
		t.Fatal("Dilithium random key generation produced invalid or repeated keys")
	}
	message := []byte("random identity")
	signature, err := Sign(dilithiumPriv, message)
	if err != nil || !Verify(dilithiumPub, message, signature) {
		t.Fatalf("random Dilithium round trip failed: %v", err)
	}
}

type failingEntropyReader struct{}

func (failingEntropyReader) Read(output []byte) (int, error) {
	if len(output) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	output[0] = 0x7a
	return 1, io.ErrUnexpectedEOF
}

func TestEntropyFailureReturnsErrors(t *testing.T) {
	pub, _ := testKyberKeys(t)
	previous := rand.Reader
	rand.Reader = failingEntropyReader{}
	t.Cleanup(func() { rand.Reader = previous })
	// These subtests deliberately run sequentially: crypto/rand.Reader is
	// process-global and must be restored before concurrent tests execute.
	for _, tc := range []struct {
		name string
		call func() ([]byte, []byte, error)
	}{
		{"Kyber keygen", KyberKeyPair},
		{"Dilithium keygen", DilithiumKeyPair},
		{"encapsulation", func() ([]byte, []byte, error) { return Encapsulate(pub) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, second, err := tc.call()
			if err == nil || len(first) != 0 || len(second) != 0 {
				t.Fatal("partial entropy failure returned successful cryptographic material")
			}
		})
	}
}

func TestDeterministicSeedsRemainCallerOwned(t *testing.T) {
	keySeed := patternedSeed(64, 0x61)
	keySeedSnapshot := bytes.Clone(keySeed)
	pub, _, err := KyberKeyPairFromSeed(keySeed)
	if err != nil || !bytes.Equal(keySeed, keySeedSnapshot) {
		t.Fatalf("Kyber derivation changed the caller's seed: %v", err)
	}
	encapsulationSeed := patternedSeed(32, 0x83)
	encapsulationSeedSnapshot := bytes.Clone(encapsulationSeed)
	if _, _, err := EncapsulateFromSeed(pub, encapsulationSeed); err != nil || !bytes.Equal(encapsulationSeed, encapsulationSeedSnapshot) {
		t.Fatalf("encapsulation changed the caller's seed: %v", err)
	}
	dilithiumSeed := patternedSeed(32, 0xa1)
	dilithiumSeedSnapshot := bytes.Clone(dilithiumSeed)
	if _, _, err := DilithiumKeyPairFromSeed(dilithiumSeed); err != nil || !bytes.Equal(dilithiumSeed, dilithiumSeedSnapshot) {
		t.Fatalf("Dilithium derivation changed the caller's seed: %v", err)
	}
}

func TestResultsRemainIndependentAcrossCalls(t *testing.T) {
	pub, priv := testKyberKeys(t)
	pubSnapshot, privSnapshot := bytes.Clone(pub), bytes.Clone(priv)
	ct, secret, err := EncapsulateFromSeed(pub, patternedSeed(32, 3))
	if err != nil {
		t.Fatal(err)
	}
	ctSnapshot, secretSnapshot := bytes.Clone(ct), bytes.Clone(secret)
	if _, _, err := KyberKeyPairFromSeed(patternedSeed(64, 4)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, pubSnapshot) || !bytes.Equal(priv, privSnapshot) || !bytes.Equal(ct, ctSnapshot) || !bytes.Equal(secret, secretSnapshot) {
		t.Fatal("a later guest call overwrote previously returned bytes")
	}
	dilithiumPub, dilithiumPriv := testDilithiumKeys(t)
	message := []byte("caller-owned message")
	messageSnapshot := bytes.Clone(message)
	dilithiumPrivSnapshot := bytes.Clone(dilithiumPriv)
	signature, err := Sign(dilithiumPriv, message)
	if err != nil {
		t.Fatal(err)
	}
	signatureSnapshot := bytes.Clone(signature)
	if _, err := Sign(dilithiumPriv, []byte("next call")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signature, signatureSnapshot) || !bytes.Equal(message, messageSnapshot) || !bytes.Equal(dilithiumPriv, dilithiumPrivSnapshot) || !Verify(dilithiumPub, message, signature) {
		t.Fatal("signing changed caller input or a previous result")
	}
}

func TestConcurrentOperations(t *testing.T) {
	kyberPub, kyberPriv := testKyberKeys(t)
	dilithiumPub, dilithiumPriv := testDilithiumKeys(t)
	const workers = 8
	errors := make(chan error, workers)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			message := []byte(fmt.Sprintf("concurrent operation %d", worker))
			signature, err := Sign(dilithiumPriv, message)
			if err != nil || !Verify(dilithiumPub, message, signature) {
				errors <- fmt.Errorf("worker %d signature round trip: %v", worker, err)
				return
			}
			ct, secret, err := Encapsulate(kyberPub)
			if err != nil {
				errors <- fmt.Errorf("worker %d encapsulation: %w", worker, err)
				return
			}
			recovered, err := Decapsulate(kyberPriv, ct)
			if err != nil || !bytes.Equal(recovered, secret) {
				errors <- fmt.Errorf("worker %d KEM round trip: %v", worker, err)
			}
		}(worker)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}

func TestUnknownOperationRejected(t *testing.T) {
	if _, err := run(^uint32(0), nil, 0); err == nil {
		t.Fatal("guest accepted an unsupported operation")
	}
	// An error must not poison the module used by subsequent calls.
	testKyberKeys(t)
}

func TestABIBoundsRejected(t *testing.T) {
	seed := patternedSeed(64, 5)
	cases := []struct {
		name       string
		op         uint32
		input      []byte
		outputSize int
	}{
		{"negative output length", opKyberKeygen, seed, -1},
		{"oversized output", opKyberKeygen, seed, DilithiumPublicKeySize + DilithiumPrivateKeySize + 1},
		{"oversized input", opKyberKeygen, make([]byte, maxInputSize+1), 0},
		{"output length mismatch", opKyberKeygen, seed, 1},
		{"truncated signing key", opSign, make([]byte, DilithiumPrivateKeySize-1), DilithiumSignatureSize},
		{"truncated ciphertext", opDecapsulate, make([]byte, KyberPrivateKeySize+KyberCiphertextSize-1), SharedSecretSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := run(tc.op, tc.input, tc.outputSize); err == nil {
				t.Fatal("malformed ABI invocation was accepted")
			}
		})
	}
	testKyberKeys(t)
}

func FuzzKyberDecapsulationMatchesCIRCL(f *testing.F) {
	pub, priv, err := KyberKeyPairFromSeed(patternedSeed(64, 0x92))
	if err != nil {
		f.Fatal(err)
	}
	ct, _, err := EncapsulateFromSeed(pub, patternedSeed(32, 0x19))
	if err != nil {
		f.Fatal(err)
	}
	referencePriv, err := kyber768.Scheme().UnmarshalBinaryPrivateKey(priv)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{})
	f.Add([]byte{0, 0x80})
	f.Add([]byte{0xff, 0xff, 0x7f})
	f.Fuzz(func(t *testing.T, mutation []byte) {
		if len(mutation) > KyberCiphertextSize {
			t.Skip()
		}
		mutated := bytes.Clone(ct)
		for i, b := range mutation {
			mutated[i] ^= b
		}
		got, err := Decapsulate(priv, mutated)
		if err != nil {
			t.Fatal(err)
		}
		want, err := kyber768.Scheme().Decapsulate(referencePriv, mutated)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Rust/CIRCL decapsulation disagreement: %v", err)
		}
	})
}

func FuzzDilithiumVerificationMatchesCIRCL(f *testing.F) {
	pub, priv, err := DilithiumKeyPairFromSeed(patternedSeed(32, 0x34))
	if err != nil {
		f.Fatal(err)
	}
	message := []byte("fuzz signature verification")
	signature, err := Sign(priv, message)
	if err != nil {
		f.Fatal(err)
	}
	referencePub, err := mode3.Scheme().UnmarshalBinaryPublicKey(pub)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{})
	f.Add([]byte{1})
	f.Add([]byte{0, 0xff, 0, 0x80})
	f.Fuzz(func(t *testing.T, mutation []byte) {
		if len(mutation) > DilithiumSignatureSize {
			t.Skip()
		}
		mutated := bytes.Clone(signature)
		for i, b := range mutation {
			mutated[i] ^= b
		}
		got := Verify(pub, message, mutated)
		want := mode3.Scheme().Verify(referencePub, message, mutated, nil)
		if got != want {
			t.Fatal("Rust/CIRCL signature verification disagreement")
		}
	})
}
