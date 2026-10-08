// Project: Safe Massage
// Author: AMISEF / AMISEF STUDIO
// License: Apache-2.0

// Package pqc invokes the pure Rust, round-3 Kyber768 and Dilithium3 backend.
// Go supplies operating-system entropy and transports packed bytes; every
// post-quantum arithmetic operation executes inside the embedded Rust module.
package pqc

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	KyberPublicKeySize      = 1184
	KyberPrivateKeySize     = 2400
	KyberCiphertextSize     = 1088
	SharedSecretSize        = 32
	DilithiumPublicKeySize  = 1952
	DilithiumPrivateKeySize = 4000
	DilithiumSignatureSize  = 3293
	MaxMessageSize          = 1 << 20
	maxInputSize            = MaxMessageSize + DilithiumPublicKeySize + DilithiumSignatureSize

	opKyberKeygen     uint32 = 1
	opEncapsulate     uint32 = 2
	opDecapsulate     uint32 = 3
	opDilithiumKeygen uint32 = 4
	opSign            uint32 = 5
	opVerify          uint32 = 6
)

var (
	ErrInvalidInput     = errors.New("invalid post-quantum input")
	ErrInvalidSignature = errors.New("invalid Dilithium3 signature")
)

//go:embed pqc.wasm
var wasm []byte

// Only immutable compiled code is shared. An operation gets fresh guest memory,
// which is erased and destroyed on return, including on verification failure.
var backend struct {
	once     sync.Once
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
	err      error
}

func initialize() {
	ctx := context.Background()
	backend.runtime = wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithMemoryLimitPages(128).WithCloseOnContextDone(true))
	backend.compiled, backend.err = backend.runtime.CompileModule(ctx, wasm)
	if backend.err == nil && (len(backend.compiled.ImportedFunctions()) != 0 || len(backend.compiled.ImportedMemories()) != 0) {
		backend.err = errors.New("Rust PQ module must not import host capabilities")
	}
	if backend.err != nil {
		_ = backend.runtime.Close(ctx)
	}
}

func scalar(ctx context.Context, mod api.Module, name string, args ...uint64) (uint32, error) {
	fn := mod.ExportedFunction(name)
	if fn == nil {
		return 0, fmt.Errorf("Rust PQ module missing %s", name)
	}
	values, err := fn.Call(ctx, args...)
	if err != nil {
		return 0, fmt.Errorf("Rust PQ %s: %w", name, err)
	}
	if len(values) != 1 || values[0] > uint64(^uint32(0)) {
		return 0, fmt.Errorf("Rust PQ %s: invalid ABI result", name)
	}
	return uint32(values[0]), nil
}

func run(op uint32, input []byte, outputSize int) ([]byte, error) {
	if len(input) > maxInputSize || outputSize < 0 || outputSize > DilithiumPublicKeySize+DilithiumPrivateKeySize {
		return nil, ErrInvalidInput
	}
	backend.once.Do(initialize)
	if backend.err != nil {
		return nil, fmt.Errorf("initialize Rust PQ backend: %w", backend.err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mod, err := backend.runtime.InstantiateModule(ctx, backend.compiled,
		wazero.NewModuleConfig().WithName("").WithStartFunctions())
	if err != nil {
		return nil, fmt.Errorf("instantiate Rust PQ backend: %w", err)
	}
	mem := mod.Memory()
	defer func() {
		// Erase the whole linear memory, including stack temporaries. Do this
		// before Close, and never pool instances containing private material.
		if mem != nil {
			if all, ok := mem.Read(0, mem.Size()); ok {
				clear(all)
				runtime.KeepAlive(all)
			}
		}
		_ = mod.Close(context.Background())
	}()
	if mem == nil {
		return nil, errors.New("Rust PQ module missing memory")
	}
	version, err := scalar(ctx, mod, "pqc_abi_version")
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, fmt.Errorf("unsupported Rust PQ ABI %d", version)
	}
	inCapacity, err := scalar(ctx, mod, "pqc_input_capacity")
	if err != nil {
		return nil, err
	}
	outCapacity, err := scalar(ctx, mod, "pqc_output_capacity")
	if err != nil {
		return nil, err
	}
	if inCapacity != maxInputSize || outCapacity != DilithiumPublicKeySize+DilithiumPrivateKeySize {
		return nil, errors.New("Rust PQ buffer capacities do not match ABI")
	}
	inPtr, err := scalar(ctx, mod, "pqc_input_ptr")
	if err != nil {
		return nil, err
	}
	if !mem.Write(inPtr, input) {
		return nil, errors.New("Rust PQ input outside memory")
	}
	status, err := scalar(ctx, mod, "pqc_run", uint64(op), uint64(len(input)))
	if err != nil {
		return nil, err
	}
	switch status {
	case 0:
	case 1:
		return nil, ErrInvalidSignature
	case 2:
		return nil, ErrInvalidInput
	default:
		return nil, fmt.Errorf("Rust PQ operation %d failed (status %d)", op, status)
	}
	outLen, err := scalar(ctx, mod, "pqc_output_len")
	if err != nil {
		return nil, err
	}
	if int(outLen) != outputSize {
		return nil, fmt.Errorf("Rust PQ output length %d, want %d", outLen, outputSize)
	}
	outPtr, err := scalar(ctx, mod, "pqc_output_ptr")
	if err != nil {
		return nil, err
	}
	view, ok := mem.Read(outPtr, outLen)
	if !ok {
		return nil, errors.New("Rust PQ output outside memory")
	}
	return append([]byte(nil), view...), nil
}

func inputParts(parts ...[]byte) []byte {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	input := make([]byte, 0, size)
	for _, part := range parts {
		input = append(input, part...)
	}
	return input
}

func randomSeed(size int) ([]byte, error) {
	seed := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		clear(seed)
		return nil, fmt.Errorf("post-quantum entropy: %w", err)
	}
	return seed, nil
}

func keyPair(op uint32, seed []byte, seedSize, publicSize, privateSize int) ([]byte, []byte, error) {
	if len(seed) != seedSize {
		return nil, nil, ErrInvalidInput
	}
	out, err := run(op, seed, publicSize+privateSize)
	if err != nil {
		return nil, nil, err
	}
	pub := append([]byte(nil), out[:publicSize]...)
	priv := append([]byte(nil), out[publicSize:]...)
	clear(out)
	return pub, priv, nil
}

// KyberKeyPair creates fresh round-3 Kyber768 keys from OS entropy.
func KyberKeyPair() ([]byte, []byte, error) {
	seed, err := randomSeed(64)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	return KyberKeyPairFromSeed(seed)
}

// KyberKeyPairFromSeed is for deterministic interoperability tests. Production
// callers must use KyberKeyPair, or supply 64 bytes of fresh OS entropy.
func KyberKeyPairFromSeed(seed []byte) ([]byte, []byte, error) {
	return keyPair(opKyberKeygen, seed, 64, KyberPublicKeySize, KyberPrivateKeySize)
}

// Encapsulate creates a ciphertext and a fresh shared secret for pub.
func Encapsulate(pub []byte) ([]byte, []byte, error) {
	if len(pub) != KyberPublicKeySize {
		return nil, nil, ErrInvalidInput
	}
	seed, err := randomSeed(32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	return EncapsulateFromSeed(pub, seed)
}

// EncapsulateFromSeed requires 32 fresh random bytes outside deterministic tests.
func EncapsulateFromSeed(pub, seed []byte) ([]byte, []byte, error) {
	if len(pub) != KyberPublicKeySize || len(seed) != 32 {
		return nil, nil, ErrInvalidInput
	}
	input := inputParts(pub, seed)
	defer clear(input)
	out, err := run(opEncapsulate, input, KyberCiphertextSize+SharedSecretSize)
	if err != nil {
		return nil, nil, err
	}
	ct := append([]byte(nil), out[:KyberCiphertextSize]...)
	ss := append([]byte(nil), out[KyberCiphertextSize:]...)
	clear(out)
	return ct, ss, nil
}

// Decapsulate preserves Kyber's implicit rejection: a damaged but correctly
// sized ciphertext yields a pseudorandom secret, never a validity oracle.
func Decapsulate(priv, ciphertext []byte) ([]byte, error) {
	if len(priv) != KyberPrivateKeySize || len(ciphertext) != KyberCiphertextSize {
		return nil, ErrInvalidInput
	}
	input := inputParts(priv, ciphertext)
	defer clear(input)
	return run(opDecapsulate, input, SharedSecretSize)
}

// DilithiumKeyPair creates fresh round-3 Dilithium3 signing keys.
func DilithiumKeyPair() ([]byte, []byte, error) {
	seed, err := randomSeed(32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	return DilithiumKeyPairFromSeed(seed)
}

// DilithiumKeyPairFromSeed requires 32 fresh random bytes outside tests.
func DilithiumKeyPairFromSeed(seed []byte) ([]byte, []byte, error) {
	return keyPair(opDilithiumKeygen, seed, 32, DilithiumPublicKeySize, DilithiumPrivateKeySize)
}

// Sign signs message deterministically with a packed round-3 Dilithium3 key.
func Sign(priv, message []byte) ([]byte, error) {
	if len(priv) != DilithiumPrivateKeySize || len(message) > MaxMessageSize {
		return nil, ErrInvalidInput
	}
	input := inputParts(priv, message)
	defer clear(input)
	return run(opSign, input, DilithiumSignatureSize)
}

// Verify rejects malformed encodings, changed messages and oversized inputs.
func Verify(pub, message, signature []byte) bool {
	if len(pub) != DilithiumPublicKeySize || len(signature) != DilithiumSignatureSize || len(message) > MaxMessageSize {
		return false
	}
	input := inputParts(pub, signature, message)
	defer clear(input)
	_, err := run(opVerify, input, 0)
	return err == nil
}
