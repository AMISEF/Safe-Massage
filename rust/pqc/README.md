# Rust post-quantum backend

This crate owns every production Kyber768 and Dilithium3 operation. Go embeds
the `wasm32-unknown-unknown` artifact and executes it with wazero. The guest has
no imports, operating-system RNG, allocator, C cryptography, or Go fallback.
Classical cryptography and application orchestration remain in Go.

Algorithms preserve the existing **NIST round-3** packed formats and deterministic
behavior. They are not FIPS 203 ML-KEM or FIPS 204 ML-DSA. Go differential tests
use CIRCL only as an independent compatibility oracle, including ciphertext
implicit rejection.

## Upstream sources and adaptations

* `kyber/`: libcrux-ml-kem **0.0.10**, commit
  [`c5fb80f37530ee9b2df9501ae5ff8cb4a973a4bd`](https://github.com/cryspen/libcrux/tree/c5fb80f37530ee9b2df9501ae5ff8cb4a973a4bd/libcrux-ml-kem),
  Apache-2.0. Official license retained at `licenses/libcrux-LICENSE`.
  `src/variant.rs` and `src/ind_cca.rs` explicitly correct round-3 rejection:
  feed `z` directly into `SHAKE256(z || SHA3-256(ciphertext))`. Upstream's shared
  path first derives ML-KEM's rejection value from `z || ciphertext`; the local
  variant separates these behaviors, keeping ML-KEM's derivation unchanged.
  Only features `mlkem768` and `kyber` are enabled. WebAssembly uses portable
  Rust arithmetic.
* `dilithium/`: [`pqc_dilithium 0.2.0`](https://crates.io/crates/pqc_dilithium/0.2.0),
  commit [`56f199bf6f83ee5ee1f3ab2ef3d4118b0fd7be7f`](https://github.com/Argyle-Software/dilithium/tree/56f199bf6f83ee5ee1f3ab2ef3d4118b0fd7be7f),
  MIT OR Apache-2.0; both upstream licenses retained. Local manifest/API/lib/sign
  changes provide fixed Dilithium3 mode, checked packed-key imports, host entropy,
  deterministic signatures, and bounded signing nonces. `params.rs` removes
  unused constants. Formatted arithmetic modules have local adaptation notices
  and narrow Clippy style allowances preserving reference formulas for review.
  `#![forbid(unsafe_code)]` applies to this entire dependency.
* `vendor/`: Cargo-generated, unmodified registry sources with file checksums;
  exact package versions are recorded in `Cargo.lock`.

These adaptations do not claim an independent security audit. Libcrux's ML-KEM
verification does not establish a proof for legacy Kyber or this derivative.

## ABI version 1

Write the full request at `pqc_input_ptr()`, call `pqc_run(op, input_length)`,
then copy exactly `pqc_output_len()` bytes from `pqc_output_ptr()`. Check
`pqc_abi_version() == 1` and both capacity exports. Status 0 means success,
1 means invalid signature, 2 means invalid parameters or unusable private state.
Failures reset output length and erase the output buffer; verification has no
output. Each instance must be serialized, without concurrent/reentrant exports
or writes during execution.

| Operation | Input | Output |
| --- | --- | --- |
| 1: Kyber key generation | seed (64) | public (1184), secret (2400) |
| 2: Kyber encapsulation | public (1184), seed (32) | ciphertext (1088), shared secret (32) |
| 3: Kyber decapsulation | secret (2400), ciphertext (1088) | shared secret (32) |
| 4: Dilithium key generation | seed (32) | public (1952), secret (4000) |
| 5: Dilithium sign | secret (4000), message | signature (3293) |
| 6: Dilithium verify | public (1952), signature (3293), message | none |

Sizes are bytes. Messages may be empty, up to **1 MiB**. Input capacity is
1,053,821 bytes; output capacity is 5,952 bytes. Wrong lengths and noncanonical
Kyber coefficients are rejected before arithmetic; Kyber secret imports also
check their stored public-key hash. Exactly sized invalid ciphertexts return
the specified rejection secret without revealing validity through a status.

Dilithium secret imports validate eta encodings, reconstruct the public
polynomial, and check stored low bits/public-key hash before signing. Signing
stops before any 16-bit sampling nonce wraps or repeats. Independent nonce
seed `K` and Kyber rejection seed `z` have no stored commitment; key files still
require integrity protection. Validation does not replace authenticated storage.

Seeds must come from a CSPRNG; deterministic test seeds must not be used in
production. `pqc_clear()` erases input/output buffers with volatile writes.
After copying results, the host also erases **all linear memory**, including
stack temporaries, then closes the instance. This does not claim to erase CPU
registers, host runtime copies, or application-owned exported key material.

## Build and validation

Install Rust **1.90.0**, targets `wasm32-unknown-unknown` and `wasm32-wasip1`,
rustfmt, and Clippy. From the repository root, build/verify the embedded guest:

```text
python tools/build_pqc.py
python tools/build_pqc.py --check
```

The build is offline after toolchain installation and compares exact guest
bytes. Cargo source overrides are scoped here; run these from `rust/pqc`:

```text
cargo +1.90.0 fmt --all -- --check
cargo +1.90.0 clippy --locked --offline --target wasm32-unknown-unknown --workspace -- -D warnings
cargo +1.90.0 test --locked --offline --target wasm32-wasip1
```

Build `tools/wasm-runner` from the repository root, put its directory on `PATH`,
and set `CARGO_TARGET_WASM32_WASIP1_RUNNER` to its filename for WASI tests.
See [the backend guide](../../docs/pqc-rust.md) for complete commands. Rust tests cover deterministic
round trips, tampering, malformed input, corrupted/noncanonical private keys,
failure erasure, and maximum message boundaries. Go additionally compares packed
outputs against CIRCL and exercises persistence, handshakes, and message flows.
