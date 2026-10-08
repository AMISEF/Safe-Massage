# Rust post-quantum backend

Kyber768 key generation, encapsulation and decapsulation, and Dilithium3 key
generation, signing and verification execute in Rust. Go retains the protocol
engine, classical cryptography, transcript binding, ratchet, serialization,
storage and transports. Production code imports `internal/pqc`; CIRCL is used
only by tests as an independent compatibility implementation.

The algorithms are the existing **round 3 Kyber768 and Dilithium3** variants.
Their packed keys, ciphertexts and signatures preserve the protocol's existing
formats. Changing the implementation language does not migrate the protocol to
standardized ML-KEM or ML-DSA. This backend makes no FIPS conformance claim.

## Execution boundary

`rust/pqc/` builds an import-free `wasm32-unknown-unknown` module.
`internal/pqc/pqc.wasm` is checked in and embedded by Go. The wazero runtime
executes it on native platforms and within the Go browser/WebAssembly build.
No cgo, native Rust library, separate subprocess, WASI installation or external
runtime is required by the application.

Go obtains entropy through `crypto/rand` and passes seeds and packed byte strings
to the guest. The guest cannot request filesystem, clock, network or random
capabilities from its host. Each operation gets a fresh module instance; only
immutable compiled code is shared. Go checks the ABI version, exact output
lengths and memory bounds, erases the guest's linear memory on return, and closes
the instance instead of reusing secret-bearing memory. The host limits guest
memory to 8 MiB and supplies a 30 second context deadline. That deadline depends
on the host scheduler: synchronous execution in a browser cannot guarantee
preemptive interruption of a running operation. Messages passed to Dilithium
signing or verification are limited to 1 MiB.

Packed lengths remain:

| Material | Bytes |
|---|---:|
| Kyber768 public key | 1184 |
| Kyber768 private key | 2400 |
| Kyber768 ciphertext | 1088 |
| Kyber768 shared secret | 32 |
| Dilithium3 public key | 1952 |
| Dilithium3 private key | 4000 |
| Dilithium3 signature | 3293 |

The guest exposes a narrow operation ABI; it is an internal implementation
detail, not a transport protocol. User-facing identity and handshake structures
continue to carry their existing byte fields. Existing identity records and
session state retain their formats.

## Rebuild the checked-in guest

Normal CLI and browser builds need Go 1.25 or newer and use the embedded guest.
Maintainers rebuilding Rust source also need Python 3 and the pinned Rust
1.90.0 toolchain with `wasm32-unknown-unknown`, `wasm32-wasip1`, `rustfmt` and
`clippy` installed. Preparing the compiler and target standard libraries requires
network access unless they are already available locally:

```sh
rustup toolchain install 1.90.0 --profile minimal --component rustfmt --component clippy --target wasm32-unknown-unknown --target wasm32-wasip1
```

All Cargo dependency source is vendored. The following commands run from the
repository root without dependency downloads:

```sh
python tools/build_pqc.py
python tools/build_pqc.py --check
```

The first command updates `internal/pqc/pqc.wasm`; the second rebuilds and fails
if its bytes differ from the committed module. Commit Rust source, lockfile,
vendored dependencies and the updated guest together. Review every dependency
change and retain its license and provenance; see the [dependency
inventory](../third_party/README.md).

## Test and lint offline

Cargo must run from `rust/pqc/` to read its `.cargo/config.toml` source override.
`--locked --offline` requires the checked-in lockfile and local dependency source.
The WASI target is used only for tests, where the Go runner provides the standard
test harness's process and console APIs. The production guest imports none.

POSIX shell, starting at the repository root with Go, Rust and Python on `PATH`:

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS=-mod=vendor
mkdir -p .offline-tools
go build -o .offline-tools/wasm-runner ./tools/wasm-runner
export PATH="$PWD/.offline-tools:$PATH"
export CARGO_TARGET_WASM32_WASIP1_RUNNER=wasm-runner
(
  cd rust/pqc
  cargo +1.90.0 fmt --all -- --check
  cargo +1.90.0 clippy --workspace --locked --offline --target wasm32-unknown-unknown -- -D warnings
  cargo +1.90.0 test --workspace --locked --offline --target wasm32-wasip1
)
python tools/build_pqc.py --check
go test ./...
python test.py
```

PowerShell, starting at the repository root:

```powershell
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOFLAGS = '-mod=vendor'
New-Item -ItemType Directory -Force .offline-tools | Out-Null
go build -o .offline-tools/wasm-runner.exe ./tools/wasm-runner
$env:PATH = (Resolve-Path .offline-tools).Path + [IO.Path]::PathSeparator + $env:PATH
$env:CARGO_TARGET_WASM32_WASIP1_RUNNER = 'wasm-runner.exe'
Push-Location rust/pqc
try {
    cargo +1.90.0 fmt --all -- --check
    cargo +1.90.0 clippy --workspace --locked --offline --target wasm32-unknown-unknown -- -D warnings
    cargo +1.90.0 test --workspace --locked --offline --target wasm32-wasip1
} finally {
    Pop-Location
}
python tools/build_pqc.py --check
go test ./...
python test.py
```

The commands put the runner's absolute directory on `PATH`, because Cargo starts
tests from the crate directory. The runner variable contains only its executable
name so repository paths containing spaces work correctly. Cargo's runner string
is [space-separated](https://doc.rust-lang.org/cargo/reference/config.html#targettriplerunner).
Do not set it to `go run ./tools/wasm-runner` relative to the repository root.
Cargo vendor files retain exact upstream bytes through
`.gitattributes`, avoiding Windows newline conversion that would invalidate
their checksum records.

CI runs the Rust formatting, lint, WASI tests and guest reproducibility check
with Rust 1.90.0. Separate Linux and Windows jobs exercise offline Go builds,
tests, the CLI protocol suite and browser compilation; Linux also runs Go's
race detector and executes the PQC/protocol tests under JavaScript WebAssembly
with Node 24. The latter checks the nested Rust guest at runtime, including
the interpreter path used by the browser build. JavaScript runs use `-run '^Test'`
to execute unit tests without Go's filesystem-dependent fuzz corpus loader;
fuzz seeds and fuzzing run natively. Linux CI also runs each differential fuzz
target for 15 seconds with two workers. The Rust clippy workspace includes the ABI
crate and locally adapted Dilithium crate. The local libcrux fork is excluded
from that workspace to avoid its unrelated upstream examples and development
dependencies; its algorithms are exercised by the root Rust and Go tests.

## What verification establishes

Rust unit tests exercise primitive operations and malformed-input handling. Go
differential tests compare Rust results with CIRCL, including deterministic
key material, ciphertext/shared-secret behavior and signatures verified across
implementations. Application tests and the Python CLI suite check that the
backend works within real identity, handshake and messaging paths.

Compatibility checks and the reproducible build are evidence about the tested
cases. They do not prove an absence of bugs, validate the whole protocol, or
establish constant-time behavior across the Rust compiler, WebAssembly runtime
and browser. Guest memory erasure does not erase copies already returned to Go,
persisted identity/session state, compiler spills outside that memory, or copies
made by the operating system. Safe Massage remains research software without an
independent production security audit.

The dated [migration verification record](pqc-validation.md) lists the checks
actually run, their toolchains, the dependency advisory warning and pending CI
status separately from this reproduction guide.
