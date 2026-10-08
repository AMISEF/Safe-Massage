# Rust PQC migration verification

This record covers local verification on **2026-10-08** using Windows/amd64,
Go **1.27.1**, and Rust **1.90.0** with the Windows GNU host toolchain. Go and
Cargo dependency downloads were disabled during builds and tests. Compiler,
target-library and advisory-database preparation used the network.

| Check | Local result |
|---|---|
| Rust formatting | `cargo +1.90.0 fmt --all -- --check` passed |
| Rust workspace clippy | `--workspace --locked --offline --target wasm32-unknown-unknown -- -D warnings` passed |
| Rust WASI tests | Seven passed: five backend tests and two Dilithium NTT tests |
| Embedded guest | `python tools/build_pqc.py --check` matched the checked-in 217,404-byte module |
| Go package tests | `go test ./...` passed, including primitive compatibility, malformed-input handling, concurrency, identity, handshake and protocol tests |
| Go static checks and builds | `go vet ./...` and `go build ./...` passed |
| CLI black-box protocol tests | `python test.py` passed all 43 tests |
| Native differential fuzzing | Bounded Kyber decapsulation and Dilithium verification fuzz runs passed; 20,152 executions were recorded |
| Race detection | `go test -race ./internal/pqc ./core` passed |
| JavaScript WebAssembly execution | PQC and core unit tests passed using `go_js_wasm_exec` with `-run '^Test'` |
| Browser build | The Go browser/WebAssembly target compiled with the embedded Rust guest |
| Local AmiseWire and relay example | Both modules' tests passed with vendored dependencies |
| Serialization generation | Regenerating `SecureMessage` produced no codec changes |
| Production dependency graph | `go list -deps ./cmd/safemassage` contained no CIRCL packages; CIRCL remains a test oracle |
| Dependency source completeness | Cargo vendor checksum JSON, upstream metadata and DLL test fixtures are tracked; Git attributes preserve dependency bytes |

The embedded guest's SHA-256 at this revision is
`097466ca05e0d6054196276f8f39cc82ce52e43afa69512bef3e219619bd1d1c`.

The first hosted run exposed platform-dependent source-directory separators in
Rust's embedded panic-location strings. Comparing Windows and Linux outputs
found exactly 25 differing separator bytes and no arithmetic-code differences.
The builder now remaps source directories to a common spelling; its Windows
output matches the downloaded Linux artifact byte for byte, including length
and SHA-256. Hosted Windows formatting also exposed Git newline conversion;
`*.go text eol=lf` now preserves gofmt's canonical line endings, and the complete
Windows Go job passed after that repair.

The guest preserves Kyber768 and Dilithium3 round 3 encodings. Differential tests
cover deterministic key generation, valid and invalid ciphertext decapsulation,
deterministic signatures and verification across Rust and CIRCL. Testing found
and corrected a mismatch in the upstream Kyber compatibility path's
implicit-rejection derivation before the recorded final checks. The local patch
and provenance are described in the [dependency inventory](../third_party/README.md).

JavaScript execution exercised the nested Rust module and its interpreter path.
The JavaScript test selection excludes Go's filesystem-dependent fuzz corpus
loader; fuzz seeds and fuzzing were checked natively. This is a runtime test
under Node, rather than a browser UI or live relay test.

## Dependency advisory scan

`cargo-audit` **0.22.2** scanned the lockfile's 77 dependencies and reported no
vulnerability advisories, with one informational warning:
[`RUSTSEC-2026-0173`](https://rustsec.org/advisories/RUSTSEC-2026-0173) marks
`proc-macro-error2` **2.0.1** as unmaintained. It is a `cfg(hax)` dependency of
the upstream `hax-lib-macros` build-time tooling, recorded in the lockfile; the
normal guest build does not enable that configuration. The warning remains a
dependency-maintenance issue and is not suppressed. An advisory scan describes
the database's known findings at the time of the scan, not a security proof.

## CI and limits

The updated [CI workflow](../.github/workflows/ci.yml) is configured for Go
**1.25.0** on Linux and Windows and Rust **1.90.0** on Linux. It includes locked
offline Rust checks, deterministic guest rebuilding, the production dependency
assertion, Go/CLI tests, full Go race detection on Linux, two 15-second fuzz runs,
browser compilation and JavaScript WebAssembly unit tests with Node 24. These
Linux and Windows Go jobs passed on the hosted Go 1.25.0 runners in
[run 37776715496](https://github.com/AMISEF/Safe-Massage/actions/runs/37776715496).
The Linux Rust job's formatting, clippy and seven WASI tests also passed there;
its first exact-byte check exposed the path-separator issue corrected above.
The final hosted Rust reproducibility rerun was pending at this record update.
See [PR #1 checks](https://github.com/AMISEF/Safe-Massage/pull/1/checks) for the
latest complete CI result.

The fuzzing is bounded and the sampled cases are not exhaustive. These checks
do not establish constant-time execution, standardized ML-KEM/ML-DSA conformance,
an absence of bugs or independent production security approval. The project
continues to use the existing round 3 algorithms and remains research software.
See [pqc-rust.md](pqc-rust.md) for the execution boundary, offline reproduction
commands and memory-erasure limits.
