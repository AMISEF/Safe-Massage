# Offline builds and local dependencies

All third-party library code needed to build and test Safe Massage is checked
into this repository. Building the CLI, browser/WebAssembly target, local relay
example, and amisewire generator requires no module downloads or external library
installation. Go 1.25 or newer is still a build prerequisite; bundling compilers
for each operating system is a separate task. The Rust post-quantum backend is
compiled into the checked-in `internal/pqc/pqc.wasm` and embedded in Go builds.
Normal Go builds require no Rust compiler. The compiled CLI does not require Go,
Rust, Python, Git, or a separate amisewire process to run.

## Local source layout

- `vendor/`: the libraries and tools used by the main Go module, including all
  required indirect dependencies and code for the supported operating systems.
  `vendor/modules.txt` records their exact versions and local replacements.
- `third_party/amisewire/`: the complete AmiseWire module by AMISEF / AMISEF STUDIO,
  including tests and `cmd/bingen`. This is the maintained source for future
  amisewire customization. Its module path is `github.com/AMISEF/AmiseWire`, and
  both project modules use a local `replace` directive pointing here. Imports,
  generated code, and vendor copies use that same module identity.
- `example-transports/relay-example/vendor/`: the example's local amisewire copy.
  The example is a separate Go module, so it needs its own vendor directory when
  copied or built independently.
- `rust/pqc/`: Rust Kyber768 and Dilithium3 source, `Cargo.lock`, pinned Rust
  toolchain and `.cargo/config.toml`. `rust/pqc/vendor/` contains Cargo dependency
  source with license files and checksum records. The checked-in guest is rebuilt
  from this source by `tools/build_pqc.py`.

Go automatically uses the vendor directory for these modules. Import paths
containing `github.com` or `golang.org` identify packages; they do not cause
network access when building in vendor mode. Keep dependency licenses and
copyright notices alongside their source. See [third-party provenance](../third_party/README.md).

## Build and test with downloads disabled

Run these commands from the repository root with Go on `PATH`.

POSIX shell:

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS=-mod=vendor
go build -o safemassage ./cmd/safemassage
go vet ./...
go test ./...
go -C third_party/amisewire test ./...
go -C example-transports/relay-example test ./...
bash ./cmd/safemassage-wasm/build.sh
```

PowerShell:

```powershell
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOFLAGS = '-mod=vendor'
go build -o safemassage.exe ./cmd/safemassage
go vet ./...
go test ./...
go -C third_party/amisewire test ./...
go -C example-transports/relay-example test ./...
.\cmd\safemassage-wasm\build.bat
```

`python test.py` is an additional black-box protocol suite. It uses only Python's
standard library; no `pip install` is needed. Python is optional for normal
builds and use. The browser assets use the `wasm_exec.js` from the installed Go
compiler and include no CDN libraries. Serve them over a local HTTP server as
described in [wasm.md](wasm.md).

CI runs Go builds and tests with module downloads disabled and Cargo checks in
locked offline mode. Both use local dependency source. CI setup actions, installing
the pinned Go/Rust compilers and target standard libraries, and GitHub release
uploads still use the network; they are separate from building or running the
program locally.

## Rebuild and test the Rust post-quantum backend

Maintainers need Python 3 and Rust 1.90.0 with `rustfmt`, `clippy`,
`wasm32-unknown-unknown` and `wasm32-wasip1` installed. Install these components
while online, or provide an already prepared toolchain for offline maintenance:

```sh
rustup toolchain install 1.90.0 --profile minimal --component rustfmt --component clippy --target wasm32-unknown-unknown --target wasm32-wasip1
```

On Windows, the GNU Rust host toolchain bundles the linker needed for Rust
procedural macros; that host was used for local verification. The MSVC Rust host
toolchain requires its usual Visual Studio build-tool prerequisites. The Rust
guest itself contains no C implementation and uses the same WebAssembly target
on either host.

From the repository root:

```sh
python tools/build_pqc.py          # rebuild internal/pqc/pqc.wasm
python tools/build_pqc.py --check  # compare with the checked-in guest; do not write it
```

Cargo commands must run from `rust/pqc/` so Cargo reads the vendored-source
configuration in that directory. The lockfile and offline flags prevent silent
dependency updates or downloads:

```sh
cd rust/pqc
cargo +1.90.0 fmt --all -- --check
cargo +1.90.0 clippy --workspace --locked --offline --target wasm32-unknown-unknown -- -D warnings
```

The Rust test executable targets WASI and uses the Go runner in
`tools/wasm-runner/`, so no native C compiler or external WASI runtime is required.
See [pqc-rust.md](pqc-rust.md) for complete test commands for POSIX and PowerShell,
compatibility coverage and the guest's security boundaries.

## Customize amisewire locally

Edit `third_party/amisewire/`, then refresh both vendor copies from that source:

```sh
go mod vendor
go -C example-transports/relay-example mod vendor
```

Refreshing vendor copies also reads the other modules from the Go module cache.
For offline maintenance, retain the populated module cache from dependency
preparation or update the relevant vendored files together with the local source.
A fresh offline checkout can build and test immediately; it cannot download new
versions or reconstruct other vendor packages from an empty module cache.

Regenerate only the existing SecureMessage codec after changing its tags:

```sh
go tool bingen -type=SecureMessage crypto/kex_hybrid.go
```

The generator is declared in `go.mod` and included in `vendor/`, so this command
also works offline. Preserve field IDs, schema IDs, the wire format, and stored
record formats unless intentionally implementing a tested migration.

## Update other dependencies

Keep normal builds in vendor mode. When deliberately updating upstream versions
on a connected development machine, unset `GOFLAGS`, `GOPROXY`, and `GOSUMDB` (or
set them to your normal online values), update the selected module, run
`go mod tidy`, and regenerate the vendor directories. Review the source changes
and licenses, then run the offline checks above before committing `go.mod`,
`go.sum`, and the vendor directories together. Editing the local amisewire source
does not require publishing a fork or contacting its upstream repository.
