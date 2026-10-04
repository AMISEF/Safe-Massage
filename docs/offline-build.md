# Offline builds and local dependencies

All third-party library code needed to build and test Safe Massage is checked
into this repository. Building the CLI, browser/WebAssembly target, local relay
example, and amisewire generator requires no module downloads or external library
installation. Go 1.25 or newer is still a build prerequisite; bundling compilers
for each operating system is a separate task. The compiled CLI does not require
Go, Python, Git, or a separate amisewire process to run.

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

CI runs builds and tests with module and toolchain downloads disabled. The Go
setup action and GitHub release uploads themselves still use GitHub's network;
they are separate from building or running the program locally.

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
