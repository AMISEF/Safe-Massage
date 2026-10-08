# Bundled dependencies

Safe Massage and its bundled AmiseWire library are authored by AMISEF and
maintained by AMISEF STUDIO. Copyright 2026 AMISEF STUDIO. Both are licensed
under Apache-2.0. The bundled source makes builds independent of external
library downloads.

Other libraries retain their original authorship, module names, licenses, and
copyright notices. Their licenses apply to their respective source files.

## AmiseWire

- Author: AMISEF.
- Company: AMISEF STUDIO.
- Copyright: 2026 AMISEF STUDIO.
- Module: `github.com/AMISEF/AmiseWire`.
- Local module version: `v0.0.0` (resolved through the local replacement).
- Source: `amisewire/` (complete module, including the generator and tests).
- License: [Apache-2.0](amisewire/LICENSE).

The local module is selected by `replace` directives in both Safe Massage and
the relay example; its runtime and generator are also copied into the main
vendor directory under `github.com/AMISEF/AmiseWire`. No published module or
external repository is needed to build it. The module identity and ownership
notices use AMISEF and AMISEF STUDIO throughout the source and vendor copies.
These changes preserve the cryptographic algorithms and wire format.

## Other included modules

These exact versions are included in the root `vendor/` directory. License files
are preserved inside each module's vendor directory. The authoritative package
inventory is [vendor/modules.txt](../vendor/modules.txt).

| Module | Version | License file |
|---|---|---|
| `github.com/chzyer/readline` | `v1.5.1` | `vendor/github.com/chzyer/readline/LICENSE` |
| `github.com/cloudflare/circl` (test oracle only) | `v1.6.3` | `vendor/github.com/cloudflare/circl/LICENSE` |
| `github.com/fatih/color` | `v1.19.0` | `vendor/github.com/fatih/color/LICENSE.md` |
| `github.com/inconshreveable/mousetrap` | `v1.1.0` | `vendor/github.com/inconshreveable/mousetrap/LICENSE` |
| `github.com/joho/godotenv` | `v1.5.1` | `vendor/github.com/joho/godotenv/LICENCE` |
| `github.com/mattn/go-colorable` | `v0.1.14` | `vendor/github.com/mattn/go-colorable/LICENSE` |
| `github.com/mattn/go-isatty` | `v0.0.20` | `vendor/github.com/mattn/go-isatty/LICENSE` |
| `github.com/mr-tron/base58` | `v1.3.0` | `vendor/github.com/mr-tron/base58/LICENSE` |
| `github.com/spf13/cobra` | `v1.10.2` | `vendor/github.com/spf13/cobra/LICENSE.txt` |
| `github.com/spf13/pflag` | `v1.0.9` | `vendor/github.com/spf13/pflag/LICENSE` |
| `github.com/tetratelabs/wazero` | `v1.9.0` | `vendor/github.com/tetratelabs/wazero/LICENSE` |
| `golang.org/x/crypto` | `v0.52.0` | `vendor/golang.org/x/crypto/LICENSE` |
| `golang.org/x/sys` | `v0.45.0` | `vendor/golang.org/x/sys/LICENSE` |

Upstream module downloads were verified by Go before vendoring. Build tooling,
compilers, temporary archives, and caches under `.offline-tools/` are local
verification artifacts and are excluded from Git.

## Rust post-quantum backend

`rust/pqc/` contains the Rust implementation used to build the embedded guest
`internal/pqc/pqc.wasm`. The integration crate is project code under Apache-2.0.
The upstream libraries retain their original authorship and licenses:

| Source | Version | Use | License |
|---|---|---|---|
| `libcrux-ml-kem` by Cryspen, maintained locally in `rust/pqc/kyber/` | `0.0.10` | Round 3 Kyber768 using its `kyber` compatibility feature and portable implementation | Apache-2.0 |
| `pqc_dilithium`, maintained locally as `safe-massage-dilithium` | `0.2.0` | Round 3 Dilithium3 | MIT OR Apache-2.0 |

The libcrux license is bundled at
[`rust/pqc/licenses/libcrux-LICENSE`](../rust/pqc/licenses/libcrux-LICENSE),
because its published Cargo package omits the repository-level license file.
The local Kyber fork changes `src/variant.rs` and `src/ind_cca.rs` to preserve
round 3 Kyber's implicit-rejection derivation: the fallback seed `z` feeds the
final Kyber KDF together with the ciphertext hash. The upstream shared path used
ML-KEM's different fallback preprocessing. Tests compare damaged ciphertexts
against CIRCL as well as valid encapsulation/decapsulation. These local changes
have not been re-proved by upstream formal-verification tooling.

The Dilithium source originated from Mitchell Berry's
[Argyle-Software/dilithium](https://github.com/Argyle-Software/dilithium) crate.
The package records upstream commit
`56f199bf6f83ee5ee1f3ab2ef3d4118b0fd7be7f`.
The local `rust/pqc/dilithium/` copy keeps its license files. Its Cargo manifest
and Rust API are adapted for a deterministic, `no_std` integration: Go supplies
entropy, the mode is fixed to Dilithium3, and optional browser/RNG APIs are
removed. Local changes retain upstream attribution.

Cargo registry dependencies and all required indirect crates live in
`rust/pqc/vendor/`; their exact versions and package checksums are recorded in
`rust/pqc/Cargo.lock` and each vendored crate's `.cargo-checksum.json`. The Cargo
source override prevents registry access during locked offline builds. Licenses
and upstream notices are retained with the bundled source. `libcrux-ml-kem`
records commit `c5fb80f37530ee9b2df9501ae5ff8cb4a973a4bd`; its upstream
[Apache-2.0 license](https://github.com/cryspen/libcrux/blob/c5fb80f37530ee9b2df9501ae5ff8cb4a973a4bd/LICENSE)
credits Cryspen Sarl. `.gitattributes` preserves those files' exact
bytes, including newlines, so Windows checkouts retain valid checksums.

Both Rust primitives preserve the pre-standardization algorithm formats already
used by this project. See [pqc-rust.md](../docs/pqc-rust.md) for the implementation
boundary, rebuild instructions and verification limits. Normal Go builds use
the checked-in guest and do not require Rust tooling or Cargo downloads.

See [offline-build.md](../docs/offline-build.md) for local builds and maintenance.
