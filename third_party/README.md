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
| `github.com/cloudflare/circl` | `v1.6.3` | `vendor/github.com/cloudflare/circl/LICENSE` |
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

See [offline-build.md](../docs/offline-build.md) for local builds and maintenance.
