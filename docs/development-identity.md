# Development and release identity

Author: **AMISEF**
Company: **AMISEF STUDIO**

AmiseWire is maintained locally under `github.com/AMISEF/AmiseWire`. Both Go
modules use local replacements and checked-in vendor copies. The version
`v0.0.0` is a local dependency identifier, not a published release.

Set the Git identity for this checkout before creating commits:

```sh
git config --local user.name "AMISEF"
git config --local user.email "amisef.studio@gmail.com"
git var GIT_AUTHOR_IDENT
git var GIT_COMMITTER_IDENT
```

The email above is the studio address already used by this repository. Check
the resolved identities because environment variables can override Git config.
Use a pseudonymous account for hosting, issue discussions, and release signing.

Release builds and the WebAssembly build scripts use `-trimpath` to omit local
filesystem paths from Go binaries. Use the same option for manual builds:

```sh
go build -trimpath -o safemassage ./cmd/safemassage
```

Rebuild binaries from the current source before distributing them. Share source
from the tracked working files; local compiler caches, downloaded archives,
assistant analysis, and old build outputs are excluded by `.gitignore`.

## Publication history

The rewritten project history uses AMISEF, AMISEF STUDIO, and the AmiseWire
library namespace. Commit authorship uses AMISEF and the studio email.

A history rewrite changes commit IDs and requires collaborators to
resynchronize. It does not update existing release archives, pull requests,
module mirrors, other people's clones, or external caches. Rebuild release
assets from the current source before distributing them.
