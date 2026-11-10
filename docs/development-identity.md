# Development and release identity

Author: **AMISEF**  
Company: **AMISEF STUDIO**

AmiseWire is maintained locally under `github.com/AMISEF/amisewire`. Both Go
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

## Existing publication history

Changing working files does not remove earlier content from Git commits,
remote branches, tags, pull requests, release archives, module mirrors, or other
people's clones. This repository's previous commits contain the prior library
namespace. Their authorship metadata already uses AMISEF and the studio email.

Removing the prior namespace from accessible Git history requires a separate,
coordinated history rewrite or publishing a new repository from a clean
snapshot. Existing release assets also need replacement or removal. A remote
history rewrite changes commit IDs and requires collaborators to resynchronize.
Public copies and caches can remain accessible after rewriting the repository;
renaming a library cannot establish complete anonymity by itself.
