#!/usr/bin/env python3
"""Rebuild or verify the pinned, offline Rust PQ guest embedded by Go."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "rust" / "pqc"
DESTINATION = ROOT / "internal" / "pqc" / "pqc.wasm"


def source_remap_flags() -> list[str]:
    """Canonicalize absolute and Cargo-relative Rust source paths on all hosts.

    Remapping only ROOT misses relative path dependencies and leaves Windows
    separators in the suffix. Rust joins a remapped prefix to the suffix using
    the host's separator; mapping each source directory to a prefix ending in
    '/' makes the remaining suffix just a filename, with no inserted backslash.
    """
    directories = {
        source.parent
        for source in CRATE.rglob("*.rs")
        if "target" not in source.relative_to(CRATE).parts
    }
    flags = [f"--remap-path-prefix={ROOT}=safemassage/"]
    # rustc uses the last matching remap, so deeper directories come last.
    for directory in sorted(directories, key=lambda path: (len(path.parts), path.as_posix())):
        absolute_destination = "safemassage/" + directory.relative_to(ROOT).as_posix() + "/"
        relative = directory.relative_to(CRATE)
        relative_destination = relative.as_posix() + "/"
        for source_prefix, destination in (
            (str(directory), absolute_destination),
            (str(relative), relative_destination),
        ):
            if "\n" in source_prefix or "\r" in source_prefix:
                raise ValueError("Rust source paths must not contain line breaks")
            flags.append(f"--remap-path-prefix={source_prefix}={destination}")
    return flags


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare with the committed guest without changing it")
    args = parser.parse_args()
    cargo = shutil.which("cargo")
    if cargo is None:
        parser.error("Cargo is required to rebuild the Rust guest")
    env = os.environ.copy()
    target = Path(env.get("CARGO_TARGET_DIR", CRATE / "target"))
    if not target.is_absolute():
        target = CRATE / target
    # rustc supports one argument per line in a response file. This keeps a
    # complete source-path map below Windows' command-line length limit. Its
    # content hash is part of the filename so Cargo cannot reuse stale output
    # after mappings change (Cargo fingerprints the flag, not the file bytes).
    remaps = "\n".join(source_remap_flags()) + "\n"
    response_dir = target / "pqc-remaps"
    response_dir.mkdir(parents=True, exist_ok=True)
    response = response_dir / (hashlib.sha256(remaps.encode()).hexdigest() + ".rsp")
    response.write_text(remaps, encoding="utf-8", newline="\n")
    # No host paths or timestamps in the guest. CI compares the exact bytes.
    env["CARGO_INCREMENTAL"] = "0"
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([
        f"@{response}", "-C", "link-arg=--max-memory=8388608"])
    env["SOURCE_DATE_EPOCH"] = "0"
    subprocess.run([cargo, "+1.90.0", "build", "--release", "--locked", "--offline",
                    "--target", "wasm32-unknown-unknown", "--lib"], cwd=CRATE, env=env, check=True)
    artifact = target / "wasm32-unknown-unknown" / "release" / "safemassage_pqc.wasm"
    data = artifact.read_bytes()
    if args.check:
        if not DESTINATION.exists() or DESTINATION.read_bytes() != data:
            print("Embedded PQ module differs. Run python tools/build_pqc.py and commit pqc.wasm.", file=sys.stderr)
            print(f"Rebuilt: {len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}", file=sys.stderr)
            if DESTINATION.exists():
                committed = DESTINATION.read_bytes()
                print(f"Embedded: {len(committed)} bytes, SHA-256 {hashlib.sha256(committed).hexdigest()}", file=sys.stderr)
            return 1
        print(f"Embedded Rust PQ module matches ({len(data)} bytes).")
    else:
        DESTINATION.parent.mkdir(parents=True, exist_ok=True)
        DESTINATION.write_bytes(data)
        print(f"Updated {DESTINATION.relative_to(ROOT)} ({len(data)} bytes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
