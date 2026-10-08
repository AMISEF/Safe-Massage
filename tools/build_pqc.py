#!/usr/bin/env python3
"""Rebuild or verify the pinned, offline Rust PQ guest embedded by Go."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "rust" / "pqc"
DESTINATION = ROOT / "internal" / "pqc" / "pqc.wasm"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare with the committed guest without changing it")
    args = parser.parse_args()
    cargo = shutil.which("cargo")
    if cargo is None:
        parser.error("Cargo is required to rebuild the Rust guest")
    env = os.environ.copy()
    # No host paths or timestamps in the guest. CI compares the exact bytes.
    env["CARGO_INCREMENTAL"] = "0"
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([
        f"--remap-path-prefix={ROOT}=safemassage", "-C", "link-arg=--max-memory=8388608"])
    env["SOURCE_DATE_EPOCH"] = "0"
    subprocess.run([cargo, "+1.90.0", "build", "--release", "--locked", "--offline",
                    "--target", "wasm32-unknown-unknown", "--lib"], cwd=CRATE, env=env, check=True)
    target = Path(env.get("CARGO_TARGET_DIR", CRATE / "target"))
    if not target.is_absolute():
        target = CRATE / target
    artifact = target / "wasm32-unknown-unknown" / "release" / "safemassage_pqc.wasm"
    data = artifact.read_bytes()
    if args.check:
        if not DESTINATION.exists() or DESTINATION.read_bytes() != data:
            print("Embedded PQ module differs. Run python tools/build_pqc.py and commit pqc.wasm.", file=sys.stderr)
            return 1
        print(f"Embedded Rust PQ module matches ({len(data)} bytes).")
    else:
        DESTINATION.parent.mkdir(parents=True, exist_ok=True)
        DESTINATION.write_bytes(data)
        print(f"Updated {DESTINATION.relative_to(ROOT)} ({len(data)} bytes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
