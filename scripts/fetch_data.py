#!/usr/bin/env python3
"""Fetch the pinned BlockEmulator source and transaction trace without a Git checkout."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sys
import tarfile
import tempfile
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
CAUSAL = ROOT / "benchmark/comparison/load/causal"
sys.path.insert(0, str(CAUSAL))
from scale_run import CSV_SHA, digest

COMMIT = "ef9d18024179f6949a655e76a1e5cf60d9fbc1e4"
URL = f"https://codeload.github.com/HuangLab-SYSU/block-emulator/tar.gz/{COMMIT}"
TRACE = "selectedTxs_300K.csv"
# SHA-256 of the sorted checksum list of all Go files, go.mod and go.sum.
SOURCE_LIST_SHA = "9577d404a40112c5e680682ce82836714aab0e76090e585a09f65be26a3f7c14"


def verify_cache(folder):
    pins = json.loads((CAUSAL / "upstream.json").read_bytes())
    # keccak_overlay.py also pins the account implementation.
    pins["core/account.go"] = "40bb48f6680f5476d6d4e76392a2ba70e22a766d8da17fc6329c5d1461a5485d"
    pins[TRACE] = CSV_SHA
    for name, expected in pins.items():
        if digest(folder / name) != expected:
            raise ValueError(f"Unexpected SHA-256 for {name}")
    sources = {p.relative_to(folder).as_posix() for p in folder.rglob("*.go")}
    sources.update(("go.mod", "go.sum"))
    listing = "".join(f"{digest(folder / name)}  {name}\n" for name in sorted(sources))
    if hashlib.sha256(listing.encode()).hexdigest() != SOURCE_LIST_SHA:
        raise ValueError(f"BlockEmulator sources differ from the pinned revision in {folder}")


def unpack(stream, output):
    """Copy regular source and input files into a new, private staging directory."""
    prefix = f"block-emulator-{COMMIT}"
    remaining = 128 * 1024 * 1024
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for entry in archive:
            parts = PurePosixPath(entry.name).parts
            if (not parts or parts[0] != prefix or ".." in parts or ".git" in parts
                    or "\\" in entry.name or not (entry.isdir() or entry.isfile())):
                raise ValueError(f"Unexpected archive member: {entry.name}")
            if entry.isdir():
                continue
            remaining -= entry.size
            if remaining < 0 or len(parts) < 2:
                raise ValueError("Invalid BlockEmulator archive size or layout")
            rel = PurePosixPath(*parts[1:])
            if rel.suffix != ".go" and str(rel) not in {
                "go.mod", "go.sum", TRACE, "LICENSE", "paramsConfig.json", "ipTable.json", "broker/broker"
            }:
                continue
            path = output / rel
            path.parent.mkdir(exist_ok=True, parents=True)
            with archive.extractfile(entry) as source, path.open("xb") as dest:
                shutil.copyfileobj(source, dest)


def main():
    selected = os.environ.get("BLOCKEMULATOR_DIR") or ROOT / "data/block-emulator"
    folder = Path(selected).expanduser().resolve()
    if any(folder.is_relative_to(ROOT / name) for name in ("benchmark", "results", "analysis", "scripts")):
        raise ValueError("Choose a cache outside the bundled sources and archives.")
    if folder.exists():
        verify_cache(folder)
    else:
        folder.parent.mkdir(parents=True, exist_ok=True)
        print(f"Downloading BlockEmulator {COMMIT} and {TRACE}...", flush=True)
        with tempfile.TemporaryDirectory(prefix=".pf-download-", dir=folder.parent) as temp:
            staging = Path(temp) / "source"
            staging.mkdir()
            with urlopen(URL, timeout=90) as stream:
                unpack(stream, staging)
            verify_cache(staging)
            staging.rename(folder)
    print(f"BlockEmulator {COMMIT} and {TRACE} are ready.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError) as exc:
        sys.exit(f"Could not prepare BlockEmulator: {exc}\n"
                 "Set BLOCKEMULATOR_DIR to a clean copy of the pinned source and trace, "
                 "or choose a new cache path. Existing files are never overwritten.")
