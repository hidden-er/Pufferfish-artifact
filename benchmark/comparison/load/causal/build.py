"""Build without modifying either repo's module files."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from keccak_overlay import keccak_overlay

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]


def topology_overlay(directory, committees, members, upstream):
    # Keep the keys of the overlay absolute: the subprocess runs under BENCH.
    if committees not in (4, 8, 10, 16, 32) or members not in (4, 7, 10):
        raise ValueError("unsupported topology")
    if members > committees or committees * members + 8 + members > 256:
        raise ValueError("members must fit distinct hosts and one-byte replica IDs")
    source = directory / "topology.go"
    source.write_text(
        f"package main\nconst (\n committees = {committees}\n members = {members}\n)\n"
    )
    overlay = directory / "overlay.json"
    replacements = keccak_overlay(upstream, directory)
    replacements[str(BENCH / source.name)] = str(source)
    overlay.write_text(json.dumps({"Replace": replacements}))
    return overlay


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", type=Path)
    p.add_argument("exe", type=Path)
    p.add_argument("--committees", type=int, default=16)
    p.add_argument("--members", type=int, default=4)
    a = p.parse_args()
    src = a.source.resolve()
    for rel, expected in json.loads((HERE / "upstream.json").read_text()).items():
        if hashlib.sha256((src / rel).read_bytes()).hexdigest() != expected:
            raise ValueError(f"v1 source differs: {rel}")
    with tempfile.TemporaryDirectory() as tmp:
        overlay = topology_overlay(Path(tmp), a.committees, a.members, src)
        mod = Path(tmp) / "native.mod"
        shutil.copyfile(BENCH / "go.mod", mod)
        shutil.copyfile(BENCH / "go.sum", mod.with_suffix(".sum"))
        subprocess.run(
            [
                "go",
                "mod",
                "edit",
                f"-modfile={mod}",
                "-require=blockEmulator@v0.0.0",
                f"-replace=blockEmulator={src}",
            ],
            cwd=BENCH,
            check=True,
        )
        subprocess.run(
            [
                "go",
                "build",
                "-mod=mod",
                f"-modfile={mod}",
                f"-overlay={overlay}",
                "-tags=upstreamv1",
                "-o",
                a.exe.resolve(),
                ".",
            ],
            cwd=BENCH,
            check=True,
        )


if __name__ == "__main__":
    main()
