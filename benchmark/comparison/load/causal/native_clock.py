"""Replay every workload with the stock v1 polling rule and local chain writes."""

import argparse
import json
import subprocess
from pathlib import Path

from run import BENCH, HERE, write


def main():
    p = argparse.ArgumentParser()
    p.add_argument("exe", type=Path)
    p.add_argument("source", type=Path)
    p.add_argument("--results", type=Path, default=HERE / "results")
    a = p.parse_args()
    src = a.source.resolve()
    root = a.results.resolve()
    out = root / "v1-clock"
    out.mkdir(exist_ok=True)
    store = root / "chain-service.json"
    if not store.exists():
        subprocess.run(
            ["go", "run", HERE / "store_probe.go", store], cwd=src, check=True
        )
    cmd = [
        a.exe.resolve(),
        "-load-csv",
        src / "selectedTxs_300K.csv",
        "-load-service",
        root / "service.json",
        "-load-store",
        store,
    ]
    for label in ("offset-0", "offset-80000", "offset-160000", "controls"):
        source_cases = json.loads((root / (label + ".json")).read_text())
        if label == "controls":
            for offset in (0, 80000, 160000):
                group = json.loads((root / f"offset-{offset}.json").read_text())
                source_cases.extend(
                    dict(c, LedgerHashOrder=True)
                    for c in group
                    if c["Total"] == 40000 and c["Batch"] == 10000
                )
        cs = [
            dict(
                c,
                NativeChain=True,
                FoliumContract=True,
                TaskCapacity=c["Batch"],
            )
            for c in source_cases
        ]
        cfg = out / (label + ".json")
        write(cfg, cs)
        subprocess.run(
            [*cmd, "-shared-load", cfg, "-sim-output", out / label],
            cwd=BENCH,
            check=True,
        )
        print(label, flush=True)


if __name__ == "__main__":
    main()
