"""Hold everything but the proposed task-size ceiling fixed and verify identical final state."""

import argparse
import csv
import gzip
import json
import subprocess
from pathlib import Path

from report import q95, save_csv
from run import BENCH, HERE, write


def main():
    p = argparse.ArgumentParser()
    p.add_argument("exe", type=Path)
    p.add_argument("source", type=Path)
    p.add_argument("--results", type=Path, default=HERE / "results")
    a = p.parse_args()
    root = a.results.resolve()
    primary = root / "v1-clock"
    dest = root / "task-limits"
    dest.mkdir(exist_ok=True)
    with (primary / "paired.csv").open() as f:
        regular = {
            (int(r["offset"]), int(r["case"])): r
            for r in csv.DictReader(f)
            if r["protocol"] == "ours"
        }
    rows = []
    for offset in (0, 80000, 160000):
        label = f"offset-{offset}"
        cs = json.loads((primary / (label + ".json")).read_text())
        cases = [dict(c, TaskCapacity=2 * ((c["Batch"] + 9) // 10)) for c in cs]
        path = dest / (label + ".json")
        write(path, cases)
        subprocess.run(
            [
                a.exe.resolve(),
                "-shared-load",
                path,
                "-load-service",
                root / "service.json",
                "-load-store",
                root / "chain-service.json",
                "-load-csv",
                a.source.resolve() / "selectedTxs_300K.csv",
                "-load-protocol",
                "ours",
                "-sim-output",
                dest / label,
            ],
            cwd=BENCH,
            check=True,
        )
        with gzip.open(dest / label / "cells.jsonl.gz", "rt") as f:
            for j, c in enumerate(cases):
                b = json.loads(next(f))
                r = regular[offset, j]
                assert (
                    b["Protocol"] == "ours"
                    and b["Config"]["TaskCapacity"] == c["TaskCapacity"]
                )
                assert (
                    b["InputHash"] == r["input_hash"]
                    and b["FinalRoot"] == r["final_root"]
                )
                assert len(b["PublishedNS"]) == b["Committed"] == c["Total"]
                ts = b["PublishedNS"]
                throughput = len(ts) * 1e9 / max(ts)
                latency = q95(
                    [
                        (t - (2 * i + 1) * 10**9 // (2 * c["Rate"])) / 1e9
                        for i, t in enumerate(ts)
                    ]
                )
                assert (
                    abs(throughput - b["DrainedTPS"]) < 1e-6
                    and abs(latency - b["P95MS"] / 1000) < 1e-6
                )
                assert all(
                    max(w["Transactions"]) <= c["TaskCapacity"]
                    for w in b["TaskWindows"]
                )
                rows.append(
                    dict(
                        offset=offset,
                        case=j,
                        pattern=r["pattern"],
                        batch=c["Batch"],
                        total=c["Total"],
                        balanced_cap=c["TaskCapacity"],
                        window_cap=c["Batch"],
                        balanced_tps=throughput,
                        window_tps=r["tps"],
                        balanced_depth=b["SumTaskDepth"] / len(b["TaskWindows"]),
                        window_depth=r["task_depth_mean"],
                        balanced_p95=latency,
                        window_p95=r["p95_s"],
                    )
                )
            assert not f.readline()
        print(label, flush=True)
    assert len(rows) == len(regular)
    save_csv(primary / "task-limit.csv", rows)


if __name__ == "__main__":
    main()
