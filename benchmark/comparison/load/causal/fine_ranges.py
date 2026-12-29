"""Freeze Folium interval cuts from offset zero and replay the two later segments."""

import argparse
import gzip
import json
import subprocess
from pathlib import Path

from report import save_csv
from run import BENCH, HERE, write


def selected(root, offset):
    with gzip.open(root / f"offset-{offset}/cells.jsonl.gz", "rt") as f:
        return {
            (
                r["Config"]["Pattern"],
                r["Config"]["Total"],
                r["Config"]["Batch"],
                r["Protocol"],
            ): r
            for r in map(json.loads, f)
            if (r["Config"]["Total"], r["Config"]["Batch"])
            in {(8000, 512), (30720, 2560), (40000, 10000)}
        }


def workload(r):
    blocks = r["FoliumBlocks"]
    share = [max(b["FollowerActions"]) / sum(b["FollowerActions"]) for b in blocks]
    active = [sum(x > 0 for x in b["FollowerActions"]) for b in blocks]
    return sum(share) / len(share), sum(active) / len(active)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", type=Path)
    ap.add_argument("source", type=Path)
    ap.add_argument("--results", type=Path, default=HERE / "results")
    a = ap.parse_args()
    root = a.results.resolve()
    d = root / "v1-clock"
    ref = {o: selected(d, o) for o in [0, 80000, 160000]}
    keys = [(o, k) for o in (80000, 160000) for k in ref[o] if k[-1] == "Folium"]
    cases = [dict(ref[o][k]["Config"], FoliumTrainedRanges=True) for o, k in keys]
    path = root / "fine-ranges"
    path.mkdir(exist_ok=True)
    cfg = path / "cases.json"
    if cfg.exists() and json.loads(cfg.read_text()) != cases:
        raise ValueError("existing interval experiment uses different conditions")
    write(cfg, cases)
    dest = path / "results"
    if not (dest / "manifest.json").exists():
        subprocess.run(
            [
                a.exe.resolve(),
                "-shared-load",
                cfg,
                "-load-csv",
                a.source.resolve() / "selectedTxs_300K.csv",
                "-load-service",
                root / "service.json",
                "-load-store",
                root / "chain-service.json",
                "-load-protocol",
                "Folium",
                "-sim-output",
                dest,
            ],
            check=True,
            cwd=BENCH,
        )
    rows = []
    with gzip.open(dest / "cells.jsonl.gz", "rt") as f:
        for (o, key), c in zip(keys, cases):
            pattern, n, b, _ = key
            base = ref[o][key]
            r = json.loads(next(f))
            plan = r["RangePlan"]
            assert (
                r["Config"] == c
                and r["InputHash"] == base["InputHash"]
                and r["FinalRoot"] == base["FinalRoot"]
            )
            assert r["Committed"] == n and r["SenderOrder"]["AdjacentInversions"] == 0
            assert (
                plan["Training"] == ref[0][key]["InputHash"]
                and plan["TrainingOffset"] == 0
            )
            assert (
                sorted(set(plan["Cuts"])) == plan["Cuts"]
                and len(plan["Cuts"]) == c["FoliumFollowers"] - 1
            )
            assert all(
                sum(w["FollowerActions"]) == 2 * min(b, n - b * w["Window"])
                for w in r["FoliumBlocks"]
            )
            before, active0 = workload(base)
            after, active = workload(r)
            rows.append(
                dict(
                    pattern=pattern,
                    offset=o,
                    batch=b,
                    total=n,
                    training_offset=0,
                    training_hash=plan["Training"],
                    input_hash=r["InputHash"],
                    cuts=" ".join(f"{i:02x}" for i in plan["Cuts"]),
                    trained_cross_pct=100 * plan["CrossTransfers"] / n,
                    active_fixed=active0,
                    active_trained=active,
                    max_share_fixed=before,
                    max_share_trained=after,
                    fixed_tps=base["DrainedTPS"],
                    trained_tps=r["DrainedTPS"],
                    trained_p95_s=r["P95MS"] / 1000,
                    ours_tps=ref[o][pattern, n, b, "ours"]["DrainedTPS"],
                    porygon_tps=ref[o][pattern, n, b, "Porygon"]["DrainedTPS"],
                )
            )
        assert not f.readline()
    assert len(rows) == 18
    save_csv(d / "fine-ranges.csv", rows)


if __name__ == "__main__":
    main()
