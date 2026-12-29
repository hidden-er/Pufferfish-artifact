"""Measure the sensitivity to the historical cross-owner fraction at fixed load."""

import argparse
import gzip
import json
import subprocess
from pathlib import Path

from report import PROTOCOLS, save_csv
from run import BENCH, HERE, write


def main():
    p = argparse.ArgumentParser()
    p.add_argument("exe", type=Path)
    p.add_argument("source", type=Path)
    p.add_argument("--results", type=Path, default=HERE / "results")
    a = p.parse_args()
    root = a.results.resolve()
    out = root / "v1-clock"
    template = json.loads((out / "offset-0.json").read_text())[0]
    cases = [
        dict(
            template,
            Offset=o,
            HistorySpan=80000,
            Total=6400,
            Batch=1600,
            TaskCapacity=1600,
            CrossPercent=x,
        )
        for o in (0, 80000, 160000)
        for x in (0, 25, 50, 75, 100)
    ]
    config = out / "cross-mix.json"
    write(config, cases)
    dest = out / "cross-mix"
    if not (dest / "manifest.json").exists():
        subprocess.run(
            [
                a.exe.resolve(),
                "-shared-load",
                config,
                "-load-service",
                root / "service.json",
                "-load-store",
                root / "chain-service.json",
                "-load-csv",
                a.source.resolve() / "selectedTxs_300K.csv",
                "-sim-output",
                dest,
            ],
            cwd=BENCH,
            check=True,
        )
    stored = json.loads((dest / "manifest.json").read_text())["cases"]
    if len(stored) != len(cases) or any(
        any(record.get(k) != v for k, v in case.items())
        for record, case in zip(stored, cases)
    ):
        raise ValueError("cross-owner replay configuration differs")
    rows = []
    with gzip.open(dest / "cells.jsonl.gz", "rt") as f:
        for c in cases:
            cohort = [json.loads(next(f)) for _ in PROTOCOLS]
            assert [r["Protocol"] for r in cohort] == list(PROTOCOLS)
            assert (
                len({(r["InputHash"], r["FinalRoot"], r["Committed"]) for r in cohort})
                == 1
            )
            for r in cohort:
                assert (
                    r["Committed"] == c["Total"]
                    and r["SenderOrder"]["AdjacentInversions"] == 0
                )
                rows.append(
                    dict(
                        offset=c["Offset"],
                        cross_percent=c["CrossPercent"],
                        total=c["Total"],
                        batch=c["Batch"],
                        protocol=r["Protocol"],
                        tps=r["DrainedTPS"],
                        p95_s=r["P95MS"] / 1000,
                        attempts=r["Attempted"],
                        prior_conflicts=r["RejectedPrior"],
                        same_window_conflicts=r["RejectedSame"],
                        deferred=r["SenderOrder"]["DeferredAttempts"],
                        proposal_count=r["Slots"],
                        input_hash=r["InputHash"],
                        balance_root=r["FinalRoot"],
                    )
                )
        assert not f.readline()
    save_csv(out / "cross-mix.csv", rows)


if __name__ == "__main__":
    main()
