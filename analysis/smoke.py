"""Replay the short matrix against the CSV and draw only the sampled panels.

Usage: python3 smoke.py SMOKE_ARCHIVE selectedTxs_300K.csv OUTPUT
"""
import argparse
import gzip
import json
from collections import Counter
from pathlib import Path
from statistics import median
import subprocess
import sys

from dag_clock import output_dir, CAUSAL, HERE, ROOT, formal_summary, read, write
from pipeline import trajectory
from pilot_summary import check_clock
from scale_matrix import matrix, PROTOCOLS, RATIOS
from scale_run import CSV_SHA, digest


def build(root, trace, out):
    if not __debug__ or digest(trace) != CSV_SHA:
        raise ValueError("Check the input trace and enable Python assertions")
    plan = read(root / "matrix.json")
    assert plan == json.loads(json.dumps(matrix(smoke=True)))
    assert read(root / "progress.json")["state"] == "done"
    assert read(root / "environment.json")["dataset_sha256"] == CSV_SHA
    out.mkdir(parents=True, exist_ok=False)
    serial = json.loads(subprocess.check_output(
        ["go", "run", "-mod=readonly", CAUSAL / "formal_serial.go",
         root / "matrix.json", trace, root / "cells"], cwd=ROOT / "benchmark"))
    writes, counts, tracks, rows = Counter(), Counter(), {}, []
    for job in plan["jobs"]:
        label = job["label"]
        with gzip.open(root / "cells" / label / "cells.jsonl.gz") as stream:
            observed = [json.loads(line) for line in stream]
        assert tuple(r["Protocol"] for r in observed) == ((job["protocol"],) if job["protocol"] else PROTOCOLS)
        for row in observed:
            key = row["Protocol"]
            assert row["InputHash"] == serial[label]["InputHash"]
            assert row["FinalRoot"] == serial[label]["Roots"][-1]
            check_clock(row)
            writes[key] += formal_summary.check_publications(label, row, serial[label])
            counts[key] += 1
            rows.append(dict(label=label, protocol=key, group=job["group"], workload=job["workload"],
                             segment=job["segment"], repeat=job["repeat"], batch=row["Config"]["Batch"],
                             ratio=row["Config"]["CrossPercent"], tps=row["DrainedTPS"], ms=row["P95MS"],
                             slots=row["Slots"], joint=row["JointSlots"]))
            if key == "ours" and job["workload"] == "history" and job["group"] in ("main", "late"):
                windows = row["TaskWindows"]
                tracks[label] = [dict(w, window=w["Window"], PriorPublishedNS=windows[i-1]["PublishedNS"] if i else None,
                                      BroadcastNS=m[1], LeaderQCNS=m[2], DurableNS=m[3])
                                 for i, (w, m) in enumerate(zip(windows, row["EndpointMarks"]))]

    def summarize(field, values, workload, sweep):
        for point in values:
            for proto in PROTOCOLS:
                samples = [r for r in rows if r["workload"] == workload and r["group"] in ("main", sweep)
                           and r["protocol"] == proto and r[field] == point]
                assert len(samples) == len(plan["offsets"])
                yield {field: point, "protocol": proto, **{k: median(s[k] for s in samples) for k in ("tps", "ms")}}

    with gzip.open(root / "placement/trial-1.json.gz") as stream:
        trial = json.load(stream)
    assert trial["Calibration"]["algorithm"] == plan["hash_algorithm"]
    construction = []
    for layout in trial["Config"]["layouts"]:
        for depth in trial["Config"]["chain_depths"]:
            item = dict(layout=layout, depth=depth)
            for policy in ("adaptive", "full", "storage"):
                samples = [r["TotalNS"] for r in trial["Samples"] if
                           (r["Layout"], r["Depth"], r["Policy"]) == (layout, depth, policy)]
                assert len(samples) == trial["Config"]["Samples"]
                item[policy] = median(samples) / 1e6
            construction.append(item)
    source = root.name
    write(out / "evidence.json", dict(mode="smoke", source=source, hash_algorithm=plan["hash_algorithm"],
          observations=counts, publication_roots_checked=writes, construction=construction,
          windows=list(summarize("batch", plan["windows"], "history", "window")),
          ratios=list(summarize("ratio", RATIOS, "uniform", "ratio"))))
    write(out / "pipeline.json", dict(mode="smoke", archive=source,
          early=trajectory(rows, tracks, "main", repeats=1, windows=2),
          late=trajectory(rows, tracks, "late", repeats=1, windows=2)))
    subprocess.run([sys.executable, "-B", HERE / "plots.py", "--results", out], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("archive", "trace", "out"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    build(args.archive.resolve(), args.trace.resolve(), output_dir(args.out))
