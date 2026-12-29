"""Calibrate four Folium lifecycle phases on one native segment per block limit."""

import argparse
import csv
import gzip
import json
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from statistics import mean, median

from report import HERE, q95, save_csv

PHASES = (
    "first_start",
    "execute_match",
    "match_commit",
    "wait_next",
    "publication_tail",
)


def observed(path):
    with (path / "leader-phases.csv").open() as f:
        blocks = [{k: int(v) for k, v in r.items()} for r in csv.DictReader(f)]
    with gzip.open(path / "transactions.csv.gz", "rt") as f:
        times = list(csv.DictReader(f))
    release = {}
    for tx in times:
        h = int(tx["source_height"])
        t = int(tx["completed_ns"])
        assert release.setdefault(h, t) == t
    origin = min(int(tx["dispatched_ns"]) for tx in times)
    assert len(blocks) == len(release) and sum(
        b["transactions"] for b in blocks
    ) == len(times)
    for b in blocks:
        assert b["execute_ns"] <= b["matched_ns"] <= b["commit_ns"] <= b["durable_ns"]
    return (
        [b["execute_ns"] - origin for b in blocks],
        [b["matched_ns"] - origin for b in blocks],
        [b["commit_ns"] - origin for b in blocks],
        [release[b["height"]] - origin for b in blocks],
    )


def phases(times):
    starts, matched, committed, published = times
    return (
        [starts[0]],
        [m - s for m, s in zip(matched, starts)],
        [c - m for c, m in zip(committed, matched)],
        [s - c for s, c in zip(starts[1:], committed)],
        [p - c for p, c in zip(published, committed)],
    )


def native_stream_curve(root, batches=(512, 2560, 10000)):
    # Estimate each duration from completed training blocks with the same payload
    # count. Aggregate repeated full blocks before interpolating partial blocks.
    samples = defaultdict(lambda: [[], [], [], []])
    for batch in batches:
        path = root / "native" / f"b{batch}-o0"
        v = phases(observed(path))
        with (path / "leader-phases.csv").open() as f:
            blocks = list(csv.DictReader(f))
        for j, b in enumerate(blocks):
            slots = samples[int(b["transactions"])]
            for i in range(4):
                if j < len(v[i + 1]):
                    slots[i].append(v[i + 1][j])
    return [
        sorted((n, median(v[i])) for n, v in samples.items() if v[i]) for i in range(4)
    ]


def interpolate(points, n):
    if n <= points[0][0]:
        return points[0][1]
    for (a, x), (b, y) in zip(points, points[1:]):
        if n <= b:
            return x + (y - x) * (n - a) / (b - a)
    return points[-1][1]


def replay_arrivals(path, batch, start, curve, propagation):
    # Inputs from a held-out deployment are limited to client submission times.
    # Block boundaries, stage timestamps, receipts and throughput remain unseen.
    with gzip.open(path / "transactions.csv.gz", "rt") as f:
        txs = sorted(
            (int(r["index"]), int(r["dispatched_ns"])) for r in csv.DictReader(f)
        )
    origin = min(x for _, x in txs)
    offered = [t - origin for _, t in txs]
    ready = []
    for t in offered:
        ready.append(max(ready[-1] if ready else 0, t + propagation))
    release = []
    blocks = 0
    while len(release) < len(ready):
        i = len(release)
        start = max(start, ready[i])
        stop = min(i + batch, bisect_right(ready, start))
        assert stop > i
        execute, vote, gap, tail = [interpolate(points, stop - i) for points in curve]
        commit = start + execute + vote
        release.extend([max(commit + tail, release[-1] if release else 0)] * (stop - i))
        start = commit + max(0, gap)
        blocks += 1
    return (
        blocks,
        len(txs) * 1e9 / release[-1],
        q95([(p - t) / 1e9 for t, p in zip(offered, release)]),
    )


def replay_native(root, batches, offsets):
    """Fit only the first segment. Holdout inputs are the dispatch times."""
    curve = native_stream_curve(root, batches)
    if any(not values for values in curve):
        raise ValueError("native calibration needs at least two training blocks")
    rows = []
    for batch in batches:
        start = observed(root / "native" / f"b{batch}-o0")[0][0]
        for offset in offsets:
            path = root / "native" / f"b{batch}-o{offset}"
            cfg = json.loads((path / "case.json").read_text())
            blocks, tps, latency = replay_arrivals(
                path, batch, start, curve, cfg["PropagationNS"]
            )
            native = json.loads((path / "summary.json").read_text())
            actual, actual95 = native["raw_tps"], native["p95_ms"] / 1000
            rows.append(
                dict(
                    batch=batch,
                    offset=offset,
                    role="fit" if offset == 0 else "held-out",
                    predicted_blocks=blocks,
                    actual_blocks=native["nonempty_blocks"],
                    tps=tps,
                    p95_s=latency,
                    native_tps=actual,
                    native_p95_s=actual95,
                    tps_error_pct=100 * (tps / actual - 1),
                    p95_error_pct=100 * (latency / actual95 - 1),
                )
            )
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=Path, default=HERE / "results")
    root = parser.parse_args().results
    out = root / "v1-clock"
    model = {}
    for offset in (0, 80000, 160000):
        with gzip.open(out / f"offset-{offset}/cells.jsonl.gz", "rt") as f:
            for row in map(json.loads, f):
                c = row["Config"]
                key = c["Batch"], offset
                if (
                    row["Protocol"] != "Folium"
                    or c["Pattern"] != "history"
                    or (c["Total"], c["Batch"])
                    not in {(8000, 512), (30720, 2560), (40000, 10000)}
                ):
                    continue
                assert key not in model
                bs = row["FoliumBlocks"]
                times = tuple(
                    [b[k] for b in bs]
                    for k in ("ProposalNS", "MatchedNS", "QCNS", "PublishedNS")
                )
                model[key] = (c, times, row["DrainedTPS"], row["P95MS"] / 1000)
    assert len(model) == 9
    calibrations, comparisons = [], []
    dynamic = replay_native(root, (512, 2560, 10000), (0, 80000, 160000))
    for batch in (512, 2560, 10000):
        path = root / "native" / f"b{batch}-o0"
        train = phases(observed(path))
        fit = phases(model[batch, 0][1])
        # Freeze the phase residuals from offset zero. Use arithmetic means to fit total
        # elapsed time across complete cycles. Each phase is visible independently.

        delta = [mean(native) - mean(sim) for native, sim in zip(train, fit)]
        for label, native, sim, shift in zip(PHASES, train, fit, delta):
            calibrations.append(
                dict(
                    batch=batch,
                    phase=label,
                    native_mean_ms=mean(native) / 1e6,
                    model_mean_ms=mean(sim) / 1e6,
                    shift_ms=shift / 1e6,
                )
            )
        for offset in (0, 80000, 160000):
            path = root / "native" / f"b{batch}-o{offset}"
            c, times, raw, raw_p95 = model[batch, offset]
            pieces = phases(times)
            # The release endpoint may precede the leader's commit for a fast remote
            # quorum. The next proposal must still wait for the leader's local commit.
            start = max(0, pieces[0][0] + delta[0])
            releases = []
            for j, (e, vote, tail) in enumerate(zip(*[pieces[k] for k in (1, 2, 4)])):
                matched = start + max(0, e + delta[1])
                commit = matched + max(0, vote + delta[2])
                releases.append(
                    max(
                        matched,
                        commit + tail + delta[4],
                        releases[-1] if releases else 0,
                    )
                )
                if j < len(pieces[3]):
                    start = commit + max(0, pieces[3][j] + delta[3])
            quantity = c["Total"]
            durations = [
                (releases[i // batch] - (i + 0.5) * 1e9 / c["Rate"]) / 1e9
                for i in range(quantity)
            ]
            assert min(durations) >= 0
            pred, pred95 = quantity * 1e9 / releases[-1], q95(durations)
            native = json.loads((path / "summary.json").read_text())
            actual, actual95 = native["raw_tps"], native["p95_ms"] / 1000
            comparisons.append(
                dict(
                    batch=batch,
                    offset=offset,
                    role="fit" if not offset else "held-out",
                    raw_tps=raw,
                    raw_p95_s=raw_p95,
                    phase_tps=pred,
                    phase_p95_s=pred95,
                    native_tps=actual,
                    native_p95_s=actual95,
                    tps_error_pct=100 * (pred / actual - 1),
                    p95_error_pct=100 * (pred95 / actual95 - 1),
                )
            )
    save_csv(out / "native-stream.csv", dynamic)
    save_csv(out / "native-phases.csv", calibrations)
    save_csv(out / "native-replay.csv", comparisons)


if __name__ == "__main__":
    main()
