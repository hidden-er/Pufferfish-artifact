"""Rebuild the main results and the three-level capacity comparison for §6.5."""

import argparse
import csv
import gzip
import json
from collections import defaultdict
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from dag_clock import output_dir, CAUSAL, OUTPUT, RESULTS, read, rebuild, source, verify_archive, write
from full_report_edges import verify
from scale_run import digest
import pipeline


def capacity_results(root):
    """Recompute the six cells from raw clocks without writing to any archive."""
    run = root.name.removeprefix("formal-")
    equal = root.parent / f"equal-{run}"
    full = root.parent / f"full-report-{run}"
    links = read(full / "matrix.json")
    for key, folder in (("formal", root), ("equal", equal)):
        if digest(folder / "SHA256SUMS") != links[key]:
            raise ValueError(f"Unexpected {key} archive")
    for folder in (equal, full):
        verify_archive(folder)
        env = read(folder / "environment.json")
        branch = "equal" if folder == equal else "full_report_edges"
        for name, sha in env["additions"].items():
            if digest(CAUSAL / branch / name) != sha:
                raise ValueError(f"Branch code differs: {branch}/{name}")
        for name, sha in env["calibration"].items():
            if digest(root / "calibration/16x4" / name) != sha:
                raise ValueError(f"Calibration mismatch: {folder.name}/{name}")

    # The original verifier writes its outputs beside its inputs. Expose only
    # the three read-only inputs in a temporary directory and compare outputs.
    with TemporaryDirectory(prefix="pufferfish-capacity-") as temp:
        scratch = Path(temp)
        for name in ("cells", "matrix.json", "regression.json"):
            (scratch / name).symlink_to((full / name).resolve())
        verify.summarize(root, equal, scratch)
        for name in ("matrix.csv", "segments.csv", "pairs.csv", "gates.json", "zero_edges.json"):
            if (scratch / name).read_bytes() != (full / name).read_bytes():
                raise ValueError(f"Capacity summary differs from archive: {name}")

    def records(name):
        with (full / name).open(newline="") as f:
            return [
                {k: v if k == "source" else (json.loads(v) if v else None) for k, v in row.items()}
                for row in csv.DictReader(f)
            ]

    rows = records("matrix.csv")
    by_key = {(r["q"], r["tier"]): r for r in rows}
    for q in (10000, 2000):
        first, second, third = (by_key[q, i] for i in (1, 2, 3))
        for row in (second, third):
            row["relative_to_equal"] = row["tps"] / first["tps"]
        if q == 2000:
            third["gain_over_full_reports_pct"] = 100 * (third["tps"] / second["tps"] - 1)
            third["traffic_reduction_pct"] = (100 * (1 - third["edge_bytes"] / second["edge_bytes"]) if second["edge_bytes"] else None)
    paired = {}
    for job in links["jobs"]:
        q = job["config"]["TaskCapacity"]
        stats = paired.setdefault(str(q), dict(windows=0, matching_assignments=0,
                                                matching_versions=0, changed_node_counts=0))
        a = verify.cell(full, job["label"])["TaskWindows"]
        b = verify.cell(root, job["paired"])["TaskWindows"]
        assert len(a) == len(b) == 6
        for left, right in zip(a, b):
            x, y = left["Schedule"], right["Schedule"]
            stats["windows"] += 1
            stats["matching_assignments"] += all(x[k] == y[k] for k in ("Policy", "Tasks", "Lanes"))
            stats["matching_versions"] += x["CrossVersions"] == y["CrossVersions"]
            stats["changed_node_counts"] += x["DelegatedNodes"] != y["DelegatedNodes"]
    details = dict(
        paired_windows=paired,
        archives=dict(equal=equal.name, full_reports=full.name, projections=root.name),
        reuse=["I at q=2000 uses I at q=10000"],
        full_report_segments_q2000=records("segments.csv"),
        pairs_q2000=records("pairs.csv"),
        checks=read(full / "gates.json"),
    )
    return rows, details


def construction_paths(root):
    """Separate the two completion times behind Figure 8's critical path."""
    samples = defaultdict(list)
    for trial in range(1, 4):
        with gzip.open(root / "placement" / f"trial-{trial}.json.gz") as stream:
            report = json.load(stream)
        assert report["TimingVersion"] == 4 and report["Calibration"]["algorithm"] == "Keccak-256"
        for row in report["Samples"]:
            key = row["Layout"], row["Depth"], row["Policy"]
            for actor, ready in (("Order", "OrderReadyNS"), ("Store", "InstallReadyNS")):
                timing = row[actor]
                duration = max(0, timing["RawNS"] - timing["CommonFinalizeNS"])
                samples[key, actor, trial].append(row[ready] + duration)
    results = []
    for key in sorted({k for k, _, _ in samples}):
        row = dict(layout=key[0], depth=key[1], policy=key[2])
        for actor, column in (("Order", "verification_ms"), ("Store", "installation_ms")):
            series = [samples[key, actor, i] for i in range(1, 4)]
            assert all(len(trial) == 24 for trial in series)
            row[column] = median(median(trial) for trial in series) / 1e6
        results.append(row)
    return results


def build(root, out):
    tables = rebuild(root)
    job = read(root / "matrix.json")
    env = read(root / "environment.json")
    assert job["hash_algorithm"] == "Keccak-256"
    if root.resolve() == RESULTS.resolve():
        assert all(r["fits"] for r in tables["budget"])
    tables["construction_paths"] = construction_paths(root)
    tables["ablation"], tables["ablation_details"] = capacity_results(root)
    # The strict nonce policy can leave witnessed transactions waiting at ordering.
    waits = []
    for segment in range(len(job["offsets"])):
        samples = []
        for j in job["jobs"]:
            if (j["segment"], j["workload"], j["group"], j["protocol"]) == (
                segment,
                "history",
                "main",
                "Porygon",
            ):
                with gzip.open(root / "cells" / j["label"] / "cells.jsonl.gz") as f:
                    samples.append(json.load(f)["PorygonPool"]["OrderWaitP95MS"])
        assert len(samples) == job["repeats"]
        waits.append(median(samples))
    data = dict(
        porygon_order_wait_p95_ms=median(waits),
        source=source(root),
        segment_offsets=job["offsets"],
        **{k: job[k] for k in ("total", "window", "rate", "repeats", "weak_windows", "capacity")},
        hash_algorithm=job["hash_algorithm"],
        mode=job["mode"],
        p_cores=env["p_cores"],
        intervals=read(root / "summary/preflight.json")["intervals"],
        **tables,
    )
    clock = pipeline.build(root)
    out.mkdir(parents=True, exist_ok=True)
    write(out / "evidence.json", data)
    write(out / "pipeline.json", clock)
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, nargs="?", default=RESULTS)
    parser.add_argument("out", type=Path, nargs="?", default=OUTPUT)
    args = parser.parse_args()
    build(args.results, output_dir(args.out))
