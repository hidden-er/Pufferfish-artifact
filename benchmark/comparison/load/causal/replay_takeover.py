"""Replay the scheduler on the v1 publication clock.

Use build.py to build the executable against the pinned v1 source. The v1 CSV
is selectedTxs_300K.csv. A fresh output directory preserves earlier observations.
"""

import argparse
import gzip
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
OFFSETS = (0, 80000, 160000)
CSV_SHA = "12297773f5f3e04e4631315d56a86001c43ba3ca001c3c84efcc923f06ca63bf"


def cases():
    for repeat in range(3):
        for offset in OFFSETS:
            profiles = json.loads((RESULTS / "v1-clock" / f"offset-{offset}.json").read_text())
            history = profiles[24]
            assert history["Pattern"] == "history" and history["Offset"] == offset
            group = [history, dict(history, TaskCapacity=2000), *profiles[25:27]]
            # Counterbalance execution order within each input segment.
            yield from (reversed(group) if (repeat + OFFSETS.index(offset)) % 2 else group)


def controls():
    # Use the original case matrix for the published batch-size curve.
    for offset in OFFSETS:
        profiles = json.loads((RESULTS / "v1-clock" / f"offset-{offset}.json").read_text())
        for i in range(6, 24, 3):
            assert profiles[i]["Pattern"] == "history"
            yield profiles[i]
        for i in (25, 26):
            yield dict(profiles[i], TaskCapacity=2000)
        yield dict(profiles[26], LedgerHashOrder=True)
        if offset == 0:
            yield dict(profiles[24], PrepareAfterCommit=True)


def compact(raw, out):
    """Keep the original per-transaction publication clock and all task timings."""
    out.mkdir()
    manifest = json.loads((raw / "manifest.json").read_text())
    assert manifest["dataset_sha256"] == CSV_SHA
    (out / "manifest.json").write_bytes((raw / "manifest.json").read_bytes())
    with gzip.open(raw / "cells.jsonl.gz", "rt") as src, gzip.open(out / "cells.jsonl.gz", "wt") as dst:
        for case, line in zip(manifest["cases"], src, strict=True):
            r = json.loads(line)
            assert r["Config"] == case and r["Committed"] == case["Total"]
            assert r["Protocol"] == "ours" and r["SenderOrder"]["AdjacentInversions"] == 0
            # Drop only large diagnostic arrays. Timestamps are unscaled.
            for key in ("Mixed", "SenderOrder"):
                r[key] = {k: v for k, v in r[key].items() if not isinstance(v, (list, dict))}
            del r["FirstDispatchNS"]
            dst.write(json.dumps(r, separators=(",", ":")) + "\n")


def collect(exe, csv, work, out, label, scenarios):
    conf = work / f"{label}.json"
    conf.write_text(json.dumps(list(scenarios)))
    subprocess.run(
        [
            exe,
            "-shared-load",
            conf,
            "-load-service",
            RESULTS / "service.json",
            "-load-store",
            RESULTS / "chain-service.json",
            "-load-csv",
            csv,
            "-load-protocol",
            "ours",
            "-sim-output",
            work / label,
        ],
        env=dict(os.environ, GOMAXPROCS="4"),
        check=True,
    )
    compact(work / label, out / label)
    print(f"Archived {label} clocks", flush=True)


def run(exe, csv, out):
    assert hashlib.sha256(csv.read_bytes()).hexdigest() == CSV_SHA
    env = dict(os.environ, GOMAXPROCS="4")
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        work = Path(tmp)
        conf = work / "cases.json"
        for label, scenarios in (("current", cases()), ("controls", controls())):
            collect(exe, csv, work, out, label, scenarios)
        with gzip.open(RESULTS / "placement/run-71/n10240-mbps1000.json.gz") as f:
            cfg = json.load(f)["Config"]
        assert cfg["storage_link_bps"] == 25_000_000_000
        conf.write_text(json.dumps(cfg))
        for trial in range(1, 4):
            dest = work / str(trial)
            subprocess.run([exe, "-placement-only", conf, "-sim-output", dest], env=env, check=True)
            with gzip.open(out / f"placement-{trial}.json.gz", "wb") as archive:
                archive.write((dest / "placement.json").read_bytes())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "csv", "out"):
        p.add_argument(name, type=Path)
    args = p.parse_args()
    run(args.exe.resolve(), args.csv.resolve(), args.out.resolve())
