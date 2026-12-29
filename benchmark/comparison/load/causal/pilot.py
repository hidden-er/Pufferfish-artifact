"""Measure paired scheduling controls and weak scaling with fresh host calibration."""

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from run import BENCH, HERE, calibrate
from scale_matrix import PROTOCOLS, SIZES, matrix as scale_matrix
from scale_run import CSV_SHA, bind_cores, digest, freeze_prices, run_job, write


TOPOLOGIES = ((16, 4), (4, 4), (8, 4), (32, 4))


def matrix(segment=0):
    base = scale_matrix()
    if segment not in range(len(base["weak_offsets"])):
        raise ValueError("segment outside non-overlapping weak trace")
    jobs = [j for j in base["jobs"] if j["segment"] == segment and
            j["group"] in {"main", "cap", "reference", "weak"}]
    if len({j["label"] for j in jobs}) != len(jobs) or {j["m"] for j in jobs} != set(SIZES):
        raise ValueError("duplicate cells or missing topology")
    plan = {k: base[k] for k in ("window", "capacity", "total", "rate", "repeats",
                                 "weak_windows", "hash_algorithm")}
    return dict(plan, version=3, mode="pilot", segment=segment,
                offsets=[base["offsets"][segment]], weak_offsets=[base["weak_offsets"][segment]],
                topologies=TOPOLOGIES, counts=dict(Counter(j["group"] for j in jobs)),
                measurements=sum(1 if j["protocol"] else len(PROTOCOLS) for j in jobs), jobs=jobs)


def sources():
    files = [*BENCH.glob("*.go"), *BENCH.glob("takeover/*.go"), BENCH / "go.mod", BENCH / "go.sum"]
    files.extend(HERE / name for name in ("pilot.py", "pilot_summary.py", "scale_matrix.py", "scale_run.py", "build.py",
                                           "run.py", "store_probe.go", "calibration-config.json",
                                           "upstream.json"))
    return {str(p.relative_to(BENCH)): digest(p) for p in sorted(files) if not p.name.endswith("_test.go")}


def execute(source, out, plan):
    cores = bind_cores()
    trace = source / "selectedTxs_300K.csv"
    if digest(trace) != CSV_SHA:
        raise ValueError("the v1 input trace differs from the pinned source")
    out.mkdir(parents=True, exist_ok=False)
    (out / "cells").mkdir()
    write(out / "matrix.json", plan)
    hashes = sources()
    write(out / "environment.json", dict(
        host=platform.node(), platform=platform.platform(), cpu_count=os.cpu_count(), p_cores=cores,
        go=subprocess.check_output(["go", "version"], text=True).strip(), python=sys.version,
        gomaxprocs=os.environ["GOMAXPROCS"], dataset_sha256=CSV_SHA, sources=hashes))
    done, total = 0, len(plan["jobs"])

    def status(phase, state="running"):
        write(out / "progress.json", dict(phase=phase, state=state, done=done, total=total))
        print(f"{done}/{total} {state} {phase}", flush=True)

    status("start")
    try:
        with tempfile.TemporaryDirectory(prefix="pilot-", dir=out) as d:
            work = Path(d)
            for m, c in plan["topologies"]:
                name = f"{m}x{c}"
                exe, cal = work / name, out / "calibration" / name
                status("build " + name)
                subprocess.run([sys.executable, HERE / "build.py", source, exe,
                                "--committees", str(m), "--members", str(c)], check=True)
                status("calibrate " + name)
                calibrate(exe, cal, m, c, source if (m, c) == (16, 4) else None)
                freeze_prices(exe, out, m, c)
                for job in plan["jobs"]:
                    if (job["m"], job["c"]) == (m, c):
                        status(job["label"])
                        run_job(job, exe, out, trace, cal, work)
                        done += 1
                exe.unlink()
        status("verify inputs")
        if done != total or hashes != sources() or digest(trace) != CSV_SHA:
            raise ValueError("missing jobs or changed source/input during the pilot")
        status("complete", "done")
    except BaseException:
        status(json.loads((out / "progress.json").read_text())["phase"], "failed")
        raise


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--segment", type=int, default=0, help="run only this segment")
    ap.add_argument("--plan", action="store_true", help="print the matrix without starting a run")
    args = ap.parse_args()
    plan = matrix(args.segment)
    if args.plan:
        print(json.dumps(plan, indent=2))
    else:
        os.environ.update(GOMAXPROCS="4", CUDA_VISIBLE_DEVICES="", PYTHONDONTWRITEBYTECODE="1")
        os.umask(0o077)
        execute(args.source.resolve(), args.output.resolve(), plan)
