"""Replay only the nine equal cases, against the matching formal inputs.

python3 -B replay.py BENCHMARK FORMAL_RESULTS BLOCKEMULATOR NEW_OUTPUT
All edits to the pinned benchmark occur in a disposable build directory.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAUSAL = Path("comparison/load/causal")


def read(path):
    return json.loads(path.read_text())


def replay(bench, formal, source, out):
    sys.path.insert(0, str(bench / CAUSAL))
    from scale_matrix import HASH_ALGORITHM
    from scale_run import digest, paired_environment, run_job, verify_archive, write

    formal_digest = verify_archive(formal)
    env = read(formal / "environment.json")
    trace = source / "selectedTxs_300K.csv"
    actual = paired_environment(trace, env)
    cal = Path("calibration/16x4")
    prices = [cal / f for f in ("pricing.json", "service.json", "chain-service.json")]
    if read(formal / prices[0])["HashAlgorithm"] != HASH_ALGORITHM:
        raise ValueError("unexpected protocol hash in calibration")
    jobs = []
    for job in read(formal / "matrix.json")["jobs"]:
        cfg = job["config"]
        if job["group"] != "reference" or cfg["TaskCapacity"] != 10000:
            continue
        if (job["protocol"], job["m"], job["c"], cfg["Grouping"], cfg["Pattern"],
            cfg["Batch"], cfg["Total"]) != ("ours", 16, 4, "components", "history", 10000, 60000):
            raise ValueError(job["label"])
        jobs.append(dict(job, label=job["label"].replace("reference-", "equal-"),
                         group="equal", config=dict(cfg, Grouping="equal")))
    if sorted((j["segment"], j["repeat"]) for j in jobs) != [(s, r) for s in range(3) for r in range(3)]:
        raise ValueError("expected 3 segments × 3 repeats")

    out.mkdir(parents=True, exist_ok=False)
    (out / "cells").mkdir()
    (out / cal).mkdir(parents=True)
    for rel in prices:
        shutil.copyfile(formal / rel, out / rel)
    write(out / "matrix.json", dict(base=formal.name, formal=formal_digest, jobs=jobs))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        build = work / "benchmark"
        for rel, sha in env["sources"].items():
            if digest(bench / rel) != sha:
                raise ValueError(f"source mismatch: {rel}")
            (build / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bench / rel, build / rel)
        subprocess.run(["patch", "-s", "-p1", "--fuzz=0", "--batch", "-i", HERE / "branch.patch"],
                       cwd=build, check=True)
        shutil.copyfile(HERE / "equal.go", build / "equal.go")
        exe = work / "16x4"
        subprocess.run([sys.executable, build / CAUSAL / "build.py", source, exe,
                        "--committees", "16", "--members", "4"], check=True)
        write(out / "environment.json", dict(
            actual, base_environment=digest(formal / "environment.json"), binary=digest(exe),
            sources={p.name: digest(p) for p in build.glob("*.go")},
            additions={name: digest(HERE / name) for name in ("equal.go", "branch.patch", "replay.py", "summarize.py")},
            calibration={p.name: digest(out / p) for p in prices}))
        for i, job in enumerate(jobs):
            write(out / "progress.json", dict(phase=job["label"], done=i, total=len(jobs)))
            run_job(job, exe, out, trace, out / cal, work)
        write(out / "progress.json", dict(phase="complete", done=len(jobs), total=len(jobs)))


if __name__ == "__main__":
    os.environ.update(GOMAXPROCS="4", CUDA_VISIBLE_DEVICES="", PYTHONDONTWRITEBYTECODE="1")
    os.umask(0o077)
    replay(*(Path(p).resolve() for p in sys.argv[1:]))
