"""Run only the joint planner with full-report edges in a private scratch build.

python3 -B replay.py BENCHMARK FORMAL_RESULTS EQUAL_RESULTS BLOCKEMULATOR NEW_OUTPUT
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAUSAL = Path("comparison/load/causal")


def regression(build, work, source, extra=False):
    # No historical workload in either invocation. Exercise the same unit
    # tests on the frozen code and the patched copy plus the new edge tests.
    mod = work / "test.mod"
    shutil.copyfile(build / "go.mod", mod)
    shutil.copyfile(build / "go.sum", mod.with_suffix(".sum"))
    subprocess.run(["go", "mod", "edit", f"-modfile={mod}", "-require=blockEmulator@v0.0.0",
                    f"-replace=blockEmulator={source}"], cwd=build, check=True)
    if extra:
        shutil.copyfile(HERE / "full_report_test.go.in", build / "full_report_test.go")
    tests = "Test(DirectedSchedules|OrderedPlan|VersionLink|TaskPrefixes|FixedVersionRecord|ProjectionCost|MaterialCost|WholeComponent|BranchCut|PlanScratch|IncrementalPrefix|StreamedCertification|CertifiedStorage|FullReportEdge)"
    test = subprocess.run(["go", "test", "-v", "-count=1", "-mod=mod", f"-modfile={mod}",
                                      f"-overlay={work / 'keccak.json'}", "-tags=upstreamv1", "-run", "^" + tests, "."], cwd=build, text=True, stdout=subprocess.PIPE)
    if test.returncode:
        print(test.stdout, flush=True)
        test.check_returncode()
    return [x.split()[2] for x in test.stdout.splitlines() if x.startswith("--- PASS: ")]


def run(bench, formal, equal, source, out):
    sys.path.insert(0, str(bench / CAUSAL))
    from keccak_overlay import keccak_overlay
    from scale_matrix import HASH_ALGORITHM
    from scale_run import digest, paired_environment, run_job, verify_archive, write
    from pilot_summary import read, require
    from verify import verify_pair, summarize

    out.mkdir(parents=True, exist_ok=False)
    progress = out / "progress.json"
    def status(phase, done):
        write(progress, dict(phase=phase, done=done, total=18))

    status("frozen inputs", 0)
    formal_digest, equal_digest = verify_archive(formal), verify_archive(equal)
    require(read(equal / "matrix.json")["formal"] == formal_digest, "different formal inputs")
    env = read(formal / "environment.json")
    trace = source / "selectedTxs_300K.csv"
    actual = paired_environment(trace, env)
    cal = Path("calibration/16x4")
    (out / cal).mkdir(parents=True)
    (out / "cells").mkdir()
    prices = [cal / f for f in ("pricing.json", "service.json", "chain-service.json")]
    require(read(formal / prices[0])["HashAlgorithm"] == HASH_ALGORITHM, "pricing")
    for rel in prices:
        require(digest(formal / rel) == digest(equal / rel), f"calibration mismatch: {rel}")
        shutil.copyfile(formal / rel, out / rel)
    base_jobs = {j["label"]: j for j in read(formal / "matrix.json")["jobs"]}
    jobs = []
    for q in (10000, 2000):
        for seg in range(3):
            for rep in range(3):
                key = f"history-s{seg}-r{rep}-q{q}"
                job = base_jobs[key]
                cfg = job["config"]
                require(job["protocol"] == "ours" and job["m"] == 16 and job["c"] == 4
                        and not cfg.get("Grouping") and not cfg.get("FullReportEdges")
                        and cfg["TaskCapacity"] == q and cfg["Batch"] == 10000
                        and cfg["Total"] == 60000 and cfg["Offset"] == seg*90000, key)
                jobs.append(dict(job, label=key.replace("history-", "full-"), paired=key,
                                 group="full_report_edges", config=dict(cfg, Grouping="", FullReportEdges=True)))
    write(out / "matrix.json", dict(formal=formal_digest, equal=equal_digest, jobs=jobs))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        build = work / "benchmark"
        for rel, sha in env["sources"].items():
            require(digest(bench / rel) == sha, f"source mismatch: {rel}")
            (build / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(bench / rel, build / rel)
        status("regression", 0)
        keccak_overlay(source, work)
        before = regression(build, work, source)
        subprocess.run(["patch", "-s", "-p1", "--fuzz=0", "--batch", "-i", HERE / "branch.patch"],
                       cwd=build, check=True)
        after = regression(build, work, source, extra=True)
        require(len(before) == 13 and sorted(before) == sorted(x for x in after if not x.startswith("TestFullReportEdge"))
                and len(after) == len(before)+2, "regression test coverage")
        write(out / "regression.json", dict(original=before, patched=after))
        exe = work / "16x4"
        subprocess.run([sys.executable, build / CAUSAL / "build.py", source, exe,
                        "--committees", "16", "--members", "4"], check=True)
        write(out / "environment.json", dict(actual, binary=digest(exe),
              calibration={p.name: digest(out / p) for p in prices},
              sources={p.name: digest(p) for p in build.glob("*.go")},
              additions={p: digest(HERE / p) for p in ("branch.patch","replay.py","verify.py","full_report_test.go.in")}))
        serial = read(formal / "summary/serial.json")
        for i, job in enumerate(jobs):
            status(job["label"], i)
            run_job(job, exe, out, trace, out / cal, work)
            verify_pair(formal, out, serial, job)
    status("aggregate", 18)
    summarize(formal, equal, out)
    status("complete", 18)


if __name__ == "__main__":
    os.environ.update(GOMAXPROCS="4", CUDA_VISIBLE_DEVICES="", PYTHONDONTWRITEBYTECODE="1")
    os.umask(0o077)
    run(*(Path(p).resolve() for p in sys.argv[1:]))
