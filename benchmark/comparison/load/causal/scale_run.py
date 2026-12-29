"""Run one self-contained experiment on a single CPU host, with fresh clocks."""
import argparse
import gzip
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

from run import BENCH, HERE, calibrate
from scale_matrix import HASH_ALGORITHM, matrix, PROTOCOLS, TOPOLOGIES

CSV_SHA = "12297773f5f3e04e4631315d56a86001c43ba3ca001c3c84efcc923f06ca63bf"


def write(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")
    temp.replace(path)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bind_cores():
    """Pin the entire process tree to one logical CPU per physical P-core."""
    core_list = Path("/sys/devices/cpu_core/cpus")
    if not core_list.exists():
        return None  # non-hybrid development hosts
    allowed = os.sched_getaffinity(0)
    physical = {}
    for span in core_list.read_text().strip().split(","):
        ends = list(map(int, span.split("-")))
        for cpu in range(ends[0], ends[-1]+1):
            if cpu not in allowed:
                continue
            path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
            key = tuple(int((path/f).read_text()) for f in ("physical_package_id", "core_id"))
            physical.setdefault(key, cpu)
    cpus = sorted(physical.values())
    if len(cpus) < int(os.environ["GOMAXPROCS"]):
        raise ValueError("insufficient physical P-cores in allowed CPU set")
    subprocess.run(["taskset", "-pc", ",".join(map(str,cpus)), str(os.getpid())],
                   check=True, stdout=subprocess.DEVNULL)
    if sorted(os.sched_getaffinity(0)) != cpus:
        raise ValueError("P-core binding failed")
    return cpus


def environment(trace):
    cpuinfo = Path("/proc/cpuinfo")
    model = platform.processor()
    if cpuinfo.is_file():
        model = next((line.split(":", 1)[1].strip() for line in cpuinfo.read_text().splitlines()
                      if line.startswith("model name")), model)
    return dict(host=platform.node(), platform=platform.platform(), cpu=model, cpu_count=os.cpu_count(),
                p_cores=bind_cores(), go=subprocess.check_output(["go", "version"], text=True).strip(),
                python=sys.version, gomaxprocs=os.environ["GOMAXPROCS"], dataset_sha256=digest(trace))


def paired_environment(trace, formal):
    """Pair by physical calibration, compiler, worker budget and input, independent of hostnames."""
    actual = environment(trace)
    for key in ("cpu", "go", "gomaxprocs", "dataset_sha256"):
        if actual[key] != formal[key]:
            raise ValueError(f"calibration mismatch for {key}: {actual[key]}")
    if actual["dataset_sha256"] != CSV_SHA or len(actual["p_cores"] or []) != len(formal["p_cores"] or []):
        raise ValueError("unexpected trace or physical core count")
    return actual


def verify_archive(root):
    """Verify the complete archive before any paired run consumes its inputs."""
    manifest = root / "SHA256SUMS"
    expected = {}
    for line in manifest.read_text().splitlines():
        sha, name = line.split("  ", 1)
        path = root / name
        if path in expected or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"invalid archive entry: {name}")
        expected[path] = sha
    actual = {path for path in root.rglob("*") if path.is_file() and path != manifest}
    if not expected or actual != set(expected):
        raise ValueError(f"incomplete archive manifest: {root}")
    for path, sha in expected.items():
        if digest(path) != sha:
            raise ValueError(f"archive mismatch: {path}")
    return digest(manifest)


def freeze_prices(exe, out, m, c):
    """Topology-specific service tables use one host's common physical prices."""
    if (m,c) == (16,4):
        prices = json.loads(subprocess.check_output([exe, "-calibrate-pricing"], cwd=BENCH))
        if (prices["Committees"], prices["Members"]) != (m,c):
            raise ValueError("calibration binary topology mismatch")
    else:
        prices = json.loads((out/"calibration/16x4/pricing.json").read_text())
        prices.update(Committees=m, Members=c)
    if prices["HashAlgorithm"] != HASH_ALGORITHM:
        raise ValueError("unexpected protocol hash in calibration")
    write(out/"calibration"/f"{m}x{c}"/"pricing.json", prices)


def run_job(job, exe, out, trace, cal, tmp):
    key = job["label"]
    cfg = job["config"]
    conf = tmp / "case.json"
    write(conf, [cfg])
    dst = out / "cells" / key
    cmd = [exe, "-shared-load", conf, "-load-csv", trace, "-load-service", cal / "service.json",
           "-load-pricing", cal / "pricing.json", "-load-store", out / "calibration/16x4/chain-service.json",
           "-sim-output", dst]
    if job["protocol"]:
        cmd.extend(["-load-protocol", job["protocol"]])
    subprocess.run(cmd, cwd=BENCH, check=True)
    manifest = json.loads((dst / "manifest.json").read_text())
    allowed = (job["protocol"],) if job["protocol"] else PROTOCOLS
    if manifest["dataset_sha256"] != CSV_SHA or manifest["cells"] != len(allowed):
        raise ValueError(f"unexpected input or cell count: {key}")
    roots, systems = set(), []
    with gzip.open(dst / "cells.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            if r["Committed"] != cfg["Total"] or r["SenderOrder"]["AdjacentInversions"]:
                raise ValueError(f"publication/nonce check: {key}")
            if r["Config"] != manifest["cases"][0] or any(r["Config"].get(k) != v for k, v in cfg.items()):
                raise ValueError(f"unmatched config: {key}")
            systems.append(r["Protocol"])
            roots.add((r["InputHash"], r["FinalRoot"]))
    if tuple(systems) != allowed or len(roots) != 1:
        raise ValueError(f"input/root/protocol mismatch: {key}")


def sample_placement(plan, exe, out, tmp):
    path = out / "placement"
    path.mkdir()
    conf = path / "config.json"
    write(conf, plan["placement"])
    for trial in range(1, plan["repeats"]+1):
        dest = tmp / f"trial-{trial}"
        subprocess.run([exe, "-placement-only", conf, "-sim-output", dest], cwd=BENCH, check=True)
        with gzip.open(path / f"trial-{trial}.json.gz", "wb") as dst:
            dst.write((dest / "placement.json").read_bytes())


def execute(source, out, plan):
    trace = source / "selectedTxs_300K.csv"
    env = environment(trace)
    if env["dataset_sha256"] != CSV_SHA:
        raise ValueError("the v1 input trace differs from the pinned source")
    out.mkdir(parents=True, exist_ok=False)
    (out / "cells").mkdir()
    write(out / "matrix.json", plan)
    files = [*BENCH.glob("*.go"), *BENCH.glob("go.*"), *BENCH.glob("takeover/*.go"),
             *HERE.glob("*.py"), HERE / "store_probe.go", HERE / "formal_serial.go",
             HERE / "calibration-config.json",
             HERE / "upstream.json", HERE.parent / "folium-audit/physical.py",
             HERE.parent / "folium-audit/recover_block.go", HERE.parent / "folium-sharding/experiment.py",
             HERE.parent / "folium-sharding/overlay.py",
             BENCH / "comparison/blockemulator/live/run.py",
             BENCH / "comparison/blockemulator/measure_ingress.py",
             BENCH / "comparison/blockemulator/checkpoint.py"]
    env["sources"] = {str(f.relative_to(BENCH)): digest(f) for f in sorted(files)}
    write(out / "environment.json", env)
    done = 0
    def status(phase, state="running"):
        write(out / "progress.json", dict(state=state, phase=phase, done=done, total=len(plan["jobs"])))
        print(phase, done, "/", len(plan["jobs"]), flush=True)

    try:
        with tempfile.TemporaryDirectory(prefix="scales-", dir=out) as d:
            work = Path(d)
            for m, c in TOPOLOGIES:
                name = f"{m}x{c}"
                status("calibrate " + name)
                exe, cal = work / name, out / "calibration" / name
                subprocess.run([sys.executable, HERE / "build.py", source, exe,
                                "--committees", str(m), "--members", str(c)], check=True)
                calibrate(exe, cal, m, c, source if (m, c) == (16, 4) else None)
                freeze_prices(exe, out, m, c)
                if (m, c) == (16, 4):
                    status("placement")
                    sample_placement(plan, exe, out, work)
                for job in plan["jobs"]:
                    if (job["m"], job["c"]) != (m, c):
                        continue
                    status(job["label"])
                    run_job(job, exe, out, trace, cal, work)
                    done += 1
                exe.unlink()
        status("native")
        cmd = [sys.executable, HERE / "compare_native.py", source, "--results", out,
               "--clock", out / "cells"]
        if plan["mode"] == "smoke":
            cmd.append("--smoke")
        subprocess.run(cmd, check=True, cwd=BENCH)
        status("complete", "done")
    except BaseException:
        progress = json.loads((out / "progress.json").read_text())
        status(progress["phase"], "failed")
        raise


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--smoke", action="store_true", help="exercise all dimensions with short traces")
    ap.add_argument("--plan", action="store_true", help="only write the intended matrix to stdout")
    a = ap.parse_args()
    plan = matrix(a.smoke)
    if a.plan:
        print(json.dumps(plan, indent=2))
    else:
        os.environ.update(GOMAXPROCS="4", CUDA_VISIBLE_DEVICES="", PYTHONDONTWRITEBYTECODE="1")
        os.umask(0o077)
        execute(a.source.resolve(), a.output.resolve(), plan)

