"""Measure shared protocol services and prepare identical input configurations."""

import argparse
import collections
import gzip
import json
import subprocess
from pathlib import Path
from statistics import median, quantiles

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def services(trace, topology):
    # Replica IDs come from the same executable that emits the CPU trace.
    storage = range(topology["storage_pid"], topology["order_pid"])
    hot_owner = topology["publisher_pid"] + 1
    samples = collections.defaultdict(list)
    with gzip.open(trace, "rt") as f:
        for row in map(json.loads, f):
            for phase in row["Phases"]:
                for op in phase["CPU"] or []:
                    name, node = op["Stage"], op["Node"]
                    if name == "owner_execute_update" and node >= hot_owner:
                        name += "_hot"
                    if name == "verify_native_checkpoint":
                        name = "replica_verify_checkpoint"
                    if name == "replica_verify_checkpoint" and node in storage:
                        name += "_store"
                    if name == "verify_slot_contents":
                        name += "_" + phase["Name"]
                    value = op["FinishNS"] - op["StartNS"]
                    if value != op["RawNS"] or value < 0:
                        raise ValueError(f"service time differs from the measured duration for {name}")
                    samples[row["Protocol"], name].append(value)
    out = {}
    for (protocol, stage), observations in sorted(samples.items()):
        q = quantiles(observations, n=4)
        out.setdefault(protocol, {})[stage] = dict(
            p25=q[0], p50=median(observations), p75=q[2]
        )
    return out


def cases(committees=16, members=4):
    base = dict(
        Causal=True,
        SharedRanges=True,
        AccountPairs=8192,
        SameSlotRelease=True,
        NonceRoutePrefix=True,
        WorkerHosts=committees,
        FoliumFollowers=committees,
        FoliumAtProposal=True,
        FoliumCommitArchive=True,
        ReplicaConfirmations=True,
        SenderNonce=True,
        OCState=True,
        Retry="retry",
        Cost="p50",
        CPUFactor=1,
        LinkBPS=10**9,
        StorageBPS=25 * 10**9,
        PropagationNS=20_000_000,
        Inflight=8,
        Rate=16_000,
        SlotPeriodNS=100_000_000,
        Record=True,
        ResourceDetail=True,
        HistorySpan=48000,
    )
    for offset in (0, 80000, 160000):
        for b, total in [(512, 8000), (2560, 30720)]:
            for pattern in ("history", "spread-prefix", "two-prefix"):
                yield dict(
                    base,
                    Offset=offset,
                    Batch=b,
                    Total=total,
                    Pattern=pattern,
                    CrossPercent=90 if pattern == "history" else 100,
                    TaskCapacity=2 * ((b + committees - 1) // committees),
                )
        # A common input and candidate capacities give every adapter the same
        # opportunity to use the proposal-byte budget. Selection uses bytes only.
        for b in (256, 512, 1024, 2048, 4096, 8192, 10000):
            for pattern in ("history", "spread-prefix", "two-prefix"):
                yield dict(
                    base,
                    Offset=offset,
                    Batch=b,
                    Total=40000,
                    HistorySpan=75000,
                    Pattern=pattern,
                    CrossPercent=90 if pattern == "history" else 100,
                    TaskCapacity=2 * ((b + committees - 1) // committees),
                    Rate=50000,
                )
        for hosts, followers, period, link in [
            (members, 3, 100, 1000),
            (members, 4, 100, 1000),
            (committees, committees, 0, 1000),
            (committees, committees, 100, 100),
            (committees, committees, 100, 25),
        ]:
            for pattern in ("history", "two-prefix"):
                yield dict(
                    base,
                    Offset=offset,
                    Batch=1024,
                    Total=12000,
                    Pattern=pattern,
                    CrossPercent=90 if pattern == "history" else 100,
                    TaskCapacity=2 * ((1024 + committees - 1) // committees),
                    WorkerHosts=hosts,
                    FoliumFollowers=followers,
                    SlotPeriodNS=period * 10**6,
                    LinkBPS=link * 10**6,
                )


def calibrate(cmd, out, committees, members, source=None):
    topology = json.loads(subprocess.check_output([cmd, "-topology"], cwd=BENCH))
    if (topology["committees"], topology["members"]) != (committees, members):
        raise ValueError("requested topology does not match calibration binary")
    out.mkdir(parents=True, exist_ok=True)
    cal = out / "calibration"
    paths = [cal, out / "service.json", out / "topology.json"]
    if source:
        paths += [out / "chain-service.json", out / "archive-service.json"]
    if any(path.exists() for path in paths):
        raise FileExistsError(f"use a fresh calibration directory: {out}")
    write(out / "topology.json", topology)
    subprocess.run(
        [
            cmd,
            "-compare-protocols",
            HERE / "calibration-config.json",
            "-chained-windows",
            "-sim-output",
            cal,
        ],
        cwd=BENCH,
        check=True,
    )
    model = services(cal / "windows.jsonl.gz", topology)
    if source:
        subprocess.run(
            ["go", "run", HERE / "store_probe.go", out / "chain-service.json"],
            cwd=source,
            check=True,
        )
        subprocess.run(
            [cmd, "-probe-archive", out / "archive-service.json"], cwd=BENCH, check=True
        )
    write(out / "service.json", model)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("exe", type=Path)
    p.add_argument("--output", type=Path, default=HERE / "results")
    p.add_argument("--committees", type=int, default=16)
    p.add_argument("--members", type=int, default=4)
    p.add_argument("--source", type=Path, help="also probe v1 chain and archive storage")
    p.add_argument("--services-only", action="store_true", help="omit the legacy case grid")
    a = p.parse_args()
    out = a.output.resolve()
    calibrate(a.exe.resolve(), out, a.committees, a.members, a.source)
    if a.services_only:
        return
    configs = list(cases(a.committees, a.members))
    write(out / "cases.json", configs)
    for offset in sorted({c["Offset"] for c in configs}):
        group = [c for c in configs if c["Offset"] == offset]
        path = out / f"offset-{offset}.json"
        write(path, group)


if __name__ == "__main__":
    main()
