"""Paired Porygon scheduling and opening-proof counterfactuals on historical transfers."""

import argparse
import gzip
import hashlib
import json
import subprocess
from pathlib import Path

from report import save_csv
from run import BENCH, HERE, write

MODES = ("v1", "lists", "witness", "proof", "joined", "full")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("--results", type=Path, default=HERE / "results")
    grid = parser.add_mutually_exclusive_group()
    grid.add_argument(
        "--windows",
        action="store_true",
        help="compare storage packing over all proposal capacities",
    )
    grid.add_argument(
        "--block-sizes",
        action="store_true",
        help="vary the witnessed storage block limit at fixed proposal capacity",
    )
    grid.add_argument(
        "--indices",
        action="store_true",
        help="compare OC inclusion policies and measure actual retries",
    )
    args = parser.parse_args()
    root = args.results.resolve()
    out = root / "v1-clock"
    name = "porygon-blocks" if args.block_sizes else "porygon-pipeline"
    modes = (250, 500, 1000, 2000) if args.block_sizes else MODES
    if args.windows:
        name = "porygon-window-packing"
    if args.indices:
        name = "porygon-indices"
        modes = ("indices", "indices-eager")
    folder = out / name
    folder.mkdir(exist_ok=True)
    cases = []
    for offset in (0, 80000, 160000):
        historical = [
            c
            for c in json.loads((out / f"offset-{offset}.json").read_text())
            if c["Pattern"] == "history" and c["Total"] == 40000
        ]
        if args.indices:
            for c in historical:
                for repeat in range(3):
                    for mode in modes[repeat % 2 :] + modes[: repeat % 2]:
                        cases.append(dict(c, PorygonPipeline=mode))
            continue
        if args.windows:
            for c in historical:
                cases.extend(
                    [
                        dict(c, PorygonPipeline="v1"),
                        dict(c, PorygonPipeline="full"),
                        dict(c, PorygonPipeline="full", PorygonPackByESC=True),
                    ]
                )
            continue
        (template,) = [c for c in historical if c["Batch"] == 10000]
        for repeat in range(3):
            for mode in modes[repeat:] + modes[:repeat]:
                options = (
                    dict(PorygonPipeline="full", PorygonBlockLimit=mode)
                    if args.block_sizes
                    else dict(PorygonPipeline=mode)
                )
                cases.append(dict(template, **options))
    cfg = folder / "cases.json"
    dest = folder / "raw"
    dataset = args.source.resolve() / "selectedTxs_300K.csv"
    if dest.exists():
        assert json.loads(cfg.read_text()) == cases
    else:
        write(cfg, cases)
        subprocess.run(
            [
                args.exe.resolve(),
                "-shared-load",
                cfg,
                "-load-csv",
                dataset,
                "-load-service",
                root / "service.json",
                "-load-store",
                root / "chain-service.json",
                "-load-protocol",
                "Porygon",
                "-sim-output",
                dest,
            ],
            cwd=BENCH,
            check=True,
        )
    manifest = json.loads((dest / "manifest.json").read_text())
    assert (
        manifest["cells"] == len(cases)
        and manifest["dataset_sha256"]
        == hashlib.sha256(dataset.read_bytes()).hexdigest()
    )
    reference = {}
    rows = []
    with gzip.open(dest / "cells.jsonl.gz", "rt") as f:
        for ix, case in enumerate(cases):
            r = json.loads(next(f))
            assert r["Config"] == manifest["cases"][ix] and all(
                r["Config"][k] == v for k, v in case.items()
            )
            off = case["Offset"]
            signature = (r["InputHash"], r["FinalRoot"], r["Mixed"]["SourceRows"])
            assert reference.setdefault(off, signature) == signature
            pool = r["PorygonPool"]
            trace = pool["Ordered"]
            n = case["Total"]
            assert (
                sum(t["Tx"] for t in trace) == n == r["Committed"]
                and r["Attempted"] == n + sum(t.get("Rejected", 0) for t in trace)
                and r["SenderOrder"]["AdjacentInversions"] == 0
            )
            assert all(0 < t["LatestWitness"] <= t["QC"] for t in trace)
            slots = {}
            for t in trace:
                slots[t["Slot"]] = (
                    slots.get(t["Slot"], 0) + t["Tx"] + t.get("Rejected", 0)
                )
            assert max(slots.values()) <= case["Batch"]
            assert r["Attempted"] - n == r["RejectedPrior"] + r[
                "RejectedSame"
            ] + pool.get("IndexedNonceGaps", 0)
            if r["Attempted"] > n:
                assert r["Resources"]["WireByKind"]["Resubmit"][1] > 0
            wire = r["Resources"]["WireByKind"]
            cp = r["Mixed"]["Checkpoints"]
            assert all(
                (w["InputSlot"] < w["UpdateSlot"] < w["FinalSlot"])
                if w["Route"] == "cross"
                else (w["UpdateSlot"] == 0 and w["InputSlot"] < w["FinalSlot"])
                for w in cp
            )
            rows.append(
                dict(
                    offset=off,
                    batch=case["Batch"],
                    packing="by-esc" if case.get("PorygonPackByESC") else "default",
                    block_limit=case.get("PorygonBlockLimit", 2000)
                    if case["PorygonPipeline"]
                    in ("joined", "full", "indices", "indices-eager")
                    else "",
                    repeat=1 if args.windows else (ix // len(modes)) % 3 + 1,
                    mode=case["PorygonPipeline"],
                    tps=r["DrainedTPS"],
                    p95_s=r["P95MS"] / 1000,
                    proposals=r["Slots"],
                    input_rounds=len(slots),
                    input_lists=len(trace),
                    inputs_under_ten=sum(t["Tx"] < 10 for t in trace),
                    early_witnessed_tx=sum(t["WitnessBeforePriorQC"] for t in trace),
                    storage_wait_p95_s=pool["StorageWaitP95MS"] / 1000,
                    admission_wait_p95_s=pool["OrderWaitP95MS"] / 1000,
                    execution_opening_bytes=wire["Openings"][1],
                    owner_proof_bytes=wire["OwnerProof"][1],
                    execution_refetch_bytes=wire.get("ExecutedBody", [0, 0])[1],
                    total_bytes=r["Bytes"],
                    attempted=r["Attempted"],
                    repeated=r["Attempted"] - n,
                    prior_conflicts=r["RejectedPrior"],
                    same_round_conflicts=r["RejectedSame"],
                    indexed_nonce_gaps=pool.get("IndexedNonceGaps", 0),
                    retry_wire_bytes=wire.get("Resubmit", [0, 0])[1],
                    committed=n,
                    input_hash=r["InputHash"],
                    final_root=r["FinalRoot"],
                )
            )
        assert not f.readline()
    save_csv(out / (name + ".csv"), rows)


if __name__ == "__main__":
    main()
