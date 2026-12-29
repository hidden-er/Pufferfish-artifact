"""Recompute publication metrics, per-window causality and byte-budget comparisons."""

import argparse
import collections
import csv
import gzip
import json
import math
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
PROTOCOLS = ("ours", "Porygon", "Folium")
LIMITS = (64, 128, 256, 512, 1024, 2048)


def q95(xs):
    xs = sorted(xs)
    ix = 0.95 * (len(xs) - 1)
    return xs[int(ix)] + (ix % 1) * (xs[min(int(ix) + 1, len(xs) - 1)] - xs[int(ix)])


def save_csv(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--results", type=Path, default=HERE / "results/v1-clock")
    out = p.parse_args().results
    rows = []
    main_grid = collections.defaultdict(list)
    for offset in (0, 80000, 160000):
        cases = json.loads((out / f"offset-{offset}.json").read_text())
        with gzip.open(out / f"offset-{offset}/cells.jsonl.gz", "rt") as f:
            for i, case in enumerate(cases):
                data = [json.loads(next(f)) for _ in PROTOCOLS]
                assert [r["Protocol"] for r in data] == list(PROTOCOLS)
                assert (
                    len({r["InputHash"] for r in data})
                    == len({r["FinalRoot"] for r in data})
                    == 1
                )
                assert all(
                    r["Mixed"]["SourceRows"] == data[0]["Mixed"]["SourceRows"]
                    for r in data
                )
                for r in data:
                    c = r["Config"]
                    proto = r["Protocol"]
                    n = c["Total"]
                    end = r["PublishedNS"]
                    assert r["Committed"] == n == len(end)
                    assert (
                        all(t > 0 for t in end)
                        and not r["SenderOrder"]["AdjacentInversions"]
                    )
                    lat = [
                        (t - ((2 * j + 1) * 10**9 // (2 * c["Rate"]))) / 1e6
                        for j, t in enumerate(end)
                    ]
                    tps = n * 1e9 / max(end)
                    assert math.isclose(r["DrainedTPS"], tps) and math.isclose(
                        r["P95MS"], q95(lat)
                    )
                    fblocks = r.get("FoliumBlocks", [])
                    if fblocks:
                        assert all(
                            a["QCNS"] <= b["ProposalNS"]
                            for a, b in zip(fblocks, fblocks[1:])
                        )
                        assert all(sum(b["FollowerActions"]) >= 1 for b in fblocks)
                    tasks = r.get("TaskWindows", [])
                    if tasks:
                        assert sum(sum(w["Transactions"]) for w in tasks) == n
                        assert (
                            max(max(w["Transactions"]) for w in tasks)
                            <= c["TaskCapacity"]
                        )
                    wire = r["Resources"]["WireByKind"]
                    row = dict(
                        offset=offset,
                        case=i,
                        pattern=c["Pattern"],
                        batch=c["Batch"],
                        total=n,
                        hosts=c["WorkerHosts"],
                        followers=c["FoliumFollowers"],
                        rate=c["Rate"],
                        min_interval_ms=c.get("SlotPeriodNS", 0) / 1e6,
                        link_mbps=c["LinkBPS"] / 1e6,
                        storage_mbps=c["StorageBPS"] / 1e6,
                        protocol=proto,
                        tps=tps,
                        p95_s=q95(lat) / 1000,
                        input_hash=r["InputHash"],
                        final_root=r["FinalRoot"],
                        peak_proposal_bytes=r["PeakProposalBytes"],
                        total_wire_bytes=r["Bytes"],
                        proposal_wire_bytes=wire["PrePrepare"][1],
                        voter_evidence_bytes=wire.get("TaskEvidence", [0, 0])[1]
                        + wire.get("RootBoundaryProof", [0, 0])[1],
                        attempts=r["Attempted"],
                        indexed_nonce_gaps=r.get("PorygonPool", {}).get(
                            "IndexedNonceGaps", 0
                        ),
                        order_wait_p95_s=(
                            r["PorygonPool"]["OrderWaitP95MS"] / 1000
                            if r.get("PorygonPool")
                            and "OrderWaitP95MS" in r["PorygonPool"]
                            else ""
                        ),
                        early_witnessed_tx=(
                            sum(
                                t["WitnessBeforePriorQC"]
                                for t in r["PorygonPool"]["Ordered"]
                            )
                            if r.get("PorygonPool", {}).get("Ordered")
                            else ""
                        ),
                        storage_wait_p95_s=(
                            r["PorygonPool"]["StorageWaitP95MS"] / 1000
                            if r.get("PorygonPool")
                            else ""
                        ),
                        storage_nonce_wait=r.get("PorygonPool", {}).get(
                            "NonceWait", ""
                        ),
                        storage_outstanding_key_wait=r.get("PorygonPool", {}).get(
                            "OutstandingKeyWait", ""
                        ),
                        storage_different_esc_wait=r.get("PorygonPool", {}).get(
                            "DifferentESCWait", ""
                        ),
                        dependent_local=r["Mixed"].get("HeldLocal", 0)
                        if r["Protocol"] == "Porygon"
                        else "",
                        prior_conflicts=r["RejectedPrior"],
                        same_window_conflicts=r["RejectedSame"],
                        deferred_nonce=r["SenderOrder"]["DeferredAttempts"],
                        active_committees=median(
                            sum(x > 0 for x in w["Transactions"]) for w in tasks
                        )
                        if tasks
                        else "",
                        mean_boundary_bytes=sum(w["BoundaryProofBytes"] for w in tasks)
                        / len(tasks)
                        if tasks
                        else "",
                        proposals=r["Slots"],
                        joint_proposals=r["JointSlots"],
                        max_follower_share=median(
                            max(b["FollowerActions"]) / sum(b["FollowerActions"])
                            for b in fblocks
                        )
                        if fblocks
                        else "",
                        task_depth_mean=r.get("SumTaskDepth", 0) / len(tasks)
                        if tasks
                        else "",
                        delegated_subtrees=sum(w["DelegatedRoots"] for w in tasks)
                        if tasks
                        else "",
                        material_bytes=r["DelegatedMaterialBytes"] if tasks else "",
                    )
                    rows.append(row)
                    if n == 40000:
                        main_grid[offset, c["Pattern"], proto].append(row)
            assert not f.readline()
    save_csv(out / "paired.csv", rows)
    budget = []
    for pattern in ("history", "spread-prefix", "two-prefix"):
        for proto in PROTOCOLS:
            cal = main_grid[0, pattern, proto]
            for lim in LIMITS:
                limit_bytes = lim * 1024
                candidates = [r for r in cal if r["peak_proposal_bytes"] <= limit_bytes]
                if not candidates:
                    continue
                b = max(r["batch"] for r in candidates)
                for offset in (0, 80000, 160000):
                    rs = main_grid[offset, pattern, proto]
                    assert len({r["input_hash"] for r in rs}) == 1
                    r = next(r for r in rs if r["batch"] == b)
                    budget.append(
                        dict(
                            budget_kib=lim,
                            offset=offset,
                            pattern=pattern,
                            protocol=proto,
                            selected_batch=b,
                            observed_peak_bytes=r["peak_proposal_bytes"],
                            fits=r["peak_proposal_bytes"] <= limit_bytes,
                            tps=r["tps"],
                            p95_s=r["p95_s"],
                        )
                    )
    save_csv(out / "budget.csv", budget)


if __name__ == "__main__":
    main()
