"""Replay sender ordering and storage batching independently on the three historical slices."""

import argparse
import csv
import gzip
import hashlib
import json
import subprocess
from collections import defaultdict
from pathlib import Path

from report import save_csv
from run import BENCH, HERE, write


def audit(r, senders, reference):
    mixed = r["Mixed"]
    ids = mixed["SourceRows"]
    published = r["PublishedNS"]
    c = r["Config"]
    if reference != (ids, r["InputHash"], r["FinalRoot"]):
        raise ValueError(
            "input rows, input commitment or terminal root differ across modes"
        )
    timeline = defaultdict(list)
    for i, source in enumerate(ids):
        timeline[senders[source]].append(i)
    assert len(ids) == len(set(ids)) == len(published) == r["Committed"] == c["Total"]
    assert all(t > 0 for t in published)
    assert all(
        all(published[b] >= published[a] for a, b in zip(seq, seq[1:]))
        for seq in timeline.values()
    )
    assert all(
        (cp["InputQC"] <= cp["Execution"] <= cp["UpdateQC"] <= cp["OwnersReady"])
        if cp["Route"] == "cross"
        else cp["UpdateQC"] == cp["OwnersReady"] == 0
        for cp in mixed["Checkpoints"]
    )
    top = max(timeline.values(), key=len)
    cross = mixed["CrossByTx"]
    split = c.get("PorygonSplitQueues", False)
    pool = r.get("PorygonPool", {})
    # In this four-member ESC configuration each member signs each witnessed block.
    votes = r["Resources"]["WireByKind"]["Witness"][0]
    assert votes % 4 == 0
    if not c.get("PorygonLegacyWire"):
        assert mixed["UpdateListEvidenceBytes"] > 0 and mixed["RootEvidenceBytes"] > 0
    assert mixed["LocalRootTx"] + mixed.get("HeldLocal", 0) == mixed["Local"]
    assert mixed["OwnerRoutedTx"] == mixed["Cross"]
    return dict(
        offset=c["Offset"],
        wire="legacy" if c.get("PorygonLegacyWire") else "separate-U-T",
        packing="round" if c.get("PorygonRoundPacking") else "on-ready",
        peak_proposal_bytes=r["PeakProposalBytes"],
        u_evidence_bytes=mixed.get("UpdateListEvidenceBytes"),
        t_evidence_bytes=mixed.get("RootEvidenceBytes"),
        grouping="eager" if c.get("PorygonEagerBatches") else "storage-pool",
        local_release="local-first" if split else "dependency-order",
        committed=r["Committed"],
        tps=r["DrainedTPS"],
        p95_s=r["P95MS"] / 1000,
        last_published_s=max(published) / 1e9,
        attempts=r["Attempted"],
        slots=r["Slots"],
        prior_rejected=r["RejectedPrior"],
        different_esc_rejected=r["RejectedSame"],
        nonce_deferred=r["SenderOrder"]["DeferredAttempts"],
        storage_input_batches=pool.get("WitnessedBlocks"),
        witnessed_esc_blocks=votes // 4,
        storage_p95_s=pool.get("StorageWaitP95MS", 0) / 1000 if pool else None,
        waited_nonce=pool.get("NonceWait"),
        waited_prior_key=pool.get("OutstandingKeyWait"),
        waited_different_esc=pool.get("DifferentESCWait"),
        waited_route=pool.get("RouteWait"),
        local_early=mixed["LocalRootTx"],
        local_dependent=mixed.get("HeldLocal", 0),
        cross_owner=mixed["OwnerRoutedTx"],
        top_sender_txs=len(top),
        top_sender_cross_then_local=sum(
            cross[a] and not cross[b] for a, b in zip(top, top[1:])
        ),
        top_sender_publications=len({published[i] for i in top}),
        input_hash=r["InputHash"],
        final_root=r["FinalRoot"],
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument(
        "source", type=Path, help="directory containing selectedTxs_300K.csv"
    )
    ap.add_argument("--results", type=Path, default=HERE / "results")
    a = ap.parse_args()
    root = a.results.resolve()
    out = root / "v1-clock"
    folder = out / "porygon-history"
    folder.mkdir(exist_ok=True)
    cases = []
    for offset in (0, 80000, 160000):
        choices = json.loads((out / f"offset-{offset}.json").read_text())
        (base,) = [
            c
            for c in choices
            if c["Pattern"] == "history" and c["Total"] == 40000 and c["Batch"] == 10000
        ]
        cases.extend(
            dict(base, **opts)
            for opts in (
                dict(
                    PorygonEagerBatches=True,
                    PorygonSplitQueues=True,
                    PorygonLegacyWire=True,
                ),
                dict(PorygonEagerBatches=True, PorygonSplitQueues=True),
                dict(PorygonSplitQueues=True),
                dict(PorygonEagerBatches=True),
                {},
                dict(PorygonRoundPacking=True),
            )
        )
    cfg = folder / "cases.json"
    dest = folder / "raw"
    dataset = a.source.resolve() / "selectedTxs_300K.csv"
    if not dest.exists():
        write(cfg, [dict(c, PorygonPipeline="v1") for c in cases])
        subprocess.run(
            [
                a.exe.resolve(),
                "-shared-load",
                cfg,
                "-load-csv",
                dataset,
                "-load-store",
                root / "chain-service.json",
                "-load-service",
                root / "service.json",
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
        manifest["dataset_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest()
    )
    manifest_cases = manifest["cases"]
    with dataset.open() as source:
        senders = [row[3].lower() for row in csv.reader(source)]
    rows = []
    previous_offset = None
    with gzip.open(dest / "cells.jsonl.gz", "rt") as raw:
        for i, c in enumerate(cases):
            r = json.loads(next(raw))
            assert r["Config"].get("PorygonPipeline", "v1") == "v1"
            assert r["Protocol"] == "Porygon" and r["Config"] == manifest_cases[i]
            assert all(r["Config"].get(k) == v for k, v in c.items())
            for key in (
                "PorygonLegacyWire",
                "PorygonSplitQueues",
                "PorygonEagerBatches",
                "PorygonRoundPacking",
            ):
                assert r["Config"].get(key, False) == c.get(key, False)
            if r["Config"]["Offset"] != previous_offset:
                previous_offset = r["Config"]["Offset"]
                reference = (r["Mixed"]["SourceRows"], r["InputHash"], r["FinalRoot"])
            rows.append(audit(r, senders, reference))
        assert not raw.readline() and len(rows) == manifest["cells"]
    save_csv(out / "porygon-history.csv", rows)


if __name__ == "__main__":
    main()
