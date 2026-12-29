"""Select intact median-throughput trajectories for both preparation policies."""

import argparse
import csv
from pathlib import Path
from statistics import median

from dag_clock import output_dir, OUTPUT, OFFSETS, RESULTS, read, source, write

FIELDS = dict(
    prepare_ns="PrepAtNS",
    plan_ready_ns="PlanReadyNS",
    input_qc_ns="InputQCNS",
    all_input_bodies_ns="InputsDeliveredNS",
    first_plan_notice_ns="OrderDispatchedNS",
    execute_ns="FirstExecutionNS",
    published_ns="PublishedNS",
    broadcast_ns="BroadcastNS",
    leader_qc_ns="LeaderQCNS",
    durable_ns="DurableNS",
)


def trajectory(rows, tracks, group, *, repeats=3, windows=6):
    events, proposals = [], {}
    for seg, offset in enumerate(OFFSETS):
        candidates = sorted(
            (
                r
                for r in rows
                if r["group"] == group
                and int(r["segment"]) == seg
                and r["workload"] == "history"
                and r["protocol"] == "ours"
            ),
            key=lambda r: (float(r["tps"]), int(r["repeat"])),
        )
        assert len(candidates) == repeats
        mid = candidates[repeats // 2]
        label = mid["label"]
        proposals[offset] = dict(
            label=label,
            proposals=int(mid["slots"]),
            joint_proposals=int(mid["joint"]),
            tps=float(mid["tps"]),
        )
        assert 0 <= int(mid["joint"]) <= int(mid["slots"])
        assert len(tracks[label]) == windows
        for i, w in enumerate(tracks[label]):
            assert w["window"] == i and w["PriorPublishedNS"] == (
                events[-1]["published_ns"] if i else None
            )
            event = dict(
                offset=offset,
                window=i,
                previous_publication_ns=w["PriorPublishedNS"],
                **{k: w[src] for k, src in FIELDS.items()},
            )
            assert event["execute_ns"] >= max(
                event["previous_publication_ns"] or 0, event["input_qc_ns"]
            )
            events.append(event)

    def gap(a, b):
        values = [(r[a] - r[b]) / 1e6 for r in events if None not in (r[a], r[b])]
        return dict(
            windows=len(values), positive=sum(v > 0 for v in values), median_ms=median(values)
        )

    timing = dict(
        plan_lead=gap("input_qc_ns", "plan_ready_ns"),
        body_delivery_lead=gap("input_qc_ns", "all_input_bodies_ns"),
        input_confirmation_lead=gap("previous_publication_ns", "input_qc_ns"),
        first_execution_lag=gap("execute_ns", "previous_publication_ns"),
        publication_gap=gap("published_ns", "previous_publication_ns"),
    )
    a, b = events[:2]
    pair = dict(
        start=a["execute_ns"],
        published=a["published_ns"],
        prepare=b["prepare_ns"],
        plan=b["plan_ready_ns"],
        bodies=b["all_input_bodies_ns"],
        decision=b["input_qc_ns"],
        **{"next": b["execute_ns"]},
    )
    if a["leader_qc_ns"] != b["input_qc_ns"]:
        pair["first_leader_qc"] = a["leader_qc_ns"]
    return dict(proposals=proposals, windows=events, timing=timing, first_pair_ns=pair)


def build(root):
    with (root / "summary/measurements.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    tracks = read(root / "summary/all_timing.json")
    return dict(
        archive=source(root),
        selection="Median throughput run within each segment and policy",
        early=trajectory(rows, tracks, "main"),
        late=trajectory(rows, tracks, "late"),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, nargs="?", default=RESULTS)
    parser.add_argument("out", type=Path, nargs="?", default=OUTPUT)
    args = parser.parse_args()
    args.out = output_dir(args.out)
    args.out.mkdir(parents=True, exist_ok=True)
    write(args.out / "pipeline.json", build(args.results))
