"""Recompute the formal publication tables from per-protocol event traces.

Run with a fresh output directory. Supply --trace for an independent serial
replay, or use the archived serial roots when the original CSV is unavailable.
"""

import argparse
import csv
import gzip
import hashlib
import json
import math
import subprocess
from collections import defaultdict
from pathlib import Path
from statistics import mean, median

from phase_replay import replay_native
from pilot_summary import check_clock, check_schedule, read, role_metrics, store_curve
from scale_matrix import HASH_ALGORITHM, MEMBERS, OFFSETS, PATTERNS, PROTOCOLS, SIZES, WINDOWS, matrix
from scale_run import CSV_SHA, digest, write

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]


def check_publications(label, row, oracle):
    """Compare all published states to serial transfers at the same boundaries."""
    mixed, protocol = row["Mixed"], row["Protocol"]
    marks, mapping = row["EndpointMarks"], mixed["RootByTx"]
    expected = oracle["PorygonRoots"] if protocol == "Porygon" else oracle["Roots"]
    actual = mixed["StateRoots"]
    assert len(actual) == len(expected) == len(marks) == len(mixed["Checkpoints"]), (label, protocol)
    assert set(mapping) == set(range(len(expected))), (label, protocol, "publication coverage")
    batch = row["Config"]["Batch"]
    for i, index in enumerate(mapping):
        assert protocol == "Porygon" or index == i // batch, (label, protocol, i, "batch")
        assert row["PublishedNS"][i] == marks[index][-1], (label, protocol, i, "publication time")
    for index, (measured, replayed) in enumerate(zip(actual, expected)):
        assert measured == replayed, (label, protocol, index, measured, replayed)
    assert actual[-1] == row["FinalRoot"], (label, protocol, "last published state")
    return len(actual)


def collect(D, d, serial, dump):
    """Check all endpoints, input identities, schedule choices and serial roots."""
    p = read(D / "matrix.json")
    env = read(D / "environment.json")
    status = read(D / "progress.json")
    assert status["state"] == "done" and status["done"] == status["total"] == len(p["jobs"])
    assert p == json.loads(json.dumps(matrix()))
    pre = D / "summary" / "preflight.json"
    if pre.exists():
        assert (
            hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()
            == read(pre)["plan_sha256"]
        )
    assert env["gomaxprocs"] == "4"
    if env["p_cores"] is not None:
        assert len(set(env["p_cores"])) == len(env["p_cores"]) >= int(env["gomaxprocs"])
    assert all(digest(BENCH / f) == h for f, h in env["sources"].items())
    assert env["dataset_sha256"] == CSV_SHA
    assert {s.name for s in (D / "cells").iterdir()} == {j["label"] for j in p["jobs"]}

    assert len(serial) == len(p["jobs"])
    cal = D / "calibration"
    curve = store_curve(read(cal / "16x4/chain-service.json"))
    shared = read(cal / "16x4/pricing.json")["Costs"]
    models = {}
    for key in cal.iterdir():
        m, c = map(int, key.name.split("x"))
        price = read(key / "pricing.json")
        t = read(key / "topology.json")
        assert (t["committees"], t["members"], t["execution_nodes"], t["quorum"]) == (
            m,
            c,
            m * c,
            2 * ((c - 1) // 3) + 1,
        )
        assert price["Costs"] == shared and price["HashAlgorithm"] == p["hash_algorithm"]
        assert (price["Committees"], price["Members"]) == (m, c)
        models[m, c] = read(key / "service.json")
    assert len(models) == 6
    byinput = defaultdict(set)
    roots = {}
    groupids = {}
    trainings = {}
    taskplans = {}
    accounts = 0
    publications = dict.fromkeys(PROTOCOLS, 0)
    processed = 0
    runs = []
    timelines = {}
    all_candidates = []
    fitinfo = []
    for j in p["jobs"]:
        label = j["label"]
        g = j["group"]
        m = j["m"]
        c = j["c"]
        seg = j["segment"]
        rep = j["repeat"]
        w = j["workload"]
        folder = D / "cells" / label
        meta = read(folder / "manifest.json")
        oracle = serial[label]

        assert (
            meta["service_model"] == models[m, c]
            and meta["placement_costs"] == shared
            and meta["chain_service"] == curve
            and meta["dataset_sha256"] == CSV_SHA
        ), label
        seen = []
        for line in gzip.open(folder / "cells.jsonl.gz"):
            r = json.loads(line)
            cfg = r["Config"]
            proto = r["Protocol"]
            seen.append(proto)
            assert cfg == meta["cases"][0] and all(cfg[k] == v for k, v in j["config"].items()), label
            assert (
                cfg["Total"] == cfg["HistorySpan"] == cfg["Batch"] * 6 and cfg["Offset"] == OFFSETS[seg]
            )
            check_clock(r)
            x = r["Mixed"]
            n = cfg["Total"]
            q = cfg["TaskCapacity"]
            b = cfg["Batch"]
            h = r["InputHash"]
            key = m, seg, w, b, cfg["CrossPercent"], bool(cfg.get("LedgerHashOrder"))
            assert h == oracle["InputHash"] and r["FinalRoot"] == oracle["Roots"][-1], (
                label,
                proto,
                h,
                oracle["InputHash"],
                r["FinalRoot"],
                oracle["Roots"][-1],
            )
            assert oracle["Accounts"] == r["Resources"]["Accounts"] == x["AccountsChecked"] and oracle[
                "Cross"
            ] == x["Cross"] == sum(x["CrossByTx"]), label
            assert x["Local"] + x["Cross"] == n and len(x["RootByTx"]) == n
            publications[proto] += check_publications(label, r, oracle)
            assert (
                groupids.setdefault(key, h) == h
                and roots.setdefault(h, r["FinalRoot"]) == r["FinalRoot"]
            ), label
            byinput[h].add(proto)
            if cfg["CrossPercent"] != -1:
                assert x["Cross"] * 100 == cfg["CrossPercent"] * n
            if g == "hash-order":
                assert oracle["Logical"] == serial[f"hot-s{seg}-r0"]["Roots"][-1]
            if g == "fitted":
                rp = r["RangePlan"]
                train = serial["history-s0-r0-q10000" if w == "history" else w + "-s0-r0"]
                assert (
                    rp["Training"] == train["InputHash"] and rp["TrainingOffset"] == 0 and seg in (1, 2)
                )
                assert len(rp["Cuts"]) == 15 and trainings.setdefault(w, rp["Cuts"]) == rp["Cuts"]
                fitinfo.append(dict(workload=w, segment=seg, **rp))
            for _, bc, qc, du, pub in r["EndpointMarks"]:
                assert 0 < bc <= qc <= pub and 0 < du <= pub
            assert len(r["PublishedNS"]) == n and 0 < r["PeakProposalBytes"] <= curve[-1]["Bytes"], (
                label
            )
            accounts += x["AccountsChecked"]
            processed += n
            res = r["Resources"]
            frames, payload = res["WireByKind"].get("PredecessorResult", [0, 0])
            item = dict(
                label=label,
                group=g,
                segment=seg,
                repeat=rep,
                workload=w,
                m=m,
                c=c,
                protocol=proto,
                batch=b,
                q=q,
                rate=cfg["Rate"],
                total=n,
                offset=cfg["Offset"],
                weak=bool(j.get("weak_point") or g == "weak"),
                cross=cfg["CrossPercent"],
                xcount=x["Cross"],
                tps=r["DrainedTPS"],
                ms=r["P95MS"],
                peak=r["PeakProposalBytes"],
                bytes=r["Bytes"],
                edge_bytes=payload,
                frames=frames,
                slots=r["Slots"],
                joint=r["JointSlots"],
                drain_ns=res["DrainNS"],
                accounts=x["AccountsChecked"],
                input=h,
                root=r["FinalRoot"],
            )
            for role, name in [("Ordering", "order"), ("Storage", "store")]:
                for field in ["CPUNS", "SendNS", "ReceiveNS", "StorageSendNS", "StorageReceiveNS"]:
                    item[name + "_" + field] = 100 * max(v[field] for v in res[role]) / res["DrainNS"]
                item[name + "CPU"] = item[name + "_CPUNS"]
                item[name + "Link"] = max(
                    item[name + "_" + f]
                    for f in ["SendNS", "ReceiveNS", "StorageSendNS", "StorageReceiveNS"]
                )
                assert 0 <= item[name + "CPU"] <= 100 and 0 <= item[name + "Link"] <= 100
            if proto == "ours":
                ref = g == "reference"
                assert (cfg["Grouping"] == "components") == ref and not cfg.get("PrecomputedPlan")
                check_schedule(r, ref, False, frames, payload)
                win = r["TaskWindows"]
                assert len(win) == 6 and [t["StateRoot"] for t in win] == oracle["Roots"], label
                sig = ([t["PlanHash"] for t in win], payload, frames)
                assert taskplans.setdefault((h, b, c, q, ref), sig) == sig, label
                item.update(role_metrics(r))
                item["peak_load"] = median(max(t["Transactions"]) for t in win)
                item["delegated"] = median(t["Schedule"]["DelegatedNodes"] for t in win)
                item["edges"] = sum(t["Schedule"]["Edges"] for t in win)
                item["versions"] = sum(t["Schedule"]["CrossVersions"] for t in win)
                if ref:
                    assert not any(t["DelegatedRoots"] or t["MaterialBytes"] for t in win)
                if w == "history" and g in ("main", "cap", "reference", "late"):
                    timelines[label] = []
                    for i, (t, ep) in enumerate(zip(win, r["EndpointMarks"])):
                        assert ep[0] == t["Window"] and ep[-1] == t["PublishedNS"]
                        row = dict(
                            label=label,
                            group=g,
                            segment=seg,
                            repeat=rep,
                            batch=b,
                            q=q,
                            window=i,
                            tps=item["tps"],
                        )
                        for k, v in t.items():
                            if k.endswith("NS"):
                                row[k] = v
                        row.update(
                            BroadcastNS=ep[1],
                            LeaderQCNS=ep[2],
                            DurableNS=ep[3],
                            PriorPublishedNS=win[i - 1]["PublishedNS"] if i else None,
                        )
                        timelines[label].append(row)
                        if g in ("main", "cap"):
                            for z in t["Schedule"]["Candidates"]:
                                all_candidates.append(
                                    dict(
                                        label=label,
                                        segment=seg,
                                        repeat=rep,
                                        q=q,
                                        window=i,
                                        chosen=z["Policy"] == t["Schedule"]["Policy"],
                                        **z,
                                    )
                                )
            if proto == "Folium":
                assert len(r["FoliumBlocks"]) == 6
                loads = [
                    sum(v) for v in zip(*(block["FollowerActions"] for block in r["FoliumBlocks"]))
                ]
                item["followerPeakShare"] = 100 * max(loads) / sum(loads)
                item["range_cross"] = r.get("RangePlan", {}).get("CrossTransfers", x["Cross"])
            runs.append(item)
        assert (
            tuple(seen) == ((j["protocol"],) if j["protocol"] else PROTOCOLS)
            and len(seen) == meta["cells"]
        ), label
    assert len(runs) == 504 and len(fitinfo) == 6 and len([a for a in runs if a["weak"]]) == 324
    dump("measurements", runs)
    dump("candidate_samples", all_candidates)
    write(d / "fitted.json", fitinfo)
    write(d / "all_timing.json", timelines)
    checks = dict(
        segments=3,
        windows=6,
        jobs=len(p["jobs"]),
        observations=len(runs),
        serial_input_classes=len(byinput),
        all_three=sum(len(s) == 3 for s in byinput.values()),
        serial_observations=len(runs),
        serial_accounts_checked=accounts,
        tx_replayed=processed,
        pufferfish_windows=publications["ours"],
        folium_windows=publications["Folium"],
        porygon_windows=publications["Porygon"],
        publication_roots_checked=sum(publications.values()),
        weak_observations=sum(a["weak"] for a in runs),
        root_mismatches=0,
        nonce_inversions=0,
    )
    write(d / "event_checks.json", checks)

    return runs, all_candidates, timelines, checks, shared


def aggregate(runs, all_candidates, timelines, d, dump):
    """Take medians within segments first. Select complete median runs for timing."""

    def pick(**filters):
        v = [a for a in runs if all(a[k] == x for k, x in filters.items())]
        assert v, filters
        return v

    def summary(a, segments=(0, 1, 2), n=None):
        sets = [[x for x in a if x["segment"] == s] for s in segments]
        assert all(row and (not n or len(row) == n) for row in sets), [
            (s, len(v)) for s, v in zip(segments, sets)
        ]
        metrics = [
            "tps",
            "ms",
            "peak",
            "bytes",
            "edge_bytes",
            "frames",
            "slots",
            "joint",
            "xcount",
            "orderCPU",
            "storeCPU",
            "orderLink",
            "storeLink",
            "order_SendNS",
            "order_ReceiveNS",
            "order_StorageSendNS",
            "order_StorageReceiveNS",
            "store_StorageSendNS",
            "store_StorageReceiveNS",
            "storage_search_ms",
            "order_search_ms",
            "search_ms_per_role_window",
            "followerPeakShare",
            "range_cross",
            "delegated",
            "peak_load",
            "versions",
            "edges",
        ]
        result = {k: median(median(x[k] for x in row) for row in sets) for k in metrics if k in a[0]}
        result["peak_max"] = max(x["peak"] for row in sets for x in row)
        result["samples"] = sum(map(len, sets))
        return result

    def mrun(a, seg):
        candidates = sorted(
            [x for x in a if x["segment"] == seg], key=lambda x: (x["tps"], x["repeat"])
        )
        assert len(candidates) == 3
        return candidates[1]

    def rep(group, q=10000):
        return pick(group=group, q=q, workload="history", protocol="ours")

    def compare(early, other):
        return dict(
            tps_pct=100 * (early["tps"] / other["tps"] - 1),
            p95_reduction_pct=100 * (1 - early["ms"] / other["ms"]),
        )

    def pair(a, b):
        out = []
        for row in a:
            (y,) = [x for x in b if x["repeat"] == row["repeat"] and x["segment"] == row["segment"]]
            assert y["input"] == row["input"] and y["root"] == row["root"]
            out.append(
                dict(
                    joint=row["label"],
                    control=y["label"],
                    segment=row["segment"],
                    repeat=row["repeat"],
                    **compare(row, y),
                )
            )
        return out

    results = {}
    summaryrows = []
    protos = ["ours", "Folium", "Porygon"]
    for w in PATTERNS:
        for proto in protos:
            obs = pick(group="main", workload=w, protocol=proto)
            summaryrows.append(dict(workload=w, protocol=proto, **summary(obs, n=3)))
    results["main"] = summaryrows
    results["fitted"] = []
    for w in PATTERNS:
        for mode, pr in [
            ("main", "ours"),
            ("main", "Folium"),
            ("fitted", "Folium"),
            ("main", "Porygon"),
        ]:
            stats = summary(
                pick(group=mode, workload=w, protocol=pr), [1, 2], 1 if mode == "fitted" else 3
            )
            results["fitted"].append(dict(workload=w, protocol=pr, mode=mode, **stats))
    results["keccak"] = [
        dict(group=mode, **summary(pick(group=mode, workload="hot", protocol="ours"), n=count))
        for mode, count in [("main", 3), ("hash-order", 1)]
    ]
    results["windows"] = []
    scans = {}
    for b in WINDOWS:
        for proto in protos:
            a = pick(
                group="main" if b == 10000 else "window", workload="history", protocol=proto, batch=b
            )
            scans[b, proto] = a
            results["windows"].append(
                dict(batch=b, protocol=proto, **summary(a, n=3 if b == 10000 else 1))
            )
    results["budget"] = []
    for size in (256, 2048):
        for proto in protos:
            peaks = [(b, max(x["peak"] for x in scans[b, proto] if x["segment"] == 0)) for b in WINDOWS]
            select, first = max((b, peak) for b, peak in peaks if peak <= size * 1024)
            a = scans[select, proto]
            perf = summary(a, [1, 2])
            results["budget"].append(
                dict(
                    KiB=size,
                    protocol=proto,
                    batch=select,
                    train_peak=first,
                    segment1=max(x["peak"] for x in a if x["segment"] == 1),
                    segment2=max(x["peak"] for x in a if x["segment"] == 2),
                    fits=int(perf["peak_max"] <= size * 1024),
                    all_tps=summary(a)["tps"],
                    **perf,
                )
            )
    results["ratios"] = [
        dict(
            ratio=r,
            protocol=proto,
            **summary(
                pick(
                    group="main" if r == 100 else "ratio", workload="uniform", cross=r, protocol=proto
                ),
                n=3 if r == 100 else 1,
            ),
        )
        for r in (0, 25, 50, 75, 100)
        for proto in protos
    ]
    results["weak"] = []
    for w in ("uniform", "hot", "history"):
        for m in SIZES:
            for proto in protos:
                a = pick(weak=True, m=m, workload=w, protocol=proto)
                assert all(
                    x["batch"] == m * 625
                    and x["q"] == (2000 if w == "history" else m * 625)
                    and x["rate"] == m * 9375
                    for x in a
                )
                if m == 16 and proto == "ours":
                    assert all(x["group"] == ("cap" if w == "history" else "main") for x in a)
                results["weak"].append(dict(workload=w, m=m, protocol=proto, **summary(a, n=3)))
    results["members"] = [
        dict(
            c=c,
            workload=w,
            **summary(
                pick(c=c, group="main" if c == 4 else "members", workload=w, protocol="ours"),
                n=3 if c == 4 else 1,
            ),
        )
        for c in MEMBERS
        for w in PATTERNS
    ]
    results["overlap"] = []
    results["timing"] = []
    timed = []
    for group in ("main", "late"):
        a = rep(group)
        results["overlap"].append(dict(group=group, **summary(a, n=3)))
        for seg in range(3):
            choice = mrun(a, seg)
            row = timelines[choice["label"]]
            timed.extend(row)

            def gap(f, g):
                return median((x[f] - x[g]) / 1e6 for x in row if x[f] is not None and x[g] is not None)

            results["timing"].append(
                dict(
                    group=group,
                    segment=seg,
                    repeat=choice["repeat"],
                    slots=choice["slots"],
                    joint=choice["joint"],
                    tps=choice["tps"],
                    plan_lead=gap("InputQCNS", "PlanReadyNS"),
                    arrive_lead=gap("InputQCNS", "InputsDeliveredNS"),
                    qc_lead=gap("PriorPublishedNS", "InputQCNS"),
                    exec_lag=gap("FirstExecutionNS", "PriorPublishedNS"),
                    publish_gap=gap("PublishedNS", "PriorPublishedNS"),
                )
            )
    dump("pipeline", timed)
    results["ablation"] = []
    results["candidates"] = []
    pairs = pair(rep("main"), rep("late"))
    for q, grp in ((10000, "main"), (2000, "cap")):
        joint, ref = rep(grp, q), rep("reference", q)
        pairs.extend(pair(joint, ref))
        for group, v in ((grp, joint), ("reference", ref)):
            results["ablation"].append(dict(q=q, group=group, **summary(v, n=3)))
        chosen = {mrun(joint, seg)["label"] for seg in range(3)}
        for policy in dict.fromkeys(z["Policy"] for z in all_candidates if z["q"] == q):
            allrows = [z for z in all_candidates if z["Policy"] == policy and z["q"] == q]
            v = [z for z in allrows if z["label"] in chosen]
            if not v:
                continue
            results["candidates"].append(
                dict(
                    policy=policy,
                    q=q,
                    median_ms=median(z["EstimatedNS"] for z in v) / 1e6,
                    versions=sum(z["CrossVersions"] for z in v),
                    chosen=sum(z["chosen"] for z in v),
                    trials=len(v),
                    all_chosen=sum(z["chosen"] for z in allrows),
                    all_trials=len(allrows),
                )
            )
        assert sum(r["chosen"] for r in results["candidates"] if r["q"] == q) == 18
    dump("paired", pairs)
    assert len(pairs) == 27
    write(d / "events.json", results)

    return results


def auxiliary(D, d, dump, results, checks, shared, serial):
    """Validate paired tree kernels and recompute the native holdout replay."""
    samples = []
    rawpairs = defaultdict(dict)
    for trial in [1, 2, 3]:
        report = json.load(gzip.open(D / "placement" / f"trial-{trial}.json.gz"))
        assert report["Calibration"]["algorithm"] == HASH_ALGORITHM and report["Pricing"]["TrainingSpan"] == 512
        assert (
            report["Config"]["transfers_per_task"] == 1024
            and report["Config"]["Samples"] == 24
            and report["Config"]["Warmups"] == 3
        )
        assert len(report["Samples"]) == 3 * 5 * 24 * 3
        for r in report["Samples"]:
            assert (
                len(r["Worker"]) == 16
                and len(r["ReportBytes"]) == 16
                and sum(r["MaterialBytes"]) == r["ExtraBytes"]
            )

            def elapsed(t):
                return max(0, t["RawNS"] - t["CommonFinalizeNS"])

            assert math.isclose(
                r["TotalNS"],
                max(
                    r["OrderReadyNS"] + elapsed(r["Order"]), r["InstallReadyNS"] + elapsed(r["Store"])
                ),
                abs_tol=0.001,
            )
            sample = {
                k: r[k]
                for k in (
                    "Layout",
                    "Depth",
                    "Policy",
                    "Pair",
                    "Boundaries",
                    "ExtraBytes",
                    "WorkerHashes",
                    "StoreHashes",
                    "PlanNS",
                    "TotalNS",
                )
            }
            sample["Trial"] = trial
            samples.append(sample)
            rawpairs[r["Layout"], r["Depth"], trial, r["Pair"]][r["Policy"]] = r["TotalNS"]
    assert len(rawpairs) == 1080 and all(
        set(v) == {"storage", "full", "adaptive"} for v in rawpairs.values()
    )
    dump("construction_samples", samples)
    results["construction"] = []
    for layout in ("clustered", "mixed", "scattered"):
        for dep in (1, 2, 4, 8, 16):
            points = [x for x in samples if x["Layout"] == layout and x["Depth"] == dep]
            row = dict(layout=layout, depth=dep, pairs=72)
            for pol in ("storage", "full", "adaptive"):
                for name in (
                    "TotalNS",
                    "PlanNS",
                    "Boundaries",
                    "ExtraBytes",
                    "WorkerHashes",
                    "StoreHashes",
                ):
                    subset = [x for x in points if x["Policy"] == pol]
                    assert len(subset) == 72
                    row[pol + "_" + name] = median(
                        median(x[name] for x in subset if x["Trial"] == tr) for tr in range(1, 4)
                    )
                    if name == "TotalNS":
                        row[pol] = row[pol + "_" + name] / 1e6
            for ref in ("storage", "full"):
                row[ref + "_paired_delta_ms"] = median(
                    median(
                        (z["adaptive"] - z[ref]) / 1e6
                        for (l, dpt, tr, pair), z in rawpairs.items()
                        if l == layout and dpt == dep and tr == t
                    )
                    for t in range(1, 4)
                )
            results["construction"].append(row)
    results["native"] = replay_native(D, [512, 2560, 10000], OFFSETS)
    csvrows = list(csv.DictReader((D / "native-stream.csv").open()))
    assert len(csvrows) == len(results["native"]) == 9
    for a, line in zip(results["native"], csvrows):
        b = a["batch"]
        o = a["offset"]
        seg = OFFSETS.index(o)
        dest = D / "native" / f"b{b}-o{o}"
        ns = read(dest / "summary.json")
        replay = read(dest / "replay-0.json")
        native_root = read(dest / "confirmed-root.json")
        assert (
            len(native_root["Followers"]) == 16
            and ns["protocol_processes"] == 21
            and ns["verified_followers"] == 16
        )
        assert ns["shared_input_hash"] == serial[f"native-s{seg}-b{b}"]["InputHash"]
        assert (
            ns["original_transactions"] == 6 * b == ns["included_transfers"] == replay["Transactions"]
            and replay["InputOrderChecked"]
        )
        assert len(replay["Blocks"]) == ns["nonempty_blocks"]
        assert all(
            math.isclose(float(line[k]), a[k], rel_tol=1e-8)
            for k in ("tps", "native_tps", "p95_s", "native_p95_s", "tps_error_pct", "p95_error_pct")
        )
        a["segment"] = seg
    hold = [a for a in results["native"] if a["role"] == "held-out"]
    assert len(hold) == 6
    results["native_mape"] = [
        dict(
            TPS=mean(abs(a["tps_error_pct"]) for a in hold),
            P95=mean(abs(a["p95_error_pct"]) for a in hold),
        )
    ]
    checks.update(
        matched_pairs=27,
        micro_pairs=len(rawpairs),
        native_deployments=len(results["native"]),
        native_recoveries=16 * 9,
    )
    for key, rows in results.items():
        dump(key, rows)
    results["checks"] = [checks]
    results["prices"] = [shared]
    write(d / "verification.json", checks)
    write(d / "tables.json", results)
    return results


def build(D, d, trace=None):
    if not __debug__:
        raise RuntimeError("The formal audit requires Python assertions")
    D, d = D.resolve(), d.resolve()
    if d == D or D in d.parents:
        raise ValueError("Use an output directory outside the source archive")
    d.mkdir(exist_ok=True, parents=True)

    def dump(name, rows):
        if not rows:
            return
        with (d / (name + ".csv")).open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for x in rows for k in x)))
            w.writeheader()
            w.writerows(rows)

    if trace is not None:
        if digest(trace) != CSV_SHA:
            raise ValueError("trace checksum mismatch")
        serial = json.loads(
            subprocess.check_output(
                [
                    "go",
                    "run",
                    "-mod=readonly",
                    HERE / "formal_serial.go",
                    D / "matrix.json",
                    trace.resolve(),
                    D / "cells",
                ],
                cwd=BENCH,
            )
        )
    else:
        serial = read(D / "summary" / "serial.json")
    write(d / "serial.json", serial)
    runs, candidates, times, checks, shared = collect(D, d, serial, dump)
    results = aggregate(runs, candidates, times, d, dump)
    return auxiliary(D, d, dump, results, checks, shared, serial)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--trace", type=Path)
    args = parser.parse_args()
    build(args.archive, args.output, args.trace)
