"""Check the complete pilot against its raw clocks before aggregating paired cells."""

import argparse
import gzip
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import median

from pilot import CSV_SHA, PROTOCOLS, matrix, sources
from scale_run import digest, write


def read(path):
    return json.loads(path.read_text())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def store_curve(raw):
    samples = defaultdict(list)
    for point in raw:
        samples[point["PayloadBytes"]].append(point)
    curve = []
    for size, batch in sorted(samples.items()):
        lengths = sorted(p["Bytes"] for p in batch)
        ns = [x for p in batch for x in p["Nodes"]]
        require(len(batch) == 16 and len(ns) == 64 and min(ns) > 0, f"store probe {size}")
        curve.append({"Bytes": lengths[len(batch)//2], "NS": int(median(ns))})
    require(curve[-1]["Bytes"] >= 8 << 20, "store probe range")
    return curve


def check_clock(r):
    cfg = r["Config"]
    n, rate = cfg["Total"], cfg["Rate"]
    published = r["PublishedNS"]
    require(n == r["Committed"] == len(published) and not r["SenderOrder"]["AdjacentInversions"],
            "incomplete publication or sender order")
    require(max(published) == r["LastPublicationNS"], "publication endpoint")
    require(r["Mixed"]["SourceRows"] == list(range(cfg["Offset"], cfg["Offset"] + n)), "input rows")
    if cfg["CrossPercent"] == 100:
        require(r["Mixed"]["Cross"] == n, "synthetic cross ratio")
    latency = sorted(t - (2*i+1)*10**9 // (2*rate) for i, t in enumerate(published))
    x = .95*(n-1)
    lo = int(x)
    ms = (latency[lo] + (x-lo)*(latency[lo+1]-latency[lo])) / 1e6
    require(min(latency) >= 0 and math.isclose(ms, r["P95MS"], abs_tol=1e-8), "latency")
    require(math.isclose(n*1e9/max(published), r["DrainedTPS"], rel_tol=1e-12), "throughput")


def check_schedule(r, ref, precomputed, frames, payload):
    cfg = r["Config"]
    windows = r["TaskWindows"]
    require(len(windows)*cfg["Batch"] == cfg["Total"], "window count")
    require(windows[-1]["StateRoot"] == r["FinalRoot"], "terminal root")
    edges = 0
    for w in windows:
        s = w["Schedule"]
        require(sum(w["Transactions"]) == cfg["Batch"] and max(w["Transactions"]) <= cfg["TaskCapacity"],
                "assignment load")
        require(s["Capacity"] == cfg["TaskCapacity"] and s["FullReportEdges"] == ref, "policy")
        search = s["SearchNS"]
        require(len(search) == 5 and min(search) > 0 and
                s["ChargedSearchNS"] == ([0]*5 if precomputed else search), "search charge")
        edges += s["Edges"]
        if ref:
            require(s["Policy"] == "components" and not s["Candidates"] and not s["DelegatedNodes"]
                    and not any(s["NodesByTask"]) and not w["MaterialBytes"], "reference assignment")
        else:
            best = min(s["Candidates"], key=lambda c: c["EstimatedNS"])
            require(best["Policy"] == s["Policy"] and best["EstimatedNS"] == s["EstimatedNS"],
                    "candidate selection")
    require((edges == 0) == (frames == payload == 0), "predecessor traffic")
    if ref:
        # Each dependency in this matrix crosses hosts. Each consumer receives
        # the full 108-byte scope, records, parent IDs, material digest and quorum.
        require(frames == 4*edges and payload >= frames*(108 + 32 + 3*65 + 52), "report fan-out")
        if edges:
            require(payload > frames*52*(cfg["TaskCapacity"]-1), "incomplete reports")


def aggregate(rows, plan):
    fields = ("tps", "latency_ms", "predecessor_bytes", "frames", "cross", "peak_proposal")
    groups = defaultdict(lambda: defaultdict(list))
    for r in rows:
        k = (r["group"], r["workload"], r["m"], r["q"], r["protocol"])
        groups[k][r["segment"]].append(r)
        if r["weak_point"]:
            groups[("weak", *k[1:])][r["segment"]].append(r)
    result = []
    for k, segments in groups.items():
        require(set(segments) == {plan["segment"]} and
                sorted(r["repeat"] for r in segments[plan["segment"]]) == list(range(plan["repeats"])),
                f"coverage {k}")
        stats = {f: median(median(x[f] for x in seg) for seg in segments.values()) for f in fields}
        if k[-1] == "ours":
            for field in ("search_ms_per_role_window", "storage_search_ms", "order_search_ms",
                          "order_cpu", "order_port", "order_storage_port", "storage_cpu", "storage_port"):
                stats[field] = median(r[field] for r in segments[plan["segment"]])
        result.append(dict(zip(("group", "workload", "m", "q", "protocol"), k), **stats))
    return result


def role_metrics(r):
    # One CPU sample per role and per window. Do not sum concurrent
    # searches as if they ran serially on the publication path.
    times = [w["Schedule"]["ChargedSearchNS"] for w in r["TaskWindows"]]
    n = len(times)
    store = sum(x[0] for x in times) / (n*1e6)
    order = sum(sum(x[1:]) for x in times) / (4*n*1e6)
    res = r["Resources"]
    def busiest(role, *fields):
        return max(p[f] for p in res[role] for f in fields) / res["DrainNS"]
    return dict(search_ms_per_role_window=(store+4*order)/5, storage_search_ms=store,
                order_search_ms=order, order_cpu=busiest("Ordering", "CPUNS"),
                order_port=busiest("Ordering", "SendNS", "ReceiveNS"),
                order_storage_port=busiest("Ordering", "StorageSendNS", "StorageReceiveNS"),
                storage_cpu=busiest("Storage", "CPUNS"),
                storage_port=busiest("Storage", "StorageSendNS", "StorageReceiveNS"))


def paired(rows, plan):
    pairs = defaultdict(dict)
    for r in rows:
        if r["group"] in {"main", "cap", "reference"} and r["workload"] == "history" and r["protocol"] == "ours":
            pairs[r["q"], r["repeat"]][r["group"] == "reference"] = r
    require(len(pairs) == 2*plan["repeats"], "pair count")
    result = []
    for (q, repeat), arms in sorted(pairs.items()):
        require(set(arms) == {False, True}, "missing paired policy")
        joint, ref = arms[False], arms[True]
        result.append(dict(q=q, repeat=repeat, tps_ratio=joint["tps"]/ref["tps"],
                           p95_delta_ms=joint["latency_ms"]-ref["latency_ms"],
                           bytes_delta=joint["predecessor_bytes"]-ref["predecessor_bytes"],
                           search_delta_ms=joint["search_ms_per_role_window"]-ref["search_ms_per_role_window"]))
    return result


def summarize(root):
    plan = read(root/"matrix.json")
    env = read(root/"environment.json")
    progress = read(root/"progress.json")
    require(plan == json.loads(json.dumps(matrix(plan["segment"]))), "matrix mismatch")
    require(progress["state"] == "done" and progress["done"] == len(plan["jobs"]), "incomplete run")
    code = sources()
    require(env["sources"] == code and env["dataset_sha256"] == CSV_SHA, "code or trace mismatch")
    cal = root/"calibration"
    curve = store_curve(read(cal/"16x4/chain-service.json"))
    prices, models = {}, {}
    for m, c in plan["topologies"]:
        path = cal/f"{m}x{c}"
        topo, prices[m], models[m] = (read(path/name) for name in ("topology.json", "pricing.json", "service.json"))
        expect = dict(committees=m, members=c, execution_nodes=m*c, protocol_nodes=m*c+8,
                      storage=3, ordering=4, order_quorum=3, quorum=3)
        require(all(topo[k] == v for k, v in expect.items()), f"topology {m}")
        require(prices[m]["Committees"] == m and prices[m]["Members"] == c and
                prices[m]["HashAlgorithm"] == plan["hash_algorithm"], f"pricing {m}")

    require(all(p["Costs"] == prices[16]["Costs"] for p in prices.values()), "physical price drift")
    roots, states, plans, rows = {}, {}, {}, []
    require({p.name for p in (root/"cells").iterdir()} == {j["label"] for j in plan["jobs"]}, "unexpected cells")
    for j in plan["jobs"]:
        label, m = j["label"], j["m"]
        folder = root/"cells"/label
        meta = read(folder/"manifest.json")
        require(meta["service_model"] == models[m] and meta["placement_costs"] == prices[m]["Costs"] and
                meta["chain_service"] == curve and meta["dataset_sha256"] == CSV_SHA, f"inputs {label}")
        expected = [j["protocol"]] if j["protocol"] else list(PROTOCOLS)
        seen = []
        with gzip.open(folder/"cells.jsonl.gz") as f:
            for line in f:
                r = json.loads(line)
                cfg, proto = r["Config"], r["Protocol"]
                seen.append(proto)
                require(cfg == meta["cases"][0] and all(cfg[k] == v for k, v in j["config"].items()),
                        f"configuration {label}")
                require(r["PeakProposalBytes"] <= curve[-1]["Bytes"], f"proposal outside calibration {label}")
                key = (m, cfg["Pattern"], cfg["Total"], cfg["Offset"], cfg["Batch"], cfg["AccountPairs"])
                identity = (r["InputHash"], r["FinalRoot"], r["Mixed"]["Cross"])
                require(roots.setdefault(key, identity) == identity, f"input or root mismatch {label}")
                q = cfg["TaskCapacity"]
                frames, payload = r["Resources"]["WireByKind"].get("PredecessorResult", [0, 0])
                try:
                    check_clock(r)
                    if proto == "ours":
                        ref = j["group"] in ("reference", "precomputed-reference")
                        pre = j["group"].startswith("precomputed")
                        require((cfg["Grouping"] == "components") == ref and bool(cfg.get("PrecomputedPlan")) == pre,
                                "policy selection")
                        check_schedule(r, ref, pre, frames, payload)
                        win = tuple(w["StateRoot"] for w in r["TaskWindows"])
                        require(states.setdefault(key, win) == win, "intermediate roots")
                        sig = (tuple(w["PlanHash"] for w in r["TaskWindows"]), frames, payload)
                        require(plans.setdefault((key, ref, q), sig) == sig, "plan or payload drift")
                except ValueError as error:
                    raise ValueError(f"{label} {proto}: {error}") from error
                rows.append(dict(label=label, weak_point=j.get("weak_point", False), group=j["group"], workload=j["workload"], segment=j["segment"],
                                 repeat=j["repeat"], m=m, q=q, protocol=proto, tps=r["DrainedTPS"],
                                 latency_ms=r["P95MS"], frames=frames, predecessor_bytes=payload,
                                 cross=r["Mixed"]["Cross"], peak_proposal=r["PeakProposalBytes"]))
                if proto == "ours":
                    rows[-1].update(role_metrics(r))
        require(seen == expected and meta["cells"] == len(seen), f"protocol coverage {label}")
    require(len(rows) == plan["measurements"], "measurement count")
    return dict(environment_sha256=digest(root/"environment.json"), matrix_sha256=digest(root/"matrix.json"),
                summary=aggregate(rows, plan), pairs=paired(rows, plan), rows=rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    write(args.output, summarize(args.run))

