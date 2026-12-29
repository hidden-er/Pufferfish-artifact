"""Verify level II against archived serial roots and frozen same-input runs."""
import csv
import gzip
import json
import sys
from collections import Counter
from pathlib import Path
from statistics import mean, median

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pilot_summary import check_clock, read, require, role_metrics
from scale_run import digest, write


def cell(d, label):
    with gzip.open(d / "cells" / label / "cells.jsonl.gz") as f:
        return json.load(f)


def metrics(r):
    frames, size = r["Resources"]["WireByKind"].get("PredecessorResult", (0, 0))
    sched = [w["Schedule"] for w in r["TaskWindows"]]
    return dict(tps=r["DrainedTPS"], p95_s=r["P95MS"]/1000,
                versions=sum(x["CrossVersions"] for x in sched), frames=frames,
                edge_bytes=size, edge_MiB=size/2**20,
                search_ms=role_metrics(r)["search_ms_per_role_window"])


def verify_pair(formal, out, serial, j, zero=None):
    label, base = j["label"], j["paired"]
    q = j["config"]["TaskCapacity"]
    frozen = cell(formal, base)
    r = cell(out, label)
    manifest = read(formal / "cells" / base / "manifest.json")
    manifest["cases"][0]["FullReportEdges"] = True
    require(manifest == read(out / "cells" / label / "manifest.json"), f"{label}: config/calibration")
    require(r["Config"] == manifest["cases"][0] and r["Protocol"] == "ours" and
            r["Config"]["Grouping"] == "" and r["Config"]["FullReportEdges"], label)
    check_clock(r)
    check_clock(frozen)
    oracle = serial[base]
    wins = r["TaskWindows"]
    require(len(wins) == 6 and r["InputHash"] == oracle["InputHash"] == frozen["InputHash"] and
            r["FinalRoot"] == oracle["Roots"][-1] == frozen["FinalRoot"], f"{label}: input/final root")
    for i,w in enumerate(wins):
        ctx = f"{label}/window-{i}"
        p = w["Schedule"]
        ref = frozen["TaskWindows"][i]
        require(w["Window"] == i and w["StateRoot"] == oracle["Roots"][i] == ref["StateRoot"],
                f"{ctx}: serial replay mismatch")
        require(p["FullReportEdges"] and p["Capacity"] == q and max(w["Transactions"]) <= q
                and sum(w["Transactions"]) == 10000 and len(p["SearchNS"]) == 5
                and min(p["SearchNS"]) > 0 and p["SearchNS"] == p["ChargedSearchNS"], ctx)
        candidates = p["Candidates"]
        require(candidates and len({x["Policy"] for x in candidates}) == len(candidates)
                and all(x["PeakLoad"] <= q and x["EstimatedNS"] > 0 for x in candidates),
                f"{ctx}: infeasible or duplicate candidates")
        best = min(candidates, key=lambda x: x["EstimatedNS"])
        require(all(best[k] == p[k] for k in ("Policy", "EstimatedNS", "CrossVersions", "DelegatedNodes")),
                f"{ctx}: candidate selection")
        if zero is not None:
            other = ref["Schedule"]
            zero["windows"] += 1
            if (p["Edges"] == p["CrossVersions"] == other["Edges"] == other["CrossVersions"] == 0 and
                    all(p[k] == other[k] for k in ("Tasks", "Lanes", "DelegatedNodes", "NodesByTask"))):
                zero["matched"] += 1
    m, f = metrics(r), metrics(frozen)
    for row, values in ((r, m), (frozen, f)):
        edges = sum(w["Schedule"]["Edges"] for w in row["TaskWindows"])
        require((edges == 0) == (values["versions"] == 0) == (values["frames"] == values["edge_bytes"] == 0),
                f"{label}: inconsistent dependency traffic")
    if zero is not None:
        zero["bytes"] += m["edge_bytes"]
    return r, m, f


def med(rows):
    return {k:median(x[k] for x in rows) for k in rows[0]}


def save(path, rows):
    with path.open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def summarize(formal, equal, out):
    serial = read(formal / "summary/serial.json")
    plan = read(out / "matrix.json")
    require(plan["formal"] == digest(formal / "SHA256SUMS") and
            plan["equal"] == digest(equal / "SHA256SUMS"), "incorrect archive pair")
    jobs = plan["jobs"]
    require(len(jobs) == 18 and len({j["label"] for j in jobs}) == 18, "coverage")
    require(len(read(out / "regression.json")["original"]) == 13, "regression")
    matrix, segments, pairs = [], [], []
    gates = {}
    zero = dict(windows=0, matched=0, bytes=0, source="full-report")
    for q in (10000,2000):
        tiers = {i:[] for i in (1,2,3)}
        tally = Counter()
        all_search = []
        matched = 0
        for s in range(3):
            runs = []
            for rep in range(3):
                key = f"history-s{s}-r{rep}-q{q}"
                j, = [j for j in jobs if j["paired"] == key]
                r, m, f = verify_pair(formal, out, serial, j, zero if q == 10000 else None)
                matched += len(r["TaskWindows"])
                first = cell(equal, f"equal-s{s}-r{rep}-q10000")
                check_clock(first)
                require(first["InputHash"] == r["InputHash"] and first["FinalRoot"] == r["FinalRoot"] and
                        [w["StateRoot"] for w in first["TaskWindows"]] == serial[key]["Roots"], key)
                runs.append((metrics(first),m,f,rep,r))
                if q == 2000:
                    all_search.append(m["search_ms"])
                    pairs.append(dict(segment=s,repeat=rep,**m,III_tps=f["tps"],III_edge_bytes=f["edge_bytes"],
                                      traffic_reduction=1-f["edge_bytes"]/m["edge_bytes"] if m["edge_bytes"] else None))
            for i in tiers:
                tiers[i].append(med([run[i-1] for run in runs]))
            if q == 2000:
                chosen = sorted(runs,key=lambda run:(run[1]["tps"],run[3]))[1]
                counts = Counter(w["Schedule"]["Policy"] for w in chosen[4]["TaskWindows"])
                tally.update(counts)
                segments.append(dict(segment=s,offset=90000*s,**tiers[2][-1],
                                     mean_search_ms=mean(x[1]["search_ms"] for x in runs),median_run=chosen[3],
                                     **{p:counts[p] for p in ("components","directed","waves","paths")}))
        a, b, c = (med(tiers[i]) for i in tiers)
        if q == 10000:
            gates["q10000"]=dict(zero_edge_plans_matched=zero["matched"], serial_matches=matched,
                                 edge_bytes=b["edge_bytes"], level_II_source="full-report")
            write(out / "zero_edges.json", zero)
        else:
            reduction = 1-c["edge_bytes"]/b["edge_bytes"] if b["edge_bytes"] else None
            gates["q2000"]=dict(serial_matches=matched, wins=sum(p["III_tps"]>p["tps"] for p in pairs),
                                monotone=a["tps"] < b["tps"] < c["tps"], traffic_reduction=reduction,
                                mean_search_ms=mean(all_search), median_search_ms=b["search_ms"],
                                median_run_policies=dict(tally))
        for tier, values, source in [(1,a,"equal"), (2,b,"full-report"), (3,c,"formal")]:
            matrix.append(dict(q=q,tier=tier,source=source,**{k:values[k] for k in
                               ("tps","p95_s","versions","edge_bytes","edge_MiB")}))
    save(out/"matrix.csv",matrix)
    save(out/"segments.csv",segments)
    save(out/"pairs.csv",pairs)
    write(out/"gates.json",gates)


if __name__=="__main__":
    summarize(*(Path(x).resolve() for x in sys.argv[1:]))
