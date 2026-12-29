"""Validate the equal arm and tabulate it with three archived arms.

python3 -B summarize.py EQUAL_RESULTS FORMAL_RESULTS
"""
import csv
import gzip
import json
import sys
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from pilot_summary import check_clock, read, require
from scale_run import digest

ARMS = [("equal", 10000), ("history", 10000), ("reference", 2000), ("history", 2000)]


def summarize(out, formal):
    require(read(out / "matrix.json")["formal"] == digest(formal / "SHA256SUMS"), "wrong base archive")
    serial = read(formal / "summary/serial.json")
    env = read(out / "environment.json")
    require(env["base_environment"] == digest(formal / "environment.json"), "unexpected source")
    for name, sha in env["calibration"].items():
        require(digest(out / "calibration/16x4" / name) == sha ==
                digest(formal / "calibration/16x4" / name), name)
    for name, sha in env["additions"].items():
        require(digest(HERE / name) == sha, name)
    require(len(list((out / "cells").iterdir())) == 9, "expected nine replays")
    rows = []
    for arm, q in ARMS:
        segments = []
        for seg, offset in enumerate([0, 90000, 180000]):
            samples = []
            signatures = set()
            for rep in range(3):
                label = f"{arm}-s{seg}-r{rep}-q{q}"
                cell = (out if arm == "equal" else formal) / "cells" / label
                expected = f"history-s{seg}-r{rep}-q10000"
                oracle = serial[expected]
                with gzip.open(cell / "cells.jsonl.gz") as f:
                    r = json.load(f)
                check_clock(r)
                win = r["TaskWindows"]
                require(r["InputHash"] == oracle["InputHash"] and len(win) == 6 and
                        [w["StateRoot"] for w in win] == oracle["Roots"] and
                        r["FinalRoot"] == oracle["Roots"][-1], label)
                manifest = read(cell / "manifest.json")
                require(r["Config"] == manifest["cases"][0] and r["Config"]["Offset"] == offset
                        and r["Config"]["TaskCapacity"] == q and r["Protocol"] == "ours", label)
                frames, size = r["Resources"]["WireByKind"].get("PredecessorResult", [0, 0])
                versions = sum(w["Schedule"]["CrossVersions"] for w in win)
                if arm == "equal":
                    ref = read(formal / "cells" / expected / "manifest.json")
                    ref["cases"][0]["Grouping"] = "equal"
                    require(manifest == ref, f"configuration or price mismatch: {label}")
                    for w in win:
                        p = w["Schedule"]
                        require(p["Policy"] == "equal" and p["FullReportEdges"] and not p["Candidates"]
                                and p["Tasks"] == w["Transactions"] == [625]*16
                                and p["Lanes"] == list(range(16)) and not any(p["NodesByTask"])
                                and not (p["DelegatedNodes"] or w["DelegatedRoots"] or w["MaterialBytes"])
                                and p["ChargedSearchNS"] == p["SearchNS"] and min(p["SearchNS"]) > 0, label)
                    require(frames > 0 and size >= frames * (140 + 625*52 + 3*65), label)
                signatures.add((tuple(w["PlanHash"] for w in win), versions, frames, size))
                samples.append((r["DrainedTPS"], r["P95MS"]/1000, versions, size, size/2**20))
            require(len(signatures) == 1, "non-repeatable plan or traffic: " + label)
            segments.append(tuple(map(median, zip(*samples))))
            rows.append((arm, q, seg, *segments[-1]))
        rows.append((arm, q, "median", *map(median, zip(*segments))))
    with (out / "comparison.csv").open("w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["arm", "q", "segment", "tps", "p95_s", "versions", "edge_bytes", "edge_MiB"])
        writer.writerows(rows)


if __name__ == "__main__":
    summarize(*(Path(p).resolve() for p in sys.argv[1:]))
