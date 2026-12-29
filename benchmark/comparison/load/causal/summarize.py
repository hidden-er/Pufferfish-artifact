"""Summarize every cell and preserve cap violations and out-of-sample errors."""

import argparse
import csv
import gzip
import json
from collections import defaultdict
from pathlib import Path
from statistics import median

from report import HERE, save_csv


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--results", type=Path, default=HERE / "results")
    root = p.parse_args().results
    out = root / "v1-clock"

    def read(name):
        with (out / name).open() as f:
            return list(csv.DictReader(f))

    pairs = read("paired.csv")
    budgets = read("budget.csv")
    groups = defaultdict(list)
    for r in pairs:
        groups[int(r["case"]), r["protocol"]].append(r)

    def metrics(rows):
        return {k: median(float(r[k]) for r in rows) for k in ("tps", "p95_s")}

    med = []
    for (case, proto), v in groups.items():
        assert len(v) == 3
        c = v[0]
        med.append(
            dict(
                case=case,
                protocol=proto,
                pattern=c["pattern"],
                batch=int(c["batch"]),
                total=int(c["total"]),
                hosts=int(c["hosts"]),
                link_mbps=float(c["link_mbps"]),
                min_interval_ms=float(c["min_interval_ms"]),
                **metrics(v),
                tps_min=min(float(r["tps"]) for r in v),
                tps_max=max(float(r["tps"]) for r in v),
                peak=max(int(r["peak_proposal_bytes"]) for r in v),
            )
        )
    bg = defaultdict(list)
    for r in budgets:
        bg[r["pattern"], int(r["budget_kib"]), r["protocol"]].append(r)
    bm = []
    for (pattern, cap, proto), v in bg.items():
        assert len(v) == 3 and len({r["selected_batch"] for r in v}) == 1
        bm.append(
            dict(
                pattern=pattern,
                cap_kib=cap,
                protocol=proto,
                batch=int(v[0]["selected_batch"]),
                fits=all(r["fits"] == "True" for r in v),
                peak=max(int(r["observed_peak_bytes"]) for r in v),
                **metrics(v),
            )
        )
    native = []
    for f in sorted((root / "native").glob("*/summary.json")):
        raw = json.loads(f.read_bytes())
        b = raw["batch"]
        offset = raw["offset"]
        c = json.loads((f.parent / "case.json").read_text())
        r = next(
            r
            for r in pairs
            if r["protocol"] == "Folium"
            and r["pattern"] == "history"
            and int(r["batch"]) == b
            and int(r["offset"]) == offset
            and int(r["total"]) == c["Total"]
        )
        assert (
            raw["shared_input_hash"] == r["input_hash"]
            and raw["original_transactions"] == c["Total"]
        )
        native.append(
            dict(
                batch=b,
                offset=offset,
                original=c["Total"],
                native_tps=raw["raw_tps"],
                native_p95_s=raw["p95_ms"] / 1000,
                model_tps=float(r["tps"]),
                model_p95_s=float(r["p95_s"]),
                tps_error_pct=100 * (float(r["tps"]) / raw["raw_tps"] - 1),
                p95_error_pct=100 * (float(r["p95_s"]) / (raw["p95_ms"] / 1000) - 1),
            )
        )
    controls = []
    with gzip.open(out / "controls/cells.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            c = r["Config"]
            controls.append(
                dict(
                    offset=c["Offset"],
                    key_order="hashed" if c.get("LedgerHashOrder") else "address",
                    pattern=c["Pattern"],
                    total=c["Total"],
                    batch=c["Batch"],
                    protocol=r["Protocol"],
                    input_hash=r["InputHash"],
                    root=r["FinalRoot"],
                    committed=r["Committed"],
                    storage_mbps=c["StorageBPS"] / 1e6,
                    tps=r["DrainedTPS"],
                    p95_s=r["P95MS"] / 1000,
                    peak_proposal_bytes=r["PeakProposalBytes"],
                )
            )
    for a, b, c in zip(controls[::3], controls[1::3], controls[2::3]):
        for k in ("input_hash", "root", "committed", "total", "batch", "pattern"):
            assert a[k] == b[k] == c[k]
        assert a["committed"] == a["total"]
    placement = []
    for d in sorted((root / "placement").glob("run-*")):
        arr = json.loads((d / "summary.json").read_text())
        assert len(arr) == 540
        for r in arr:
            placement.append(
                dict(
                    seed=d.name[4:],
                    depth=r["depth"],
                    layout=r["layout"],
                    transactions=r["transactions"],
                    link_bps=r["link_bps"],
                    policy=r["policy"],
                    roots=r["cuts"],
                    p50_ms=r["total_ms"]["p50"],
                    p95_ms=r["total_ms"]["p95"],
                )
            )
    for name, rows in [
        ("medians", med),
        ("cap-medians", bm),
        ("native-check", native),
        ("controls", controls),
        ("placement", placement),
    ]:
        save_csv(out / (name + ".csv"), rows)


if __name__ == "__main__":
    main()
