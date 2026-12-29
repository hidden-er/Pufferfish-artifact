"""Independent v1 process observations using the same selected transaction rows."""

import argparse
import csv
import gzip
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from phase_replay import replay_native
from report import save_csv

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "folium-sharding"))
import experiment


def causal_adapter(name, source):
    source = experiment.adapt(name, source)
    # Match stream_v1.go exactly. The deterministic transaction timestamp identifies
    # the input row for FIFO/replay, leaving the signed nonce for the payer sequence.
    if name == "core/txpool.go":
        return source.replace(
            "pendingInputs[tx.Nonce]", "pendingInputs[uint64(tx.Time.UnixNano()-1)]"
        )
    if name.startswith("chain/") or name.endswith("pbftInside_module.go"):
        return source.replace(
            "Index:t.Nonce", "Index:uint64(t.Time.UnixNano()-1),Nonce:t.Nonce"
        )
    if name.startswith("supervisor/"):
        source = source.replace(
            "reader := csv.NewReader(txfile)",
            "reader := csv.NewReader(txfile); nextNonce:=make(map[string]uint64)",
        )
        old = "txlist = append(txlist, tx)"
        assert source.count(old) == 1
        source = source.replace(
            old,
            """tx=core.NewTransaction(tx.Sender,tx.Recipient,tx.Value,nextNonce[tx.Sender],time.Unix(0,int64(rthm.nowDataNum)+1))
            nextNonce[tx.Sender]++
            txlist = append(txlist, tx)""",
        )
        return source.replace("t.Nonce,stamp", "uint64(t.Time.UnixNano()-1),stamp")
    return source


def selected_cases(path, batches, offsets, dataset_hash):
    """Accept only a matching, fixed-range Folium cell on the pinned trace."""
    for segment, offset in enumerate(offsets):
        expected_rows = []
        input_by_size = {}
        for batch in batches:
            cell = path / f"native-s{segment}-b{batch}"
            manifest = json.loads((cell / "manifest.json").read_text())
            with gzip.open(cell / "cells.jsonl.gz", "rt") as f:
                row = json.load(f)
            c = row["Config"]
            if (
                manifest["dataset_sha256"] != dataset_hash
                or row["Protocol"] != "Folium"
                or c["Pattern"] != "history"
                or c["Offset"] != offset
                or c["Batch"] != batch
                or c["FoliumFollowers"] != 16
                or c["WorkerHosts"] != 16
                or not c["Causal"]
                or not c["SharedRanges"]
                or c.get("FoliumTrainedRanges")
                or c.get("CrossPercent") != -1
                or c["HistorySpan"] != c["Total"]
                or row["Committed"] != c["Total"]
            ):
                raise ValueError(f"unexpected native calibration cell: {cell}")
            rows = row["Mixed"]["SourceRows"]
            ident = row["InputHash"]
            # Six complete windows at each limit share a segment prefix.
            common = min(len(expected_rows), len(rows))
            if (len(rows) != c["Total"] or rows[:common] != expected_rows[:common]
                    or input_by_size.setdefault(len(rows), ident) != ident):
                raise ValueError(f"native block limits have different inputs: {cell}")
            if len(rows) > len(expected_rows):
                expected_rows = rows
            yield c, rows, ident, row["Mixed"]["Cross"]


def legacy_cases(results):
    for offset in (0, 80000, 160000):
        count = 0
        with gzip.open(
            results / "v1-clock" / f"offset-{offset}/cells.jsonl.gz", "rt"
        ) as f:
            for r in map(json.loads, f):
                c = r["Config"]
                if (
                    r["Protocol"] == "Folium"
                    and c["Pattern"] == "history"
                    and (
                        c["Total"] in (8000, 30720)
                        or c["Total"] == 40000
                        and c["Batch"] == 10000
                    )
                ):
                    count += 1
                    yield c, r["Mixed"]["SourceRows"], r["InputHash"], r["Mixed"]["Cross"]
        assert count == 3


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", type=Path)
    p.add_argument("--results", type=Path, default=HERE / "results")
    p.add_argument("--clock", type=Path, help="directory containing native-s*-b* cells")
    p.add_argument(
        "--smoke", action="store_true", help="replay the first 512-limit cell only"
    )
    a = p.parse_args()
    source = a.source.resolve()
    results = a.results.resolve()
    dest = results / "native"
    if a.clock:
        batches = (512,) if a.smoke else (512, 2560, 10000)
        offsets = (0,) if a.smoke else tuple(json.loads((a.clock.parent / "matrix.json").read_text())["offsets"])
        dataset_hash = hashlib.sha256(
            (source / "selectedTxs_300K.csv").read_bytes()
        ).hexdigest()
        cases = list(selected_cases(a.clock, batches, offsets, dataset_hash))
        if (results / "native-stream.csv").exists() or (
            dest.exists() and any(dest.iterdir())
        ):
            raise FileExistsError(f"use a fresh native results directory: {results}")
    elif a.smoke:
        p.error("--smoke requires --clock")
    else:
        cases = legacy_cases(results)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        bins = tmp / "bin"
        bins.mkdir()
        experiment.physical.build(source, bins, causal_adapter)
        if a.clock:
            topology = json.loads(subprocess.check_output([bins / "bench", "-topology"]))
            if (topology["committees"], topology["members"]) != (16, 4):
                raise ValueError("native comparison requires the default 16 × 4 build")
        subprocess.run(
            [
                "go",
                "build",
                "-overlay",
                bins / "keccak.json",
                "-o",
                bins / "replay",
                experiment.AUDIT / "recover_block.go",
            ],
            cwd=source,
            check=True,
        )
        for c, rows, ident, cross in cases:
            offset = c["Offset"]
            c = dict(c, FoliumContract=False, VoterArchives=True)
            key = f"b{c['Batch']}-o{offset}"
            out = dest / key
            if (out / "summary.json").exists():
                continue
            work = tmp / key
            work.mkdir()
            stage = work / "result"
            stage.mkdir()
            wanted = set(rows)
            selected = []
            with (
                (source / "selectedTxs_300K.csv").open() as f,
                (work / "input.csv").open("w") as dst,
            ):
                writer = csv.writer(dst)
                for i, row in enumerate(csv.reader(f)):
                    if i in wanted:
                        writer.writerow(row)
                        selected.append(
                            (row[3][2:].lower(), row[4][2:].lower(), int(row[8]))
                        )
            if len(selected) != c["Total"] or rows != sorted(wanted):
                raise ValueError(f"missing or reordered inputs: {key}")
            n = c["FoliumFollowers"]
            period = c["SlotPeriodNS"] // 10**6
            experiment.run_roles(
                source, bins, work, c, 1, n, period, "aggregate", selected
            )
            row = experiment.audit(
                bins, work, stage, selected, c, 1, n, period, "aggregate"
            )
            row["shared_input_hash"] = ident
            if a.clock:
                row["cross_percent"] = 100 * cross / len(selected)
                row["protocol_processes"] = 4 + n + 1
            with (stage / "leader-phases.csv").open("w") as f:
                f.write(
                    "height,transactions,execute_ns,matched_ns,commit_ns,durable_ns\n"
                )
                f.write((work / "leader-phases-0.csv").read_text())
            manifest = json.loads((work / "confirmed-0.json").read_text())
            experiment.write(stage / "confirmed-root.json", manifest)
            experiment.write(stage / "summary.json", row)
            experiment.write(stage / "case.json", c)
            shutil.move(str(stage), str(out))
            shutil.rmtree(work)
            print(key, flush=True)
    if a.clock:
        save_csv(results / "native-stream.csv", replay_native(results, batches, offsets))


if __name__ == "__main__":
    main()
