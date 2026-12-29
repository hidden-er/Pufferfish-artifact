"""Measure actual v1 Relay dispatch boundaries with a Go build overlay."""

import argparse
import contextlib
import csv
import gzip
import hashlib
import json
import socket
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "load/causal"))
from keccak_overlay import keccak_overlay

REVISION = "ef9d18024179f6949a655e76a1e5cf60d9fbc1e4"
RELAY_SHA = "21e3525e947a86a19150e65c47e32a640402808099d32b7b76575de4a530bf94"
TRANSACTIONS = 2048
RATE = 512


def build(source, work):
    path = source / "supervisor/committee/committee_relay.go"
    text = path.read_text()
    hooks = {
        "import (": 'import (\n "fmt"\n "bufio"',
        "func (rthm *RelayCommitteeModule) MsgSendingControl() {": """
type dispatchEvent struct { stamp int64; txs []*core.Transaction }
var dispatched []dispatchEvent
func (rthm *RelayCommitteeModule) MsgSendingControl() {
    defer func() {
        f,err:=os.Create("dispatch.csv")
        if err!=nil {panic(err)}
        w:=bufio.NewWriter(f)
        for _,batch:=range dispatched {
            for _,tx:=range batch.txs {
                fmt.Fprintf(w,"%s,%d\\n",new(big.Int).SetBytes(tx.TxHash).String(),batch.stamp)
            }
        }
        if err:=w.Flush(); err!=nil {panic(err)}
        if err:=f.Close(); err!=nil {panic(err)}
    }()
""",
        "go networks.TcpDial(send_msg, rthm.IpNodeTable[sid][0])": """
                stamp:=time.Now().UnixMilli()
                go networks.TcpDial(send_msg, rthm.IpNodeTable[sid][0])
                dispatched=append(dispatched,dispatchEvent{stamp,sendToShard[sid]})
""",
    }
    for old, new in hooks.items():
        if text.count(old) != 1:
            raise ValueError(f"unexpected upstream source near {old}")
        text = text.replace(old, new)
    modified = work / "committee_relay.go"
    modified.write_text(text)
    overlay = work / "overlay.json"
    replacements = keccak_overlay(source, work)
    replacements[str(path)] = str(modified)
    overlay.write_text(json.dumps({"Replace": replacements}))
    binary = work / "block-emulator"
    subprocess.run(
        [
            "go",
            "build",
            "-mod=readonly",
            "-overlay",
            str(overlay),
            "-o",
            str(binary),
            ".",
        ],
        cwd=source,
        check=True,
    )
    return binary


def run_nodes(source, binary, run, batch):
    cfg = json.loads((source / "paramsConfig.json").read_text())
    cfg.update(
        ConsensusMethod=3,
        ExpDataRootDir="measurements",
        Block_Interval=500,
        BlockSize=128,
        TotalDataSize=TRANSACTIONS,
        TxBatchSize=batch,
        InjectSpeed=RATE,
        DatasetFile=str(source / "selectedTxs_300K.csv"),
        Delay=2,
        JitterRange=0,
        Bandwidth=10000000,
    )
    (run / "paramsConfig.json").write_text(json.dumps(cfg))
    table = {}
    with contextlib.ExitStack() as reservations:
        for group, slots in [(0, 4), (1, 4), (2147483647, 1)]:
            addresses = {}
            for node in range(slots):
                sock = reservations.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                addresses[node] = f"127.0.0.1:{sock.getsockname()[1]}"
            table[group] = addresses
    (run / "ipTable.json").write_text(json.dumps(table))
    roles = [["-c"]] + [
        ["-s", str(group), "-n", str(node)] for group in range(2) for node in range(4)
    ]
    processes = []
    with contextlib.ExitStack() as logs:
        try:
            for i, role in enumerate(roles):
                log = logs.enter_context((run / f"node-{i}.log").open("w"))
                processes.append(
                    subprocess.Popen(
                        [str(binary), "-S", "2", "-N", "4", *role],
                        cwd=run,
                        stdout=log,
                        stderr=log,
                    )
                )
            for i, p in enumerate(processes):
                if p.wait(timeout=70 if i == 0 else 10):
                    raise RuntimeError((run / f"node-{i}.log").read_text()[-1000:])
        finally:
            for p in processes:
                if p.poll() is None:
                    p.terminate()
            for p in processes:
                p.wait()


def read_rows(run):
    with (run / "dispatch.csv").open() as f:
        dispatch = {key: int(stamp) for key, stamp in csv.reader(f)}
    path = run / "measurements/result/supervisor_measureOutput/Tx_Details.csv"
    rows = []
    with path.open() as f:
        for row in list(csv.reader(f))[1:]:
            key = row[0]
            created, proposed, committed = map(int, row[1:4])
            sent = dispatch.pop(key)
            if (
                not created <= sent <= proposed <= committed
                or abs(committed - created - int(row[-1])) > 1
            ):
                raise ValueError("inconsistent transaction chronology")
            rows.append((key, created, sent, proposed, committed))
    if dispatch or len(rows) != TRANSACTIONS:
        raise ValueError("incomplete lifecycle records")
    return rows


def main():
    args = argparse.ArgumentParser()
    args.add_argument("source", type=Path, help="v1 source checkout at " + REVISION)
    args.add_argument("output", type=Path, help="new output directory")
    opt = args.parse_args()
    source = opt.source.resolve()
    # Commit identity is also checked for archive checkouts without Git metadata.
    relay = source / "supervisor/committee/committee_relay.go"
    if hashlib.sha256(relay.read_bytes()).hexdigest() != RELAY_SHA:
        raise ValueError("unexpected Relay source revision")
    opt.output.parent.mkdir(parents=True, exist_ok=True)
    if opt.output.exists():
        raise ValueError("output exists")
    with tempfile.TemporaryDirectory(dir=opt.output.parent) as tmp:
        work = Path(tmp).resolve()
        out = work / "result"
        out.mkdir()
        binary = build(source, work)
        summary = []
        with gzip.open(out / "transactions.csv.gz", "wt", newline="") as raw:
            writer = csv.writer(raw)
            writer.writerow(
                (
                    "replicate",
                    "tx_batch_size",
                    "tx_id",
                    "created_ms",
                    "dispatch_ms",
                    "block_proposal_ms",
                    "final_commit_ms",
                )
            )
            for rep in range(3):
                for batch in (
                    (RATE, TRANSACTIONS) if rep % 2 == 0 else (TRANSACTIONS, RATE)
                ):
                    run = work / f"run-{rep}-{batch}"
                    run.mkdir()
                    run_nodes(source, binary, run, batch)
                    rows = read_rows(run)
                    writer.writerows((rep, batch, *r) for r in rows)
                    summary.append(
                        {
                            "replicate": rep,
                            "tx_batch_size": batch,
                            "transactions": len(rows),
                            "creation_to_dispatch_ms": statistics.mean(
                                r[2] - r[1] for r in rows
                            ),
                            "dispatch_to_commit_ms": statistics.mean(
                                r[4] - r[2] for r in rows
                            ),
                            "creation_to_commit_ms": statistics.mean(
                                r[4] - r[1] for r in rows
                            ),
                        }
                    )
        (out / "summary.json").write_text(
            json.dumps(
                {"revision": REVISION, "injection_per_second": RATE, "runs": summary},
                indent=2,
            )
            + "\n"
        )
        out.rename(opt.output)


if __name__ == "__main__":
    main()
