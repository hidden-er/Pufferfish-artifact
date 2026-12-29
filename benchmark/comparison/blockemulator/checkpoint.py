"""Carry a previously computed application checkpoint through native v1 PBFT."""

import argparse
import collections
import csv
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from measure_ingress import run_nodes, REVISION
from keccak_overlay import keccak_overlay

HERE = Path(__file__).resolve().parent
PINS = {
    "message/message.go": "0f25081c875a73f14012a166cc8f3a4f0e382ef790d9c4a52e0c867caf365548",
    "consensus_shard/pbft_all/pbftInside_module.go": "2019584dfb9e70a5aeec9a759d48f89f4cbd67271eb7900d1decbbf229fb97dc",
}


def native_build(source, work):
    replace = keccak_overlay(source, work)
    for part, expected in PINS.items():
        path = source / part
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("unexpected native source revision")
        text = path.read_text()
        if part.startswith("message"):
            hooks = {
                "type Request struct {": "type Request struct {\n Checkpoint string"
            }
        else:
            hooks = {
                "import (": 'import (\n "os"\n "sync"',
                "// simple implementation": """var records []string
var loadCheckpoints sync.Once
func expected(height uint64) string {
    loadCheckpoints.Do(func() {
        b, err := os.ReadFile("checkpoints.json")
        if err != nil {panic(err)}
        if err = json.Unmarshal(b, &records); err != nil {panic(err)}
    })
    if height == 0 || height > uint64(len(records)) { return "" }
    return records[height-1]
}
func appendCommit(shard, node, height uint64, checkpoint string, digest []byte) {
    if checkpoint=="" {return}
    f, err:=os.OpenFile(fmt.Sprintf("commit-%d-%d.csv",shard,node),os.O_CREATE|os.O_APPEND|os.O_WRONLY,0600)
    if err!=nil {panic(err)}
    if _,err=fmt.Fprintf(f,"%d,%d,%d,%s,%x,%d\\n",shard,node,height,checkpoint,digest,time.Now().UnixNano());err!=nil{panic(err)}
    if err=f.Sync();err!=nil{panic(err)}
    if err=f.Close();err!=nil{panic(err)}
}
// simple implementation""",
                "r.Msg.Content = block.Encode()": "r.Msg.Content = block.Encode()\n r.Checkpoint = expected(block.Header.Number)",
                "if rphm.pbftNode.CurChain.IsValidBlock": "if ppmsg.RequestMsg.Checkpoint != expected(core.DecodeB(ppmsg.RequestMsg.Msg.Content).Header.Number) {return false}\n if rphm.pbftNode.CurChain.IsValidBlock",
                "block := core.DecodeB(r.Msg.Content)": 'block := core.DecodeB(r.Msg.Content)\n if r.Checkpoint!=expected(block.Header.Number) {panic("checkpoint mismatch")}',
                "rphm.pbftNode.CurChain.AddBlock(block)": "rphm.pbftNode.CurChain.AddBlock(block)\n appendCommit(rphm.pbftNode.ShardID,rphm.pbftNode.NodeID,block.Header.Number,r.Checkpoint,cmsg.Digest)",
                "rphm.pbftNode.CurChain.AddBlock(b)": 'if r.Checkpoint!=expected(b.Header.Number) {panic("catchup checkpoint mismatch")}\n rphm.pbftNode.CurChain.AddBlock(b)',
            }
        for old, new in hooks.items():
            if text.count(old) != 1:
                raise ValueError("unexpected v1 hook " + old)
            text = text.replace(old, new)
        dest = work / path.name
        dest.write_text(text)
        replace[str(path)] = str(dest)
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replace}))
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


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    if args.output.exists():
        raise ValueError("choose new output directory")
    with gzip.open(HERE.parent / "chain-20261128/windows.jsonl.gz", "rt") as f:
        rows = sorted(
            (
                r
                for r in map(json.loads, f)
                if r["Protocol"] == "ours" and r["Layout"] == "mixed"
            ),
            key=lambda r: r["Pair"],
        )
    assert len(rows) == 24 and all(
        x["Root"] == y["Parent"] for x, y in zip(rows, rows[1:])
    )
    checkpoints = [
        "".join(bytes(h).hex() for h in row["Parent"] + row["Root"]) for row in rows
    ]
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        work = Path(tmp).resolve()
        binary = native_build(args.source.resolve(), work)
        run = work / "nodes"
        run.mkdir()
        (run / "checkpoints.json").write_text(json.dumps(checkpoints))
        run_nodes(args.source.resolve(), binary, run, 512)
        out = work / "result"
        out.mkdir()
        groups = collections.defaultdict(list)
        records = []
        for path in sorted(run.glob("commit-*.csv")):
            for shard, node, height, checkpoint, digest, ns in csv.reader(path.open()):
                key = int(shard), int(height)
                assert checkpoint == checkpoints[key[1] - 1] and len(digest) == 64
                groups[key].append((node, digest, int(ns)))
                records.append([shard, node, height, checkpoint, digest, ns])
        complete = []
        for (shard, height), values in sorted(groups.items()):
            assert (
                len(set(x[0] for x in values)) == len(values)
                and len(set(x[1] for x in values)) == 1
            )
            if len(values) >= 3:
                complete.append([shard, height])
        if not complete or not all((s, 1) in groups for s in range(2)):
            raise ValueError("missing checkpoint quorum")
        with gzip.open(out / "commits.csv.gz", "wt", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(
                (
                    "partition",
                    "node",
                    "height",
                    "checkpoint_hex",
                    "native_pbft_request_digest",
                    "post_block_commit_ns",
                )
            )
            writer.writerows(records)
        summary = dict(
            revision=REVISION,
            window_source="chain-20261128/mixed/ours",
            checkpoint_encoding="payer and receiver parent roots, then both new roots; 128 bytes encoded as hex",
            nodes=8,
            supervisors=1,
            source_windows=len(checkpoints),
            native_commit_records=len(records),
            quorum_slots=complete,
            all_four_slots=sum(len(r) == 4 for r in groups.values()),
        )
        (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        out.rename(args.output)


if __name__ == "__main__":
    main()
