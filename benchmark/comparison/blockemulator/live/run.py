"""Run native PBFT slots with live application execution, then cold-recover every archive."""

import argparse
from collections import defaultdict
import contextlib
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from Crypto.Hash import keccak

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(BENCH / "comparison/load/causal"))
from checkpoint import PINS
from keccak_overlay import keccak_overlay
from measure_ingress import REVISION, run_nodes

TOPOLOGY = "package main\nconst committees = 10\nconst members = 4\n"


def compile_cli(work):
    topology = work / "topology.go"
    topology.write_text(TOPOLOGY)
    overlay = work / "cli-overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(BENCH / topology.name): str(topology)}}))
    cli = work / "application"
    subprocess.run(["go", "build", "-overlay", overlay, "-o", cli, "."], cwd=BENCH, check=True)
    return cli


def compile_nodes(source, work):
    # The main benchmark remains a Go command. Build its exact source as a temporary
    # importable package for v1; the released framework checkout stays pristine.
    lib = work / "app"
    lib.mkdir()
    shutil.copytree(
        BENCH / "takeover", lib / "takeover", ignore=shutil.ignore_patterns("*_test.go")
    )
    for path in BENCH.glob("*.go"):
        if not path.name.endswith("_test.go"):
            s = TOPOLOGY if path.name == "topology.go" else path.read_text()
            if s.count("package main") != 1:
                raise ValueError(path)
            (lib / path.name).write_text(
                s.replace("package main", "package liveapp", 1)
                .replace('"vldb2027/benchmark/', '"vldb.local/application/')
            )
    (lib / "go.mod").write_text(
        (BENCH / "go.mod")
        .read_text()
        .replace("vldb2027/benchmark", "vldb.local/application", 1)
    )
    mod = work / "native.mod"
    mod.write_text(
        (source / "go.mod").read_text()
        + f"\nrequire vldb.local/application v0.0.0\nreplace vldb.local/application => {lib.as_posix()}\n"
    )
    shutil.copy(source / "go.sum", mod.with_suffix(".sum"))
    replacements = keccak_overlay(source, work)
    for name, expected in PINS.items():
        path = source / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"upstream revision mismatch {name}")
        text = path.read_text()
        if name.startswith("message"):
            hooks = {
                "type Request struct {": "type Request struct {\n Application []byte"
            }
        else:
            hooks = {
                "import (": 'import (\n liveapp "vldb.local/application"\n "sync"',
                "// simple implementation": """var onceApplication sync.Once
var nodeApplication *liveapp.NativeNode
func (rphm *RawRelayPbftExtraHandleMod) application() *liveapp.NativeNode {
    onceApplication.Do(func() {
        n, err := liveapp.OpenNativeNode(rphm.pbftNode.ShardID, rphm.pbftNode.NodeID)
        if err!=nil {panic(err)}
        nodeApplication=n
    })
    return nodeApplication
}
// simple implementation""",
                "r.Msg.Content = block.Encode()": """r.Msg.Content = block.Encode()
    var err error
    r.Application,err=rphm.application().Propose(block.Header.Number)
    if err!=nil {panic(err)}""",
                "if rphm.pbftNode.CurChain.IsValidBlock": """if err:=rphm.application().Check(ppmsg.SeqID,ppmsg.RequestMsg.Application);err!=nil {log.Print(err);return false}
    if rphm.pbftNode.CurChain.IsValidBlock""",
                "rphm.pbftNode.CurChain.AddBlock(block)": "rphm.pbftNode.CurChain.AddBlock(block)\n if err:=rphm.application().Commit(block.Header.Number,r.Application,cmsg.Digest);err!=nil{panic(err)}",
                "rphm.pbftNode.CurChain.AddBlock(b)": "if err:=rphm.application().Check(b.Header.Number,r.Application);err!=nil{return false}\n rphm.pbftNode.CurChain.AddBlock(b)\n if err:=rphm.application().Commit(b.Header.Number,r.Application,getDigest(r));err!=nil{panic(err)}",
            }
        for old, new in hooks.items():
            if text.count(old) != 1:
                raise ValueError("upstream hook mismatch " + old)
            text = text.replace(old, new)
        dest = work / path.name
        dest.write_text(text)
        replacements[str(path)] = str(dest)
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    native = work / "block-emulator"
    subprocess.run(
        [
            "go",
            "build",
            "-mod=mod",
            "-modfile",
            str(mod),
            "-overlay",
            str(overlay),
            "-o",
            str(native),
            ".",
        ],
        cwd=source,
        check=True,
    )
    return native, compile_cli(work)


def reserve_addresses(n):
    with contextlib.ExitStack() as s:
        result = []
        for _ in range(n):
            sock = s.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            result.append(f"127.0.0.1:{sock.getsockname()[1]}")
        return result


def ready(proc, addr):
    host, port = addr.split(":")
    for _ in range(200):
        if proc.poll() is not None:
            raise ValueError("role exited before readiness")
        try:
            with socket.create_connection((host, int(port)), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise ValueError("RPC listener timed out")


def cold(cli, config, d, g, n, expected=True):
    cmd = [
        str(cli),
        "native-app",
        "recover",
        "-config",
        str(config),
        "-dir",
        str(d),
        "-partition",
        str(g),
        "-node",
        str(n),
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if expected:
        if p.returncode:
            raise RuntimeError(p.stderr[-1200:])
        return json.loads(p.stdout)
    if not p.returncode:
        raise ValueError("incomplete journal accepted")
    return p.stderr.strip()


def root(values):
    level = [
        keccak.new(digest_bits=256, data=b"\x00" + v.to_bytes(8, "big")).digest()
        for v in values
    ]
    while len(level) > 1:
        level = [
            keccak.new(digest_bits=256, data=b"\x01" + a + b).digest()
            for a, b in zip(level[::2], level[1::2])
        ]
    return level[0].hex()


def oracle(d, span):
    import base64, struct

    a = [100 if x < 20 * span else 0 for x in range(32 * span)]
    b = [0] * len(a)
    roots = []
    for p in sorted(d.glob("*.json")):
        entry = json.loads(p.read_text())
        r = json.loads(base64.b64decode(entry["Data"]))
        parent = [root(a), root(b)]
        assert ["".join(f"{x:02x}" for x in h) for h in r["Header"]["Parent"]] == parent
        if r["Stage"] != "T":
            continue
        seen = set()
        tx = base64.b64decode(r["Inputs"])
        for t, i, debit, credit in struct.iter_unpack(">HHHH", tx):
            assert (t, i) not in seen and a[debit] > 0
            seen.add((t, i))
            a[debit] -= 1
            b[credit] += 1
        assert len(seen) == 10 * span
        roots.append([root(a), root(b)])
        assert [bytes(h).hex() for h in r["Roots"]] == roots[-1]
    return roots


def run(source, native, cli, work, out, proto, span, windows, costs, degraded):
    run = work / proto
    run.mkdir()
    dest = out / proto
    dest.mkdir()
    addresses = reserve_addresses(5)
    config = run / "native.json"
    config.write_text(
        json.dumps(
            dict(
                Protocol=proto,
                Span=span,
                Windows=windows,
                Workers=addresses[:4],
                Observer=addresses[4],
                Costs=costs,
                TwoArchives=degraded,
            )
        )
    )
    (dest / "config.json").write_text(
        json.dumps(
            dict(
                Protocol=proto,
                Span=span,
                Windows=windows,
                Costs=costs,
                TwoArchives=degraded,
            ),
            indent=2,
        )
    )
    capture = run / "observer.jsonl"
    workers = 3 if degraded and proto != "Folium" else 4
    roles = [(i, ["worker", "-node", str(i)]) for i in range(workers)]
    roles.append((4, ["observer", "-log", str(capture)]))
    procs = []
    with contextlib.ExitStack() as logs:
        try:
            for i, role in roles:
                log = logs.enter_context((run / f"role-{i}.log").open("w"))
                p = subprocess.Popen(
                    [str(cli), "native-app", *role, "-addr", addresses[i]],
                    cwd=run,
                    stdout=log,
                    stderr=log,
                )
                procs.append(p)
                ready(p, addresses[i])
            run_nodes(source, native, run, 512)
        except Exception as e:
            snippets = []
            for log in sorted(run.glob("*.log")):
                s = log.read_text(errors="replace")
                j = s.find("panic:")
                if j >= 0:
                    snippets.append(log.name + " " + s[j : j + 450])
            raise RuntimeError(str(e) + " " + str(snippets)[:2500]) from e
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
            for p in procs:
                p.wait()
    with capture.open("rb") as f, gzip.open(dest / "observer.jsonl.gz", "wb") as z:
        shutil.copyfileobj(f, z)
    rows = [json.loads(x) for x in capture.read_text().splitlines()]
    seen = defaultdict(lambda: defaultdict(set))
    published = {}
    native_ids = {}
    for r in rows:
        ack = r["Ack"]
        k = (ack["Partition"], ack["Window"])
        pair = (ack["ContentID"], ack["NativeDigest"])
        assert native_ids.setdefault(k, pair) == pair
        voters = seen[k][ack["Kind"]]
        assert ack["Node"] not in voters
        voters.add(ack["Node"])
        threshold = len(seen[k]["commit"]) >= 3 and len(seen[k]["durable"]) >= 2
        assert r["Published"] == (threshold and k not in published)
        if r["Published"]:
            published[k] = r["ReceivedNS"]
    assert len(published) == windows * 2
    # Keep a complete recovery journal for one replica in each independently committed group.
    journals = []
    for shard in range(2):
        expected = oracle(run / "archive" / f"p{shard}-n0", span)
        for n in range(2 if degraded else 3):
            d = run / "archive" / f"p{shard}-n{n}"
            results = cold(cli, config, d, shard, n)
            assert results["roots"] == expected and len(expected) == windows
            journals.append(dict(partition=shard, node=n, **results))
            if n == 0:
                with gzip.open(dest / f"partition-{shard}.jsonl.gz", "wb") as z:
                    for f in sorted(d.glob("*.json")):
                        z.write(f.read_bytes())
    sample = work / (proto + "-incomplete")
    sample.mkdir()
    files = sorted((run / "archive/p0-n0").glob("*.json"))
    for p in files[:-1]:
        os.link(p, sample / p.name)
    missing = cold(cli, config, sample, 0, 0, False)
    assert "incomplete recovery" in missing
    return dict(
        protocol=proto,
        worker_processes=workers,
        active_archives_per_partition=2 if degraded else 3,
        active_windows_per_partition=windows,
        independent_partitions=2,
        native_slot_counts_per_partition=journals[0]["slots"],
        transactions_per_partition=journals[0]["transactions"],
        publications=len(published),
        commit_notifications=sum(len(v["commit"]) for v in seen.values()),
        durable_receipts=sum(len(v["durable"]) for v in seen.values()),
        cold_recoveries=journals,
        incomplete_archive_diagnostic=missing,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--span", type=int, default=256)
    ap.add_argument("--windows", type=int, default=4)
    ap.add_argument(
        "--degraded",
        action="store_true",
        help="withhold one archive per group and one lane of each replicated execution group",
    )
    a = ap.parse_args()
    if a.output.exists():
        raise ValueError("choose a new output directory")
    if not 1 <= a.windows <= 4:
        raise ValueError(
            "the fixed native Relay trial guarantees four application windows"
        )
    with tempfile.TemporaryDirectory(dir=a.output.parent) as tmp:
        work = Path(tmp).resolve()
        result = work / "results"
        result.mkdir()
        binary, cli = compile_nodes(a.source.resolve(), work)
        pricing = json.loads(subprocess.check_output([cli, "-calibrate-pricing"], cwd=BENCH))
        assert pricing["HashAlgorithm"] == "Keccak-256" and pricing["Committees"] == 10
        costs = pricing["Costs"]
        rows = []
        for proto in ("ours", "Porygon", "Folium"):
            rows.append(
                run(
                    a.source.resolve(),
                    binary,
                    cli,
                    work,
                    result,
                    proto,
                    a.span,
                    a.windows,
                    costs,
                    a.degraded,
                )
            )
        digests = {p["cold_recoveries"][0]["input_stream_sha256"] for p in rows}
        assert len(digests) == 1
        assert all(
            r["cold_recoveries"][0]["roots"] == rows[0]["cold_recoveries"][0]["roots"]
            for r in rows
        )
        (result / "summary.json").write_text(
            json.dumps(
                dict(revision=REVISION, input_stream_sha256=digests.pop(), runs=rows),
                indent=2,
            )
            + "\n"
        )
        result.rename(a.output)


if __name__ == "__main__":
    main()
