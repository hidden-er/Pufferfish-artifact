"""Legacy one-chain ownership control and pinned v1 build helpers.

The canonical MPT and independent consensus deployment use folium-sharding/experiment.py.
"""

import argparse
import base64
from collections import defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from Crypto.Hash import keccak

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[2]
sys.path.insert(0, str(BENCH / "comparison/blockemulator"))
sys.path.insert(0, str(HERE.parent / "causal"))
from keccak_overlay import keccak_overlay
from live.run import reserve_addresses, ready

PINS = {
    "core/txpool.go": "8c704fa2d3374a2f20d9545980d400e04ea656b331acc365ad6aa188e9196047",
    "consensus_shard/pbft_all/pbft.go": "98fd4e6d690a4c16cd9bd2d521957112623e5d67867e453655c5648079e2c898",
    "chain/blockchain.go": "966610c7b494199aaf09f9fe7976d02bc8f7f6b6894f9ee137218502abd348b5",
    "consensus_shard/pbft_all/pbftInside_module.go": "2019584dfb9e70a5aeec9a759d48f89f4cbd67271eb7900d1decbbf229fb97dc",
    "supervisor/committee/committee_relay.go": "21e3525e947a86a19150e65c47e32a640402808099d32b7b76575de4a530bf94",
}
# Index is the native injector nonce assigned in input order. The actual account
# nonce is maintained independently by its state owner.
FIELDS = "make([]audit.HistoricalTransfer,len(txs));for i,t:=range txs{items[i]=audit.HistoricalTransfer{From:t.Sender,To:t.Recipient,Value:t.Value.Bytes(),Index:t.Nonce}}"


def build(source, work, adapt=None):
    lib = work / "lib"
    lib.mkdir()
    # The shared simulator imports a local subpackage. Mirror the module
    # boundary inside the temporary native build as well.
    shutil.copytree(
        BENCH / "takeover", lib / "takeover", ignore=shutil.ignore_patterns("*_test.go")
    )
    for p in BENCH.glob("*.go"):
        if not p.name.endswith("_test.go"):
            (lib / p.name).write_text(
                p.read_text()
                .replace("package main", "package liveaudit", 1)
                .replace('"vldb2027/benchmark/', '"local.test/foliumnative/')
            )
    (lib / "go.mod").write_text(
        (BENCH / "go.mod")
        .read_text()
        .replace("vldb2027/benchmark", "local.test/foliumnative", 1)
    )
    mod = work / "native.mod"
    mod.write_text(
        (source / "go.mod").read_text()
        + f"\nrequire local.test/foliumnative v0.0.0\nreplace local.test/foliumnative => {lib}\n"
    )
    shutil.copy(source / "go.sum", mod.with_suffix(".sum"))
    changes = keccak_overlay(source, work)
    for name, sha in PINS.items():
        p = source / name
        data = p.read_bytes()
        assert hashlib.sha256(data).hexdigest() == sha
        s = data.decode()
        if name == "core/txpool.go":
            # TcpDial spawns a goroutine per microbatch. Release the contiguous
            # ingress prefix under the existing pool lock to preserve CSV order.
            s = s.replace(
                "type TxPool struct {",
                "type TxPool struct {\n nextInput uint64\n pendingInputs map[uint64]*Transaction",
            )
            start = s.index(
                "for _, tx := range txs", s.index("func (txpool *TxPool) AddTxs2Pool(")
            )
            end = s.index("\n}", start)
            s = (
                s[:start]
                + """if txpool.pendingInputs == nil {
                txpool.pendingInputs = make(map[uint64]*Transaction)
            }
            for _,tx := range txs {
                if tx.Nonce < txpool.nextInput || txpool.pendingInputs[tx.Nonce] != nil { panic("duplicate historical input") }
                if tx.Time.IsZero() { tx.Time=time.Now() }
                txpool.pendingInputs[tx.Nonce]=tx
            }
            for {
                tx := txpool.pendingInputs[txpool.nextInput]
                if tx == nil { break }
                txpool.TxQueue=append(txpool.TxQueue,tx)
                delete(txpool.pendingInputs,txpool.nextInput)
                txpool.nextInput++
            }"""
                + s[end:]
            )
        elif name.startswith("chain/"):
            s = s.replace("import (", 'import (\n audit "local.test/foliumnative"')
            a = s.index(
                "rt := bc.GetUpdateStatusTrie(txs)",
                s.index("func (bc *BlockChain) GenerateBlock("),
            )
            s = s[:a] + s[a:].replace(
                "rt := bc.GetUpdateStatusTrie(txs)",
                "items:="
                + FIELDS
                + "\nrt:=common.BytesToHash(audit.HistoricalExecute(bh.Number,items))",
                1,
            )
            a = s.index("// if the treeRoot is existed")
            b = s.index("bc.CurrentBlock = b", a)
            s = s[:a] + s[b:]
            a = s.index("if string", s.index("func (bc *BlockChain) IsValidBlock"))
            s = (
                s[:a]
                + 'if !bytes.Equal(b.Hash,b.Header.Hash()){return errors.New("invalid header hash")}\n'
                + s[a:]
            )
            if '"errors"' not in s:
                s = s.replace("import (", 'import (\n "errors"')
        elif name.endswith("/pbft.go"):
            # v1 starts commit handlers in goroutines. Its stop handler can close
            # the database during the final empty block; let process exit release it.
            assert s.count("p.closePbft()") == 1
            s = s.replace(
                "p.closePbft()",
                "// All observed data blocks already have durable receipts.",
            )
        elif name.startswith("consensus"):
            s = s.replace("import (", 'import (\n audit "local.test/foliumnative"')
            old = "rphm.pbftNode.CurChain.AddBlock(block)"
            assert s.count(old) == 1
            s = s.replace(
                old,
                old
                + "\n txs:=block.Body; items:="
                + FIELDS
                + "\n audit.HistoricalCommit(block.Header.Number,int(rphm.pbftNode.NodeID),items,r.Msg.Content,block.Header.StateRoot,cmsg.Digest)",
            )
        else:
            # One open-loop clock for the whole trial. Record each actual dispatch,
            # including OS scheduling and any late calls by the v1 injector.
            s = s.replace("import (", 'import (\n "fmt"\n "bufio"')
            s = s.replace('"blockEmulator/utils"', "")
            a = s.index("func (rthm *RelayCommitteeModule) txSending(")
            b = s.index("func (rthm *RelayCommitteeModule) MsgSendingControl", a)
            s = (
                s[:a]
                + """func (rthm *RelayCommitteeModule) txSending(txlist []*core.Transaction) {
              f,e:=os.Create("dispatch.csv");if e!=nil{panic(e)};defer f.Close()
              w:=bufio.NewWriter(f);defer w.Flush();first:=time.Now()
              for start:=0;start<len(txlist);start+=32 {
                end:=start+32;if end>len(txlist){end=len(txlist)}
                tx:=txlist[start:end];it:=message.InjectTxs{Txs:tx,ToShardID:0}
                data,e:=json.Marshal(it);if e!=nil{panic(e)}
                time.Sleep(time.Until(first.Add(time.Duration(int64(start)*1000000000/int64(params.InjectSpeed)))))
                stamp:=time.Now().UnixNano()
                networks.TcpDial(message.MergeMessage(message.CInject,data),rthm.IpNodeTable[0][0])
                for _,t:=range tx{fmt.Fprintf(w,"%d,%d\\n",t.Nonce,stamp)}
              }
            }
            """
                + s[b:]
            )
        if adapt is not None:
            s = adapt(name, s)
        dst = work / p.name
        dst.write_text(s)
        changes[str(p)] = str(dst)
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": changes}))
    app = work / "v1"
    cli = work / "bench"
    subprocess.run(
        [
            "go",
            "build",
            "-mod=mod",
            "-modfile",
            mod,
            "-overlay",
            overlay,
            "-o",
            app,
            ".",
        ],
        cwd=source,
        check=True,
    )
    subprocess.run(["go", "build", "-o", cli, "."], cwd=BENCH, check=True)
    return app, cli


def choose(source, case, work):
    # Official mixed report contains independently checked CSV row numbers.
    ids = None
    if case.get("CrossPercent") is not None:
        with gzip.open(HERE.parent / "mixed/run-20261129/cells.jsonl.gz", "rt") as f:
            for line in f:
                d = json.loads(line)
                c = d["Config"]
                if (
                    c["Offset"] == case["Offset"]
                    and c["CrossPercent"] == case["CrossPercent"]
                    and c["Batch"] == case["Batch"]
                ):
                    ids = set(d["Mixed"]["SourceRows"][: case["Total"]])
                    break
        assert ids and len(ids) == case["Total"]
    selected = []
    skip = case["Offset"]
    with source.open() as f, (work / "input.csv").open("w") as out:
        wr = csv.writer(out)
        for i, row in enumerate(csv.reader(f)):
            if ids is not None:
                if i not in ids:
                    continue
            else:
                if (
                    len(row) < 9
                    or row[6:8] != ["0", "0"]
                    or any(len(row[j]) != 42 for j in (3, 4))
                ):
                    continue
                if int(row[3][-8:], 16) % 10 == int(row[4][-8:], 16) % 10:
                    continue
                if skip:
                    skip -= 1
                    continue
            wr.writerow(row)
            selected.append((row[3][2:].lower(), row[4][2:].lower(), int(row[8])))
            if len(selected) == case["Total"]:
                break
    assert len(selected) == case["Total"]
    return selected


def trial(source, app, cli, work, dest, case, followers, period):
    work.mkdir()
    dest.mkdir()
    data = source / "selectedTxs_300K.csv"
    selected = choose(data, case, work)
    ads = reserve_addresses(followers + 6)
    cfg = dict(
        Workers=ads[:followers], Observer=ads[followers], Source=str(data), Case=case
    )
    (work / "history.json").write_text(json.dumps(cfg))
    (work / "native.json").write_text("{}")
    native = json.loads((source / "paramsConfig.json").read_bytes())
    native.update(
        ExpDataRootDir="measures",
        ConsensusMethod=3,
        Block_Interval=period,
        BlockSize=case["Batch"],
        TotalDataSize=case["Total"],
        UseBlocksizeInBytes=0,
        TxBatchSize=case["Total"],
        InjectSpeed=case["Rate"],
        DatasetFile=str(work / "input.csv"),
        Delay=20,
        JitterRange=0,
        Bandwidth=125000000,
    )
    (work / "paramsConfig.json").write_text(json.dumps(native))
    (work / "ipTable.json").write_text(
        json.dumps(
            {0: {i: ads[followers + 1 + i] for i in range(4)}, 2147483647: {0: ads[-1]}}
        )
    )
    roles = []
    logs = []

    def start(args):
        f = (work / f"role-{len(roles)}.log").open("w")
        logs.append(f)
        p = subprocess.Popen(args, cwd=work, stdout=f, stderr=f)
        roles.append(p)
        return p

    try:
        for g in range(followers):
            ready(start([cli, "-folium-worker", str(g)]), ads[g])
        ready(
            start(
                [
                    cli,
                    "native-app",
                    "observer",
                    "-addr",
                    ads[followers],
                    "-log",
                    "obs.jsonl",
                ]
            ),
            ads[followers],
        )
        nodes = [
            start([app, "-S", "1", "-N", "4", *role])
            for role in [["-c"]] + [["-s", "0", "-n", str(i)] for i in range(4)]
        ]
        end = time.monotonic() + 145
        while (
            nodes[0].poll() is None
            and all(n.poll() in (None, 0) for n in nodes)
            and time.monotonic() < end
        ):
            time.sleep(0.12)
        for n in nodes:
            if n.wait(timeout=6) != 0:
                raise RuntimeError("native node exited")
    except BaseException:
        for f in sorted(work.glob("*.log")):
            t = f.read_text(errors="replace")
            if "panic:" in t:
                print(t[t.index("panic:") :][:800], file=sys.stderr)
        raise
    finally:
        for p in roles:
            if p.poll() is None:
                p.terminate()
        for p in roles:
            p.wait()
        for f in logs:
            f.close()
    dispatch = dict(
        (int(i), int(t)) for i, t in csv.reader((work / "dispatch.csv").open())
    )
    events = (work / "obs.jsonl").read_bytes()
    n = json.loads(
        subprocess.run(
            [cli, "native-app", "verify-receipts"],
            input=events,
            capture_output=True,
            check=True,
        ).stdout
    )
    assert n == len(events.splitlines())
    seen = defaultdict(lambda: defaultdict(set))
    pub = {}
    ids = {}
    rows = []
    heights = []
    for line in events.splitlines():
        e = json.loads(line)
        a = e["Ack"]
        k = a["Height"]
        v = (a["ContentID"], a["NativeDigest"])
        assert ids.setdefault(k, v) == v
        voters = seen[k][a["Kind"]]
        assert a["Node"] not in voters
        voters.add(a["Node"])
        eligible = (
            len(seen[k]["commit"]) >= 3
            and len(seen[k]["durable"]) >= 2
            and k not in pub
        )
        assert eligible == e["Published"]
        if eligible:
            pub[k] = e["ReceivedNS"]
    for path in sorted((work / "archive-0").glob("*.json")):
        line = json.loads(path.read_bytes())
        h = line["Height"]
        entry = json.loads(base64.b64decode(line["Data"]))
        b = base64.b64decode(entry["Block"])
        assert keccak.new(digest_bits=256, data=b).digest() == base64.b64decode(ids[h][0])
        for copy in [1, 2]:
            e = json.loads((work / f"archive-{copy}" / path.name).read_bytes())
            assert e["Data"] == line["Data"]
        batch = entry["Txs"]
        for tx in batch:
            i = tx["Index"]
            assert selected[i] == (
                tx["From"],
                tx["To"],
                int.from_bytes(base64.b64decode(tx["Value"] or ""), "big"),
            )
            rows.append([i, h, dispatch[i], pub[h]])
        heights.append([h, len(batch), entry["Root"], pub[h]])
    assert sorted(r[0] for r in rows) == list(range(len(selected))) and len(pub) == len(
        heights
    )
    with gzip.open(dest / "receipts.jsonl.gz", "wb") as f:
        f.write(events)
    with gzip.open(dest / "transactions.csv.gz", "wt") as f:
        w = csv.writer(f)
        w.writerow(["index", "height", "dispatched_ns", "published_ns"])
        w.writerows(rows)
    with gzip.open(dest / "blocks.jsonl.gz", "wb") as f:
        for p in sorted((work / "archive-0").glob("*.json")):
            f.write(p.read_bytes())
    (dest / "config.json").write_text(
        json.dumps(dict(case=case, followers=followers, period_ms=period), indent=2)
    )
    # Reopen the final LevelDB root on every stopped follower in a fresh process.
    for g in range(followers):
        subprocess.run(
            [cli, "-folium-recover", str(g)], cwd=work, check=True, capture_output=True
        )
    lats = sorted((end - beg) / 1e6 for _, _, beg, end in rows)
    k = 0.95 * (len(lats) - 1)
    i = int(k)
    return dict(
        followers=followers,
        period_ms=period,
        offset=case["Offset"],
        blocks=heights,
        count=len(rows),
        raw_drained_tps=len(rows) * 1e9 / (max(pub.values()) - min(dispatch.values())),
        raw_p95_ms=lats[i] + (k - i) * (lats[min(i + 1, len(lats) - 1)] - lats[i]),
        cold_state_owners_checked=followers,
    )


def main():
    p = argparse.ArgumentParser()
    p.add_argument("source", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--pilot", action="store_true")
    p.add_argument("--full-cross", action="store_true")
    a = p.parse_args()
    src = a.source.resolve()
    dest = a.output.resolve()
    if dest.exists():
        raise ValueError("choose a new destination")
    cases = [
        r
        for r in json.loads((HERE.parent / "mixed/cases.json").read_bytes())
        if r["CrossPercent"] == 50 and r["Batch"] == 512
    ]
    if a.full_cross:
        template = next(
            r
            for r in json.loads((HERE / "clock-cases.json").read_bytes())
            if r["Batch"] == 2560 and r["Inflight"] == 8
        )
        cases = [dict(template, Offset=o) for o in (0, 61440, 122880)]
    expected = json.loads((HERE.parent / "run-20261129/manifest.json").read_bytes())[
        "dataset_sha256"
    ]
    assert (
        hashlib.sha256((src / "selectedTxs_300K.csv").read_bytes()).hexdigest()
        == expected
    )
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp)
        out = work / "result"
        out.mkdir()
        app, cli = build(src, work)
        summary = []
        oracle = work / "replay"
        subprocess.run(
            ["go", "build", "-overlay", work / "keccak.json", "-o", oracle, HERE / "recover_block.go"],
            cwd=src,
            check=True,
        )
        for case in cases[:1] if a.pilot else cases:
            for f, period in (
                [(3, 100)]
                if a.pilot
                else (
                    [(10, 100), (10, 250)]
                    if a.full_cross
                    else [(3, 100), (10, 100), (10, 250)]
                )
            ):
                name = f"offset-{case['Offset']}-f{f}-p{period}"
                print(name, flush=True)
                summary.append(
                    trial(src, app, cli, work / name, out / name, case, f, period)
                )
                (out / name / "replay.json").write_bytes(
                    subprocess.check_output(
                        [oracle, out / name / "blocks.jsonl.gz", str(f)]
                    )
                )
        (out / "summary.json").write_text(json.dumps(summary, indent=2))
        out.rename(dest)


if __name__ == "__main__":
    main()
