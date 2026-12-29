"""Run verified Folium endpoint finality with independent v1 consensus domains."""

import argparse
import base64
import csv
import gzip
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from Crypto.Hash import keccak

HERE = Path(__file__).resolve().parent
AUDIT = HERE.parent / "folium-audit"
sys.path.insert(0, str(AUDIT))
import physical
from overlay import adapt


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def owner(name, parts):
    return int(name[-8:], 16) % parts


def percentile(values):
    v = sorted(values)
    k = (len(v) - 1) * 0.95
    i = int(k)
    return v[i] + (k - i) * (v[min(i + 1, len(v) - 1)] - v[i])


def wait_ready(process, addr):
    host, port = addr.split(":")
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"role exited before listening on {addr}")
        try:
            with socket.create_connection((host, int(port)), 0.3):
                return
        except OSError:
            time.sleep(0.08)
    raise TimeoutError(addr)


def run_roles(src, binaries, work, case, parts, followers, period, quota, selected):
    ads = physical.reserve_addresses(parts * (followers + 4) + 2)
    count = parts * followers
    write(
        work / "history.json",
        dict(
            Partitions=parts,
            Workers=ads[:count],
            Observer=ads[-2],
            Source=str(src / "selectedTxs_300K.csv"),
            Case=case,
        ),
    )
    write(work / "native.json", {})
    cap = case["Batch"] * (parts if quota == "per-partition" else 1)
    write(
        work / "paramsConfig.json",
        dict(
            json.loads((src / "paramsConfig.json").read_text()),
            ExpDataRootDir="measures",
            ConsensusMethod=3,
            RelayWithMerkleProof=1,
            Block_Interval=period,
            BlockSize=cap,
            TotalDataSize=len(selected),
            UseBlocksizeInBytes=0,
            TxBatchSize=len(selected),
            InjectSpeed=case["Rate"],
            DatasetFile=str(work / "input.csv"),
            Delay=case["PropagationNS"] // 1_000_000,
            JitterRange=0,
            Bandwidth=case["LinkBPS"] // 8,
        ),
    )
    ips = {s: {n: ads[count + 4 * s + n] for n in range(4)} for s in range(parts)}
    ips[2147483647] = {0: ads[-1]}
    write(work / "ipTable.json", ips)
    for s in range(parts):
        write(
            work / f"order-{s}.json",
            [i for i, (a, b, v) in enumerate(selected) if owner(a, parts) == s],
        )
    roles = []

    def start(name, args):
        with (work / (name + ".log")).open("w") as f:
            p = subprocess.Popen(
                args, cwd=work, stdout=f, stderr=f, env=dict(os.environ, GOMAXPROCS="2")
            )
        roles.append((p, name))
        return p

    try:
        for g in range(count):
            start(f"f{g}", [binaries / "bench", "-folium-worker", str(g)])
        for g in range(count):
            wait_ready(roles[g][0], ads[g])
        wait_ready(
            start(
                "observer",
                [
                    binaries / "bench",
                    "native-app",
                    "observer",
                    "-addr",
                    ads[-2],
                    "-log",
                    "obs.jsonl",
                ],
            ),
            ads[-2],
        )

        def native(name, args):
            return start(name, [binaries / "v1", "-S", str(parts), "-N", "4", *args])

        for s in range(parts):
            for n in range(4):
                native(f"s{s}n{n}", ["-s", str(s), "-n", str(n)])
        for s in range(parts):
            for n in range(4):
                wait_ready(roles[count + 1 + 4 * s + n][0], ips[s][n])
        supervisor = native("supervisor", ["-c"])
        deadline = time.monotonic() + 300
        while supervisor.poll() is None:
            for p, name in roles:
                if p.poll() not in (None, 0):
                    raise RuntimeError(f"{name} exited {p.returncode}")
            if time.monotonic() > deadline:
                raise TimeoutError("native consensus did not drain")
            time.sleep(0.25)
        if supervisor.returncode:
            raise RuntimeError("supervisor failed")
        for p, name in roles[count + 1 : -1]:
            if p.wait(timeout=15):
                raise RuntimeError(name)
    except BaseException:
        for _, name in roles:
            log = (work / (name + ".log")).read_text(errors="replace")
            if "panic:" in log:
                print(name, log[log.index("panic:") :][:650], file=sys.stderr)
        raise
    finally:
        for p, _ in roles:
            if p.poll() is None:
                p.terminate()
        for p, _ in roles:
            p.wait()
    for g in range(count):
        subprocess.run(
            [binaries / "bench", "-folium-recover", str(g)],
            cwd=work,
            check=True,
            stdout=subprocess.DEVNULL,
        )


def audit(binaries, work, dest, selected, case, parts, followers, period, quota):
    with (work / "dispatch.csv").open() as f:
        dispatch = {int(i): int(t) for i, t in csv.reader(f)}
    assert set(dispatch) == set(range(len(selected)))
    events = (work / "obs.jsonl").read_bytes()
    verified = subprocess.run(
        [binaries / "bench", "native-app", "verify-receipts"],
        input=events,
        check=True,
        capture_output=True,
    )
    assert json.loads(verified.stdout) == len(events.splitlines())
    votes = defaultdict(lambda: defaultdict(dict))
    published, identities = {}, {}
    for line in events.splitlines():
        e = json.loads(line)
        a = e["Ack"]
        key = (a["Partition"], a["Height"])
        assert a["RelayDomain"] and 0 <= key[0] < parts
        dig = (a["ContentID"], a["NativeDigest"])
        assert identities.setdefault(key, dig) == dig
        v = votes[key]
        bucket = v[a["Kind"]]
        assert a["Node"] not in bucket
        bucket[a["Node"]] = e["ReceivedNS"]
        release = (
            key not in published and len(v["commit"]) >= 3 and len(v["durable"]) >= 2
        )
        assert e["Published"] == release
        if release:
            published[key] = e["ReceivedNS"]
    stages = defaultdict(dict)
    audited = set()
    starts = {}
    total_cap = case["Batch"] * (parts if quota == "per-partition" else 1)
    sizes = []
    for s in range(parts):
        path = dest / f"blocks-{s}.jsonl.gz"
        with gzip.open(path, "wb") as f:
            for p in sorted((work / f"archive-{s}-0").glob("*.json")):
                line = p.read_bytes()
                entry = json.loads(line)
                h = entry["Height"]
                key = (s, h)
                for n in (1, 2):
                    copy = json.loads((work / f"archive-{s}-{n}" / p.name).read_bytes())
                    assert copy["Data"] == entry["Data"]
                body = json.loads(base64.b64decode(entry["Data"]))
                b = base64.b64decode(body["Block"])
                assert keccak.new(digest_bits=256, data=b).digest() == base64.b64decode(
                    identities[key][0]
                )
                assert 0 < len(body["Txs"]) <= (total_cap + parts - 1 - s) // parts
                sizes.append(len(body["Txs"]))
                audited.add(key)
                f.write(line)
                for t in body["Txs"]:
                    i = t["Index"]
                    relay = t.get("Relayed", False)
                    a, b, value = selected[i]
                    assert (a, b, value) == (
                        t["From"],
                        t["To"],
                        int.from_bytes(base64.b64decode(t["Value"] or ""), "big"),
                    )
                    assert (
                        owner(b if relay else a, parts) == s and relay not in stages[i]
                    )
                    stages[i][relay] = key
        replay = json.loads(
            subprocess.check_output(
                [
                    binaries / "replay",
                    path,
                    str(followers),
                    str(parts),
                    str(s),
                    work / "input.csv",
                    *(["--sender-nonce"] if case.get("Causal") else []),
                ]
            )
        )
        for b in replay["Blocks"]:
            starts[s, b["Height"]] = b["StartNS"]
        write(dest / f"replay-{s}.json", replay)
    assert (
        set(published) == audited
        and len(stages) == len(selected)
        and set(starts) == audited
    )
    with gzip.open(dest / "receipts.jsonl.gz", "wb") as f:
        f.write(events)
    lat, source_lat, cross_lat, local_lat = [], [], [], []
    src_end = last = 0
    with gzip.open(dest / "transactions.csv.gz", "wt") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "index",
                "source_partition",
                "source_height",
                "destination_partition",
                "destination_height",
                "dispatched_ns",
                "source_published_ns",
                "destination_published_ns",
                "completed_ns",
            ]
        )
        for i, (a, b, _) in enumerate(selected):
            cross = owner(a, parts) != owner(b, parts)
            stage = stages[i]
            assert set(stage) == ({False, True} if cross else {False})
            source = stage[False]
            target = stage.get(True, source)
            if cross:
                assert starts[target] >= votes[source]["commit"][0]
            sp, dp = published[source], published[target]
            end = max(sp, dp)
            t = dispatch[i]
            assert t <= starts[source] <= sp <= end
            w.writerow([i, *source, *target, t, sp, dp, end])
            delay = (end - t) / 1e6
            lat.append(delay)
            (cross_lat if cross else local_lat).append(delay)
            source_lat.append((sp - t) / 1e6)
            last = max(last, end)
            src_end = max(src_end, sp)
    n = len(selected)
    first = min(dispatch.values())
    return dict(
        offset=case["Offset"],
        batch=case["Batch"],
        cross_percent=case.get("CrossPercent", 100),
        partitions=parts,
        followers_per_partition=followers,
        period_ms=period,
        quota=quota,
        original_transactions=n,
        remote_transactions=len(cross_lat),
        included_transfers=sum(sizes),
        nonempty_blocks=len(sizes),
        source_only_tps=n * 1e9 / (src_end - first),
        raw_tps=n * 1e9 / (last - first),
        source_only_p95_ms=percentile(source_lat),
        p95_ms=percentile(lat),
        cross_p95_ms=percentile(cross_lat) if cross_lat else None,
        local_p95_ms=percentile(local_lat) if local_lat else None,
        actual_dispatch_tps=(n - 1) * 1e9 / (max(dispatch.values()) - first),
        verified_followers=parts * followers,
        input_sha256=hashlib.sha256((work / "input.csv").read_bytes()).hexdigest(),
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument(
        "--suite",
        choices=[
            "full",
            "primary",
            "controls",
            "equal-roles",
            "small-clock",
            "matrix",
            "pilot",
        ],
        default="primary",
    )
    ap.add_argument("--build", type=Path)
    opt = ap.parse_args()
    src = opt.source.resolve()
    out = opt.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((HERE / "native-build.json").read_text())
    for name, expected in manifest["upstream_sha256"].items():
        if hashlib.sha256((src / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"v1 source differs from pinned input: {name}")
    assert (
        hashlib.sha256((src / "selectedTxs_300K.csv").read_bytes()).hexdigest()
        == json.loads((HERE.parent / "run-20261129/manifest.json").read_bytes())[
            "dataset_sha256"
        ]
    )
    cases = json.loads((HERE.parent / "mixed/cases.json").read_text())
    large = next(
        c
        for c in json.loads((AUDIT / "clock-cases.json").read_text())
        if c["Batch"] == 2560 and c["Inflight"] == 8
    )
    mid = [c for c in cases if c["Batch"] == 512 and c["CrossPercent"] == 50]
    workloads = [(c, 10, 3, 100, "aggregate") for c in mid] + [
        (dict(large, Offset=o), 10, 3, 100, "aggregate") for o in (0, 61440, 122880)
    ]
    if opt.suite == "pilot":
        workloads = workloads[:1]
    controls = [(c, 1, 3, 100, "aggregate") for c, _, _, _, _ in workloads]
    controls += [
        (c, 10, f, 100, q)
        for c in [mid[0], large]
        for f, q in [(1, "aggregate"), (3, "per-partition")]
    ]
    controls += [
        (c, 10, 3, 100, "aggregate")
        for c in cases
        if c["Offset"] == 0
        and (c["Batch"], c["CrossPercent"]) in [(128, 50), (512, 0), (512, 100)]
    ]
    if opt.suite == "controls":
        workloads = controls
    if opt.suite == "full":
        workloads = [
            ctrl for pair in zip(controls[:6], workloads) for ctrl in pair
        ] + controls[6:]
    if opt.suite == "equal-roles":
        # Four voters and ten followers, or two groups of four voters and three followers.
        workloads = [
            (c, s, f, 100, "aggregate")
            for i, c in enumerate([*mid, large])
            for s, f in ([(1, 10), (2, 3)] if i % 2 == 0 else [(2, 3), (1, 10)])
        ]
    if opt.suite == "small-clock":
        workloads = [
            (c, 1, 3, 100, "aggregate")
            for c in cases
            if c["Batch"] == 128 and c["CrossPercent"] == 50
        ]
    if opt.suite == "matrix":
        workloads = [(c, 10, 3, 100, "aggregate") for c in cases]
    with tempfile.TemporaryDirectory(prefix="folium-domains-") as tmp:
        tmp = Path(tmp)
        binaries = opt.build.resolve() if opt.build else tmp
        binaries.mkdir(parents=True, exist_ok=True)
        if not (binaries / "v1").exists():
            physical.build(src, binaries, adapt)
        subprocess.run(
            ["go", "build", "-overlay", binaries / "keccak.json", "-o", binaries / "replay", AUDIT / "recover_block.go"],
            cwd=src,
            check=True,
        )
        for c, s, f, ms, q in workloads:
            name = f"b{c['Batch']}-x{c.get('CrossPercent', 100)}-o{c['Offset']}-s{s}-f{f}-{q}"
            if (out / name / "summary.json").exists():
                continue
            print(name, flush=True)
            work = tmp / name
            work.mkdir()
            staging = work / "result"
            staging.mkdir()
            selected = physical.choose(src / "selectedTxs_300K.csv", c, work)
            run_roles(src, binaries, work, c, s, f, ms, q, selected)
            summary = audit(binaries, work, staging, selected, c, s, f, ms, q)
            write(staging / "summary.json", summary)
            write(staging / "case.json", c)
            staging.rename(out / name)
            shutil.rmtree(work)
            print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
