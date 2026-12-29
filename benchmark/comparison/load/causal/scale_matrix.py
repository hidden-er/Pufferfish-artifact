"""Matched publication workloads. Generate parameters without loading archived results."""
from collections import Counter

HASH_ALGORITHM = "Keccak-256"
SIZES = (4, 8, 16, 32)
MEMBERS = (4, 7, 10)
TOPOLOGIES = ((16, 4), (4, 4), (8, 4), (32, 4), (16, 7), (16, 10))
RATIOS = (0, 25, 50, 75, 100)
# 300,000 eligible rows. At m=32 adjacent 120,000-row segments
# overlap by 30,000 rows each. Smaller runs have disjoint segments.
OFFSETS = (0, 90000, 180000)
PER_COMMITTEE = 625
WEAK_WINDOWS = 6
WEAK_OFFSETS = OFFSETS
HISTORY_CAPACITY = 2000
WINDOWS = (256, 512, 1024, 2048, 4096, 8192, 10000)
PROTOCOLS = ("ours", "Porygon", "Folium")
PATTERNS = {"history": "history", "uniform": "spread-prefix", "hot": "two-prefix"}


def weak_config(m, workload, segment):
    batch = PER_COMMITTEE * m
    total = WEAK_WINDOWS * batch
    return dict(Offset=WEAK_OFFSETS[segment], Total=total, HistorySpan=total,
                WorkerHosts=m, FoliumFollowers=m, Batch=batch, Rate=9375*m,
                AccountPairs=512*m, TaskCapacity=HISTORY_CAPACITY if workload == "history" else batch)


def matrix(smoke=False):
    window, limit = (1024, 200) if smoke else (10000, HISTORY_CAPACITY)
    total = 2048 if smoke else WEAK_WINDOWS * window
    sizes = (256, 512, window) if smoke else WINDOWS
    repeats = 1 if smoke else 3
    jobs = []

    def add(name, group, workload="history", m=16, c=4, batch=window,
            capacity=None, ratio=None, protocol="", **extra):
        cfg = dict(
            Causal=True, SharedRanges=True, NativeChain=True, SameSlotRelease=True,
            NonceRoutePrefix=True, FoliumAtProposal=True, FoliumCommitArchive=True,
            FoliumContract=True, ReplicaConfirmations=True, SenderNonce=True, OCState=True,
            Retry="retry", Cost="p50", CPUFactor=1, LinkBPS=10**9,
            StorageBPS=25*10**9, PropagationNS=20_000_000, SlotPeriodNS=100_000_000,
            Inflight=8, Rate=150_000, Record=True, ResourceDetail=True,
            AccountPairs=8192, WorkerHosts=m, FoliumFollowers=m, Offset=OFFSETS[seg],
            Total=total, HistorySpan=total, Batch=batch, TaskCapacity=capacity or batch,
            Pattern=PATTERNS[workload],
            CrossPercent=(-1 if workload == "history" else 100) if ratio is None else ratio,
            **extra,
        )
        if group == "weak":
            cfg.update(weak_config(m, workload, seg))
        if not smoke:
            cfg.update(Total=WEAK_WINDOWS*cfg["Batch"], HistorySpan=WEAK_WINDOWS*cfg["Batch"])
            if cfg["Offset"] + cfg["HistorySpan"] > 300_000:
                raise ValueError(f"trace range exceeded: {name}")
        if cfg["TaskCapacity"] * m < cfg["Batch"] or c > m:
            raise ValueError(f"infeasible task plan: {name}")
        job = dict(label=name, group=group, segment=seg, repeat=rep,
                   m=m, c=c, workload=workload, protocol=protocol, config=cfg)
        if not smoke and (group == "cap" or (group == "main" and workload != "history")):
            if any(cfg[k] != v for k, v in weak_config(m, workload, seg).items()):
                raise ValueError(f"inconsistent main and weak workloads: {name}")
            job["weak_point"] = True
        jobs.append(job)

    for seg in range(len(OFFSETS)):
        for rep in range(repeats):
            suffix = f"s{seg}-r{rep}"
            # Time the two arms in adjacent, single-protocol processes.
            reverse = (rep+seg) % 2
            for q in ((limit, window) if reverse else (window, limit)):
                add(f"history-{suffix}-q{q}", "main" if q == window else "cap",
                    capacity=q, protocol="ours")
                add(f"reference-{suffix}-q{q}", "reference", capacity=q,
                    protocol="ours", Grouping="components")
                if reverse:
                    jobs[-2], jobs[-1] = jobs[-1], jobs[-2]
            for proto in PROTOCOLS[1:]:
                add(f"history-{suffix}-q{window}-{proto}", "main", protocol=proto)
            for w in (("hot", "uniform") if reverse else ("uniform", "hot")):
                add(f"{w}-{suffix}", "main", w)
            if not smoke:
                for m in SIZES:
                    if m == 16:
                        # The paired q=2,000 observation supplies Pufferfish.
                        # Both synthetic points reuse all three main observations.
                        for proto in PROTOCOLS[1:]:
                            add(f"weak-history-{suffix}-m{m}-{proto}", "weak", m=m, protocol=proto)
                        continue
                    for w in PATTERNS:
                        add(f"weak-{w}-{suffix}-m{m}", "weak", w, m=m)
            add(f"late-{suffix}", "late", protocol="ours", PrepareAfterCommit=True)

        rep = 0
        for b in sizes[:-1]:
            add(f"window-s{seg}-b{b}", "window", batch=b)
        if seg:
            for w in PATTERNS:
                add(f"fitted-{w}-s{seg}", "fitted", w, protocol="Folium", FoliumTrainedRanges=True)
        add(f"hashed-s{seg}", "hash-order", "hot", protocol="ours", LedgerHashOrder=True)
        # The 100% point is already in the main matrix. Reuse its raw cell.
        for ratio in RATIOS[:-1]:
            add(f"ratio-s{seg}-x{ratio}", "ratio", "uniform", ratio=ratio)
        if smoke:
            for m in SIZES:
                add(f"scale-history-s{seg}-m{m}", "scale", m=m, batch=800, capacity=limit)
                if m != 16:
                    for w in ("uniform","hot"):
                        add(f"scale-{w}-s{seg}-m{m}", "scale", w, m=m)
        for c in MEMBERS[1:]:
            for w in PATTERNS:
                add(f"members-{w}-s{seg}-c{c}", "members", w, c=c, protocol="ours")
        if not smoke or not seg:
            for b in ((512,) if smoke else (512, 2560, 10000)):
                add(f"native-s{seg}-b{b}", "native", batch=b, protocol="Folium")

    if len(set(j["label"] for j in jobs)) != len(jobs):
        raise ValueError("duplicate cell label")
    jobs.sort(key=lambda j: (TOPOLOGIES.index((j["m"], j["c"])), j["group"] != "native"))
    return dict(
        version=5, mode="smoke" if smoke else "full", offsets=OFFSETS, repeats=repeats,
        window=window, windows=sizes, total=total, rate=150000, capacity=limit,
        weak_offsets=WEAK_OFFSETS, weak_windows=WEAK_WINDOWS, hash_algorithm=HASH_ALGORITHM,
        placement=dict(transfers_per_task=64 if smoke else 1024,
                       chain_depths=[1,2,4,8,16], layouts=["clustered","mixed","scattered"],
                       Samples=2 if smoke else 24, Warmups=1 if smoke else 3,
                       link_bps=10**9, storage_link_bps=25*10**9, propagation_ns=20_000_000),
        counts=dict(Counter(j["group"] for j in jobs)), jobs=jobs,
    )

