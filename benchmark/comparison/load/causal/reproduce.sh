#!/usr/bin/env bash
# Regenerate the three linked archives on a Linux host.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1 GOMAXPROCS=4 CUDA_VISIBLE_DEVICES=""
C=$(cd -- "$(dirname -- "$0")" && pwd)
B=$(cd "$C/../../.." && pwd)
V1=$(cd "${1:?provide the BlockEmulator checkout}" && pwd)
mkdir -p "${2:?provide an output directory}"
OUT=$(cd "$2" && pwd)
ID=${3:?provide a run identifier}
[[ "$ID" =~ ^[A-Za-z0-9_-]+$ ]] || exit 2
FORMAL="$OUT/formal-$ID"
EQUAL="$OUT/equal-$ID"
FULL="$OUT/full-report-$ID"
seal() {
    ( cd "$1"
      find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z |
          xargs -0 sha256sum > SHA256SUMS
      sha256sum --quiet -c SHA256SUMS )
}

# Never mix incomplete cells from different calibrations.
if [[ ! -e "$FORMAL" ]]; then
    python3 -B "$C/scale_run.py" "$V1" "$FORMAL"
fi
if [[ ! -e "$FORMAL/SHA256SUMS" ]]; then
    echo "Serial replay and formal aggregation"
    python3 -B - "$FORMAL" <<'PY'
from pathlib import Path
import json, sys
status = json.loads((Path(sys.argv[1]) / "progress.json").read_text())
if status["state"] != "done" or status["done"] != status["total"]:
    raise ValueError("Wait for the full matrix to finish or start a new run")
PY
    scratch=$(mktemp -d "$OUT/summary.XXXXXXXX")
    python3 -B "$C/formal_summary.py" "$FORMAL" "$scratch" --trace "$V1/selectedTxs_300K.csv"
    python3 -B - "$FORMAL" "$scratch" "$V1" <<'PY'
import csv, hashlib, json, sys
from pathlib import Path
base, scratch, source = map(Path, sys.argv[1:])
plan = json.loads((base / "matrix.json").read_text())
env = json.loads((base / "environment.json").read_text())
checks = json.loads((scratch / "verification.json").read_text())
intervals = {}
for job in plan["jobs"]:
    if job["group"] != "weak" and not job.get("weak_point"):
        continue
    c = job["config"]
    begin = c["Offset"]
    intervals.setdefault(job["m"], set()).add((begin, begin + c["Total"]))
with (source / "selectedTxs_300K.csv").open() as f:
    rows = sum(1 for _ in csv.reader(f))
end = max(b for windows in intervals.values() for _, b in windows)
if end > rows:
    raise ValueError("A segment exceeds the input trace")
summary = dict(rows=rows, offsets=plan["offsets"], counts=plan["counts"], jobs=len(plan["jobs"]),
               observations=checks["observations"], weak=checks["weak_observations"], max_end=end,
               intervals={m: sorted(windows) for m, windows in sorted(intervals.items())},
               CSV_SHA=env["dataset_sha256"], plan_sha256=hashlib.sha256(
                   json.dumps(plan, sort_keys=True).encode()).hexdigest())
(scratch / "preflight.json").write_text(json.dumps(summary, indent=2) + "\n")
PY
    mv -T "$scratch" "$FORMAL/summary"
    seal "$FORMAL"
fi
if [[ ! -e "$EQUAL" ]]; then
    echo "Equal assignment"
    python3 -B "$C/equal/replay.py" "$B" "$FORMAL" "$V1" "$EQUAL"
    python3 -B "$C/equal/summarize.py" "$EQUAL" "$FORMAL"
    seal "$EQUAL"
fi
if [[ ! -e "$FULL" ]]; then
    echo "Full reports"
    python3 -B "$C/full_report_edges/replay.py" "$B" "$FORMAL" "$EQUAL" "$V1" "$FULL"
    seal "$FULL"
fi
for dir in "$FORMAL" "$EQUAL" "$FULL"; do
    (cd "$dir" && sha256sum --quiet -c SHA256SUMS)
done
