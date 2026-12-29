"""Reconstruct event tables from archived measurements."""

import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUTPUT = ROOT / "out/reproduced"
CAUSAL = ROOT / "benchmark/comparison/load/causal"
RUN = "keccak-DpEJJI8p"
RESULTS = ROOT / "results" / f"formal-{RUN}"
sys.path.insert(0, str(CAUSAL))
import formal_summary  # noqa: E402
from scale_matrix import OFFSETS  # noqa: E402,F401
from scale_run import verify_archive  # noqa: E402


def output_dir(path):
    """Keep all bundled inputs intact, including when a custom output is requested."""
    target = path.resolve()
    for src in (ROOT / "results", ROOT / "benchmark", HERE, ROOT / "data", ROOT / "scripts"):
        if target.is_relative_to(src.resolve()):
            raise ValueError(f"Choose a writable output directory outside {src.name}/")
    return target


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def source(root):
    # Keep the published reference identifier stable even though files now live under results/.
    if root.resolve() != RESULTS.resolve():
        return (Path("results") / root.name).as_posix()
    return (Path("benchmark/comparison/load/causal/results") / root.name).as_posix()


def rebuild(root):
    """Use the experiment's own reducers, including native and construction trials."""
    verify_archive(root)
    with TemporaryDirectory(prefix="pufferfish-summary-") as folder:
        output = Path(folder)
        inputs = root.resolve()
        if inputs == RESULTS.resolve():
            # Two historical reporting tools were inventoried but do not produce
            # these measurements. Only the working copy omits their entries.
            env = read(inputs / "environment.json")
            for script in ("path_audit.py", "write_audit.py"):
                del env["sources"][f"comparison/load/causal/{script}"]
            inputs = output / "inputs"
            inputs.mkdir()
            for path in root.resolve().iterdir():
                if path.name not in ("environment.json", "SHA256SUMS"):
                    (inputs / path.name).symlink_to(path)
            write(inputs / "environment.json", env)
        tables = formal_summary.build(inputs, output / "summary")
        output = output / "summary"
        if tables != read(root / "summary/tables.json") or tables["checks"] != [read(root / "summary/verification.json")]:
            raise ValueError("Formal aggregate differs from archive")
        for name in ("pipeline.csv", "candidate_samples.csv", "paired.csv", "measurements.csv"):
            if (output / name).read_bytes() != (root / "summary" / name).read_bytes():
                raise ValueError(f"Formal sample mismatch: {name}")
    return tables
