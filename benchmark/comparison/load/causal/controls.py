"""Repeat the three-protocol experiment with a uniform network and a longer stream."""

import argparse
import json
from pathlib import Path

from run import HERE, write


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--results", type=Path, default=HERE / "results")
    a = p.parse_args()
    out = a.results.resolve()
    base = json.loads((out / "offset-0.json").read_text())
    # Match the selected window sizes on the history and concentrated fixtures.
    cases = [
        dict(c, StorageBPS=c["LinkBPS"])
        for c in base
        if c["Total"] == 40000
        and c["Batch"] in (256, 1024, 10000)
        and c["Pattern"] in ("history", "two-prefix")
    ]
    for b in (256, 1024, 10000):
        c = next(
            c
            for c in base
            if c["Total"] == 40000 and c["Batch"] == b and c["Pattern"] == "history"
        )
        cases.append(dict(c, Total=160000, HistorySpan=210000))
    path = out / "controls.json"
    write(path, cases)


if __name__ == "__main__":
    main()
