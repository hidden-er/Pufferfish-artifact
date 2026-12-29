"""Draw both comparison boundaries with the same units and protocol colors."""

import argparse
import csv
from pathlib import Path
from statistics import median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, FuncFormatter, NullFormatter
from run import HERE


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=HERE / "results/v1-clock")
    out = ap.parse_args().results

    def read(name):
        with (out / name).open() as f:
            return list(csv.DictReader(f))

    caps, med = read("cap-medians.csv"), read("medians.csv")
    trained = read("fine-ranges.csv") if (out / "fine-ranges.csv").exists() else []
    names = {
        "ours": "Proposed",
        "Porygon": "Porygon · nonce adapter",
        "Folium": "Folium",
    }
    colors = {"ours": "#006762", "Porygon": "#9c461b", "Folium": "#6c4a91"}
    marks = {"ours": "o", "Porygon": "s", "Folium": "^"}
    fig, (left, right) = plt.subplots(
        1, 2, figsize=(10.2, 4.3), layout="constrained", sharey=True
    )
    for j, proto in enumerate(names):
        pts = sorted(
            (int(r["cap_kib"]), float(r["tps"]))
            for r in caps
            if r["pattern"] == "history"
            and r["protocol"] == proto
            and r["fits"] == "True"
        )
        left.plot(
            [x for x, _ in pts],
            [y for _, y in pts],
            color=colors[proto],
            marker=marks[proto],
            lw=1.8,
            label=names[proto]
            if proto != "Folium" or not trained
            else "Folium · fixed ranges",
        )
        for i, pattern in enumerate(("history", "spread-prefix", "two-prefix")):
            if trained:
                field = {
                    "ours": "ours_tps",
                    "Porygon": "porygon_tps",
                    "Folium": "fixed_tps",
                }[proto]
                values = [
                    float(row[field])
                    for row in trained
                    if row["pattern"] == pattern and row["batch"] == "10000"
                ]
                x = i + (j - 1.5) * 0.16
                right.vlines(x, min(values), max(values), color=colors[proto], lw=2.4)
                right.plot(
                    x, median(values), marker=marks[proto], color=colors[proto], ms=7
                )
                continue
            r = next(
                r
                for r in med
                if r["pattern"] == pattern
                and r["protocol"] == proto
                and r["batch"] == "10000"
                and r["total"] == "40000"
            )
            y = float(r["tps"])
            x = i + (j - 1) * 0.16
            right.vlines(
                x, float(r["tps_min"]), float(r["tps_max"]), color=colors[proto], lw=2.4
            )
            right.plot(x, y, marker=marks[proto], color=colors[proto], ms=7)
    if trained:
        for i, pattern in enumerate(("history", "spread-prefix", "two-prefix")):
            values = [
                float(row["trained_tps"])
                for row in trained
                if row["pattern"] == pattern and row["batch"] == "10000"
            ]
            x = i + 0.24
            right.vlines(x, min(values), max(values), color=colors["Folium"], lw=2)
            right.plot(
                x,
                median(values),
                marker="D",
                markerfacecolor="white",
                markeredgecolor=colors["Folium"],
                linestyle="none",
                ms=6.5,
                label="Folium · trained ranges" if i == 0 else "_nolegend_",
            )
    left.set_xscale("log", base=2)
    xs = [64, 128, 256, 512, 1024, 2048]
    left.set_xticks(xs, ["64", "128", "256", "512", "1,024", "2,048"])
    left.set_title("Historical transfers")
    left.set_xlabel("Maximum proposal size (KiB)")
    left.set_ylabel("Published transactions / second")
    right.set_xticks(
        range(3), ["Historical", "Distributed\naccounts", "Two active\nprefixes"]
    )
    right.set_xlim(-0.45, 2.45)
    right.set_title("10,000 transactions per window")
    fig.legend(
        frameon=False,
        loc="outside lower center",
        ncols=4 if trained else 3,
        fontsize=10,
    )
    for ax in (left, right):
        ax.set_yscale("log")
        ax.yaxis.set_major_locator(
            FixedLocator([30, 100, 300, 1000, 3000, 10000, 30000])
        )
        ax.yaxis.set_major_formatter(FuncFormatter(lambda y, _: f"{int(y):,}"))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.grid(axis="y", alpha=0.24)
        ax.spines[["right", "top"]].set_visible(False)
    for suffix in ("pdf", "png"):
        fig.savefig(out / f"comparison.{suffix}", dpi=190)


if __name__ == "__main__":
    main()
