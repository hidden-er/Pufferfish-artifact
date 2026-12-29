"""Plot the matched publication runs, Porygon replays and tree-placement timings."""

import argparse
import csv
from pathlib import Path
from statistics import median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, NullLocator

HERE = Path(__file__).resolve().parent
WINDOWS = (256, 512, 1024, 2048, 4096, 8192, 10000)
OFFSETS = (0, 80000, 160000)
# Hedgehog's published system palette, markers and line patterns.
BLUE = ("#216B8B", "o", "-")
GREEN = ("#36816B", "s", ":")
ORANGE = ("#CC7D22", "^", "--")
PURPLE = ("#706EAB", "D", "-.")
GRAY = ("#555555", "x", "--")


def read(root, name):
    with (root / f"{name}.csv").open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def select(rows, **keys):
    return [r for r in rows if all(r[k] == str(v) for k, v in keys.items())]


def segments(rows, key, repeats):
    """Give each of the three source segments equal weight."""
    assert {int(r["offset"]) for r in rows} == set(OFFSETS)
    vals = []
    for offset in OFFSETS:
        block = select(rows, offset=offset)
        assert len(block) == repeats
        if "repeat" in block[0]:
            assert {int(r["repeat"]) for r in block} == set(range(1, repeats + 1))
        vals.append(median(float(r[key]) for r in block))
    return vals


def configure():
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 8,
            "axes.labelsize": 8,
            "axes.titlesize": 8,
            "xtick.labelsize": 7.5,
            "ytick.labelsize": 7.5,
            "legend.fontsize": 7.5,
            "lines.linewidth": 1.2,
            "lines.markersize": 3.2,
            "axes.linewidth": 0.6,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "axes.spines.right": False,
            "axes.spines.top": False,
            "legend.frameon": False,
        }
    )


def canvas(n, *, left=0.075, gap=0.44, widths=None, height=2.02):
    fig, axes = plt.subplots(1, n, figsize=(7.14, height), width_ratios=widths)
    fig.subplots_adjust(left=left, right=0.982, bottom=0.225, top=0.755, wspace=gap)
    for ax in axes:
        ax.grid(True, color="#dce2e6", linewidth=0.5)
        ax.set_axisbelow(True)
        ax.tick_params(width=0.6, length=2, pad=2)
    return fig, axes


def window_axis(ax):
    ax.set_xscale("log", base=2)
    ax.set_xticks([256, 1024, 4096, 10000], ["256", "1024", "4096", "10k"])
    ax.set_xlim(214, 12600)
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_xlabel("Window size (tx)")


def log_y(ax, bounds, ticks):
    ax.set_yscale("log")
    ax.set_ylim(*bounds)
    ax.set_yticks(ticks)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}"))
    ax.yaxis.set_minor_locator(NullLocator())


def line(ax, xs, ys, label, style):
    color, marker, ls = style
    ax.plot(xs, ys, label=label, color=color, marker=marker, linestyle=ls)


def legend(fig, ax):
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="upper center",
        bbox_to_anchor=(0.52, 1.01),
        ncol=len(handles),
        handlelength=1.8,
        columnspacing=1.2,
    )


def save(fig, root, stem):
    fig.savefig(root / f"{stem}.png", dpi=300)
    fig.savefig(root / f"{stem}.pdf", metadata={"Title": stem})
    plt.close(fig)


def publication(root):
    rows = select(
        read(root, "paired"),
        pattern="history",
        total=40000,
        rate=50000,
        hosts=10,
        min_interval_ms="100.0",
        link_mbps="1000.0",
        storage_mbps="25000.0",
    )
    fig, (a, b, c) = canvas(3)
    series = [
        ("ours", "Proposed", BLUE),
        ("Folium", "Folium", GREEN),
        ("Porygon", "Porygon", ORANGE),
    ]
    for batch in WINDOWS:
        for offset in OFFSETS:
            group = select(rows, batch=batch, offset=offset)
            assert {r["protocol"] for r in group} == {s[0] for s in series}
            assert len({(r["input_hash"], r["final_root"]) for r in group}) == 1

    for proto, label, style in series:
        blocks = [select(rows, batch=w, protocol=proto) for w in WINDOWS]
        rates = [[v / 1000 for v in segments(g, "tps", 1)] for g in blocks]
        p95 = [segments(g, "p95_s", 1) for g in blocks]
        for ax, values in ((a, rates), (b, p95)):
            ax.fill_between(
                WINDOWS,
                [min(v) for v in values],
                [max(v) for v in values],
                color=style[0],
                alpha=0.14,
                linewidth=0,
            )
            line(ax, WINDOWS, list(map(median, values)), label, style)
        line(c, list(map(median, rates)), list(map(median, p95)), label, style)
    for ax in (a, b):
        window_axis(ax)
    a.set(
        title="(a) Throughput",
        ylabel="Throughput (ktx/s)",
        ylim=(0, 33),
        yticks=[0, 10, 20, 30],
    )
    b.set(title="(b) Publication latency", ylabel="P95 latency (s)")
    c.set(
        title="(c) Latency–throughput",
        xlabel="Throughput (ktx/s)",
        ylabel="P95 latency (s)",
        xlim=(-0.65, 32),
        xticks=[0, 10, 20, 30],
    )
    for ax in (b, c):
        log_y(ax, (0.5, 200), [0.5, 2, 8, 32, 128])
    legend(fig, a)
    save(fig, root, "history-publication")


def porygon(root):
    runs, indexed, packed = [
        read(root, name)
        for name in ("porygon-pipeline", "porygon-indices", "porygon-window-packing")
    ]
    fig, (a, b, c) = canvas(
        3, left=0.135, gap=0.54, widths=(0.96, 1.04, 1.04), height=2.20
    )
    modes = (
        ("v1", "Previous"),
        ("proof", "Proof only"),
        ("lists", "Merge only"),
        ("witness", "Early witness"),
        ("joined", "Witness + merge"),
        ("full", "+ shared proof"),
    )
    # Each bar and its min-to-max interval use the same three segment summaries.
    for i, (mode, label) in enumerate(modes):
        vals = [v / 1000 for v in segments(select(runs, mode=mode), "tps", 3)]
        value = median(vals)
        y = len(modes) - 1 - i
        a.barh(y, value, height=0.58, color="#86B0D6", edgecolor=BLUE[0], linewidth=0.4)
        a.errorbar(
            value,
            y,
            xerr=[[value - min(vals)], [max(vals) - value]],
            fmt="none",
            ecolor="#303030",
            elinewidth=0.65,
            capsize=1.7,
            capthick=0.65,
        )
    a.grid(axis="y", visible=False)
    a.set_yticks(range(len(modes)), [v[1] for v in reversed(modes)])
    a.tick_params(axis="y", labelsize=6.8)
    a.set(
        title="(a) Pipeline ablation",
        xlabel="Throughput (ktx/s)",
        xlim=(0, 7.15),
        xticks=[0, 2, 4, 6],
    )

    for data, count, mode, packing, label, style in (
        (indexed, 3, "indices", "default", "Whole blocks first", ORANGE),
        (indexed, 3, "indices-eager", "default", "Admit partial blocks", GREEN),
        (packed, 1, "full", "by-esc", "Pack by ESC", PURPLE),
        (packed, 1, "v1", "default", "Previous", GRAY),
    ):
        subsets = [select(data, mode=mode, packing=packing, batch=w) for w in WINDOWS]
        rates = [median(segments(g, "tps", count)) / 1000 for g in subsets]
        line(b, WINDOWS, rates, label, style)
        if mode in ("indices", "indices-eager"):
            retries = [median(segments(g, "repeated", count)) / 1000 for g in subsets]
            line(c, WINDOWS, retries, label, style)
    for ax in (b, c):
        window_axis(ax)
    b.set(title="(b) Block selection", ylabel="Throughput (ktx/s)")
    log_y(b, (0.17, 8), [0.2, 0.5, 1, 2, 4, 8])
    c.set(
        title="(c) Resubmissions",
        ylabel="Extra submissions (k)",
        ylim=(-12, 480),
        yticks=[0, 150, 300, 450],
    )
    legend(fig, b)
    save(fig, root, "porygon-scheduling")


def placement(root):
    rows = select(
        read(root, "placement"), layout="mixed", transactions=10240, link_bps=1000000000
    )
    depths = sorted({int(r["depth"]) for r in rows})
    styles = [
        ("adaptive", "Adaptive", BLUE),
        ("storage", "Storage only", GREEN),
        ("full", "Delegate all", ORANGE),
    ]
    fig, (a, b) = canvas(2, left=0.085, gap=0.36, widths=(0.92, 1.08))
    for i, (mode, label, style) in enumerate(styles):
        vals = []
        for d in depths:
            group = select(rows, depth=d, policy=mode)
            assert len(group) == len({r["seed"] for r in group}) == 3
            vals.append(median(float(r["p50_ms"]) for r in group))
        a.bar(
            i, vals[0], width=0.56, color=style[0], edgecolor=style[0], linewidth=0.45
        )
        a.annotate(
            f"{vals[0]:.3f}",
            (i, vals[0]),
            xytext=(0, 2),
            textcoords="offset points",
            va="bottom",
            ha="center",
            fontsize=7,
        )
        line(b, depths, vals, label, style)
    a.grid(axis="x", visible=False)
    a.set_xticks(range(3), [v[1] for v in styles])
    a.set(
        title="(a) Independent tasks",
        xlabel="Tree computation policy",
        ylabel="P50 time (ms)",
        ylim=(0, 1.95),
        yticks=[0, 0.5, 1, 1.5],
        xlim=(-0.53, 2.53),
    )
    b.set(
        title="(b) Dependency depth",
        xlabel="Task dependency depth",
        ylabel="P50 time (ms)",
        xticks=depths,
    )
    log_y(b, (1, 26), [1, 2, 4, 8, 16, 24])
    legend(fig, b)
    save(fig, root, "tree-placement-depth")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, default=HERE / "results/v1-clock")
    out = parser.parse_args().results
    configure()
    publication(out)
    porygon(out)
    placement(out)
